//! M1 eBPF loader, targeted Android `netd` legacy hook upgrade, Fail-Safe
//! attachment guard, and TCP `ORIG_DST_TCP` handover verification relay.

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use aya::maps::{Array, HashMap as BpfHashMap, LpmTrie, MapData, lpm_trie::Key as LpmKey};
use aya::programs::{CgroupAttachMode, CgroupSockAddr, SockOps};
use aya::{Ebpf, Pod};
use crate::config::{ControlConfig, PolicyConfig, ProxyConfig};
use crate::net_watch::NetworkBus;
use crate::pkg_map::PackageMap;
use crate::policy::{PolicySnapshot, RouteDecision};
use crate::rules::{DomainMatch, DomainRules};
use crate::sniffer::sniff_domain;
use crate::uds_ctl::{
    ABSTRACT_CTL_NAME, ConnRecord, CtlState, MODE_DIRECT, MODE_GLOBAL, MODE_RULE, RuntimeStats,
    spawn_abstract_uds_server, spawn_uds_server,
};
use kite_dns::AttributionCache;
use kite_ebpf_abi::{
    AF_INET_VALUE, AF_INET6_VALUE, DEFAULT_BYPASS_MARK, DirectEntry, KiteParams, SockMeta,
    TcpHandoverKey,
};
use kite_proto::{DirectOutbound, Outbound, TargetAddr, group::NodeGroup, hysteria2::Hysteria2Outbound};
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{info, warn};

// Stable Linux UAPI constants.
const BPF_CGROUP_SOCK_OPS: u32 = 3;
const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_CGROUP_INET6_CONNECT: u32 = 11;
const BPF_PROG_QUERY: libc::c_long = 16;
const BPF_PROG_ATTACH: libc::c_long = 8;
const BPF_PROG_DETACH: libc::c_long = 9;
const BPF_PROG_GET_FD_BY_ID: libc::c_long = 13;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const DEFAULT_PROG_STATE_PATH: &str = "/data/adb/kite-next/run/prog_ids.txt";
const KITE_PROG_NAMES: [&str; 3] = ["kite_connect4", "kite_connect6", "kite_sock_ops"];

#[repr(C)]
struct BpfAttrGetInfo {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
    _pad: [u8; 112],
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodParams(KiteParams);
unsafe impl Pod for PodParams {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodMeta(SockMeta);
unsafe impl Pod for PodMeta {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodHandoverKey(TcpHandoverKey);
unsafe impl Pod for PodHandoverKey {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodDirectEntry(DirectEntry);
unsafe impl Pod for PodDirectEntry {}

#[repr(C)]
struct BpfAttrQuery {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u32,
    _pad: [u8; 100],
}

#[repr(C)]
struct BpfAttrAttach {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    replace_bpf_fd: u32,
    _pad: [u8; 108],
}

#[repr(C)]
struct BpfAttrGetId {
    id: u32,
    next_id: u32,
    open_flags: u32,
    _pad: [u8; 116],
}

fn bpf_syscall<T>(cmd: libc::c_long, attr: &mut T) -> Result<i64> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut T,
            std::mem::size_of::<T>(),
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(rc as i64)
    }
}

fn prog_info_type_id_name(fd: &OwnedFd) -> Result<(u32, u32, String)> {
    let mut buf = [0u8; 256];
    let mut attr: BpfAttrGetInfo = unsafe { std::mem::zeroed() };
    attr.bpf_fd = fd.as_raw_fd() as u32;
    attr.info_len = buf.len() as u32;
    attr.info = buf.as_mut_ptr() as u64;
    bpf_syscall(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    // Linux UAPI `struct bpf_prog_info`: `type` @ 0, `id` @ 4, `name[16]` @ 64.
    let prog_type = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let raw_name = &buf[64..80];
    let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
    let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
    Ok((prog_type, id, name))
}

fn is_kite_prog_identity_ok(prog_type: u32, name: &str, attach_type: u32) -> bool {
    match (name, attach_type) {
        ("kite_connect4", BPF_CGROUP_INET4_CONNECT)
        | ("kite_connect6", BPF_CGROUP_INET6_CONNECT) => {
            prog_type == BPF_PROG_TYPE_CGROUP_SOCK_ADDR
        }
        ("kite_sock_ops", BPF_CGROUP_SOCK_OPS) => prog_type == BPF_PROG_TYPE_SOCK_OPS,
        _ => false,
    }
}

fn query_cgroup_progs(cgroup_fd: u32, attach_type: u32) -> Result<(Vec<u32>, u32)> {
    let mut cap = 16usize;
    loop {
        let mut ids = vec![0u32; cap];
        let mut qattr: BpfAttrQuery = unsafe { std::mem::zeroed() };
        qattr.target_fd = cgroup_fd;
        qattr.attach_type = attach_type;
        qattr.prog_cnt = ids.len() as u32;
        qattr.prog_ids = ids.as_mut_ptr() as u64;
        bpf_syscall(BPF_PROG_QUERY, &mut qattr)?;
        let needed = qattr.prog_cnt as usize;
        if needed > cap && cap < 256 {
            cap = needed.next_power_of_two().min(256);
            continue;
        }
        ids.truncate(needed.min(ids.len()));
        return Ok((ids, qattr.attach_flags));
    }
}

fn prog_state_path(uds_path: &Path) -> std::path::PathBuf {
    uds_path
        .parent()
        .map(|p| p.join("prog_ids.txt"))
        .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_PROG_STATE_PATH))
}

fn save_owned_prog_ids(path: &Path, ids: &[(String, u32)]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create prog state dir {}", parent.display()))?;
    }
    let mut body = String::new();
    for (name, id) in ids {
        body.push_str(&format!("{id} {name}\n"));
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, body)
        .with_context(|| format!("write prog state temp {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("commit prog state {}", path.display()))?;
    Ok(())
}

fn load_owned_prog_ids(path: &Path) -> Option<std::collections::HashSet<u32>> {
    let content = std::fs::read_to_string(path).ok()?;
    let mut set = std::collections::HashSet::new();
    for line in content.lines() {
        if let Some(id_s) = line.split_whitespace().next()
            && let Ok(id) = id_s.parse::<u32>()
        {
            set.insert(id);
        }
    }
    (!set.is_empty()).then_some(set)
}

fn detach_prog_fd(cgroup_fd: u32, fd: &OwnedFd, attach_type: u32) -> Result<()> {
    let mut dattr: BpfAttrAttach = unsafe { std::mem::zeroed() };
    dattr.target_fd = cgroup_fd;
    dattr.attach_bpf_fd = fd.as_raw_fd() as u32;
    dattr.attach_type = attach_type;
    bpf_syscall(BPF_PROG_DETACH, &mut dattr).map(|_| ())
}

fn attach_prog_fd(cgroup_fd: u32, fd: &OwnedFd, attach_type: u32, flags: u32) -> Result<()> {
    let mut aattr: BpfAttrAttach = unsafe { std::mem::zeroed() };
    aattr.target_fd = cgroup_fd;
    aattr.attach_bpf_fd = fd.as_raw_fd() as u32;
    aattr.attach_type = attach_type;
    aattr.attach_flags = flags;
    bpf_syscall(BPF_PROG_ATTACH, &mut aattr).map(|_| ())
}

/// Detach ONLY KiteNext-owned BPF programs from the 3 M1 cgroup hooks
/// (`connect4`, `connect6`, `sock_ops`).
///
/// Fails closed if `prog_ids.txt` is missing or empty unless `force_name_match`
/// is explicitly requested. Every candidate is verified against `prog_id`,
/// exact `prog_name`, `prog_type`, and `attach_type`.
pub fn detach_m1_hooks(cgroup_path: &str, force_name_match: bool, state_override: Option<&Path>) -> Result<()> {
    let cgroup_file =
        File::open(cgroup_path).with_context(|| format!("open cgroup2 {cgroup_path}"))?;
    let cgroup_fd = cgroup_file.as_raw_fd() as u32;
    let state_path = state_override.unwrap_or_else(|| Path::new(DEFAULT_PROG_STATE_PATH));
    let saved_ids = load_owned_prog_ids(state_path);
    if saved_ids.is_none() && !force_name_match {
        bail!(
            "refusing to detach without {}; pass --force-name-match only for manual emergency recovery",
            state_path.display()
        );
    }
    if saved_ids.is_none() && force_name_match {
        warn!(
            state = %state_path.display(),
            "EMERGENCY OVERRIDE: --force-name-match active without prog_ids.txt; strictly verifying prog_name + prog_type + attach_type"
        );
    }
    let hooks = [
        ("connect4", BPF_CGROUP_INET4_CONNECT),
        ("connect6", BPF_CGROUP_INET6_CONNECT),
        ("sock_ops", BPF_CGROUP_SOCK_OPS),
    ];

    for (name, attach_type) in hooks {
        let (prog_ids, _) = match query_cgroup_progs(cgroup_fd, attach_type) {
            Ok(res) => res,
            Err(e) => {
                warn!(hook = name, error = %e, "query failed");
                continue;
            }
        };
        for id in prog_ids {
            let mut gattr: BpfAttrGetId = unsafe { std::mem::zeroed() };
            gattr.id = id;
            let Ok(fd) = bpf_syscall(BPF_PROG_GET_FD_BY_ID, &mut gattr) else {
                warn!(hook = name, prog_id = id, "cannot inspect prog FD; skipping");
                continue;
            };
            let owned = unsafe { OwnedFd::from_raw_fd(fd as i32) };
            let Ok((prog_type, info_id, prog_name)) = prog_info_type_id_name(&owned) else {
                warn!(hook = name, prog_id = id, "cannot read bpf_prog_info; refusing to detach");
                continue;
            };
            let identity_ok = is_kite_prog_identity_ok(prog_type, &prog_name, attach_type);
            let id_ok = match saved_ids.as_ref() {
                Some(s) => s.contains(&info_id),
                None => force_name_match,
            };
            if !identity_ok || !id_ok {
                info!(
                    hook = name,
                    prog_id = info_id,
                    prog_type,
                    prog_name = %prog_name,
                    "skipping non-KiteNext BPF program"
                );
                continue;
            }
            match detach_prog_fd(cgroup_fd, &owned, attach_type) {
                Ok(_) => info!(hook = name, prog_id = info_id, prog_type, prog_name = %prog_name, "detached KiteNext program"),
                Err(e) => warn!(hook = name, prog_id = info_id, error = %e, "detach failed"),
            }
        }
    }
    if saved_ids.is_some() {
        let _ = std::fs::remove_file(state_path);
    }
    Ok(())
}

/// Transactional upgrade of ONLY `connect4`, `connect6`, `sock_ops` from
/// legacy single-prog (`attach_flags == 0`) to `BPF_F_ALLOW_MULTI`.
/// Rolls back to original state if any detach, reattach, or post-query check fails.
fn upgrade_legacy_cgroup_hooks(cgroup_file: &File) -> Result<()> {
    let cgroup_fd = cgroup_file.as_raw_fd() as u32;
    let hooks = [
        ("connect4", BPF_CGROUP_INET4_CONNECT),
        ("connect6", BPF_CGROUP_INET6_CONNECT),
        ("sock_ops", BPF_CGROUP_SOCK_OPS),
    ];

    for (name, attach_type) in hooks {
        let (prog_ids, flags) = match query_cgroup_progs(cgroup_fd, attach_type) {
            Ok(res) => res,
            Err(e) => {
                warn!(hook = name, error = %e, "query failed during legacy upgrade check");
                continue;
            }
        };
        let count = prog_ids.len();
        if count == 0 || (flags & BPF_F_ALLOW_MULTI) != 0 {
            continue;
        }

        let mut fds: Vec<(u32, OwnedFd)> = Vec::with_capacity(count);
        for id in prog_ids {
            let mut gattr: BpfAttrGetId = unsafe { std::mem::zeroed() };
            gattr.id = id;
            let fd = bpf_syscall(BPF_PROG_GET_FD_BY_ID, &mut gattr).with_context(|| {
                format!("hold FD for legacy {name} prog_id={id}; aborting upgrade safely")
            })?;
            fds.push((id, unsafe { OwnedFd::from_raw_fd(fd as i32) }));
        }

        // Phase 1: detach original legacy programs, tracking every detached item.
        let mut detached: Vec<usize> = Vec::with_capacity(count);
        for (idx, (id, fd)) in fds.iter().enumerate() {
            if let Err(e) = detach_prog_fd(cgroup_fd, fd, attach_type) {
                warn!(hook = name, prog_id = id, error = %e, "detach legacy hook failed; rolling back");
                for &d_idx in &detached {
                    let (rid, rfd) = &fds[d_idx];
                    if let Err(re) = attach_prog_fd(cgroup_fd, rfd, attach_type, flags) {
                        warn!(hook = name, prog_id = rid, error = %re, "rollback reattach failed");
                    }
                }
                bail!("legacy upgrade aborted on hook {name} during detach of prog_id={id}: {e}");
            }
            detached.push(idx);
        }

        // Phase 2: re-attach ALL programs in original order with BPF_F_ALLOW_MULTI.
        let mut reattached_multi: Vec<usize> = Vec::with_capacity(count);
        let mut reattach_err: Option<(u32, anyhow::Error)> = None;
        for (idx, (id, fd)) in fds.iter().enumerate() {
            if let Err(e) = attach_prog_fd(cgroup_fd, fd, attach_type, BPF_F_ALLOW_MULTI) {
                reattach_err = Some((*id, e));
                break;
            }
            reattached_multi.push(idx);
        }

        // Phase 3: verify post-upgrade state.
        let verified = if reattach_err.is_none() {
            match query_cgroup_progs(cgroup_fd, attach_type) {
                Ok((post_ids, post_flags)) => {
                    post_ids.len() == count && (post_flags & BPF_F_ALLOW_MULTI) != 0
                }
                Err(_) => false,
            }
        } else {
            false
        };

        if !verified {
            warn!(hook = name, "ALLOW_MULTI upgrade failed verification; rolling back original hooks");
            for &r_idx in reattached_multi.iter().rev() {
                let (rid, rfd) = &fds[r_idx];
                if let Err(e) = detach_prog_fd(cgroup_fd, rfd, attach_type) {
                    warn!(hook = name, prog_id = rid, error = %e, "rollback detach failed");
                }
            }
            for (rid, rfd) in &fds {
                if let Err(e) = attach_prog_fd(cgroup_fd, rfd, attach_type, flags) {
                    warn!(hook = name, prog_id = rid, error = %e, "rollback restore failed");
                }
            }
            if let Some((fid, e)) = reattach_err {
                bail!("legacy upgrade rolled back on hook {name} (prog_id={fid}): {e}");
            }
            bail!("legacy upgrade rolled back on hook {name}: post-upgrade query mismatch");
        }

        info!(
            hook = name,
            upgraded = fds.len(),
            "upgraded Android netd legacy cgroup hook to BPF_F_ALLOW_MULTI (verified)"
        );
    }
    Ok(())
}

fn seed_static_direct_maps(ebpf: &mut Ebpf, policy_cfg: &PolicyConfig) -> Result<()> {
    let static_entry = PodDirectEntry(DirectEntry {
        expires_ns: 0,
        epoch: 1,
        flags: 0,
    });

    let mut extra_v4: Vec<([u8; 4], u32)> = Vec::new();
    let mut extra_v6: Vec<([u8; 16], u32)> = Vec::new();
    let mut parse_line = |line: &str| {
        let s = line.split('#').next().unwrap_or("").trim();
        if let Some((ip_s, p_s)) = s.split_once('/')
            && let (Ok(ip), Ok(prefix)) = (ip_s.parse::<IpAddr>(), p_s.parse::<u32>())
        {
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => extra_v4.push((v4.octets(), prefix)),
                IpAddr::V6(v6) if prefix <= 128 => extra_v6.push((v6.octets(), prefix)),
                _ => {}
            }
        }
    };
    for c in &policy_cfg.direct_cidrs {
        parse_line(c);
    }
    if let Some(ref path) = policy_cfg.direct_cidrs_file
        && let Ok(content) = std::fs::read_to_string(path)
    {
        for line in content.lines() {
            parse_line(line);
        }
    }

    let mut inserted_v4 = 0usize;
    if let Some(map) = ebpf.map_mut("DIRECT_V4") {
        let mut trie: LpmTrie<_, [u8; 4], PodDirectEntry> = LpmTrie::try_from(map)?;
        for (ip, prefix) in [
            ([10u8, 0, 0, 0], 8u32),
            ([100, 64, 0, 0], 10),
            ([127, 0, 0, 0], 8),
            ([169, 254, 0, 0], 16),
            ([172, 16, 0, 0], 12),
            ([192, 168, 0, 0], 16),
            ([224, 0, 0, 0], 4),
        ] {
            let _ = trie.insert(&LpmKey::new(prefix, ip), &static_entry, 0);
        }
        for (ip, prefix) in extra_v4 {
            if trie.insert(&LpmKey::new(prefix, ip), &static_entry, 0).is_ok() {
                inserted_v4 += 1;
            }
        }
    }

    let mut inserted_v6 = 0usize;
    if let Some(map) = ebpf.map_mut("DIRECT_V6") {
        let mut trie: LpmTrie<_, [u8; 16], PodDirectEntry> = LpmTrie::try_from(map)?;
        for (ip, prefix) in [
            (Ipv6Addr::LOCALHOST.octets(), 128u32),
            ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),
            ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),
            ([0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),
        ] {
            let _ = trie.insert(&LpmKey::new(prefix, ip), &static_entry, 0);
        }
        for (ip, prefix) in extra_v6 {
            if trie.insert(&LpmKey::new(prefix, ip), &static_entry, 0).is_ok() {
                inserted_v6 += 1;
            }
        }
    }
    if inserted_v4 > 0 || inserted_v6 > 0 {
        info!(v4 = inserted_v4, v6 = inserted_v6, "seeded kernel DIRECT_V4/V6 LPM tries with static CN CIDRs");
    }

    Ok(())
}

/// Real-time streaming byte-counter wrapper around outbound streams so `tx_bytes`
/// and `rx_bytes` update live mid-connection (not just after EOF).
struct CountingStream<S> {
    inner: S,
    stats: Arc<RuntimeStats>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.stats.rx_bytes.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            self.stats.tx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn meta_to_socket_addr(meta: &SockMeta) -> SocketAddr {
    if meta.family == AF_INET_VALUE {
        let ip = Ipv4Addr::new(
            meta.orig_dst[0],
            meta.orig_dst[1],
            meta.orig_dst[2],
            meta.orig_dst[3],
        );
        SocketAddr::new(IpAddr::V4(ip), meta.orig_port)
    } else if (meta.flags & kite_ebpf_abi::sock_flags::V4_MAPPED) != 0 {
        let ip = Ipv4Addr::new(
            meta.orig_dst[12],
            meta.orig_dst[13],
            meta.orig_dst[14],
            meta.orig_dst[15],
        );
        SocketAddr::new(IpAddr::V4(ip), meta.orig_port)
    } else {
        let ip = Ipv6Addr::from(meta.orig_dst);
        SocketAddr::new(IpAddr::V6(ip), meta.orig_port)
    }
}

fn build_handover_key(peer: SocketAddr, proxy_port: u16) -> PodHandoverKey {
    let mut src_ip = [0u8; 16];
    let family = match peer.ip() {
        IpAddr::V4(v4) => {
            src_ip[0..4].copy_from_slice(&v4.octets());
            AF_INET_VALUE
        }
        IpAddr::V6(v6) => {
            src_ip = v6.octets();
            AF_INET6_VALUE
        }
    };
    PodHandoverKey(TcpHandoverKey {
        src_ip,
        src_port: peer.port(),
        proxy_port,
        family,
        _pad: 0,
    })
}

pub async fn run_m1_test(
    bpf_path: &Path,
    cgroup_path: &str,
    listen_port: u16,
    udp_port: u16,
    policy_cfg: &PolicyConfig,
    control_cfg: &ControlConfig,
    proxy_cfg: &ProxyConfig,
) -> Result<()> {
    let skip_uids = &policy_cfg.skip_uids;
    let mut direct_domains = policy_cfg.direct_domains.clone();
    if let Some(ref p) = policy_cfg.direct_domains_file {
        direct_domains.extend(DomainRules::load_suffix_file(Path::new(p)));
    }
    let mut proxy_domains = policy_cfg.proxy_domains.clone();
    if let Some(ref p) = policy_cfg.proxy_domains_file {
        proxy_domains.extend(DomainRules::load_suffix_file(Path::new(p)));
    }
    let domain_rules = Arc::new(ArcSwap::from_pointee(DomainRules::build(
        &direct_domains,
        &proxy_domains,
        policy_cfg.direct_cn_defaults,
    )));
    let mut hy2_nodes: Vec<Arc<dyn Outbound>> = Vec::new();
    let mut primary_hy2: Option<Arc<Hysteria2Outbound>> = None;
    for (idx, h) in proxy_cfg
        .hysteria2
        .iter()
        .chain(proxy_cfg.hysteria2_nodes.iter())
        .enumerate()
    {
        let name = h.name.clone().unwrap_or_else(|| format!("hy2-{idx}"));
        let sni = h.sni.clone().unwrap_or_else(|| h.server.clone());
        info!(node = %name, server = %h.server, port = h.port, insecure = h.insecure, obfs = h.obfs_password.is_some(), "configured Hysteria2 node");
        let node = Arc::new(Hysteria2Outbound::new(
            name,
            h.server.clone(),
            h.port,
            sni,
            h.password.clone(),
            h.obfs_password.clone(),
            h.insecure,
        ));
        if primary_hy2.is_none() {
            primary_hy2 = Some(Arc::clone(&node));
        }
        hy2_nodes.push(node);
    }
    for (idx, v) in proxy_cfg.vless_reality_nodes.iter().enumerate() {
        let name = v.name.clone().unwrap_or_else(|| format!("reality-{idx}"));
        let Some(pbk) = kite_proto::reality::decode_public_key_b64url(&v.pbk) else {
            warn!(node = %name, "skipping VLESS Reality node: invalid pbk");
            continue;
        };
        let Some(sid) = kite_proto::reality::parse_short_id_hex(&v.sid) else {
            warn!(node = %name, "skipping VLESS Reality node: invalid sid");
            continue;
        };
        let params = kite_proto::reality::RealityParams {
            public_key: pbk,
            short_id: sid,
            server_name: v.sni.clone(),
            flow: v.flow.clone(),
            fingerprint: v.fp.clone(),
        };
        match kite_proto::reality_tls::VlessRealityOutbound::new(
            name.clone(),
            v.server.clone(),
            v.port,
            &v.uuid,
            params,
        ) {
            Ok(ob) => {
                info!(node = %name, server = %v.server, port = v.port, sni = %v.sni, "configured VLESS Reality node");
                hy2_nodes.push(Arc::new(ob));
            }
            Err(e) => warn!(node = %name, error = %e, "skipping VLESS Reality node"),
        }
    }
    let node_group = (!hy2_nodes.is_empty()).then(|| Arc::new(NodeGroup::new("auto", hy2_nodes)));
    let pkgs = Arc::new(PackageMap::load_default());
    let policy = Arc::new(ArcSwap::from_pointee(PolicySnapshot::build(1, policy_cfg)));
    let dns_cache = Arc::new(Mutex::new(AttributionCache::new(1)));
    let (net_bus, mut net_rx) = NetworkBus::new();
    let net_watcher = net_bus.spawn_netlink_watcher();
    let cache_for_net = Arc::clone(&dns_cache);
    let group_for_net = node_group.clone();
    let net_react = tokio::spawn(async move {
        while net_rx.changed().await.is_ok() {
            let ev = net_rx.borrow_and_update().clone();
            {
                let mut cache = cache_for_net.lock().await;
                cache.bump_epoch(ev.epoch as u32);
            }
            if let Some(ref g) = group_for_net {
                g.drain_all().await;
                let probe_target = TargetAddr::Domain("www.google.com".into(), 443);
                let ranked = g.probe_all(probe_target, std::time::Duration::from_secs(5)).await;
                if let Some((best, Some(rtt))) = ranked.first() {
                    info!(node = %best, rtt_ms = rtt.as_millis() as u64, "re-selected fastest node after NetworkEpoch change");
                }
            }
            info!(net_epoch = ev.epoch, "NetworkEpoch changed; invalidated DNS cache and drained node sessions");
        }
    });
    // M5.3: Kick off one non-blocking startup probe so the fastest healthy node is picked immediately.
    let startup_probe = node_group.clone().map(|g| {
        tokio::spawn(async move {
            let target = TargetAddr::Domain("www.google.com".into(), 443);
            let ranked = g.probe_all(target, std::time::Duration::from_secs(5)).await;
            if let Some((best, Some(rtt))) = ranked.first() {
                info!(node = %best, rtt_ms = rtt.as_millis() as u64, "startup probe selected fastest healthy node");
            }
        })
    });
    info!(
        packages = pkgs.len(),
        skip_uids = ?skip_uids,
        "loaded PackageMap and PolicySnapshot (epoch=1)"
    );
    let v4_listener = TcpListener::bind(("127.0.0.1", listen_port))
        .await
        .with_context(|| format!("bind 127.0.0.1:{listen_port}"))?;
    let v6_listener = TcpListener::bind(("::1", listen_port))
        .await
        .ok();
    let actual_port = v4_listener.local_addr()?.port();
    info!(
        port = actual_port,
        v6 = v6_listener.is_some(),
        "M1 TCP handover listeners bound"
    );

    let bpf_bytes = std::fs::read(bpf_path)
        .with_context(|| format!("read eBPF object {}", bpf_path.display()))?;
    let mut ebpf = Ebpf::load(&bpf_bytes).context("load eBPF object into kernel")?;

    // Push runtime parameters (tgid = self for loop-free bypass).
    let params = PodParams(KiteParams {
        kite_pid: std::process::id(),
        tcp_proxy_port: actual_port,
        udp_tproxy_port: udp_port,
        bypass_mark: DEFAULT_BYPASS_MARK,
        enabled: 1,
        policy_epoch: 1,
        _pad: 0,
    });
    if let Some(map) = ebpf.map_mut("PARAMS") {
        let mut arr: Array<_, PodParams> = Array::try_from(map)?;
        arr.set(0, &params, 0)?;
    }

    seed_static_direct_maps(&mut ebpf, policy_cfg)?;

    let uid_policy_map: Option<crate::uds_ctl::UidPolicyMap> = ebpf
        .take_map("UID_POLICY")
        .and_then(|m| BpfHashMap::<MapData, u32, u32>::try_from(m).ok())
        .map(|mut uid_map| {
            for (uid, flag) in policy.load().kernel_uid_policy_entries(&pkgs) {
                if uid_map.insert(&uid, &flag, 0).is_ok() {
                    info!(uid, flag, "seeded kernel UID_POLICY entry");
                }
            }
            Arc::new(std::sync::Mutex::new(uid_map))
        });

    let cgroup_file =
        File::open(cgroup_path).with_context(|| format!("open cgroup2 {cgroup_path}"))?;
    upgrade_legacy_cgroup_hooks(&cgroup_file)?;

    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let (kmaj, kmin) = crate::probe::parse_kernel_version(release.trim());
    if (kmaj, kmin) < (5, 7) {
        warn!(
            kernel = release.trim(),
            "Linux < 5.7 lacks cgroup BPF_LINK auto-detach; run `kite-next detach` after any kill -9"
        );
    }

    // Attach connect4, connect6, sock_ops with AllowMultiple so we coexist
    // cleanly with Android netd on both Linux 5.4 and 6.6.
    let attach_mode = CgroupAttachMode::AllowMultiple;
    let c4: &mut CgroupSockAddr = ebpf
        .program_mut("kite_connect4")
        .context("missing kite_connect4")?
        .try_into()?;
    c4.load().context("load kite_connect4")?;
    let mut owned_prog_ids: Vec<(String, u32)> = Vec::new();
    let c4_link = c4
        .attach(&cgroup_file, attach_mode)
        .context("attach kite_connect4")?;
    if let Ok(info) = c4.info() {
        owned_prog_ids.push(("kite_connect4".into(), info.id()));
    }

    let c6: &mut CgroupSockAddr = ebpf
        .program_mut("kite_connect6")
        .context("missing kite_connect6")?
        .try_into()?;
    c6.load().context("load kite_connect6")?;
    let c6_link = c6
        .attach(&cgroup_file, attach_mode)
        .context("attach kite_connect6")?;
    if let Ok(info) = c6.info() {
        owned_prog_ids.push(("kite_connect6".into(), info.id()));
    }

    let so: &mut SockOps = ebpf
        .program_mut("kite_sock_ops")
        .context("missing kite_sock_ops")?
        .try_into()?;
    so.load().context("load kite_sock_ops")?;
    let so_link = so
        .attach(&cgroup_file, attach_mode)
        .context("attach kite_sock_ops")?;
    if let Ok(info) = so.info() {
        owned_prog_ids.push(("kite_sock_ops".into(), info.id()));
    }
    let state_file = prog_state_path(Path::new(&control_cfg.uds_path));
    if owned_prog_ids.len() != KITE_PROG_NAMES.len() {
        bail!(
            "failed to query all {} KiteNext BPF program IDs (got {})",
            KITE_PROG_NAMES.len(),
            owned_prog_ids.len()
        );
    }
    save_owned_prog_ids(&state_file, &owned_prog_ids)?;
    info!(prog_ids = ?owned_prog_ids, "recorded KiteNext BPF program IDs for safe detach");

    info!(
        cgroup = cgroup_path,
        pid = std::process::id(),
        port = actual_port,
        "M1 eBPF active (connect4 + connect6 + sock_ops); press Ctrl+C or send SIGTERM to detach cleanly"
    );

    // Extract ORIG_DST_TCP map handle once so TCP accept hot path never locks Ebpf.
    let orig_dst_map: Arc<Mutex<BpfHashMap<MapData, PodHandoverKey, PodMeta>>> = {
        let raw_map = ebpf
            .take_map("ORIG_DST_TCP")
            .context("missing ORIG_DST_TCP map")?;
        Arc::new(Mutex::new(BpfHashMap::try_from(raw_map)?))
    };
    let ebpf = Arc::new(Mutex::new(ebpf));
    let mut handles = Vec::new();
    handles.push(net_watcher);
    handles.push(net_react);
    if let Some(sp) = startup_probe {
        handles.push(sp);
    }
    if udp_port > 0
        && let Some(hy2) = primary_hy2
    {
        match crate::udp_relay::spawn_udp_tproxy_relay(udp_port, hy2) {
            Ok(udp_handles) => handles.extend(udp_handles),
            Err(e) => warn!(udp_port, error = %e, "UDP TPROXY relay disabled"),
        }
    }
    let uds_path = Path::new(&control_cfg.uds_path);
    let routing_mode = Arc::new(std::sync::atomic::AtomicU8::new(MODE_RULE));
    let runtime_stats = Arc::new(RuntimeStats::default());
    let lan_enabled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hotspot_enabled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let share_notify = Arc::new(tokio::sync::Notify::new());

    let share_handles = crate::lan_proxy::spawn_share_listeners(crate::lan_proxy::ShareContext {
        rules: Arc::clone(&domain_rules),
        node_group: node_group.clone(),
        routing_mode: Arc::clone(&routing_mode),
        stats: Arc::clone(&runtime_stats),
        lan_enabled: Arc::clone(&lan_enabled),
        hotspot_enabled: Arc::clone(&hotspot_enabled),
        share_notify: Arc::clone(&share_notify),
    })
    .await;
    handles.extend(share_handles);

    let ctl_state = Arc::new(CtlState {
        policy: Arc::clone(&policy),
        rules: Arc::clone(&domain_rules),
        pkgs: Arc::clone(&pkgs),
        epoch: std::sync::atomic::AtomicU32::new(1),
        tcp_port: actual_port,
        allowed_uids: control_cfg.allowed_uids.iter().copied().collect(),
        node_group: node_group.clone(),
        mode: Arc::clone(&routing_mode),
        stats: Arc::clone(&runtime_stats),
        lan_enabled: Arc::clone(&lan_enabled),
        hotspot_enabled: Arc::clone(&hotspot_enabled),
        share_notify,
        uid_policy_map,
    });
    match spawn_uds_server(uds_path, Arc::clone(&ctl_state)).await {
        Ok(h) => handles.push(h),
        Err(e) => warn!(path = %uds_path.display(), error = %e, "UDS control server disabled"),
    }
    #[cfg(target_os = "linux")]
    match spawn_abstract_uds_server(ABSTRACT_CTL_NAME, ctl_state).await {
        Ok(h) => handles.push(h),
        Err(e) => warn!(name = ABSTRACT_CTL_NAME, error = %e, "abstract UDS control server disabled"),
    }
    for listener in std::iter::once(v4_listener).chain(v6_listener) {
        let orig_dst_map = Arc::clone(&orig_dst_map);
        let pkgs = Arc::clone(&pkgs);
        let policy = Arc::clone(&policy);
        let dns_cache = Arc::clone(&dns_cache);
        let node_group = node_group.clone();
        let domain_rules = Arc::clone(&domain_rules);
        let routing_mode = Arc::clone(&routing_mode);
        let runtime_stats = Arc::clone(&runtime_stats);
        handles.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut inbound, peer)) => {
                        let orig_dst_map = Arc::clone(&orig_dst_map);
                        let pkgs = Arc::clone(&pkgs);
                        let policy = Arc::clone(&policy);
                        let dns_cache = Arc::clone(&dns_cache);
                        let node_group = node_group.clone();
                        let domain_rules = Arc::clone(&domain_rules);
                        let routing_mode = Arc::clone(&routing_mode);
                        let runtime_stats = Arc::clone(&runtime_stats);
                        tokio::spawn(async move {
                            let key = build_handover_key(peer, actual_port);
                            let mut meta = None;
                            for delay_us in [0u64, 50, 200, 500] {
                                if delay_us > 0 {
                                    tokio::time::sleep(std::time::Duration::from_micros(delay_us)).await;
                                }
                                let mut orig = orig_dst_map.lock().await;
                                if let Ok(v) = orig.get(&key, 0) {
                                    let _ = orig.remove(&key);
                                    meta = Some(v.0);
                                    break;
                                }
                            }

                            let Some(meta) = meta else {
                                warn!(%peer, "ORIG_DST_TCP miss (possible non-redirected loopback)");
                                return;
                            };
                            let target = meta_to_socket_addr(&meta);
                            let snap = policy.load();
                            let (pkg, decision) =
                                snap.decide_with_packages(&pkgs, meta.uid, target.ip());
                            let mut sniffed: Option<String> = None;
                            if matches!(
                                decision,
                                RouteDecision::SafeSlowPath
                                    | RouteDecision::Proxy
                                    | RouteDecision::PinnedNode(_)
                            ) {
                                let mut peek_buf = [0u8; 1024];
                                if let Ok(Ok(n)) = tokio::time::timeout(
                                    std::time::Duration::from_millis(25),
                                    inbound.peek(&mut peek_buf),
                                )
                                .await
                                    && n > 0
                                {
                                    sniffed = sniff_domain(&peek_buf[..n]);
                                }
                            }
                            let cached_domain = if sniffed.is_none() {
                                dns_cache
                                    .lock()
                                    .await
                                    .lookup_domain(target.ip())
                                    .map(|(d, _)| d.to_string())
                            } else {
                                None
                            };
                            let domain = sniffed.or(cached_domain);
                            let rules_snap = domain_rules.load();
                            let domain_match = domain
                                .as_deref()
                                .map(|d| rules_snap.match_domain(d))
                                .unwrap_or(DomainMatch::Unmatched);
                            let cur_mode = routing_mode.load(Ordering::Relaxed);
                            let use_proxy = match cur_mode {
                                MODE_DIRECT => false,
                                MODE_GLOBAL => true,
                                _ => match (decision.clone(), domain_match) {
                                    (RouteDecision::Direct | RouteDecision::BlockBackground, _) => false,
                                    (RouteDecision::Proxy | RouteDecision::PinnedNode(_), _) => true,
                                    (RouteDecision::SafeSlowPath, DomainMatch::Direct) => false,
                                    (RouteDecision::SafeSlowPath, DomainMatch::Proxy | DomainMatch::Unmatched) => true,
                                },
                            };
                            let pkg_str = pkg.unwrap_or("<unknown>");
                            info!(
                                %peer,
                                %target,
                                uid = meta.uid,
                                pkg = pkg_str,
                                domain = domain.as_deref().unwrap_or("<none>"),
                                ?decision,
                                ?domain_match,
                                use_proxy,
                                cookie = meta.sock_cookie,
                                "TCP handover OK"
                            );
                            if decision == RouteDecision::BlockBackground {
                                return;
                            }
                            let dial_target = match domain.clone() {
                                Some(host) => TargetAddr::Domain(host, target.port()),
                                None => TargetAddr::Socket(target),
                            };
                            let selected = if !use_proxy {
                                None
                            } else if let RouteDecision::PinnedNode(ref pin_name) = decision {
                                node_group
                                    .as_ref()
                                    .and_then(|g| g.find_by_name(pin_name).or_else(|| g.select_best()))
                            } else {
                                node_group.as_ref().and_then(|g| g.select_best())
                            };
                            let node_label = selected
                                .as_ref()
                                .map(|n| n.name().to_string())
                                .unwrap_or_else(|| "direct".to_string());
                            let now_sec = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            runtime_stats.push_conn(ConnRecord {
                                pkg: pkg_str.to_string(),
                                domain: domain.clone().unwrap_or_default(),
                                target: target.to_string(),
                                route: if use_proxy { "proxy".into() } else { "direct".into() },
                                node: node_label,
                                ts: now_sec,
                            });
                            let result = if let Some(ob) = selected {
                                ob.connect_tcp(dial_target).await
                            } else {
                                DirectOutbound::default()
                                    .connect_tcp(TargetAddr::Socket(target))
                                    .await
                            };
                            match result {
                                Ok(outbound) => {
                                    runtime_stats.active_conns.fetch_add(1, Ordering::Relaxed);
                                    let mut counted = CountingStream {
                                        inner: outbound,
                                        stats: Arc::clone(&runtime_stats),
                                    };
                                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut counted).await;
                                    runtime_stats.active_conns.fetch_sub(1, Ordering::Relaxed);
                                }
                                Err(e) => {
                                    warn!(%target, ?decision, error = %format!("{e:#}"), "outbound connect failed");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "accept error");
                    }
                }
            }
        }));
    }

    // Wait for Ctrl+C or SIGTERM; dropping link guards detaches hooks cleanly.
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => info!("received SIGINT"),
            _ = sigterm.recv() => info!("received SIGTERM"),
        }
    }

    // Disable master switch first so in-flight connects pass through cleanly.
    {
        let mut guard = ebpf.lock().await;
        if let Some(map) = guard.map_mut("PARAMS")
            && let Ok(mut arr) = Array::<_, PodParams>::try_from(map)
        {
            let _ = arr.set(
                0,
                &PodParams(KiteParams {
                    enabled: 0,
                    ..params.0
                }),
                0,
            );
        }
    }

    for h in handles {
        h.abort();
    }
    drop(so_link);
    drop(c6_link);
    drop(c4_link);
    let _ = std::fs::remove_file(&state_file);
    info!("detached all M1 eBPF hooks cleanly");
    Ok(())
}
