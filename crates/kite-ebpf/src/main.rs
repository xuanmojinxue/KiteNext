#![no_std]
#![no_main]

#[cfg(feature = "modern-pid-bypass")]
use aya_ebpf::helpers::bpf_get_current_pid_tgid;
use aya_ebpf::{
    bindings::{BPF_F_NO_PREALLOC, BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB},
    helpers::{bpf_get_current_uid_gid, bpf_get_socket_cookie, bpf_ktime_get_ns},
    macros::{cgroup_sock_addr, map, sock_ops},
    maps::{Array, HashMap, LpmTrie, LruHashMap, lpm_trie::Key as LpmKey},
    programs::{SockAddrContext, SockOpsContext},
};
use kite_ebpf_abi::{
    AF_INET_VALUE, AF_INET6_VALUE, DirectEntry, KiteParams, SockMeta, TcpHandoverKey, sock_flags,
    uid_policy,
};

const IPPROTO_TCP: u32 = 6;
const LOOPBACK_V4_NE: u32 = u32::from_ne_bytes([127, 0, 0, 1]);

#[map]
static PARAMS: Array<KiteParams> = Array::with_max_entries(1, 0);

#[map]
static UID_POLICY: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

#[map]
static DIRECT_V4: LpmTrie<[u8; 4], DirectEntry> =
    LpmTrie::with_max_entries(16384, BPF_F_NO_PREALLOC);

#[map]
static DIRECT_V6: LpmTrie<[u8; 16], DirectEntry> =
    LpmTrie::with_max_entries(16384, BPF_F_NO_PREALLOC);

/// Per-socket staging map keyed by `bpf_get_socket_cookie` (works across
/// Linux 5.4+ and 6.6+ without requiring BTF `SK_STORAGE`). Entries are moved
/// to `ORIG_DST_TCP` in `sock_ops(ACTIVE_ESTABLISHED)` and deleted immediately;
/// LRU bounds memory even if a connect fails before establishing.
#[map]
static SOCK_META: LruHashMap<u64, SockMeta> = LruHashMap::with_max_entries(8192, 0);

/// Loopback TCP handover map keyed by `(src_ip, src_port, proxy_port, family)`.
/// Written by `sock_ops` on `ACTIVE_ESTABLISHED` and deleted immediately by
/// `kite-daemon` after `accept()`.
#[map]
static ORIG_DST_TCP: LruHashMap<TcpHandoverKey, SockMeta> = LruHashMap::with_max_entries(8192, 0);

#[inline(always)]
fn params() -> Option<&'static KiteParams> {
    let p = PARAMS.get(0)?;
    if p.enabled == 0 || p.tcp_proxy_port == 0 {
        return None;
    }
    Some(p)
}

#[inline(always)]
fn is_direct_entry_valid(entry: &DirectEntry, policy_epoch: u32) -> bool {
    if entry.expires_ns == 0 {
        return true;
    }
    if entry.epoch != policy_epoch {
        return false;
    }
    unsafe { bpf_ktime_get_ns() < entry.expires_ns }
}

#[inline(always)]
fn should_bypass_v4(addr_bytes: [u8; 4], uid: u32, policy_epoch: u32) -> bool {
    // Unconditional kernel/loopback safety bypass.
    if addr_bytes[0] == 127 || (addr_bytes[0] == 0 && addr_bytes[1] == 0 && addr_bytes[2] == 0 && addr_bytes[3] == 0) {
        return true;
    }
    // Check UID policy BEFORE DirectMap so per-App overrides never leak.
    if let Some(&flags) = unsafe { UID_POLICY.get(&uid) } {
        if (flags & uid_policy::FORCE_DIRECT) != 0 {
            return true;
        }
        if (flags & (uid_policy::SKIP_DIRECT_MAP | uid_policy::FORCE_PROXY)) != 0 {
            return false;
        }
    }
    let key = LpmKey::new(32, addr_bytes);
    if let Some(entry) = DIRECT_V4.get(&key) {
        return is_direct_entry_valid(entry, policy_epoch);
    }
    false
}

#[inline(always)]
fn is_v4_mapped_v6(a: &[u8; 16]) -> bool {
    a[0] == 0
        && a[1] == 0
        && a[2] == 0
        && a[3] == 0
        && a[4] == 0
        && a[5] == 0
        && a[6] == 0
        && a[7] == 0
        && a[8] == 0
        && a[9] == 0
        && a[10] == 0xff
        && a[11] == 0xff
}

#[inline(always)]
fn is_loopback_or_unspec_v6(a: &[u8; 16]) -> bool {
    let mut all_zero = true;
    let mut i = 0;
    while i < 15 {
        if a[i] != 0 {
            all_zero = false;
            break;
        }
        i += 1;
    }
    all_zero && (a[15] == 0 || a[15] == 1)
}

#[inline(always)]
fn is_force_proxy(uid: u32) -> bool {
    if let Some(&flags) = unsafe { UID_POLICY.get(&uid) } {
        return (flags & (uid_policy::FORCE_PROXY | uid_policy::SKIP_DIRECT_MAP)) != 0;
    }
    false
}

/// Stage `SockMeta` for `sock_ops` handover. Returns `Some(verdict)` to return
/// immediately WITHOUT redirecting if staging failed (fail-closed for forced
/// proxy UIDs, fail-open for default flows).
#[inline(always)]
fn stage_sock_meta(sock_cookie: u64, meta: &SockMeta, uid: u32) -> Option<i32> {
    if sock_cookie == 0 || SOCK_META.insert(&sock_cookie, meta, 0).is_err() {
        return Some(if is_force_proxy(uid) { 0 } else { 1 });
    }
    None
}

#[cgroup_sock_addr(connect4)]
pub fn kite_connect4(ctx: SockAddrContext) -> i32 {
    let Some(p) = params() else {
        return 1;
    };
    let sa = unsafe { &mut *ctx.sock_addr };
    if sa.protocol != IPPROTO_TCP {
        return 1;
    }
    let uid = bpf_get_current_uid_gid() as u32;
    #[cfg(feature = "modern-pid-bypass")]
    {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if tgid == p.kite_pid {
            return 1;
        }
    }
    #[cfg(not(feature = "modern-pid-bypass"))]
    {
        if uid == 0 {
            return 1;
        }
    }
    let orig_ip_bytes = sa.user_ip4.to_ne_bytes();
    if should_bypass_v4(orig_ip_bytes, uid, p.policy_epoch) {
        return 1;
    }

    let orig_port = u16::from_be(sa.user_port as u16);
    let mut dst = [0u8; 16];
    dst[0..4].copy_from_slice(&orig_ip_bytes);

    let sock_cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut core::ffi::c_void) };
    let meta = SockMeta {
        orig_dst: dst,
        orig_port,
        family: AF_INET_VALUE,
        uid,
        sock_cookie,
        flags: sock_flags::FROM_CONNECT,
        _pad: 0,
    };

    if let Some(verdict) = stage_sock_meta(sock_cookie, &meta, uid) {
        return verdict;
    }

    sa.user_ip4 = LOOPBACK_V4_NE;
    sa.user_port = p.tcp_proxy_port.to_be() as u32;
    1
}

#[cgroup_sock_addr(connect6)]
pub fn kite_connect6(ctx: SockAddrContext) -> i32 {
    let Some(p) = params() else {
        return 1;
    };
    let sa = unsafe { &mut *ctx.sock_addr };
    if sa.protocol != IPPROTO_TCP {
        return 1;
    }
    let uid = bpf_get_current_uid_gid() as u32;
    #[cfg(feature = "modern-pid-bypass")]
    {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if tgid == p.kite_pid {
            return 1;
        }
    }
    #[cfg(not(feature = "modern-pid-bypass"))]
    {
        if uid == 0 {
            return 1;
        }
    }
    let orig_ip6: [u8; 16] = unsafe {
        core::mem::transmute::<[u32; 4], [u8; 16]>(sa.user_ip6)
    };
    let v4_mapped = is_v4_mapped_v6(&orig_ip6);

    if v4_mapped {
        let v4 = [orig_ip6[12], orig_ip6[13], orig_ip6[14], orig_ip6[15]];
        if should_bypass_v4(v4, uid, p.policy_epoch) {
            return 1;
        }
    } else {
        if is_loopback_or_unspec_v6(&orig_ip6) {
            return 1;
        }
        if let Some(&flags) = unsafe { UID_POLICY.get(&uid) } {
            if (flags & uid_policy::FORCE_DIRECT) != 0 {
                return 1;
            }
            if (flags & (uid_policy::SKIP_DIRECT_MAP | uid_policy::FORCE_PROXY)) == 0 {
                let key = LpmKey::new(128, orig_ip6);
                if let Some(entry) = DIRECT_V6.get(&key) {
                    if is_direct_entry_valid(entry, p.policy_epoch) {
                        return 1;
                    }
                }
            }
        } else {
            let key = LpmKey::new(128, orig_ip6);
            if let Some(entry) = DIRECT_V6.get(&key) {
                if is_direct_entry_valid(entry, p.policy_epoch) {
                    return 1;
                }
            }
        }
    }

    let orig_port = u16::from_be(sa.user_port as u16);
    let sock_cookie = unsafe { bpf_get_socket_cookie(ctx.sock_addr as *mut core::ffi::c_void) };
    let meta = SockMeta {
        orig_dst: orig_ip6,
        orig_port,
        family: AF_INET6_VALUE,
        uid,
        sock_cookie,
        flags: sock_flags::FROM_CONNECT | if v4_mapped { sock_flags::V4_MAPPED } else { 0 },
        _pad: 0,
    };

    if let Some(verdict) = stage_sock_meta(sock_cookie, &meta, uid) {
        return verdict;
    }

    if v4_mapped {
        sa.user_ip6[0] = 0;
        sa.user_ip6[1] = 0;
        sa.user_ip6[2] = 0xffff_u32.to_be();
        sa.user_ip6[3] = LOOPBACK_V4_NE;
    } else {
        sa.user_ip6[0] = 0;
        sa.user_ip6[1] = 0;
        sa.user_ip6[2] = 0;
        sa.user_ip6[3] = 1_u32.to_be();
    }
    sa.user_port = p.tcp_proxy_port.to_be() as u32;
    1
}

#[sock_ops]
pub fn kite_sock_ops(ctx: SockOpsContext) -> u32 {
    if ctx.op() != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB {
        return 1;
    }
    let Some(p) = params() else {
        return 1;
    };
    let rp = ctx.remote_port();
    let remote_port = u16::from_be(rp as u16);
    let remote_port_hi = u16::from_be((rp >> 16) as u16);
    if remote_port != p.tcp_proxy_port && remote_port_hi != p.tcp_proxy_port {
        return 1;
    }
    let sock_cookie = unsafe { bpf_get_socket_cookie(ctx.ops as *mut core::ffi::c_void) };
    if sock_cookie == 0 {
        return 1;
    }
    let Some(meta) = (unsafe { SOCK_META.get(&sock_cookie) }) else {
        return 1;
    };
    let meta_val = *meta;

    let family = ctx.family() as u16;
    if family == AF_INET_VALUE {
        let mut src_ip = [0u8; 16];
        let ip4 = unsafe { core::ptr::read_volatile(&(*ctx.ops).local_ip4) };
        src_ip[0..4].copy_from_slice(&ip4.to_ne_bytes());
        let key = TcpHandoverKey {
            src_ip,
            src_port: ctx.local_port() as u16,
            proxy_port: p.tcp_proxy_port,
            family,
            _pad: 0,
        };
        if ORIG_DST_TCP.insert(&key, &meta_val, 0).is_ok() {
            let _ = SOCK_META.remove(&sock_cookie);
        }
    } else if family == AF_INET6_VALUE {
        let mut src_ip = [0u8; 16];
        let w0 = unsafe { core::ptr::read_volatile(&(*ctx.ops).local_ip6[0]) };
        let w1 = unsafe { core::ptr::read_volatile(&(*ctx.ops).local_ip6[1]) };
        let w2 = unsafe { core::ptr::read_volatile(&(*ctx.ops).local_ip6[2]) };
        let w3 = unsafe { core::ptr::read_volatile(&(*ctx.ops).local_ip6[3]) };
        src_ip[0..4].copy_from_slice(&w0.to_ne_bytes());
        src_ip[4..8].copy_from_slice(&w1.to_ne_bytes());
        src_ip[8..12].copy_from_slice(&w2.to_ne_bytes());
        src_ip[12..16].copy_from_slice(&w3.to_ne_bytes());
        // Normalize ::ffff:a.b.c.d to AF_INET key so v4_listener accept() matches.
        let key = if is_v4_mapped_v6(&src_ip) {
            let mut v4_src = [0u8; 16];
            v4_src[0..4].copy_from_slice(&src_ip[12..16]);
            TcpHandoverKey {
                src_ip: v4_src,
                src_port: ctx.local_port() as u16,
                proxy_port: p.tcp_proxy_port,
                family: AF_INET_VALUE,
                _pad: 0,
            }
        } else {
            TcpHandoverKey {
                src_ip,
                src_port: ctx.local_port() as u16,
                proxy_port: p.tcp_proxy_port,
                family,
                _pad: 0,
            }
        };
        if ORIG_DST_TCP.insert(&key, &meta_val, 0).is_ok() {
            let _ = SOCK_META.remove(&sock_cookie);
        }
    }
    1
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
