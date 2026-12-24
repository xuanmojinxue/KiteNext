//! Runtime capability & safety probe for Android / Linux kernels.
//!
//! Design principle: never assume eBPF or TPROXY capabilities. Probe the
//! live kernel, report Android `netd` legacy cgroup hook status explicitly,
//! and pick the safest backend tier (`cgroup+tproxy` -> `tproxy-only` ->
//! `tun-fallback`).

use serde::Serialize;
use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum BackendTier {
    /// Best path:本机 TCP 走 cgroup + `ORIG_DST_TCP`, UDP/LAN 走轻量 TPROXY.
    CgroupAndTproxy,
    /// Fallback when cgroup2 or `BPF_LINK` is unavailable / blocked.
    TproxyOnly,
    /// Last-resort compatibility backend when neither cgroup nor TPROXY works.
    TunFallback,
}

#[derive(Debug, Serialize)]
pub struct HookProbe {
    pub name: &'static str,
    pub attach_type: u32,
    pub queryable: bool,
    pub prog_count: usize,
    pub attach_flags: u32,
    pub is_legacy_single: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct KernelProbeReport {
    pub kernel_release: String,
    pub kernel_major: u32,
    pub kernel_minor: u32,
    pub is_android: bool,
    pub uid: u32,
    pub cgroup2_path: Option<String>,
    pub packages_list_readable: bool,
    pub tproxy_ipv4_ok: bool,
    pub tproxy_ipv6_ok: bool,
    pub udp_recv_orig_dst_ok: bool,
    pub cgroup_hooks: Vec<HookProbe>,
    pub recommended_backend: BackendTier,
    pub warnings: Vec<String>,
}

// Kernel `enum bpf_attach_type` values (stable UAPI).
const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
const BPF_CGROUP_SOCK_OPS: u32 = 3;
const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_CGROUP_INET6_CONNECT: u32 = 11;

const BPF_PROG_QUERY: libc::c_long = 16;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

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

pub fn parse_kernel_version(release: &str) -> (u32, u32) {
    let mut parts = release.split(['.', '-', '+']);
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor)
}

pub fn find_cgroup2_root() -> Option<String> {
    for candidate in ["/sys/fs/cgroup", "/dev/cg2_bpf", "/sys/fs/cgroup/unified"] {
        let path = Path::new(candidate);
        if path.join("cgroup.controllers").exists() || path.join("cgroup.procs").exists() {
            return Some(candidate.to_string());
        }
    }
    None
}

fn probe_tproxy_socket(v6: bool) -> (bool, bool) {
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return (false, false);
    }
    let one: libc::c_int = 1;
    let tproxy_level = if v6 { libc::SOL_IPV6 } else { libc::SOL_IP };
    let tproxy_opt = if v6 {
        libc::IPV6_TRANSPARENT
    } else {
        libc::IP_TRANSPARENT
    };
    let orig_opt = if v6 {
        libc::IPV6_RECVORIGDSTADDR
    } else {
        libc::IP_RECVORIGDSTADDR
    };

    let tproxy_ok = unsafe {
        libc::setsockopt(
            fd,
            tproxy_level,
            tproxy_opt,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } == 0;
    let orig_dst_ok = unsafe {
        libc::setsockopt(
            fd,
            tproxy_level,
            orig_opt,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } == 0;
    unsafe {
        libc::close(fd);
    }
    (tproxy_ok, orig_dst_ok)
}

fn query_cgroup_hook(cgroup_fd: u32, name: &'static str, attach_type: u32) -> HookProbe {
    let mut prog_ids = [0u32; 16];
    let mut attr: BpfAttrQuery = unsafe { std::mem::zeroed() };
    attr.target_fd = cgroup_fd;
    attr.attach_type = attach_type;
    attr.prog_cnt = prog_ids.len() as u32;
    attr.prog_ids = prog_ids.as_mut_ptr() as u64;

    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_QUERY,
            &mut attr as *mut BpfAttrQuery,
            std::mem::size_of::<BpfAttrQuery>(),
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return HookProbe {
            name,
            attach_type,
            queryable: false,
            prog_count: 0,
            attach_flags: 0,
            is_legacy_single: false,
            error: Some(err.to_string()),
        };
    }

    let count = attr.prog_cnt as usize;
    let flags = attr.attach_flags;
    HookProbe {
        name,
        attach_type,
        queryable: true,
        prog_count: count,
        attach_flags: flags,
        is_legacy_single: count > 0 && (flags & BPF_F_ALLOW_MULTI) == 0,
        error: None,
    }
}

pub fn run_probe() -> KernelProbeReport {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let (kernel_major, kernel_minor) = parse_kernel_version(&kernel_release);
    let is_android = Path::new("/system/build.prop").exists()
        || Path::new("/apex/com.android.conscrypt/cacerts").is_dir();
    let uid = unsafe { libc::geteuid() };
    let cgroup2_path = find_cgroup2_root();
    let packages_list_readable = fs::File::open("/data/system/packages.list").is_ok();

    let (tproxy_ipv4_ok, orig4_ok) = probe_tproxy_socket(false);
    let (tproxy_ipv6_ok, orig6_ok) = probe_tproxy_socket(true);
    let udp_recv_orig_dst_ok = orig4_ok && orig6_ok;

    let mut warnings = Vec::new();
    let mut cgroup_hooks = Vec::new();

    if let Some(ref cg_path) = cgroup2_path {
        match fs::File::open(cg_path) {
            Ok(cg_file) => {
                let fd = cg_file.as_raw_fd() as u32;
                for (name, attach_type) in [
                    ("sock_create", BPF_CGROUP_INET_SOCK_CREATE),
                    ("connect4", BPF_CGROUP_INET4_CONNECT),
                    ("connect6", BPF_CGROUP_INET6_CONNECT),
                    ("sock_ops", BPF_CGROUP_SOCK_OPS),
                ] {
                    let probe = query_cgroup_hook(fd, name, attach_type);
                    if probe.is_legacy_single {
                        warnings.push(format!(
                            "cgroup hook '{name}' has {} legacy program(s) (attach_flags=0); will need targeted BPF_F_ALLOW_MULTI upgrade",
                            probe.prog_count
                        ));
                    }
                    cgroup_hooks.push(probe);
                }
            }
            Err(e) => warnings.push(format!("failed to open cgroup2 '{cg_path}': {e}")),
        }
    } else {
        warnings.push("no cgroup2 mount found (/sys/fs/cgroup or /dev/cg2_bpf)".to_string());
    }

    if is_android && !packages_list_readable {
        warnings.push(
            "/data/system/packages.list not readable (expected without root); UID->package lookup unavailable"
                .to_string(),
        );
    }

    let cgroup_ready = !cgroup_hooks.is_empty() && cgroup_hooks.iter().all(|h| h.queryable);
    let tproxy_ready = tproxy_ipv4_ok && udp_recv_orig_dst_ok;

    let recommended_backend = if cgroup_ready && tproxy_ready {
        BackendTier::CgroupAndTproxy
    } else if tproxy_ready {
        warnings.push("falling back to tproxy-only backend (cgroup BPF unavailable)".to_string());
        BackendTier::TproxyOnly
    } else {
        warnings.push(
            "falling back to tun-fallback backend (neither cgroup BPF nor TPROXY ready)"
                .to_string(),
        );
        BackendTier::TunFallback
    };

    KernelProbeReport {
        kernel_release,
        kernel_major,
        kernel_minor,
        is_android,
        uid,
        cgroup2_path,
        packages_list_readable,
        tproxy_ipv4_ok,
        tproxy_ipv6_ok,
        udp_recv_orig_dst_ok,
        cgroup_hooks,
        recommended_backend,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_android_and_linux_kernel_versions() {
        assert_eq!(
            parse_kernel_version("6.6.30-android15-8-g123456"),
            (6, 6)
        );
        assert_eq!(parse_kernel_version("6.12.10-nixos"), (6, 12));
        assert_eq!(parse_kernel_version("5.10.136+"), (5, 10));
        assert_eq!(parse_kernel_version("invalid"), (0, 0));
    }

    #[test]
    fn probe_runs_cleanly_without_root() {
        let report = run_probe();
        assert!(!report.kernel_release.is_empty());
        assert_eq!(report.cgroup_hooks.len() == 0 || report.cgroup_hooks.len() == 4, true);
    }
}
