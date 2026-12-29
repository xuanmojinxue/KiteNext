//! True-transparent TCP `TPROXY` backend (`IP_TRANSPARENT` + `fwmark` policy
//! routing + `mangle PREROUTING -j TPROXY`).
//!
//! Unlike `cgroup/connect4` destination rewriting to `127.0.0.1:12346`, the
//! App socket keeps its real destination IP and port, so `getpeername()` and
//! `Socket.getRemoteSocketAddress()` never reveal a local loopback proxy.

use anyhow::{Context, Result};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use tokio::net::TcpListener;
use tracing::{info, warn};

const CHAIN_NAME: &str = "KITENEXT_TPROXY";
const OUT_CHAIN_NAME: &str = "KITENEXT_OUTPUT";
const IN_CHAIN_NAME: &str = "KITENEXT_INPUT";
const RULE_PRIORITY: &str = "9000";
const ROUTE_TABLE: &str = "100";

/// Bind a non-blocking TCP listener with `IP_TRANSPARENT` (or `IPV6_TRANSPARENT`)
/// and `SO_REUSEADDR`.
pub fn bind_transparent_tcp(addr: SocketAddr) -> Result<TcpListener> {
    let is_v6 = addr.is_ipv6();
    let family = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };
    let raw = unsafe {
        libc::socket(
            family,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("socket(SOCK_STREAM)");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let one: libc::c_int = 1;

    let set_opt = |level: libc::c_int, opt: libc::c_int, name: &str| -> Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                opt,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("setsockopt({name})"));
        }
        Ok(())
    };

    set_opt(libc::SOL_SOCKET, libc::SO_REUSEADDR, "SO_REUSEADDR")?;
    if is_v6 {
        set_opt(libc::SOL_IPV6, libc::IPV6_V6ONLY, "IPV6_V6ONLY")?;
        set_opt(libc::SOL_IPV6, libc::IPV6_TRANSPARENT, "IPV6_TRANSPARENT")?;
    } else {
        set_opt(libc::SOL_IP, libc::IP_TRANSPARENT, "IP_TRANSPARENT")?;
    }

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("bind({addr})"));
    }

    let lrc = unsafe { libc::listen(fd.as_raw_fd(), 1024) };
    if lrc != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("listen({addr})"));
    }

    let std_listener: std::net::TcpListener = fd.into();
    TcpListener::from_std(std_listener).with_context(|| format!("tokio TcpListener::from_std({addr})"))
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawn {bin} {}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "{bin} {} failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

fn run_cmd_best_effort(bin: &str, args: &[&str]) {
    let _ = Command::new(bin).args(args).output();
}

/// RAII guard that removes all `KITENEXT_TPROXY` policy routes and iptables
/// rules on clean shutdown.
pub struct TproxyRouteGuard {
    mark_spec: String,
    pending_spec: String,
    v6_enabled: bool,
    cleaned: bool,
}

impl TproxyRouteGuard {
    pub fn install(
        tcp_port: u16,
        udp_port: u16,
        bypass_mark: u32,
        tproxy_mark: u32,
        pending_mark: u32,
        enable_v6: bool,
    ) -> Result<Self> {
        let bypass_spec = format!("{bypass_mark:#x}/{bypass_mark:#x}");
        let mark_spec = format!("{tproxy_mark:#x}/{tproxy_mark:#x}");
        let pending_spec = format!("{pending_mark:#x}/{pending_mark:#x}");
        let both = tproxy_mark | pending_mark;
        let match_spec = format!("{both:#x}/{both:#x}");
        let clear_spec = format!("0x0/{both:#x}");
        let tcp_port_s = tcp_port.to_string();
        let udp_port_s = udp_port.to_string();

        // Start from a clean slate so restarts after crash are idempotent.
        cleanup_rules(&mark_spec, true);

        let guard = Self {
            mark_spec: mark_spec.clone(),
            pending_spec: pending_spec.clone(),
            v6_enabled: enable_v6,
            cleaned: false,
        };

        // IPv4 policy route + mangle OUTPUT promote + PREROUTING TPROXY rule.
        run_cmd("ip", &["route", "replace", "local", "default", "dev", "lo", "table", ROUTE_TABLE])?;
        run_cmd(
            "ip",
            &[
                "rule",
                "add",
                "priority",
                RULE_PRIORITY,
                "fwmark",
                &mark_spec,
                "lookup",
                ROUTE_TABLE,
            ],
        )?;
        run_cmd("iptables", &["-w", "2", "-t", "mangle", "-N", OUT_CHAIN_NAME])?;
        // Always exempt KiteNext's own outbound sockets (direct/proxy/DNS/replies).
        run_cmd(
            "iptables",
            &[
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                OUT_CHAIN_NAME,
                "-m",
                "mark",
                "--mark",
                &bypass_spec,
                "-j",
                "RETURN",
            ],
        )?;
        run_cmd(
            "iptables",
            &[
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                OUT_CHAIN_NAME,
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &pending_spec,
                "-j",
                "MARK",
                "--set-xmark",
                &mark_spec,
            ],
        )?;
        if udp_port > 0 {
            run_cmd(
                "iptables",
                &[
                    "-w",
                    "2",
                    "-t",
                    "mangle",
                    "-A",
                    OUT_CHAIN_NAME,
                    "-p",
                    "udp",
                    "-m",
                    "mark",
                    "--mark",
                    &pending_spec,
                    "-j",
                    "MARK",
                    "--set-xmark",
                    &mark_spec,
                ],
            )?;
            // Capture system DNS (sent by netd uid=0) for split-DNS routing.
            run_cmd(
                "iptables",
                &[
                    "-w",
                    "2",
                    "-t",
                    "mangle",
                    "-A",
                    OUT_CHAIN_NAME,
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "!",
                    "-d",
                    "127.0.0.0/8",
                    "-j",
                    "MARK",
                    "--set-xmark",
                    &match_spec,
                ],
            )?;
        }
        run_cmd(
            "iptables",
            &["-w", "2", "-t", "mangle", "-I", "OUTPUT", "1", "-j", OUT_CHAIN_NAME],
        )?;
        run_cmd("iptables", &["-w", "2", "-t", "mangle", "-N", CHAIN_NAME])?;
        run_cmd(
            "iptables",
            &[
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                CHAIN_NAME,
                "-i",
                "lo",
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &match_spec,
                "-j",
                "TPROXY",
                "--on-ip",
                "127.0.0.1",
                "--on-port",
                &tcp_port_s,
                "--tproxy-mark",
                &clear_spec,
            ],
        )?;
        if udp_port > 0 {
            run_cmd(
                "iptables",
                &[
                    "-w",
                    "2",
                    "-t",
                    "mangle",
                    "-A",
                    CHAIN_NAME,
                    "-i",
                    "lo",
                    "-p",
                    "udp",
                    "-m",
                    "mark",
                    "--mark",
                    &match_spec,
                    "-j",
                    "TPROXY",
                    "--on-ip",
                    "127.0.0.1",
                    "--on-port",
                    &udp_port_s,
                    "--tproxy-mark",
                    &clear_spec,
                ],
            )?;
        }
        run_cmd(
            "iptables",
            &["-w", "2", "-t", "mangle", "-I", "PREROUTING", "1", "-i", "lo", "-j", CHAIN_NAME],
        )?;

        // Hide the local TPROXY listener ports from active loopback port scans.
        // Real TPROXY-delivered packets keep their original remote dst IP (never
        // 127.0.0.1), so rejecting `-d 127.0.0.1 --dport <port>` returns immediate
        // ECONNREFUSED to any scanner while leaving proxied traffic untouched.
        run_cmd("iptables", &["-w", "2", "-N", IN_CHAIN_NAME])?;
        run_cmd(
            "iptables",
            &[
                "-w",
                "2",
                "-A",
                IN_CHAIN_NAME,
                "-i",
                "lo",
                "-d",
                "127.0.0.1",
                "-p",
                "tcp",
                "--dport",
                &tcp_port_s,
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ],
        )?;
        if udp_port > 0 {
            run_cmd(
                "iptables",
                &[
                    "-w",
                    "2",
                    "-A",
                    IN_CHAIN_NAME,
                    "-i",
                    "lo",
                    "-d",
                    "127.0.0.1",
                    "-p",
                    "udp",
                    "--dport",
                    &udp_port_s,
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp-port-unreachable",
                ],
            )?;
        }
        run_cmd("iptables", &["-w", "2", "-I", "INPUT", "1", "-j", IN_CHAIN_NAME])?;

        if enable_v6 {
            if let Err(e) = install_v6(
                &bypass_spec,
                &mark_spec,
                &pending_spec,
                &match_spec,
                &clear_spec,
                &tcp_port_s,
                (udp_port > 0).then_some(udp_port_s.as_str()),
            ) {
                warn!(error = %e, "IPv6 TPROXY rules failed; continuing with IPv4 only");
                cleanup_v6(&mark_spec);
            }
        }

        info!(
            tcp_port,
            udp_port,
            mark = %mark_spec,
            pending = %guard.pending_spec,
            v6 = enable_v6,
            "installed true-transparent TCP+UDP/DNS TPROXY routing and mangle rules"
        );
        Ok(guard)
    }

    pub fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        cleanup_rules(&self.mark_spec, self.v6_enabled);
        info!("removed true-transparent TCP TPROXY routing and mangle rules");
    }
}

impl Drop for TproxyRouteGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn install_v6(
    bypass_spec: &str,
    mark_spec: &str,
    pending_spec: &str,
    match_spec: &str,
    clear_spec: &str,
    tcp_port_s: &str,
    udp_port_s: Option<&str>,
) -> Result<()> {
    run_cmd(
        "ip",
        &["-6", "route", "replace", "local", "default", "dev", "lo", "table", ROUTE_TABLE],
    )?;
    run_cmd(
        "ip",
        &[
            "-6",
            "rule",
            "add",
            "priority",
            RULE_PRIORITY,
            "fwmark",
            mark_spec,
            "lookup",
            ROUTE_TABLE,
        ],
    )?;
    run_cmd("ip6tables", &["-w", "2", "-t", "mangle", "-N", OUT_CHAIN_NAME])?;
    run_cmd(
        "ip6tables",
        &[
            "-w",
            "2",
            "-t",
            "mangle",
            "-A",
            OUT_CHAIN_NAME,
            "-m",
            "mark",
            "--mark",
            bypass_spec,
            "-j",
            "RETURN",
        ],
    )?;
    run_cmd(
        "ip6tables",
        &[
            "-w",
            "2",
            "-t",
            "mangle",
            "-A",
            OUT_CHAIN_NAME,
            "-p",
            "tcp",
            "-m",
            "mark",
            "--mark",
            pending_spec,
            "-j",
            "MARK",
            "--set-xmark",
            mark_spec,
        ],
    )?;
    if udp_port_s.is_some() {
        run_cmd(
            "ip6tables",
            &[
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                OUT_CHAIN_NAME,
                "-p",
                "udp",
                "-m",
                "mark",
                "--mark",
                pending_spec,
                "-j",
                "MARK",
                "--set-xmark",
                mark_spec,
            ],
        )?;
        run_cmd(
            "ip6tables",
            &[
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                OUT_CHAIN_NAME,
                "-p",
                "udp",
                "--dport",
                "53",
                "!",
                "-d",
                "::1",
                "-j",
                "MARK",
                "--set-xmark",
                match_spec,
            ],
        )?;
    }
    run_cmd(
        "ip6tables",
        &["-w", "2", "-t", "mangle", "-I", "OUTPUT", "1", "-j", OUT_CHAIN_NAME],
    )?;
    run_cmd("ip6tables", &["-w", "2", "-t", "mangle", "-N", CHAIN_NAME])?;
    run_cmd(
        "ip6tables",
        &[
            "-w",
            "2",
            "-t",
            "mangle",
            "-A",
            CHAIN_NAME,
            "-i",
            "lo",
            "-p",
            "tcp",
            "-m",
            "mark",
            "--mark",
            match_spec,
            "-j",
            "TPROXY",
            "--on-ip",
            "::1",
            "--on-port",
            tcp_port_s,
            "--tproxy-mark",
            clear_spec,
        ],
    )?;
    if let Some(up) = udp_port_s {
        run_cmd(
            "ip6tables",
            &[
                "-w",
                "2",
                "-t",
                "mangle",
                "-A",
                CHAIN_NAME,
                "-i",
                "lo",
                "-p",
                "udp",
                "-m",
                "mark",
                "--mark",
                match_spec,
                "-j",
                "TPROXY",
                "--on-ip",
                "::1",
                "--on-port",
                up,
                "--tproxy-mark",
                clear_spec,
            ],
        )?;
    }
    run_cmd(
        "ip6tables",
        &["-w", "2", "-t", "mangle", "-I", "PREROUTING", "1", "-i", "lo", "-j", CHAIN_NAME],
    )?;
    run_cmd("ip6tables", &["-w", "2", "-N", IN_CHAIN_NAME])?;
    run_cmd(
        "ip6tables",
        &[
            "-w",
            "2",
            "-A",
            IN_CHAIN_NAME,
            "-i",
            "lo",
            "-d",
            "::1",
            "-p",
            "tcp",
            "--dport",
            tcp_port_s,
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        ],
    )?;
    if let Some(up) = udp_port_s {
        run_cmd(
            "ip6tables",
            &[
                "-w",
                "2",
                "-A",
                IN_CHAIN_NAME,
                "-i",
                "lo",
                "-d",
                "::1",
                "-p",
                "udp",
                "--dport",
                up,
                "-j",
                "REJECT",
                "--reject-with",
                "icmp6-port-unreachable",
            ],
        )?;
    }
    run_cmd("ip6tables", &["-w", "2", "-I", "INPUT", "1", "-j", IN_CHAIN_NAME])?;
    Ok(())
}

fn cleanup_v6(mark_spec: &str) {
    for _ in 0..4 {
        if Command::new("ip6tables")
            .args(["-w", "2", "-D", "INPUT", "-j", IN_CHAIN_NAME])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("ip6tables", &["-w", "2", "-F", IN_CHAIN_NAME]);
    run_cmd_best_effort("ip6tables", &["-w", "2", "-X", IN_CHAIN_NAME]);
    for _ in 0..4 {
        if Command::new("ip6tables")
            .args(["-w", "2", "-t", "mangle", "-D", "OUTPUT", "-j", OUT_CHAIN_NAME])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("ip6tables", &["-w", "2", "-t", "mangle", "-F", OUT_CHAIN_NAME]);
    run_cmd_best_effort("ip6tables", &["-w", "2", "-t", "mangle", "-X", OUT_CHAIN_NAME]);
    for _ in 0..4 {
        if Command::new("ip6tables")
            .args(["-w", "2", "-t", "mangle", "-D", "PREROUTING", "-i", "lo", "-j", CHAIN_NAME])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("ip6tables", &["-w", "2", "-t", "mangle", "-F", CHAIN_NAME]);
    run_cmd_best_effort("ip6tables", &["-w", "2", "-t", "mangle", "-X", CHAIN_NAME]);
    for _ in 0..4 {
        if Command::new("ip")
            .args(["-6", "rule", "del", "priority", RULE_PRIORITY, "fwmark", mark_spec, "lookup", ROUTE_TABLE])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("ip", &["-6", "route", "flush", "table", ROUTE_TABLE]);
}

pub fn cleanup_rules(mark_spec: &str, include_v6: bool) {
    for _ in 0..4 {
        if Command::new("iptables")
            .args(["-w", "2", "-D", "INPUT", "-j", IN_CHAIN_NAME])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("iptables", &["-w", "2", "-F", IN_CHAIN_NAME]);
    run_cmd_best_effort("iptables", &["-w", "2", "-X", IN_CHAIN_NAME]);
    for _ in 0..4 {
        if Command::new("iptables")
            .args(["-w", "2", "-t", "mangle", "-D", "OUTPUT", "-j", OUT_CHAIN_NAME])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("iptables", &["-w", "2", "-t", "mangle", "-F", OUT_CHAIN_NAME]);
    run_cmd_best_effort("iptables", &["-w", "2", "-t", "mangle", "-X", OUT_CHAIN_NAME]);
    for _ in 0..4 {
        if Command::new("iptables")
            .args(["-w", "2", "-t", "mangle", "-D", "PREROUTING", "-i", "lo", "-j", CHAIN_NAME])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("iptables", &["-w", "2", "-t", "mangle", "-F", CHAIN_NAME]);
    run_cmd_best_effort("iptables", &["-w", "2", "-t", "mangle", "-X", CHAIN_NAME]);
    for _ in 0..4 {
        if Command::new("ip")
            .args(["rule", "del", "priority", RULE_PRIORITY, "fwmark", mark_spec, "lookup", ROUTE_TABLE])
            .output()
            .is_ok_and(|o| !o.status.success())
        {
            break;
        }
    }
    run_cmd_best_effort("ip", &["route", "flush", "table", ROUTE_TABLE]);
    if include_v6 {
        cleanup_v6(mark_spec);
    }
}

/// Bind dual-stack transparent listeners on loopback (`127.0.0.1` and `[::1]`).
pub fn bind_dual_stack_tproxy(port: u16) -> Result<(TcpListener, Option<TcpListener>, u16)> {
    let v4 = bind_transparent_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))?;
    let actual_port = v4.local_addr()?.port();
    let v6 = bind_transparent_tcp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), actual_port))
        .ok();
    Ok((v4, v6, actual_port))
}
