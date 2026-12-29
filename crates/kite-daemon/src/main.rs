mod config;
mod ebpf_loader;
mod lan_proxy;
mod net_watch;
mod pkg_map;
mod policy;
mod probe;
mod rules;
mod sniffer;
mod sub;
mod sub_sync;
mod tcp_tproxy;
mod uds_ctl;
mod udp_relay;
mod udp_tproxy;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "kite-next",
    version,
    about = "Kite v2 next-generation transparent proxy daemon (M1 Android probe & eBPF handover)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Probe kernel capabilities, Android netd legacy cgroup hooks, and TPROXY support.
    Probe {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Load M1 eBPF object, attach cgroup/sock_ops hooks, and run direct TCP handover relay.
    M1Test {
        /// Path to compiled `kite-ebpf` ELF object.
        #[arg(long)]
        bpf: PathBuf,
        /// cgroup2 root path (auto-detected if omitted).
        #[arg(long)]
        cgroup: Option<String>,
        /// Optional TOML config file path.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Loopback TCP proxy port (0 = ephemeral; overrides config when set).
        #[arg(long)]
        port: Option<u16>,
        /// Backend override (`auto`, `tproxy`, or `redirect`).
        #[arg(long)]
        mode: Option<String>,
        /// UIDs to bypass directly (repeatable, e.g. `--skip-uid 10218`).
        #[arg(long = "skip-uid")]
        skip_uids: Vec<u32>,
    },
    /// Detach M1 cgroup hooks (Fail-Safe recovery on Linux < 5.7 after kill -9).
    Detach {
        /// cgroup2 root path (auto-detected if omitted).
        #[arg(long)]
        cgroup: Option<String>,
        /// Optional TOML config path to resolve custom control.uds_path -> prog_ids.txt.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional explicit prog_ids.txt state file path.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Emergency override: allow detaching by exact KiteNext prog name+type when prog_ids.txt is missing.
        #[arg(long)]
        force_name_match: bool,
    },
    /// List Android UID -> full package name mappings from /data/system/packages.list.
    Packages {
        /// Optional substring filter.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Probe dual-stack UDP TPROXY bind (`IP_TRANSPARENT` + `RECVORIGDSTADDR`).
    UdpProbe {
        /// UDP port to bind for verification.
        #[arg(long, default_value_t = 12347)]
        port: u16,
    },
    /// Send a JSON command to the daemon's Unix Domain Socket control plane.
    Ctl {
        /// UDS socket path.
        #[arg(long, default_value = "/data/adb/kite-next/run/ctl.sock")]
        sock: PathBuf,
        /// Command JSON (default: status).
        #[arg(default_value = "{\"cmd\":\"status\"}")]
        cmd: String,
    },
    /// Concurrently probe all Hysteria2 nodes defined in a TOML config.
    ProbeNodes {
        /// TOML config file path.
        #[arg(long)]
        config: PathBuf,
        /// Probe target (`host:port`).
        #[arg(long, default_value = "www.google.com:443")]
        target: String,
        /// Per-node timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Fetch an HTTPS subscription (or read a local body via --from-file) and atomically update nodes in a TOML config.
    SyncSub {
        /// HTTPS subscription URL (optional if --from-file is supplied).
        #[arg(long)]
        url: Option<String>,
        /// Local file containing raw or base64 subscription content (e.g. downloaded via Android Java).
        #[arg(long)]
        from_file: Option<PathBuf>,
        /// Target TOML config file (preserves [listen]/[policy]/[control]).
        #[arg(long)]
        out: PathBuf,
    },
    /// Print build version and ABI sizes.
    Info,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Probe { json } => {
            let report = probe::run_probe();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("KiteNext M1 Kernel Probe");
                println!("  kernel:       {} ({}.{})", report.kernel_release, report.kernel_major, report.kernel_minor);
                println!("  android:      {}", report.is_android);
                println!("  euid:         {}", report.uid);
                println!("  cgroup2:      {}", report.cgroup2_path.as_deref().unwrap_or("<none>"));
                println!("  packages.list:{}", if report.packages_list_readable { " readable" } else { " unavailable" });
                println!("  tproxy v4/v6: {}/{}", report.tproxy_ipv4_ok, report.tproxy_ipv6_ok);
                println!("  origdst udp:  {}", report.udp_recv_orig_dst_ok);
                println!("  recommended:  {:?}", report.recommended_backend);
                for h in &report.cgroup_hooks {
                    println!(
                        "  hook {:<12} queryable={} count={} flags={:#x} legacy={} {}",
                        h.name,
                        h.queryable,
                        h.prog_count,
                        h.attach_flags,
                        h.is_legacy_single,
                        h.error.as_deref().unwrap_or("")
                    );
                }
                for w in &report.warnings {
                    println!("  warning: {w}");
                }
            }
        }
        Command::M1Test {
            bpf,
            cgroup,
            config,
            port,
            mode,
            skip_uids,
        } => {
            let mut cfg = match config {
                Some(path) => config::KiteConfig::load(&path)?,
                None => config::KiteConfig::default(),
            };
            cfg.policy.skip_uids.extend(skip_uids);
            let cg = cgroup
                .or(cfg.listen.cgroup.clone())
                .or_else(probe::find_cgroup2_root)
                .ok_or_else(|| anyhow::anyhow!("no cgroup2 root found"))?;
            let listen_port = port.unwrap_or(cfg.listen.tcp_port);
            let backend_mode = mode.or(cfg.listen.mode.clone());
            let enable_udp_tproxy = cfg.listen.udp_tproxy.unwrap_or(true);
            ebpf_loader::run_m1_test(
                &bpf,
                &cg,
                listen_port,
                cfg.listen.udp_port,
                enable_udp_tproxy,
                backend_mode.as_deref(),
                &cfg.policy,
                &cfg.control,
                &cfg.proxy,
            )
            .await?;
        }
        Command::Ctl { sock, cmd } => {
            let line = match cmd.as_str() {
                "status" => r#"{"cmd":"status"}"#,
                other => other,
            };
            let resp = uds_ctl::send_command(&sock, line).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Command::Detach {
            cgroup,
            config,
            state_file,
            force_name_match,
        } => {
            let cg = cgroup
                .or_else(probe::find_cgroup2_root)
                .ok_or_else(|| anyhow::anyhow!("no cgroup2 root found"))?;
            let derived = state_file.or_else(|| {
                config.and_then(|p| config::KiteConfig::load(&p).ok()).and_then(|c| {
                    std::path::Path::new(&c.control.uds_path)
                        .parent()
                        .map(|d| d.join("prog_ids.txt"))
                })
            });
            ebpf_loader::detach_m1_hooks(&cg, force_name_match, derived.as_deref())?;
            let mark_spec = format!(
                "{:#x}/{:#x}",
                kite_ebpf_abi::DEFAULT_TPROXY_MARK,
                kite_ebpf_abi::DEFAULT_TPROXY_MARK
            );
            tcp_tproxy::cleanup_rules(&mark_spec, true);
        }
        Command::Packages { filter } => {
            let map = pkg_map::PackageMap::load_default();
            let mut entries: Vec<_> = map
                .iter()
                .filter(|(_, pkg)| {
                    filter
                        .as_deref()
                        .is_none_or(|f| pkg.to_ascii_lowercase().contains(&f.to_ascii_lowercase()))
                })
                .collect();
            entries.sort_by_key(|(uid, _)| *uid);
            println!("loaded {} packages (showing {})", map.len(), entries.len());
            for (uid, pkg) in entries {
                println!("  {uid:<8} {pkg}");
            }
        }
        Command::UdpProbe { port } => {
            let v4 = udp_tproxy::bind_tproxy_udp(std::net::SocketAddr::from(([0, 0, 0, 0], port)));
            let v6 = udp_tproxy::bind_tproxy_udp(std::net::SocketAddr::from(([0u16; 8], port)));
            println!("UDP TPROXY v4 (:{port}): {}", if v4.is_ok() { "OK" } else { "FAILED" });
            if let Err(e) = &v4 {
                println!("  v4 error: {e:#}");
            }
            println!("UDP TPROXY v6 (:{port}): {}", if v6.is_ok() { "OK" } else { "FAILED" });
            if let Err(e) = &v6 {
                println!("  v6 error: {e:#}");
            }
            let _ = udp_tproxy::recv_tproxy;
        }
        Command::ProbeNodes {
            config,
            target,
            timeout,
        } => {
            let cfg = config::KiteConfig::load(&config)?;
            let mut nodes: Vec<std::sync::Arc<dyn kite_proto::Outbound>> = Vec::new();
            for (idx, h) in cfg
                .proxy
                .hysteria2
                .iter()
                .chain(cfg.proxy.hysteria2_nodes.iter())
                .enumerate()
            {
                let name = h.name.clone().unwrap_or_else(|| format!("hy2-{idx}"));
                let sni = h.sni.clone().unwrap_or_else(|| h.server.clone());
                nodes.push(std::sync::Arc::new(
                    kite_proto::hysteria2::Hysteria2Outbound::new(
                        name,
                        h.server.clone(),
                        h.port,
                        sni,
                        h.password.clone(),
                        h.obfs_password.clone(),
                        h.insecure,
                    ),
                ));
            }
            for (idx, v) in cfg.proxy.vless_reality_nodes.iter().enumerate() {
                let name = v.name.clone().unwrap_or_else(|| format!("reality-{idx}"));
                let Some(pbk) = kite_proto::reality::decode_public_key_b64url(&v.pbk) else {
                    continue;
                };
                let Some(sid) = kite_proto::reality::parse_short_id_hex(&v.sid) else {
                    continue;
                };
                let params = kite_proto::reality::RealityParams {
                    public_key: pbk,
                    short_id: sid,
                    server_name: v.sni.clone(),
                    flow: v.flow.clone(),
                    fingerprint: v.fp.clone(),
                };
                if let Ok(ob) = kite_proto::reality_tls::VlessRealityOutbound::new(
                    name,
                    v.server.clone(),
                    v.port,
                    &v.uuid,
                    params,
                ) {
                    nodes.push(std::sync::Arc::new(ob));
                }
            }
            let (host, port_s) = target
                .rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("target must be host:port"))?;
            let port: u16 = port_s.parse()?;
            let group = kite_proto::group::NodeGroup::new("probe", nodes);
            let results = group
                .probe_all(
                    kite_proto::TargetAddr::Domain(host.to_string(), port),
                    std::time::Duration::from_secs(timeout),
                )
                .await;
            for (name, rtt) in results {
                match rtt {
                    Some(d) => println!("  {name:<24} {}ms", d.as_millis()),
                    None => println!("  {name:<24} TIMEOUT/FAIL"),
                }
            }
        }
        Command::SyncSub { url, from_file, out } => {
            let count = if let Some(path) = from_file {
                let body = std::fs::read_to_string(&path)?;
                sub_sync::sync_subscription_body_to_file(&body, &out)?
            } else if let Some(u) = url {
                sub_sync::sync_subscription_to_file(&u, &out).await?
            } else {
                anyhow::bail!("either --url or --from-file is required");
            };
            println!("synced {count} node(s) into {}", out.display());
        }
        Command::Info => {
            println!("kite-next v{}", env!("CARGO_PKG_VERSION"));
            println!("  abi.KiteParams     = {}B", core::mem::size_of::<kite_ebpf_abi::KiteParams>());
            println!("  abi.SockMeta       = {}B", core::mem::size_of::<kite_ebpf_abi::SockMeta>());
            println!("  abi.TcpHandoverKey = {}B", core::mem::size_of::<kite_ebpf_abi::TcpHandoverKey>());
            println!("  abi.DirectEntry    = {}B", core::mem::size_of::<kite_ebpf_abi::DirectEntry>());
        }
    }
    Ok(())
}
