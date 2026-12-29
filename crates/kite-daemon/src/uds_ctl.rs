//! Unix Domain Socket control plane with kernel `SO_PEERCRED` UID auth.
//!
//! Supports both filesystem UDS paths and Linux abstract namespace sockets
//! (`@kitenext_ctl`), allowing authorized Android apps to query status, live
//! traffic stats, active connections, routing mode, node switching, and hot
//! policy/rule reloads in <0.5ms without spawning `su` or traversing `/data/adb`.

use crate::config::KiteConfig;
use crate::pkg_map::PackageMap;
use crate::policy::PolicySnapshot;
use crate::rules::DomainRules;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use kite_proto::group::NodeGroup;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

pub const ABSTRACT_CTL_NAME: &str = "kitenext_ctl";

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum CtlRequest {
    Status,
    Connections,
    SetForeground { uid: u32 },
    SetMode { mode: String },
    SelectNode { name: Option<String> },
    SetAppPin { pkg: String, node: Option<String> },
    SetLanProxy { enabled: bool },
    SetHotspot { enabled: bool },
    Reload { toml: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnRecord {
    pub pkg: String,
    pub domain: String,
    pub target: String,
    pub route: String,
    pub node: String,
    pub ts: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CtlResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packages: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_conns: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hotspot: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_pins: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections: Option<Vec<ConnRecord>>,
}

impl CtlResponse {
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            pid: None,
            epoch: None,
            packages: None,
            tcp_port: None,
            active_node: None,
            nodes: None,
            mode: None,
            active_conns: None,
            tx_bytes: None,
            rx_bytes: None,
            started_at: None,
            lan_proxy: None,
            hotspot: None,
            app_pins: None,
            connections: None,
        }
    }
}

pub const MODE_RULE: u8 = 0;
pub const MODE_GLOBAL: u8 = 1;
pub const MODE_DIRECT: u8 = 2;

pub fn mode_to_str(m: u8) -> &'static str {
    match m {
        MODE_GLOBAL => "global",
        MODE_DIRECT => "direct",
        _ => "rule",
    }
}

pub fn parse_mode(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "rule" => Some(MODE_RULE),
        "global" => Some(MODE_GLOBAL),
        "direct" => Some(MODE_DIRECT),
        _ => None,
    }
}

pub struct RuntimeStats {
    pub active_conns: AtomicU32,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub started_at: u64,
    recent: StdMutex<VecDeque<ConnRecord>>,
}

impl Default for RuntimeStats {
    fn default() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            active_conns: AtomicU32::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            started_at: now,
            recent: StdMutex::new(VecDeque::with_capacity(64)),
        }
    }
}

impl RuntimeStats {
    pub fn push_conn(&self, rec: ConnRecord) {
        if let Ok(mut q) = self.recent.lock() {
            if q.len() >= 50 {
                q.pop_back();
            }
            q.push_front(rec);
        }
    }

    pub fn snapshot_conns(&self) -> Vec<ConnRecord> {
        self.recent
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }
}

fn save_selected_node(path: &Path, name: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, format!("{name}\n")).is_ok() {
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::rename(&tmp, path);
    }
}

pub fn load_selected_node(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub fn is_peer_authorized(peer_uid: u32, allowed_uids: &HashSet<u32>) -> bool {
    let self_uid = unsafe { libc::geteuid() };
    peer_uid == 0 || peer_uid == self_uid || allowed_uids.contains(&peer_uid)
}

pub type UidPolicyMap = Arc<StdMutex<aya::maps::HashMap<aya::maps::MapData, u32, u32>>>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwitchEpoch {
    pub proxy_gen: u64,
    pub mode_gen: u64,
}

pub fn is_switch_triggered(
    initial: SwitchEpoch,
    current: SwitchEpoch,
    cancel_on_proxy: bool,
) -> bool {
    current.mode_gen != initial.mode_gen
        || (cancel_on_proxy && current.proxy_gen != initial.proxy_gen)
}

pub async fn wait_for_switch(
    rx: &mut tokio::sync::watch::Receiver<SwitchEpoch>,
    initial: SwitchEpoch,
    cancel_on_proxy: bool,
) {
    loop {
        if is_switch_triggered(initial, *rx.borrow_and_update(), cancel_on_proxy) {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub struct CtlState {
    pub policy: Arc<ArcSwap<PolicySnapshot>>,
    pub rules: Arc<ArcSwap<DomainRules>>,
    pub pkgs: Arc<ArcSwap<PackageMap>>,
    pub epoch: AtomicU32,
    pub tcp_port: u16,
    pub allowed_uids: HashSet<u32>,
    pub node_group: Option<Arc<NodeGroup>>,
    pub selected_node_path: std::path::PathBuf,
    pub mode: Arc<AtomicU8>,
    pub stats: Arc<RuntimeStats>,
    pub lan_enabled: Arc<AtomicBool>,
    pub hotspot_enabled: Arc<AtomicBool>,
    pub share_notify: Arc<tokio::sync::Notify>,
    pub switch_tx: Arc<tokio::sync::watch::Sender<SwitchEpoch>>,
    pub uid_policy_map: Option<UidPolicyMap>,
}

fn status_resp(state: &CtlState, epoch: u32) -> CtlResponse {
    let active_node = state.node_group.as_ref().and_then(|g| g.selected_name());
    let nodes = state.node_group.as_ref().map(|g| g.node_names());
    let app_pins = state.policy.load().app_pins_snapshot();
    CtlResponse {
        ok: true,
        error: None,
        pid: Some(std::process::id()),
        epoch: Some(epoch),
        packages: Some(state.pkgs.load().len()),
        tcp_port: Some(state.tcp_port),
        active_node,
        nodes,
        mode: Some(mode_to_str(state.mode.load(Ordering::Relaxed)).to_string()),
        active_conns: Some(state.stats.active_conns.load(Ordering::Relaxed)),
        tx_bytes: Some(state.stats.tx_bytes.load(Ordering::Relaxed)),
        rx_bytes: Some(state.stats.rx_bytes.load(Ordering::Relaxed)),
        started_at: Some(state.stats.started_at),
        lan_proxy: Some(state.lan_enabled.load(Ordering::Relaxed)),
        hotspot: Some(state.hotspot_enabled.load(Ordering::Relaxed)),
        app_pins: if app_pins.is_empty() { None } else { Some(app_pins) },
        connections: None,
    }
}

async fn handle_request(state: &CtlState, req: CtlRequest) -> CtlResponse {
    match req {
        CtlRequest::Status => {
            let snap = state.policy.load();
            status_resp(state, snap.epoch)
        }
        CtlRequest::Connections => {
            let mut resp = status_resp(state, state.policy.load().epoch);
            resp.connections = Some(state.stats.snapshot_conns());
            resp
        }
        CtlRequest::SetForeground { uid } => {
            state.policy.load().set_foreground_uid(uid);
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::SetMode { mode } => {
            let Some(m) = parse_mode(&mode) else {
                return CtlResponse::err("invalid mode (expected rule|global|direct)");
            };
            state.mode.store(m, Ordering::Relaxed);
            state.switch_tx.send_modify(|ep| {
                ep.mode_gen = ep.mode_gen.wrapping_add(1);
            });
            if let Some(ref group) = state.node_group {
                group.drain_all().await;
            }
            info!(mode = mode_to_str(m), "updated routing mode via UDS; interrupted active relays and drained sessions");
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::SelectNode { name } => {
            let Some(ref group) = state.node_group else {
                return CtlResponse::err("no node group configured");
            };
            let Some(target) = name.filter(|s| !s.trim().is_empty()) else {
                return CtlResponse::err("auto node selection is disabled; specify a node name");
            };
            if !group.set_pinned(Some(target.clone())) {
                return CtlResponse::err("node not found");
            }
            save_selected_node(&state.selected_node_path, &target);
            state.switch_tx.send_modify(|ep| {
                ep.proxy_gen = ep.proxy_gen.wrapping_add(1);
            });
            group.drain_all().await;
            info!(selected = %target, "locked active node via UDS (persisted); interrupted proxied relays and drained sessions");
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::SetAppPin { pkg, node } => {
            if let Some(ref target) = node
                && !target.is_empty()
                && state
                    .node_group
                    .as_ref()
                    .and_then(|g| g.find_by_name(target))
                    .is_none()
            {
                return CtlResponse::err("pinned node not found");
            }
            let next_epoch = state.epoch.fetch_add(1, Ordering::AcqRel) + 1;
            let next_snap = Arc::new(state.policy.load().with_app_pin(next_epoch, pkg.clone(), node.clone()));
            if let Some(ref map_mu) = state.uid_policy_map
                && let Ok(mut uid_map) = map_mu.lock()
            {
                let pkgs = state.pkgs.load();
                for uid in pkgs.uids_for_package(&pkg) {
                    match next_snap.kernel_uid_flag_for_uid(uid, &pkgs) {
                        Some(flag) => {
                            let _ = uid_map.insert(&uid, &flag, 0);
                        }
                        None => {
                            let _ = uid_map.remove(&uid);
                        }
                    }
                }
            }
            state.policy.store(next_snap);
            info!(%pkg, node = ?node, epoch = next_epoch, "updated per-app node pin via UDS");
            status_resp(state, next_epoch)
        }
        CtlRequest::SetLanProxy { enabled } => {
            state.lan_enabled.store(enabled, Ordering::Relaxed);
            state.share_notify.notify_waiters();
            info!(enabled, "toggled LAN mixed HTTP/SOCKS5 proxy via UDS");
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::SetHotspot { enabled } => {
            state.hotspot_enabled.store(enabled, Ordering::Relaxed);
            state.share_notify.notify_waiters();
            info!(enabled, "toggled Hotspot transparent REDIRECT listener via UDS");
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::Reload { toml } => match KiteConfig::parse(&toml) {
            Ok(cfg) => {
                let next_epoch = state.epoch.fetch_add(1, Ordering::AcqRel) + 1;
                let mut merged_policy = cfg.policy.clone();
                // Preserve runtime UDS-configured per-app pins across hot reloads.
                for (pkg, node) in state.policy.load().app_pins_snapshot() {
                    merged_policy.app_pins.entry(pkg).or_insert(node);
                }
                let next_snap = Arc::new(PolicySnapshot::build(next_epoch, &merged_policy));
                if let Some(ref map_mu) = state.uid_policy_map
                    && let Ok(mut uid_map) = map_mu.lock()
                {
                    let pkgs = state.pkgs.load();
                    for (uid, flag) in next_snap.kernel_uid_policy_entries(&pkgs) {
                        let _ = uid_map.insert(&uid, &flag, 0);
                    }
                }
                state.policy.store(next_snap);

                let mut direct_domains = cfg.policy.direct_domains.clone();
                if let Some(ref p) = cfg.policy.direct_domains_file {
                    direct_domains.extend(DomainRules::load_suffix_file(Path::new(p)));
                }
                let mut proxy_domains = cfg.policy.proxy_domains.clone();
                if let Some(ref p) = cfg.policy.proxy_domains_file {
                    proxy_domains.extend(DomainRules::load_suffix_file(Path::new(p)));
                }
                let next_rules = Arc::new(DomainRules::build(
                    &direct_domains,
                    &proxy_domains,
                    cfg.policy.direct_cn_defaults,
                ));
                state.rules.store(next_rules);

                info!(epoch = next_epoch, "reloaded PolicySnapshot + DomainRules via UDS");
                status_resp(state, next_epoch)
            }
            Err(e) => CtlResponse::err(format!("{e:#}")),
        },
    }
}

fn spawn_accept_loop(listener: UnixListener, state: Arc<CtlState>) -> tokio::task::JoinHandle<()> {
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let Ok(cred) = stream.peer_cred() else {
                            warn!("UDS rejected connection: cannot read SO_PEERCRED");
                            return;
                        };
                        if !is_peer_authorized(cred.uid(), &state.allowed_uids) {
                            debug!(uid = cred.uid(), "UDS rejected unauthorized peer");
                            return;
                        }
                        if let Err(e) = serve_connection(stream, &state).await {
                            debug!(error = %e, "UDS connection closed with error");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "UDS accept error");
                }
            }
        }
    })
}

pub async fn spawn_uds_server(sock_path: &Path, state: Arc<CtlState>) -> Result<tokio::task::JoinHandle<()>> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create UDS dir {}", parent.display()))?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }

    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("bind UDS {}", sock_path.display()))?;
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));
    info!(path = %sock_path.display(), "UDS control server listening (SO_PEERCRED auth)");
    Ok(spawn_accept_loop(listener, state))
}

#[cfg(target_os = "linux")]
pub async fn spawn_abstract_uds_server(
    abstract_name: &str,
    state: Arc<CtlState>,
) -> Result<tokio::task::JoinHandle<()>> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as StdUnixAddr, UnixListener as StdUnixListener};

    let addr = StdUnixAddr::from_abstract_name(abstract_name.as_bytes())
        .with_context(|| format!("abstract UDS name @{abstract_name}"))?;
    let std_listener = StdUnixListener::bind_addr(&addr)
        .with_context(|| format!("bind abstract UDS @{abstract_name}"))?;
    std_listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(std_listener)?;
    info!(name = %format!("@{abstract_name}"), "abstract UDS control server listening (SO_PEERCRED auth)");
    Ok(spawn_accept_loop(listener, state))
}

const MAX_CTL_LINE_BYTES: u64 = 256 * 1024;
const CTL_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

async fn serve_connection(stream: UnixStream, state: &CtlState) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    loop {
        let mut buf = Vec::new();
        let read_res = tokio::time::timeout(CTL_IO_TIMEOUT, async {
            let mut limited = (&mut reader).take(MAX_CTL_LINE_BYTES + 1);
            limited.read_until(b'\n', &mut buf).await
        })
        .await;
        let n = match read_res {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        };
        if (n as u64) > MAX_CTL_LINE_BYTES {
            let resp = CtlResponse::err("request too large");
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            let _ = tokio::time::timeout(CTL_IO_TIMEOUT, writer.write_all(&out)).await;
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<CtlRequest>(trimmed) {
            Ok(req) => handle_request(state, req).await,
            Err(e) => CtlResponse::err(format!("invalid request: {e}")),
        };
        let mut out = serde_json::to_vec(&resp)?;
        out.push(b'\n');
        tokio::time::timeout(CTL_IO_TIMEOUT, writer.write_all(&out)).await??;
    }
    Ok(())
}

pub async fn send_command(sock_path: &Path, json_line: &str) -> Result<CtlResponse> {
    let s = sock_path.to_string_lossy();
    let stream = if let Some(abs_name) = s.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr as StdUnixAddr, UnixStream as StdUnixStream};
            let addr = StdUnixAddr::from_abstract_name(abs_name.as_bytes())?;
            let std_stream = StdUnixStream::connect_addr(&addr)
                .with_context(|| format!("connect abstract UDS @{abs_name}"))?;
            std_stream.set_nonblocking(true)?;
            UnixStream::from_std(std_stream)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            anyhow::bail!("abstract UDS unsupported on this OS");
        }
    } else {
        UnixStream::connect(sock_path)
            .await
            .with_context(|| format!("connect UDS {}", sock_path.display()))?
    };
    let (reader, mut writer) = stream.into_split();
    writer.write_all(json_line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    let mut line = String::new();
    BufReader::new(reader).read_line(&mut line).await?;
    let resp: CtlResponse =
        serde_json::from_str(line.trim()).context("parse UDS response JSON")?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PolicyConfig;

    #[test]
    fn peer_auth_checks_root_self_and_allowlist() {
        let allowed = HashSet::from([10300u32]);
        assert!(is_peer_authorized(0, &allowed));
        assert!(is_peer_authorized(unsafe { libc::geteuid() }, &allowed));
        assert!(is_peer_authorized(10300, &allowed));
        assert!(!is_peer_authorized(10999, &allowed));
    }

    #[tokio::test]
    async fn uds_roundtrip_status_foreground_and_reload() {
        let dir = std::env::temp_dir().join(format!("kitenext-uds-test-{}", std::process::id()));
        let sock = dir.join("ctl.sock");
        let state = Arc::new(CtlState {
            policy: Arc::new(ArcSwap::from_pointee(PolicySnapshot::build(
                1,
                &PolicyConfig::default(),
            ))),
            rules: Arc::new(ArcSwap::from_pointee(DomainRules::default())),
            pkgs: Arc::new(ArcSwap::from_pointee(PackageMap::default())),
            epoch: AtomicU32::new(1),
            tcp_port: 12346,
            allowed_uids: HashSet::new(),
            node_group: None,
            selected_node_path: dir.join("selected_node.txt"),
            mode: Arc::new(AtomicU8::new(MODE_RULE)),
            stats: Arc::new(RuntimeStats::default()),
            lan_enabled: Arc::new(AtomicBool::new(false)),
            hotspot_enabled: Arc::new(AtomicBool::new(false)),
            share_notify: Arc::new(tokio::sync::Notify::new()),
            switch_tx: Arc::new(tokio::sync::watch::channel(SwitchEpoch::default()).0),
            uid_policy_map: None,
        });
        let handle = spawn_uds_server(&sock, Arc::clone(&state)).await.unwrap();

        let status = send_command(&sock, r#"{"cmd":"status"}"#).await.unwrap();
        assert!(status.ok);
        assert_eq!(status.epoch, Some(1));
        assert_eq!(status.tcp_port, Some(12346));

        state.stats.push_conn(ConnRecord {
            pkg: "org.telegram.messenger".into(),
            domain: "api.telegram.org".into(),
            target: "149.154.167.222:443".into(),
            route: "proxy".into(),
            node: "us-1".into(),
            ts: 1,
        });
        let conns = send_command(&sock, r#"{"cmd":"connections"}"#).await.unwrap();
        assert_eq!(conns.connections.unwrap().len(), 1);

        let fg = send_command(&sock, r#"{"cmd":"set_foreground","uid":10200}"#)
            .await
            .unwrap();
        assert!(fg.ok);

        let reload = send_command(
            &sock,
            r#"{"cmd":"reload","toml":"[policy]\nproxy_packages = [\"org.telegram.messenger\"]\n"}"#,
        )
        .await
        .unwrap();
        assert!(reload.ok);
        assert_eq!(reload.epoch, Some(2));
        assert_eq!(state.policy.load().epoch, 2);

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uds_select_node_pins_and_reports_active_node() {
        let dir = std::env::temp_dir().join(format!("kitenext-uds-node-{}", std::process::id()));
        let sock = dir.join("ctl.sock");
        let n1: Arc<dyn kite_proto::Outbound> = Arc::new(kite_proto::DirectOutbound::default());
        let default_name = n1.name().to_string();
        let group = Arc::new(NodeGroup::new("auto", vec![n1]));
        let (switch_tx, mut switch_rx) = tokio::sync::watch::channel(SwitchEpoch::default());
        let switch_tx = Arc::new(switch_tx);
        let state = Arc::new(CtlState {
            policy: Arc::new(ArcSwap::from_pointee(PolicySnapshot::build(
                1,
                &PolicyConfig::default(),
            ))),
            rules: Arc::new(ArcSwap::from_pointee(DomainRules::default())),
            pkgs: Arc::new(ArcSwap::from_pointee(PackageMap::default())),
            epoch: AtomicU32::new(1),
            tcp_port: 12346,
            allowed_uids: HashSet::new(),
            node_group: Some(Arc::clone(&group)),
            selected_node_path: dir.join("selected_node.txt"),
            mode: Arc::new(AtomicU8::new(MODE_RULE)),
            stats: Arc::new(RuntimeStats::default()),
            lan_enabled: Arc::new(AtomicBool::new(false)),
            hotspot_enabled: Arc::new(AtomicBool::new(false)),
            share_notify: Arc::new(tokio::sync::Notify::new()),
            switch_tx,
            uid_policy_map: None,
        });
        let handle = spawn_uds_server(&sock, Arc::clone(&state)).await.unwrap();

        let initial_epoch = *switch_rx.borrow_and_update();
        let status = send_command(&sock, r#"{"cmd":"status"}"#).await.unwrap();
        assert_eq!(status.active_node.as_deref(), Some(default_name.as_str()));
        assert_eq!(status.nodes, Some(vec![default_name.clone()]));

        let ok = send_command(
            &sock,
            &format!(r#"{{"cmd":"select_node","name":"{default_name}"}}"#),
        )
        .await
        .unwrap();
        assert!(ok.ok);
        assert_eq!(ok.active_node.as_deref(), Some(default_name.as_str()));
        let after_select = *switch_rx.borrow_and_update();
        assert_eq!(after_select.proxy_gen, initial_epoch.proxy_gen + 1);
        assert!(is_switch_triggered(initial_epoch, after_select, true));
        assert!(!is_switch_triggered(initial_epoch, after_select, false));

        let mode_ok = send_command(&sock, r#"{"cmd":"set_mode","mode":"global"}"#)
            .await
            .unwrap();
        assert!(mode_ok.ok);
        let after_mode = *switch_rx.borrow_and_update();
        assert_eq!(after_mode.mode_gen, after_select.mode_gen + 1);
        assert!(is_switch_triggered(after_select, after_mode, false));

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
