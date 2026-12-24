//! Unix Domain Socket control plane with kernel `SO_PEERCRED` UID auth.
//!
//! Replaces the legacy `127.0.0.1:9090` TCP listener + `CloakListener`
//! `/proc/net/tcp` scanning hack: unauthorized local apps cannot even connect,
//! and browsers cannot launch loopback CSRF attacks.

use crate::config::KiteConfig;
use crate::pkg_map::PackageMap;
use crate::policy::PolicySnapshot;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use kite_proto::group::NodeGroup;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum CtlRequest {
    Status,
    SetForeground { uid: u32 },
    SetMode { mode: String },
    SelectNode { name: Option<String> },
    Reload { toml: String },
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

#[derive(Default)]
pub struct RuntimeStats {
    pub active_conns: AtomicU32,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

pub fn is_peer_authorized(peer_uid: u32, allowed_uids: &HashSet<u32>) -> bool {
    // Always allow root (0) and the daemon's own effective UID (for tests/CLI).
    let self_uid = unsafe { libc::geteuid() };
    peer_uid == 0 || peer_uid == self_uid || allowed_uids.contains(&peer_uid)
}

pub struct CtlState {
    pub policy: Arc<ArcSwap<PolicySnapshot>>,
    pub pkgs: Arc<PackageMap>,
    pub epoch: AtomicU32,
    pub tcp_port: u16,
    pub allowed_uids: HashSet<u32>,
    pub node_group: Option<Arc<NodeGroup>>,
    pub mode: Arc<AtomicU8>,
    pub stats: Arc<RuntimeStats>,
}

fn status_resp(state: &CtlState, epoch: u32) -> CtlResponse {
    let active_node = state.node_group.as_ref().and_then(|g| g.selected_name());
    let nodes = state.node_group.as_ref().map(|g| g.node_names());
    CtlResponse {
        ok: true,
        error: None,
        pid: Some(std::process::id()),
        epoch: Some(epoch),
        packages: Some(state.pkgs.len()),
        tcp_port: Some(state.tcp_port),
        active_node,
        nodes,
        mode: Some(mode_to_str(state.mode.load(Ordering::Relaxed)).to_string()),
        active_conns: Some(state.stats.active_conns.load(Ordering::Relaxed)),
        tx_bytes: Some(state.stats.tx_bytes.load(Ordering::Relaxed)),
        rx_bytes: Some(state.stats.rx_bytes.load(Ordering::Relaxed)),
    }
}

fn handle_request(state: &CtlState, req: CtlRequest) -> CtlResponse {
    match req {
        CtlRequest::Status => {
            let snap = state.policy.load();
            status_resp(state, snap.epoch)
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
            info!(mode = mode_to_str(m), "updated routing mode via UDS");
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::SelectNode { name } => {
            let Some(ref group) = state.node_group else {
                return CtlResponse::err("no node group configured");
            };
            if !group.set_pinned(name.clone()) {
                return CtlResponse::err("node not found");
            }
            info!(selected = ?name, "updated active node via UDS");
            status_resp(state, state.policy.load().epoch)
        }
        CtlRequest::Reload { toml } => match KiteConfig::parse(&toml) {
            Ok(cfg) => {
                let next_epoch = state.epoch.fetch_add(1, Ordering::AcqRel) + 1;
                let next_snap = Arc::new(PolicySnapshot::build(next_epoch, &cfg.policy));
                state.policy.store(next_snap);
                info!(epoch = next_epoch, "reloaded PolicySnapshot via UDS");
                status_resp(state, next_epoch)
            }
            Err(e) => CtlResponse::err(format!("{e:#}")),
        },
    }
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
    // Allow app UIDs to connect to the socket path; real authorization is
    // enforced per-connection by kernel `SO_PEERCRED`.
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));
    info!(path = %sock_path.display(), "UDS control server listening (SO_PEERCRED auth)");

    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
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
    }))
}

async fn serve_connection(stream: UnixStream, state: &CtlState) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        if line.len() > 256 * 1024 {
            let resp = CtlResponse::err("request too large");
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            writer.write_all(&out).await?;
            continue;
        }
        let resp = match serde_json::from_str::<CtlRequest>(&line) {
            Ok(req) => handle_request(state, req),
            Err(e) => CtlResponse::err(format!("invalid request: {e}")),
        };
        let mut out = serde_json::to_vec(&resp)?;
        out.push(b'\n');
        writer.write_all(&out).await?;
    }
    Ok(())
}

pub async fn send_command(sock_path: &Path, json_line: &str) -> Result<CtlResponse> {
    let stream = UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("connect UDS {}", sock_path.display()))?;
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
            pkgs: Arc::new(PackageMap::default()),
            epoch: AtomicU32::new(1),
            tcp_port: 12346,
            allowed_uids: HashSet::new(),
            node_group: None,
            mode: Arc::new(AtomicU8::new(MODE_RULE)),
            stats: Arc::new(RuntimeStats::default()),
        });
        let handle = spawn_uds_server(&sock, Arc::clone(&state)).await.unwrap();

        let status = send_command(&sock, r#"{"cmd":"status"}"#).await.unwrap();
        assert!(status.ok);
        assert_eq!(status.epoch, Some(1));
        assert_eq!(status.tcp_port, Some(12346));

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

        let no_group = send_command(&sock, r#"{"cmd":"select_node","name":"hk-1"}"#)
            .await
            .unwrap();
        assert!(!no_group.ok);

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
        let state = Arc::new(CtlState {
            policy: Arc::new(ArcSwap::from_pointee(PolicySnapshot::build(
                1,
                &PolicyConfig::default(),
            ))),
            pkgs: Arc::new(PackageMap::default()),
            epoch: AtomicU32::new(1),
            tcp_port: 12346,
            allowed_uids: HashSet::new(),
            node_group: Some(Arc::clone(&group)),
            mode: Arc::new(AtomicU8::new(MODE_RULE)),
            stats: Arc::new(RuntimeStats::default()),
        });
        let handle = spawn_uds_server(&sock, Arc::clone(&state)).await.unwrap();

        let status = send_command(&sock, r#"{"cmd":"status"}"#).await.unwrap();
        assert_eq!(status.active_node.as_deref(), Some(default_name.as_str()));
        assert_eq!(status.nodes, Some(vec![default_name.clone()]));

        let bad = send_command(&sock, r#"{"cmd":"select_node","name":"missing"}"#)
            .await
            .unwrap();
        assert!(!bad.ok);

        let ok = send_command(
            &sock,
            &format!(r#"{{"cmd":"select_node","name":"{default_name}"}}"#),
        )
        .await
        .unwrap();
        assert!(ok.ok);
        assert_eq!(ok.active_node.as_deref(), Some(default_name.as_str()));

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
