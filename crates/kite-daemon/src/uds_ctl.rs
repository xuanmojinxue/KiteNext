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
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum CtlRequest {
    Status,
    SetForeground { uid: u32 },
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
        }
    }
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
}

fn handle_request(state: &CtlState, req: CtlRequest) -> CtlResponse {
    match req {
        CtlRequest::Status => {
            let snap = state.policy.load();
            CtlResponse {
                ok: true,
                error: None,
                pid: Some(std::process::id()),
                epoch: Some(snap.epoch),
                packages: Some(state.pkgs.len()),
                tcp_port: Some(state.tcp_port),
            }
        }
        CtlRequest::SetForeground { uid } => {
            state.policy.load().set_foreground_uid(uid);
            CtlResponse {
                ok: true,
                error: None,
                pid: None,
                epoch: Some(state.policy.load().epoch),
                packages: None,
                tcp_port: None,
            }
        }
        CtlRequest::Reload { toml } => match KiteConfig::parse(&toml) {
            Ok(cfg) => {
                let next_epoch = state.epoch.fetch_add(1, Ordering::AcqRel) + 1;
                let next_snap = Arc::new(PolicySnapshot::build(next_epoch, &cfg.policy));
                state.policy.store(next_snap);
                info!(epoch = next_epoch, "reloaded PolicySnapshot via UDS");
                CtlResponse {
                    ok: true,
                    error: None,
                    pid: Some(std::process::id()),
                    epoch: Some(next_epoch),
                    packages: Some(state.pkgs.len()),
                    tcp_port: Some(state.tcp_port),
                }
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

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
