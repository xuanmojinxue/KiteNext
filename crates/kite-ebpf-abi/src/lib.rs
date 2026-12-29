//! Shared ABI between `kite-ebpf` (kernel space, `no_std`) and `kite-daemon`
//! (user space).
//!
//! Design invariant:
//! - Every struct is `#[repr(C)]` with explicit padding and no implicit holes,
//!   so kernel and user space agree on exact byte layouts across `aarch64` and
//!   `x86_64`.
//! - `SK_STORAGE` is strictly per-socket (owned by the App socket). TCP handoff
//!   to the userspace proxy MUST go through `TcpHandoverKey` inside the
//!   `ORIG_DST_TCP` LRU map written by `sock_ops(ACTIVE_ESTABLISHED)` and
//!   deleted immediately upon `accept()`.

#![no_std]

pub const AF_INET_VALUE: u16 = 2;
pub const AF_INET6_VALUE: u16 = 10;

/// Default routing mark applied to KiteNext's own outbound sockets so eBPF
/// skips re-intercepting them (paired with `tgid == kite_pid` bypass).
pub const DEFAULT_BYPASS_MARK: u32 = 0x1000_0000;

/// Default routing mark applied in `tproxy-mark` mode by `mangle OUTPUT`
/// (after `tcp_v4_connect` selects the real source IP) to reroute App TCP
/// packets via `ip rule fwmark` -> `lo` -> `mangle PREROUTING -j TPROXY`
/// WITHOUT rewriting `user_ip4`/`user_port`.
/// Sits in bit 29, clear of Android netd low 20 bits and `bw_mangle` (`0x100000`).
pub const DEFAULT_TPROXY_MARK: u32 = 0x2000_0000;

/// Pending mark set during `cgroup/connect4` / `connect6` in `tproxy-mark`
/// mode so the kernel still picks the real egress interface source IP first;
/// `mangle OUTPUT` then ORs in [`DEFAULT_TPROXY_MARK`] to trigger reroute.
pub const DEFAULT_PENDING_TPROXY_MARK: u32 = 0x4000_0000;

/// `KiteParams.flags` bitflags.
pub mod param_flags {
    /// Use mark-only transparent TPROXY mode (never rewrite destination IP/port).
    pub const TPROXY_TCP: u32 = 1 << 0;
    /// Also mark non-direct UDP (`connect4/6` + `sendmsg4/6`) for TPROXY relay.
    pub const TPROXY_UDP: u32 = 1 << 1;
}

/// `UID_POLICY_MAP` bitflags. Checked BEFORE `DirectMap` so per-App overrides
/// (Pin / force-proxy / dual-WAN / background block) never leak into direct.
pub mod uid_policy {
    /// Skip `DirectMap` fast path and always send to userspace policy pipeline.
    pub const SKIP_DIRECT_MAP: u32 = 1 << 0;
    /// Force traffic through proxy pipeline (skip static direct bypass).
    pub const FORCE_PROXY: u32 = 1 << 1;
    /// Force direct outbound (still subject to dual-WAN device selection).
    pub const FORCE_DIRECT: u32 = 1 << 2;
    /// Reject traffic while App is backgrounded and restricted.
    pub const BLOCK_BG: u32 = 1 << 3;
}

/// `SockMeta.flags` bits.
pub mod sock_flags {
    /// Original destination was an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
    pub const V4_MAPPED: u32 = 1 << 0;
    /// Written during `cgroup/connect4` or `cgroup/connect6`.
    pub const FROM_CONNECT: u32 = 1 << 1;
}

/// Global runtime parameters pushed once from `kite-daemon` into BPF array map.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KiteParams {
    /// Daemon TGID for O(1) self-bypass.
    pub kite_pid: u32,
    /// Loopback TCP listener port for redirected App TCP connections.
    pub tcp_proxy_port: u16,
    /// Loopback UDP TPROXY port (0 if TPROXY disabled).
    pub udp_tproxy_port: u16,
    /// Outbound socket mark exempted from interception.
    pub bypass_mark: u32,
    /// Master switch (0 = pass-through, 1 = active).
    pub enabled: u32,
    /// Monotonic policy generation incremented on reload / pin / dual-WAN edits.
    /// Dynamic direct entries with an older epoch MUST NOT match.
    pub policy_epoch: u32,
    /// See [`param_flags`].
    pub flags: u32,
}

/// Private per-socket metadata stored in `BPF_MAP_TYPE_SK_STORAGE` on the
/// original App socket. Automatically freed by the kernel when the `sock` dies.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockMeta {
    /// Network-byte-order IPv4 (first 4 bytes, rest 0) or IPv6 address.
    pub orig_dst: [u8; 16],
    /// Host-byte-order destination port.
    pub orig_port: u16,
    /// `AF_INET_VALUE` (2) or `AF_INET6_VALUE` (10).
    pub family: u16,
    /// Originating socket UID (`bpf_get_current_uid_gid() as u32`).
    pub uid: u32,
    /// Kernel socket cookie (`bpf_get_socket_cookie`) for reuse safety.
    pub sock_cookie: u64,
    /// See [`sock_flags`].
    pub flags: u32,
    pub _pad: u32,
}

/// Lookup key in the loopback-only `ORIG_DST_TCP` `LRU_HASH` map.
///
/// Written by `sock_ops` on `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` (when the
/// loopback ephemeral `src_ip:src_port` is guaranteed to be assigned) and
/// deleted immediately by `kite-daemon` after `accept()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcpHandoverKey {
    /// Loopback client IP (network byte order; IPv4 uses first 4 bytes).
    pub src_ip: [u8; 16],
    /// Ephemeral client source port (host byte order).
    pub src_port: u16,
    /// Local TCP proxy listener port (host byte order).
    pub proxy_port: u16,
    /// `AF_INET_VALUE` (2) or `AF_INET6_VALUE` (10).
    pub family: u16,
    pub _pad: u16,
}

/// LPM trie key for IPv4 `DirectMap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectLpmKey4 {
    pub prefix_len: u32,
    pub addr: [u8; 4],
}

/// LPM trie key for IPv6 `DirectMap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectLpmKey6 {
    pub prefix_len: u32,
    pub addr: [u8; 16],
}

/// Value stored in `DirectMap`. Dynamic DNS-learned entries must carry the
/// current `policy_epoch` and an expiry timestamp in monotonic nanoseconds.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectEntry {
    /// 0 = static unambiguous CIDR (loopback / RFC1918 / explicit static list).
    /// Non-zero = monotonic `CLOCK_MONOTONIC` ns deadline (capped at 60s).
    pub expires_ns: u64,
    /// Policy epoch under which this entry was authorized.
    pub epoch: u32,
    pub flags: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn abi_layouts_are_stable_and_aligned() {
        assert_eq!(size_of::<KiteParams>(), 24);
        assert_eq!(align_of::<KiteParams>(), 4);
        assert_eq!(size_of::<SockMeta>(), 40);
        assert_eq!(align_of::<SockMeta>(), 8);
        assert_eq!(size_of::<TcpHandoverKey>(), 24);
        assert_eq!(align_of::<TcpHandoverKey>(), 2);
        assert_eq!(size_of::<DirectLpmKey4>(), 8);
        assert_eq!(size_of::<DirectLpmKey6>(), 20);
        assert_eq!(size_of::<DirectEntry>(), 16);
    }
}
