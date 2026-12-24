# KiteNext

Kite v2 — 新一代 **Android Root eBPF 透明代理内核**（纯 Rust + 极薄 eBPF，非 Android VPN / 无 `tun0` / 无 `kite0` veth）。

配套 Android 客户端仓库：`KiteNextApp`（`a.moxue.kitenext`）。

## 第一设计原则

**正确性优先于内核加速，内核加速优先于代码规模。**

## 核心特性

- **极薄 eBPF 数据面（6.4 KB）**：`connect4` / `connect6` + `sock_ops` + `bpf_get_socket_cookie` 交接表，**零 `skb_pull_data` / 零 `frag_list` 触碰**；使用 `CgroupAttachMode::AllowMultiple` 与 Android `netd` hook 共存，兼容 **Linux 5.4.233** 与 **6.6+**。
- **纯 Rust 零 C++ 依赖**：无需 `boring-sys`、`cmake`、`libclang`。
- **精简双协议栈**：仅保留
  - **VLESS Reality + `xtls-rprx-vision`**（纯 Rust RFC 7748 X25519 + TLS 1.3 1-RTT REALITY 握手 + Vision 首包随机填充 + 10s 超时）
  - **Hysteria2 + Salamander**（`quinn` + `h3` + UDP 混淆 + TCP/UDP 数据报）
- **一等公民移动端分流**：
  - Android `/data/system/packages.list` UID → 完整包名表（兼容双开/多用户 `uid % 100000`）
  - 无锁 `ArcSwap<PolicySnapshot>`：支持后台拦截、单应用锁定专属节点（`set_app_pin`，同样执行 TLS SNI 嗅探避免本地 DNS 污染）、`skip_uids` 绕过
  - `O(labels)` `HashSet` 域名后缀规则引擎（`proxy_domains` 优先于 `direct_domains`）+ `DIRECT_V4` / `DIRECT_V6` 内核 LPM Trie 静态 `geoip:cn` CIDR 预装
  - 防污点 `DirectMap` 缓存（`kite-dns`）：共享 CDN/Anycast IP 被代理域名命中后立即吊销直连资格
- **共享与控制面**：
  - Linux abstract namespace UDS `@kitenext_ctl`（`SO_PEERCRED` UID 鉴权，零 `su` 轮询，不暴露 `127.0.0.1:9090`），支持 `status` / `connections` / `set_mode` / `select_node` / `set_app_pin` / `set_lan_proxy` / `set_hotspot` / `reload`
  - 局域网混合 HTTP/SOCKS5 代理（`:7890`）与热点透明 `SO_ORIGINAL_DST` 代理（`:12348`）
  - 实时流式字节统计（`CountingStream`）与最近 50 条连接环形缓冲
  - `AF_NETLINK` 零轮询出口监听：仅在 `(v4_ip, v6_/64_prefix)` 真实变化时递增 `NetworkEpoch`，排空旧会话并重测最快节点
  - `kite-next sync-sub --from-file <path> --out <toml>`（配合 App 端系统网络拉取，规避 Android 静态 musl DNS 限制）

## Workspace 结构

- `crates/kite-ebpf-abi`：`no_std` 内核/用户态共享 ABI
- `crates/kite-ebpf`：6.4 KB Aya eBPF 程序（`bpfel-unknown-none`；默认 build 兼容 5.4+，`--features modern-pid-bypass` 面向 5.7+）
- `crates/kite-dns`：防污点 `DirectMap` 晋升缓存
- `crates/kite-proto`：出站抽象、`NodeGroup`、纯 Rust `x25519` / `reality` / `reality_tls`（VLESS Reality + Vision）、`hysteria2`（TCP/UDP）
- `crates/kite-daemon`：CLI、内核探测器、eBPF 加载器、TCP/UDP 接管、`lan_proxy`、UDS 控制面、TOML 配置、订阅解析、SNI 嗅探、Netlink 监听、域名规则引擎
- `scripts/`：`export_geosite_rules.py`、`export_geoip_rules.py`、`m57_sim.py`

## 常用命令

```bash
# 本机单元测试
cargo test --workspace

# 编译 eBPF 对象（6.4 KB，默认兼容 Linux 5.4+）
./crates/kite-ebpf/build-ebpf.sh

# 交叉编译 Android (aarch64-unknown-linux-musl)
./build-android.sh

# 常用 CLI
kite-next probe [--json]
kite-next packages [--filter <kw>]
kite-next probe-nodes --config /data/adb/kite-next/kite.toml
kite-next sync-sub --from-file /path/to/sub.txt --out /data/adb/kite-next/kite.toml
kite-next m1-test --bpf /data/adb/kite-next/bin/kite-ebpf --config /data/adb/kite-next/kite.toml
kite-next ctl status
kite-next detach   # Linux < 5.7 强杀后的 Fail-Safe 恢复
```

## 待审查重点

- `crates/kite-proto/src/x25519.rs` & `reality_tls.rs`：自研纯 Rust X25519、TLS 1.3 REALITY 握手与 `xtls-rprx-vision` 分帧安全性/边界处理
- `crates/kite-daemon/src/ebpf_loader.rs`：`ORIG_DST_TCP` 交接竞争重试、`CgroupAttachMode::AllowMultiple` 与 Android `netd` hook 共存、TCP/UDP 并发与超时
- `crates/kite-daemon/src/lan_proxy.rs`：局域网 mixed 代理与热点 `SO_ORIGINAL_DST` 监听的访问控制与资源上限
- `crates/kite-daemon/src/uds_ctl.rs`：`SO_PEERCRED` 鉴权、`reload` 状态合并与热更新并发安全
- `crates/kite-ebpf/src/main.rs`：Linux 5.4 Verifier 兼容性与异常退出 Fail-Safe 行为
