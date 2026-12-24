# KiteNext

Kite v2 — 新一代 **Root eBPF 透明代理内核**（非 Android VPN / 无 `tun0` / 无 `daens` / 无 `kite0` veth）。

## 第一设计原则

**正确性优先于内核加速，内核加速优先于代码规模。**

### 核心特性（已全部实测验证）
- **极薄 eBPF 数据面（6.4 KB）**：`connect4` / `connect6` + `sock_ops` + `bpf_get_socket_cookie` 交接表，**零 `skb_pull_data` / 零 `frag_list` 触碰**，同时兼容 **Android Linux 5.4.233** 与 **6.6+**。
- **纯 Rust 零 C++ 依赖**：无需 `boring-sys`、`cmake`、`libclang`，日常增量编译仅需 2~4 秒。
- **协议栈**：纯 Rust `Hysteria2`（`quinn` + `h3` + `Salamander` UDP 混淆 + TCP/UDP 数据报）、`VLESS` TLS、`Trojan` TLS、`DirectOutbound`（支持 `SO_BINDTODEVICE` 双 WAN）。
- **一等公民移动端能力**：Android `/data/system/packages.list` 完整包名表、无锁 `ArcSwap<PolicySnapshot>`、后台拦截、节点 Pin、无损 TLS SNI / HTTP `Host` 嗅探、`proxy_domains` 优先于 `direct_domains` 的域名分流。
- **防污点 `DirectMap` 缓存（`kite-dns`）**：共享 CDN/Anycast IP 被代理域名命中后立即吊销直连资格并打污点。
- **零轮询事件驱动**：`AF_NETLINK` 仅在 `(v4_ip, v6_/64_prefix)` 真实变化时递增 `NetworkEpoch`，自动失效 DNS 动态缓存并排空旧 QUIC/H3 会话。
- **安全控制面**：Unix Domain Socket + 内核 `SO_PEERCRED` UID 鉴权，不暴露 `127.0.0.1:9090` 端口。

## Workspace 结构

- `crates/kite-ebpf-abi`：`no_std` 内核/用户态共享 ABI
- `crates/kite-ebpf`：6.4 KB Aya eBPF 程序（`bpfel-unknown-none`）
- `crates/kite-dns`：防污点 `DirectMap` 晋升缓存
- `crates/kite-proto`：出站抽象、`NodeGroup`、Hysteria2（TCP/UDP）、VLESS TLS、Trojan TLS
- `crates/kite-daemon`：CLI、探测器、加载器、UDS 控制面、TOML 配置、订阅解析、SNI 嗅探、Netlink 监听、域名规则引擎

## 常用命令

```bash
# 本机单元测试
cargo test --workspace

# 编译 eBPF 对象（6.4 KB）
./crates/kite-ebpf/build-ebpf.sh

# 交叉编译 Android (aarch64-unknown-linux-musl)
./build-android.sh

# 真机命令
kite-next probe [--json]
kite-next packages [--filter <kw>]
kite-next udp-probe --port 12347
kite-next m1-test --bpf /data/local/tmp/kitenext/kite-ebpf --config /data/local/tmp/kitenext/kite.toml
kite-next ctl status
kite-next detach   # Linux < 5.7 强杀后的 Fail-Safe 恢复
```
