# KiteNext

Kite v2 — 新一代透明代理内核（从零设计，**零 `daens` / 零 `kite0` veth / 默认纯 Rust 编译**）。

## 第一设计原则

**正确性优先于内核加速，内核加速优先于代码规模。**

### 7 大核心目标
1. 本机已知直连流量尽可能接近原生网络性能（硬件 GSO/GRO/FISA 全速直通）。
2. 代理流量采用短决策路径、连接复用和低开销转发。
3. DNS、域名、应用 UID 与目标 IP 的关联必须可靠。
4. Android 网络切换时尽量保留可继续使用的连接。
5. 不确定流量宁可走安全的慢路径，也不允许错误直连。
6. 内核不具备必要能力时，自动降级到兼容后端（`cgroup+tproxy` → `tproxy-only` → `tun-fallback`）。
7. daemon 异常退出或升级时，新建流量优先恢复正常网络（`BPF_LINK` 自动摘除 + 平滑热切换）。

## 当前阶段：M1（Android 内核能力探测与 ABI 骨架）

- `crates/kite-ebpf-abi`：`no_std` 共享 ABI（`KiteParams`、`SockMeta`、`TcpHandoverKey`、`DirectLpmKey4/6`、`DirectEntry`）。
- `crates/kite-daemon`：
  - `kite-next probe [--json]`：探测内核版本、cgroup2 挂载、Android `netd` legacy cgroup hook 状态、IPv4/IPv6 `TPROXY` 与 `IP_RECVORIGDSTADDR` 支持，输出推荐后端等级。
  - `kite-next info`：输出版本与共享 ABI 结构体大小。

## 构建与测试

```bash
# 本机测试（纯 Rust，无需 cmake / libclang / boring-sys）
cargo test

# 运行探测
cargo run -p kite-daemon -- probe

# 交叉编译 Android (aarch64-unknown-linux-musl)
./build-android.sh
```
