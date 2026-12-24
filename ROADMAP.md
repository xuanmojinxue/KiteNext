# KiteNext 项目步骤计划（ROADMAP）

> **第一设计原则**：正确性优先于内核加速，内核加速优先于代码规模。

## 已完成里程碑

### M1 · 极薄 eBPF 数据面与真机可行性 ✅
- [x] `kite-ebpf-abi`：`no_std` 共享 ABI（`KiteParams`、`SockMeta`、`TcpHandoverKey`、`DirectLpmKey4/6`、`DirectEntry`）
- [x] `kite-ebpf`：6.4 KB 纯 socket 层 eBPF（`connect4`/`connect6`/`sock_ops` + `bpf_get_socket_cookie` 交接表，零 `skb_pull_data`）
- [x] `kite-daemon probe`：内核能力、`netd` legacy hook、`TPROXY` 探测与自动降级推荐
- [x] `kite-daemon detach`：Linux < 5.7 强杀后的 Fail-Safe 恢复
- [x] Android `5.4.233-qgki` 真机验收：`http=204`/`https=200`、与 `netd` 共存、`SIGTERM` 干净卸载

### M2 · 身份、配置、控制面与防污点 DNS 缓存 ✅
- [x] `udp_tproxy.rs`：双栈 UDP `TPROXY`（`IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`）真机绑定通过
- [x] `pkg_map.rs`：Android `/data/system/packages.list` UID → 完整包名表（真机 225 包识别通过）
- [x] `config.rs` & `policy.rs`：结构化 `TOML` 配置 + 无锁 `ArcSwap<PolicySnapshot>`
- [x] `uds_ctl.rs`：Unix Domain Socket 控制面（`SO_PEERCRED` UID 鉴权、`status`/`set_foreground`/`reload`）
- [x] `kite-dns`：防污点 `DirectMap` 晋升缓存（共享 CDN IP 命中代理域名即吊销并打污点）
- [x] `kite-proto`：纯 Rust `Outbound` 抽象（`DirectOutbound` 支持 `SO_BINDTODEVICE`、`BlockOutbound`）

### M3 · 事件驱动、嗅探与纯 Rust 协议栈 ✅
- [x] `net_watch.rs`：`AF_NETLINK` 零轮询出口监听（忽略 IPv6 隐私地址后缀轮换）
- [x] `sniffer.rs`：零分配 TLS ClientHello SNI + HTTP/1.x `Host` 无损 `peek` 嗅探
- [x] `hysteria2.rs` / `reality.rs` / `reality_tls.rs` / `x25519.rs`：纯 Rust Hysteria2（`quinn` + `h3` + `Salamander`）与 VLESS Reality + `xtls-rprx-vision`（已移除 Trojan / 普通 VLESS TLS）
- [x] Android `5.4.233-qgki` 真机端到端验收：`google_204 http=204`、实测出口切换正常

### M4 · 多节点组、域名分流与并发测速 ✅
- [x] `hysteria2.rs`：UDP 数据报编解码（`send_udp`/`recv_udp`）与 `reset_session()`
- [x] `group.rs`：`NodeGroup` 并发 RTT 测速（`probe_all`）、最优节点选择与切网 `drain_all()`
- [x] `rules.rs`：域名后缀边界匹配（`proxy_domains` 优先于 `direct_domains`）+ `direct_cn_defaults`
- [x] `sub.rs` / `sub_sync.rs`：纯 Rust `hysteria2://`/`hy2://` 与 base64 订阅解析 + 零轮询 `sleep_until` 调度器
- [x] `probe-nodes` CLI & `kite.toml.example` & `README.md`
- [x] Android `5.4.233-qgki` 真机验收：百度直连 / Google 走 Hy2 / Gmail 识别 / 5 节点并发测速排行

---

## 待完成：M5 · 日常主力化收尾

- [x] **M5.1 自旁路与启动自愈**：`kite-ebpf` 支持 `modern-pid-bypass`（Linux 5.7+ `kite_pid` 精确自旁路），兼容 5.4 `uid == 0` 降级，启动告警与 `detach` 恢复齐备
- [x] **M5.2 订阅自动同步（`kite-next sync-sub`）**：纯 Rust HTTPS 拉取 → 解析 → 原子 `0600` 写回并保留现有 `[listen]`/`[policy]`/`[control]`
- [x] **M5.3 守护进程自动选路**：启动时及真实 `NetworkEpoch` 变化后自动触发 `NodeGroup::probe_all`，切换最快健康节点
- [x] **M5.4 UDP `TPROXY` 全链路转发**：双向 `udp_relay.rs`（上行 `Hy2::send_udp` + 下行 `recv_udp` 与 `IP_TRANSPARENT` 源地址还原）已实现并单测通过（待 6.6 真机 QUIC/DNS 验收）
- [x] **M5.5 外部国内规则集**：支持 `direct_domains_file` / `proxy_domains_file` 后缀规则文件加载（支持 `#` 注释，`proxy` 优先）
- [x] **M5.6 配套 Android 客户端（`KiteNextApp` v0.9.3）**：独立现代 3-Tab 客户端（`@kitenext_ctl` 抽象 UDS、Java `SubFetcher`、`RuleUpdater` 自动规则更新、局域网/热点共享、后台常驻与 Magisk 开机自启、应用专属节点锁定）
- [ ] **M5.7 主力机高通 6.6 真机压测**：`fisa_udp_trigger.py` GSO 压测、长时间通话、Wi-Fi/5G 切换、息屏待机唤醒、`kill -9` `BPF_LINK` 自动摘除验收
