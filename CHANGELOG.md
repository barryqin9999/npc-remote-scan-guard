# 更新历史（Changelog）

本项目采用纯内网侧零入侵部署架构，所有版本均严格保持 Fail-Open 保活与向后兼容配置。

---

## [v4.4.0] - 2026-12-14

### 核心修复：彻底根治 Windows RDP 双连接握手触发慢速扫描误封

* **故障背景**：Windows RDP 客户端（如 `mstsc` / Windows App）在建立正式远程桌面会话前，会先发起一条 <500ms 的预协商探针 TCP 连接，紧接着在 ~470ms 后建立正式长连接。在 V4.3 中，由于 500ms 扫描定时器会立即结算该探针短连接（此时正式连接尚未存活满 `scan_short_conn_max_ms`），且后续认证成功也不会抵消该探针，导致合法用户在窗口内重连达到 `slow_scan_threshold_count` 次即触发 `slow_scan_ban`。
* **机制 A-Slow（仅针对慢速扫描的有界延迟结算宽限期）**：
  * 新增可配置参数 `slow_scan_grace_ms`（默认 `5000` ms，允许范围 `0..30000`，兼容旧版 `npc-guard.json`）。
  * 仅对 `Slow` 慢速扫描路径引入有界待定队列 `pending_slow_scans_`（硬上限 `4096`，满队列时执行确定性提前结算最老项并记日志，杜绝静默丢弃绕过）；`Burst`、`dist_subnet`、`dist_storm` 保持即时拦截零延迟。
  * 无新短连接事件或 MMF 临时不可用时同样按 500ms 定时器推进到期结算；到期结算不采信未认证的空长连接，封堵“挂一条空 TCP 连接绕过宽限期”的攻击面。
* **正向会话信号（`LocalSessionManager` Event `21` / `25`）**：
  * 新增低频可选 WEVT 订阅 `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`（Event `21` 登录成功 / `25` 重连成功），不干扰既有 `RdpCoreTS` 游标与主订阅。
  * 复用 `RdpCoreTS 131` 建立的 `ActivityID -> local_src_port` 锚点并通过 `ConnSlotsReader::LookupUnique` 精确归因真实公网 IP（自动忽略本地控制台登录）。
  * 仅抑制与本次已认证会话时间窗口匹配的待定慢速短连接及最多 1 条对应探针 `Burst` 记录，并建立短期认证信任窗，**不无条件清空整个 IP 的历史扫描账本**（兼顾共享 NAT 场景安全）。
* **竞态与生命周期加固**：
  * 补齐 `OnEvent140` 竞态撤销（同步移除同 `conn_generation` 待定项）、`ApplyConfig` 热重载、`TrackConnWriterLocked` 重启重置、`IssueScanBanLocked` 与 `UnbanIp` 状态清理。
* **回归验证**：
  * 新增 `v43-grace` 五场景红队回归测试（`Burst` 即时性、合法 RDP `21/25` 连续重连 5 次零误封、无正向信号慢速扫描到期精确封禁、未认证空长连接无法绕过、`Event 140` 竞态安全），全套 7 项回归测试全部通过。
* **升级说明**：MMF Schema v2 契约零改动，无需重启或替换 `npc.exe`，仅替换 `npc-guard.exe` 并重启 `NpcGuard` 服务即可无感升级。

---

## [v4.3.0] - 2026-12-09

### 四道防线全景防护 + 稳定性与安全审计全量加固

* **新增第 2 道防线：24h 慢速 140 爆破防护（`slow_auth_guard`）**：
  * 针对每小时仅试探 1~2 次绕过 10 分钟短窗的低频爆破，按 `24h 窗口 ≥ 5 次` 触发 `24h` 封禁并持久化至 `state.json`（跨重启不丢计次），自然到期后复发照常进入 `7d → 90d` 阶梯升级。
* **升级第 3 道防线：严格突发 + 24h 慢速单 IP 扫描（`slow_scan_guard`）**：
  * 突发短连接扫描默认收紧至 `60s 内 ≥ 4 次`（封 `24h`），新增 `24h` 持久化慢速单 IP 扫描检测；复发升级观察窗 `recurrence_window_hours` 由 `24h` 延长至 `168h`（7 天）。
* **新增第 4 道防线：同 `/24`（IPv6 `/64`）与全局风暴分布式联动（`dist_scan_guard`）**：
  * 同网段 `30 分钟`内 `≥ 3` 个不同来源 IP 触发扫描，自动封禁并标记 `24h` 高危警戒（警戒期内同段新 IP 1-hit 秒封，活跃合法长会话自动豁免）。
  * 全网 `60 秒`内 `≥ 10` 个不同来源 IP 触发扫描，进入 `15 分钟`全局风暴警戒，单 IP 突发阈值临时收紧至 `2 次`。
* **归因、持久化与运维可靠性加固**：
  * 补充识别 `Security` Event `4625` 账户锁定状态码（`Status=0xC0000234`）并校验事件原始 UTC 防止历史重放；
  * `Event 131` 归因引入 `±2s` 时间锚容差，心跳切至单调 `QueryQpcNow()` 防时钟回拨；
  * `state.json` 原子写盘新增 `50/150/300ms` 退避重试与 1s 紧急 / 15s 延迟双级脏标记，稳定空闲零写盘；
  * 新增 `Configure-NpcGuardRecovery.ps1` 与服务自动配置 **SCM 5s / 15s / 60s 崩溃自启**，补齐双粒度 15 分钟自动回滚脚本（`Enable-EnforceMode.ps1` / `rollback_common.ps1` 等）。

---

## [v4.1.0] - 2026-12-08

### 短连接扫描限流 + 微延迟 Tarpit 热下发 + 上游 Submodule 补丁体系

* **MMF Schema v2 升级**：在 `ConnSlots` 共享内存新增 64 路分片锁零磁盘环形队列 `ShortConnRing`，支持微秒级短连接采集。
* **单 IP 突发短连接扫描限流（`scan_guard`）**：拦截无认证高频端口扫描，内置静态/DDNS 白名单、活跃长会话豁免、`conn_generation` 跨 `Event 140` 去重与迟到撤回、250ms 防抖。
* **微延迟 Tarpit 零重启热下发（`micro_delay`）**：通过 `BanSnapshot` v2 动态控制封禁连接 `250~400ms` 随机微延迟（有界并发槽位上限 `12`，满槽 `0ms` 秒断防资源耗尽，默认关闭）。
* **标准开源构建链路**：接入上游 `ehang-io/nps v0.26.9` Git Submodule，提供统一补丁 `nps-v0.26.9-guard.patch` 与一键构建脚本 `build-npc.ps1`。

---

## [v4.0.0] - 2026-12-07

### 初始发布：面向 NPS 内网穿透的 Windows RDP 防扫描与自动封禁系统

* **零入侵公网 VPS 架构**：仅在内网受保护 Windows 主机部署补丁版 `npc.exe` 与守护服务 `npc-guard.exe`，实现 `nps → npc` 穿透链路的真实公网 IP 还原与隧道层建连秒断拦截。
* **无锁零拷贝共享内存热路径（MMF v1 + SeqLock）**：`BanSnapshot` 有序封禁表 `O(log N)` 二分查表 + CIDR 白名单匹配；`ConnSlots` 65536 端口 × 2 槽交替登记防止高并发端口复用覆盖。
* **实时事件归因与阶梯封禁**：订阅 `RdpCoreTS/Operational`（Event `131`/`140`）与 `Security`（Event `4740`），实现 `24h → 7d → 90d` 阶梯封禁与锁号保护窗降级。
* **Fail-Open 保活与零依赖桌面控制台**：服务停止/崩溃/10s 心跳超时自动全放行；支持静态与 DDNS 动态白名单；附带纯原生 Win32 + GDI 单文件桌面控制台 `npc-guard-ui.exe` 与离线交互式架构图。
