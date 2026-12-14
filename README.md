# NPC-Guard — 面向 NPS 内网穿透的 Windows RDP 防扫描与自动封禁补丁系统

> **V4.4 · 纯内网侧零入侵部署 · 零第三方运行时依赖 · 双共享内存（MMF v2 + SeqLock）微秒级拦截 · 四道防线（快/慢速 140 爆破 + 严格突发/慢速扫描 + 同 `/24` 与全局风暴分布式联动）· RDP 正向会话防误封（A-Slow 宽限期 + Event 21/25）· SCM 崩溃自启 · Fail-Open 永不断联**

---

## 一、前提条件与适用场景（请先阅读）

本项目的核心设计初衷，是解决以下**受限运维场景**下的 Windows 远程桌面（RDP / 3389）公网防爆破问题：

1. **公网 NPS 服务端与公网映射端口无法改动**
   * 你无法修改或更换公网 VPS 上已经对外暴露的 RDP 映射端口（例如客户端、协作方或既有配置强绑定了原端口）；
   * 你没有（或不希望动用）公网 VPS 的 `iptables` / `nftables` / `Fail2Ban` / 防火墙控制权限，也不希望重新编译或升级公网 `nps` 服务端；
   * 由于流量经过 `nps → npc` 转发，内网 Windows 本机 RDP（`3389`）看到的来源 IP 永远是 `127.0.0.1`，导致 Windows 自带防火墙、第三方 RDP 防爆破软件（如 RDPGuard / EvlWatch）**完全无法识别攻击者的真实公网 IP**。
2. **仅在内网受保护的 Windows 主机上部署**
   * 仅需将内网的 `npc.exe` 替换为本项目的补丁版（兼容 **NPS v0.26.9** 协议，零改动公网服务端），并安装本地守护服务 `npc-guard.exe` 即可实现**真实公网 IP 精准归因 + 建连秒断拦截**。
3. **系统与运行环境要求**
   * **操作系统**：64 位 Windows（Windows 10 / 11 / Windows Server 2016+ x64）。
   * **安装权限**：注册 Windows 系统服务及调整事件日志容量需要**本机管理员权限**。
   * **零额外前置安装包**：`npc.exe`（Go 静态编译）、`npc-guard.exe`（C++ `/MT` 静态链接）、`npc-guard-ui.exe`（纯原生 Win32 + GDI + `/MT` 静态链接）均为单文件绿色程序，**无需安装 .NET、VC++ 运行库、WebView2、Electron 或 Qt**。

---

## 二、工作原理与交互式架构图

> **交互式可视化工作原理图**：仓库内置了独立离线网页 [docs/architecture.html](docs/architecture.html)（下载或克隆仓库后，直接用浏览器双击打开，或开启 GitHub Pages 访问），支持一键切换演示 **① 已封禁 IP 秒断拦截**、**② 正常放行与端口登记**、**③ 爆破事件归因与自动封禁闭环** 三种动态数据流。

### 1. 三大真实场景：一条连接进来后到底发生了什么？

> 以下说明整理自交互式原理页 [docs/architecture.html](docs/architecture.html)，专为**手机竖屏阅读**精简为逐跳步骤（电脑端可直接双击打开该网页查看动态路径演示）。

#### 场景 ①：已封禁 IP 再次来访（0 字节秒断，本机 RDP 零感知）

1. **公网 VPS (`nps`)**：完成 TCP 三次握手，把来访者的**真实公网 IP** 封装进 `nps_mux` 隧道发往内网。
2. **内网 `npc.exe`**：在拨号 `3389` 之前，微秒级无锁查共享内存 `BanSnapshot`（有序表二分查找）。
3. **命中封禁 → 直接掐断**：**不拨号本机 `3389`**，直接 `src.Close()` 关闭子流（若开启 `micro_delay`，断开前随机拖延 250~400ms 拖慢扫描器）。

> **攻击者视角看到了什么？**
> - ① 与 VPS 的 TCP 握手成功（并非 VPS 防火墙 `DROP`）；
> - ② 紧接着立刻收到 `TCP FIN` 断开，拿不到任何 RDP 握手字节（0 字节响应）；
> - ③ 本机 Windows RDP 完全收不到包：**0 日志、0 CPU 消耗、0 账号锁定风险**。

#### 场景 ②：正常用户登录 / 重连（放行登记 + V4.4 防误封）

1. **查表放行**：`npc.exe` 查 `BanSnapshot` 未命中（或命中白名单），立即拨号本机 `127.0.0.1:3389`。
2. **登记真实 IP**：放行瞬间，`npc.exe` 把 `本地临时源端口 → 真实公网 IP + 时间戳` 写入共享内存 `ConnSlots`（65536 端口 × 2 槽交替，防短连接端口复用覆盖）。
3. **V4.4 正向会话识别（不误封自己）**：
   - Windows 远程桌面客户端每次连接会先发一条 `<500ms` 的预协商探针短连接，紧接着再建正式长连接；
   - 该探针先进入 `Slow` 5 秒宽限期（`slow_scan_grace_ms`），**不立刻判罚**；
   - 约 1~2 秒后正式连接通过 Windows 认证，系统产生 `LocalSessionManager` Event `21`（登录）/ `25`（重连），`npc-guard` 通过 `ActivityID` 精准核实该公网 IP 并自动抵消本次探针，正常重连再多次也不会误封。

#### 场景 ③：扫描器 / 爆破者来袭（精准还原公网 IP → 自动拉黑）

- **路径 A · 密码爆破（认证失败）**：
  1. 本机 RDP 看到的是 `127.0.0.1:<本地端口>`，认证失败时写入 Windows 日志 `RdpCoreTS` Event `131` / `140`（以及 `Security` `4625` / `4740`）。
  2. `npc-guard.exe` 通过 `EvtSubscribe` 实时收到事件，用 `ActivityID` 关联到 `<本地端口>`，再反查 `ConnSlots` **精准还原真实公网 IP**。
  3. 达到快速（10 分钟 5 次）或 24h 慢速阈值后，立即写入 `BanSnapshot` 触发阶梯封禁（`24h → 7d → 90d`），下一秒该 IP 即转入「场景 ①」被秒断。
- **路径 B · 无认证端口扫描（高频 / 慢速 / 分布式）**：
  1. 扫描器不输密码直接断开，`npc.exe` 将 `<3000ms` 的短连接写入无锁环形队列 `ShortConnRing`。
  2. 突发高频（`Burst`）、同 `/24` 网段联动、全局风暴**即时拉黑**；低频慢速扫描在 5 秒宽限期到期且无真实 `21`/`25` 登录信号后自动计入并封禁。

> **为什么永不会把自己锁在门外（Fail-Open）？**
> `npc-guard.exe` 每 10 秒在共享内存中续租一次心跳；一旦守护服务停止、崩溃或心跳超时，`npc.exe` 会自动**全部放行**，绝不因补丁异常导致远程断联。

### 2. 拦截方式对比：DROP vs REJECT vs 当前方案

| 拦截方式 | 网络表现 | 适用条件 | 说明 |
| :--- | :--- | :--- | :--- |
| **防火墙 DROP**（静默丢包） | 丢弃 `SYN` 包，攻击者无回包直到超时 | 需控制公网 VPS 内核防火墙 | 在公网 VPS 不可改动的前提下无法实现 |
| **防火墙 REJECT**（主动拒连） | 内核回 `TCP RST` / `ICMP Unreachable` | 需控制公网 VPS 传输层 | `nps` 已完成 `Accept()` 后无法回退到握手前 |
| **当前方案：隧道层建连后秒断** | 公网 VPS 完成握手 → 内网 `npc.exe` 查共享内存命中封禁 → **不拨号 3389**，直接 `src.Close()` → 攻击者收到 **0 字节 + TCP FIN** | **仅需部署在内网 Windows 主机，零入侵公网 VPS** | 本机 RDP 完全收不到包（**0 日志、0 爆破压力、防账号锁定**）；可选开启 `micro_delay`（250~400ms 随机微延迟 Tarpit）拖慢扫描器 |

### 3. 核心设计亮点

1. **无锁零拷贝热路径（MMF v2）**：`npc.exe` 直接读取 Windows 页文件共享内存 `BanSnapshot` v2（SeqLock 无锁读取 + 白名单 CIDR 匹配 + 有序封禁表二分查找 `O(log N)`），微秒级完成判定，不走网络、不查磁盘。
2. **高并发端口复用精准归因**：放行连接时，`npc.exe` 将本机临时源端口、真实公网 IP 与 QPC 单调时间戳写入 `ConnSlots`（65536 端口 × 2 槽交替，防止短连接端口复用覆盖）；`npc-guard.exe` 实时订阅 `RdpCoreTS/Operational`（Event `131` / `140`）与 `Security`（Event `4625` / `4740`），通过 `ActivityID` 关联并反查还原真实公网 IP。
3. **四道防线全景防护（V4.3 核心升级）**：
   * **第 1 道 · 快速认证爆破**：10 分钟内 RDP `Event 140` 失败 5 次（3 秒去抖）触发阶梯封禁（`24h → 7d → 90d`，V4.3 复发升级观察窗延长至 `168h / 7 天`）。
   * **第 2 道 · 24h 慢速 140 爆破防护（V4.3 新增）**：针对每小时试探 1~2 次绕过 10 分钟短窗的低频爆破，按 `24 小时滑动窗 ≥ 5 次` 触发 `24 小时` 封禁，并**持久化至 `state.json`**，跨服务重启不丢计次；自然到期后复发照常进入 `7 天 → 90 天` 升级通道。
   * **第 3 道 · 严格突发 + 24h 慢速单 IP 端口扫描（V4.3 升级）**：基于 `npc.exe` 零磁盘 64 路分片锁写入的 `ShortConnRing`，同时启用**突发收紧**（`60s 内 ≥ 4 次 ≤ 3000ms 短连接` 封 `24h`）与**24h 慢速扫描**（`24h 内 ≥ 3 次` 持久化封 `24h`）；全程保持五重防误封（静态/DDNS 白名单、活跃长会话豁免、`conn_generation` 跨 Event 140 去重与迟到撤回、250ms 防抖、锁号保护窗降级）。
   * **第 4 道 · 同 `/24`（IPv6 `/64`）与全局风暴分布式扫描联动（V4.3 新增）**：
     * **同网段连坐**：`30 分钟`内同一 `/24`（或 IPv6 `/64`）出现 `≥ 3 个`不同来源 IP 触发扫描脉冲，自动封禁该批来源 IP（`24h`）并将该网段标为 **`24 小时高危警戒`**，警戒期内同段新增非白名单 IP **1-hit 秒封**（同网段存在活跃合法长会话时自动豁免）；
     * **全局风暴警戒**：`60 秒`内全网出现 `≥ 10 个`不同来源 IP 扫描风暴，自动进入 **`15 分钟全局警戒`**，警戒期内单 IP 突发阈值临时收紧至 **`2 次`** 速封。
4. **微延迟 Tarpit 零重启热下发（默认关闭）**：通过 `BanSnapshot` v2 实时下发 `micro_delay_enabled` 及参数（默认 `250~400ms`、有界并发槽位上限 `12`），命中封禁时可零重启动态开启/关闭随机微延迟拖慢扫描器，满槽自动 `0ms` 秒断防资源耗尽。
5. **归因、持久化与稳定性加固（V4.3 加固）**：
   * **Security `4625` 锁号保护**：除 `Event 4740` 外，补充识别 Security `4625` 账户锁定状态码（`Status=0xC0000234`），采用事件原始 UTC 校验防历史重放；
   * **Event `131` 时间锚归因加固**：引入 `±2s` 时间锚容差与细化歧义原因码，彻底避免高并发端口复用下的误归因；心跳改用单调 `QueryQpcNow()` 防时钟回拨干扰；
   * **落盘重试与有界内存**：`state.json` 原子写盘在遭遇杀软/索引占锁（错误码 `5`/`32`）时自动执行 3 次退避重试（`50/150/300ms`），区分 1s 紧急 / 15s 延迟双级脏标记保持稳定空闲零写盘；所有核心状态容器均设硬上限与过期优先淘汰，常驻内存实测仅 `~1.5~2.0 MiB`；
   * **SCM 崩溃自启**：`npc-guard.exe service install` 与 `Configure-NpcGuardRecovery.ps1` 自动配置 Windows 服务故障自动重启（`5s → 15s → 60s`，24h 重置计数，启用非零退出码触发）。
6. **Fail-Open 绝对保活（永不把自己锁在门外）**：若 `npc-guard` 服务停止、崩溃、写锁异常、契约版本不匹配或 10 秒心跳租约过期，`npc.exe` 自动**全部放行**，绝不会因守护进程故障导致合法管理员断连；支持静态白名单与管理员私有 DDNS 动态白名单（带外自救逃生舱）。

---

## 三、极简目录结构与默认精简日志策略

针对传统部署中目录杂乱及 `npc.log` 被扫描打爆（动辄生成数十个 13 MiB 日志文件）的痛点，本项目的新机器部署包**彻底去除了所有无关文件、历史日志与多余配置**，并默认采用**双层精简日志模式**：

### 1. 干净的新机器部署结构（仅保留必要文件）

```text
C:\nps\                                 # 可自定义任意目录
├── nps_client\
│   ├── npc.exe                         # 补丁版 NPS v0.26.9 客户端
│   └── conf\
│       └── npc.conf                    # 仅保留核心 [common] 连接配置
└── nps_guard\
    ├── npc-guard.exe                   # 守护服务主程序 + CLI 工具
    ├── npc-guard-ui.exe                # 桌面图形控制台（纯 Win32，免安装）
    ├── npc-guard.json                  # 守护策略配置（默认精简日志 A 档）
    └── scripts\
        ├── Set-RdpCoreEventLogSize.ps1    # 扩容/还原 RdpCoreTS 事件日志（支持 4..128 MiB，默认 32 MiB）
        ├── Configure-NpcGuardRecovery.ps1 # 一键配置 SCM 5s/15s/60s 崩溃自启与可选日志扩容
        ├── Enable-EnforceMode.ps1         # 挂载 15 分钟自动回退保险并热切换至 enforce 模式
        ├── rollback_common.ps1            # 双粒度 15 分钟自动回滚引擎（含互斥锁与幂等状态机）
        ├── Arm-RollbackTask.cmd           # 手动挂载回滚定时任务
        ├── Rollback-NPC.cmd / Confirm-NPC.cmd             # npc.exe 级回滚与确认
        ├── Revert-GuardMode.cmd / Confirm-GuardMode.cmd   # 策略模式级回退与确认（零触碰 npc.exe）
        └── Uninstall-NpcGuard.ps1         # 一键干净卸载脚本
```

### 2. 默认精简记录方式（防止扫描日志暴涨）

* **NPC 客户端精简日志（`-log_level=3`）**：原版 `npc` 默认日志级别为 `7`（Debug），每次外网扫描都会写入逐连接日志，极易在几天内写满数百 MB 磁盘。本项目的安装脚本与服务注册命令默认附带 **`-log_level=3`（仅记录 Error 及以上）**，彻底消除扫描导致的 `npc.log` 暴涨。
* **NPC-Guard 精简日志（`"log_level": "A"`）**：默认仅记录封禁/解封、服务启停、配置重载与致命异常，并强制启用**30 天自动清理 + 32 MiB 总容量硬上限**。如需排障，可随时通过 UI 或 CLI 临时开启限时 15 分钟的 C 档诊断（到期自动回落 A 档）：
  ```powershell
  C:\nps\nps_guard\npc-guard.exe diag start --minutes 15 --json
  ```

---

## 四、新电脑安装部署指南（两种方式任选）

> **安全建议**：首次部署默认以 **`observe`（观察模式）** 启动——此时会正常记录和归因攻击 IP，但暂不拦截。建议观察确认合法连接无误、并按需添加管理员白名单后，再在 `npc-guard-ui.exe` 或 CLI 中一键切换为 **`enforce`（正式拦截模式）**。

### 方式一：一键脚本自动安装（推荐）

克隆本仓库或解压便携包后，**以管理员身份打开 PowerShell**，执行：

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

# 方式 A：直接传入你的 NPS 服务器地址与 VKey，一步安装并启动服务
.\scripts\Install-NpcGuard.ps1 `
    -InstallDir "C:\nps" `
    -ServerAddr "YOUR_NPS_SERVER_IP:8024" `
    -VKey "YOUR_CLIENT_VKEY"

# 方式 B：先安装目录与服务，稍后手动编辑 C:\nps\nps_client\conf\npc.conf
.\scripts\Install-NpcGuard.ps1 -InstallDir "C:\nps"
```

脚本会自动完成以下全部工作：
1. 仅复制最精简的运行文件与运维/回滚脚本到目标目录（默认 `C:\nps`）；
2. 将 `RdpCoreTS/Operational` 事件日志容量扩容至 **32 MiB**（自动备份原值，防止高频扫描丢事件）；
3. 注册并启动 **`NpcGuard`** Windows 系统服务，并配置 **SCM 5s/15s/60s 崩溃自动重启**；
4. 以精简日志参数 **`-log_level=3`** 注册 **`Npc`** Windows 系统服务（若已填好 `server_addr` 与 `vkey` 则自动启动）。

---

### 方式二：直接解压绿色包 + 手动注册系统服务

如果你直接下载解压了便携压缩包（`npc-guard-windows-x64-portable.zip`）到 `C:\nps`（或任意目录），请按以下 4 步完成配置与**系统服务注册**：

#### 第 1 步：填写 NPS 连接配置
用记事本打开 `C:\nps\nps_client\conf\npc.conf`，将 `server_addr` 和 `vkey` 改为你自己的 NPS 服务端信息：

```ini
[common]
server_addr=YOUR_NPS_SERVER_IP:8024
conn_type=tcp
vkey=YOUR_CLIENT_VKEY
auto_reconnection=true
max_conn=200
flow_limit=8000
rate_limit=8000
compress=true
```

#### 第 2 步：扩容 Windows RDP 事件日志（防高频扫描丢事件）
**以管理员身份打开 CMD 或 PowerShell**，执行：

```powershell
wevtutil sl Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational /ms:33554432
```
（或直接运行内置脚本：`powershell -ExecutionPolicy Bypass -File C:\nps\nps_guard\scripts\Set-RdpCoreEventLogSize.ps1 -Action Expand -TargetMiB 32`）

#### 第 3 步：注册为 Windows 系统服务（关键步骤）

在**管理员权限**终端中依次注册并启动两个系统服务：

1. **注册并启动 `NpcGuard` 守护服务**：
   ```cmd
   C:\nps\nps_guard\npc-guard.exe service install
   net start NpcGuard
   ```
   > `npc-guard.exe service install` 会自动将当前路径下的 `npc-guard.exe` 注册为开机自启（`SERVICE_AUTO_START`）的 `NpcGuard` 系统服务，自动配置 **5s / 15s / 60s SCM 崩溃自动重启**，并默认读取同目录的 `npc-guard.json`。

2. **注册并启动 `Npc` 穿透客户端服务（启用精简日志 `-log_level=3`）**：
   ```cmd
   C:\nps\nps_client\npc.exe install -config=C:\nps\nps_client\conf\npc.conf -log_level=3
   net start Npc
   ```
   > 务必保留 **`-log_level=3`** 参数，防止被公网扫描时 `npc.log` 体积暴涨。

#### 第 4 步：打开桌面控制台并切换拦截模式
直接双击运行 **`C:\nps\nps_guard\npc-guard-ui.exe`**（免安装、零依赖）：
* 查看 **状态总览**，确认 `NpcGuard` 运行正常、连接计数正常；
* 在 **白名单管理** 中按需添加固定出口 IP / CIDR 或管理员 DDNS 域名；
* 确认无误后，推荐运行 `C:\nps\nps_guard\scripts\Enable-EnforceMode.ps1`（自动挂载 15 分钟回退保险并热切换为 `enforce`，远程验证正常后在 15 分钟内执行 `Confirm-GuardMode.cmd` 锁定），或在控制台直接切换为 **拦截模式（enforce）**；
* 如需启用**微延迟 Tarpit**（`micro_delay_enabled`，默认关闭）或微调四道防线参数，可在控制台“规则与诊断”页或修改 `npc-guard.json` 后执行 `config reload` 零重启热生效。

---

### 方式三：V4.1 → V4.3 无感升级（零触碰 `npc.exe`）

V4.3 完整保持 **MMF Schema V2** 二进制契约不变，`npc.exe` 无需替换、无需重启，现有远程会话全程不断开：

```powershell
# 1. 仅停止 NpcGuard 守护服务（此期间 npc.exe 自动 Fail-Open 放行，不断现网连接）
Stop-Service -Name NpcGuard

# 2. 仅覆盖 nps_guard\npc-guard.exe、nps_guard\npc-guard-ui.exe 及 nps_guard\scripts\
#    保留你现有的 C:\nps\nps_guard\npc-guard.json（V4.3 100% 向后兼容 V4.1 配置，未显式写入的新字段自动套用 V4.3 安全默认值）

# 3. 补配 SCM 5s/15s/60s 崩溃自启并将 RdpCoreTS/Operational 扩容至 32 MiB（零触碰 npc.exe）
powershell -ExecutionPolicy Bypass -File C:\nps\nps_guard\scripts\Configure-NpcGuardRecovery.ps1 -Action Apply -RdpLogMiB 32

# 4. 启动 NpcGuard 服务，建议先以 observe 模式观察 30 分钟确认零误杀
Start-Service -Name NpcGuard
C:\nps\nps_guard\npc-guard.exe status --json

# 5. 确认无误后带 15 分钟自动回退保险切回 enforce，验证通过后执行 Confirm-GuardMode.cmd 锁定
powershell -ExecutionPolicy Bypass -File C:\nps\nps_guard\scripts\Enable-EnforceMode.ps1
# 验证远程登录正常后（15 分钟内）：
C:\nps\nps_guard\scripts\Confirm-GuardMode.cmd
```

---

## 五、V4.3 核心配置项说明（`npc-guard.json`）

完整模板见 [config/npc-guard.json.example](config/npc-guard.json.example)。默认模板始终保持 `mode = "observe"`、`static_whitelist = []`、`ddns_whitelist_domains = []`、`micro_delay_enabled = false`，确保首次上线安全可控。

| 分类 | 配置项 | V4.3 默认值 | 允许范围 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| **基础与复发** | `mode` | `"observe"` | `observe` / `enforce` | 观察模式仅统计不封禁；拦截模式实时生效 |
| | `recurrence_window_hours` | `168` | `1..2160` | 封禁自然到期后的复发升级观察窗（7 天，原 V4.1 为 24h） |
| **24h 慢速 140 爆破** | `slow_auth_guard_enabled` | `true` | `bool` | 启用 24 小时跨重启持久化慢速认证爆破防护 |
| | `slow_auth_window_hours` | `24` | `1..168` | 慢速认证失败统计窗口（小时） |
| | `slow_auth_threshold_strikes` | `5` | `2..100` | 窗内累计去抖认证失败触发阈值 |
| | `slow_auth_ban_hours` | `24` | `1..720` | 命中慢速爆破的首封时长（小时） |
| **突发短连接扫描** | `scan_guard_enabled` | `true` | `bool` | 启用基于 `ShortConnRing` 的短连接扫描限流 |
| | `scan_short_conn_max_ms` | `3000` | `100..60000` | 判定为短连接的持续时间上限（毫秒） |
| | `scan_window_seconds` | `60` | `10..3600` | 突发短连接滑动窗口（秒） |
| | `scan_threshold_count` | `4` | `2..200` | 窗内短连接触发阈值（V4.3 从 8 收紧至 4） |
| | `scan_ban_hours` | `24` | `1..720` | 命中突发扫描的封禁时长（小时，V4.3 从 6h 升至 24h） |
| **24h 慢速扫描** | `slow_scan_guard_enabled` | `true` | `bool` | 启用 24 小时跨重启持久化慢速单 IP 扫描防护 |
| | `slow_scan_window_hours` | `24` | `1..168` | 慢速扫描统计窗口（小时） |
| | `slow_scan_threshold_count` | `3` | `2..200` | 窗内去重短连接扫描脉冲阈值 |
| | `slow_scan_ban_hours` | `24` | `1..720` | 命中慢速扫描的封禁时长（小时） |
| | `slow_scan_grace_ms` | `5000` | `0..30000` | **V4.4 新增**：慢速扫描延迟结算宽限期（毫秒）；配合 `LocalSessionManager 21/25` 正向会话信号消除 RDP 双连接握手误封 |
| **分布式扫描联动** | `dist_scan_guard_enabled` | `true` | `bool` | 启用同网段连坐与全局风暴分布式联动 |
| | `dist_subnet_window_minutes` | `30` | `5..1440` | 同 `/24`（IPv6 `/64`）汇聚窗口（分钟） |
| | `dist_subnet_unique_ips` | `3` | `2..50` | 同网段触发连坐的不同来源 IP 数阈值 |
| | `dist_subnet_watch_hours` | `24` | `1..168` | 同网段高危警戒持续时间（期内新 IP 1-hit 秒封） |
| | `dist_subnet_ban_hours` | `24` | `1..720` | 分布式联动封禁时长（小时） |
| | `dist_storm_window_seconds` | `60` | `10..600` | 全局扫描风暴检测窗口（秒） |
| | `dist_storm_unique_ips` | `10` | `3..500` | 触发全局风暴警戒的不同来源 IP 数 |
| | `dist_storm_hold_minutes` | `15` | `1..120` | 全局风暴警戒持续时长（分钟） |
| | `dist_storm_ip_threshold` | `2` | `1..20` | 全局警戒期内单 IP 临时收紧阈值 |

> 说明：老版本 V4.1 的 `npc-guard.json` 中若未包含 V4.3 新增字段，升级后服务会自动补齐上述默认值并在需要时生效；可通过 `npc-guard.exe config check --json` 验证配置合法性。

---

## 六、常用日常运维命令与卸载

### 1. CLI 运维速查

```powershell
$g = "C:\nps\nps_guard\npc-guard.exe"
& $g status --json                    # 查看运行态、模式、内存与拦截统计
& $g bans list --json                 # 查看当前活跃封禁名单
& $g unban 203.0.113.20 --json        # 解封指定 IP 并清零失败计数
& $g whitelist list --json            # 查看静态与 DDNS 白名单
& $g whitelist add 1.2.3.4/32 --json  # 热添加静态白名单
& $g mode observe --json              # 切回观察模式（不断现有 RDP）
& $g mode enforce --json              # 切换为正式拦截模式（不断现有 RDP）
& $g config reload --json             # 手动修改 npc-guard.json 后热加载
```

### 2. 干净卸载

```powershell
# 仅卸载 NpcGuard 服务（保留 Npc 服务与配置）
.\scripts\Uninstall-NpcGuard.ps1 -InstallDir "C:\nps" -RestoreEventLogSize

# 同时卸载 NpcGuard 与 Npc 两个系统服务
.\scripts\Uninstall-NpcGuard.ps1 -InstallDir "C:\nps" -UninstallNpcService -RestoreEventLogSize
```

---

## 七、从源码自行编译

仓库包含全部源码与协议契约文档：

* `src/npc-guard/`：C++20 Windows 守护服务与 CLI（运行 `.\src\npc-guard\build.ps1`，需安装 Visual Studio Build Tools C++ x64 工具链）。
* `src/npc-guard-ui/`：C++20 纯原生 Win32 桌面控制台（运行 `.\src\npc-guard-ui\build.ps1`）。
* `third_party/nps` + `src/npc-patch/`：通过 Git Submodule 固定上游 `ehang-io/nps` `v0.26.9`（`a8a0a1d`），并提供标准统一补丁 [nps-v0.26.9-guard.patch](src/npc-patch/nps-v0.26.9-guard.patch) 与一键构建脚本 [build-npc.ps1](src/npc-patch/build-npc.ps1)（同时保留 `src/npc-patch/client/` 下的完整源码文件以便查阅）。克隆仓库后直接运行：
  ```powershell
  # 拉取子模块（如克隆时未带 --recurse-submodules，build-npc.ps1 也会自动初始化）
  git submodule update --init --depth 1 third_party/nps

  # 自动复制干净的上游 v0.26.9 → git apply 打补丁 → go vet → 编译 build\npc.exe
  .\src\npc-patch\build-npc.ps1
  ```
* `contracts/`：共享内存二进制布局契约（[MMF-Contract.md](contracts/MMF-Contract.md)、[mmf_contract.h](contracts/mmf_contract.h)）与 CLI 契约（[CLI-Contract.md](contracts/CLI-Contract.md)）。

## 八、版本更新历史（Changelog）

完整变更记录见 [CHANGELOG.md](CHANGELOG.md)：

* **V4.4.0（2026-12-14）**：根治 Windows RDP 客户端预协商短连接导致的 `slow_scan_ban` 误封——仅对 `Slow` 路径引入可配置有界延迟结算宽限期（`slow_scan_grace_ms`，默认 `5000ms`），新增 `LocalSessionManager/Operational` Event `21`/`25` 可选订阅并通过既有 `ActivityID` 精确归因已认证公网 IP，抑制时间窗口匹配的待定探针短连接及最多 1 条对应 `Burst` 探针，保持 `Burst`/`dist_subnet`/`dist_storm` 即时拦截并封堵未认证空长连接绕过。
* **V4.3.0（2026-12-09）**：升级四道防线全景防护——新增 24h 持久化慢速 140 爆破（`slow_auth_guard`）、24h 持久化慢速单 IP 扫描（`slow_scan_guard`）、同 `/24`（IPv6 `/64`）与全局风暴分布式联动（`dist_scan_guard`）；加固 `Security 4625` 锁号识别、`Event 131` ±2s 时间锚容差、`state.json` 原子写盘重试、SCM `5s/15s/60s` 崩溃自启与双粒度 15 分钟自动回滚脚本。
* **V4.1.0（2026-12-08）**：升级 MMF Schema v2（新增 64 路分片锁 `ShortConnRing`），引入单 IP 突发短连接扫描限流（`scan_guard`）与零重启热下发微延迟 Tarpit（`micro_delay`），接入上游 `ehang-io/nps v0.26.9` Git Submodule 补丁构建体系。
* **V4.0.0（2026-12-07）**：初始发布——基于 MMF v1 + SeqLock 的纯内网零入侵 RDP 防扫描与阶梯封禁系统，支持 `RdpCoreTS 131/140` 与 `Security 4740` 真实公网 IP 归因、Fail-Open 保活、静态/DDNS 白名单及纯原生 Win32 桌面控制台 `npc-guard-ui.exe`。

## 九、许可证

本项目基于 [MIT License](LICENSE) 开源。`src/npc-patch/` 涉及的 NPS 上游代码遵循原项目许可协议。
