# NPC-Guard MMF 二进制协议契约（Step 1 定稿）

对应 C/C++ 权威头文件：[mmf_contract.h](file:///E:/ai学习/NPS防扫描补丁系统/contracts/mmf_contract.h)

## 1. 共享对象命名与安全边界
- 两块 MMF 均由系统页文件支撑（`CreateFileMappingW(INVALID_HANDLE_VALUE, ...)`，纯内存零磁盘落盘）。
- 默认对象名：
  - `Local\NpcGuardBanSnapshot`（固定 `262,144` 字节 = `256 KiB`）：`npc-guard` 单写 / `npc.exe` 只读。
  - `Local\NpcGuardConnSlots`（固定 `8,388,672` 字节 = `64 B + 65536 × 2 × 64 B`，按需物理页提交）：`npc.exe` 单写 / `npc-guard` 只读。
- 沙箱测试隔离：仅在显式设置环境变量 `NPC_GUARD_MMF_SUFFIX` 时附加后缀（生产服务不设置此变量）。
- 生产 SDDL ACL：`D:P(A;;GA;;;SY)(A;;GA;;;BA)`（仅 `NT AUTHORITY\SYSTEM` 与 `BUILTIN\Administrators` 可访问）。

## 2. SeqLock 无锁读写协议（防撕裂与写者崩溃恢复）
### 2.1 `Local\NpcGuardBanSnapshot`
- **写者（`npc-guard.exe`，单线程发布）**：
  1. 若 `seq_lock` 为偶数，原子加 1 变为奇数（`release` 语义）。
  2. 写入排序后的 `whitelist`（按 `(addr_family, ip, prefix_len)` 升序）和 `bans`（按 `(addr_family, ip)` 升序），更新 `flags`、`publish_qpc`、`lease_qpc`、`qpc_freq`、`whitelist_count`、`ban_count`。
  3. 内存屏障（`release`）后将 `seq_lock` 原子加 1 变为偶数。
  4. 正常运行时每 **10 秒** 至少刷新一次 `publish_qpc`；服务停止或故障退出时立即置位 `NPC_GUARD_FLAG_REVOKED` 并发布。
- **读者（`npc.exe`，多线程只读热路径）**：
  1. 最多重试 `4` 次（有界自旋）：
     - 原子读取 `s1 = seq_lock`（`acquire`）。若 `s1` 为奇数则退让重试。
     - 读取 `magic`、`schema_version`、`flags`、`publish_qpc`、`lease_qpc`、`qpc_freq`、`whitelist_count`、`ban_count`。
     - 校验 `magic == 0x4E504742`、`schema_version == 1`、`!(flags & REVOKED)`、`flags & ENFORCE`、`now_qpc >= publish_qpc` 且 `(now_qpc - publish_qpc) <= lease_qpc`、`whitelist_count <= 512`、`ban_count <= 7680`。任意一项不满足则立即 **Fail-Open 放行**。
     - 先查白名单（CIDR 前缀匹配），命中则标记 `allow`；否则在有序 `bans` 数组中二分查找 `(addr_family, ip)`，若命中且 `now_qpc < expire_qpc` 则标记 `block`。
     - 内存屏障（`acquire`）后再次原子读取 `s2 = seq_lock`。若 `s1 == s2` 且均为偶数，本次读一致，采纳判定结果；否则重试。
  2. 若 `4` 次重试均未得到一致偶数（例如写者写入途中崩溃停在奇数），立即 **Fail-Open 放行**。

### 2.2 `Local\NpcGuardConnSlots`
- 端口 `p`（`0..65535`）对应两个交替槽位：`slot_idx = p * 2 + (gen_toggle & 1)`，每槽 64 字节（单缓存行对齐，消除伪共享）。
- **写者（`npc.exe`）**：
  - 拨通本机受保护端口（默认 `3389`）后，取本地 TCP 源端口 `p`，在两槽中选择较旧槽位（优先 `EMPTY` 或已 `CLOSED` 且 `end_qpc` 更早者）：
    1. `seq_lock` 原子加 1（奇数）。
    2. 写入 `conn_generation`（进程内单调递增 `>= 1`）、`start_qpc`、`end_qpc = 0`、`visitor_ip`、`addr_family`、`state = OPEN`、`target_port`。
    3. `seq_lock` 原子加 1（偶数）。
  - 连接关闭时，对该槽再次用 `seq_lock` 奇数→写入 `end_qpc` 与 `state = CLOSED`→偶数更新。
- **读者（`npc-guard.exe`）**：
  - 收到 `RdpCoreTS Event 140` 并经 `Event 131` 找到 `local_src_port = p` 后，分别用有界 SeqLock（最多 4 次重试）读取 `slots[p*2]` 和 `slots[p*2+1]`。
  - 仅当两槽中**恰好有 1 个槽位**满足时间生命周期吻合（`start_qpc <= event_qpc` 且 `end_qpc == 0 || event_qpc <= end_qpc + tolerance_qpc`）且无端口复用歧义时，归因到该槽的 `visitor_ip` 与 `conn_generation`；否则记为 `insufficient_evidence` 跳过。

## 3. IP 规范化规则
- IPv4 映射地址 `::ffff:a.b.c.d` 一律还原为 `addr_family = 4`，`ip[0..3] = a,b,c,d`，`ip[4..15] = 0`。
- 纯 IPv6 地址存为 `addr_family = 6`，`ip[0..15]` 为标准 16 字节网络字节序。
- 回环（`127.0.0.0/8`、`::1`）、未指定地址、私网/链路本地地址不入封禁表。
