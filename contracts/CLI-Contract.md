# NPC-Guard CLI 与管理管道契约（Step 1 定稿）

## 1. 管理命名管道
- 管道名：`\\.\pipe\NpcGuardAdmin`（沙箱测试可通过环境变量 `NPC_GUARD_PIPE_SUFFIX` 隔离）。
- 权限 ACL：仅 `NT AUTHORITY\SYSTEM` 与 `BUILTIN\Administrators` 读写（`D:P(A;;GA;;;SY)(A;;GA;;;BA)`），创建时启用 `PIPE_REJECT_REMOTE_CLIENTS`。
- 帧协议：4 字节小端无符号长度前缀（上限 `1 MiB`）+ UTF-8 JSON 负载。
- 请求格式：`{"cmd":"<subcommand>","args":{...},"req_id":"..."}`
- 响应格式：`{"ok":true|false,"code":<exit_code>,"error":"...","data":{...}}`

## 2. 统一退出码（Exit Codes）
| 退出码 | 含义 |
|---|---|
| `0` | 成功 |
| `1` | 通用运行时错误 / 未知故障 |
| `2` | 命令行参数或配置语法校验失败 |
| `3` | 权限不足（非管理员或管道 ACL 拒绝） |
| `4` | 守护服务未运行或管道连接超时 |
| `5` | 目标对象不存在（如 `unban` 时该 IP 未在封禁表） |
| `6` | 服务处于降级/只读保护状态，请求被拒绝 |

## 3. 子命令规范（所有查询与管理命令均支持 `--json`）
| 命令 | 功能 | 关键返回字段（`--json`） |
|---|---|---|
| `npc-guard service run` | SCM 服务主入口（非交互） | N/A |
| `npc-guard service install` / `uninstall` | 安装/卸载 `NpcGuard` Windows 服务 | `service_state` |
| `npc-guard status [--json]` | 查看健康状态、模式、锁号窗、资源与拦截计数 | `mode` (`observe`\|`enforce`), `uptime_sec`, `lockout_guard_active`, `lockout_guard_until_utc`, `active_bans`, `whitelist_count`, `mmf_ban_seq`, `npc_pid`, `npc_blocked_total`, `npc_allowed_total`, `npc_active_conns`, `npc_peak_conns`, `events_131_total`, `events_140_total`, `events_4740_total`, `events_4625_enabled_user`, `skipped_ambiguous`, `log_level`, `diag_until_utc`, `private_commit_bytes` |
| `npc-guard bans list [--json]` | 列出当前活跃封禁名单 | `bans: [{ip, family, level, strike_count, banned_at_utc, expires_at_utc, is_lockout_cooldown}]` |
| `npc-guard unban <IP> [--json]` | 解封指定 IP 并同步清零失败计数与复发等级 | `ip`, `removed` (`true`\|`false`) |
| `npc-guard whitelist list\|add\|remove <IP\|CIDR> [--json]` | 查看/增删静态白名单 | `static_entries`, `ddns_entries` |
| `npc-guard mode <observe\|enforce> [--json]` | 切换观察/拦截模式（热生效，立即刷新 MMF） | `previous_mode`, `current_mode` |
| `npc-guard config check [--path <file>] [--json]` | 离线校验配置文件合法性 | `valid`, `warnings`, `errors` |
| `npc-guard config reload [--json]` | 热加载配置文件并刷新 MMF 快照 | `reloaded`, `mode`, `log_level` |
| *(管理管道)* `config.get` | 读取服务端当前完整生效配置（供 `npc-guard-ui.exe` 使用） | 完整 `npc-guard.json` 字段对象 |
| *(管理管道)* `config.update` | 经服务端鉴权与合法性校验后热更新配置、原子落盘并刷新 MMF（降级只读期拒绝，返回码 `6`） | 更新后的完整配置字段对象 |
| `npc-guard diag start --minutes <N> [--json]` | 限时开启 C 档逐连接诊断（1..120 分钟，到期自动回落） | `log_level`, `diag_until_utc` |
| `npc-guard diag stop [--json]` | 立即停止 C 档诊断并回落配置档位 | `log_level` |

## 4. 配置文件格式（`npc-guard.json`）
```json
{
  "mode": "observe",
  "protected_ports": [3389],
  "log_level": "A",
  "log_retention_days": 30,
  "log_max_total_mib": 32,
  "threshold_strikes": 5,
  "strike_window_minutes": 10,
  "debounce_seconds": 3,
  "first_ban_hours": 24,
  "second_ban_days": 7,
  "max_ban_days": 90,
  "recurrence_window_hours": 24,
  "lockout_guard_minutes": 30,
  "static_whitelist": [],
  "ddns_whitelist_domains": [],
  "ddns_refresh_seconds": 90,
  "micro_delay_enabled": false,
  "micro_delay_min_ms": 250,
  "micro_delay_max_ms": 400,
  "micro_delay_max_slots": 12
}
```
