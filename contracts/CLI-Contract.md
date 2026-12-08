# NPC-Guard CLI and Admin Pipe Contract V4.1

The administrative pipe is `\\.\pipe\NpcGuardAdmin`; requests and responses are length-prefixed UTF-8 JSON. Exit code 2 means invalid command arguments or configuration validation failure.

## Scan configuration

`config.get` returns the complete effective configuration. `config.update` accepts these keys and validates them before persisting:

| Key | Type | Default | Validation |
|---|---|---:|---|
| `scan_guard_enabled` | boolean | `false` | Boolean only |
| `scan_short_conn_max_ms` | integer | `3000` | 100–60,000 |
| `scan_window_seconds` | integer | `60` | 10–3,600 |
| `scan_threshold_count` | integer | `8` | 3–200 |
| `scan_debounce_ms` | integer | `250` | 0–5,000 |
| `scan_ban_hours` | integer | `6` | 1–720 and ≤ `max_ban_days × 24` |

Invalid values are rejected with code 2. A successful `config.update` applies the new effective values and immediately republishes the BanSnapshot. `config.reload` also reloads and immediately republishes the snapshot.

## Status JSON

`npc-guard status --json` includes existing status fields plus the following exact fields emitted by the service:

- `micro_delay_enabled` (boolean), `micro_delay_min_ms`, `micro_delay_max_ms`, `micro_delay_max_slots`
- `active_delay_slots`, `delay_slot_overflows`
- `scan_guard_enabled` (boolean), `scan_short_conn_max_ms`, `scan_window_seconds`, `scan_threshold_count`, `scan_debounce_ms`, `scan_ban_hours`
- `short_conn_total`, `short_conn_ring_overflows`, `scan_bans_total`, `scan_would_ban_total`

Counters are numeric. The text status command formats micro-delay utilization and scan-guard counters from these same status values.

## Relevant admin commands

- `config.get`: returns the complete effective configuration object.
- `config.update`: validates, persists, applies, republishes the snapshot, and returns the updated complete configuration object.
- `config.reload`: reloads the config file and republishes the snapshot; response includes `reloaded`, `mode`, and `log_level`.
- `status`: returns health and runtime counters; `status --json` exposes the fields listed above.