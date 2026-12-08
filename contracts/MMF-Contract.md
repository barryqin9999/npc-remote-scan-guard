# NPC-Guard MMF Binary Contract V4.1

Authoritative layout: `contracts/mmf_contract.h`. Little-endian x64; all shared structures are cache-line aligned. Schema version is **2**.

## BanSnapshot

`Local\\NpcGuardBanSnapshot` is exactly 262,144 bytes (256 KiB), written by `npc-guard.exe`, read by `npc.exe`.

### `NpcGuardBanSnapshotHeader` (64 bytes)

| Offset | Size | Field | Contract |
|---:|---:|---|---|
| 0 | 4 | `magic` | `0x4E504742` (`NPGB`) |
| 4 | 2 | `schema_version` | `2` |
| 6 | 2 | `flags` | bit 0 `ENFORCE`; bit 1 `REVOKED`; bit 2 `LOCKOUT_GUARD`; bit 3 `MICRO_DELAY`; bit 4 `SCAN_GUARD` |
| 8 | 8 | `seq_lock` | even stable, odd write in progress |
| 16 | 8 | `publish_qpc` | last healthy snapshot publish QPC |
| 24 | 8 | `lease_qpc` | lease duration in QPC ticks (frequency × 60) |
| 32 | 8 | `qpc_freq` | QPC frequency |
| 40 | 4 | `whitelist_count` | maximum 512 |
| 44 | 4 | `ban_count` | maximum 7,680 |
| 48 | 4 | `whitelist_offset` | 64 |
| 52 | 4 | `ban_offset` | 12,352 |
| 56 | 2 | `micro_delay_min_ms` | 0–2,000; default 250 |
| 58 | 2 | `micro_delay_max_ms` | 0–2,000; default 400; min ≤ max |
| 60 | 2 | `micro_delay_max_slots` | 0–32; default 12 |
| 62 | 2 | `scan_short_conn_max_ms` | 100–60,000; default 3,000 |

Whitelist entries are 24 bytes (512 maximum); ban entries are 32 bytes (7,680 maximum). Their offsets are 64 and 12,352 respectively.

## ConnSlots V2

`Local\\NpcGuardConnSlots` is **8,454,272 bytes**. `NpcGuardConnSlotsHeader` and each `NpcGuardConnSlot` remain 64 bytes. The V1 region from offset 0 through 8,388,671 is unchanged: 64-byte header followed by 65,536 × 2 64-byte port slots.

| Offset | Size | Region |
|---:|---:|---|
| 0 | 8,388,672 | V1 header and port-slot area, unchanged |
| 8,388,672 | 64 | `NpcGuardShortConnRingHeader` |
| 8,388,736 | 65,536 | `NpcGuardShortConnEntry[1024]`, 64 bytes each; ends at 8,454,271 |
| — | 8,454,272 | Total mapping size |

Ring header fields: `ring_magic` offset 0 = `0x4E505352` (`NPSR`); `ring_capacity` offset 4 = 1,024; `write_seq` offset 8; `total_pushed` offset 16; reserved bytes offset 24–63.

Each entry is 64 bytes: `published_seq` offset 0, `conn_generation` 8, `start_qpc` 16, `end_qpc` 24, `visitor_ip[16]` 32, `addr_family` 48, `flags` 49, `target_port` 50, `local_port` 52, `duration_ms` 54, `reserved` 56.

## Short-connection ring publication and compatibility

The producer is MPSC. Producers reserve monotonically increasing tickets with atomic `write_seq`, then serialize access to the target ring slot using one of 64 shard locks (ticket/slot shard). After writing the complete payload, the producer release-publishes its ticket in `published_seq`. The consumer checks the expected sequence with acquire semantics before reading and validates the sequence again; unpublished, overwritten, or inconsistent entries are skipped without blocking. This published-sequence protocol prevents torn reads while allowing the consumer to continue.

During V1/V2 rolling upgrades, the existing V1 port-slot area stays byte-for-byte compatible. A V4 guard detecting a V1 mapping or a mapping too short for the extension gracefully disables ring consumption and continues existing Event 131/140 protections. A V4 client requiring schema 2 treats a mismatched BanSnapshot as Fail-Open. Ring initialization/validation failures disable only ring-based scan detection (Fail-Open); they do not disable established protections.