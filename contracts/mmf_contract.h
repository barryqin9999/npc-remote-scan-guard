#pragma once
/*
 * NPC-Guard Dual-MMF Binary Contract (V4.1, Schema Version 2)
 * Shared by C++20 (npc-guard.exe, MSVC x64) and Go (npc.exe, amd64).
 * Little-endian, x86-64, 8/64-byte aligned, Windows QPC monotonic ticks.
 */
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define NPC_GUARD_BAN_MMF_NAME_W            L"Local\\NpcGuardBanSnapshot"
#define NPC_GUARD_CONN_MMF_NAME_W           L"Local\\NpcGuardConnSlots"

#define NPC_GUARD_BAN_MAGIC                 0x4E504742u /* 'NPGB' */
#define NPC_GUARD_CONN_MAGIC                0x4E504743u /* 'NPGC' */
#define NPC_GUARD_SHORT_RING_MAGIC          0x4E505352u /* 'NPSR' */
#define NPC_GUARD_SCHEMA_VERSION_V1         1u
#define NPC_GUARD_SCHEMA_VERSION            2u

#define NPC_GUARD_BAN_MMF_SIZE              262144u     /* 256 KiB exact */
#define NPC_GUARD_MAX_WHITELIST             512u
#define NPC_GUARD_MAX_BANS                  7680u

#define NPC_GUARD_PORT_COUNT                65536u
#define NPC_GUARD_SLOTS_PER_PORT            2u
#define NPC_GUARD_SHORT_RING_CAPACITY       1024u       /* power of two */
#define NPC_GUARD_SHORT_RING_MASK           (NPC_GUARD_SHORT_RING_CAPACITY - 1u)

#define NPC_GUARD_AF_NONE                   0u
#define NPC_GUARD_AF_IPV4                   4u
#define NPC_GUARD_AF_IPV6                   6u

/* BanSnapshotHeader.flags bitmask */
#define NPC_GUARD_FLAG_ENFORCE              (1u << 0)   /* 0 = observe, 1 = enforce */
#define NPC_GUARD_FLAG_REVOKED              (1u << 1)   /* 1 = actively revoked on stop */
#define NPC_GUARD_FLAG_LOCKOUT_GUARD        (1u << 2)   /* 1 = 4740/4625 lockout guard active */
#define NPC_GUARD_FLAG_MICRO_DELAY          (1u << 3)   /* 1 = micro-delay tarpit enabled */
#define NPC_GUARD_FLAG_SCAN_GUARD           (1u << 4)   /* 1 = short-conn scan ring enabled */

/* ConnSlot.state values */
#define NPC_GUARD_CONN_EMPTY                0u
#define NPC_GUARD_CONN_OPEN                 1u
#define NPC_GUARD_CONN_CLOSED               2u

/* 1. Local\NpcGuardBanSnapshot (256 KiB, npc-guard single writer / npc.exe read-only) */
typedef struct NpcGuardBanSnapshotHeader {
    uint32_t magic;                  /* offset 0:  NPC_GUARD_BAN_MAGIC */
    uint16_t schema_version;         /* offset 4:  NPC_GUARD_SCHEMA_VERSION (2) */
    uint16_t flags;                  /* offset 6:  NPC_GUARD_FLAG_* */
    uint64_t seq_lock;               /* offset 8:  even=stable, odd=writing */
    uint64_t publish_qpc;            /* offset 16: QPC timestamp of last healthy publish */
    uint64_t lease_qpc;              /* offset 24: QPC ticks for 60s lease (qpc_freq * 60) */
    uint64_t qpc_freq;               /* offset 32: QueryPerformanceFrequency */
    uint32_t whitelist_count;        /* offset 40: <= NPC_GUARD_MAX_WHITELIST */
    uint32_t ban_count;              /* offset 44: <= NPC_GUARD_MAX_BANS */
    uint32_t whitelist_offset;       /* offset 48: byte offset to NpcGuardWhitelistEntry[] (64) */
    uint32_t ban_offset;             /* offset 52: byte offset to NpcGuardBanEntry[] (12352) */
    uint16_t micro_delay_min_ms;     /* offset 56: 0..2000 (default 250) */
    uint16_t micro_delay_max_ms;     /* offset 58: 0..2000 (default 400, min <= max) */
    uint16_t micro_delay_max_slots;  /* offset 60: 0..32 (default 12) */
    uint16_t scan_short_conn_max_ms; /* offset 62: 0 (off) or 100..60000 (default 3000) */
} NpcGuardBanSnapshotHeader;         /* size = 64 bytes */

typedef struct NpcGuardWhitelistEntry {
    uint8_t  addr_family;            /* offset 0:  4 (IPv4) or 6 (IPv6) */
    uint8_t  prefix_len;             /* offset 1:  0..32 (IPv4) or 0..128 (IPv6) */
    uint16_t reserved1;              /* offset 2:  0 */
    uint32_t reserved2;              /* offset 4:  0 */
    uint8_t  ip[16];                 /* offset 8:  network byte order; IPv4 in [0..3], [4..15]=0 */
} NpcGuardWhitelistEntry;            /* size = 24 bytes */

typedef struct NpcGuardBanEntry {
    uint8_t  addr_family;            /* offset 0:  4 (IPv4) or 6 (IPv6) */
    uint8_t  reserved[7];            /* offset 1:  0 */
    uint8_t  ip[16];                 /* offset 8:  network byte order; IPv4 in [0..3], [4..15]=0 */
    uint64_t expire_qpc;             /* offset 24: QPC tick deadline; expired if now_qpc >= expire_qpc */
} NpcGuardBanEntry;                  /* size = 32 bytes */

#define NPC_GUARD_WHITELIST_OFFSET          64u
#define NPC_GUARD_BAN_OFFSET                (NPC_GUARD_WHITELIST_OFFSET + NPC_GUARD_MAX_WHITELIST * 24u) /* 12352 */

/* 2. Local\NpcGuardConnSlots (npc.exe writer / npc-guard read-only, 8,454,272 bytes) */
typedef struct NpcGuardConnSlotsHeader {
    uint32_t magic;                  /* offset 0:  NPC_GUARD_CONN_MAGIC */
    uint16_t schema_version;         /* offset 4:  NPC_GUARD_SCHEMA_VERSION (2) */
    uint16_t slots_per_port;         /* offset 6:  NPC_GUARD_SLOTS_PER_PORT (2) */
    uint32_t slot_size;              /* offset 8:  64 */
    uint32_t writer_pid;             /* offset 12: PID of npc.exe */
    uint64_t qpc_freq;               /* offset 16: QueryPerformanceFrequency */
    uint64_t start_qpc;              /* offset 24: QPC when npc.exe initialized MMF */
    uint64_t blocked_total;          /* offset 32: atomic counter of blocked connections */
    uint64_t allowed_total;          /* offset 40: atomic counter of allowed protected connections */
    uint32_t active_protected_conns; /* offset 48: atomic current active protected tunnels */
    uint32_t peak_protected_conns;   /* offset 52: atomic peak active protected tunnels */
    uint32_t active_delay_slots;     /* offset 56: atomic current micro-delay slots in use */
    uint32_t delay_slot_overflows;   /* offset 60: atomic count of 0ms closes due to slot cap */
} NpcGuardConnSlotsHeader;           /* size = 64 bytes */

typedef struct NpcGuardConnSlot {
    uint64_t seq_lock;               /* offset 0:  even=stable, odd=writing */
    uint64_t conn_generation;        /* offset 8:  strictly increasing per-process connection ID (>= 1) */
    uint64_t start_qpc;              /* offset 16: QPC when local 3389 dial succeeded */
    uint64_t end_qpc;                /* offset 24: 0 while open; QPC when connection closed */
    uint8_t  visitor_ip[16];         /* offset 32: network byte order; IPv4 in [0..3], [4..15]=0 */
    uint8_t  addr_family;            /* offset 48: 0=empty, 4=IPv4, 6=IPv6 */
    uint8_t  state;                  /* offset 49: NPC_GUARD_CONN_* */
    uint16_t target_port;            /* offset 50: protected target port (e.g. 3389) */
    uint32_t reserved0;              /* offset 52: 0 */
    uint64_t reserved1;              /* offset 56: 0 */
} NpcGuardConnSlot;                  /* size = 64 bytes (1 cache line) */

typedef struct NpcGuardShortConnRingHeader {
    uint32_t ring_magic;             /* offset 0:  NPC_GUARD_SHORT_RING_MAGIC ('NPSR') */
    uint32_t ring_capacity;          /* offset 4:  NPC_GUARD_SHORT_RING_CAPACITY (1024) */
    uint64_t write_seq;              /* offset 8:  monotonically increasing ticket seq (starts at 0) */
    uint64_t total_pushed;           /* offset 16: total short-connection events pushed */
    uint8_t  reserved[40];           /* offset 24..63: zero-padded to cache line */
} NpcGuardShortConnRingHeader;       /* size = 64 bytes */

typedef struct NpcGuardShortConnEntry {
    uint64_t published_seq;          /* offset 0:  0 while writing; Release-stored ticket seq (>= 1) */
    uint64_t conn_generation;        /* offset 8:  guardConnection.generation for Event 140 dedup */
    uint64_t start_qpc;              /* offset 16: QPC when protected target dial succeeded */
    uint64_t end_qpc;                /* offset 24: QPC when connection closed */
    uint8_t  visitor_ip[16];         /* offset 32: network byte order; IPv4 in [0..3], [4..15]=0 */
    uint8_t  addr_family;            /* offset 48: 4 (IPv4) or 6 (IPv6) */
    uint8_t  flags;                  /* offset 49: reserved (0) */
    uint16_t target_port;            /* offset 50: protected target port (e.g. 3389) */
    uint16_t local_port;             /* offset 52: local ephemeral source port */
    uint16_t duration_ms;            /* offset 54: saturated duration in milliseconds */
    uint64_t reserved;               /* offset 56: 0 */
} NpcGuardShortConnEntry;            /* size = 64 bytes (1 cache line) */

#define NPC_GUARD_CONN_SLOTS_OFFSET         64u
#define NPC_GUARD_CONN_MMF_SIZE_V1          (NPC_GUARD_CONN_SLOTS_OFFSET + NPC_GUARD_PORT_COUNT * NPC_GUARD_SLOTS_PER_PORT * 64u) /* 8,388,672 */
#define NPC_GUARD_SHORT_RING_HEADER_OFFSET  NPC_GUARD_CONN_MMF_SIZE_V1                                                             /* 8,388,672 */
#define NPC_GUARD_SHORT_RING_ENTRIES_OFFSET (NPC_GUARD_SHORT_RING_HEADER_OFFSET + 64u)                                             /* 8,388,736 */
#define NPC_GUARD_CONN_MMF_SIZE             (NPC_GUARD_SHORT_RING_ENTRIES_OFFSET + NPC_GUARD_SHORT_RING_CAPACITY * 64u)            /* 8,454,272 */

#ifdef __cplusplus
static_assert(sizeof(NpcGuardBanSnapshotHeader) == 64 && offsetof(NpcGuardBanSnapshotHeader, micro_delay_min_ms) == 56 &&
              offsetof(NpcGuardBanSnapshotHeader, micro_delay_max_ms) == 58 && offsetof(NpcGuardBanSnapshotHeader, micro_delay_max_slots) == 60 &&
              offsetof(NpcGuardBanSnapshotHeader, scan_short_conn_max_ms) == 62, "BanSnapshotHeader layout mismatch");
static_assert(sizeof(NpcGuardWhitelistEntry) == 24 && sizeof(NpcGuardBanEntry) == 32, "BanSnapshot entry size mismatch");
static_assert(NPC_GUARD_BAN_OFFSET + NPC_GUARD_MAX_BANS * sizeof(NpcGuardBanEntry) <= NPC_GUARD_BAN_MMF_SIZE, "BanSnapshot exceeds 256 KiB");
static_assert(sizeof(NpcGuardConnSlotsHeader) == 64 && sizeof(NpcGuardConnSlot) == 64, "ConnSlots layout mismatch");
static_assert(sizeof(NpcGuardShortConnRingHeader) == 64 && offsetof(NpcGuardShortConnRingHeader, write_seq) == 8 &&
              offsetof(NpcGuardShortConnRingHeader, total_pushed) == 16 && offsetof(NpcGuardShortConnRingHeader, reserved) == 24, "ShortConnRingHeader layout mismatch");
static_assert(sizeof(NpcGuardShortConnEntry) == 64 && offsetof(NpcGuardShortConnEntry, conn_generation) == 8 &&
              offsetof(NpcGuardShortConnEntry, visitor_ip) == 32 && offsetof(NpcGuardShortConnEntry, addr_family) == 48 &&
              offsetof(NpcGuardShortConnEntry, target_port) == 50 && offsetof(NpcGuardShortConnEntry, local_port) == 52 &&
              offsetof(NpcGuardShortConnEntry, duration_ms) == 54 && offsetof(NpcGuardShortConnEntry, reserved) == 56, "ShortConnEntry layout mismatch");
static_assert(NPC_GUARD_CONN_MMF_SIZE_V1 == 8388672u && NPC_GUARD_SHORT_RING_HEADER_OFFSET == 8388672u &&
              NPC_GUARD_SHORT_RING_ENTRIES_OFFSET == 8388736u && NPC_GUARD_CONN_MMF_SIZE == 8454272u &&
              (NPC_GUARD_SHORT_RING_CAPACITY & NPC_GUARD_SHORT_RING_MASK) == 0u, "ConnSlots V2 size/offset mismatch");
}
#endif
