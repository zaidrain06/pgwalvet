# pgwalvet

**Zero-Postgres binary PostgreSQL 8KB heap page, SIMD FNV-1a data checksum, MVCC tuple header, and WAL Castagnoli CRC-32C inspector in Rust (CLI + SARIF 2.1.0 + Live WebAssembly Memory Grid Simulator).**

- **Live WebAssembly 8KB Memory Grid & WAL Simulator:** [https://zaidrain06.github.io/pgwalvet/](https://zaidrain06.github.io/pgwalvet/)
- **Architecture & Empirical PG 16.16 Deep-Dive (`525.7 MiB/s` WAL & `2,699`-Block `pageinspect` Parity):** [https://zaidrain06.github.io/pgwalvet.html](https://zaidrain06.github.io/pgwalvet.html)
- **PostgreSQL Systems Engineering Suite:**
  - Migration-Time (`Go`): [pglockvet](https://github.com/zaidrain06/pglockvet) — Catalog-aware DDL lock-queue impact analyzer
  - Storage-Time (`Rust`): **pgwalvet** — Binary 8KB heap page, SIMD FNV-1a checksum, MVCC & WAL CRC-32C inspector
  - Runtime / Wire-Time (`Rust` + `Tokio`): [pgwire-fault](https://github.com/zaidrain06/pgwire-fault) — L7 `pgwire` v3 SQLSTATE fault injection & pool resilience proxy

---

## Why `pgwalvet`?

Inspecting corrupted data pages (`torn writes`), verifying offline backup block checksums, auditing dead-tuple MVCC bloat, or validating `pg_wal` segment streams normally requires booting a matching PostgreSQL server with `pageinspect` / `pg_waldump`.

`pgwalvet` decodes PostgreSQL on-disk storage formats directly in pure memory-safe Rust with **zero `libpq` or PostgreSQL server dependencies**, and compiles the exact same Rust crate (`pgwalvet-core`) to `wasm32-unknown-unknown` for client-side binary inspection in the browser.

## Capabilities

| Subsystem | Exact Binary Format Decoded | Rule / Check |
| :--- | :--- | :--- |
| **8KB Data Checksum** | `src/include/storage/checksum_impl.h` 32-lane parallel FNV-1a + `blkno` fold | `WV002` torn-page / bit-rot detection |
| **Heap Page Geometry** | `PageHeaderData` (`pd_lsn`, `pd_lower`, `pd_upper`, `pd_special`, layout v4) | `WV003` / `WV004` corrupt bounds guard |
| **MVCC & HOT Chains** | `ItemIdData` (`LP_NORMAL`, `LP_REDIRECT`, `LP_DEAD`) + `HeapTupleHeaderData` (`xmin`, `xmax`, `ctid`, `t_infomask`, `HEAP_HOT_UPDATED`, `HEAP_ONLY_TUPLE`) | `WV005` dead-tuple bloat audit |
| **WAL Stream (`pg_wal`)** | `XLogPageHeaderData` (PG 13-18 magic numbers, continuation records) + `XLogRecord` Castagnoli CRC-32C & `xl_prev` LSN chain | `WV101`-`WV104` WAL stream integrity |
| **CI / Security Output** | `text`, structured `json`, and GitHub Code Scanning `SARIF 2.1.0` | Non-zero exit on storage corruption |

## Quick Start (CLI)

```bash
# Inspect an 8KB heap relation file (e.g. base/16384/24576)
pgwalvet inspect ./fixtures/pg16_orders_heap.page --format text

# Inspect a PostgreSQL 16 WAL segment stream and verify all XLogRecord CRC-32C checksums
pgwalvet inspect ./fixtures/pg16_wal_64k.wal --format text

# Emit SARIF 2.1.0 diagnostics (exits 1 on torn page / checksum mismatch)
pgwalvet inspect ./fixtures/pg16_corrupted_torn.page --format sarif
```

### Verified Against Real PostgreSQL 16.16 Disk Artifacts

```text
$ pgwalvet inspect fixtures/pg16_orders_heap.page --format text
pgwalvet: Heap Relation (8192 bytes, 1 pages)
  [Block 0] LSN=0/01778DB8 checksum=0xcf7b (computed=0xcf7b, valid=true) lower=196 upper=2968 free=2772B live=21 dead=22 hot=8 bloat=30.35%

$ pgwalvet inspect fixtures/pg16_wal_64k.wal --format text
pgwalvet: WAL Segment (PostgreSQL 16 / magic=0xD113, tli=1, start_lsn=0/01000000, pages=8, records=9, valid_crc=9, invalid_crc=0)
```

### Empirical Benchmark (100,000-Row PostgreSQL 16.16 Table & 16 MiB WAL Segment)

| Metric / Invariant | PostgreSQL 16 (`pageinspect` / `pg_checksums`) | `pgwalvet v0.1.0` (Offline Binary Scan) |
| :--- | :--- | :--- |
| Relation Size & 8 KB Blocks | `22,110,208 B` (`2,699` blocks) | `22,110,208 B` (`2,699` blocks — **Exact Match**) |
| 32-Lane SIMD FNV-1a Checksums | `2,699 / 2,699` valid (`0` bad; Blk 0=`0x55ff`, Blk 42=`0x2b16`) | `2,699 / 2,699` valid (Blk 0=`0x55ff`, Blk 42=`0x2b16`) |
| Line Pointers & HOT Chains | `125,000` line pointers (`8` redirects, `6,248` HOT-updated, `6,256` heap-only) | `125,000` line pointers (`8` redirects, `6,248` HOT-updated, `6,256` heap-only) |
| 22.1 MB Heap Scan Speed | Requires running Postgres server | **`253.09 ms` median (`83.3 MiB/s`)**, zero server |
| 16.0 MiB `pg_wal` Segment (`0xD113`) | `2,048` WAL pages | **`90,475 / 90,475` Castagnoli CRC-32C valid in `30.44 ms` (`525.7 MiB/s`)** |

## Workspace Architecture

- `crates/pgwalvet-core`: Zero-dependency Rust binary storage & WAL parser (`proptest` fuzz-tested against arbitrary unaligned and 8KB inputs + integration-tested against real `initdb --data-checksums` PostgreSQL 16.16 disk files).
- `crates/pgwalvet-cli`: Fast command-line inspector (`text`, `json`, `sarif`).
- `crates/pgwalvet-wasm`: Raw C-ABI WebAssembly exports powering the browser memory-grid visualizer with zero duplicated TypeScript parsing logic.

## License

MIT
