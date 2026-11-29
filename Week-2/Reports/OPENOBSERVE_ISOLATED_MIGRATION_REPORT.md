# OpenObserve Isolated Migration Report

**Project:** DEPI P5, Week-2 · **Written:** 2026-11-29, after the fact.

**Sources:**
- migration logs: `logs\migration-20261128T161535Z.log`, `logs\migration-20261128T162631Z.log`, `logs\robocopy-20261128T162631Z.log`;
- verification records: `runtime\phase1_inspection.json`, `runtime\source_manifest.json`, `runtime\migration_verification.json`, `runtime\verify-*.json`, `runtime\instance.json`;
- server log `logs\openobserve-20261128T183710Z.log`.

All paths are relative to `Week-2\Infrastructure\OpenObserve`. Nothing in this report was measured again for the report itself, and no OpenObserve file, configuration or process was touched to write it.

Times: log lines are local time (UTC+2); JSON records are UTC.

## 1. Summary

| Item | Result |
|---|---|
| Migration result (`migration_verification.json`) | **PASS** (2026-11-28T16:27:08Z) |
| Source data | `D:\OpenObserve-Lab\data`: 411 files, 1,210,084,730 bytes |
| Destination data | `D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Infrastructure\OpenObserve\data`: 411 files, 1,210,084,730 bytes |
| File-by-file SHA256 | 411/411 equal; 0 missing, 0 mismatched, 0 extra |
| Timestamps preserved | 411/411 |
| Hard links / junctions | 0 files with more than one link; junctions excluded from the copy (`/XJ`) |
| Source unchanged during copy | PASS (source re-hashed after the copy) |
| Executable | Independent copy in `bin\`, SHA256 identical to the original |
| Original installation after startup | Unchanged (411 files compared, 0 changed) in all 3 post-start verifications |

## 2. Source and destination

| | Source (original, never modified) | Destination (isolated) |
|---|---|---|
| Root | `D:\OpenObserve-Lab` | `D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Infrastructure\OpenObserve` |
| Executable | `D:\OpenObserve-Lab\openobserve.exe` | `bin\openobserve.exe` |
| Data | `D:\OpenObserve-Lab\data` | `data\` |
| Data structure | `cache, db, mmdb, openobserve, stream, tmp, wal` | Same |

Other source top-level items, which were not copied:
- `Backup_Before_Recovery_20261023_011400`;
- `SIEM02_Web_Ingest_v2.py`;
- `SIEM03_Webhook_Receiver.py`.

No `.env`, start script or `ZO_*` environment variable existed in the Process, User or Machine scope.

## 3. Executable

| Property | Value | Source |
|---|---|---|
| SHA256 (source) | `560FB6641AC08A2CF3DE885EF78280E7B9B71E812D142F80041EE0093E654500` | `phase1_inspection.json`, migration log |
| SHA256 (destination copy) | `560FB6641AC08A2CF3DE885EF78280E7B9B71E812D142F80041EE0093E654500` | `migration_verification.json` |
| Size | 511,756,800 bytes | `phase1_inspection.json` |
| Last write (source) | 2026-10-20T02:24:08Z | `phase1_inspection.json` |
| Architecture | x64 (AMD64) | `phase1_inspection.json` |
| File/product version resource | Empty (typical for Rust builds) | `phase1_inspection.json` |
| Server version | **v1.1.2** (`Starting OpenObserve v1.1.2`) | Server log |
| Settings supported by the binary | `ZO_DATA_DIR`, `ZO_HTTP_PORT`, `ZO_HTTP_ADDR`, `ZO_DATA_DB_DIR`, `ZO_DATA_WAL_DIR`, `ZO_DATA_STREAM_DIR`, `ZO_DATA_CACHE_DIR`, `ZO_MMDB_DATA_DIR`, `ZO_LOG_FILE_DIR`, `ZO_LOCAL_MODE`, `ZO_ROOT_USER_EMAIL` (names only) | `phase1_inspection.json` |

## 4. Migration run history

**Run 1, 2026-11-28 18:15 local:** stopped in Phase 1 before any copy. The log ends with "Nothing in D:\OpenObserve-Lab was modified."
- **Cause:** the size check compared decimal GB (1.210) against a previous figure recorded in GiB (1.127). It was a units defect, not a data change.
- **Fix:** corrected in `OpenObserve.Common.ps1` (`Compare-RoundedGiB`), with the unit test `tests\Test-InventoryUnits.ps1`. The owner's Windows run passed 13/13.
- `-AcceptCurrentInventory` was not used.

**Run 2, 2026-11-28 18:26 local:** completed.
1. **Phase 1:**
   - no OpenObserve process and no listener on port 5080;
   - all 411 source files hashed;
   - size check CONSISTENT: 1,210,084,730 bytes = 1.127 GiB, within the accepted 1,209,570,165–1,210,643,906 bytes;
   - free space 45,987,704,832 bytes against ~1,721,841,530 needed.
2. **Phase 2 (independent copy):** executable copied to `bin\`. Data copied with `robocopy /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ`, and no `/MIR`, `/PURGE` or `/MOVE`. Robocopy exit code 1, meaning files copied with no failure.
3. **Phase 3 (integrity):** all 7 checks PASS:

| Check | Result |
|---|---|
| `source_unchanged_during_copy` | PASS |
| `file_count_equal` | PASS (411 / 411) |
| `total_bytes_equal` | PASS (1,210,084,730 / 1,210,084,730) |
| `every_hash_equal` | PASS (411 per-file SHA256 pairs recorded in `migration_verification.json → files`) |
| `no_extra_files` | PASS |
| `no_links_or_junctions` | PASS (hard-link check run; 0 multi-link files) |
| `executable_hash_equal` | PASS |

## 5. Startup and post-start verification (historical)

`Start-OpenObserve.ps1` sets `ZO_DATA_DIR` (forward-slash path to `data/`) and `ZO_HTTP_PORT=5080` for the server process only, with working directory `runtime\`. This is documented in `config\instance-settings.txt`.

| Verification | PID | `/healthz` | Login page | Executable path | Port 5080 owner | New `data\db` in use | Original data | Original exe hash | Version check |
|---|---|---|---|---|---|---|---|---|---|
| 2026-11-28T16:39:12Z | 11236 | 200 `{"status":"ok"}` | 200 | `bin\openobserve.exe` | this PID | `metadata.sqlite-wal` held open | 411 compared, 0 changed | equal | FAIL ("unknown") |
| 2026-11-28T16:47:13Z | 25812 | 200 | 200 | same | this PID | yes | 0 changed | equal | FAIL |
| 2026-11-28T18:37:16Z | 4892 | 200 | 200 | same | this PID | yes | 0 changed | equal | FAIL |

Each verification also confirmed "no other OpenObserve" running. The only failing check in each run is the version probe: `Verify-OpenObserve.ps1` could not read `/config`. The server log states v1.1.2. This is a known limitation of the probe, not of the instance.

## 6. Current runtime state (read-only, from files; distinct from the historical verification)

As of the server log's last line (2026-11-28T23:10:03Z), read on 2026-11-29:
- **Running instance:** PID 4892, started 2026-11-28T18:37:10Z from `bin\openobserve.exe` with `zo_data_dir` = the isolated `data/`. `runtime\instance.json` shows `online: true`.
- **Server:** v1.1.2; "DB_SCHEMA_VERSION match, skipping db upgrade"; "4 destinations Cached".
- **Database:** `data\db\metadata.sqlite` and its WAL are being written (last write 2026-11-28 ~23:14Z).
- **Streams:** 8 present under `data\stream\files\default\logs`: `depi_auth_logs`, `depi_exchange_auth_test`, `depi_exchange_events`, `depi_exchange_logs`, `depi_malware_sysmon`, `depi_web_access`, `depi_web_xss`, `triggers`.
- **Owner's confirmation (2026-11-28):** 5/5 rules active, 4 destinations, 8 streams, 6,965 events, XSS stream 70 events.
- **Alert scheduler:** active. 4 alert modules logged an evaluation about every 10 minutes (with a gap 19:41–21:54Z). Every evaluation reported "Alert conditions not satisfied", and no notification was sent. No ingestion requests appear in this log.

## 7. Original data preservation

- The migration only read the source. It hashed it before and after the copy, and the hashes were unchanged.
- The three post-start verifications compared all 411 original files again: 0 changed, count still 411. The original executable hash was unchanged.
- `Rollback-To-Original.ps1` exists to stop the isolated instance and go back to the original. It was not run.

## 8. Known limitations and observations

1. **Version probe:** `Verify-OpenObserve.ps1` reports the version as `unknown`; the authoritative version is in the server log (v1.1.2).
2. **Inherited nested database:** `data\openobserve\` is an older, inactive nested data folder, with a database last written 2026-10-31. It is part of the 411 copied files and was inherited unchanged from the original. The live database is `data\db\`.
3. **Start script edit:** `Start-OpenObserve.ps1` was edited after the migration (`$procs = @(Get-OOProcesses)`, an array-safety fix). The previous version is kept as `Start-OpenObserve.ps1.bak-20261128-183732`. The migration verification predates this edit and is unaffected.
4. **Empty robocopy log:** `logs\robocopy-20261128T162631Z.log` contains no listing (2 bytes). The authoritative evidence is the file-by-file hash comparison in `migration_verification.json`.
5. **Scope of the integrity checks:** they cover the 411 data files and the executable. Files outside `data\` and `openobserve.exe` in the source were deliberately not copied.
6. **Written after the fact:** this report was compiled from the records listed above. No measurement was repeated for it.
