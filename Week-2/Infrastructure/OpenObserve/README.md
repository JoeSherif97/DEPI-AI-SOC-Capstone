# OpenObserve - isolated DEPI P5 installation (Week-2)

This folder is a self-contained copy of the lab's configured OpenObserve SIEM. It has its own executable and its own physically separate copy of the database. The original installation in `D:\OpenObserve-Lab` is left untouched as a fallback.

| | Original (fallback) | This installation |
|---|---|---|
| Executable | `D:\OpenObserve-Lab\openobserve.exe` | `bin\openobserve.exe` (same SHA256) |
| Database | `D:\OpenObserve-Lab\data` | `data\` (byte-for-byte copy, verified per file) |
| Port | 5080 | 5080 |
| Started by | by hand | `Start-OpenObserve.ps1` |

**Only one of the two may run at a time.** Every script checks for this.

## Directory structure

```
OpenObserve\
  bin\openobserve.exe          copied executable (SHA256 560FB664...4500)
  data\                        copy of D:\OpenObserve-Lab\data
    db\metadata.sqlite(+wal/shm)  users, org settings, streams, alerts, destinations, templates
    wal\  stream\  cache\  mmdb\  tmp\   ingestion WAL, stored data, query cache, GeoIP
    openobserve\               older nested data folder, copied as-is (not used by the server)
  config\instance-settings.txt the settings the scripts apply (no secrets)
  logs\                        migration, robocopy and server logs
  runtime\                     source_manifest.json, migration_verification.json,
                               phase1_inspection.json, instance.json, verify-*.json
  OpenObserve.Common.ps1       shared settings and helpers
  Migrate-OpenObserve.ps1      Phases 1-3: inspect, copy, verify
  Start-OpenObserve.ps1        start + ONLINE/OFFLINE + verification
  Stop-OpenObserve.ps1         graceful stop (Ctrl+C), never force-kills
  Verify-OpenObserve.ps1       read-only health and isolation check
  Rollback-To-Original.ps1     stop this one, start the original
```

`bin\`, `data\`, `logs\` and `runtime\` are git-ignored. The database contains password hashes and tokens, and the executable is 511 MB, so none of them may be committed.

## Configuration

OpenObserve reads its settings from environment variables. The scripts set exactly two, both confirmed in the binary by `Migrate-OpenObserve.ps1`, and only for the server process; your saved environment is not changed.

| Variable | Value | Why |
|---|---|---|
| `ZO_DATA_DIR` | `D:/Desktop/DEPI-P5-OFFICIAL/Week-2/Infrastructure/OpenObserve/data/` | The server uses `db/`, `wal/`, `stream/`, `cache/`, `mmdb/` and `tmp/` under it, the same layout as the original's active `data\` folder |
| `ZO_HTTP_PORT` | `5080` | Same port as before (5080 is also OpenObserve's default) |

Inherited `ZO_*_DIR` / `ZO_*_PATH` variables are removed from the server's environment so nothing can point it back at the original data. The server runs with `runtime\` as its working directory, and Start refuses to run if a `.env` file is there, because OpenObserve would load it. No root user or password variables are set: users and passwords come from the copied database.

## Start

```powershell
cd D:\Desktop\DEPI-P5-OFFICIAL\Week-2\Infrastructure\OpenObserve
powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-OpenObserve.ps1
```

The script prints **NEW INSTANCE: ONLINE** or **OFFLINE**. The server keeps running in a minimized window titled `OpenObserve-DEPI-P5`, and its output goes to `logs\openobserve-<time>.log`.

## Log in

Open <http://localhost:5080/web/> and sign in with the **same account as before**. Accounts were copied with the database; nothing was reset or recreated. Credentials are not stored or shown anywhere in this folder.

## Check health

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Verify-OpenObserve.ps1
```

This checks the process, the executable path, which process owns port 5080, `/healthz`, the login page, the version (`/config`), that the new `data\db` is the one held open, and that the original data and executable are unchanged. It changes nothing.

## Stop

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Stop-OpenObserve.ps1
```

This sends Ctrl+C to the server's console, the same as pressing Ctrl+C in the `OpenObserve-DEPI-P5` window, and OpenObserve flushes and exits. It only targets `bin\openobserve.exe` and **never force-kills**. Manual alternative: restore the `OpenObserve-DEPI-P5` window and press **Ctrl+C**.

## Roll back to the original

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Rollback-To-Original.ps1
```

The script:
1. Stops this instance gracefully.
2. Refuses to continue if any OpenObserve process is still running or anything else holds port 5080.
3. Checks the original executable's hash.
4. Starts `D:\OpenObserve-Lab\openobserve.exe` with `ZO_DATA_DIR=D:/OpenObserve-Lab/data/` on port 5080, in a window titled `OpenObserve-ORIGINAL`.
5. Waits for it to report healthy.

The script writes nothing into `D:\OpenObserve-Lab`.

**Manual recovery** (if the scripts cannot be used):
1. Press Ctrl+C in the `OpenObserve-DEPI-P5` window and wait for it to close.
2. Confirm port 5080 is free: `Get-NetTCPConnection -LocalPort 5080 -State Listen` returns nothing.
3. In a new PowerShell window:
   ```powershell
   cd D:\OpenObserve-Lab
   $env:ZO_DATA_DIR = 'D:/OpenObserve-Lab/data/'
   $env:ZO_HTTP_PORT = '5080'
   .\openobserve.exe
   ```
4. Open <http://localhost:5080/web/>.

## Troubleshooting

| Symptom | Cause / action |
|---|---|
| `NOT STARTED: another OpenObserve process is running` | The original (or a second copy) is running. Stop it with Ctrl+C in its window. Never run two at once. |
| `port 5080 is in use by ...` | Another program holds 5080. Find it with `Get-NetTCPConnection -LocalPort 5080`. |
| `migration verification result is 'FAIL'` | Do not start. Read `runtime\migration_verification.json`. |
| OFFLINE after start | Read the last lines Start prints, or `logs\openobserve-*.log`. |
| Stop reports "still running" | It may still be flushing; wait and re-run Stop, or press Ctrl+C in its window. |
| Login rejected | Use the original account. Do not reset passwords. The original instance still holds the same accounts. |

## Security boundaries

- The original installation is never written by any script here. The migration only reads it, robocopy reads from it, and Rollback only starts it.
- There are no links, junctions or shared files. `data\` is a physical copy, and verification checks for links.
- No secrets are printed: environment values with sensitive-looking names are masked in the inspection.
- Nothing is ingested or replayed, and no alert, stream, destination or user is created, changed or deleted by these scripts.
- Do not commit `bin\`, `data\`, `logs\` or `runtime\`.

Full results: `Week-2\Reports\OPENOBSERVE_ISOLATED_MIGRATION_REPORT.md`.
