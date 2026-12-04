# Aegis SDS: Build Plan (Project II)

*Written 29 Nov 2026 after reading the code. Final submission: 11 Dec 2026. Order: all [Must] items in phase order, then [Should], then [Could] only if you ask.*

## Step 0 findings

### Build and tests
- **I could not build or test in my workspace.** The .NET 8 SDK installed, but NuGet (api.nuget.org) is blocked there, so packages cannot restore. Every build and test run has to happen on your PC.
- My count of the test code: **144 `[Fact]`s + 109 `[InlineData]` rows, about 253 test cases.** That matches your "188 + about 70".
- Windows-only tests (DPAPI key store, real `WindowsProbe`) return early when not on Windows. That is fine because you run on Windows.
- **Run these and paste me the last 30 lines of each:**
  ```
  cd C:\aegisSDS
  dotnet build
  dotnet test --logger "console;verbosity=normal"
  ```
- No `.git` was brought into my workspace, so I can't commit. I'll give you the commit commands at the end of each phase.

### How we'll work, given the above
I write the code here and save the changed files straight into `C:\aegisSDS`. You run `dotnet build` / `dotnet test` / `dotnet run --project src\AegisSDS.App` and paste back anything red. XAML errors only show up on your build, so expect one or two quick fix rounds per phase.

### What the code actually does (and where it differs from the brief)
| Area | What I found | What it means for the plan |
|---|---|---|
| Vault key | The data key **is** the PBKDF2 key from the master password (no separate vault key). A sealed "verifier" detects a wrong password. Entries are AES-GCM with the row Id as associated data. | Key slots need a **v1 → v2 migration**: on the first successful unlock, back up the file, create a random 256-bit vault key, re-seal every entry in one transaction, and store the vault key wrapped by the password key. Small vaults, so it takes about a second. |
| Vault format | No version field in `VaultMeta`. | v1 = no `format` row. v2 adds `format=2` and `slot.*` rows. Old-format fixture tests get added. |
| `.aegis` container | `AEGS` + version byte `1` + iterations + salt + IV, AES-256-CBC, HMAC-SHA256 over everything, MAC checked before decrypting. Already has a version field. | v2 puts a small encrypted metadata record (original name + extension) **inside** the ciphertext, which gives hidden names. v1 files keep opening unchanged. |
| Iterations | `MinIterations = 1000` is the **read** bound (tests use low counts for speed). | The 600,000 hard floor goes in Settings validation and in the vault/file services, not in the low-level reader, so old/test files still open. |
| Encrypt/decrypt mode | Picked in `FilesViewModel` from the `.aegis` extension. | Batch mode does the same check per file. |
| Auto-lock / clipboard | Hard-coded: `AutoLockAfter = 5 min` in `VaultViewModel`, `ClearAfterSeconds` in `ClipboardService`. | These move to Settings. |
| App wiring | `MainViewModel` creates every page itself with `new`. No shared services. | Add a small `AppServices` (settings, activity log, clock, paths) passed to each ViewModel. |
| Scanner client | Parses verdict counts, label, vendors (name/category/detection), type, first seen, submissions, names. | Phase 4 adds engine version/update, tags, votes, signature info and classification counts. |
| Dashboard | 12 checks, `ISystemProbe` has only registry DWORD/string + WMI query. | Phase 5 extends the probe: listening ports, processes, services, registry value names, file/dir reads, drive info. `FakeProbe` grows to match. |
| BitLocker check | Weight 3, fails when off. | Becomes informational when not available on this edition (Phase 5). |

## New dependencies (one line each)
- **None for Phases 1, 3, 4, 5.** SQLite (`Microsoft.Data.Sqlite`), DPAPI and WMI are already referenced. Shredding, hotkeys and auto-type use P/Invoke.
- **QRCoder** (MIT, no dependencies), only if TOTP is chosen: it draws the enrolment QR code offline. Without it, users would have to type the secret by hand.
- **Windows Hello** needs no package, but the App target becomes `net8.0-windows10.0.19041.0`. Core stays `net8.0` so the tests keep running anywhere.

---

## Phase 1: Foundation [Must]
**A. Settings**
- Core: `AppSettings` (schema version), `SettingDefinition` list (id, section, title, plain description, type, default, recommended range, extended range, hard limit, `WeakensSecurity`), `SettingsService` (JSON at `%APPDATA%\AegisSDS\settings.json`, temp-then-replace write, corrupt file → `settings.corrupt-<time>.json` + defaults, unknown keys preserved, `Changed` event, `ResetToDefaults`, presets Recommended/Stricter/Relaxed, import/export).
- Hard limits enforced in Core: iterations ≥ 600,000; confirmations can't be disabled; no setting exists to turn off GCM/HMAC.
- Paths come from an `AppPaths` object so tests use temp folders, never the real `%APPDATA%`.
- App: Settings page (sections, Simple/Advanced switch, search, "only what I changed", Modified badge, Reset per item, "less safe" confirmation), first-run welcome (Recommended / Let me choose). Theme plumbing: Dark now; Light depends on Q5.

**B. Activity Log**
- Core: `ActivityLog` on its own SQLite file `activity.db`. Non-blocking (background queue, never throws), events: UTC time, category, action code, message, severity, tone. Retention by days + max rows. `ActivityText.FileName(path, hide)` helper so only names (or "a file") are logged, never paths.
- App: Activity Log page (newest first, filters, search, live update, CSV export, Clear with confirmation, colour + icon + label legend).
- Retrofit every existing action listed in the brief.

**C. Navigation**: Activity Log + Settings in the sidebar (Settings pinned bottom), footer text, Dashboard "Your modules".

**Tests:** defaults, bounds/hard limits, corrupt file, unknown keys survive, migration of schema version, presets, import rejects secrets/out-of-range values; log write/read/filter/retention/clear, writer never throws, no-path logging.

## Phase 2: Credential Vault
- **[Must] Lockout**: `LockoutPolicy` + `LockoutState` (count, lock-until, last-seen time) in a DPAPI-protected `lockout.dat`, and mirrored in `VaultMeta` so deleting one copy does not reset it (the stricter of the two wins). Clock rollback keeps the lock. Fake clock in tests. Plain UI text: "3 tries left", "Try again at 14:32".
- **[Must] Vault purge**: `VaultPurger`. Order: write `purge.marker` → destroy key slots/verifier rows → overwrite + delete `vault.db`, `-journal`, `-wal`, `-shm`, temp files → reset lockout → remove marker. On start-up, a leftover marker finishes the purge. Confirmation screen with `ERASE MY VAULT`, Cancel focused. Works locked, unlocked, locked out, no password.
- **[Must] Key slots + migration** (see table above), then **[Must] key file**: KEK = HMAC-SHA256(PBKDF2(password), SHA-256(key file)). Adding or removing a key file re-wraps the vault key with the password still required; the password itself never changes. Explicit "if you lose this file, the vault is gone" acknowledgement.
- **[Should]** Windows Hello slot, TOTP unlock step (depends on Q1), hotkey quick-search, auto-type with target-window confirmation, clipboard history exclusion, Open website, item types/folders/favourites/trash/history/health report, import/export, encrypted backup/restore.

## Phase 3: File Encryption + Shredding [Must 1–4]
1. Encrypt → **verify** (HMAC + decrypt to a hashing sink, compare SHA-256 with the hash taken while encrypting) → then the "after encrypting" action (keep / ask / Recycle Bin / shred). Failed verify never touches the original.
2. `FileShredder` with an `IShredFileSystem` seam: random overwrite (1/3/7 passes), flush, truncate, random rename, delete; read-only handled, in-use reported with retry, reparse points never followed, refusal list, progress + cancel, SSD/HDD detection for the honesty message. Confirmation dialog: tick box for one file, type `SHRED` for many or a folder.
3. Hidden names (container v2).
4. Batch: multi-select/drag-drop, one password, continue past failures, per-file results and summary.
- **[Should]** Locker (I'll send you the design first), encrypt folder, "save password in vault", `.aegis` double-click + Explorer verbs (HKCU).

## Phase 4: Vulnerability Scanner [Must]
Simple view (verdict, "12 of 71 engines", stacked bar, what it means / what to do, threat type in words, top engines, file facts, SHA-256 copy), Detailed view (full engine table with sort/search/filter chips, classification, tags, signature, names, votes), export (txt/html/json). **[Should]** rate-limit countdown + auto-retry, result cache, history.

## Phase 5: Security Dashboard [Must: Defender, Network/ports, Processes/startup, Accounts]
Probe extensions listed above. Each finding gets: why it matters, numbered steps, an open-Windows-page button, an optional copy-only PowerShell line. Per-item "Re-check this". BitLocker → informational when unavailable. Last-scan time + nudge (computed on open, no background work). **[Should]** Updates, Device, Health groups, Ignore list, score history, run elevated, customise checks.

**Weights (re-justified in code):** 3 = a direct, common attack path (firewall off, no real-time AV, auto-logon with stored password, risky port open to the network, out-of-date OS/updates); 2 = increases damage or exposure (admin day-to-day account, SMBv1, RDP without NLA, tamper protection off); 1 = good hygiene (screen lock, Secure Boot, SmartScreen); 0 = informational (health, proxy, remote-access tools, BitLocker unavailable).

**Phase 5 status (29 Nov): Musts done.** 35 checks in six groups (Updates and Device checks from before kept), guidance on every item, allowlisted Windows pages, copy-only PowerShell, Re-check, Info status (weight 0, never scored), last scan + 7-day reminder. 473 tests.

## Phase 7: Hardening and handover [Must]
Self security review, performance numbers (start-up, memory after scan, 1 GB encrypt), README, `build-exe.cmd` check, `REPORT_NOTES.md`, `TEST_CHECKLIST.md` (both written as we go).

**Phase 7 status (29 Nov): Musts done.** Security review with 5 fixes, source-level security rule tests, performance test + app measuring script, README rewritten, version 1.0.0, HANDOVER.md. 487 tests. All Musts are now complete; Shoulds next, in the order below.

**Shoulds done (30 Nov):** vault backup and restore, encrypt a whole folder, Dashboard "I know about this", VirusTotal countdown and retry. Version 1.1.0, 526 tests.

**Work in progress (4 Dec):** adding or removing a key file on an existing vault (CV-22, CV-23 not tested by hand). Creating a vault with a key file and unlocking with it were tested and work.

## Honest scope note
This is a lot for about 12 days, and every build round-trip goes through you. My aim is **all Musts done and tested by about 6 Dec**, leaving time for your Chapters 6 and 7. Shoulds after that, in this order: lockout/purge polish → Locker → scanner cache/history → Dashboard Updates/Device → vault item types/import/backup → Windows Hello/TOTP/auto-type. If time gets tight, I'll tell you which Shoulds to drop rather than rush them.
