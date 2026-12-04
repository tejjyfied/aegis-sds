# Aegis SDS

**Secure Desktop Suite** for small Malaysian retail businesses. A Windows desktop app (C#, WPF, .NET 8) that keeps passwords, files and the PC's security settings in one place. It works **offline**. The only thing that ever uses the internet is the optional VirusTotal file check, and it sends a fingerprint, never the file.

Final Year Project, BMCS3403, TAR UMT.

## The four modules

| Module | What it does |
|---|---|
| **Credential Vault** | Encrypted password store on this PC. One master password (optionally plus a key file; adding or removing a key file later is still work in progress). No reset and no recovery: forget it and the vault can only be erased. Password generator, clipboard that clears itself, auto-lock, lock-out after wrong tries (waits after 5, blocked after 10). Backup and restore (the backup still needs the master password). |
| **File Encryption** | Locks and opens files or whole folders as `.aegis` files. Each encrypted file is read back and checked before anything else happens. Can hide file names, and afterwards keep, recycle or shred the original. Also secure shredding (1, 3 or 7 passes) with an honest note about SSDs. |
| **Vulnerability Scanner** | Checks a file against VirusTotal by its SHA-256 fingerprint. Plain verdict ("Clean", "Harmful", "Not known (not the same as safe)"), what to do, full engine list, export to text, HTML or JSON. Needs a free VirusTotal key; when its 4-a-minute limit is hit it counts down and tries again. |
| **Security Dashboard** | 35 read-only checks of Windows settings in six groups (malware protection, network, programs and startup, accounts, updates, this device) plus the vault, giving one 0-100 score and a "fix these first" list. Every item explains why it matters and how to fix it; less important items can be marked "I know about this". It never changes Windows itself. |

Also: an **Activity Log** (what happened and when, never secrets), **Settings** with Recommended / Stricter / Relaxed presets and an Advanced mode, and a dark and a light theme.

## Build, test, run

Needs the .NET 8 SDK on Windows 10 or 11.

```
dotnet build
dotnet test
dotnet run --project src\AegisSDS.App
```

**Single exe for another PC** (no .NET needed there): run `build-exe.cmd`. The result is `publish\AegisSDS.exe`.

## Measuring performance (for the report)

```
set AEGIS_PERF=1
dotnet test -c Release --filter "FullyQualifiedName~PerformanceTests" --logger "console;verbosity=detailed"
powershell -ExecutionPolicy Bypass -File tools\measure-app.ps1
```

The first measures key derivation, vault unlock, 1 GB encrypt and decrypt, and shredding (results also in `%TEMP%\aegis-perf-results.txt`). The second measures start-up time, idle memory and CPU, and memory after a Dashboard scan (saved to `perf-app-results.txt`).

## Project layout

| Folder | Purpose |
|---|---|
| `src/AegisSDS.Core` | All the logic: crypto, vault, files, shredding, scanner, dashboard checks, settings, activity log. No UI, so it is fully unit-tested. |
| `src/AegisSDS.App` | The WPF app: pages, view models, themes, dialogs. |
| `tests/AegisSDS.Tests` | xUnit tests (526). Windows is faked (`FakeProbe`) so the Dashboard checks are tested without changing the PC. |
| `tools` | Measuring script. |

## Where data is kept

Everything is in `%LOCALAPPDATA%\AegisSDS`:

| File | Holds |
|---|---|
| `vault.db` | The vault (SQLite). Entries encrypted with AES-256-GCM. |
| `settings.json` | Only settings changed from the default. No secrets. |
| `activity.db` | The Activity Log. No passwords, keys, file contents or vault entry details. |
| `lockout.dat` | Wrong-try counter, protected with Windows DPAPI. |
| `dashboard.json` | Time and score of the last scan, and ids of ignored checks. |
| `vault.before-restore-*.db` | The previous vault, kept when a backup is restored over it (still encrypted; removed by Erase vault). |

The VirusTotal key is kept separately in `%APPDATA%\AegisSDS\virustotal.key`, encrypted with DPAPI.

## Security design in short

- **Key derivation:** PBKDF2-HMAC-SHA256, 600,000 iterations by default (cannot be set lower).
- **Vault:** a random 256-bit vault key, wrapped with AES-256-GCM by a key derived from the master password (and key file, if used). Format version 2; version 1 vaults are upgraded on first unlock, with a backup kept.
- **Files:** `.aegis` format 2. AES-256 with HMAC-SHA256 over the whole file, checked before anything is written out. Version 1 files still open.
- **Zero knowledge, no recovery:** no password reset, no security questions, no recovery codes, no "change master password". Forgotten password means erase and start again.
- **No listeners:** the app never opens a network port and has no browser extension.
- **One copy at a time:** a second copy refuses to start, so two copies can never write the vault at once.
- **Safe by default:** destructive actions (erase vault, shred) always ask, with Cancel as the default button. Less-safe settings need confirming and are logged.

## Known limitations

- The master password is held as a .NET string while the vault is unlocked, so it may stay in memory until the garbage collector clears it. Keys are wiped after use where the API allows.
- Shredding cannot guarantee removal on SSDs, USB sticks or cloud-synced folders because of how they store data. The app says so before shredding.
- The Dashboard checks settings, not files; it is not an antivirus. Some checks need administrator rights and show "Not checked" without them.
- The free VirusTotal key allows 4 checks a minute and is for non-commercial use.
