# Aegis SDS: Report Notes (for Chapters 5, 6 and 7)

Written as the build goes. Each section says what a feature does, which use case it touches, which screens to screenshot, what data it stores and where, the security reasoning, and honest limitations.

## Claims in the existing report that change

| Old claim | New wording | Why |
|---|---|---|
| "Fully offline" | "Offline by default. The only internet use is the optional VirusTotal fingerprint lookup, which the user starts." | The file check sends a SHA-256 fingerprint to VirusTotal. |
| Master password must be at least 12 characters | "Accepted when the strength estimate reaches about 50 bits. There is no fixed minimum length." | `PasswordStrength` uses an entropy estimate with penalties for common patterns. |
| Data stored in `%APPDATA%` | "All app data is in `%LOCALAPPDATA%\AegisSDS` (local, not roaming)." | Roaming profiles can be copied to a network server, which would break the "nothing leaves this PC" claim. The vault already lived there. (The VirusTotal key file stays at its original place, `%APPDATA%\AegisSDS\virustotal.key`, so existing keys keep working.) |

---

## Phase 1: Settings, Activity Log, navigation

### 1. Settings
**What it does.** A Settings page with sections (General, Security, Vault, Activity Log, then Scanner key, Data and privacy, About). Simple by default: only the recommended choices are shown. "Show advanced settings" reveals wider choices and advanced-only settings. Each setting shows a plain description, its recommended value, a **Modified** badge and a **Reset** button. The page has search, "Show only what I changed", three presets (Recommended / Stricter / Relaxed) that list exactly what they will change before applying, save/load settings to a JSON file, and "Reset all settings". First start shows a welcome with two choices: "Use the recommended settings" or "Let me choose".

**Settings available now:** colour theme (Dark / Light / Match Windows, applied at next start), lock the vault after (1–15 min; 30 and 60 min are advanced and less safe), lock the vault when Windows locks or sleeps, clear copied passwords after (10–60 s; 2 and 5 min are advanced and less safe), password hashing strength (600,000 / 1,000,000 / 2,000,000 PBKDF2 rounds, advanced), generated password length (16–32; 12, 14, 48, 64 are advanced), Activity Log retention (30 days to 1 year; 7 days is advanced and less safe), log size cap (advanced), show file names in the log. Later phases add their settings as single entries in the catalogue.

**Use case.** New: **UC-07 Change settings.**

**Screens to capture.** Welcome overlay (first start). Settings page top (search, advanced switch, presets). A section showing a Modified badge and Reset. The "This is less safe" confirmation box. Preset confirmation listing the changes. Data and privacy card. About card.

**Data stored.** `%LOCALAPPDATA%\AegisSDS\settings.json`: only values that differ from the default, plus a schema version. No secrets.

**Security reasoning.**
- Hard limits live in Core (`SettingCatalog` / `SettingsService`), not only in the UI. A value that is not in the catalogue's allowed list is refused, and so is a hand-edited file. For example, PBKDF2 can never be set below 600,000 rounds.
- Making something less safe than recommended is allowed but needs a confirmation ("what could go wrong" in plain words) and is written to the Activity Log as a Warning. Presets never go outside the recommended range.
- The file is written to a temp file and then moved into place, so a crash cannot leave a half-written file. An unreadable file is renamed `settings.unreadable-<time>.json` and the defaults are used. Settings from a newer version are kept, not deleted.
- Settings export holds no secrets (the VirusTotal key is in its own DPAPI-protected file).

**Limitations.** Theme changes apply at the next start. The light theme is a first version: some status colours are tuned for the dark theme.

### 2. Activity Log
**What it does.** A new sidebar page listing everything Aegis SDS did, newest first: time, type (Success, Info, Warning, Error, Security), area (App, Vault, Files, Scanner, Dashboard, Settings) and a plain message with a stable action code (for example `vault.unlock.failed`). Filters for time range, area and type, plus search. It updates live while open. Export to CSV and "Clear log" with a confirmation; the clear is recorded as the first new entry. Retention by days and a maximum number of entries come from Settings.

**Colour coding.** Success green, Info blue-grey, Warning amber, Error red, Security strong red with a shield icon and a red bar on the row. There is always an icon and a word as well as the colour, and the page shows a legend.

**What is logged.** App start/exit and unexpected errors (type only). Vault created, unlocked, wrong master password (count only), locked by hand / after inactivity / because Windows locked / on exit, entry added / changed / deleted (no titles, usernames or websites), password or username copied, password generated (length only). File encrypted / decrypted, wrong password or tampered file (Security), not an Aegis file, cancelled, failed. File check result (verdict, never the hash), VirusTotal errors (invalid key, rate limit, offline, timeout), key saved/removed. Dashboard scan started / finished with score / failed. Every settings change (old → new; less-safe changes as Warning), settings exported/imported, settings file recovered, log exported/cleared.

**Use case.** New: **UC-08 View activity log.**

**Screens to capture.** Activity Log with a mix of types (do a wrong master password to get a Security row). Filters in use. The legend. CSV opened in Excel. The "Clear log" confirmation.

**Data stored.** `%LOCALAPPDATA%\AegisSDS\activity.db` (SQLite, separate from the vault so it can be read while the vault is locked).

**Security reasoning.**
- Because it is readable without the master password, it must hold nothing secret: no passwords, keys, vault entry details, file contents or full paths. Only file names are recorded, and the "Show file names in the log" setting turns even those into "a file". Error messages are not logged, only the error type, because a message can contain a path.
- Logging uses a background queue and never throws into the app, so a full disk or locked file cannot break a vault unlock.
- CSV export guards against spreadsheet formula injection (cells starting with `=`, `+`, `-`, `@` are prefixed).

**Limitations.** The log is not tamper-proof: anyone with access to the Windows account can delete or edit `activity.db`. (A hash-chained "tamper-evident" log is a Could item.) The page shows the newest 500 matching entries; export includes all of them.

### 3. Other Phase 1 changes
- **Sidebar:** Activity Log added; Settings pinned at the bottom; footer now says "Works offline. Only the optional VirusTotal file check uses the internet."
- **Dashboard "Your modules":** now also lists Activity Log (events today, security alerts) and Settings (how many changed).
- **Lock with Windows:** the vault now also locks when Windows is locked (Win+L) or goes to sleep (setting, on by default).
- **Clipboard:** copied passwords are marked so Windows clipboard history (Win+V) and cloud clipboard do not keep them, and they still clear after the chosen time.
- **Confirmations:** "Delete entry", "Replace file" and "Remove key" now default to **No**, so pressing Enter by habit does nothing harmful.
- **VirusTotal key:** can now be managed in Settings → Scanner as well as on the scanner page.
