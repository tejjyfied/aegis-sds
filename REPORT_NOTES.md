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

---

## Phase 2: Credential Vault (lockout, erase, key slots, key file)

### 4. Wrong-password limit (lockout)
**What it does.** Counts wrong master passwords in a row. The first 4 cost nothing. From the 5th, each wrong try forces a wait: 30 s, 1 min, 5 min, 15 min, then 1 hour. At the **10th wrong try the vault is blocked for good**: the password box disappears, and the only way forward is "Erase vault and start over". The screen says in plain words how many tries are left and when the next try is allowed (live countdown). A correct password resets the count. Wrong key files count the same way, because a wrong password and a wrong key file cannot be told apart. All three numbers are Advanced settings (waits start after 3/5/7, waits standard/longer/shorter, block after 8/10/15/20). Values above the recommended range need a "less safe" confirmation.

For `.aegis` files, after 3 wrong passwords in a row each try waits a little (2 s, 4 s … up to 10 s).

**Use case.** Changes UC-02 (Unlock vault): adds the wait and block paths.

**Screens to capture.** Locked screen with "2 wrong tries so far. 3 more before you have to wait". Locked screen during a wait (countdown, Unlock button disabled, "Forgot your master password?" link still there). "Vault blocked" card. Activity Log rows `vault.unlock.failed`, `vault.lockout.wait`, `vault.lockout.blocked` (Security). The three lockout settings in Advanced mode.

**Data stored.** Count, lock-until time, last-seen time and the blocked flag, never anything about what was typed. Kept in two places: `%LOCALAPPDATA%\AegisSDS\lockout.dat` (DPAPI-protected for the Windows account) and a `lockout` row in the vault file. The stricter of the two copies wins, so deleting one does not reset the count.

**Security reasoning.** It stops guessing through the app at the shop PC. "Now" never goes backwards: if the clock is moved back, the wait is kept.

**Limitations (be honest in the report).**
- It does **not** stop someone who copies `vault.db` and guesses offline at full speed. The slow key derivation (PBKDF2, 600,000+ rounds) and a strong master password protect against that.
- **Sabotage risk of the permanent block (the user's own design choice):** anyone at the PC can type 10 wrong passwords on purpose and force the owner to erase the vault. Mitigations: lock Windows when away (the vault also locks with Windows), keep an encrypted copy.
- Someone with full control of the Windows account could delete both copies of the lockout state. That needs the same access as an offline attack.

### 5. Erase vault and start over (vault purge)
**What it does.** The honest answer to a forgotten (or leaked) master password, since there is no recovery and no "change master password". Entry points: the "Forgot your master password?" link on the locked screen ("There is no way to get it back. You can erase this vault and start a new one."), the "Vault blocked" card, Vault options on the unlocked vault, and Settings → Vault safety. It works locked, unlocked, during a wait and when blocked, and it needs no password. If the vault is unlocked it first offers to save an encrypted copy. The confirmation window lists exactly what is destroyed and what is kept, says it is **not a recovery**, has Cancel focused (Enter and Esc cancel), and the red button only works once `ERASE MY VAULT` is typed exactly. This confirmation cannot be turned off. Afterwards the first-run setup screen appears again, with the irrecoverability acknowledgement.

**How it works (order matters).** (1) write a "purge in progress" marker; (2) delete the wrapped vault key, salt and settings rows with SQLite `secure_delete` on, which makes all data unreadable straight away; (3) overwrite every vault file (database, journal/WAL/SHM, and optionally the upgrade backups) with random data, then delete it; (4) reset the lockout state; (5) remove the marker. If the app stops half way, the next start finishes the job. Because step 2 removes the salt, a half-erased file never looks like a working vault. Settings and the Activity Log are kept ("Vault erased" is logged with no details).

**Use case.** New: **UC-09 Erase vault.**

**Screens to capture.** "Forgot your master password?" link. The erase window (empty, then with the phrase typed). The setup screen afterwards with the "The vault was erased…" message. Activity Log `vault.erased`.

**Limitations.** It is deliberate data loss, not recovery. Copies or key files saved elsewhere are not touched (the screen says so) and still need the old password. Overwriting is best-effort on SSDs (see the shredding notes in Phase 3), but the key is destroyed first, so leftover blocks are ciphertext.

### 6. Key slots and the format upgrade
**What changed.** Before: the entries were encrypted directly with the key derived from the master password (format 1). Now (format 2): a random 256-bit **vault key** encrypts the entries, and it is stored only "wrapped" (AES-256-GCM) under a key derived from the master password (plus the key file, if used). This is what makes adding a key file possible without changing the master password, and it makes erasing instant (destroy the wrapped key).

**Upgrade.** A format-1 vault is upgraded on its first successful unlock: the file is copied to `vault.v1-backup-<date>.db` first, then every entry is re-encrypted with the new vault key in **one transaction**. If anything fails, nothing is half-written and the vault keeps working in the old format (logged as a Warning). Tested with old-format fixture files.

**Security reasoning.** A wrong password fails the GCM check on the key slot, so the old "verifier" record is no longer needed. SQLite `secure_delete` is on, so an old slot is overwritten when the slot changes (there is a test for this).

### 7. Key file (second factor): PARTLY WORK IN PROGRESS
**Status (4 Dec).** Tested by hand and working: creating a vault with a key file, unlocking with password + key file, refusing a missing, wrong or edited key file, and refusing to add a key file with the wrong master password (CV-16 to CV-21 passed). **Work in progress:** adding a key file to an existing vault and removing it again (CV-22, CV-23) were not tested by hand; they are covered by the automated tests only. In the report, present key-file creation and unlock as done, and adding/removing a key file later as work in progress.

**What it does.** Optional. At vault creation ("Also require a key file") or later under Vault options, the user picks "Create a new key file" (Aegis writes 64 random bytes, refusing to overwrite an existing file) or "Use an existing file" (any file that will never change). From then on the vault needs the master password **and** the file. Adding or removing it asks for the master password again (and the current key file, to remove it). It re-wraps the vault key; the master password is not changed, so this is **not** a "change master password" feature. An explicit acknowledgement is required: "if I lose or change this key file, my vault cannot be opened by anyone".

**How it works.** Key-encryption key = HMAC-SHA256(PBKDF2(master password), "AegisSDS key file v1" ‖ SHA-256(key file)). Same idea as KeePassXC (already in the report's case study). Fully offline.

**Use case.** Changes UC-01 (Create vault) and UC-02 (Unlock vault). New: **UC-10 Manage key file (adding/removing later: work in progress).**

**Screens to capture.** Setup with the key-file box ticked. Locked screen with the "Key file: Choose…" row. Vault options panel.

**Limitations.** Losing or editing the key file means losing the vault, and there is no recovery. Aegis does not remember where the key file is, so the user picks it at every unlock. A key file only helps if it is kept away from the PC (for example on a USB stick); a key file sitting next to `vault.db` adds little. Windows Hello and authenticator codes were considered and dropped (decision 29 Nov).

### 8. Other Phase 2 changes
- "Save an encrypted copy" (Vault options) copies `vault.db` as it is. This was later replaced by **Back up vault** and **Restore from a backup** (section 25).
- The unlocked header shows the real auto-lock time from Settings (it used to say "5 minutes" always).

**Claims to update in the report:** the vault design section (key slots, upgrade); the use case list (UC-09, and UC-10 with adding/removing a key file later marked as work in progress); and Table 1.1 / scope, which should list the lockout and erase.

---

## Phase 3: File Encryption and Secure Shredding

Assumption written into the design: **no BitLocker or other full-disk encryption** (many shops run Windows Home). Aegis protects files on its own, and drive encryption is only a bonus.

### 9. Verify, then deal with the original
**What it does.** Every encrypted file is checked before it is put in place: the new `.aegis` file is read back from disk, its HMAC verified, and it is decrypted (in memory, to a hash only, so no plaintext is written) and its SHA-256 compared with the original's, along with the stored name. Only if that passes is it moved into place, and only then does the "after encrypting" setting apply: **Ask me each time** (default), Keep it, Move it to the Recycle Bin, or Shred it. "Ask" shows a small window with "Keep it" as the default (Enter/Esc keeps). A failed check throws the encrypted copy away and never touches the original.

**Why.** Encrypting only makes a locked copy; while the readable original sits next to it, nothing is protected. Without disk encryption the plaintext is already on the disk, so the original has to be dealt with properly, and only once the encrypted copy is known to work.

**Use case.** Changes UC-03 (Encrypt file).

### 10. Secure File Shredding (reinstated)
**Note for the report:** shredding was already in the original proposal and in **Table 1.1**, so this reinstates it. Update the scope/objectives text and the module description accordingly.

**What it does.** A "Shred files" area on the File Encryption page (choose files, choose a folder, or drag them in), also used when "Shred it" is chosen after encrypting. For each file: overwrite every byte with cryptographically random data (1 pass by default; 3 or 7 in Advanced mode), flush to disk, cut to zero length, rename to a random name, then delete. Folders are emptied, then removed. Progress bar and Stop button. Per-file result list with icon + word + colour, and "Try the files that were in use again". Each shredded file is logged by name only (hidden if the setting is off).

**Rules.** Only paths the user chose. Links (symbolic links, junctions) are never followed: links inside a chosen folder are left alone, and choosing a link itself is refused. Read-only files are handled. Files open in another program are reported and can be retried. **Refused:** the Windows folder, Program Files (both), a whole drive, the whole user folder (or any folder above it, such as `C:\Users`), and the Aegis data folder (the vault is only erased through "Erase vault"). Stopping part way leaves the current file partly overwritten (damaged) but not deleted, and says so.

**Mandatory confirmation (cannot be turned off).** A window with the number of files and folders, the total size, the first 10 names, anything that will not be touched, and: "This permanently destroys the file. It does not go to the Recycle Bin and cannot be undone." Cancel has the focus. One file: tick "I understand…", then "Shred permanently". Several files or any folder: type `SHRED`.

**Honesty about limits.** The page says "For sensitive files, encrypt them first. Shredding is a clean-up, not a guarantee." It has an expandable "Why best-effort?". The drive type is detected (hard disk / SSD / USB / network / cloud-synced folder via OneDrive, Google Drive, Dropbox, iCloud) and the matching message is shown on the page and in the confirmation.

**Use case.** New: **UC-11 Shred files.**

**Screens to capture.** Shred area with files chosen and the storage note. "Why best-effort?" open. Confirmation for one file (tick box) and for a folder (type SHRED). Progress with Stop. The result list (including a refused item, for example trying to shred the Aegis data folder).

**Limitations.** Best effort on SSDs and USB sticks (wear levelling), cloud-synced folders (online versions and recycle bin), Windows shadow copies and backups. More passes add time, not much safety. The original file name may still appear in places such as Windows "recent files" lists. SSD detection needs a Windows storage query that some PCs only allow for administrators; then it says "could not tell".

### 11. Hide the file name
**What it does.** Option (setting "Hide file names", also a tick box on the page) to save encrypted files as `Encrypted file 2026-11-28 1.aegis`. The real name and extension are stored **inside** the encrypted data and restored on decrypt.

**Format.** `.aegis` format version 2: the encrypted data starts with a small metadata record holding the original name. The header (with the version number) is covered by the HMAC, so changing the version byte is detected. **Version 1 files still open** (tested with old-format fixtures). Names read from inside a file are cleaned so they can never point outside the chosen folder (no `..`, no folders, no device names like `CON`).

### 12. Several files at once
**What it does.** Add or drag in any number of files. One password for the whole batch. `.aegis` files are decrypted, anything else is encrypted; a mixed list is refused with a plain message. It carries on past a failure (wrong password, file in use, missing), with a result per file and a summary ("4 of 5 files encrypted and checked. 1 had a problem"). Progress ("Encrypting and checking 2 of 5: report.pdf") and Cancel, which leaves no partial output.

**Never overwrites.** If `report.pdf.aegis` (or the decrypted `report.pdf`) already exists, the new file is saved as `report (2).pdf.aegis` / `report (2).pdf`. Optional output folder in Settings → Files (Advanced).

**Use case.** Changes UC-03 (Encrypt file) and UC-04 (Decrypt file), to match the report's "one or more files" requirement.

### 13. Settings added (Files section)
After encrypting (Ask / Keep / Recycle Bin / Shred), Hide file names, Save files in (folder, Advanced), Shredding passes (1 / 3 / 7, Advanced).

### Claims to update in the report
- The File Encryption module now covers several files, hidden names, verify-then-remove and shredding.
- "The original is kept" is no longer always true: it depends on the user's choice after a verified encrypt.
- Scope: secure shredding is back in scope (Table 1.1).

---

## Phase 4: Vulnerability Scanner (file check)

The lookup is still **hash-only**: the SHA-256 fingerprint is computed on this PC and only that is sent. The file is never uploaded. The page name is unchanged. "Results provided by VirusTotal." is shown under every result and in every exported report.

### 14. Simple view (default)
**What it shows.** One clear verdict with icon, word and colour (Clean / Suspicious / Harmful / "Not known (not the same as safe)"); "12 of 71 security engines flagged this file"; a **stacked bar** (harmful / suspicious / clean / could not check) with the counts written underneath; **What this means** and **What to do** in plain words (for Harmful: do not open it, delete it and empty the Recycle Bin, and if it was run, disconnect from the network and do a full Windows Security scan, change passwords from a clean device, and tell whoever does your IT); the **main threat type in everyday words** (for example "Trojan: a program that pretends to be useful but does something harmful in the background", with 20 categories explained); the first five engines that flagged it with their detection names; file facts (size, type, first seen, times sent in); and the SHA-256 with a **Copy** button.

"Not known to VirusTotal" never reads as safe: the screen says it "does NOT mean it is safe", and a test checks this.

### 15. Detailed view (one click away)
**What it shows.** "Show the detailed view (every engine)" opens the full list: engine name, result (icon + word + colour), detection name, engine version and the engine's last update. It has filter chips with counts (All / Flagged / Suspicious / Clean / Could not check), sort (Worst first / Engine name A-Z) and a search box. Below that is everything else VirusTotal knows: threat categories and families with how many engines used each, tags, digital signature details, other known file names, community votes, and how many engines could not check the file.

**Wording on screen and in exports:** "This list shows what each security engine said about this one file. It is not a list of all known harmful programs."

### 16. Export
"Copy summary" (plain text, ready to paste into an email). "Save report…" as **.txt**, **.html** (a self-contained page with no scripts and no outside links; everything from VirusTotal is HTML-escaped and a strict content security policy is set, so a crafted engine or file name cannot inject anything) or **.json** (VirusTotal's raw reply, pretty-printed; it never contains the API key). Saving is logged (file name and format only).

**Use case.** Changes UC-05 (Check a file).

**Screens to capture.** A Harmful result (simple view, with the bar and "What to do"). A Not-known result. The detailed view with the Flagged filter on. The saved HTML report opened in a browser.

**Robustness.** The reader of VirusTotal's reply now ignores fields of the wrong type instead of failing the whole check (found and fixed through a test). Tests cover all categories, missing fields, wrong field types, a 500-engine list, 404 (not known), 429 (limit), offline and timeout.

**Limitations (for the report).**
- The hash-only lookup cannot judge a file VirusTotal has never seen; it says "not known", never "safe".
- A clean result is not a guarantee: brand-new threats can go undetected for days.
- The free VirusTotal key is for personal, non-commercial use and allows 4 lookups a minute and 500 a day (shown in Settings → Scanner). A shop using it commercially would need a paid licence.
- It checks one file at a time, on demand. It is not a real-time antivirus, and Windows Security still does that job.

**Not done yet (Should, after the Phase 5 Musts):** automatic countdown and retry when the free limit is hit, a local result cache, and a history list of past checks.

---

## Phase 5: Security Dashboard

The Dashboard still **only reads**. It never changes a Windows setting. Every "fix" is the person's own action: Aegis SDS explains why it matters, lists the steps, can open the right Windows page, and can copy (never run) a PowerShell command. Nothing runs on a timer: checks run when the person clicks **Run scan** or **Re-check this**.

### 17. More checks (12 → 35), in six groups
| Group | Checks (weight) |
|---|---|
| Malware protection | Antivirus (3), Real-time protection (3), Tamper protection (2), Virus definitions age (2), Last Defender scan (1), Cloud protection (1), SmartScreen (1), Ransomware folder protection (Info) |
| Network | Firewall (3), Open ports (3), SMBv1 (2), Remote Desktop (2), Remote Desktop sign-in check / NLA (2), Remote-access services (2), Shared folders (1), Remote Assistance (1), Name resolution LLMNR/NetBIOS (Info), Web proxy (Info), Hosts file (Info) |
| Programs and startup | Programs running from unusual places (1), Startup items (1), Remote-control programs such as AnyDesk/TeamViewer (Info) |
| Accounts | Automatic sign-in (3), Day-to-day administrator (2), Built-in Administrator (2), UAC (2), Guest (2), Number of administrators (1), Password and lock-out policy (1), Screen lock (1) |
| Updates | Recent updates (3), Update policy (2), Windows version still supported (2) |
| This device | BitLocker (2), Secure Boot (1) |

**Why these weights.** 3 = a gap that on its own lets an attacker in or keeps malware running (no antivirus, firewall off, a dangerous port open to the network, automatic sign-in with a stored password, no recent updates). 2 = a serious weakening that needs a second mistake to be exploited (UAC off, Guest on, old SMBv1). 1 = good practice that reduces damage (screen lock, startup items). **Info (0)** = useful to know but not right or wrong for every shop (a proxy, remote-control tools, a customised hosts file), so it never changes the score and never appears in "Fix these first".

**Status words.** Passed, Warning, Problem, Info, Not checked. Each has its own icon as well as a colour. "Not checked" (usually "run as administrator to read this") is left out of the score, never counted against the user.

### 18. Guidance on every item
Each item has **Why and how to fix**: a short "Why it matters", numbered steps, and where Windows has one, an **Open the Windows page** button (for example Windows Security → Firewall, Windows Update, Startup apps). Only a fixed allowlist of Windows pages and tools can be opened (ms-settings:, windowsdefender://, and a few Windows tools such as services.msc); anything else is refused, and the list is checked again right before launching. Some items also offer **Copy PowerShell command**: it is copied for the person to read and run, never run by Aegis SDS. Opening a page and copying a command are logged (item title only).

### 19. Re-check one item
After changing a setting in Windows, **Re-check this** reads just that one item again and updates the score, without a full scan. Logged as `dashboard.recheck`.

### 20. Last scan and reminder
The time and score of the last scan are kept in `dashboard.json` (only a time and a number). When the Dashboard is opened it shows "Last scan 3 days ago, score 87" and, after 7 days, "It has been N days since your last scan…". This is worked out only when the page is shown; there is no background process.

### 21. Privacy and safety details worth mentioning
- **Automatic sign-in:** the check only asks whether a stored password *exists*; it never reads it (a test proves the value is never requested).
- **Open ports:** read from Windows' own port tables; only ports open to the network count, ports open only to this PC are ignored. Explained in plain words ("Port 23 (Telnet): sends everything, including passwords, unencrypted").
- **Unusual programs:** wording is "worth a look", never "malware". Programs running from Downloads, Temp or the Recycle Bin are listed.
- **BitLocker:** Windows Home has no BitLocker, so that is shown as Info and points to Aegis File Encryption instead of being marked a failure.
- An error in one check never stops the rest; the item shows "Not checked" with only the kind of error (no message, which could contain a path).

**Use case.** Changes UC-06 (View security posture). New: UC-12 Re-check one item.

**Screens to capture.** Dashboard after a scan with a few warnings; one item opened showing Why/Steps/Open page/Copy command; an Info item; the Open ports item listing ports; the reminder line.

**Limitations (for the report).**
- It checks settings, not the files on disk; it is not a virus scan.
- Some checks need administrator rights; without them they show "Not checked".
- It cannot tell whether an open port or remote tool is wanted, so it explains and leaves the decision to the user.

**Not done yet (Should):** ignore list ("I know about this"), score history chart, "Run as administrator" button, choose which checks run.

---

## Phase 7: Hardening, performance and handover

### 22. Security review (what was checked, what was found)
| Area | Checked | Result |
|---|---|---|
| Network | Every use of networking in the source | Only the VirusTotal check uses the internet. No listener of any kind. Now enforced by a test that reads the source code. |
| Starting programs | Every `Process.Start` | Four places only: allowlisted Windows pages (checked again just before opening), Explorer on the data folder, Explorer on a result file, the VirusTotal web page. Enforced by a test. |
| Dashboard | Could it change Windows? | No registry writes, no WMI methods, no PowerShell or cmd. Enforced by a test. |
| Recovery | Any reset, recovery code, security question or password change | None. Enforced by a test. |
| Randomness | Salts, keys, nonces, shred data | All from the cryptographic generator. No `System.Random` in the app. Enforced by a test. |
| Key derivation | Can PBKDF2 be weakened? | The setting only offers 600,000 or more; any other value is rejected and the default used. |
| SQL | String-built queries | None; all queries use parameters. |
| Keys in memory | Key bytes after use | Wiped with `CryptographicOperations.ZeroMemory` (vault key on lock, derived keys after use). |
| Activity Log | Every log line built from data | **Fixed:** a failed shred logged Windows' own error text, which can contain the full path even when "names only" is on; now a fixed reason is logged. **Fixed:** changing the output-folder setting logged the folder path (which contains the Windows user name); now it logs "a new folder". |
| Crashes | Errors on background threads | **Fixed:** these were not caught. Now logged with the kind of error only, never its message. |
| Two copies | Two copies of the app open together | **Fixed:** both could write the vault and log at once. Now a second copy says "Aegis SDS is already open" and closes. |
| Browser link | No default browser set | **Fixed:** opening the VirusTotal page could raise an error; now handled. |

**Known limitations (for Chapter 6/7).** The master password is a .NET string while typed and unlocking, so a copy can stay in memory until the garbage collector reuses it; an attacker who can read this PC's memory while the app runs could find it. Shredding cannot guarantee removal on SSDs, USB sticks or cloud folders (the app warns). The VirusTotal key is protected by DPAPI, so anyone signed in as the same Windows user can use it.

### 23. Performance (Chapter 6)
Measured on the development PC on 30 Nov 2026: 12 logical processors, Windows 11 (NT 10.0.26200), .NET 8.0.22, Release build. Speed test with `PerformanceTests`; app figures with `tools\measure-app.ps1` (median of 3 launches).

| Measurement | Result |
|---|---|
| PBKDF2-HMAC-SHA256, 600,000 iterations | 48 ms (median of 3) |
| Create vault | 158 ms |
| Unlock vault | 49 ms |
| Encrypt 1 GB (including the read-back check) | 3.8 s (269 MB/s) |
| Decrypt 1 GB | 1.1 s (940 MB/s) |
| Memory while encrypting 1 GB | 75 MB before, peak 81 MB (the file is streamed, not loaded) |
| Shred 256 MB, 1 pass | 0.2 s (1,596 MB/s) |
| Security Dashboard scan, 35 checks | 6.0 s |
| Start-up to window shown | 347 ms median (runs: 366, 346, 347); the very first launch after a build was 707 ms while Windows loaded the files |
| Memory when idle | 129 MB working set, 89 MB private |
| Memory after a Dashboard scan | 182 MB working set |
| CPU while settling after start-up (first 15 s) | 656 ms (one-off start-up work) |
| CPU while idle for the next 30 s | 0 ms (0.00% of one core) |

**How to read these.**
- Unlocking takes about 50 ms, so the deliberately slow key derivation (600,000 rounds) is not noticeable to the user, yet each password guess costs an attacker the same 50 ms.
- 1 GB encrypts in under 4 seconds and memory barely moves (+6 MB), so even large files are fine on an ordinary shop PC.
- Idle CPU of 0.00% confirms the low-footprint requirement: Aegis SDS does nothing in the background. The 656 ms after start-up is .NET finishing its start-up work once.
- Shredding at 1.6 GB/s on this PC's SSD shows how fast the drive accepts writes, which is also why the app warns that shredding cannot guarantee removal on SSDs.
- The Dashboard scan takes about 6 seconds. Most checks are quick registry reads; the slower ones ask Windows through WMI (Defender, BitLocker, accounts), which is the likely cause, though the time per check was not measured separately.

Earlier figures from the 2-core development container (122 ms key derivation, 173 MB/s encrypt) show the same pattern on a much slower machine.

Why encrypt is slower than decrypt: encrypting writes the file, then reads it all back and checks it before keeping it, so it does about twice the work.

**Low footprint (non-functional requirement).** Nothing runs on a timer: no background scanning, no polling, no update checks. The idle CPU measurement shows this.

### 24. Automated tests
487 unit tests, in 22 files. The new `SecurityRulesTests` checks the source code itself for the rules above, so a future change that adds a listener, a password reset or a registry write fails the build's tests.

**Version.** The app is now version 1.0.0 (shown in the Activity Log on start).

---

## Extra features (Shoulds, 30 Nov)

### 25. Vault backup and restore
**Back up vault** (Credential Vault → Vault options) saves the vault as `Aegis vault backup 2026-11-30.aegisvault`. The backup is the vault exactly as it is, still encrypted. It opens only with the same master password (and key file). There is no separate backup password, so **this is not a recovery path**: someone who forgot the master password cannot use a backup either.
- Made with SQLite's own backup feature (a consistent copy even mid-write), written to a temp file, checked, then moved into place.
- The wrong-try counter is not copied into the backup.
- **Restore from a backup** is offered on the first-run screen (new PC, or after erasing) and in Vault options. It is **never offered on the locked or blocked screen**, so it cannot be used to get around the lock-out: a blocked vault must be erased first.
- Restoring first unlocks a private copy with the password typed. Only if that works is the current vault replaced, so a wrong password changes nothing. Every wrong try counts towards the lock-out like a normal unlock.
- The replaced vault is kept aside (`vault.before-restore-<date>.db`, still encrypted) in case the wrong backup was chosen; **Erase vault** removes it too.
- Old format-1 backups are upgraded when restored; the backup file itself is left untouched.
- Logged: `vault.backup.saved`, `vault.restored`, `vault.restore.failed` (count only).
- **Use case UC-13 Back up and restore vault.**
- Limitation: a backup is only as current as the day it was made.

### 26. Encrypt a whole folder
**Add a folder…** on File Encryption (or drag a folder in). Every file in it and its subfolders is added to the list and handled like any batch: same password, verify-after-encrypt, progress, cancel, and the same after-encrypt choice.
- A folder with normal files is encrypted; any `.aegis` files already in it are left alone. A folder of only `.aegis` files is decrypted. So a folder is never "mixed".
- Hidden and system files (desktop.ini, Thumbs.db) are left out. **Links and junctions are never followed**, so a link cannot pull in files from elsewhere.
- The same protected places as shredding are refused (Windows, Program Files, Aegis's own data, a whole drive, the whole user folder). More than 2,000 files is refused, so a wrong choice is noticed before hours of work.
- With an output folder set in Settings, subfolders are kept (`Output\Invoices\2026\a.pdf.aegis`), so two files with the same name never collide.
- The list shows "2026\invoice.pdf" and a note like "Added 14 files from "Invoices" (with its subfolders). Left out: 2 files already encrypted."

### 27. Dashboard: "I know about this"
For things a shop needs on purpose (Remote Desktop, a shared folder), an item can be marked **I know about this**.
- It stays listed with its real status plus "(ignored)" in grey, but no longer lowers the score or appears in "Fix these first". **Stop ignoring** undoes it.
- The score always says how many items are ignored, so nothing is hidden.
- **Cannot be ignored:** the most important protections (weight 3: antivirus, real-time protection, firewall, open ports, automatic sign-in, recent updates) and the vault, because there is no everyday reason to live without them.
- Asks first (default No). Saved as check ids only in `dashboard.json`. Logged.

### 28. VirusTotal limit: countdown and retry
A free key allows 4 lookups a minute. When VirusTotal says the limit is reached, the File Check now waits (for as long as VirusTotal asks, 5 s to 2 min, otherwise 1 minute) with a visible countdown, then tries again by itself, up to 3 times. The file is fingerprinted once; only the lookup is repeated. **Cancel** stops it at any point. If it is still limited after 3 waits, the message says the daily limit (500) is probably reached and to try tomorrow.

**Version 1.1.0. Tests: 526.**
