# Aegis SDS: Manual Test Checklist

Follow the steps, compare with the expected result, and take a screenshot where it says 📷. Types: Unit, Integration, System, Security, Performance, Usability.

Tip: to see the first-run welcome again, close the app and delete `%LOCALAPPDATA%\AegisSDS\settings.json`.

## Automated tests
| ID | Steps | Expected | Type |
|---|---|---|---|
| AT-01 | `dotnet test` in `C:\aegisSDS` | All tests pass (Phase 1: 301) 📷 | Unit |

## Settings (Phase 1)
| ID | Steps | Expected | Type |
|---|---|---|---|
| ST-01 | First start with no settings file | Welcome box with "Use the recommended settings" and "Let me choose"; first button has focus 📷 | Usability |
| ST-02 | Click "Let me choose" | Settings page opens, Settings highlighted in the sidebar; welcome does not come back after restart | System |
| ST-03 | Settings → "Lock the vault after" → 2 minutes | Chip shows a tick; "Modified" badge and Reset appear; Activity Log shows "Lock the vault after: 5 minutes → 2 minutes" 📷 | System |
| ST-04 | Unlock vault, wait 2 minutes without touching the app | Vault locks; message "Locked after 2 minutes of inactivity"; log entry `vault.autolocked` | System |
| ST-05 | Simple mode: look at "Lock the vault after" | Only 1–15 minutes shown | Usability |
| ST-06 | Tick "Show advanced settings" | 30 min and 1 hour appear with a warning sign; "Password hashing strength" and "Most entries to keep" appear 📷 | Usability |
| ST-07 | Choose "1 hour" | "This is less safe" box with "No" selected. Press Enter: nothing changes. Choose again, click Yes: value changes and log shows a **Warning** `settings.changed.lessSafe` 📷 | Security |
| ST-08 | Click Reset on a modified setting | Back to recommended; badge disappears | System |
| ST-09 | Type "clip" in Search | Only "Clear copied passwords after" shows; preset/key/about cards hidden | Usability |
| ST-10 | Tick "Show only what I changed" | Only modified settings show | Usability |
| ST-11 | Quick setup → Stricter → Use these | Box lists every change (e.g. 5 minutes → 2 minutes) before applying; after Yes, values change 📷 | Usability |
| ST-12 | Save settings to a file, open the JSON in Notepad | Holds only setting values, no key or password | Security |
| ST-13 | Edit the saved JSON: set `security.autoLockMinutes` to 60, load it | "Less safe" warning lists it; No = nothing changes | Security |
| ST-14 | Edit the JSON: set `security.kdfIterations` to 1000, load it | Reported as skipped; value stays 600,000 (hard limit) | Security |
| ST-15 | Close app, put `hello` into `settings.json`, start app | App starts with recommended settings; `settings.unreadable-….json` kept; Warning in log | Integration |
| ST-16 | Theme → Light, restart | Light colours and light title bar 📷 | Usability |
| ST-17 | Settings → Scanner: paste a key, Save; open Vulnerability Scanner | Scanner shows ready; log `scanner.key.saved`; the key text appears nowhere in the log | Security |
| ST-18 | Settings → Data and privacy → Open data folder | Explorer opens `%LOCALAPPDATA%\AegisSDS` with vault.db, settings.json, activity.db | System |
| ST-19 | Keyboard only: Tab through Settings | Every chip, checkbox and button can be reached; focused chip has a visible outline | Usability |

## Activity Log (Phase 1)
| ID | Steps | Expected | Type |
|---|---|---|---|
| AL-01 | Open Activity Log after using the app | Newest first; Time, Type, Area, What happened; legend with icon + word + colour 📷 | Usability |
| AL-02 | Lock the vault, type a wrong master password | New **Security** row (shield icon, red bar) appears live: "Wrong master password entered (attempt 1 in a row)". Nothing about what was typed 📷 | Security |
| AL-03 | Add, edit, delete a vault entry | Rows say "A vault entry was added/changed/deleted" with no title, username or website | Security |
| AL-04 | Copy a password | "Password copied from a vault entry (cleared after 30 seconds)"; Win+V clipboard history does not show it | Security |
| AL-05 | Encrypt a file, then decrypt with a wrong password | Success row with the file name only (no folder); then a Security row "wrong password, or the file was changed" | Security |
| AL-06 | Settings → turn off "Show file names in the log", encrypt a file | Row says "Encrypted a file" | Security |
| AL-07 | Filters: Today / Vault / Security; search "unlock" | List narrows correctly | System |
| AL-08 | Export to CSV, open in Excel | Columns Time, Severity, Category, Action, Message; local times 📷 | System |
| AL-09 | Clear log → No | Nothing deleted | Usability |
| AL-10 | Clear log → Yes | Only one entry left: "The Activity Log was cleared" (Warning) | System |
| AL-11 | Lock Windows (Win+L) with the vault unlocked, sign back in | Vault is locked; log "Vault locked because Windows was locked or went to sleep" | Security |
| AL-12 | Run a Dashboard scan | "scan started" and "scan finished: score N" rows | System |
| AL-13 | Dashboard → Your modules | Lists Activity Log (events today) and Settings (changed count) | Usability |
