# Aegis SDS: Manual Test Checklist

Follow the steps, compare with the expected result, and take a screenshot where it says 📷. Types: Unit, Integration, System, Security, Performance, Usability.

Tip: to see the first-run welcome again, close the app and delete `%LOCALAPPDATA%\AegisSDS\settings.json`.

## Automated tests
| ID | Steps | Expected | Type |
|---|---|---|---|
| AT-01 | `dotnet test` in `C:\aegisSDS` | All tests pass (Phase 1: 301, Phase 2: 347, Phase 3: 400, Phase 4: 422, Phase 5: 473, Phase 7: 487, extras: 526) 📷 | Unit |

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

## Credential Vault: lockout, erase, key file (Phase 2)
Tip: to try the lockout quickly, use a throw-away vault. You can always erase it afterwards.

| ID | Steps | Expected | Type |
|---|---|---|---|
| CV-01 | Existing vault from Phase 1: unlock it | Opens normally; Activity Log "The vault was upgraded to the new format… A copy of the old file was kept"; `vault.v1-backup-….db` appears in the data folder | Integration |
| CV-02 | Lock, unlock again | No second upgrade message; entries all there | Integration |
| CV-03 | Locked: enter 2 wrong passwords | "2 wrong tries so far. 3 more before you have to wait." with a warning icon 📷 | Usability |
| CV-04 | Enter wrong passwords until the 5th | Unlock button disabled, countdown "try again in 30 seconds (at hh:mm:ss)", "Forgot your master password?" still visible 📷 | Security |
| CV-05 | Close and reopen Aegis SDS during the wait | Still waiting (count kept) | Security |
| CV-06 | During a wait, set the Windows clock back an hour, reopen the vault page | Still waiting; the wait does not get shorter | Security |
| CV-07 | Right password after a wait | Unlocks; count reset (lock again: no "wrong tries" text) | System |
| CV-08 | 10 wrong tries in a row | "Vault blocked" card, password box gone; log `vault.lockout.blocked` (Security) 📷 | Security |
| CV-09 | Restart the app when blocked | Still blocked | Security |
| CV-10 | "Forgot your master password?" → Erase window | Lists what is destroyed and kept; Cancel focused; red button disabled 📷 | Usability |
| CV-11 | In the erase window press Enter, or Esc | Window closes, nothing deleted; log `vault.erase.cancelled` | Security |
| CV-12 | Type `erase my vault` (lower case) | Red button stays disabled | Security |
| CV-13 | Type `ERASE MY VAULT`, click Erase | Setup screen with "The vault was erased…"; `vault.db` gone from the data folder; log `vault.erased` (Warning); Settings and Activity Log still there 📷 | System |
| CV-14 | Unlocked vault → Vault options → Erase | First asks to save an encrypted copy; Yes → save dialog; then the erase window | Usability |
| CV-15 | Settings → Vault safety | Shows the vault status; "Erase vault and start over…" opens the same erase window | System |
| CV-16 | Create a vault with "Also require a key file" → Create a new key file | `.aegiskey` file created; Create vault refuses until the key-file box is ticked 📷 | Usability |
| CV-17 | Lock; unlock with password only | "This vault also needs its key file. Choose it below." (does not count as a wrong try) | Security |
| CV-18 | Unlock with the right password and a different file | "Wrong master password or key file." and counts as a wrong try | Security |
| CV-19 | Unlock with password + right key file | Opens | System |
| CV-20 | Open the key file in Notepad, add a space, save, try to unlock | Wrong password or key file (an edited key file no longer works) | Security |
| CV-21 | Vault without key file → Vault options → add a key file with the wrong master password | "Wrong master password. Nothing was changed."; log Security row | Security |
| CV-22 | Add a key file with the right password; lock; unlock | Now needs the key file; master password unchanged | System |
| CV-23 | Remove key file (right password + current key file) | Back to password only | System |
| CV-24 | Vault options → Save an encrypted copy, then open the copy in Notepad | Unreadable (encrypted); log `vault.copy.saved` with the file name only | Security |
| CV-25 | Encrypt a test file, then try to decrypt it 4 times with wrong passwords | From the 4th try: "Several wrong passwords in a row. Waiting 2 seconds…" | Security |
| CV-26 | Settings (Advanced) → "Block the vault after" → 20 | "Less safe" confirmation; the setting note mentions the sabotage risk | Usability |

## File Encryption and Shredding (Phase 3)
Use a test folder such as `C:\AegisTest` with some copies of documents. Never test shredding on real files.

| ID | Steps | Expected | Type |
|---|---|---|---|
| FE-01 | Drag 3 normal files into "Encrypt or decrypt" | List with names and sizes; button "Encrypt 3 files" 📷 | Usability |
| FE-02 | Add one `.aegis` file to that list | "This list has both .aegis files and normal files…"; Encrypt button hidden | Usability |
| FE-03 | Encrypt 3 files with a strong password | Progress "Encrypting and checking 1 of 3…"; each row "Encrypted and checked. Saved as …" ✓; "What about the original?" window with Keep focused 📷 | System |
| FE-04 | In that window press Enter | Originals kept; message says anyone can still read them; log `file.original.kept` | Usability |
| FE-05 | Repeat, choose "Move to the Recycle Bin" | Originals in the Recycle Bin and restorable; log `file.original.recycled` | System |
| FE-06 | Repeat, choose "Shred…" | Shred confirmation (type SHRED for several); after confirming, originals gone; results in the Shred section | System |
| FE-07 | Settings → Files → After encrypting → "Keep it"; encrypt a file | No question asked | System |
| FE-08 | Tick "Hide file names", encrypt `Payroll.xlsx` | Output `Encrypted file <date> 1.aegis`; opening it in Notepad does not show "Payroll" 📷 | Security |
| FE-09 | Decrypt that file (with the original deleted) | Restored as `Payroll.xlsx` | System |
| FE-10 | Encrypt `a.txt` when `a.txt.aegis` already exists | New file `a (2).txt.aegis`; the old one untouched | System |
| FE-11 | Decrypt 3 files where one has a different password | 2 decrypted ✓, 1 Security row "Wrong password, or the file was changed"; summary "2 of 3…" | System |
| FE-12 | Decrypt a `.aegis` file made with the Phase 1/2 version | Opens normally (format 1 still supported) | Integration |
| FE-13 | Open a `.aegis` file in a hex editor, change one byte, decrypt | "Wrong password, or the file was changed" (tamper detected), Security log row | Security |
| FE-14 | Encrypt a 1 GB file and click Cancel half way | "Cancelled. Nothing was written."; no `.aegis` or `.tmp` file left; original untouched | System |
| FE-15 | Time encrypting a 1 GB file (for Chapter 6) | Note the time; it includes the automatic check | Performance |
| SH-01 | Shred area → Choose files… → 1 test file | Storage note for that drive (e.g. "This is an SSD…") 📷 | Usability |
| SH-02 | "Why best-effort?" | Explanation of wear levelling, cloud versions, shadow copies; "encrypt first" | Usability |
| SH-03 | Shred permanently… (one file) | Confirmation with name, size, "does not go to the Recycle Bin and cannot be undone"; Cancel focused; red button disabled until the box is ticked 📷 | Security |
| SH-04 | Press Enter in the confirmation | Cancelled, nothing changed; log `file.shred.cancelled` | Security |
| SH-05 | Tick, Shred | File gone (not in the Recycle Bin); result ✓ "Shredded."; log `file.shredded` with the name only | System |
| SH-06 | Choose a folder with subfolders | Confirmation shows counts, size and the first 10 names; must type SHRED; afterwards the folder is gone 📷 | System |
| SH-07 | Open a test file in Word, shred it | "The file is open in another program"; close Word → "Try the files that were in use again" works | System |
| SH-08 | Make a test file read-only, shred it | Shredded | System |
| SH-09 | Try to shred `C:\Windows`, `C:\Program Files`, `C:\`, your user folder, or `%LOCALAPPDATA%\AegisSDS` | Refused with a plain reason; nothing touched; Warning log row 📷 | Security |
| SH-10 | Folder containing a shortcut-like link (`mklink /D link C:\SomeFolder` in an admin prompt) | The link is left alone and its target untouched; result note about links | Security |
| SH-11 | Shred a large folder and click Stop | Current file reported as partly overwritten (damaged, not deleted); the rest "Not started" | System |
| SH-12 | Settings (Advanced) → Shredding passes → 3 | Confirmation says "overwritten 3 times" | System |

## Vulnerability Scanner (Phase 4)
Safe test file: the EICAR test file is a harmless text file that every antivirus is designed to flag (see eicar.org). Windows Security usually removes it as soon as it is saved, which is expected; if that happens, use any file that has already been flagged on VirusTotal's website, or skip VS-03 and take the screenshot from a known result.

| ID | Steps | Expected | Type |
|---|---|---|---|
| VS-01 | Check a normal Windows file (e.g. `C:\Windows\notepad.exe`) | "Clean" with icon; "0 of N security engines flagged"; mostly green bar; "What this means" says not a guarantee 📷 | System |
| VS-02 | Check a file you just made yourself (a new text file) | "Not known (not the same as safe)"; "does NOT mean it is safe"; nothing says safe 📷 | Security |
| VS-03 | Check the EICAR test file | "Harmful"; red bar segment; "What to do" starts "Do not open it", "Delete it"; engines that flagged it listed 📷 | System |
| VS-04 | Click Copy next to the fingerprint, paste in Notepad | 64-character SHA-256 | Usability |
| VS-05 | "Show the detailed view" | Full table: engine, result (icon + word), detection name, version, updated; the note that it is not a list of all malware 📷 | Usability |
| VS-06 | Filter chips Flagged / Clean / Could not check; type an engine name in search; sort A-Z | List narrows and sorts correctly; counts shown on chips | System |
| VS-07 | Copy summary, paste into Notepad | Plain report with verdict, steps, engines and "Results provided by VirusTotal" | Usability |
| VS-08 | Save report as .html and open it in a browser | Readable report; no scripts; attribution present 📷 | System |
| VS-09 | Save report as .json and open it | VirusTotal's data; no API key anywhere in it | Security |
| VS-10 | Unplug the network, check a file | Plain "Could not reach VirusTotal" message; Error row in the Activity Log | System |
| VS-11 | Check 5 files within a minute on a free key | 5th says the free limit was reached (4 a minute) | System |
| VS-12 | Watch network traffic (optional: Resource Monitor → Network) during a check | Only a small request to virustotal.com; the file is not uploaded | Security |

## Security Dashboard (Phase 5)
| ID | Steps | Expected | Type |
|---|---|---|---|
| SD-01 | Open the Dashboard, click Run scan | About 35 items in six groups; score, rating and summary ("N passed · N warnings · N for your information") 📷 | System |
| SD-02 | Run as a normal user, then as administrator | Some items "Not checked" as normal user, fewer as admin; score not lowered by "Not checked" | System |
| SD-03 | Open any Warning item → "Why and how to fix" | Why it matters, numbered steps, and an Open page button where there is one 📷 | Usability |
| SD-04 | Click "Open the Windows page" on Firewall | Windows Security opens on Firewall; Activity Log row "Opened the Windows page for…" | System |
| SD-05 | Click "Copy PowerShell command", paste in Notepad | The command text; nothing ran; log row | Security |
| SD-06 | Turn on Windows Firewall for a profile that was off (or another setting), back in Aegis click "Re-check this" | Item changes to Passed, score goes up, no full scan; log row "Re-checked…" | System |
| SD-07 | Look at an Info item (e.g. Web proxy, Remote-control programs) | Blue Info label + icon; not in "Fix these first"; score unchanged | System |
| SD-08 | Open ports item | Lists ports open to the network with process names; 127.0.0.1-only ports not listed | System |
| SD-09 | Close and reopen Aegis, open Dashboard | "Last scan today at HH:mm, score N" | System |
| SD-10 | Edit `%LOCALAPPDATA%\AegisSDS\dashboard.json`, set lastScanUtc 10 days back, reopen | "It has been 10 days since your last scan…" | System |
| SD-11 | Open Task Manager while the Dashboard is idle | No CPU use from Aegis; nothing scanning in the background | Performance |
| SD-12 | Check `dashboard.json` and the Activity Log after a scan | Only time and score in the file; no passwords, paths or secret values in the log | Security |

## Hardening and performance (Phase 7)
| ID | Steps | Expected | Type |
|---|---|---|---|
| HD-01 | Open Aegis SDS, then try to open it a second time | "Aegis SDS is already open"; the second copy closes; the first is unaffected | System |
| HD-02 | Shred a file that is open in Word with "File names in log" set to names only | Log row says "it was open in another program", no full path 📷 | Security |
| HD-03 | Settings (Advanced) → Save files in → choose a folder | Log row says "previous folder → a new folder", no path | Security |
| HD-04 | `netstat -ano` (find Aegis SDS's PID in Task Manager) while the app is open | No listening ports for Aegis SDS 📷 | Security |
| HD-05 | Turn off the network, use every module except the file check | Everything works | System |
| PF-01 | `set AEGIS_PERF=1` then the performance test (see README) | Timings printed and saved to `%TEMP%\aegis-perf-results.txt` 📷 | Performance |
| PF-02 | `powershell -ExecutionPolicy Bypass -File tools\measure-app.ps1` | Start-up time, idle memory, idle CPU near 0, memory after a scan; saved to `perf-app-results.txt` 📷 | Performance |
| PF-03 | Run `build-exe.cmd`, copy `publish\AegisSDS.exe` to a PC without .NET | Starts and works | System |

## Extra features (30 Nov)
| ID | Steps | Expected | Type |
|---|---|---|---|
| BR-01 | Unlock vault → Vault options → Back up vault…, save to a USB stick or Desktop | `Aegis vault backup <date>.aegisvault` saved; message says keep it off this PC; log row 📷 | System |
| BR-02 | Open the backup in Notepad | Unreadable; no entry titles or passwords visible | Security |
| BR-03 | Add an entry, then Restore from a backup… and choose BR-01's file, type a wrong password | "Not the master password of this backup. Nothing was changed."; vault unchanged; wrong-try count goes up 📷 | Security |
| BR-04 | Restore again with the right password | Vault unlocked showing the backup's entries (the new entry is gone); a `vault.before-restore-*.db` file next to vault.db | System |
| BR-05 | Lock the vault | No "Restore" button on the locked screen | Security |
| BR-06 | Erase vault, then on the first-run screen click Restore from a backup… | Vault comes back from the backup 📷 | System |
| BR-07 | Erase vault | The `before-restore` copy is erased too; the backup on USB is not touched | Security |
| FO-01 | File Encryption → Add a folder…, choose a folder with subfolders | All files listed as "sub\name"; note says how many were added and what was left out 📷 | System |
| FO-02 | Encrypt them, then add the same folder again | Now only .aegis files are found and offered to decrypt | System |
| FO-03 | Add C:\Windows or your whole user folder | Refused with a plain reason | Security |
| FO-04 | Settings → set an output folder, encrypt a folder with subfolders | Output has the same subfolders | System |
| IG-01 | Turn on Remote Desktop, scan, open it → I know about this → Yes | Shown as "Problem (ignored)" in grey; score goes up; "The score leaves out 1 item…" shown 📷 | System |
| IG-02 | Click Stop ignoring | Counts again; score drops back | System |
| IG-03 | Open the Firewall or Antivirus item | No "I know about this" button | Security |
| VT-01 | Check 5 different files quickly with a free key | 5th shows "Trying again in N s (wait 1 of 3)" and finishes by itself 📷 | System |
| VT-02 | During the countdown click Cancel | "Check cancelled. Nothing more was sent." | System |
