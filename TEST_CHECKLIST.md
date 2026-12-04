# Aegis SDS: Testing guide and checklist

One file for everything: the order to test in, which test file to use for each test, and where to record the result.

**How to use it**

* Work through the sections **in this order**. It is not the same as the ID order, because the vault tests block and erase the vault, so they come last.
* Fill in the **Result** column as you go: ✅ pass, ❌ fail, N/A not applicable. Rows already done are marked ✅.
* 📷 = take a screenshot (**Win+Shift+S**) and name it after the ID, e.g. `ST-03.png`.
* If something does not match **Expected**, don't get stuck: screenshot it, mark ❌, carry on, and send all the ❌ together at the end.
* Test types: Unit, Integration, System, Security, Performance, Usability.

**Handy places**

* Data folder: press **Win+R**, type `%LOCALAPPDATA%\\\\AegisSDS`, Enter.
* Test files: `C:\\\\AegisTest` (built by the script in step 0).
* To see the first-run welcome again: close the app and delete `settings.json` from the data folder.

\---

## 0\. Setup (about 10 min)

1. In PowerShell:

```
   cd C:\\\\aegisSDS
   powershell -ExecutionPolicy Bypass -File tools\\\\make-test-files.ps1
   dotnet run --project src\\\\AegisSDS.App
   ```

The script builds `C:\\\\AegisTest` with fake files (about 2 GB). Run it again any time to get a fresh set; it only touches `C:\\\\AegisTest`.

2. **Back up your real vault first**: Credential Vault → Vault options → Back up vault…, save to your Desktop. Then open it in Notepad. This is BR-01 and BR-02.

   **Test files the script makes**

|Folder in `C:\\\\AegisTest`|Files|Used by|
|-|-|-|
|`1-Encrypt`|`Invoice-001.txt`, `Invoice-002.txt`, `Price-list.csv`|FE-01 to FE-07, FE-11, FE-13, AL-05, AL-06, CV-25|
|`2-HideNames`|`Payroll.xlsx` (fake)|FE-08, FE-09|
|`3-NameClash`|`a.txt`|FE-10|
|`4-BigFile`|`big.bin` (1 GB)|FE-14|
|`5-Folder\\\\Invoices`|files in `2026\\\\Oct`, `2026\\\\Nov`, a hidden `desktop.ini`|FO-01 to FO-04|
|`6-Shred`|`Old-receipt.txt`, `Read-only.txt`, `In-use.txt`|SH-01 to SH-05, SH-07, SH-08, SH-12, HD-02|
|`7-ShredFolder\\\\Old-stock`|a folder with subfolders|SH-06, SH-10|
|`8-ShredStop`|50 files, 1 GB total|SH-11|
|`9-Scanner`|3 brand-new notes|VS-02, VT-01|

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|BR-01|Unlock vault → Vault options → Back up vault…, save to a USB stick or Desktop|save to your Desktop|`Aegis vault backup <date>.aegisvault` saved; message says keep it off this PC; log row 📷|System|✅|
|BR-02|Open the backup in Notepad|the backup from BR-01|Unreadable; no entry titles or passwords visible|Security|✅|

\---

## 1\. Settings (about 20 min)

Do ST-04, ST-15 and ST-16 last: ST-04 needs a 2-minute wait without touching the app, and ST-15/ST-16 need restarts.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|ST-01|First start with no settings file|—|Welcome box with "Use the recommended settings" and "Let me choose"; first button has focus 📷|Usability|✅|
|ST-02|Click "Let me choose"|—|Settings page opens, Settings highlighted in the sidebar; welcome does not come back after restart|System|✅|
|ST-03|Settings → "Lock the vault after" → 2 minutes|—|Chip shows a tick; "Modified" badge and Reset appear; Activity Log shows "Lock the vault after: 5 minutes → 2 minutes" 📷|System|✅|
|ST-05|Simple mode: look at "Lock the vault after"|—|Only 1–15 minutes shown|Usability|✅|
|ST-06|Tick "Show advanced settings"|—|30 min and 1 hour appear with a warning sign; "Password hashing strength" and "Most entries to keep" appear 📷|Usability|✅|
|ST-07|Choose "1 hour"|—|"This is less safe" box with "No" selected. Press Enter: nothing changes. Choose again, click Yes: value changes and log shows a **Warning** `settings.changed.lessSafe` 📷|Security|✅|
|ST-08|Click Reset on a modified setting|—|Back to recommended; badge disappears|System|✅|
|ST-09|Type "clip" in Search|—|Only "Clear copied passwords after" shows; preset/key/about cards hidden|Usability|✅|
|ST-10|Tick "Show only what I changed"|—|Only modified settings show|Usability|✅|
|ST-11|Quick setup → Stricter → Use these|—|Box lists every change (e.g. 5 minutes → 2 minutes) before applying; after Yes, values change 📷|Usability|✅|
|ST-12|Save settings to a file, open the JSON in Notepad|—|Holds only setting values, no key or password|Security|✅|
|ST-13|Edit the saved JSON: set `security.autoLockMinutes` to 60, load it|—|"Less safe" warning lists it; No = nothing changes|Security|✅|
|ST-14|Edit the JSON: set `security.kdfIterations` to 1000, load it|—|Reported as skipped; value stays 600,000 (hard limit)|Security|✅|
|ST-17|Settings → Scanner: paste a key, Save; open Vulnerability Scanner|—|Scanner shows ready; log `scanner.key.saved`; the key text appears nowhere in the log|Security|✅|
|ST-18|Settings → Data and privacy → Open data folder|—|Explorer opens `%LOCALAPPDATA%\\\\AegisSDS` with vault.db, settings.json, activity.db|System|✅|
|ST-19|Keyboard only: Tab through Settings|—|Every chip, checkbox and button can be reached; focused chip has a visible outline|Usability|✅|
|ST-04|Unlock vault, wait 2 minutes without touching the app|—|Vault locks; message "Locked after 2 minutes of inactivity"; log entry `vault.autolocked`|System|✅|
|ST-15|Close app, put `hello` into `settings.json`, start app|—|App starts with recommended settings; `settings.unreadable-….json` kept; Warning in log|Integration|✅|
|ST-16|Theme → Light, restart|—|Light colours and light title bar 📷|Usability|✅|

\---

## 2\. Activity Log (about 15 min)

AL-10 (clear the log) goes last in this section.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|AL-01|Open Activity Log after using the app|—|Newest first; Time, Type, Area, What happened; legend with icon + word + colour 📷|Usability|✅|
|AL-02|Lock the vault, type a wrong master password|—|New **Security** row (shield icon, red bar) appears live: "Wrong master password entered (attempt 1 in a row)". Nothing about what was typed 📷|Security|✅|
|AL-03|Add, edit, delete a vault entry|—|Rows say "A vault entry was added/changed/deleted" with no title, username or website|Security|✅|
|AL-04|Copy a password|—|"Password copied from a vault entry (cleared after 30 seconds)"; Win+V clipboard history does not show it|Security|✅|
|AL-05|Encrypt a file, then decrypt with a wrong password|`1-Encrypt\\\\Invoice-001.txt`|Success row with the file name only (no folder); then a Security row "wrong password, or the file was changed"|Security|✅|
|AL-06|Settings → turn off "Show file names in the log", encrypt a file|`1-Encrypt\\\\Price-list.csv`|Row says "Encrypted a file"|Security|✅|
|AL-07|Filters: Today / Vault / Security; search "unlock"|—|List narrows correctly|System|✅|
|AL-08|Export to CSV, open in Excel|—|Columns Time, Severity, Category, Action, Message; local times 📷|System|✅|
|AL-09|Clear log → No|—|Nothing deleted|Usability|✅|
|AL-11|Lock Windows (Win+L) with the vault unlocked, sign back in|—|Vault is locked; log "Vault locked because Windows was locked or went to sleep"|Security|✅|
|AL-12|Run a Dashboard scan|—|"scan started" and "scan finished: score N" rows|System|✅|
|AL-13|Dashboard → Your modules|—|Lists Activity Log (events today) and Settings (changed count)|Usability|✅|
|AL-10|Clear log → Yes|—|Only one entry left: "The Activity Log was cleared" (Warning)|System|✅|

\---

## 3\. File Encryption and folders (about 25 min)

**Notes for this section**

* Do FE-03 before FE-02: FE-02 needs the `.aegis` file that FE-03 makes.
* If the files in `1-Encrypt` are gone (after FE-05 or FE-06), run the script again.
* **FE-11:** encrypt `Price-list.csv` with a *different* password, then add all three `.aegis` files from `1-Encrypt` and decrypt them with the first password.
* **FE-13:** you don't need a hex editor. This PowerShell line changes one byte of the file:

```
  $p='C:\\\\AegisTest\\\\1-Encrypt\\\\Invoice-002.txt.aegis'; $b=\\\[IO.File]::ReadAllBytes($p); $b\\\[$b.Length-40]=$b\\\[$b.Length-40] -bxor 1; \\\[IO.File]::WriteAllBytes($p,$b)
  ```

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|FE-01|Drag 3 normal files into "Encrypt or decrypt"|`1-Encrypt` (all 3 files)|List with names and sizes; button "Encrypt 3 files" 📷|Usability|✅|
|FE-03|Encrypt 3 files with a strong password|`1-Encrypt` (all 3 files)|Progress "Encrypting and checking 1 of 3…"; each row "Encrypted and checked. Saved as …" ✓; "What about the original?" window with Keep focused 📷|System|✅|
|FE-04|In that window press Enter|(the window from FE-03)|Originals kept; message says anyone can still read them; log `file.original.kept`|Usability|✅|
|FE-02|Add one `.aegis` file to that list|`Invoice-001.txt.aegis` made in FE-03|"This list has both .aegis files and normal files…"; Encrypt button hidden|Usability|✅|
|FE-05|Repeat, choose "Move to the Recycle Bin"|`1-Encrypt` (all 3 files)|Originals in the Recycle Bin and restorable; log `file.original.recycled`|System|✅|
|FE-06|Repeat, choose "Shred…"|`1-Encrypt` (all 3 files)|Shred confirmation (type SHRED for several); after confirming, originals gone; results in the Shred section|System|✅|
|FE-07|Settings → Files → After encrypting → "Keep it"; encrypt a file|any file in `1-Encrypt`|No question asked|System|✅|
|FE-08|Tick "Hide file names", encrypt `Payroll.xlsx`|`2-HideNames\\\\Payroll.xlsx`|Output `Encrypted file <date> 1.aegis`; opening it in Notepad does not show "Payroll" 📷|Security|✅|
|FE-09|Decrypt that file (with the original deleted)|the `Encrypted file … .aegis` from FE-08|Restored as `Payroll.xlsx`|System|✅|
|FE-10|Encrypt `a.txt` when `a.txt.aegis` already exists|`3-NameClash\\\\a.txt` (encrypt it twice)|New file `a (2).txt.aegis`; the old one untouched|System|✅|
|FE-11|Decrypt 3 files where one has a different password|3 `.aegis` files from `1-Encrypt` (see the note above)|2 decrypted ✓, 1 Security row "Wrong password, or the file was changed"; summary "2 of 3…"|System|✅|
|FE-12|*(Only if you still have an old .aegis file; otherwise N/A, the automated tests cover it.)* Decrypt a `.aegis` file made with the Phase 1/2 version|an old `.aegis` file, if you have one|Opens normally (format 1 still supported)|Integration|✅|
|FE-13|Open a `.aegis` file in a hex editor, change one byte, decrypt|`1-Encrypt\\\\Invoice-002.txt.aegis` (see the note above)|"Wrong password, or the file was changed" (tamper detected), Security log row|Security|✅|
|FE-14|Encrypt a 1 GB file and click Cancel half way|`4-BigFile\\\\big.bin`|"Cancelled. Nothing was written."; no `.aegis` or `.tmp` file left; original untouched|System|✅|
|FE-15|*(Done by PF-01: 3.8 s for 1 GB.)*|—||||
|CV-25|Encrypt a test file, then try to decrypt it 4 times with wrong passwords|any `.aegis` file in `1-Encrypt`|From the 4th try: "Several wrong passwords in a row. Waiting 2 seconds…"|Security|✅|
|FO-01|File Encryption → Add a folder…, choose a folder with subfolders|`5-Folder\\\\Invoices`|All files listed as "sub\\name"; note says how many were added and what was left out 📷|System|✅|
|FO-02|Encrypt them, then add the same folder again|`5-Folder\\\\Invoices` (again)|Now only .aegis files are found and offered to decrypt|System|✅|
|FO-03|Add C:\\Windows or your whole user folder|`C:\\\\Windows`, then `C:\\\\Users\\\\<you>`|Refused with a plain reason|Security|✅|
|FO-04|Settings → set an output folder, encrypt a folder with subfolders|`5-Folder\\\\Invoices`|Output has the same subfolders|System|✅|

\---

## 4\. Shredding (about 20 min)

Only ever shred files in `C:\\\\AegisTest`.

**Notes for this section**

* **SH-10 before SH-06:** open Command Prompt **as administrator** and make a link inside the folder you are about to shred:

```
  mklink /D C:\\\\AegisTest\\\\7-ShredFolder\\\\Old-stock\\\\link C:\\\\AegisTest\\\\5-Folder
  ```

Then do SH-06 on `Old-stock`. Afterwards `C:\\\\AegisTest\\\\5-Folder` must still be there, untouched. If making the link is a hassle, mark SH-10 N/A.

* **SH-07 and HD-02 (file in use):** open a **new PowerShell window** and run this, then leave it waiting:

```
  $f=\\\[IO.File]::Open('C:\\\\AegisTest\\\\6-Shred\\\\In-use.txt','Open','Read','None'); Read-Host 'Holding the file open. Press Enter to let go'; $f.Close()
  ```

  Try to shred `In-use.txt` in Aegis, then press Enter in that window and click "Try the files that were in use again". For HD-02, leave Settings → "Show file names in the log" **on** (the default); the point is that even then no folder path appears.

* **SH-11:** shredding is very fast on an SSD, so first set Settings → Show advanced settings → Shredding passes → **7**. Set it back afterwards.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|SH-01|Shred area → Choose files… → 1 test file|`6-Shred\\\\Old-receipt.txt`|Storage note for that drive (e.g. "This is an SSD…") 📷|Usability|✅|
|SH-02|"Why best-effort?"|—|Explanation of wear levelling, cloud versions, shadow copies; "encrypt first"|Usability|✅|
|SH-03|Shred permanently… (one file)|`6-Shred\\\\Old-receipt.txt`|Confirmation with name, size, "does not go to the Recycle Bin and cannot be undone"; Cancel focused; red button disabled until the box is ticked 📷|Security|✅|
|SH-04|Press Enter in the confirmation|`6-Shred\\\\Old-receipt.txt`|Cancelled, nothing changed; log `file.shred.cancelled`|Security|✅|
|SH-05|Tick, Shred|`6-Shred\\\\Old-receipt.txt`|File gone (not in the Recycle Bin); result ✓ "Shredded."; log `file.shredded` with the name only|System|✅|
|SH-10|Folder containing a shortcut-like link (`mklink /D link C:\\\\SomeFolder` in an admin prompt)|link inside `7-ShredFolder\\\\Old-stock` (see the note above)|The link is left alone and its target untouched; result note about links|Security|✅|
|SH-06|Choose a folder with subfolders|`7-ShredFolder\\\\Old-stock`|Confirmation shows counts, size and the first 10 names; must type SHRED; afterwards the folder is gone 📷|System|✅|
|SH-07|Open a test file in Word, shred it|`6-Shred\\\\In-use.txt` (held open, see the note above)|"The file is open in another program"; close Word → "Try the files that were in use again" works|System|✅|
|HD-02|Shred a file that is open in Word with "File names in log" set to names only|`6-Shred\\\\In-use.txt` (held open)|Log row says "it was open in another program", no full path 📷|Security|✅|
|SH-08|Make a test file read-only, shred it|`6-Shred\\\\Read-only.txt`|Shredded|System|✅|
|SH-09|Try to shred `C:\\\\Windows`, `C:\\\\Program Files`, `C:\\\\`, your user folder, or `%LOCALAPPDATA%\\\\AegisSDS`|`C:\\\\Windows`, `C:\\\\Program Files`, `C:\\\\`, your user folder|Refused with a plain reason; nothing touched; Warning log row 📷|Security|✅|
|SH-11|Shred a large folder and click Stop|`8-ShredStop` (with 7 passes)|Current file reported as partly overwritten (damaged, not deleted); the rest "Not started"|System|✅|
|SH-12|Settings (Advanced) → Shredding passes → 3|any file in `6-Shred` (re-run the script if empty)|Confirmation says "overwritten 3 times"|System|✅|

\---

## 5\. Vulnerability Scanner (about 15 min)

Needs your VirusTotal key and internet. The EICAR test file is harmless, but Windows Security usually deletes it as soon as it is saved; if so, screenshot the Windows Security message and mark VS-03 with that note.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|VS-01|Check a normal Windows file (e.g. `C:\\\\Windows\\\\notepad.exe`)|`C:\\\\Windows\\\\notepad.exe`|"Clean" with icon; "0 of N security engines flagged"; mostly green bar; "What this means" says not a guarantee 📷|System|✅|
|VS-04|Click Copy next to the fingerprint, paste in Notepad|result from VS-01|64-character SHA-256|Usability|✅|
|VS-05|"Show the detailed view"|result from VS-01 or VS-03|Full table: engine, result (icon + word), detection name, version, updated; the note that it is not a list of all malware 📷|Usability|✅|
|VS-06|Filter chips Flagged / Clean / Could not check; type an engine name in search; sort A-Z|result from VS-01|List narrows and sorts correctly; counts shown on chips|System|✅|
|VS-07|Copy summary, paste into Notepad|result from VS-01|Plain report with verdict, steps, engines and "Results provided by VirusTotal"|Usability|✅|
|VS-08|Save report as .html and open it in a browser|result from VS-01|Readable report; no scripts; attribution present 📷|System|✅|
|VS-09|Save report as .json and open it|result from VS-01|VirusTotal's data; no API key anywhere in it|Security|✅|
|VS-02|Check a file you just made yourself (a new text file)|`9-Scanner\\\\My-new-note.txt`|"Not known (not the same as safe)"; "does NOT mean it is safe"; nothing says safe 📷|Security|✅|
|VS-03|Check the EICAR test file|EICAR test file from eicar.org|"Harmful"; red bar segment; "What to do" starts "Do not open it", "Delete it"; engines that flagged it listed 📷|System|✅|
|VS-12|Watch network traffic (optional: Resource Monitor → Network) during a check|any file|Only a small request to virustotal.com; the file is not uploaded|Security|✅|
|VT-01|Check 5 different files quickly with a free key|`9-Scanner` (3 notes) + `1-Encrypt\\\\Invoice-001.txt` + `Invoice-002.txt`|5th shows "Trying again in N s (wait 1 of 3)" and finishes by itself 📷|System|✅|
|VT-02|During the countdown click Cancel|any 5 files, as VT-01|"Check cancelled. Nothing more was sent."|System|✅|
|VS-10|Unplug the network, check a file|any file|Plain "Could not reach VirusTotal" message; Error row in the Activity Log|System|✅|
|VS-11|*(Replaced by VT-01: the app now counts down and tries again instead of just stopping.)*|—|||✅|

\---

## 6\. Security Dashboard (about 20 min)

**SD-02:** for the second run, close Aegis, right-click `publish\\\\AegisSDS.exe` (or the exe in `src\\\\AegisSDS.App\\\\bin`) → Run as administrator.
**IG-01:** turn on Remote Desktop in Settings → System → Remote Desktop, scan, test, then **turn it off again**.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|SD-01|Open the Dashboard, click Run scan|—|About 35 items in six groups; score, rating and summary ("N passed · N warnings · N for your information") 📷|System|✅|
|SD-03|Open any Warning item → "Why and how to fix"|—|Why it matters, numbered steps, and an Open page button where there is one 📷|Usability|✅|
|SD-04|Click "Open the Windows page" on Firewall|—|Windows Security opens on Firewall; Activity Log row "Opened the Windows page for…"|System|✅|
|SD-05|Click "Copy PowerShell command", paste in Notepad|—|The command text; nothing ran; log row|Security|✅|
|SD-06|Turn on Windows Firewall for a profile that was off (or another setting), back in Aegis click "Re-check this"|—|Item changes to Passed, score goes up, no full scan; log row "Re-checked…"|System|✅|
|SD-07|Look at an Info item (e.g. Web proxy, Remote-control programs)|—|Blue Info label + icon; not in "Fix these first"; score unchanged|System|✅|
|SD-08|Open ports item|—|Lists ports open to the network with process names; 127.0.0.1-only ports not listed|System|✅|
|SD-11|Open Task Manager while the Dashboard is idle|—|No CPU use from Aegis; nothing scanning in the background|Performance|✅|
|SD-12|Check `dashboard.json` and the Activity Log after a scan|—|Only time and score in the file; no passwords, paths or secret values in the log|Security|✅|
|IG-01|Turn on Remote Desktop, scan, open it → I know about this → Yes|—|Shown as "Problem (ignored)" in grey; score goes up; "The score leaves out 1 item…" shown 📷|System|✅ Already done|
|IG-02|Click Stop ignoring|—|Counts again; score drops back|System|✅|
|IG-03|Open the Firewall or Antivirus item|—|No "I know about this" button|Security|✅|
|SD-09|Close and reopen Aegis, open Dashboard|—|"Last scan today at HH:mm, score N"|System|✅|
|SD-10|Edit `%LOCALAPPDATA%\\\\AegisSDS\\\\dashboard.json`, set lastScanUtc 10 days back, reopen|—|"It has been 10 days since your last scan…"|System|✅|
|SD-02|Run as a normal user, then as administrator|—|Some items "Not checked" as normal user, fewer as admin; score not lowered by "Not checked"|System|✅|

\---

## 7\. Hardening (about 10 min)

**HD-04:** in Command Prompt run `netstat -ano | findstr LISTENING`, find Aegis's PID in Task Manager (Details tab), and check it is not in the list.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|HD-01|Open Aegis SDS, then try to open it a second time|—|"Aegis SDS is already open"; the second copy closes; the first is unaffected|System|✅|
|HD-03|Settings (Advanced) → Save files in → choose a folder|make `C:\\\\AegisTest\\\\Output` and choose it|Log row says "previous folder → a new folder", no path|Security|✅|
|HD-04|`netstat -ano` (find Aegis SDS's PID in Task Manager) while the app is open|—|No listening ports for Aegis SDS 📷|Security|✅|
|HD-05|Turn off the network, use every module except the file check|—|Everything works|System|✅|

\---

## 8\. Credential Vault (last, about 40 min)

These block and erase the vault on purpose. Your real vault comes back from the BR-01 backup.

**Order**

1. Lockout: CV-03 to CV-09 (10 wrong passwords will block the vault; that is fine).
2. Erase: CV-10 to CV-13.
3. Restore your real vault: BR-06. Then BR-03 to BR-05 and BR-07.
4. Key file: **work in progress** (4 Dec). CV-16 to CV-23 were not run; the key file is reported as work in progress.
5. CV-06 changes the Windows clock: optional, mark N/A if you'd rather not. Set the clock back to automatic afterwards.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|CV-01|*(Only if you still have a vault from before Phase 2; otherwise mark N/A.)* Existing vault from Phase 1: unlock it|—|Opens normally; Activity Log "The vault was upgraded to the new format… A copy of the old file was kept"; `vault.v1-backup-….db` appears in the data folder|Integration|N/A|
|CV-02|*(Goes with CV-01.)* Lock, unlock again|—|No second upgrade message; entries all there|Integration|N/A|
|CV-03|Locked: enter 2 wrong passwords|—|"2 wrong tries so far. 3 more before you have to wait." with a warning icon 📷|Usability|✅|
|CV-04|Enter wrong passwords until the 5th|—|Unlock button disabled, countdown "try again in 30 seconds (at hh:mm:ss)", "Forgot your master password?" still visible 📷|Security|✅|
|CV-05|Close and reopen Aegis SDS during the wait|—|Still waiting (count kept)|Security|✅|
|CV-06|During a wait, set the Windows clock back an hour, reopen the vault page|—|Still waiting; the wait does not get shorter|Security|N/A|
|CV-07|Right password after a wait|—|Unlocks; count reset (lock again: no "wrong tries" text)|System|✅|
|CV-08|10 wrong tries in a row|—|"Vault blocked" card, password box gone; log `vault.lockout.blocked` (Security) 📷|Security|✅|
|CV-09|Restart the app when blocked|—|Still blocked|Security|✅|
|CV-10|"Forgot your master password?" → Erase window|—|Lists what is destroyed and kept; Cancel focused; red button disabled 📷|Usability|✅|
|CV-11|In the erase window press Enter, or Esc|—|Window closes, nothing deleted; log `vault.erase.cancelled`|Security|✅|
|CV-12|Type `erase my vault` (lower case)|—|Red button stays disabled|Security|✅|
|CV-13|Type `ERASE MY VAULT`, click Erase|—|Setup screen with "The vault was erased…"; `vault.db` gone from the data folder; log `vault.erased` (Warning); Settings and Activity Log still there 📷|System|✅|
|BR-06|Erase vault, then on the first-run screen click Restore from a backup…|the backup from BR-01|Vault comes back from the backup 📷|System|✅|
|BR-03|Add an entry, then Restore from a backup… and choose BR-01's file, type a wrong password|the backup from BR-01|"Not the master password of this backup. Nothing was changed."; vault unchanged; wrong-try count goes up 📷|Security|✅|
|BR-04|Restore again with the right password|the backup from BR-01|Vault unlocked showing the backup's entries (the new entry is gone); a `vault.before-restore-\\\*.db` file next to vault.db|System|✅|
|BR-05|Lock the vault|—|No "Restore" button on the locked screen|Security|✅|
|BR-07|Erase vault|—|The `before-restore` copy is erased too; the backup on USB is not touched|Security|✅|
|CV-14|Unlocked vault → Vault options → Erase|—|First asks "Back up first?"; Yes → save dialog for the backup; then the erase window|Usability|✅|
|CV-15|Settings → Vault safety|—|Shows the vault status; "Erase vault and start over…" opens the same erase window|System|N/A|
|CV-16|Create a vault with "Also require a key file" → Create a new key file|save the key file to `C:\\\\AegisTest\\\\Keys`|`.aegiskey` file created; Create vault refuses until the key-file box is ticked 📷|Usability|✅|
|CV-17|Lock; unlock with password only|—|"This vault also needs its key file. Choose it below." (does not count as a wrong try)|Security|✅|
|CV-18|Unlock with the right password and a different file|any other file, e.g. `1-Encrypt\\\\Price-list.csv`|"Wrong master password or key file." and counts as a wrong try|Security|✅|
|CV-19|Unlock with password + right key file|—|Opens|System|✅|
|CV-20|Open the key file in Notepad, add a space, save, try to unlock|the key file from CV-16|Wrong password or key file (an edited key file no longer works)|Security|✅|
|CV-21|Vault without key file → Vault options → add a key file with the wrong master password|—|"Wrong master password. Nothing was changed."; log Security row|Security|✅|
|CV-22|Add a key file with the right password; lock; unlock|—|Now needs the key file; master password unchanged|System|WIP: key file is work in progress, not tested by hand|
|CV-23|Remove key file (right password + current key file)|—|Back to password only|System|WIP: key file is work in progress, not tested by hand|
|CV-24|*(Same as BR-01 and BR-02 now: "Save an encrypted copy" became "Back up vault…". Mark as covered by BR-01/BR-02.)*|—|||✅|
|CV-26|Settings (Advanced) → "Block the vault after" → 20|—|"Less safe" confirmation; the setting note mentions the sabotage risk|Usability|✅|

\---

## 9\. Already done, and the final build

|ID|What|Result|
|-|-|-|
|AT-01|All tests pass (Phase 1: 301, Phase 2: 347, Phase 3: 400, Phase 4: 422, Phase 5: 473, Phase 7: 487, extras: 526) 📷|✅ 526 passed|
|PF-01|`set AEGIS\\\_PERF=1` then the performance test (see README)|✅ done 30 Nov (results in REPORT\_NOTES section 23)|
|PF-02|`powershell -ExecutionPolicy Bypass -File tools\\\\measure-app.ps1`|✅ done 30 Nov|

**Finish**

1. `build-exe.cmd` (makes `publish\\\\AegisSDS.exe`).
2. PF-03 below, if you have another PC to try it on.
3. `git add -A`, commit, push.

|ID|Steps|Use this|Expected|Type|Result|
|-|-|-|-|-|-|
|PF-03|Run `build-exe.cmd`, copy `publish\\\\AegisSDS.exe` to a PC without .NET|`publish\\\\AegisSDS.exe`|Starts and works|System|✅|



