# Aegis SDS: handover

State on 30 Nov 2026: **all Must features are done and tested**, plus vault backup and restore, folder encryption, the Dashboard ignore list and the VirusTotal countdown (526 unit tests). Version 1.1.0.

## Where things are
- `README.md`: what the app does, how to build, test, measure and publish, where data is kept, security design.
- `PLAN.md`: phases, decisions and what is left.
- `REPORT_NOTES.md`: everything the report needs, per phase (sections 1 to 28): features, use cases, screens to capture, limitations, security review, performance.
- `TEST_CHECKLIST.md`: manual tests to run and screenshot (📷) for Chapter 6.

## Before writing Chapter 6
1. `dotnet test`: take a screenshot of the pass count (AT-01).
2. Run the two performance measurements (README, PF-01 and PF-02) and fill the "Your PC" column in REPORT_NOTES section 23.
3. Work through `TEST_CHECKLIST.md`, taking the 📷 screenshots.
4. `build-exe.cmd` for the exe you hand in.

## Rules any future change must keep
Offline by default (only the VirusTotal fingerprint check uses the internet). No listener of any kind. No password reset, recovery or "change master password". PBKDF2-HMAC-SHA256, at least 600,000 rounds. Old vaults and old `.aegis` files must keep opening. The Dashboard never changes Windows by itself. Nothing secret in logs, settings or error messages. Destructive actions always confirm. Several of these are checked automatically by `SecurityRulesTests`.

## Work in progress
- **Key file: adding or removing it on an existing vault.** Creating a vault with a key file and unlocking with it were tested by hand and work (CV-16 to CV-21). Adding a key file later and removing it (CV-22, CV-23) are covered by the automated tests only, so they are reported as work in progress.

## Not done (Shoulds, optional)
Vault: global hotkey, auto-type, more item types, import/export. Files: Locker, remember a file password in the vault, double-click `.aegis` files. Scanner: result cache, history. Dashboard: score history, "run as administrator" button, choose which checks run. Light theme polish.
