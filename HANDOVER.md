# Aegis SDS: handover

State on 29 Nov 2026: **all Must features are done and tested** (487 unit tests). Version 1.0.0.

## Where things are
- `README.md`: what the app does, how to build, test, measure and publish, where data is kept, security design.
- `PLAN.md`: phases, decisions and what is left.
- `REPORT_NOTES.md`: everything the report needs, per phase (sections 1 to 24): features, use cases, screens to capture, limitations, security review, performance.
- `TEST_CHECKLIST.md`: manual tests to run and screenshot (📷) for Chapter 6.

## Before writing Chapter 6
1. `dotnet test`: take a screenshot of the pass count (AT-01).
2. Run the two performance measurements (README, PF-01 and PF-02) and fill the "Your PC" column in REPORT_NOTES section 23.
3. Work through `TEST_CHECKLIST.md`, taking the 📷 screenshots.
4. `build-exe.cmd` for the exe you hand in.

## Rules any future change must keep
Offline by default (only the VirusTotal fingerprint check uses the internet). No listener of any kind. No password reset, recovery or "change master password". PBKDF2-HMAC-SHA256, at least 600,000 rounds. Old vaults and old `.aegis` files must keep opening. The Dashboard never changes Windows by itself. Nothing secret in logs, settings or error messages. Destructive actions always confirm. Several of these are checked automatically by `SecurityRulesTests`.

## Not done (Shoulds, optional)
Vault: global hotkey, auto-type, more item types, import/export, backup restore. Files: Locker, encrypt a whole folder, remember a file password in the vault, double-click `.aegis` files. Scanner: countdown and retry at the free limit, result cache, history. Dashboard: ignore list, score history, "run as administrator" button, choose which checks run. Light theme polish.
