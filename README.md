# Aegis SDS: Secure Desktop Suite

**One simple Windows app that keeps your passwords, your files and your PC safe, without sending anything to the cloud.**

Aegis SDS was built for small shops (retail SMEs in Malaysia) that use ordinary Windows PCs and have no IT staff. Instead of installing several different security tools, you get one app with four parts:

| | Module | What it does for you |
|---|---|---|
| 🔐 | **Credential Vault** | Keeps all your passwords in one encrypted place, protected by one master password. |
| 📁 | **File Encryption** | Locks files and folders with a password so nobody else can open them. Can also shred files you want gone for good. |
| 🔎 | **Vulnerability Scanner** | Checks whether a file is known to be harmful before you open it. |
| 🛡️ | **Security Dashboard** | Checks your Windows settings and gives your PC a score from 0 to 100, with plain-language steps to fix each problem. |

It also has an **Activity Log**, which records what happened and when (never your passwords), and **Settings** with safe defaults.

> Final Year Project · BMCS3403 Project II · Tunku Abdul Rahman University of Management and Technology (TAR UMT)
> Gurtej Singh A/L Ranjit Singh · Supervisor: Mr. Mohd Noor Rizal bin Arbain · Version 1.1.0

---

## Screenshots

| Credential Vault | File Encryption | Security Dashboard |
|---|---|---|
| ![Creating a vault](docs/screenshots/vault-setup.png) | ![Encrypting files](docs/screenshots/file-encryption.png) | ![Security Dashboard](docs/screenshots/security-dashboard.png) |

---

## Why it's safe

- **Works offline.** Everything stays on your PC. The only thing that ever uses the internet is the optional file check, and it sends only the file's fingerprint (a SHA-256 hash), never the file itself.
- **Nobody else can open your vault, not even the app's maker.** Your master password is never stored. There is no "forgot password" button, because a reset would be a back door.
- **It never changes Windows on its own.** The Dashboard only *reads* your settings and tells you how to fix things. You stay in control.
- **It asks before anything risky.** Erasing the vault or shredding files always needs your confirmation, and **Cancel** is the default button.
- **It's light.** It starts in about a third of a second, uses 0% CPU when idle, and does nothing in the background.

---

## Getting started (for users)

### What you need
- A 64-bit Windows 10 or Windows 11 PC
- About 200 MB of free memory
- Internet only if you want to use the file check

### Install
1. Get `AegisSDS.exe` from this repository's **Releases** page, or build it yourself (see [For developers](#for-developers)).
2. Put it anywhere you like, such as your Desktop.
3. Double-click it. There's nothing to install, and .NET isn't needed.

> Windows may show **"Windows protected your PC"** the first time, because the app isn't code-signed. Click **More info → Run anyway**.

### First five minutes
1. **Welcome screen:** click **Use the recommended settings**.
2. **Create your vault:** choose a strong master password, such as a short sentence of four or five unrelated words. **Write it down somewhere safe. If you forget it, your saved passwords cannot be recovered by anyone.**
3. **Add a password:** click **+ New entry**, fill in the title and username, then click **Generate** for a strong password and **Save**.
4. **Lock a file:** open **File Encryption**, drag a file onto the page, type a password twice and click **Encrypt**. You get a new `.aegis` file.
5. **Check your PC:** open **Security Dashboard** and click **Run scan**. Start with the **Fix these first** list.

---

## How to use each part

<details>
<summary><b>🔐 Credential Vault</b></summary>

- **Copy a password:** select an entry and click **Copy password**. It is wiped from the clipboard after 30 seconds.
- **Generate a password:** click **Generate** when adding or editing an entry.
- **Auto-lock:** the vault locks after 5 minutes of no activity, when you lock Windows (Win + L) and when the PC sleeps.
- **Wrong passwords:** after 5 wrong tries you have to wait before trying again. After 10, the vault is blocked and can only be erased.
- **Backup:** use **Vault options → Back up vault…**. The backup file is still encrypted and still needs your master password.
- **Forgot your master password?** The only option is **Erase vault and start over**. This is on purpose.
- **Optional key file:** when you create the vault, you can also require a key file (for example, on a USB stick) as a second factor.

</details>

<details>
<summary><b>📁 File Encryption and Shredding</b></summary>

- **Encrypt:** add files or a whole folder, type a password twice and click **Encrypt**. Each new file is read back and checked before anything happens to the original.
- **Afterwards:** choose whether to **keep**, **recycle** or **shred** the original.
- **Decrypt:** add a `.aegis` file and type the password. If the file was changed or damaged, it is refused.
- **Hide file names:** tick this box to save files as "Encrypted file …". The real name comes back when you decrypt.
- **Shred:** permanently overwrite and delete files you no longer need. On SSDs and USB sticks this is best-effort, and the app tells you so.

</details>

<details>
<summary><b>🔎 Vulnerability Scanner (Check a File)</b></summary>

1. Get a free API key at [virustotal.com](https://www.virustotal.com) and paste it into **Settings → Scanner**.
2. Choose a file and click **Check file**.
3. You'll see one of these results:
   - **Clean**
   - **Suspicious**
   - **Harmful**
   - **Not known**, which means VirusTotal has never seen the file. It does **not** mean the file is safe.

The free key allows 4 checks a minute and 500 a day. If you hit the limit, the app counts down and tries again.

</details>

<details>
<summary><b>🛡️ Security Dashboard</b></summary>

- **Run scan:** about 6 seconds, using 35 read-only checks in six groups: malware protection, network, programs, accounts, updates and this device.
- **Score:** 85 or more is **Good**, 60–84 is **Needs attention**, and below 60 is **At risk**.
- **Fix it:** open any item to see why it matters and the steps to fix it. You can also open the right Windows page, or copy a PowerShell command to run yourself.
- **Re-check this:** after fixing something, re-run just that check.
- **I know about this:** hides a minor item from the score. Important ones, such as antivirus and firewall, can't be hidden.

</details>

---

## Where your data is kept

Everything is stored in `%LOCALAPPDATA%\AegisSDS` on your PC:

| File | What's in it |
|---|---|
| `vault.db` | Your saved logins. Every entry is encrypted with AES-256-GCM. |
| `activity.db` | The Activity Log. It never contains passwords, keys or full file paths. |
| `settings.json` | Settings you changed. No secrets. |
| `dashboard.json` | The time and score of the last scan. |
| `lockout.dat` | The wrong-password counter, protected by Windows. |

Your VirusTotal key is kept separately in `%APPDATA%\AegisSDS\virustotal.key`, protected by Windows (DPAPI).

---

## FAQ

**Can you reset my master password?**
No. Nobody can. That's what keeps the vault safe. Keep a backup and write your password down somewhere safe.

**Does it upload my files?**
No. Only the optional file check uses the internet, and it sends just a fingerprint of the file.

**Is it an antivirus?**
No. It works alongside Windows Security. The Dashboard checks your *settings*, and the scanner checks *one file at a time* when you ask.

**Why do some checks say "Not checked"?**
Windows only shows some settings to administrators. Those checks are left out of your score, so they don't count against you.

---

## For developers

**Requirements:** Windows 10/11 and the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0).

```bash
git clone <this-repo-url>
cd aegisSDS
dotnet build
dotnet test                               # runs all 526 tests
dotnet run --project src/AegisSDS.App     # starts the app
```

**Build a single exe** that runs on any PC without .NET: run `build-exe.cmd`. The result is `publish\AegisSDS.exe`.

### Project layout

| Folder | What's inside |
|---|---|
| `src/AegisSDS.Core` | All the security logic (crypto, vault, files, shredding, scanner, dashboard checks, settings, log). No UI, so everything can be unit-tested. |
| `src/AegisSDS.App` | The WPF app: pages, view models, themes and dialogs. |
| `tests/AegisSDS.Tests` | 526 xUnit tests. Windows is faked (`FakeProbe`), so Dashboard checks are tested without touching the real PC. |
| `tools` | Scripts for test files, performance measurement and the demo. |
| `docs/screenshots` | Images used in this README. |

### Tech stack
C# · .NET 8 · WPF (MVVM) · SQLite (`Microsoft.Data.Sqlite`) · `System.Management` (WMI) · DPAPI · xUnit

### Security design in short

| Part | How it works |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations (it can't be set lower) |
| Vault | A random 256-bit vault key, wrapped with AES-256-GCM. Each entry is encrypted with AES-256-GCM, using its row id as associated data. |
| Files | `.aegis` format: AES-256-CBC plus HMAC-SHA256 (encrypt-then-MAC). The HMAC is checked before any decryption. |
| Attempt limit | Stored in two places (DPAPI file and inside the vault), so deleting one doesn't reset it |
| Rules kept by tests | `SecurityRulesTests` fails the build if code adds a network listener, a password reset, `System.Random`, or a Dashboard registry write |

### Performance (measured on the development PC)

| Task | Time |
|---|---|
| Unlock vault | 49 ms |
| Encrypt 1 GB | 3.8 s |
| Decrypt 1 GB | 1.1 s |
| Dashboard scan | 6.0 s |
| Start-up | 347 ms |
| Memory when idle | 129 MB |
| CPU when idle | 0% |

To measure these yourself:
```bash
set AEGIS_PERF=1
dotnet test -c Release --filter "FullyQualifiedName~PerformanceTests"
powershell -ExecutionPolicy Bypass -File tools\measure-app.ps1
```

---

## Known limitations

- **Key files:** removing a key file from an existing vault is still work in progress.
- **Shredding:** it can't guarantee removal on SSDs, USB sticks or cloud-synced folders.
- **Master password in memory:** it is held as a .NET string while you type it, so a copy may stay in memory for a short time.
- **VirusTotal limits:** the free key is limited to 4 checks a minute and is for non-commercial use.
- **Platforms:** Windows only. It was tested on one Windows 11 PC.

## Planned next

- Score history
- Exporting a security report
- Automatic scheduled backups
- A check for out-of-date installed programs
- Testing with real shop staff
