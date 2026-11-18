# Aegis SDS

Secure Desktop Suite for Malaysian retail SMEs. Offline C# / WPF / .NET 8 Windows app.

## Layout

| Project | Purpose |
|---|---|
| `src/AegisSDS.Core` | Crypto engine and (later) vault, scanner and scoring logic. No UI. |
| `src/AegisSDS.App` | WPF app: dark theme, sidebar navigation, module views. |
| `tests/AegisSDS.Tests` | xUnit tests. Their results feed Chapter 6. |

## Build, test, run

```
dotnet build
dotnet test
dotnet run --project src/AegisSDS.App
```

## Single-file release

```
dotnet publish src/AegisSDS.App -c Release -r win-x64 --self-contained ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true ^
  -p:EnableCompressionInSingleFile=true -o publish
```

## Password rules

There is no fixed minimum length. `PasswordStrength` estimates how hard a password is to guess (common passwords,
keyboard runs, sequences, repeats, years, look-alike swaps and words from the file name all count against it)
and a password is accepted at about 50 bits. A long phrase of unrelated words passes, `Password123!` does not.

## Status

- [x] Solution skeleton, theme, sidebar shell
- [x] Crypto engine (PBKDF2-HMAC-SHA256, AES-256-GCM, AES-256 + HMAC-SHA256 file container) with unit tests
- [x] Credential Vault (SQLite + AES-256-GCM, setup with irrecoverability acknowledgement, unlock, add/edit/delete, search, password generator, clipboard auto-clear, 5-minute auto-lock)
- [x] File Encryption (drag and drop or choose a file, mode picked from the file type, .aegis container, original kept, temp-file-then-move so failures leave nothing behind)
- [ ] Vulnerability Scanner
- [ ] Security Dashboard
