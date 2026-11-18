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

## Status

- [x] Solution skeleton, theme, sidebar shell
- [x] Crypto engine (PBKDF2-HMAC-SHA256, AES-256-GCM, AES-256 + HMAC-SHA256 file container) with unit tests
- [x] Credential Vault (SQLite + AES-256-GCM, setup with irrecoverability acknowledgement, unlock, add/edit/delete, search, password generator, clipboard auto-clear, 5-minute auto-lock)
- [x] File Encryption (drag and drop or choose a file, mode picked from the file type, .aegis container, original kept, temp-file-then-move so failures leave nothing behind)
- [ ] Vulnerability Scanner
- [ ] Security Dashboard
