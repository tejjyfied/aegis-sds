@echo off
rem Builds a single AegisSDS.exe that runs on any 64-bit Windows 10/11 PC.
rem No .NET install is needed on the target machine. Output: publish\AegisSDS.exe
cd /d "%~dp0"

if exist publish rmdir /s /q publish

dotnet publish src\AegisSDS.App -c Release -r win-x64 --self-contained true ^
  -p:PublishSingleFile=true ^
  -p:IncludeNativeLibrariesForSelfExtract=true ^
  -p:EnableCompressionInSingleFile=true ^
  -o publish

if errorlevel 1 (
  echo.
  echo Build FAILED. See the messages above.
  pause
  exit /b 1
)

echo.
echo Done. Your app is at: %~dp0publish\AegisSDS.exe
explorer publish
pause
