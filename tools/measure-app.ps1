# Measures Aegis SDS start-up time and memory for Chapter 6.
# Close Aegis SDS first, then from C:\aegisSDS run:
#   powershell -ExecutionPolicy Bypass -File tools\measure-app.ps1
# It always builds the current code (Release) and measures that, so an old publish\AegisSDS.exe is never used.
# It only starts and watches the app. It changes nothing.

$root = Split-Path -Parent $PSScriptRoot
Write-Host "Building the current code (Release)..."
dotnet build (Join-Path $root "src\AegisSDS.App") -c Release -nologo -v q
if ($LASTEXITCODE -ne 0) { Write-Host "Build failed. Run 'dotnet build' to see why."; exit 1 }
$exe = Get-ChildItem (Join-Path $root "src\AegisSDS.App\bin\Release") -Recurse -Filter AegisSDS.exe |
       Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $exe) { Write-Host "Could not find AegisSDS.exe."; exit 1 }
if (Get-Process AegisSDS -ErrorAction SilentlyContinue) { Write-Host "Aegis SDS is already open. Close it and run this again."; exit 1 }

function MB($bytes) { "{0:N0} MB" -f ($bytes / 1MB) }
$version = (Get-Item $exe).VersionInfo.ProductVersion
$results = @("Aegis SDS app measurements, $(Get-Date -Format 'yyyy-MM-dd HH:mm')", "Exe: $exe (version $version)", "")

$times = @()
foreach ($run in 1..3) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process $exe -PassThru
    while ($p.MainWindowHandle -eq 0 -and $sw.Elapsed.TotalSeconds -lt 30) { Start-Sleep -Milliseconds 20; $p.Refresh() }
    $sw.Stop()
    $times += $sw.Elapsed.TotalMilliseconds
    Start-Sleep -Seconds 3
    $p.Refresh()
    if ($run -lt 3) { $p.CloseMainWindow() | Out-Null; $p.WaitForExit(10000) | Out-Null; Start-Sleep -Seconds 1 }
}
$sorted = $times | Sort-Object
$results += "Start-up to window shown: {0:N0} ms median (runs: {1})" -f $sorted[1], (($times | ForEach-Object { "{0:N0}" -f $_ }) -join ", ")
$results += "Memory when idle: working set $(MB $p.WorkingSet64), private $(MB $p.PrivateMemorySize64)"

# Start-up work (.NET finishing optimising code, first drawing) carries on for a few seconds after the window
# appears, so let it settle first. Then measure a real idle period. Don't touch the app during this.
Write-Host "Measuring idle CPU: leave Aegis SDS alone for about 45 seconds..."
$p.Refresh(); $cpuStart = $p.TotalProcessorTime
Start-Sleep -Seconds 15
$p.Refresh(); $cpu1 = $p.TotalProcessorTime
Start-Sleep -Seconds 30
$p.Refresh(); $cpu2 = $p.TotalProcessorTime
$settleMs = ($cpu1 - $cpuStart).TotalMilliseconds
$idleMs = ($cpu2 - $cpu1).TotalMilliseconds
$results += "CPU while settling after start-up (first 15 s): {0:N0} ms" -f $settleMs
$results += "CPU while idle for 30 s after that: {0:N0} ms = {1:N2}% of one core (should be close to 0: nothing runs in the background)" -f $idleMs, ($idleMs / 30000 * 100)

Write-Host ""
Write-Host "Now in Aegis SDS: open Security Dashboard and click Run scan. When it finishes, come back here and press Enter."
Read-Host | Out-Null
$p.Refresh()
$results += "Memory after a Dashboard scan: working set $(MB $p.WorkingSet64), peak $(MB $p.PeakWorkingSet64)"

$p.CloseMainWindow() | Out-Null
$p.WaitForExit(10000) | Out-Null

$out = Join-Path $root "perf-app-results.txt"
$results | Set-Content $out -Encoding UTF8
Write-Host ""
$results | ForEach-Object { Write-Host $_ }
Write-Host ""
Write-Host "Saved to $out"
