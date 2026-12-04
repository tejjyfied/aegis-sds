# Builds C:\AegisTest with throw-away files for TEST_CHECKLIST.md.
# Everything in it is fake and safe to encrypt, shred or delete. It never touches anything outside C:\AegisTest.
#   powershell -ExecutionPolicy Bypass -File tools\make-test-files.ps1
# Run it again at any time to get a fresh set (it deletes and rebuilds C:\AegisTest).

$root = "C:\AegisTest"
if (Test-Path $root) {
    Write-Host "Removing the old $root ..."
    Get-ChildItem $root -Recurse -Force | ForEach-Object { $_.Attributes = 'Normal' }
    Remove-Item $root -Recurse -Force
}

function Text($path, $content) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    Set-Content -Path $path -Value $content -Encoding UTF8
}

function Blank($path, $mb) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    $fs = [IO.File]::Create($path)
    $fs.SetLength([int64]$mb * 1MB)
    $fs.Close()
}

Write-Host "Creating test files in $root ..."

# 1. Encrypt: FE-01 to FE-07, FE-11, AL-05 (three ordinary documents)
Text "$root\1-Encrypt\Invoice-001.txt"  "Invoice 001`nKedai Runcit Ali`nRice 10kg x2  RM 60.00`nTotal RM 60.00"
Text "$root\1-Encrypt\Invoice-002.txt"  "Invoice 002`nKedai Runcit Ali`nCooking oil x5  RM 45.00`nTotal RM 45.00"
Text "$root\1-Encrypt\Price-list.csv"   "Item,Price`nRice 10kg,30.00`nSugar 1kg,2.85`nCooking oil 5kg,29.00"

# 2. Hide names: FE-08, FE-09 (name only matters; it is not a real spreadsheet)
Text "$root\2-HideNames\Payroll.xlsx"   "Fake payroll for testing. Staff A RM 2000. Staff B RM 1800."

# 3. Name clash: FE-10 (encrypt a.txt once, then again)
Text "$root\3-NameClash\a.txt"          "Encrypt me twice. The second time should become a (2).txt.aegis."

# 4. Big file: FE-14 (encrypt, then Cancel half way)
Blank "$root\4-BigFile\big.bin" 1024

# 5. Folder: FO-01 to FO-04 (subfolders, a hidden desktop.ini that must be left out)
Text "$root\5-Folder\Invoices\Summary.txt"            "Invoices folder summary"
Text "$root\5-Folder\Invoices\2026\Oct\Invoice-101.txt" "Invoice 101"
Text "$root\5-Folder\Invoices\2026\Nov\Invoice-201.txt" "Invoice 201"
Text "$root\5-Folder\Invoices\2026\Nov\Invoice-202.txt" "Invoice 202"
Text "$root\5-Folder\Invoices\desktop.ini"           "[.ShellClassInfo]"
(Get-Item "$root\5-Folder\Invoices\desktop.ini").Attributes = 'Hidden,System'

# 6. Shred: SH-01 to SH-05 (one file), SH-08 (read-only), SH-07 (kept open by another program)
Text "$root\6-Shred\Old-receipt.txt"    "Old receipt to shred"
Text "$root\6-Shred\Read-only.txt"      "Read-only file to shred"
(Get-Item "$root\6-Shred\Read-only.txt").IsReadOnly = $true
Text "$root\6-Shred\In-use.txt"         "Open this in another program, then try to shred it"

# 7. Shred a folder: SH-06 (subfolders)
Text "$root\7-ShredFolder\Old-stock\stock-2024.txt"      "Old stock list"
Text "$root\7-ShredFolder\Old-stock\Jan\count.txt"       "January count"
Text "$root\7-ShredFolder\Old-stock\Feb\count.txt"       "February count"

# 8. Shred and Stop: SH-11 (50 files x 20 MB = 1 GB, so there is time to click Stop)
for ($i = 1; $i -le 50; $i++) { Blank ("$root\8-ShredStop\part-{0:D2}.bin" -f $i) 20 }

# 9. Scanner: VS-02 (a file VirusTotal has never seen: the random id makes it unique)
Text "$root\9-Scanner\My-new-note.txt"  ("A brand-new file for the scanner test. Unique id: " + [guid]::NewGuid())
Text "$root\9-Scanner\Note-2.txt"       ("Second file for VT-01. " + [guid]::NewGuid())
Text "$root\9-Scanner\Note-3.txt"       ("Third file for VT-01. " + [guid]::NewGuid())

Write-Host ""
Write-Host "Done. Test files are in $root :"
Get-ChildItem $root -Directory | ForEach-Object { Write-Host ("  " + $_.Name) }
Write-Host ""
Write-Host "Not created here (do these by hand):"
Write-Host "  - EICAR test file for VS-03: from eicar.org (Windows Security may remove it at once; that is expected)."
Write-Host "  - For SH-07, keep In-use.txt open with:  powershell -Command `"`$f=[IO.File]::Open('C:\AegisTest\6-Shred\In-use.txt','Open','Read','None'); Read-Host 'Holding the file open. Press Enter to let go'`""
