# Orphaned Windows Installer Cache - combined test/get/set script
# Context: Metascript. Category: maintenance task. Suggested task timeout: 600 seconds.
#
# Finds .msi files in C:\Windows\Installer left behind by old versions of approved products.
# A file is removable only when ALL of these are true:
#   1. Its ProductName matches an approved product.
#   2. No product or patch registration, for any user, points to the file.
#   3. Its ProductCode is not registered for any user.
#   4. It is older than MinimumAgeDays.
# Reports only, unless AllowDelete is on. Microsoft does not support removing files from this
# folder by hand, so keep the approved list short and specific.

param(
    [Parameter(HelpMessage = 'Exact start of the ProductName inside the MSI, one per line. No wildcards.')]
    [string[]]$ApprovedProducts = @('Microsoft Power BI Desktop'),

    [Parameter(HelpMessage = 'Leave files newer than this many days alone.')]
    [ValidateRange(1, 3650)]
    [int]$MinimumAgeDays = 14,

    [Parameter(HelpMessage = 'Total removable size, in MB, that makes the computer non-compliant.')]
    [ValidateRange(1, 1000000)]
    [int]$ThresholdMB = 1024,

    [Parameter(HelpMessage = 'Off: report only. On: permanently delete removable files.')]
    [bool]$AllowDelete = $false
)

$endpoint = {
    param([string]$ProductsText, [int]$AgeDays, [bool]$Delete)

    $products = @($ProductsText -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -ge 5 })
    $result = @{ Error = $null; Registered = 0; Files = @(); Unreadable = 0; DeletedCount = 0; DeletedMB = 0; Failed = @() }
    if ($products.Count -eq 0) { $result.Error = 'No approved products of at least 5 characters'; return $result }

    function Get-Registration {
        # Throws on any read failure: an incomplete list would make live files look orphaned.
        $paths = @{}; $codes = @{}
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        $root = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData')
        if (-not $root) { throw 'Windows Installer registration not found' }
        foreach ($sid in $root.GetSubKeyNames()) {
            foreach ($kind in 'Products', 'Patches') {
                $list = $root.OpenSubKey("$sid\$kind")
                if (-not $list) { continue }
                foreach ($name in $list.GetSubKeyNames()) {
                    if ($kind -eq 'Products') { $codes[$name.ToUpper()] = $true; $key = $list.OpenSubKey("$name\InstallProperties") } else { $key = $list.OpenSubKey($name) }
                    if ($key) {
                        $package = [string]$key.GetValue('LocalPackage')
                        if ($package) { $paths[[IO.Path]::GetFileName($package).ToLower()] = $true }
                    }
                }
            }
        }
        if ($paths.Count -eq 0) { throw 'No registered packages found' }
        @{ Paths = $paths; Codes = $codes }
    }

    function ConvertTo-PackedCode([string]$Code) {
        # The registry stores product codes with each section's characters reordered.
        $p = ([guid]$Code).ToString('D').ToUpper() -split '-'
        $rev = { param($s) $c = $s.ToCharArray(); [array]::Reverse($c); -join $c }
        $tail = ($p[3] + $p[4])
        $pairs = for ($i = 0; $i -lt $tail.Length; $i += 2) { & $rev $tail.Substring($i, 2) }
        (& $rev $p[0]) + (& $rev $p[1]) + (& $rev $p[2]) + (-join $pairs)
    }

    function Get-MsiProperty($Installer, [string]$Path) {
        $com = [Runtime.InteropServices.Marshal]
        $db = $null; $view = $null
        try {
            $db = $Installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $Installer, @($Path, 0))
            $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT ``Property``,``Value`` FROM ``Property``"))
            [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
            $h = @{}
            while ($r = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)) {
                $h[$r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, @(1))] = $r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, @(2))
                [void]$com::ReleaseComObject($r)
            }
            [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
            $h
        } finally { foreach ($o in $view, $db) { if ($o) { [void]$com::ReleaseComObject($o) } } }
    }

    try {
        $reg = Get-Registration
        $result.Registered = $reg.Paths.Count
        $cutoff = (Get-Date).AddDays(-$AgeDays)
        $folder = Join-Path $env:SystemRoot 'Installer'
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $candidates = @(Get-ChildItem -LiteralPath $folder -Filter *.msi -File -Force -ErrorAction Stop |
            Where-Object { $_.Extension -eq '.msi' -and $_.LastWriteTime -lt $cutoff -and -not $reg.Paths.ContainsKey($_.Name.ToLower()) })

        $removable = @(foreach ($file in $candidates) {
            try { $msi = Get-MsiProperty $installer $file.FullName; $packed = ConvertTo-PackedCode $msi['ProductCode'] } catch { $result.Unreadable++; continue }
            $productName = [string]$msi['ProductName']
            if (-not ($products | Where-Object { $productName.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) })) { continue }
            if ($reg.Codes.ContainsKey($packed)) { continue }
            @{ Name = $file.Name; Path = $file.FullName; Length = $file.Length; Product = $productName; Version = [string]$msi['ProductVersion']; Packed = $packed }
        })
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
        $result.Files = @($removable | ForEach-Object { @{ Name = $_.Name; MB = [math]::Round($_.Length / 1MB); Product = $_.Product; Version = $_.Version } })

        if ($Delete -and $removable.Count) {
            foreach ($item in $removable) {
                # Recheck just before each delete, in case an install started since the scan.
                if (Get-Process msiexec -ErrorAction SilentlyContinue) { $result.Failed += 'Stopped: an installer is running'; break }
                $now = Get-Registration
                if ($now.Paths.ContainsKey($item.Name.ToLower()) -or $now.Codes.ContainsKey($item.Packed)) { $result.Failed += "$($item.Name): now registered"; continue }
                try {
                    if ((Get-Item -LiteralPath $item.Path -Force -ErrorAction Stop).Length -ne $item.Length) { throw 'size changed' }
                    Remove-Item -LiteralPath $item.Path -Force -ErrorAction Stop
                    $result.DeletedCount++; $result.DeletedMB += [math]::Round($item.Length / 1MB)
                } catch { $result.Failed += "$($item.Name): $($_.Exception.Message)" }
            }
        }
    } catch { $result.Error = $_.Exception.Message }
    $result
}

$delete = ($method -eq 'set') -and $AllowDelete
$scan = Invoke-ImmyCommand -Timeout 540 -ScriptBlock $endpoint -ArgumentList @(($ApprovedProducts -join "`n"), $MinimumAgeDays, $delete)

if (-not $scan) { throw 'The computer returned no result' }
if ($scan.Error) { throw "Scan failed, nothing further was done: $($scan.Error)" }

$totalMB = 0
foreach ($f in $scan.Files) { $totalMB += $f.MB; Write-Host "$($f.Name)  $($f.MB) MB  $($f.Product) $($f.Version)" }
Write-Host "Removable: $(@($scan.Files).Count) files, $totalMB MB. Registered packages: $($scan.Registered). Unreadable files skipped: $($scan.Unreadable)."

switch ($method) {
    'test' { return ($totalMB -lt $ThresholdMB) }
    'get' { return "$totalMB MB removable" }
    'set' {
        if (-not $AllowDelete) { Write-Host 'Report only: AllowDelete is off, so nothing was deleted.'; return }
        Write-Host "Deleted $($scan.DeletedCount) files, $($scan.DeletedMB) MB."
        foreach ($m in $scan.Failed) { Write-Warning $m }
    }
}
