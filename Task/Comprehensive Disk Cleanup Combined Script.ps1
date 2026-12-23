# Comprehensive Disk Cleanup - combined test/get/set script
# Context: Metascript. Category: maintenance task. Suggested task timeout: 7200 seconds.
#
# Cleans, by age:
#   - The signed-in user's Temp and CrashDumps folders, running AS that user.
#   - Signed-out users' Temp and CrashDumps folders, as SYSTEM, only while their profile is not loaded.
#   - C:\Windows\Temp and Windows crash dumps, running as SYSTEM, admin-owned items only.
#   - Leftover Visual Studio installer copies in Temp, on a shorter age limit.
#   - Edge's extension activity log when oversized, only while Edge is closed.
#   - Optionally, superseded Windows update files through DISM (no /ResetBase).
# Why three passes: SYSTEM must not delete inside a folder its user can change at that moment. The user could
# swap a folder for a link between the check and the delete, and SYSTEM would delete the link's target.
# Never touches Downloads, Recycle Bin, File History, Windows.old, cookies or recovery images.
# Reports only, unless AllowDelete is on. Does not use cleanmgr.

param(
    [Parameter(HelpMessage = 'Temp items must be untouched for this many days.')]
    [ValidateRange(1, 365)]
    [int]$TempAgeDays = 7,

    [Parameter(HelpMessage = 'Leftover Visual Studio installer copies must be this many days old.')]
    [ValidateRange(1, 365)]
    [int]$VisualStudioCopyAgeDays = 1,

    [Parameter(HelpMessage = 'Crash dumps must be this many days old.')]
    [ValidateRange(1, 365)]
    [int]$DumpAgeDays = 14,

    [Parameter(HelpMessage = 'Edge extension activity logs above this size, in MB, are removable while Edge is closed.')]
    [ValidateRange(100, 1000000)]
    [int]$EdgeLogMB = 1024,

    [Parameter(HelpMessage = 'Total removable size, in MB, that makes the computer non-compliant.')]
    [ValidateRange(1, 1000000)]
    [int]$ThresholdMB = 2048,

    [Parameter(HelpMessage = 'Only act when C: has less than this many GB free. 0 means always.')]
    [ValidateRange(0, 100000)]
    [int]$OnlyWhenFreeBelowGB = 0,

    [Parameter(HelpMessage = 'Also run DISM StartComponentCleanup during set. Previously installed updates can no longer be uninstalled.')]
    [bool]$CleanWindowsUpdateFiles = $false,

    [Parameter(HelpMessage = 'Off: report only. On: permanently delete removable items.')]
    [bool]$AllowDelete = $false
)

$endpoint = {
    # Scope: System (Windows folders), User (signed-in user), Profiles (signed-out users, as SYSTEM).
    # Base is only used by the sandbox tests. ImmyBot always passes an empty string.
    # For Profiles the test format is 'folder|SID'.
    param([string]$Scope, [int]$TempDays, [int]$VsDays, [int]$DumpDays, [int]$EdgeMB, [bool]$Delete, [string]$Base)

    $result = @{ Error = $null; Scope = $Scope; FreeGB = 0; Items = @(); Skipped = @{}; DeletedCount = 0; DeletedMB = 0; Failed = @() }
    function Add-Skip([string]$Reason) { $result.Skipped[$Reason] = 1 + [int]$result.Skipped[$Reason] }

    $adminSids = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $asSystem = $Scope -eq 'System'
    $reparse = [IO.FileAttributes]::ReparsePoint

    function Test-AdminOwned($Info) {
        $sections = [Security.AccessControl.AccessControlSections]::Owner
        $acl = if ($Info -is [IO.DirectoryInfo]) { New-Object Security.AccessControl.DirectorySecurity($Info.FullName, $sections) } else { New-Object Security.AccessControl.FileSecurity($Info.FullName, $sections) }
        $adminSids -contains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    }

    function Test-ProfileLoaded([string]$Sid) {
        $key = [Microsoft.Win32.Registry]::Users.OpenSubKey($Sid)
        if ($key) { $key.Dispose(); return $true }
        $false
    }

    function Test-PlainPath([string]$Root, [string]$Relative) {
        # True only when the root and every folder below it exist and none is a link.
        $path = $Root
        foreach ($part in @('') + ($Relative -split '\\')) {
            if ($part) { $path = Join-Path $path $part }
            $d = New-Object IO.DirectoryInfo($path)
            if (-not $d.Exists -or ($d.Attributes -band $reparse)) { return $false }
        }
        $true
    }

    function Get-Unit($Info) {
        # Reads one top-level item. Returns $null when it can't be judged safely.
        $unit = @{ Path = $Info.FullName; Name = $Info.Name; Bytes = [long]0; Newest = [datetime]::MinValue; Files = @(); Dirs = @() }
        $files = New-Object Collections.ArrayList; $dirs = New-Object Collections.ArrayList
        $stack = New-Object Collections.Stack; $stack.Push($Info)
        try {
            while ($stack.Count) {
                $e = $stack.Pop()
                if ($e.Attributes -band $reparse) { Add-Skip 'contains a link'; return $null }
                if ($asSystem -and -not (Test-AdminOwned $e)) { Add-Skip 'not admin-owned'; return $null }
                # Creation time matters too: freshly extracted files keep old modified dates.
                foreach ($t in $e.LastWriteTime, $e.CreationTime) { if ($t -gt $unit.Newest) { $unit.Newest = $t } }
                if ($e -is [IO.DirectoryInfo]) { [void]$dirs.Add($e.FullName); foreach ($c in $e.GetFileSystemInfos()) { $stack.Push($c) } } else { [void]$files.Add($e.FullName); $unit.Bytes += $e.Length }
            }
        } catch { Add-Skip 'unreadable'; return $null }
        $unit.Files = $files.ToArray(); $unit.Dirs = $dirs.ToArray()
        $unit
    }

    function Test-VsCopy($Info) {
        if ($Info -isnot [IO.DirectoryInfo] -or $Info.Name -notmatch '^[a-z0-9]{8}\.[a-z0-9]{3}$') { return $false }
        foreach ($f in 'Microsoft.VisualStudio.Setup.ToastNotification.exe', 'InstallCleanup.exe', 'feedback.exe') {
            if (-not [IO.File]::Exists((Join-Path $Info.FullName $f))) { return $false }
        }
        $true
    }

    function Assert-StillSafe($Unit) {
        # Signed-out profiles only: rescan right before deleting, in case the user came back.
        if (-not $Unit.Sid) { return }
        if (Test-ProfileLoaded $Unit.Sid) { throw 'user signed in' }
        if (-not (Test-PlainPath $Unit.Root $Unit.Relative)) { throw 'folder path changed' }
        $info = if ([IO.Directory]::Exists($Unit.Path)) { New-Object IO.DirectoryInfo($Unit.Path) } else { New-Object IO.FileInfo($Unit.Path) }
        $fresh = Get-Unit $info
        if (-not $fresh -or $fresh.Newest -ne $Unit.Newest -or $fresh.Files.Count -ne $Unit.Files.Count) { throw 'changed since the scan' }
        if (Test-ProfileLoaded $Unit.Sid) { throw 'user signed in' }
    }

    function Remove-Unit($Unit) {
        Assert-StillSafe $Unit
        # All or nothing where possible: if any file is in use, leave the whole item.
        foreach ($f in $Unit.Files) {
            $attr = [IO.File]::GetAttributes($f)
            if ($attr -band [IO.FileAttributes]::ReadOnly) { [IO.File]::SetAttributes($f, [IO.FileAttributes]::Normal) }
            $h = [IO.File]::Open($f, 'Open', 'ReadWrite', 'None'); $h.Dispose()
        }
        foreach ($f in $Unit.Files) { [IO.File]::Delete($f) }
        # Deepest first, never recursive: anything added since the scan makes this fail safely.
        foreach ($d in ($Unit.Dirs | Sort-Object Length -Descending)) { [IO.Directory]::Delete($d, $false) }
    }

    try {
        $drive = New-Object IO.DriveInfo($env:SystemDrive)
        $result.FreeGB = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
        $now = Get-Date
        $homes = @()
        if ($Scope -eq 'Profiles') {
            $candidates = if ($Base) { $b = $Base -split '\|'; @{ Root = $b[0]; Sid = $b[1] } } else {
                Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop |
                    Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } |
                    ForEach-Object { @{ Root = [string]$_.GetValue('ProfileImagePath'); Sid = $_.PSChildName } }
            }
            foreach ($c in @($candidates)) {
                if (-not $c.Root) { continue }
                if (Test-ProfileLoaded $c.Sid) { Add-Skip 'profile in use'; continue }
                if (-not (Test-PlainPath $c.Root 'AppData\Local')) { Add-Skip 'profile folder missing or linked'; continue }
                $homes += @{ Path = (Join-Path $c.Root 'AppData\Local'); Root = $c.Root; Sid = $c.Sid; Label = (Split-Path $c.Root -Leaf) + '\' }
            }
        } else {
            $only = if ($Base) { $Base } elseif ($asSystem) { $env:SystemRoot } else { $env:LOCALAPPDATA }
            if (-not $only) { throw 'Base folder not found' }
            $homes += @{ Path = $only; Root = $only; Sid = ''; Label = '' }
        }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($Scope -eq 'User' -and $identity -eq 'S-1-5-18') { throw 'User pass is running as SYSTEM' }

        $processes = @(Get-Process -ErrorAction SilentlyContinue)
        $running = @($processes | ForEach-Object { $_.Path } | Where-Object { $_ })
        $vsBusy = [bool]($processes | Where-Object { $_.Name -match '^(setup|vs_|vs_installer|BackgroundDownload|InstallCleanup)' })
        $found = New-Object Collections.ArrayList

        function Add-Found($Unit) {
            $Unit.Sid = $h.Sid; $Unit.Root = $h.Root; $Unit.Name = $h.Label + $Unit.Name
            $folder = [IO.Path]::GetDirectoryName($Unit.Path)
            $Unit.Relative = $folder.Substring($h.Root.Length).Trim('\')
            [void]$found.Add($Unit)
        }

        foreach ($h in $homes) {
            $home0 = $h.Path
            $temp = New-Object IO.DirectoryInfo((Join-Path $home0 'Temp'))
            if ($temp.Exists -and -not ($temp.Attributes -band $reparse)) {
                foreach ($info in $temp.GetFileSystemInfos()) {
                    if ($info.Name -match '^\d+$') { continue }   # per-session Temp on RDS
                    $isVs = Test-VsCopy $info
                    $days = if ($isVs) { $VsDays } else { $TempDays }
                    if ($isVs -and $vsBusy) { Add-Skip 'Visual Studio setup running'; continue }
                    if ($info.LastWriteTime -gt $now.AddDays(-$days)) { continue }
                    $unit = Get-Unit $info
                    if (-not $unit -or $unit.Newest -gt $now.AddDays(-$days)) { continue }
                    $prefix = $info.FullName + '\'
                    if ($running | Where-Object { $_ -eq $info.FullName -or $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) }) { Add-Skip 'program running from it'; continue }
                    $unit.Category = if ($isVs) { 'Visual Studio installer copies' } else { 'Temp' }
                    Add-Found $unit
                }
            }

            $dumps = if ($asSystem) { @('MEMORY.DMP', 'Minidump\*.dmp', 'LiveKernelReports\*.dmp', 'LiveKernelReports\*\*.dmp') } else { @('CrashDumps\*.dmp') }
            foreach ($pattern in $dumps) {
                foreach ($info in @(Get-ChildItem -Path (Join-Path $home0 $pattern) -File -Force -ErrorAction SilentlyContinue)) {
                    $unit = Get-Unit $info
                    if ($unit -and $unit.Newest -lt $now.AddDays(-$DumpDays)) { $unit.Category = 'Crash dumps'; Add-Found $unit }
                }
            }

            if (-not $asSystem) {
                foreach ($info in @(Get-ChildItem -Path (Join-Path $home0 'Microsoft\Edge\User Data\*\ExtensionActivityEdge') -File -Force -ErrorAction SilentlyContinue)) {
                    if ($info.Length -lt $EdgeMB * 1MB) { continue }
                    if ($processes | Where-Object { $_.Name -eq 'msedge' }) { Add-Skip "Edge open, log is $([math]::Round($info.Length / 1MB)) MB"; continue }
                    $unit = Get-Unit $info
                    if (-not $unit) { continue }
                    $journal = $info.FullName + '-journal'
                    if ([IO.File]::Exists($journal)) { $unit.Files = @($unit.Files) + $journal }
                    $unit.Category = 'Edge activity log'; Add-Found $unit
                }
            }
        }

        $result.Items = @($found | Sort-Object { $_.Bytes } -Descending | ForEach-Object { @{ Category = $_.Category; Name = $_.Name; KB = [math]::Ceiling($_.Bytes / 1KB) } })
        if ($Delete) {
            foreach ($unit in $found) {
                try { Remove-Unit $unit; $result.DeletedCount++; $result.DeletedMB += $unit.Bytes / 1MB } catch { $result.Failed += "$($unit.Name): $($_.Exception.GetBaseException().Message)" }
            }
            $result.DeletedMB = [math]::Round($result.DeletedMB)
        }
        # Keep the reply small: totals per category plus the largest items.
        $result.Totals = @($result.Items | Group-Object { $_.Category } | ForEach-Object { $kb = 0; foreach ($i in $_.Group) { $kb += $i.KB }; @{ Category = $_.Name; Count = $_.Count; MB = [math]::Round($kb / 1KB) } })
        $result.Items = @($result.Items | Select-Object -First 10)
        $result.FailedCount = $result.Failed.Count
        $result.Failed = @($result.Failed | Select-Object -First 20)
    } catch { $result.Error = $_.Exception.Message }
    $result
}

function Invoke-Pass([string]$Scope, [bool]$Delete) {
    $context = if ($Scope -eq 'User') { 'User' } else { 'System' }
    Invoke-ImmyCommand -ContextString $context -Timeout 1800 -ScriptBlock $endpoint -ArgumentList @($Scope, $TempAgeDays, $VisualStudioCopyAgeDays, $DumpAgeDays, $EdgeLogMB, $Delete, '')
}

function Write-Pass($Pass) {
    foreach ($t in $Pass.Totals) { Write-Host "[$($Pass.Scope)] $($t.Category): $($t.Count) items, $($t.MB) MB" }
    foreach ($i in $Pass.Items) { Write-Host "    $($i.KB) KB  $($i.Name)" }
    foreach ($k in $Pass.Skipped.Keys) { Write-Host "[$($Pass.Scope)] Skipped: $($Pass.Skipped[$k]) ($k)" }
}

# Always scan first, so the free-space gate is checked before anything is deleted.
$system = Invoke-Pass 'System' $false
if (-not $system) { throw 'The computer returned no result' }
if ($system.Error) { throw "System scan failed, nothing was deleted: $($system.Error)" }
$user = Invoke-Pass 'User' $false
if ($user.Error) { throw "User scan failed, nothing was deleted: $($user.Error)" }
if (-not $user) { Write-Host 'No signed-in user to check.' }
$profiles = Invoke-Pass 'Profiles' $false
if (-not $profiles) { throw 'The signed-out profile scan returned no result' }
if ($profiles.Error) { throw "Signed-out profile scan failed, nothing was deleted: $($profiles.Error)" }

$totalMB = 0
foreach ($p in $system, $user, $profiles) { if ($p) { Write-Pass $p; foreach ($t in $p.Totals) { $totalMB += $t.MB } } }
$gateOpen = ($OnlyWhenFreeBelowGB -eq 0) -or ($system.FreeGB -lt $OnlyWhenFreeBelowGB)
Write-Host "Removable: $totalMB MB. Free on C: $($system.FreeGB) GB."
if (-not $gateOpen) { Write-Host "Free space is above $OnlyWhenFreeBelowGB GB, so no action is needed." }

switch ($method) {
    'test' { return ((-not $gateOpen) -or ($totalMB -lt $ThresholdMB)) }
    'get' { return "$totalMB MB removable, $($system.FreeGB) GB free" }
    'set' {
        if (-not $AllowDelete) { Write-Host 'Report only: AllowDelete is off, so nothing was deleted.'; return }
        if (-not $gateOpen) { return }
        $scopes = @('System', 'Profiles'); if ($user) { $scopes += 'User' }
        foreach ($scope in $scopes) {
            $done = Invoke-Pass $scope $true
            if (-not $done) { Write-Warning "[$scope] No result returned; deletion may be incomplete."; continue }
            if ($done.Error) { Write-Warning "[$scope] $($done.Error)" }
            Write-Host "[$scope] Deleted $($done.DeletedCount) items, $($done.DeletedMB) MB. Left in place: $($done.FailedCount)."
            foreach ($m in $done.Failed) { Write-Host "    Left: $m" }
        }
        if ($CleanWindowsUpdateFiles) {
            $code = Invoke-ImmyCommand -Timeout 3600 -ScriptBlock {
                $p = Start-Process "$env:SystemRoot\System32\Dism.exe" -ArgumentList '/Online /Cleanup-Image /StartComponentCleanup /NoRestart /Quiet' -WindowStyle Hidden -PassThru -Wait
                $p.ExitCode
            }
            if ($code -eq 0) { Write-Host 'DISM cleanup succeeded.' } elseif ($code -eq 3010) { Write-Host 'DISM cleanup succeeded. A restart is needed to finish.' } else { Write-Warning "DISM cleanup failed with exit code $code." }
        }
    }
}
