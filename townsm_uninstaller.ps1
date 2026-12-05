# TownsM targeted Windows uninstaller, v2.0
# Compatible with Windows PowerShell 5.1. No Python, network, or elevation.
# Run scan-only by default; removal requires a numbered selection and phrase.
[CmdletBinding()]
param(
    [switch]$Interactive,
    [string[]]$ExtraRoot = @(),
    [string]$Report
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$ProductNames = @('TownsM', 'TownsClient', 'The Towns Roleplay')
$StagePattern = '^TownsM\.installing-(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$'
$ShortcutName = 'TownsM.lnk'
$MarkerNames = @('TownsM.exe', 'client\towns-ac.dll', 'client\towns-ac.ini')
$HiddenFlags = [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System

function Get-LocalFullPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    # Restrict discovery to local drive paths (no UNC, device or provider paths).
    if ($Path -notmatch '^[A-Za-z]:[\\/]') { return $null }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        if ($full -notmatch '^[A-Za-z]:\\') { return $null }
        return $full
    } catch { return $null }
}

function Get-PathItem {
    param([string]$Path)
    try { return Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch { return $null }
}

function Test-Reparse {
    param($Item)
    return (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-PathChain {
    param([string]$Path)
    $full = Get-LocalFullPath $Path
    if (-not $full) { return $false }
    $chain = [Collections.Generic.List[string]]::new()
    $p = $full
    while ($p) {
        $chain.Add($p)
        $p = [IO.Path]::GetDirectoryName($p)
    }
    # Check ancestors first to avoid traversing a junction/symlink.
    for ($i = $chain.Count - 1; $i -ge 0; $i--) {
        $item = Get-PathItem $chain[$i]
        if ($null -eq $item -or (Test-Reparse $item)) { return $false }
        if ($item.PSProvider.Name -ne 'FileSystem') { return $false }
    }
    return $true
}

function Test-RealFile {
    param([string]$Path)
    if (-not (Test-PathChain $Path)) { return $false }
    $item = Get-PathItem $Path
    return ($null -ne $item -and -not $item.PSIsContainer -and -not (Test-Reparse $item))
}

function Get-Markers {
    param([string]$Path)
    foreach ($marker in $MarkerNames) {
        if (Test-RealFile (Join-Path $Path $marker)) { $marker }
    }
    if ((Test-RealFile (Join-Path $Path 'OurLauncher.exe')) -and
        (Test-RealFile (Join-Path $Path 'client\legitimacy.dll'))) {
        'OurLauncher.exe + client\legitimacy.dll'
    }
}

function Get-TreeInfo {
    param([string]$Path, [switch]$CollectPaths)
    $info = [pscustomobject]@{
        Directories = 0; Files = 0; HiddenCount = 0
        HiddenFolders = [Collections.Generic.List[string]]::new()
        FolderPaths = [Collections.Generic.List[string]]::new()
        FilePaths = [Collections.Generic.List[string]]::new()
        Issue = ''
    }
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($Path)
    try {
        while ($pending.Count -gt 0) {
            $current = $pending.Pop()
            if (-not (Test-PathChain $current)) {
                throw "Inaccessible directory or reparse point: $current"
            }
            $currentItem = Get-PathItem $current
            if ($null -eq $currentItem -or -not $currentItem.PSIsContainer) {
                throw "Not a directory: $current"
            }
            if ($CollectPaths) { $info.FolderPaths.Add($current) }
            foreach ($child in (Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)) {
                if (Test-Reparse $child) {
                    throw "Symbolic link, junction, or other reparse point inside folder: $($child.FullName)"
                }
                if ($child.PSIsContainer) {
                    $info.Directories++
                    if ((($child.Attributes -band $HiddenFlags) -ne 0) -or $child.Name.StartsWith('.')) {
                        $info.HiddenCount++
                        if ($info.HiddenFolders.Count -lt 30) {
                            $info.HiddenFolders.Add($child.FullName.Substring($Path.TrimEnd('\').Length + 1))
                        }
                    }
                    $pending.Push($child.FullName)
                } else {
                    $info.Files++
                    if ($CollectPaths) { $info.FilePaths.Add($child.FullName) }
                }
            }
        }
    } catch {
        $info.Issue = $_.Exception.Message
    }
    return $info
}

function New-Candidate {
    param([string]$Path, [bool]$Known, [string]$Kind, [string]$Reason)
    $item = Get-PathItem $Path
    if ($null -eq $item) { return }
    $candidate = [pscustomobject]@{
        Path = $Path; Kind = $Kind; Known = $Known; Reason = $Reason
        Removable = $false; Hidden = (($item.Attributes -band $HiddenFlags) -ne 0)
        Directories = 0; Files = 0; HiddenCount = 0; HiddenFolders = @()
        Issue = ''; CreatedUtc = $item.CreationTimeUtc.Ticks; ModifiedUtc = $item.LastWriteTimeUtc.Ticks
    }
    if (-not (Test-PathChain $Path)) {
        $candidate.Issue = 'Inaccessible path or symbolic link/junction/reparse point. Review only.'
        return $candidate
    }
    if ($Kind -eq 'shortcut') {
        if ($item.PSIsContainer -or $item.Name -ne $ShortcutName) {
            $candidate.Issue = 'Not the expected shortcut file.'
        } else {
            $candidate.Removable = $true
            $candidate.Files = 1
        }
        return $candidate
    }
    if (-not $item.PSIsContainer) { return }
    $markers = @(Get-Markers $Path)
    if (-not $Known -and $markers.Count -eq 0) {
        $candidate.Issue = 'Name match only; no TownsM-specific installation markers. Review only.'
        return $candidate
    }
    if ($markers.Count -gt 0) { $candidate.Reason += '; markers: ' + ($markers -join ', ') }
    $info = Get-TreeInfo $Path
    $candidate.Directories = $info.Directories
    $candidate.Files = $info.Files
    $candidate.HiddenCount = $info.HiddenCount
    $candidate.HiddenFolders = @($info.HiddenFolders.ToArray())
    $candidate.Issue = $info.Issue
    $candidate.Removable = [string]::IsNullOrEmpty($info.Issue)
    return $candidate
}

function Get-KnownFolder {
    param([string]$Name)
    try { return [Environment]::GetFolderPath([Environment+SpecialFolder]$Name) }
    catch { return $null }
}

function Find-Candidates {
    param([string]$Local, [string[]]$Roots, [string[]]$ShortcutRoots)
    $seenRoots = @{}
    $seenItems = @{}
    $results = [Collections.Generic.List[object]]::new()
    foreach ($rawRoot in $Roots) {
        $root = Get-LocalFullPath $rawRoot
        if (-not $root -or $seenRoots.ContainsKey($root)) { continue }
        $seenRoots[$root] = $true
        if (-not (Test-PathChain $root)) { continue }
        $rootItem = Get-PathItem $root
        if ($null -eq $rootItem -or -not $rootItem.PSIsContainer) { continue }
        try { $children = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop) }
        catch { Write-Host "Unable to scan: $root" -ForegroundColor Yellow; continue }
        foreach ($child in $children) {
            $isStage = $child.Name -match $StagePattern
            if ($ProductNames -notcontains $child.Name -and -not $isStage) { continue }
            if (-not $child.PSIsContainer -and -not (Test-Reparse $child)) { continue }
            if ($seenItems.ContainsKey($child.FullName)) { continue }
            $known = ($Local -and $root.TrimEnd('\') -eq $Local.TrimEnd('\') -and $child.Name -eq 'TownsM')
            $reason = 'Candidate TownsM folder in an application location'
            if ($known) { $reason = 'Confirmed launcher installation path' }
            elseif ($isStage) { $reason = 'Candidate launcher staging directory' }
            $candidate = New-Candidate -Path $child.FullName -Known ([bool]$known) -Kind 'folder' -Reason $reason
            if ($null -ne $candidate) {
                $seenItems[$candidate.Path] = $true
                $results.Add($candidate)
            }
        }
    }
    foreach ($rawRoot in $ShortcutRoots) {
        $root = Get-LocalFullPath $rawRoot
        if (-not $root -or -not (Test-PathChain $root)) { continue }
        $rootItem = Get-PathItem $root
        if ($null -eq $rootItem -or -not $rootItem.PSIsContainer) { continue }
        $path = Join-Path $root $ShortcutName
        if ($seenItems.ContainsKey($path)) { continue }
        $candidate = New-Candidate -Path $path -Known $true -Kind 'shortcut' -Reason 'Exact launcher shortcut filename'
        if ($null -ne $candidate) {
            $seenItems[$candidate.Path] = $true
            $results.Add($candidate)
        }
    }
    # Eliminate overlapping child candidates covered by an eligible parent.
    $ordered = @($results.ToArray() | Sort-Object -Property @{Expression={$_.Path.Length}}, Path)
    $dedup = [Collections.Generic.List[object]]::new()
    foreach ($candidate in $ordered) {
        $covered = $false
        foreach ($parent in $dedup) {
            if ($parent.Kind -eq 'folder' -and $parent.Removable -and
                $candidate.Path.StartsWith($parent.Path.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $covered = $true
                break
            }
        }
        if (-not $covered) { $dedup.Add($candidate) }
    }
    return ($dedup.ToArray() | Sort-Object -Property @{Expression={-not $_.Removable}}, @{Expression={$_.Kind -ne 'folder'}}, Path)
}

function Remove-SelectedCandidate {
    param($Candidate, [string]$Local)
    if (-not $Candidate.Removable) { throw 'Candidate is review-only.' }
    $path = $Candidate.Path
    if (-not (Test-PathChain $path)) {
        throw 'Path no longer exists or cannot be safely inspected. Rescan.'
    }
    $item = Get-PathItem $path
    if ($null -eq $item -or $item.CreationTimeUtc.Ticks -ne $Candidate.CreatedUtc -or
        $item.LastWriteTimeUtc.Ticks -ne $Candidate.ModifiedUtc) {
        throw 'Target changed since scan. Rescan before removing.'
    }
    if ($Candidate.Kind -eq 'shortcut') {
        if ($item.PSIsContainer -or $item.Name -ne $ShortcutName) { throw 'Unexpected shortcut target.' }
        [IO.File]::Delete($path)
        return
    }
    if (-not $item.PSIsContainer -or ($ProductNames -notcontains $item.Name -and $item.Name -notmatch $StagePattern)) {
        throw 'Unexpected installation folder name.'
    }
    $confirmedPath = $false
    if ($Local) {
        $confirmedPath = ($path -eq (Join-Path $Local 'TownsM'))
    }
    if (-not $confirmedPath -and @(Get-Markers $path).Count -eq 0) {
        throw 'Installation markers no longer present. Rescan.'
    }
    # Check the entire selected tree again before any delete. Do not follow links.
    $info = Get-TreeInfo -Path $path -CollectPaths
    if ($info.Issue) { throw $info.Issue }
    # Non-recursive deletion avoids implicit traversal of junctions by Remove-Item.
    # Recheck every path to guard against changes during cleanup.
    foreach ($file in $info.FilePaths) {
        if (-not (Test-RealFile $file)) { throw "File changed or became inaccessible: $file" }
        [IO.File]::Delete($file)
    }
    for ($i = $info.FolderPaths.Count - 1; $i -ge 0; $i--) {
        $dir = $info.FolderPaths[$i]
        if (-not (Test-PathChain $dir)) { throw "Directory changed or became inaccessible: $dir" }
        $dirItem = Get-PathItem $dir
        if ($null -eq $dirItem -or -not $dirItem.PSIsContainer) { throw "Not a directory: $dir" }
        [IO.Directory]::Delete($dir, $false)
    }
}

function Show-Candidates {
    param([object[]]$Items)
    if ($Items.Count -eq 0) {
        Write-Host 'No matching TownsM folders or shortcuts found.'
        return
    }
    for ($i = 0; $i -lt $Items.Count; $i++) {
        $item = $Items[$i]
        $tag = 'REVIEW ONLY'
        $color = 'Yellow'
        if ($item.Removable) { $tag = 'ELIGIBLE'; $color = 'Green' }
        $hiddenTag = ''
        if ($item.Hidden) { $hiddenTag = ' [hidden/system]' }
        Write-Host ("{0}. [{1}] {2}{3}" -f ($i + 1), $tag, $item.Path, $hiddenTag) -ForegroundColor $color
        Write-Host "    $($item.Reason)"
        if ($item.Kind -eq 'folder' -and -not $item.Issue) {
            Write-Host "    $($item.Directories) subfolders, $($item.Files) files, $($item.HiddenCount) hidden/dot-prefixed folders"
        }
        foreach ($hiddenFolder in $item.HiddenFolders) { Write-Host "      $hiddenFolder" }
        if ($item.Issue) { Write-Host "    $($item.Issue)" -ForegroundColor Yellow }
        Write-Host ''
    }
}

# Windows PowerShell uses the current user's known folders, including redirected
# Desktop locations. No process termination, registry changes, or firewall rules.
Write-Host '===========================================================' -ForegroundColor Cyan
Write-Host ' TOWNSM TARGETED UNINSTALLER | v2.0 | WINDOWS BUILT-IN ONLY' -ForegroundColor Cyan
Write-Host '===========================================================' -ForegroundColor Cyan
Write-Host 'No Python required. Scan first. Unrelated FiveM/EAC/Windows files are untouched.'
Write-Host 'If you suspect compromise, preserve evidence before uninstalling.'
if ($env:OS -ne 'Windows_NT') { Write-Host 'Windows is required.'; exit 2 }

$local = Get-KnownFolder 'LocalApplicationData'
if (-not $local) { $local = $env:LOCALAPPDATA }
$local = Get-LocalFullPath $local
$roaming = Get-KnownFolder 'ApplicationData'
$data = Get-KnownFolder 'CommonApplicationData'
$roots = @($local, $roaming, $data, $env:TEMP, $env:TMP, $env:ProgramFiles, ${env:ProgramFiles(x86)})
if ($local) { $roots += @((Join-Path $local 'Programs'), (Join-Path $local 'Temp')) }
$roots += @($ExtraRoot)
$shortcutRoots = @((Get-KnownFolder 'DesktopDirectory'), (Get-KnownFolder 'CommonDesktopDirectory'),
                   (Get-KnownFolder 'Programs'), (Get-KnownFolder 'CommonPrograms'))
if ($env:USERPROFILE) { $shortcutRoots += (Join-Path $env:USERPROFILE 'Desktop') }
if ($env:PUBLIC) { $shortcutRoots += (Join-Path $env:PUBLIC 'Desktop') }
if ($roaming) { $shortcutRoots += (Join-Path $roaming 'Microsoft\Windows\Start Menu\Programs') }
if ($data) { $shortcutRoots += (Join-Path $data 'Microsoft\Windows\Start Menu\Programs') }

Write-Host ''
Write-Host 'Scanning common application directories and exact launcher shortcuts...'
$candidates = @(Find-Candidates -Local $local -Roots $roots -ShortcutRoots $shortcutRoots)
Show-Candidates -Items $candidates
if ($Report) {
    try {
        $reportPath = [IO.Path]::GetFullPath($Report)
        if (-not (Get-LocalFullPath $reportPath)) { throw 'Report must be on a local drive.' }
        if (-not (Test-PathChain ([IO.Path]::GetDirectoryName($reportPath)))) { throw 'Unsafe report directory.' }
        $json = ConvertTo-Json -InputObject @($candidates) -Depth 5
        # CreateNew cannot overwrite an existing file.
        $stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
        Write-Host "Scan report written: $reportPath"
    } catch { Write-Host "Report not written: $($_.Exception.Message)" -ForegroundColor Yellow }
}
$eligible = @($candidates | Where-Object { $_.Removable })
if (-not $Interactive -or $eligible.Count -eq 0) {
    Write-Host 'Scan complete. No installation files removed.'
    exit 0
}
Write-Host 'Close TownsM, its game client and updater before continuing.'
Write-Host 'Removing selected items is permanent, including settings within selected installation folders.' -ForegroundColor Yellow
$choice = Read-Host 'Enter eligible item numbers separated by commas, or press Enter to cancel'
if ([string]::IsNullOrWhiteSpace($choice)) { Write-Host 'Cancelled. No files removed.'; exit 0 }
$selection = [Collections.Generic.List[int]]::new()
foreach ($part in ($choice -split ',')) {
    $number = 0
    if (-not [int]::TryParse($part.Trim(), [ref]$number) -or $number -lt 1 -or
        $number -gt $candidates.Count -or -not $candidates[$number - 1].Removable) {
        Write-Host 'Invalid or review-only selection. No files removed.' -ForegroundColor Yellow
        exit 2
    }
    if (-not $selection.Contains($number)) { $selection.Add($number) }
}
Write-Host ''
Write-Host 'Selected for permanent removal:' -ForegroundColor Yellow
foreach ($number in $selection) { Write-Host "  $($candidates[$number - 1].Path)" }
if ((Read-Host 'Type REMOVE TOWNSM exactly to confirm') -cne 'REMOVE TOWNSM') {
    Write-Host 'Cancelled. No files removed.'
    exit 0
}
try {
    $running = @(Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -eq 'TownsM' })
    if ($running.Count -gt 0) { Write-Host 'TownsM.exe is running. Close it and rescan. No files removed.'; exit 2 }
} catch {
    Write-Host 'Could not check running processes. No files removed.' -ForegroundColor Yellow
    exit 2
}
$success = $true
foreach ($number in $selection) {
    $candidate = $candidates[$number - 1]
    try {
        Remove-SelectedCandidate -Candidate $candidate -Local $local
        Write-Host "Removed: $($candidate.Path)" -ForegroundColor Green
    } catch {
        $success = $false
        Write-Host "Removal incomplete: $($candidate.Path) - $($_.Exception.Message)" -ForegroundColor Yellow
    }
}
Write-Host ''
Write-Host 'Run Scan_TownsM.cmd again to check the same locations for leftovers.'
if (-not $success) { Write-Host 'Do not force permissions or delete shared system files.'; exit 1 }
exit 0
