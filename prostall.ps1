# prostall: check an ArcGIS Pro workstation from PowerShell.
#
# Run it as the user whose ArcGIS Pro is slow, with Pro closed, and not as
# administrator. It writes the report as text, JSON and a web page, opens the
# web page, and changes nothing else. It refuses --apply.
#
# If prostall.py is not in the same folder, it downloads prostall.py from
# GitHub into %LOCALAPPDATA%\prostall first, so this one file is enough:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File prostall.ps1
#
# Options after the file name are passed to prostall.py, for example
#   powershell -NoProfile -ExecutionPolicy Bypass -File prostall.ps1 --no-open
#
# The script uses only cmdlets, operators and reg.exe, so it also runs under
# PowerShell Constrained Language Mode, in Windows PowerShell 5.1 and in 7.

# -- Settings -----------------------------------------------------------------
# Where the reports go. Outside OneDrive, so the report itself is not synced.
$ReportDir = Join-Path $env:LOCALAPPDATA 'prostall\reports'
# Extra options for every run, such as: @('--sde-server', 'gisdb01')
$ExtraArgs = @()
# The branch or tag that a missing prostall.py is downloaded from.
$Ref = if ($env:PROSTALL_REF) { $env:PROSTALL_REF } else { 'main' }
# -----------------------------------------------------------------------------

$Passed = @($ExtraArgs) + @($args)

# --apply changes the machine, and this launcher says it changes nothing.
foreach ($a in $Passed) {
    if ("$a" -ieq '--apply') {
        Write-Output 'prostall.ps1 only checks. It never changes the workstation, so it does'
        Write-Output 'not run --apply. To apply the fixes, close ArcGIS Pro and run:'
        Write-Output '  python prostall.py --apply'
        Write-Output "Use ArcGIS Pro's own Python if python is not on the PATH."
        exit 64
    }
}
# --self-test and --help say nothing about this workstation, and --report
# sends the reports somewhere else.
$Diagnostic = $true
$OwnReport = $false
foreach ($a in $Passed) {
    if (@('--self-test', '--help', '-h') -contains "$a") { $Diagnostic = $false }
    if ("$a" -eq '--report') { $OwnReport = $true }
}

# -- prostall.py: beside this file, or downloaded from GitHub -----------------
$Here = $PSScriptRoot
if (-not $Here) { $Here = (Get-Location).Path }
$Script = Join-Path $Here 'prostall.py'
if (-not (Test-Path -LiteralPath $Script -PathType Leaf)) {
    $Cache = Join-Path $env:LOCALAPPDATA 'prostall'
    $Script = Join-Path $Cache 'prostall.py'
    $Url = "https://raw.githubusercontent.com/uhsear/prostall/$Ref/prostall.py"
    Write-Output "prostall.py is not beside this file. Downloading it from"
    Write-Output "  $Url"
    try {
        New-Item -ItemType Directory -Force -Path $Cache -ErrorAction Stop | Out-Null
        $Part = "$Script.part"
        Invoke-WebRequest -Uri $Url -OutFile $Part -UseBasicParsing -ErrorAction Stop
        Move-Item -LiteralPath $Part -Destination $Script -Force -ErrorAction Stop
    } catch {
        Write-Output "The download failed: $($_.Exception.Message)"
        Write-Output 'Download prostall.py from https://github.com/uhsear/prostall and keep it'
        Write-Output 'in the same folder as prostall.ps1, then run this again.'
        exit 64
    }
    Write-Output "Saved as $Script"
    Write-Output ''
}

# -- Find a Python 3.9 or later -----------------------------------------------
# ArcGIS Pro ships its own, so try that first. reg.exe /reg:64 reads the 64-bit
# registry even from a 32-bit PowerShell, where 64-bit Pro's key is hidden.
function Test-Python($Exe, $Pre) {
    if ($Exe -like '*.exe' -and -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { return $false }
    # An old Python, such as the one ArcMap installs, would fail in a way that
    # looks like a finding, so it is passed over.
    try {
        & $Exe @Pre -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Get-ProInstallDir($Hive) {
    $lines = & reg.exe query "$Hive\SOFTWARE\ESRI\ArcGISPro" /v InstallDir /reg:64 2> $null
    foreach ($line in @($lines)) {
        if ("$line" -match '^\s*InstallDir\s+REG_\w+\s+(.+?)\s*$') { return $Matches[1] }
    }
    return $null
}

$Candidates = @()
foreach ($hive in @('HKLM', 'HKCU')) {
    $dir = Get-ProInstallDir $hive
    if ($dir) { $Candidates += ,@((Join-Path $dir 'bin\Python\envs\arcgispro-py3\python.exe'), @()) }
}
$ProgramFiles64 = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$Candidates += ,@((Join-Path $ProgramFiles64 'ArcGIS\Pro\bin\Python\envs\arcgispro-py3\python.exe'), @())
$Candidates += ,@((Join-Path $env:LOCALAPPDATA 'Programs\ArcGIS\Pro\bin\Python\envs\arcgispro-py3\python.exe'), @())
$Candidates += ,@('py', @('-3'))
# The Microsoft Store stand-in for python.exe fails the version test, so it is
# never mistaken for a real Python.
$Candidates += ,@('python', @())

$PyExe = $null
$PyPre = @()
foreach ($c in $Candidates) {
    if (Test-Python $c[0] $c[1]) { $PyExe = $c[0]; $PyPre = $c[1]; break }
}
if (-not $PyExe) {
    Write-Output "No Python 3.9 or later was found. ArcGIS Pro's own Python was not where the"
    Write-Output 'registry or its usual folders say, and neither the py launcher nor python is'
    Write-Output '3.9 or later.'
    Write-Output 'Install ArcGIS Pro or Python 3.9 or later, or ask IT, then run this again.'
    exit 64
}

# -- Run ----------------------------------------------------------------------
if ($Diagnostic) {
    Write-Output 'Checking this workstation. This takes a minute or two and changes nothing.'
    Write-Output ''
}
# -I starts Python isolated: it ignores PYTHONHOME, PYTHONPATH and the user's
# site packages, which a broken machine may set and which would stop it.
$RunArgs = @($PyPre) + @('-I', $Script)
if (-not $OwnReport) { $RunArgs += @('--report', $ReportDir) }
$RunArgs += $Passed
& $PyExe @RunArgs
$Code = $LASTEXITCODE
Write-Output ''

if (-not $Diagnostic) {
    Write-Output "prostall finished with code $Code. This run was not a workstation check."
    exit $Code
}
$Results = @{
    0 = 'Result: nothing needs fixing.'
    1 = 'Result: some things are slowing ArcGIS Pro down. See the report.'
    2 = 'Result: at least one problem can cause lost edits. See the report.'
    3 = 'Result: almost nothing could be checked. See the report.'
}
if ($Results.ContainsKey($Code)) {
    Write-Output $Results[$Code]
    if ($OwnReport) {
        Write-Output 'Reports are saved where --report pointed. See the lines above.'
    } else {
        Write-Output "Reports are saved in $ReportDir"
    }
} elseif ($Code -eq 64) {
    Write-Output 'Result: prostall could not run as asked. See the message above.'
} else {
    Write-Output "Result: prostall stopped unexpectedly, with code $Code. Nothing was"
    Write-Output 'determined about this workstation. See the message above, and report it'
    Write-Output 'at https://github.com/uhsear/prostall/issues if it is not clear.'
}
exit $Code
