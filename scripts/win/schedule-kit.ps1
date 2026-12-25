<#
.SYNOPSIS
    Shows on a real Windows what Warden's scans on a schedule do when the
    computer is shut down under one of them, is off while one comes due,
    and sleeps while one comes due.

.DESCRIPTION
    Made for a virtual machine that was installed for the purpose, for
    after service-kit.ps1 has run there and the machine is back at its
    snapshot. The script takes two runs with the machine shut down
    between them, and remembers in C:\warden-test where it is.

    It expects warden.exe and warden-service.exe in the folder it is in.
    That folder can be read-only, a CD image for instance.

    Run 1:
    - If schedule-tests.exe is in its folder, the automated test of the
      scans on a schedule built as a program, it runs that first. The
      test installs the service, makes a second user of the computer and
      removes it again, sets schedules for the next minutes, and takes
      the service off. The script then checks that nothing of it is left.
    - It makes a folder with two harmless files, and a signature database
      that names one of them.
    - It installs the service with that database: warden service install.
    - It sets two schedules. Number 1 is for a folder that takes a scan
      minutes, the Windows folder, at the first whole minute that is at
      least five minutes ahead. Number 2 is for the small folder, four
      minutes after number 1.
    - It waits until the scan of number 1 runs, and tells Windows to shut
      down under it: shutdown /s, which is a shutdown in full.
    Then the machine is started by hand, at the minute that the script
    has named or later: the minute of number 2 has passed by then, while
    the machine was off. The second run may be started later than that,
    on the same day: it goes by the times that the service and Windows
    wrote down. The schedules are daily, so a day after the minute of
    number 1 the service scans for a new minute. A second run that
    could reach that minute, by the limit for the scan and half an hour,
    says of the checks about the shutdown that they were not shown.

    Run 2:
    - It reads in Windows' own log how often Windows has started since
      the first run, when it shut down, and what kind of start it was.
    - It checks that the service runs, and that Windows has started it.
    - It reads in the service's log what the service was told when the
      computer shut down, and what became of the scan.
    - It waits for the scan of number 1 to be run once more, to its end,
      and for the one scan of number 2.
    - With -Sleep suspend or hibernate, it sets a third schedule, asks
      Windows to sleep, and goes on when the machine has been woken by
      hand. With -Sleep faststart, it sets a third schedule and shuts
      down as the start menu of an ordinary Windows does, shutdown /s
      /hybrid, and a third run after the start by hand looks at what
      came of it.
    - It takes the service off, warden service uninstall --remove-state,
      and checks that nothing is left.
    - It writes the result to C:\warden-out\schedule-kit.json, and sends
      it out through the serial port if the machine has one.

    A run that fails writes down what the service and Windows have
    written, as the end of a session does: the service's log, its
    history, and Windows' events. Where the service does not answer,
    the files of its state are copied as they lie. Keep the results
    before -Reset is given: it takes the service off with its log.

    A check has one of three outcomes. It held. It did not hold. Or it
    was not shown: the run did not come to a state in which the check
    says anything, and nothing is known about the service from it. That
    is so, for one, where Windows has started more than once between the
    two runs. A check that was not shown never counts as passed, and the
    last line of a run says how many there are.

    With -Rehearsal both runs are one, for a machine that cannot be shut
    down, such as one of the continuous integration: where the script
    would shut Windows down it stops the service through the service
    manager, waits until the minute of number 2 has passed, and starts
    it. The checks that only a shutdown can make true are named "after
    the shutdown", and do not hold then.

    With -Reset the script removes what its own note in C:\warden-test
    says that an earlier run of it made, and does nothing else.

    It installs a service that runs as the system, shuts the computer
    down, and the automated test makes a user of the computer for the
    length of its run. Never run it on a machine that is in use. It
    changes no setting of Windows and no antivirus setting. Run it as
    administrator.

.PARAMETER OutDir
    Where the results go. Defaults to warden-out on the system drive. A
    session has the folder to itself: the first run stops where results
    of an earlier session are in it, and the later runs need the folder
    that the first run wrote to.

.PARAMETER SerialPort
    Serial port to send the results through. Defaults to COM1. An empty
    string or the word none turns this off.

.PARAMETER LongFolder
    The folder of the first schedule, which has to take a scan longer
    than the few seconds until the shutdown. Defaults to the Windows
    folder.

.PARAMETER ScanLimitSeconds
    How long the scan that is run once more may take, from its start.
    When that is over the script stops it, by stopping the service and
    starting it again, and goes on. Defaults to an hour.

.PARAMETER Sleep
    For the second run: suspend, hibernate or faststart. Only where
    powercfg /a, which the first run writes down, says that the machine
    can. Without it no sleep is tried. The first run does not keep it,
    and says so where it is given; a rehearsal tries no sleep.

.PARAMETER Rehearsal
    Both runs in one, without a shutdown.

.PARAMETER RehearseStarts
    Only with -Rehearsal: take Windows to have started this often since
    the first run, in the place of what its log says. For rehearsing
    what the script does about a start too many.

.PARAMETER RehearseServiceGone
    Only with -Rehearsal: leave the service stopped where the rehearsal
    would start it again, so that the second run finds no service and
    fails. For rehearsing what a run that fails leaves behind.

.PARAMETER Reset
    Remove what an earlier run of this script made, and stop. The
    results stay where they are.
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path "$env:SystemDrive\" 'warden-out'),
    [string]$SerialPort = 'COM1',
    [string]$LongFolder = $env:SystemRoot,
    [int]$ScanLimitSeconds = 3600,
    [ValidateSet('', 'suspend', 'hibernate', 'faststart')]
    [string]$Sleep = '',
    [switch]$Rehearsal,
    [int]$RehearseStarts = -1,
    [switch]$RehearseServiceGone,
    [switch]$Reset
)

$ErrorActionPreference = 'Stop'

$kit = $PSScriptRoot
$warden = Join-Path $kit 'warden.exe'
$serviceProgram = Join-Path $kit 'warden-service.exe'
$tests = Join-Path $kit 'schedule-tests.exe'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$invariant = [System.Globalization.CultureInfo]::InvariantCulture

# Everything the script makes itself is below this folder. No blank is in
# any of these paths and names, so that none of them needs quotes inside
# quotes. The first kit's script has the same folder: the machine goes
# back to its snapshot between the two, and this script does not start
# where the folder is there.
$work = Join-Path "$env:SystemDrive\" 'warden-test'
$stageFile = Join-Path $work 'schedule-kit-stage.txt'
$timesFile = Join-Path $work 'schedule-kit-times.json'
$madeFile = Join-Path $work 'schedule-kit-made.txt'
$small = Join-Path $work 'small'
$foundFile = Join-Path $small 'found.bin'
$cleanFile = Join-Path $small 'clean.bin'
$sigdb = Join-Path $work 'kit.wdb'
$asUser = Join-Path $work 'as-user.cmd'

# What Warden's installer makes, by the names it gives it: see
# crates/warden-service/src/installed. A test of that crate checks that
# every name is known here.
$serviceName = 'WardenService'
$programs = Join-Path $env:ProgramFiles 'Warden'
$state = Join-Path $env:ProgramData 'Warden'
$log = Join-Path $state 'service.log'
$installed = Join-Path $programs 'warden.exe'
# The account that the automated test makes and removes again.
$testUser = 'warden-test-user'

# What the service writes into its log, as this script looks for it there.
# A test of the service's crate holds each of these to the service's own
# words.
$saidAtShutdown = 'the computer shuts down: scans that run are told to end'
$saidAtStop = 'Windows asks the service to stop: scans that run are told to end'
$saidStopped = 'the scan before it was stopped with the service'
$saidNoEnd = 'the scan before it has no end'

# How long the service does nothing about a schedule after its start and
# after a jump of its clock, in seconds. This script holds a scan to ten
# seconds less: it takes the two times apart from each other, the start of
# the service's program or the waking by its own look and the start of the
# scan as the service writes it, in whole seconds. A scan that started
# when the service did, or with the waking, is minutes short of this.
$quietSeconds = 180
$quietAtLeast = $quietSeconds - 10

# The checks of the second run that say something only where Windows shut
# down once, in full, and started once since the first run. Where that is
# not so, every one of them is said as "not shown", by these names.
$nameOff = 'after the shutdown: Windows had shut down before the minute of the second schedule and was started after it, once and in full, so the minute passed while the computer was off'
$nameByWindows = 'after the shutdown: the service''s program was started within five minutes of Windows'' own start and before this run of the script, so by Windows and nobody else'
$nameTold = 'after the shutdown: the log has that the service was told that the computer shuts down, after the start of that scan'
$nameBegun = 'the log has the start of the first schedule''s scan, for its minute'
$nameOnceMore = 'the scan of the first schedule is run once more for its minute, and the log says why'
$nameQuiet = 'in the three minutes after its start the service started no scan on a schedule'
$nameToItsEnd = 'that scan ran to its end, over more than 1,000 files'
$nameSecond = 'the second schedule has one scan for its minute, after the other had ended: 2 files, 1 detected'
$nameNoThird = 'two minutes later the first schedule has had two scans for its minute and no third, and the second schedule one'
$afterTheShutdown = @($nameOff, $nameByWindows, $nameTold, $nameBegun, $nameOnceMore, $nameQuiet, $nameToItsEnd, $nameSecond, $nameNoThird)
# Whether the second run came to a state in which those checks say
# something. A sleep is tried only where it did.
$script:shown = $true

function Write-Utf8([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, $utf8)
}

# Writes a file so that it is on the disk when this returns, and whole:
# into a new file, through to the disk, and then into the place of the
# old one. For what has to be there after a shutdown that is asked for a
# moment later.
function Write-Through([string]$Path, [string]$Text) {
    $new = "$Path.new"
    $bytes = $utf8.GetBytes($Text)
    $stream = New-Object System.IO.FileStream -ArgumentList $new, 'Create', 'Write', 'None'
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    if (Test-Path -LiteralPath $Path) {
        try {
            # No copy of the old file is kept. Said as the null that this
            # call knows: a plain $null would reach it as an empty name.
            [System.IO.File]::Replace($new, $Path, [NullString]::Value)
        } catch {
            # Where Windows does not put the one in the place of the
            # other, a program that looks at new files may hold one of
            # them for a moment: then the new one is copied over the old.
            [System.IO.File]::Copy($new, $Path, $true)
            [System.IO.File]::Delete($new)
        }
    } else {
        [System.IO.File]::Move($new, $Path)
    }
}

function Get-UtcNow {
    return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $invariant)
}

function Format-Utc([DateTime]$Time) {
    return $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $invariant)
}

# A time that the service or this script wrote in UTC, as a time in UTC.
# The PowerShell that comes with Windows hands such a text back as text
# when it reads JSON, and a newer one as a time: both are taken.
function ConvertTo-Utc($Value) {
    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [DateTime]) {
        return $Value.ToUniversalTime()
    }
    $text = ([string]$Value).Trim()
    if (-not $text) {
        return $null
    }
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    return [DateTime]::Parse($text, $invariant, $styles)
}

# A minute by the computer's clock, as the service names a moment of a
# schedule, and the same as the time of day that a schedule is set for.
function Format-Moment([DateTime]$Minute) {
    return $Minute.ToString('yyyy-MM-dd HH:mm', $invariant)
}

function Format-TimeOfDay([DateTime]$Minute) {
    return $Minute.ToString('HH:mm', $invariant)
}

# A moment as the service names it, as a time by the computer's clock.
function ConvertFrom-Moment([string]$Moment) {
    $parsed = [DateTime]::ParseExact($Moment, 'yyyy-MM-dd HH:mm', $invariant)
    return [DateTime]::SpecifyKind($parsed, [DateTimeKind]::Local)
}

# The first whole minute that is at least so many minutes ahead, by the
# computer's clock.
function Get-MinuteAhead([int]$Minutes) {
    $then = (Get-Date).AddMinutes($Minutes)
    $whole = New-Object DateTime -ArgumentList $then.Year, $then.Month, $then.Day, $then.Hour, $then.Minute, 0, ([DateTimeKind]::Local)
    if ($whole -lt $then) {
        $whole = $whole.AddMinutes(1)
    }
    return $whole
}

# The time by this machine's clock, in both forms, with its zone: one line
# for whoever stands beside the machine to compare with another clock.
function Get-ClockLine {
    $now = Get-Date
    $zone = [System.TimeZoneInfo]::Local
    $offset = $zone.GetUtcOffset($now).ToString()
    return "$($now.ToString('yyyy-MM-dd HH:mm:ss', $invariant)) by this machine's clock, which is $(Format-Utc $now) in UTC; time zone $($zone.Id), $offset from UTC"
}

# --- The serial port ---------------------------------------------------------
# As in the other kits: marker lines that start with WARDEN-KIT, and files as
# base64 between a BEGIN and an END line.
$script:port = $null

function Open-Serial {
    if ((-not $SerialPort) -or ($SerialPort -eq 'none')) {
        return
    }
    try {
        $p = New-Object System.IO.Ports.SerialPort $SerialPort, 115200, 'None', 8, 'One'
        $p.Handshake = 'None'
        $p.WriteTimeout = 30000
        $p.Open()
        $script:port = $p
    } catch {
        Write-Host "No serial port ${SerialPort}: the results stay in $OutDir only." -ForegroundColor Yellow
    }
}

function Send-Line([string]$Text) {
    if ($null -eq $script:port) {
        return
    }
    try {
        $script:port.Write($Text + "`r`n")
    } catch {
        Write-Host "Writing to $SerialPort failed: $($_.Exception.Message)" -ForegroundColor Yellow
        $script:port = $null
    }
}

function Send-File([string]$Path) {
    if ($null -eq $script:port) {
        return
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    $name = Split-Path -Leaf $Path
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $text = [Convert]::ToBase64String($bytes)
    Send-Line "-----BEGIN WARDEN FILE $name sha256=$hash bytes=$($bytes.Length)-----"
    for ($i = 0; $i -lt $text.Length; $i += 76) {
        Send-Line $text.Substring($i, [Math]::Min(76, $text.Length - $i))
    }
    Send-Line "-----END WARDEN FILE $name-----"
}

function Close-Serial {
    if ($null -ne $script:port) {
        try { $script:port.Close() } catch { }
        $script:port = $null
    }
}

# The files of the results that have not been sent yet, or have changed
# since they were.
$script:sent = @{}

function Send-Results {
    foreach ($file in @(Get-ChildItem -LiteralPath $OutDir -Filter 'schedule-kit*' | Sort-Object Name)) {
        $stamp = "$($file.Length) $($file.LastWriteTimeUtc.Ticks)"
        if ($script:sent[$file.FullName] -ne $stamp) {
            Send-File $file.FullName
            $script:sent[$file.FullName] = $stamp
        }
    }
}

# --- Windows' own tools ---------------------------------------------------------
# A tool is run through cmd.exe, which merges what it prints as an error into
# its output before PowerShell sees it. Returns the text, and leaves the exit
# code in $LASTEXITCODE.
#
# cmd.exe runs the command line between a pair of parentheses, so a closing
# parenthesis outside of quotation marks ends it early. No command line of
# this script has one: what a line needs is worked out before it, and put in
# as a variable.
function Invoke-Tool([string]$CommandLine) {
    $said = cmd /c "($CommandLine) 2>&1"
    return ((@($said) | ForEach-Object { [string]$_ }) -join "`n").Trim()
}

# Runs warden.exe from the kit with a command line. Returns what it said and
# leaves its exit code in $LASTEXITCODE.
function Invoke-Warden([string]$Arguments) {
    return (Invoke-Tool "`"$warden`" $Arguments")
}

# Runs a command line as a program without administrator rights: the same
# user, with the administrators' group switched off, which is what
# `runas /trustlevel` of Windows makes. What the program prints goes to a
# file in the results, and its exit code to a second one, because `runas`
# does not wait and hands neither back. Returns both, with whether the
# program was started and came to an end at all.
function Invoke-WithoutRights([string]$CommandLine, [string]$Name) {
    $said = Join-Path $OutDir "schedule-kit-$Name.txt"
    $code = Join-Path $OutDir "schedule-kit-$Name.code"
    foreach ($file in @($said, $code)) {
        if (Test-Path -LiteralPath $file) {
            Remove-Item -LiteralPath $file -Force
        }
    }
    $lines = @(
        '@echo off',
        "$CommandLine > `"$said`" 2>&1",
        "echo %ERRORLEVEL% > `"$code`""
    )
    [System.IO.File]::WriteAllText($asUser, ($lines -join "`r`n") + "`r`n", [System.Text.Encoding]::ASCII)
    $started = Invoke-Tool "runas /trustlevel:0x20000 `"$asUser`""
    if ($LASTEXITCODE -ne 0) {
        return [ordered]@{ ran = $false; code = -1; said = "runas could not start it: $started" }
    }
    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    while ((-not (Test-Path -LiteralPath $code)) -and ($waited.Elapsed.TotalSeconds -lt 120)) {
        Start-Sleep -Milliseconds 200
    }
    if (-not (Test-Path -LiteralPath $code)) {
        return [ordered]@{ ran = $false; code = -1; said = 'the program that was started without those rights did not end in two minutes' }
    }
    # The file is there a moment before its line is.
    Start-Sleep -Milliseconds 300
    $text = ''
    if (Test-Path -LiteralPath $said) {
        $text = ((Get-Content -LiteralPath $said -Raw) + '').Trim()
    }
    return [ordered]@{
        ran = $true
        code = [int](((Get-Content -LiteralPath $code -Raw) + '').Trim())
        said = $text
    }
}

# --- The result -----------------------------------------------------------------
$resultFile = Join-Path $OutDir 'schedule-kit.json'

function Read-Result {
    if (Test-Path -LiteralPath $resultFile) {
        return (Get-Content -LiteralPath $resultFile -Raw -Encoding UTF8 | ConvertFrom-Json)
    }
    return $null
}

# The checks of the runs, each a name, its outcome, a word about it, and
# the run that made it. Kept in a file between the runs. The outcomes are
# three: 'held', 'did not hold' and 'not shown'.
$script:checks = @()
$script:run = 1
# The times that the checks go by, and what was written down without being
# judged: each a name and a text.
$script:times = [ordered]@{}
$script:noted = [ordered]@{}

function Add-Outcome([string]$Name, [string]$Outcome, [string]$Detail) {
    $script:checks += [ordered]@{ check = $Name; outcome = $Outcome; held = ($Outcome -eq 'held'); detail = $Detail; run = $script:run }
    if ($Outcome -eq 'held') {
        Write-Host "  ok         $Name" -ForegroundColor Green
        Send-Line "WARDEN-KIT CHECK ok $Name"
    } elseif ($Outcome -eq 'not shown') {
        Write-Host "  NOT SHOWN  $Name" -ForegroundColor Yellow
        if ($Detail) {
            Write-Host "             $Detail" -ForegroundColor Yellow
        }
        Send-Line "WARDEN-KIT CHECK not-shown $Name"
    } else {
        Write-Host "  WRONG      $Name" -ForegroundColor Red
        if ($Detail) {
            Write-Host "             $Detail" -ForegroundColor Red
        }
        Send-Line "WARDEN-KIT CHECK wrong $Name"
    }
}

function Add-Check([string]$Name, [bool]$Held, [string]$Detail) {
    $outcome = if ($Held) { 'held' } else { 'did not hold' }
    Add-Outcome $Name $outcome $Detail
}

# A check that this run says nothing about, with why. It is neither
# passed nor failed.
function Add-NotShown([string]$Name, [string]$Why) {
    Add-Outcome $Name 'not shown' $Why
}

function Add-Note([string]$Name, [string]$Text) {
    $script:noted[$Name] = $Text
    Write-Host "  noted      ${Name}: $Text" -ForegroundColor Gray
}

function Get-Count([string]$Outcome) {
    return @($script:checks | Where-Object { $_.outcome -eq $Outcome }).Count
}

function Save-Result([bool]$Finished) {
    $result = [ordered]@{
        recorded_at = Get-UtcNow
        run = $script:run
        finished = $Finished
        rehearsal = [bool]$Rehearsal
        checks = $script:checks
        held = Get-Count 'held'
        failed = Get-Count 'did not hold'
        not_shown = Get-Count 'not shown'
        times = $script:times
        noted = $script:noted
        machine = $script:machine
    }
    Write-Through $resultFile ($result | ConvertTo-Json -Depth 6)
}

function Get-MachineFacts {
    $info = [ordered]@{}
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $info.os = $os.Caption.Trim()
        $info.os_version = $os.Version
    } catch { }
    try {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $info.os_display_version = $cv.DisplayVersion
        $info.os_build = "$($cv.CurrentBuild).$($cv.UBR)"
    } catch { }
    try {
        $info.processors = [int]$env:NUMBER_OF_PROCESSORS
    } catch { }
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        $info.administrator_rights = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }
    try {
        $status = Get-MpComputerStatus
        $info.defender_realtime_protection = [bool]$status.RealTimeProtectionEnabled
    } catch { }
    try {
        $info.warden_sha256 = (Get-FileHash -LiteralPath $warden -Algorithm SHA256).Hash.ToLowerInvariant()
        $info.warden_service_sha256 = (Get-FileHash -LiteralPath $serviceProgram -Algorithm SHA256).Hash.ToLowerInvariant()
    } catch { }
    return $info
}

# --- What is on the machine -------------------------------------------------------
# Whether Windows has the service on its list.
function Test-Registered {
    $null = Invoke-Tool "sc.exe query $serviceName"
    return ($LASTEXITCODE -eq 0)
}

# What is there of an installation or of the automated test, by a name for
# each thing. Nothing, if all is as it should be.
function Get-Leftovers {
    $left = @()
    if (Test-Registered) { $left += 'the service on Windows'' list' }
    if (Test-Path -LiteralPath $programs) { $left += $programs }
    if (Test-Path -LiteralPath $state) { $left += $state }
    $null = Invoke-Tool "net user $testUser"
    if ($LASTEXITCODE -eq 0) { $left += "the account $testUser" }
    return ,$left
}

# The same, looked for again for as long as something is there, for so
# many seconds: Windows can keep a service on its list for a moment after
# it was taken off, while something still holds it.
function Wait-Leftovers([int]$Seconds) {
    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    $left = Get-Leftovers
    while (($left.Count -gt 0) -and ($waited.Elapsed.TotalSeconds -lt $Seconds)) {
        Start-Sleep -Seconds 2
        $left = Get-Leftovers
    }
    return ,$left
}

# The note of what this script has made on this machine, a word for each
# thing: 'work' for its folder, 'test' once the automated test was started,
# which installs the service and makes an account, and 'service' once the
# script itself installs the service. -Reset removes what the note names,
# and nothing that it does not name.
function Add-Made([string]$What) {
    $script:madeSomething = $true
    $made = @()
    if (Test-Path -LiteralPath $madeFile) {
        $made = @(Get-Content -LiteralPath $madeFile | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if ($made -notcontains $What) {
        $made += $What
    }
    Write-Through $madeFile (($made -join "`r`n") + "`r`n")
}

# Removes what the note says that this script made, with Warden's own
# uninstall first and Windows' tools after it, there or not. Says whether
# there was a note.
function Remove-WhatWasMade {
    if (-not (Test-Path -LiteralPath $madeFile)) {
        return $false
    }
    $made = @(Get-Content -LiteralPath $madeFile | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (($made -contains 'test') -or ($made -contains 'service')) {
        if (Test-Path -LiteralPath $warden) {
            $null = Invoke-Warden 'service uninstall --remove-state'
        }
        $null = Invoke-Tool "sc.exe stop $serviceName"
        $null = Invoke-Tool "sc.exe delete $serviceName"
        foreach ($folder in @($programs, $state)) {
            if (Test-Path -LiteralPath $folder) {
                Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($made -contains 'test') {
        $null = Invoke-Tool "net user $testUser /delete"
    }
    if ($made -contains 'work') {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    return $true
}

# The service's program as Windows has it: its number and the time at
# which it was started, in UTC. Nothing if it does not run.
function Get-ServiceProcess {
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if (($null -eq $service) -or (-not $service.ProcessId)) {
            return $null
        }
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)"
        return [ordered]@{ id = [int]$service.ProcessId; started = $process.CreationDate.ToUniversalTime() }
    } catch {
        return $null
    }
}

# Waits until Windows says that the service is in this state, RUNNING or
# STOPPED, for a minute at the most. Says whether it came to it.
function Wait-ServiceState([string]$Wanted) {
    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    while ($waited.Elapsed.TotalSeconds -lt 60) {
        $query = Invoke-Tool "sc.exe query $serviceName"
        if ($query -match "STATE\s*:\s*[0-9]+\s+$Wanted") {
            return $true
        }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

# Stops the service through the service manager and starts it again. Says
# whether it runs after that.
function Restart-ThroughTheManager {
    $null = Invoke-Tool "sc.exe stop $serviceName"
    $null = Wait-ServiceState 'STOPPED'
    $null = Invoke-Tool "sc.exe start $serviceName"
    return (Wait-ServiceState 'RUNNING')
}

# --- What Windows wrote down ------------------------------------------------------
# One kind of event of Windows' System log since a time, the oldest first.
# An empty list if there is none, and a text in the place of a list if the
# log could not be read.
function Get-SystemEvents([string]$Provider, [int]$Id, [DateTime]$SinceUtc) {
    try {
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $Provider; Id = $Id; StartTime = $SinceUtc.ToLocalTime() } -ErrorAction Stop | Sort-Object TimeCreated)
        return ,$found
    } catch {
        # That there is no such event is an error to this command, and is
        # known by its name, which reads the same in every language.
        if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound') {
            return ,@()
        }
        if ("$($_.Exception.Message)" -match 'No events were found') {
            return ,@()
        }
        return "$($_.Exception.Message)"
    }
}

# How often Windows has started and shut down since a time, and what kind
# of start each was, as Windows itself wrote it down: a start is event 12
# of Kernel-General, a shutdown event 13, and the kind of a start is event
# 27 of Kernel-Boot, where 0x0 is a start in full, 0x1 one after a
# shutdown that kept the system for a fast start, and 0x2 one out of
# hibernation.
function Get-WindowsRecord([DateTime]$SinceUtc) {
    $record = [ordered]@{ readable = $true; why = ''; starts = @(); shutdowns = @(); kinds = @() }
    $starts = Get-SystemEvents 'Microsoft-Windows-Kernel-General' 12 $SinceUtc
    $shutdowns = Get-SystemEvents 'Microsoft-Windows-Kernel-General' 13 $SinceUtc
    $kinds = Get-SystemEvents 'Microsoft-Windows-Kernel-Boot' 27 $SinceUtc
    foreach ($answer in @($starts, $shutdowns, $kinds)) {
        if ($answer -is [string]) {
            $record.readable = $false
            $record.why = $answer
            return $record
        }
    }
    $record.starts = @($starts | ForEach-Object { $_.TimeCreated.ToUniversalTime() })
    $record.shutdowns = @($shutdowns | ForEach-Object { $_.TimeCreated.ToUniversalTime() })
    $record.kinds = @($kinds | ForEach-Object {
        $kind = ''
        if ("$($_.Message)" -match '0x[0-9A-Fa-f]+') {
            $kind = $Matches[0].ToLowerInvariant()
        } elseif ($_.Properties.Count -gt 0) {
            $kind = '0x{0:x}' -f [int]$_.Properties[0].Value
        }
        [ordered]@{ at = $_.TimeCreated.ToUniversalTime(); kind = $kind }
    })
    return $record
}

# The changes of the computer's clock that Windows wrote down since a
# time, as one line: how many, and the largest. Event 1 of Kernel-General
# has the new time and the old one as its first two values. Written down
# and not judged: Windows sets its clock by a little at every start, and
# every check here goes by that clock.
function Format-ClockChanges([DateTime]$SinceUtc) {
    $changes = Get-SystemEvents 'Microsoft-Windows-Kernel-General' 1 $SinceUtc
    if ($changes -is [string]) {
        return "Windows' System log could not be read: $changes"
    }
    $largest = 0.0
    $at = $null
    $unread = 0
    foreach ($entry in $changes) {
        try {
            $new = [DateTime]$entry.Properties[0].Value
            $old = [DateTime]$entry.Properties[1].Value
            $by = [Math]::Abs(($new - $old).TotalSeconds)
            if (($null -eq $at) -or ($by -gt $largest)) {
                $largest = $by
                $at = $entry.TimeCreated
            }
        } catch {
            $unread += 1
        }
    }
    $said = "Windows wrote down $($changes.Count) changes of its clock"
    if ($null -ne $at) {
        $said += "; the largest by $($largest.ToString('0.0', $invariant)) s, at $(Format-Utc $at)"
    }
    if ($unread -gt 0) {
        $said += "; of $unread the two times could not be read"
    }
    return $said
}

# What Windows wrote down about its shutdowns and starts, as one line.
function Format-Record($Record) {
    if (-not $Record.readable) {
        return "Windows' System log could not be read: $($Record.why)"
    }
    $starts = @($Record.starts | ForEach-Object { Format-Utc $_ }) -join ', '
    $shutdowns = @($Record.shutdowns | ForEach-Object { Format-Utc $_ }) -join ', '
    $kinds = @($Record.kinds | ForEach-Object { "$($_.kind) at $(Format-Utc $_.at)" }) -join ', '
    return "Windows wrote down $($Record.starts.Count) starts [$starts], $($Record.shutdowns.Count) shutdowns [$shutdowns], and of the kinds of start [$kinds]"
}

# What Windows' own System log has since this time about the service, and
# about a shutdown, a start, a sleep and a waking of the computer.
function Save-WindowsEvents([DateTime]$SinceUtc) {
    $file = Join-Path $OutDir 'schedule-kit-windows.txt'
    $lines = @()
    try {
        $providers = @(
            'Service Control Manager',
            'EventLog',
            'User32',
            'Microsoft-Windows-Kernel-General',
            'Microsoft-Windows-Kernel-Power',
            'Microsoft-Windows-Kernel-Boot',
            'Microsoft-Windows-Power-Troubleshooter'
        )
        $entries = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $SinceUtc.ToLocalTime() } -ErrorAction Stop | Sort-Object TimeCreated)
        foreach ($entry in $entries) {
            if ($providers -notcontains $entry.ProviderName) {
                continue
            }
            $message = (([string]$entry.Message) -split "`r?`n")[0]
            if (($entry.ProviderName -eq 'Service Control Manager') -and ($message -notmatch 'Warden')) {
                continue
            }
            $lines += "$(Format-Utc $entry.TimeCreated)  $($entry.ProviderName)  $($entry.Id)  $message"
        }
    } catch {
        $lines += "Windows' System log could not be read: $($_.Exception.Message)"
    }
    Write-Utf8 $file (($lines -join "`n") + "`n")
}

# --- What the service says ----------------------------------------------------------
# The schedules as the service tells an administrator of them, or nothing
# if it did not answer.
function Get-Schedules {
    $said = Invoke-Warden 'service schedules --json'
    if ($LASTEXITCODE -ne 0) {
        return $null
    }
    try {
        return ($said | ConvertFrom-Json)
    } catch {
        return $null
    }
}

# One schedule by its number, or nothing.
function Get-Schedule([int]$Id) {
    $told = Get-Schedules
    if ($null -eq $told) {
        return $null
    }
    return (@($told.schedules) | Where-Object { $_.id -eq $Id } | Select-Object -First 1)
}

# The last scan that the service started for this schedule, as it tells
# of it, or nothing: when it started, when it ended if it has, whether a
# scan of the schedule runs, how it ended, and up to which moment the
# schedule counts as served.
function Get-LastScan([int]$Id) {
    $one = Get-Schedule $Id
    if (($null -eq $one) -or ($null -eq $one.runs) -or ($null -eq $one.runs.last)) {
        return $null
    }
    $ended = $null
    if ($one.runs.last.ended) {
        $ended = ConvertTo-Utc $one.runs.last.ended
    }
    return [ordered]@{
        started = ConvertTo-Utc $one.runs.last.started
        ended = $ended
        running = [bool]$one.runs.running
        how = [string]$one.runs.last.how
        served = [string]$one.runs.served
    }
}

# The scans in the service's history that this schedule started, the
# oldest first.
function Get-ScansOf([int]$Id) {
    $said = Invoke-Warden 'service history --limit 0 --json'
    if ($LASTEXITCODE -ne 0) {
        return ,@()
    }
    try {
        $told = $said | ConvertFrom-Json
    } catch {
        return ,@()
    }
    $scans = @(@($told.scans) | Where-Object { ($null -ne $_.start) -and ($_.start.schedule -eq $Id) })
    return ,$scans
}

# How many files the newest scan of this schedule in the history had read
# when it ended, or -1 if the history does not say.
function Get-FilesOfTheNewest([int]$Id) {
    $scans = Get-ScansOf $Id
    if ($scans.Count -eq 0) {
        return -1
    }
    $end = $scans[$scans.Count - 1].end
    if ($null -eq $end) {
        return -1
    }
    return [int64]$end.files
}

# Sets a schedule for every day at this minute's time of day, for one
# folder. Returns the number that it got, or 0 with what was said.
function Add-Schedule([DateTime]$Minute, [string]$Folder, [string]$Name) {
    $at = Format-TimeOfDay $Minute
    $said = Invoke-Warden "service schedules add daily $at `"$Folder`" --json"
    $code = $LASTEXITCODE
    Write-Utf8 (Join-Path $OutDir "schedule-kit-schedules-$Name.txt") ($said + "`n")
    if ($code -ne 0) {
        return [ordered]@{ id = 0; said = "exit code ${code}: $said" }
    }
    try {
        $told = $said | ConvertFrom-Json
        return [ordered]@{ id = [int]$told.added; said = '' }
    } catch {
        return [ordered]@{ id = 0; said = "not JSON: $said" }
    }
}

# What `warden service schedules` says at this point, to the results.
function Save-Schedules([string]$Name) {
    $said = Invoke-Warden 'service schedules'
    Write-Utf8 (Join-Path $OutDir "schedule-kit-schedules-$Name.txt") ($said + "`n")
    return $said
}

# The lines of the service's log, the oldest first. The log before the
# current one comes first, if there is one.
function Get-LogLines {
    $lines = @()
    foreach ($file in @("$log.1", $log)) {
        if (Test-Path -LiteralPath $file) {
            $lines += @(Get-Content -LiteralPath $file -Encoding UTF8)
        }
    }
    return ,$lines
}

# What the service and Windows have written down, into the results: the
# service's log, its history, and Windows' own events since the session
# began. Each for itself, so that one that cannot be had does not cost
# the others. The end of a session calls this, and so does a run that
# failed, when the service may not answer: where it does not, the files
# of its state are copied as they lie, the small ones, for what the
# service would have said.
function Save-Evidence {
    # This can be called twice in one run: at the end of a session, and
    # again if something fails after that, when the service is gone and
    # its log with it. What was kept the first time is not written over
    # with nothing: the log is written if it has lines or none was kept,
    # and the history if the service answered or none was kept.
    try {
        $kept = Join-Path $OutDir 'schedule-kit-service.log'
        $lines = Get-LogLines
        if (($lines.Count -gt 0) -or (-not (Test-Path -LiteralPath $kept))) {
            Write-Utf8 $kept (($lines -join "`n") + "`n")
        }
    } catch {
        Write-Host "The service's log could not be kept: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    $answered = $false
    try {
        $kept = Join-Path $OutDir 'schedule-kit-history.txt'
        $said = Invoke-Warden 'service history --limit 0'
        $answered = ($LASTEXITCODE -eq 0)
        if ($answered -or (-not (Test-Path -LiteralPath $kept))) {
            Write-Utf8 $kept ($said + "`n")
        }
    } catch {
        Write-Host "The service's history could not be kept: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    if (-not $answered) {
        foreach ($name in @('schedules.json', 'served.json', 'settings.json', 'scans-administrators.jsonl', 'scans-users.jsonl', 'changes.jsonl')) {
            try {
                $file = Join-Path $state $name
                if ((Test-Path -LiteralPath $file -PathType Leaf) -and ((Get-Item -LiteralPath $file).Length -le 1048576)) {
                    Copy-Item -LiteralPath $file -Destination (Join-Path $OutDir "schedule-kit-state-$name") -Force
                }
            } catch {
                Write-Host "$name of the service's state could not be kept: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
    }
    try {
        $since = ConvertTo-Utc $script:times.session_started
        if ($null -eq $since) {
            $since = [DateTime]::UtcNow.AddDays(-1)
        }
        Save-WindowsEvents $since
    } catch {
        Write-Host "Windows' events could not be kept: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# The schedules are daily: a day after the first one's minute the service
# scans for a new minute, which no check here expects. Whether so many
# seconds from now are still before that minute.
function Test-BeforeTheNextDay([string]$FirstMoment, [int]$Seconds) {
    $next = (ConvertFrom-Moment $FirstMoment).AddDays(1).ToUniversalTime()
    return ([DateTime]::UtcNow.AddSeconds($Seconds) -lt $next)
}

# The time at the head of a line of the log, in UTC, or nothing.
function Get-LineTime([string]$Line) {
    if ($Line -match '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) ') {
        return (ConvertTo-Utc $Matches[1])
    }
    return $null
}

# Waits until the service says of this schedule's last scan what the
# block asks for, and returns that scan; nothing when the time by the
# clock is over. The look while waiting is only for knowing when to go
# on: what is judged afterwards are the times that the service wrote.
function Wait-LastScan([int]$Id, [DateTime]$UntilUtc, [scriptblock]$Is) {
    while ($true) {
        $seen = Get-LastScan $Id
        if (($null -ne $seen) -and (& $Is $seen)) {
            return $seen
        }
        if ([DateTime]::UtcNow -ge $UntilUtc) {
            return $null
        }
        Start-Sleep -Seconds 2
    }
}

# --- Run 1 -------------------------------------------------------------------------
function Invoke-FirstRun {
    $script:run = 1
    # Before anything is made: a machine that has something of Warden's
    # service, or this script's folder, is not one for this script, and
    # nothing of it is touched.
    $there = Get-Leftovers
    if (Test-Path -LiteralPath $work) {
        $there += $work
    }
    if ($there.Count -gt 0) {
        throw "this machine has $($there -join ', ') already, and this script touches nothing of it. If an earlier run of this script made it, -Reset removes what that run noted as its own."
    }
    if (-not (Test-Path -LiteralPath $LongFolder -PathType Container)) {
        throw "$LongFolder is no folder."
    }
    # The minutes of the two schedules are some twenty minutes from now
    # at the most: the automated test first, which takes a few minutes,
    # and nine minutes from when they are set. Beside a machine they are
    # to fall on one day, by one clock, for whoever reads the times and
    # starts the machine again. A rehearsal starts at any hour: nobody
    # reads a clock there, and the checks go by whole moments, each with
    # its day.
    $now = Get-Date
    $nearMidnight = ($now.Hour -eq 23) -or (($now.Hour -eq 0) -and ($now.Minute -lt 15))
    if ($nearMidnight -and (-not $Rehearsal)) {
        throw 'it is between 23:00 and 00:15 by this machine''s clock: the minutes of the two schedules could fall on two days. Start the script later.'
    }
    $zone = [System.TimeZoneInfo]::Local
    if ($zone.GetUtcOffset($now) -ne $zone.GetUtcOffset($now.AddHours(3))) {
        throw 'the clock of this machine''s time zone changes within the next three hours. Start the script after that.'
    }
    if ($Sleep) {
        Write-Host "-Sleep $Sleep is for the second run of this script, after the shutdown. This run does not keep it: give it again then. A rehearsal tries no sleep." -ForegroundColor Yellow
    }

    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Add-Made 'work'
    $script:times.session_started = Get-UtcNow
    $script:times.first_run_clock = Get-ClockLine
    # What the second run will go by, read once here, where nothing
    # depends on it: that Windows' log can be read, and what it has of
    # the starts before this run. Written down and not judged.
    $sofar = Get-WindowsRecord ([DateTime]::UtcNow.AddDays(-30))
    Add-Note 'what Windows wrote down in the thirty days before this run' (Format-Record $sofar)
    Add-Note 'the changes of its clock that Windows wrote down in those thirty days' (Format-ClockChanges ([DateTime]::UtcNow.AddDays(-30)))

    if (Test-Path -LiteralPath $tests) {
        Write-Host ''
        Write-Host 'The automated test of the scans on a schedule' -ForegroundColor Cyan
        $testOutput = Join-Path $OutDir 'schedule-kit-tests.txt'
        Add-Made 'test'
        # Only for the test program, and only here: the variables that say
        # this machine may be changed and that the test may wait for the
        # computer's clock, and where the two programs are.
        $env:WARDEN_SERVICE_INSTALL_TESTS = 'this-machine-may-be-changed'
        $env:WARDEN_SECOND_USER_TESTS = 'this-machine-may-be-changed'
        $env:WARDEN_SCHEDULE_TESTS = 'wait-for-the-clock'
        $env:WARDEN_KIT_PROGRAMS = $kit
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $said = Invoke-Tool "`"$tests`" --nocapture --test-threads=1"
            $code = $LASTEXITCODE
        } finally {
            Remove-Item Env:WARDEN_SERVICE_INSTALL_TESTS -ErrorAction SilentlyContinue
            Remove-Item Env:WARDEN_SECOND_USER_TESTS -ErrorAction SilentlyContinue
            Remove-Item Env:WARDEN_SCHEDULE_TESTS -ErrorAction SilentlyContinue
            Remove-Item Env:WARDEN_KIT_PROGRAMS -ErrorAction SilentlyContinue
        }
        Write-Utf8 $testOutput ($said + "`n")
        $seconds = [int]$watch.Elapsed.TotalSeconds
        Add-Note 'the automated test took' "$seconds s"
        $ran = ($said -match 'STEP 5 the scan of everything runs as scan')
        Add-Check 'the automated test of the scans on a schedule ran here, and passed' (($code -eq 0) -and $ran) "exit code $code; see schedule-kit-tests.txt"
        $withUser = ($said -match 'STEP 5 the second user is S-1-5-21-')
        Add-Check 'it had a second user of the computer' $withUser ''
        # The test passes on a Windows that has no package of the Store
        # for it, and says that it did not try: that is nothing shown.
        $name = 'it had a package of the Store scanned, and the service said what its check of who signed a file made of it'
        $signatures = (@(($said -split "`n") | Where-Object { $_ -match 'STEP 5 RESULT the check of who signed a file' } | Select-Object -First 1) -join '').Trim()
        if ($said -match 'STEP 5 RESULT a file of a package: NOT TRIED') {
            Add-NotShown $name 'this Windows has no package of the Store that the test could take'
        } else {
            Add-Check $name ([bool]$signatures) ''
            Add-Note 'what the automated test printed about the signatures in the scan of a package' $signatures
        }
        $left = Wait-Leftovers 30
        Add-Check 'it left nothing behind: no service, no folder, no account' ($left.Count -eq 0) ($left -join ', ')
        if ($left.Count -gt 0) {
            throw 'the automated test left something behind, and the rest of the run would trip over it.'
        }
    }

    Write-Host ''
    Write-Host 'Installing the service' -ForegroundColor Cyan
    # Two harmless files, and a signature database that names one of them.
    New-Item -ItemType Directory -Force -Path $small | Out-Null
    Write-Utf8 $foundFile 'harmless bytes that the kit''s database calls a threat'
    Write-Utf8 $cleanFile 'harmless bytes that nothing names'
    $hashes = Join-Path $work 'hashes.txt'
    $hash = (Get-FileHash -LiteralPath $foundFile -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Utf8 $hashes ($hash + "`n")
    $said = Invoke-Warden "sigdb build --hashes `"$hashes`" --name Test.WardenKit --out `"$sigdb`""
    if ($LASTEXITCODE -ne 0) {
        throw "the signature database could not be made: $said"
    }

    Add-Made 'service'
    # Tried again for half a minute: where the automated test has just
    # taken the service off, Windows can still have it marked for that.
    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    $tries = 0
    do {
        if ($tries -gt 0) {
            Start-Sleep -Seconds 5
        }
        $tries += 1
        $said = Invoke-Warden "service install --sigdb `"$sigdb`""
        $code = $LASTEXITCODE
    } while (($code -ne 0) -and ($waited.Elapsed.TotalSeconds -lt 30))
    Write-Utf8 (Join-Path $OutDir 'schedule-kit-install.txt') ($said + "`n")
    $query = Invoke-Tool "sc.exe query $serviceName"
    Add-Check 'warden service install installs the service and it runs' (($code -eq 0) -and ($query -match 'STATE\s*:\s*4\s+RUNNING')) "at try ${tries}: $said"
    if ($code -ne 0) {
        throw 'the service could not be installed.'
    }

    $said = Invoke-Tool 'powercfg /a'
    Write-Utf8 (Join-Path $OutDir 'schedule-kit-powercfg.txt') ($said + "`n")

    Write-Host ''
    Write-Host 'Setting two schedules' -ForegroundColor Cyan
    # Number 1 at a minute by which the service has long stopped waiting
    # after its start, and number 2 late enough after it that the computer
    # is off by then, or the service stopped.
    $first = Get-MinuteAhead 5
    $second = $first.AddMinutes(4)
    $back = $second.AddMinutes(1)
    $firstMoment = Format-Moment $first
    $secondMoment = Format-Moment $second
    $one = Add-Schedule $first $LongFolder 'set-the-first'
    $two = Add-Schedule $second $small 'set-the-second'
    $held = ($one.id -gt 0) -and ($two.id -gt 0) -and ($one.id -ne $two.id)
    $detail = ("$($one.said) $($two.said)").Trim()
    Add-Check 'two schedules are set, and each has a number' $held $detail
    if (-not $held) {
        throw 'the schedules could not be set.'
    }
    $script:times.first_schedule = $one.id
    $script:times.second_schedule = $two.id
    $script:times.first_moment = $firstMoment
    $script:times.second_moment = $secondMoment
    $script:times.long_folder = $LongFolder

    $firstAt = Format-TimeOfDay $first
    $secondAt = Format-TimeOfDay $second
    $said = Save-Schedules 'as-set'
    $held = ($said -match [regex]::Escape($firstAt)) -and ($said -match [regex]::Escape($secondAt)) -and ($said -match [regex]::Escape($small))
    Add-Check 'an administrator is shown both, with their times and their folders' $held $said
    $asked = Invoke-WithoutRights "`"$installed`" service schedules" 'schedules-without-rights'
    $held = $asked.ran -and ($asked.code -eq 0) -and ($asked.said -match [regex]::Escape($firstAt)) -and ($asked.said -match [regex]::Escape($secondAt)) -and ($asked.said -notmatch [regex]::Escape($small)) -and ($asked.said -notmatch [regex]::Escape($LongFolder))
    Add-Check 'a program without administrator rights is shown both with their times, and neither folder' $held "exit code $($asked.code): $($asked.said)"

    Save-Result $false
    Send-Results

    Write-Host ''
    Write-Host "Waiting for the scan of number $($one.id), which is set for $firstAt" -ForegroundColor Cyan
    if (-not $Rehearsal) {
        Write-Host 'When that scan runs, this script shuts Windows down.' -ForegroundColor Yellow
        Write-Host "Start the machine again at $(Format-TimeOfDay $back) by its own clock, or later, and run this script again." -ForegroundColor Yellow
    }
    $firstUtc = $first.ToUniversalTime()
    $name = 'the scan of the first schedule started within 90 seconds of its minute'
    $begun = Wait-LastScan $one.id $firstUtc.AddSeconds(90) { param($scan) $scan.running }
    if ($null -eq $begun) {
        Add-Check $name $false "set for $firstMoment, and no scan of it runs at $(Get-UtcNow)"
        Save-Result $false
        throw 'the scan of the first schedule did not run, so there is nothing to shut down under.'
    }
    $after = [int]($begun.started - $firstUtc).TotalSeconds
    $script:times.first_scan_started = Format-Utc $begun.started
    Add-Check $name (($after -ge -1) -and ($after -le 90)) "set for $firstMoment, which is $(Format-Utc $firstUtc), and the service says that the scan started $(Format-Utc $begun.started)"
    $null = Save-Schedules 'while-the-first-scan-runs'

    # The last look before the computer is told to shut down, and nothing
    # between the two but the writing of what has to be on the disk.
    $still = Get-LastScan $one.id
    $runs = ($null -ne $still) -and $still.running
    $what = if ($Rehearsal) { 'the service was stopped' } else { 'Windows was told to shut down' }
    Add-Check "the scan of the first schedule was running when $what" $runs ''
    $script:times.shutdown_asked = Get-UtcNow
    $script:times.first_run_ended = Get-UtcNow
    Write-Through $timesFile ($script:times | ConvertTo-Json -Depth 4)
    Write-Through $stageFile '2'
    Save-Result $false
    if (-not $runs) {
        throw 'the scan of the first schedule had ended before the shutdown: nothing is wrong with the service then, and nothing is shown. A folder that takes a scan longer is needed (-LongFolder).'
    }

    if ($Rehearsal) {
        Write-Host ''
        Write-Host 'Rehearsal: the service is stopped through the service manager, in the place of a shutdown' -ForegroundColor Cyan
        $said = Invoke-Tool "sc.exe stop $serviceName"
        $stopped = Wait-ServiceState 'STOPPED'
        Add-Check 'rehearsal: the service manager stops the service under the scan' $stopped $said
        # Until the minute of number 2 has passed, and a little longer.
        $until = $second.AddSeconds(20)
        while ((Get-Date) -lt $until) {
            Start-Sleep -Seconds 1
        }
        if ($RehearseServiceGone) {
            Write-Host 'Rehearsal: the service is left stopped, as if it had not come back' -ForegroundColor Cyan
            return
        }
        $said = Invoke-Tool "sc.exe start $serviceName"
        $again = Wait-ServiceState 'RUNNING'
        Add-Check 'rehearsal: the service manager starts the service again' $again $said
        if (-not $again) {
            throw 'the service did not start again.'
        }
        return
    }

    Send-File $resultFile
    Write-Host ''
    Write-Host "Windows shuts down now. Start the machine again at $(Format-TimeOfDay $back) or later, and run this script again." -ForegroundColor Yellow
    $said = Invoke-Tool 'shutdown.exe /s /f /t 0'
    if ($LASTEXITCODE -ne 0) {
        throw "Windows did not take the shutdown: $said"
    }
    Send-Line "WARDEN-KIT DONE $(Get-UtcNow) run=1 checks=$($script:checks.Count) failed=$(Get-Count 'did not hold') not_shown=$(Get-Count 'not shown')"
    Close-Serial
    exit 0
}

# --- Run 2 -------------------------------------------------------------------------
# Says of every check that needs the shutdown and the one start that it was
# not shown, with why.
function Add-AllNotShown([string]$Why) {
    $script:shown = $false
    foreach ($name in $afterTheShutdown) {
        Add-NotShown $name $Why
    }
}

# The second half of what only a shutdown can show: the scan of the first
# schedule once more, and the one scan of the second.
function Invoke-TheTwoScans([int]$FirstId, [int]$SecondId, [string]$FirstMoment, [string]$SecondMoment, [DateTime]$ServiceStarted) {
    Write-Host ''
    Write-Host 'Waiting for the two scans: the first schedule''s once more, and the second schedule''s' -ForegroundColor Cyan
    # The scan once more is one that started after the service did. It is
    # due when the service's three minutes are over, at one of its looks,
    # which come a minute apart: ten minutes after the service's start
    # none can be still to come.
    $again = Wait-LastScan $FirstId $ServiceStarted.AddMinutes(10) { param($scan) $scan.started -ge $ServiceStarted }
    $lines = Get-LogLines
    $onceMore = @($lines | Where-Object { $_.Contains(": started by schedule $FirstId for $FirstMoment once more (") })
    $why = 'not said'
    if ($onceMore.Count -gt 0) {
        if ($onceMore[0].Contains($saidStopped)) { $why = 'stopped with the service' }
        if ($onceMore[0].Contains($saidNoEnd)) { $why = 'no end' }
    }
    Add-Note 'what became of the scan that the computer was shut down under' $why
    $held = ($null -ne $again) -and ($onceMore.Count -eq 1) -and ($why -ne 'not said')
    Add-Check $nameOnceMore $held ($onceMore -join ' | ')
    if ($null -eq $again) {
        Add-NotShown $nameQuiet 'no scan of the first schedule started after the service did'
        Add-NotShown $nameToItsEnd 'no scan of the first schedule started after the service did'
    } else {
        $script:times.once_more_started = Format-Utc $again.started
        $after = [int]($again.started - $ServiceStarted).TotalSeconds
        Add-Check $nameQuiet ($after -ge $quietAtLeast) "the service's program started $(Format-Utc $ServiceStarted), and the scan $after s after it, $(Format-Utc $again.started)"

        # To its end, for as long as the limit gives it from its start.
        $limit = $again.started.AddSeconds($ScanLimitSeconds)
        $ended = Wait-LastScan $FirstId $limit { param($scan) ($scan.started -ge $ServiceStarted) -and ($null -ne $scan.ended) }
        if ($null -ne $ended) {
            $files = Get-FilesOfTheNewest $FirstId
            $seconds = [int]($ended.ended - $ended.started).TotalSeconds
            $script:times.once_more_ended = Format-Utc $ended.ended
            Add-Note 'the scan once more' "$files files in $seconds s"
            Add-Check $nameToItsEnd (($ended.how -eq 'finished') -and ($files -gt 1000)) "$($ended.how), $files files, $seconds s"
        } else {
            # Over the limit. Nothing on the command line stops a scan
            # that nobody asked for, so the service is stopped and started
            # through the service manager, which stops its scans. The scan
            # was the second for its minute, and no third is run.
            Write-Host "The scan has run for longer than $ScanLimitSeconds s: the script stops the service and starts it again" -ForegroundColor Yellow
            $runs = Restart-ThroughTheManager
            if (-not $runs) {
                throw 'the service did not start again after the script had stopped it.'
            }
            $files = Get-FilesOfTheNewest $FirstId
            Add-Note 'the scan once more' "stopped by this script when $ScanLimitSeconds s were over, with $files files read"
            Add-NotShown $nameToItsEnd "it had not ended $ScanLimitSeconds s after its start, and this script stopped it with the service, with $files files read"
            $stopped = Get-LastScan $FirstId
            if (($null -ne $stopped) -and ($null -ne $stopped.ended)) {
                $script:times.once_more_ended = Format-Utc $stopped.ended
            }
        }
    }

    # The second schedule's scan follows: at once where the other ran to
    # its end, and after the service's three minutes where this script
    # has just started the service anew.
    $other = Wait-LastScan $SecondId ([DateTime]::UtcNow.AddMinutes(8)) { param($scan) $null -ne $scan.ended }
    $null = Save-Schedules 'after-the-two-scans'
    $lines = Get-LogLines
    $begun = @($lines | Where-Object { $_.Contains(": started by schedule $SecondId for $SecondMoment,") })
    $ofSecond = Get-ScansOf $SecondId
    if ($null -eq $other) {
        Add-Check $nameSecond $false "no scan of the second schedule has ended; $($ofSecond.Count) in the history"
    } else {
        $script:times.second_schedule_started = Format-Utc $other.started
        $end = $null
        if ($ofSecond.Count -gt 0) {
            $end = $ofSecond[$ofSecond.Count - 1].end
        }
        $before = Get-LastScan $FirstId
        $afterTheOther = ($null -ne $before) -and ($null -ne $before.ended) -and ($other.started -ge $before.ended)
        $held = ($ofSecond.Count -eq 1) -and ($begun.Count -eq 1) -and ($other.how -eq 'finished') -and ($null -ne $end) -and ($end.files -eq 2) -and ($end.detected -eq 1) -and $afterTheOther
        Add-Check $nameSecond $held "$($ofSecond.Count) scans in the history; the log: $($begun -join ' | '); $($other.how), started $(Format-Utc $other.started)"
    }

    # Two looks at the clock later: no third scan for the first schedule's
    # minute, and no second for the other's.
    Write-Host 'Two more minutes, in which no further scan is to start' -ForegroundColor Cyan
    Start-Sleep -Seconds 130
    $ofFirst = Get-ScansOf $FirstId
    $ofSecond = Get-ScansOf $SecondId
    $one = Get-LastScan $FirstId
    $two = Get-LastScan $SecondId
    $servedOne = if ($null -ne $one) { $one.served } else { '' }
    $servedTwo = if ($null -ne $two) { $two.served } else { '' }
    $runsNow = (($null -ne $one) -and $one.running) -or (($null -ne $two) -and $two.running)
    $held = ($ofFirst.Count -eq 2) -and ($ofSecond.Count -eq 1) -and ($servedOne -eq $FirstMoment) -and ($servedTwo -eq $SecondMoment) -and (-not $runsNow)
    Add-Check $nameNoThird $held "$($ofFirst.Count) and $($ofSecond.Count) scans in the history; served up to $servedOne and $servedTwo"
    $null = Save-Schedules 'two-minutes-later'
}

# A third schedule, three minutes ahead, for the small folder. Returns its
# number and its minute, or nothing if it could not be set.
function Add-ThirdSchedule {
    $third = Get-MinuteAhead 3
    $three = Add-Schedule $third $small 'set-the-third'
    Add-Check 'a third schedule is set, three minutes ahead' ($three.id -gt 0) $three.said
    if ($three.id -le 0) {
        return $null
    }
    $script:times.third_schedule = $three.id
    $script:times.third_moment = Format-Moment $third
    return [ordered]@{ id = $three.id; minute = $third }
}

# What the third schedule has after the machine has come back: its one
# scan, no earlier than three minutes after the coming back.
function Test-ThirdSchedule([int]$Id, [DateTime]$BackUtc, [string]$Word) {
    Write-Host "Waiting for the scan of number $Id" -ForegroundColor Cyan
    $last = Wait-LastScan $Id $BackUtc.AddMinutes(10) { param($scan) $null -ne $scan.ended }
    $slug = $Word -replace ' ', '-'
    $null = Save-Schedules "after-the-$slug"
    $name = "after the $Word the third schedule has its one scan, to its end: 2 files, 1 detected"
    if ($null -eq $last) {
        Add-Check $name $false "no scan of it had ended ten minutes after the $Word"
        return
    }
    $scans = Get-ScansOf $Id
    $end = $null
    if ($scans.Count -gt 0) {
        $end = $scans[$scans.Count - 1].end
    }
    $held = ($scans.Count -eq 1) -and ($last.how -eq 'finished') -and ($null -ne $end) -and ($end.files -eq 2) -and ($end.detected -eq 1)
    Add-Check $name $held "$($scans.Count) scans in the history; the last one: $($last.how), started $(Format-Utc $last.started)"
    $after = [int]($last.started - $BackUtc).TotalSeconds
    Add-Check "that scan started no earlier than three minutes after the $Word" ($after -ge $quietAtLeast) "back at $(Format-Utc $BackUtc), and the scan started $after s after that, $(Format-Utc $last.started)"
}

# What only a sleep can show: a schedule whose minute passes while the
# computer sleeps. The script sleeps with the machine, and goes on.
function Invoke-Sleep {
    Write-Host ''
    Write-Host "A third schedule, and a sleep: $Sleep" -ForegroundColor Cyan
    $three = Add-ThirdSchedule
    if ($null -eq $three) {
        return
    }
    $wake = $three.minute.AddMinutes(2)
    $before = Get-ServiceProcess
    Save-Result $false
    Send-Results

    Write-Host "Windows is asked to sleep now. Wake the machine at $(Format-TimeOfDay $wake) by its own clock, or later." -ForegroundColor Yellow
    Start-Sleep -Seconds 3
    Add-Type -AssemblyName System.Windows.Forms
    $how = if ($Sleep -eq 'hibernate') { [System.Windows.Forms.PowerState]::Hibernate } else { [System.Windows.Forms.PowerState]::Suspend }
    $asked = [DateTime]::UtcNow
    $script:times.sleep_asked = Format-Utc $asked
    $took = [System.Windows.Forms.Application]::SetSuspendState($how, $false, $false)
    # The sleep is a gap in the time of day as this script reads it:
    # between the asking and the answer, or between two looks a second
    # apart after it. The gap is looked for before the two minutes are,
    # which a sleep is longer than. Without a gap in two minutes, the
    # machine has not slept.
    $tick = $asked
    $woke = $null
    $giveUp = $asked.AddSeconds(120)
    while ($true) {
        $now = [DateTime]::UtcNow
        if (($now - $tick).TotalSeconds -gt 30) {
            $woke = $now
            break
        }
        if ($now -gt $giveUp) {
            break
        }
        $tick = $now
        Start-Sleep -Seconds 1
    }
    $name = 'the machine slept past the minute of the third schedule'
    if ($null -eq $woke) {
        Add-NotShown $name "Windows was asked to $Sleep and answered $took, and this script's clock shows no sleep in the two minutes after that"
        return
    }
    $script:times.woke = Format-Utc $woke
    $slept = [int]($woke - $asked).TotalSeconds
    # First of all, what the service says to a caller right after the waking.
    $said = Invoke-Warden 'service status'
    Write-Utf8 (Join-Path $OutDir 'schedule-kit-status-after-the-waking.txt') ($said + "`n")
    if ($woke.ToLocalTime() -le $three.minute) {
        Add-NotShown $name "the machine was awake again at $(Format-Utc $woke), before the minute of the schedule, $(Format-Moment $three.minute)"
        return
    }
    Add-Check $name $true "asked at $(Format-Utc $asked), awake again at $(Format-Utc $woke), which is $slept s later; the schedule is set for $(Format-Moment $three.minute)"
    $after = Get-ServiceProcess
    $same = ($null -ne $before) -and ($null -ne $after) -and ($before.id -eq $after.id) -and ($before.started -eq $after.started)
    Add-Check 'the service''s program is the one from before the sleep' $same ''
    Test-ThirdSchedule $three.id $woke 'waking'
}

# The shutdown that the start menu of an ordinary Windows makes where
# hibernation is on: the users are logged off, and the system with its
# services is written to the disk and comes back at the next start. This
# script ends with the logging off, so a third run looks at what came of
# it. Comes back only where the shutdown was not to be had.
function Invoke-FastStart {
    Write-Host ''
    Write-Host 'A third schedule, and a shutdown that keeps the system for a fast start' -ForegroundColor Cyan
    $three = Add-ThirdSchedule
    if ($null -eq $three) {
        return
    }
    $back = $three.minute.AddMinutes(2)
    $before = Get-ServiceProcess
    if ($null -ne $before) {
        $script:times.service_before_the_fast_start = "$($before.id) $(Format-Utc $before.started)"
    }
    $script:times.fast_start_asked = Get-UtcNow
    Write-Through $timesFile ($script:times | ConvertTo-Json -Depth 4)
    Write-Through $stageFile '3'
    Save-Result $false
    Send-Results
    Write-Host "Windows shuts down now, for a fast start. Start the machine again at $(Format-TimeOfDay $back) or later, and run this script again." -ForegroundColor Yellow
    $said = Invoke-Tool 'shutdown.exe /s /hybrid /f /t 0'
    if ($LASTEXITCODE -ne 0) {
        Write-Through $stageFile '2'
        Add-NotShown 'the start was a fast one: Windows says so, and the minute of the third schedule passed while the machine was off' "Windows did not take a shutdown of that kind: $said"
        return
    }
    Send-Line "WARDEN-KIT DONE $(Get-UtcNow) run=2 checks=$($script:checks.Count) failed=$(Get-Count 'did not hold') not_shown=$(Get-Count 'not shown')"
    Close-Serial
    exit 0
}

# The end of every session: what the service and Windows have written
# down, the service taken off, and a look at what is left.
function Invoke-End {
    Write-Host ''
    Write-Host 'Taking the service off' -ForegroundColor Cyan
    Save-Evidence
    $said = Invoke-Warden 'service uninstall --remove-state'
    $code = $LASTEXITCODE
    Write-Utf8 (Join-Path $OutDir 'schedule-kit-uninstall.txt') ($said + "`n")
    Add-Check 'warden service uninstall takes the service off' ($code -eq 0) $said
    $left = Wait-Leftovers 30
    Add-Check 'nothing of it is left: no service, no folder, no account' ($left.Count -eq 0) ($left -join ', ')

    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Save-Result $true
}

# Reads what the runs before this one wrote down, and stops where the
# machine's clock is behind them: every check here goes by a time.
function Read-Times {
    $kept = Get-Content -LiteralPath $timesFile -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($name in @($kept.PSObject.Properties | ForEach-Object { $_.Name })) {
        $script:times[$name] = $kept.$name
    }
    $ended = ConvertTo-Utc $kept.first_run_ended
    if ([DateTime]::UtcNow -lt $ended) {
        throw "this machine's clock shows $(Get-UtcNow), which is before the end of the first run, $(Format-Utc $ended). The clock is wrong, and no check that goes by a time would say anything. Nothing was changed."
    }
    return $kept
}

function Invoke-SecondRun {
    $script:run = 2
    Write-Host ''
    Write-Host 'After the shutdown' -ForegroundColor Cyan
    $kept = Read-Times
    $script:times.second_run_clock = Get-ClockLine
    $scriptStarted = (Get-Process -Id $PID).StartTime.ToUniversalTime()
    # First of all, before anything can have started it.
    $query = Invoke-Tool "sc.exe query $serviceName"
    Add-Check 'the service runs when the script comes back' ($query -match 'STATE\s*:\s*4\s+RUNNING') $query

    $firstId = [int]$kept.first_schedule
    $secondId = [int]$kept.second_schedule
    $firstMoment = [string]$kept.first_moment
    $secondMoment = [string]$kept.second_moment
    $secondUtc = (ConvertFrom-Moment $secondMoment).ToUniversalTime()
    $asked = ConvertTo-Utc $kept.shutdown_asked
    $process = Get-ServiceProcess
    $started = $null
    if ($null -ne $process) {
        $started = $process.started
        $script:times.service_started = Format-Utc $started
    }

    # How often Windows has started since the first run, when it shut
    # down, and what kind of start it was, by Windows' own log.
    $record = Get-WindowsRecord $asked
    $said = Format-Record $record
    Add-Note 'what Windows wrote down since the first run' $said
    Add-Note 'the changes of its clock that Windows wrote down since the first run' (Format-ClockChanges $asked)
    $starts = if ($record.readable) { $record.starts.Count } else { -1 }
    if ($Rehearsal -and ($RehearseStarts -ge 0)) {
        $starts = $RehearseStarts
        Add-Note 'rehearsal' "Windows is taken to have started $starts times since the first run"
    }
    $script:times.windows_starts = $starts

    if ($null -eq $started) {
        throw 'the service does not run, and nothing of the rest can be shown.'
    }
    if ($starts -lt 0) {
        Add-AllNotShown "how often Windows has started since the first run is not known. $said"
        return
    }
    if ($starts -gt 1) {
        # In a start that did not come through, the service may have run,
        # waited its three minutes and run the scan once more, and the
        # next start then found a second scan without an end. What the
        # service did then is right, and is not what these checks ask.
        Add-AllNotShown "Windows has started $starts times since the first run, where these checks need one start: in a start before the last, the service may have run and used up the one scan more. $said"
        return
    }
    if (($starts -eq 0) -and (-not $Rehearsal)) {
        throw "Windows has not started since the first run: the shutdown that this script asked for did not happen. $said"
    }
    # The schedules are daily. A run that could reach the first one's
    # minute of the next day, with the longest that the scan once more may
    # take and half an hour for the waiting besides, would find scans for
    # a new minute, which the service is right to run and these checks do
    # not expect.
    $needs = $ScanLimitSeconds + 1800
    if (-not (Test-BeforeTheNextDay $firstMoment $needs)) {
        Add-AllNotShown "the first schedule is daily and was set for $firstMoment, and it is $(Get-UtcNow) now: within $needs s, which is the limit for the scan once more and half an hour, its minute comes round again or has done so, and the service scans for the new minute. These checks say nothing then"
        return
    }

    $detail = "the shutdown was asked for at $(Format-Utc $asked); the second schedule is set for $secondMoment, which is $(Format-Utc $secondUtc); $said; the service's program started $(Format-Utc $started); this run of the script $(Format-Utc $scriptStarted)"
    if ($starts -eq 0) {
        # A rehearsal: no shutdown, no start. What only a shutdown can
        # make true does not hold.
        Add-Check $nameOff $false $detail
        Add-Check $nameByWindows $false $detail
    } else {
        $boot = $record.starts[0]
        $script:times.windows_started = Format-Utc $boot
        $kind = ''
        if ($record.kinds.Count -gt 0) {
            $kind = $record.kinds[$record.kinds.Count - 1].kind
        }
        $script:times.kind_of_start = $kind
        if ($kind -ne '0x0') {
            # Not a start in full: the system came back from the disk,
            # with the service as it was, and the service was told of no
            # shutdown. Or Windows did not say what kind it was.
            Add-AllNotShown "the start of Windows was not one in full, which these checks need: Windows says '$kind' of it. $said"
            return
        }
        $down = $null
        if ($record.shutdowns.Count -gt 0) {
            $down = $record.shutdowns[0]
            $script:times.windows_shut_down = Format-Utc $down
        }
        if ($null -eq $down) {
            Add-NotShown $nameOff "Windows wrote down no shutdown, so when the service was gone is not known. $detail"
        } elseif ($down -ge $secondUtc) {
            Add-NotShown $nameOff "the shutdown took until after the minute of the second schedule, which then passed while the service may still have been there. $detail"
        } elseif ($boot -le $secondUtc) {
            Add-NotShown $nameOff "Windows was started before the minute of the second schedule, which then passed with the computer on. $detail"
        } else {
            Add-Check $nameOff $true $detail
        }
        $after = [int]($started - $boot).TotalSeconds
        Add-Note 'the service''s program started so long after Windows did' "$after s"
        $held = ($after -ge -5) -and ($after -lt 300) -and ($started -lt $scriptStarted)
        Add-Check $nameByWindows $held $detail
    }

    # What the log has of the first run's scan, and of how the service ended.
    $lines = Get-LogLines
    $beginning = "started by schedule $firstId for $firstMoment,"
    $begun = @($lines | Where-Object { $_.Contains(": $beginning") } | Select-Object -First 1) -join ''
    Add-Check $nameBegun ([bool]$begun) $begun
    $told = @($lines | Where-Object { $_.Contains($saidAtShutdown) } | Select-Object -Last 1) -join ''
    $toldAt = Get-LineTime $told
    $begunAt = Get-LineTime $begun
    $held = [bool]$told -and ($null -ne $toldAt) -and ($null -ne $begunAt) -and ($toldAt -ge $begunAt) -and ($toldAt -lt $started)
    Add-Check $nameTold $held $told
    if ($Rehearsal) {
        $stopped = @($lines | Where-Object { $_.Contains($saidAtStop) } | Select-Object -Last 1) -join ''
        Add-Check 'rehearsal: the log has that the service manager asked the service to stop' ([bool]$stopped) $stopped
    }

    Invoke-TheTwoScans $firstId $secondId $firstMoment $secondMoment $started
}

# --- Run 3 -------------------------------------------------------------------------
# After a shutdown that kept the system for a fast start, and a start by
# hand: the service is the same program as before and was told of no
# shutdown, and the third schedule's minute passed while the machine was
# off.
function Invoke-ThirdRun {
    $script:run = 3
    Write-Host ''
    Write-Host 'After the fast start' -ForegroundColor Cyan
    $kept = Read-Times
    $script:times.third_run_clock = Get-ClockLine
    $asked = ConvertTo-Utc $kept.fast_start_asked
    $thirdId = [int]$kept.third_schedule
    $thirdMoment = [string]$kept.third_moment
    $thirdUtc = (ConvertFrom-Moment $thirdMoment).ToUniversalTime()

    $record = Get-WindowsRecord $asked
    $said = Format-Record $record
    Add-Note 'what Windows wrote down since the fast start was asked for' $said
    Add-Note 'the changes of its clock that Windows wrote down since the fast start was asked for' (Format-ClockChanges $asked)
    $kind = ''
    $back = $null
    if ($record.readable -and ($record.kinds.Count -gt 0)) {
        $newest = $record.kinds[$record.kinds.Count - 1]
        $kind = $newest.kind
        $back = $newest.at
    }
    $name = 'the start was a fast one: Windows says so, and the minute of the third schedule passed while the machine was off'
    if (-not (Test-BeforeTheNextDay ([string]$kept.first_moment) 900)) {
        Add-NotShown $name "the first schedule is daily and was set for $([string]$kept.first_moment), and it is $(Get-UtcNow) now: its minute comes round again within a quarter of an hour or has done so, and its scan would be in the way of the third schedule's"
        return
    }
    if (($kind -ne '0x1') -or ($null -eq $back)) {
        Add-NotShown $name "Windows says '$kind' of the start, where a fast one is 0x1: what follows would not be about a fast start. $said"
        return
    }
    $script:times.back_from_the_fast_start = Format-Utc $back
    if ($back -le $thirdUtc) {
        Add-NotShown $name "the machine was back at $(Format-Utc $back), before the minute of the schedule, $thirdMoment"
        return
    }
    Add-Check $name $true "asked at $(Format-Utc $asked), back at $(Format-Utc $back); the schedule is set for $thirdMoment"

    $process = Get-ServiceProcess
    $now = ''
    if ($null -ne $process) {
        $now = "$($process.id) $(Format-Utc $process.started)"
    }
    $was = [string]$kept.service_before_the_fast_start
    Add-Check 'the service''s program is the one from before the fast start' (($now -ne '') -and ($now -eq $was)) "before: $was; now: $now"
    $lines = Get-LogLines
    $since = $asked.AddSeconds(-2)
    $told = @($lines | Where-Object { $_.Contains($saidAtShutdown) } | Where-Object { (Get-LineTime $_) -ge $since })
    Add-Check 'the service was told of no shutdown' ($told.Count -eq 0) ($told -join ' | ')
    $said = Invoke-Warden 'service status'
    Write-Utf8 (Join-Path $OutDir 'schedule-kit-status-after-the-fast-start.txt') ($said + "`n")
    Test-ThirdSchedule $thirdId $back 'fast start'
}

# --- Run ------------------------------------------------------------------------
Write-Host ''
Write-Host '== Warden: scans on a schedule, through a shutdown ==' -ForegroundColor Cyan
Write-Host (Get-ClockLine)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Open-Serial
Send-Line "WARDEN-KIT START $(Get-UtcNow)"

$script:machine = Get-MachineFacts
if (-not $script:machine.administrator_rights) {
    Send-Line 'WARDEN-KIT FAILED not run as administrator'
    Close-Serial
    Write-Host 'FAILED: run this as administrator. It installs a service.' -ForegroundColor Red
    exit 2
}

if ($Reset) {
    $hadNote = Remove-WhatWasMade
    Send-Line 'WARDEN-KIT DONE reset'
    Close-Serial
    if ($hadNote) {
        Write-Host 'What an earlier run of this script noted as its own is removed.' -ForegroundColor Green
    } else {
        Write-Host "Nothing in $work says that this script made anything on this machine, and nothing was removed." -ForegroundColor Yellow
    }
    exit 0
}

foreach ($needed in @($warden, $serviceProgram)) {
    if (-not (Test-Path -LiteralPath $needed)) {
        Send-Line "WARDEN-KIT FAILED $needed is missing"
        Close-Serial
        Write-Host "FAILED: $needed is missing." -ForegroundColor Red
        exit 2
    }
}

$stage = 1
if (Test-Path -LiteralPath $stageFile) {
    $stage = [int]((Get-Content -LiteralPath $stageFile -Raw -Encoding UTF8).Trim())
}
# A session has its folder of results to itself. A first run stops where
# results of an earlier session lie, before it writes anything there, and
# a later run needs what the first run wrote.
$refusal = ''
if ($stage -eq 1) {
    $old = @(Get-ChildItem -LiteralPath $OutDir -Filter 'schedule-kit*' -ErrorAction SilentlyContinue)
    if ($old.Count -gt 0) {
        $refusal = "$OutDir has results of an earlier session, $($old[0].Name) for one, and this session would mix with them. Move them away, or give this session a folder of its own with -OutDir. If that session left something on the machine, -Reset removes it; the results stay"
    }
} elseif (-not (Test-Path -LiteralPath $resultFile)) {
    $refusal = "this is run $stage of a session, and $OutDir does not have the results of the run before it. Give the folder that the first run wrote to with -OutDir"
}
if ($refusal) {
    Send-Line "WARDEN-KIT FAILED $refusal"
    Close-Serial
    Write-Host "FAILED: $refusal." -ForegroundColor Red
    exit 2
}

# The checks of the runs before this one, and what they wrote down.
$earlier = Read-Result
if (($stage -gt 1) -and ($null -ne $earlier)) {
    foreach ($check in @($earlier.checks)) {
        if ([int]$check.run -lt $stage) {
            $script:checks += [ordered]@{ check = [string]$check.check; outcome = [string]$check.outcome; held = [bool]$check.held; detail = [string]$check.detail; run = [int]$check.run }
        }
    }
    if ($null -ne $earlier.noted) {
        foreach ($name in @($earlier.noted.PSObject.Properties | ForEach-Object { $_.Name })) {
            $script:noted[$name] = [string]$earlier.noted.$name
        }
    }
}

# Whether this session has made something on the machine. The note of it
# lies in the script's folder, which the end of a session removes, so it
# is remembered here for a failure that comes after that.
$script:madeSomething = Test-Path -LiteralPath $madeFile

$failure = $null
try {
    if ($stage -eq 1) {
        Invoke-FirstRun
        # Only a rehearsal comes back from the first run: with a shutdown
        # the script has ended there.
        Invoke-SecondRun
        Invoke-End
    } elseif ($stage -eq 2) {
        Invoke-SecondRun
        Save-Result $false
        Send-Results
        if (-not $Sleep) {
            Add-Note 'the sleep' 'not tried: it was not asked for'
        } elseif ($Rehearsal) {
            Add-Note 'the sleep' 'not tried: a rehearsal tries none'
        } elseif (-not $script:shown) {
            Add-Note 'the sleep' 'not tried: the shutdown before it did not go as these checks need, and the machine goes back to its snapshot'
        } elseif (-not (Test-BeforeTheNextDay ([string]$script:times.first_moment) 1800)) {
            Add-Note 'the sleep' 'not tried: the first schedule is daily, its minute comes round again within half an hour, and its scan would be in the way'
        } elseif ($Sleep -eq 'faststart') {
            # Ends this run with a shutdown, if Windows takes it.
            Invoke-FastStart
        } else {
            Invoke-Sleep
        }
        Invoke-End
    } else {
        Invoke-ThirdRun
        Invoke-End
    }
} catch {
    $failure = "$($_.Exception.Message)"
}

if ($failure) {
    # A first run that stopped before it made anything has changed
    # nothing, and writes no result either: the folder stays free for
    # the next try. Every other failure is read by what the service and
    # Windows wrote down, and -Reset takes the service's log with the
    # service: so that is kept first, with the result.
    $made = $script:madeSomething
    if ($made) {
        Save-Result $false
        try {
            Save-Evidence
        } catch {
            Write-Host "What the service wrote down could not be kept: $($_.Exception.Message)" -ForegroundColor Yellow
        }
        Send-Results
    }
    Send-Line "WARDEN-KIT FAILED $failure"
    Close-Serial
    Write-Host ''
    Write-Host "FAILED: $failure" -ForegroundColor Red
    if ($made) {
        Write-Host "The results are in $OutDir, with the service's log as it is now. Keep them first." -ForegroundColor Yellow
        Write-Host 'Then, to remove what this script has made, run it with -Reset.' -ForegroundColor Yellow
    } else {
        Write-Host 'Nothing was made on this machine, and no result was written.' -ForegroundColor Yellow
    }
    exit 2
}

$held = Get-Count 'held'
$failed = Get-Count 'did not hold'
$notShown = Get-Count 'not shown'
Send-Results
Send-Line "WARDEN-KIT DONE $(Get-UtcNow) run=$($script:run) checks=$($script:checks.Count) failed=$failed not_shown=$notShown"
Close-Serial
Write-Host ''
$color = 'Green'
if ($failed -gt 0) {
    $color = 'Red'
} elseif ($notShown -gt 0) {
    $color = 'Yellow'
}
$wereNot = 'were'
if ($notShown -eq 1) {
    $wereNot = 'was'
}
Write-Host "The runs are done: $($script:checks.Count) checks, of which $held held, $failed did not hold, and $notShown $wereNot not shown." -ForegroundColor $color
if ($notShown -gt 0) {
    Write-Host 'A check that was not shown is neither passed nor failed: the run did not come to where it says anything.' -ForegroundColor Yellow
}
Write-Host "Results: $OutDir"
if ($failed -gt 0) {
    exit 1
}
if ($notShown -gt 0) {
    exit 3
}
exit 0
