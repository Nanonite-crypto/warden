<#
.SYNOPSIS
    Shows on a real Windows that Warden's service, once it is installed,
    is started by Windows itself, and scans for a caller without
    administrator rights with that caller's rights and no more.

.DESCRIPTION
    Made for a virtual machine that was installed for the purpose. The
    script takes two runs with a restart of Windows between them, and
    remembers in C:\warden-test where it is.

    It expects warden.exe and warden-service.exe in the folder it is in.
    That folder can be read-only, a CD image for instance.

    Run 1:
    - If service-tests.exe is in its folder, the automated test of the
      installed service built as a program, it runs that first. The test
      installs the service, lets a second user of the computer call it,
      whom it makes and removes again, and takes the service off. The
      script then checks that nothing of it is left.
    - It makes a folder with a harmless file in it, and in that folder a
      second one, closed to the users of the computer, with another
      harmless file. It makes a signature database that names the two.
    - It installs the service with that database: warden service install.
    - It writes down what Windows' own tools show of the registration.
    - It asks the service how it is and for a scan of the folder, twice:
      with the administrator rights that the script has, and from a
      program that Windows starts without them.
    Then Windows is restarted by hand.

    Run 2:
    - It checks that the service runs, and that it was started after
      Windows was: nobody has started it.
    - It asks for the same two scans again.
    - It takes the service off, warden service uninstall --remove-state,
      and checks that nothing is left.
    - It writes the result to C:\warden-out\service-kit.json, and sends
      it out through the serial port if the machine has one.

    With -Reset the script removes everything it may have left behind,
    in whichever run it stopped, and does nothing else.

    It installs a service that runs as the system, and the automated
    test makes a user of the computer for the length of its run. Never
    run it on a machine that is in use. It changes no antivirus setting.
    Run it as administrator.

.PARAMETER OutDir
    Where the results go. Defaults to warden-out on the system drive.

.PARAMETER SerialPort
    Serial port to send the results through. Defaults to COM1. An empty
    string or the word none turns this off.

.PARAMETER Reset
    Remove what an earlier run left behind, and stop.
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path "$env:SystemDrive\" 'warden-out'),
    [string]$SerialPort = 'COM1',
    [switch]$Reset
)

$ErrorActionPreference = 'Stop'

$kit = $PSScriptRoot
$warden = Join-Path $kit 'warden.exe'
$serviceProgram = Join-Path $kit 'warden-service.exe'
$tests = Join-Path $kit 'service-tests.exe'
$utf8 = New-Object System.Text.UTF8Encoding($false)

# Everything the script makes itself is below this folder. No blank is in
# any of these paths and names, so that none of them needs quotes inside
# quotes.
$work = Join-Path "$env:SystemDrive\" 'warden-test'
$stageFile = Join-Path $work 'stage.txt'
$firstRunEnded = Join-Path $work 'first-run-ended.txt'
$scanned = Join-Path $work 'scanned'
$closed = Join-Path $scanned 'closed'
$openFile = Join-Path $scanned 'open.bin'
$closedFile = Join-Path $closed 'kept-from-users.bin'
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

function Write-Utf8([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, $utf8)
}

function Get-UtcNow {
    return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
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

# --- Windows' own tools ---------------------------------------------------------
# A tool is run through cmd.exe, which merges what it prints as an error into
# its output before PowerShell sees it. Returns the text, and leaves the exit
# code in $LASTEXITCODE.
#
# cmd.exe runs the command line between a pair of parentheses, so a closing
# parenthesis outside of quotation marks ends it early. One that belongs to
# an argument is written with a caret: ^( and ^).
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
# user, with the administrators' group switched off and at the level of an
# ordinary program, which is what `runas /trustlevel` of Windows makes.
# What the program prints goes to a file in the results, and its exit code to
# a second one, because `runas` does not wait and hands neither back.
# Returns both, with whether the program was started and came to an end at
# all: a check that something is refused must not pass because nothing ran.
function Invoke-WithoutRights([string]$CommandLine, [string]$Name) {
    $said = Join-Path $OutDir "service-kit-$Name.txt"
    $code = Join-Path $OutDir "service-kit-$Name.code"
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
$resultFile = Join-Path $OutDir 'service-kit.json'

function Read-Result {
    if (Test-Path -LiteralPath $resultFile) {
        return (Get-Content -LiteralPath $resultFile -Raw -Encoding UTF8 | ConvertFrom-Json)
    }
    return $null
}

# The checks of both runs, each a name, whether it held, and a word about it.
# Kept in a file between the runs.
$script:checks = @()

function Add-Check([string]$Name, [bool]$Held, [string]$Detail) {
    $script:checks += [ordered]@{ check = $Name; held = $Held; detail = $Detail }
    if ($Held) {
        Write-Host "  ok      $Name" -ForegroundColor Green
    } else {
        Write-Host "  WRONG   $Name" -ForegroundColor Red
        if ($Detail) {
            Write-Host "          $Detail" -ForegroundColor Red
        }
    }
    $said = if ($Held) { 'ok' } else { 'wrong' }
    Send-Line "WARDEN-KIT CHECK $said $Name"
}

function Save-Result([int]$Run, [bool]$Finished) {
    $failed = @($script:checks | Where-Object { -not $_.held }).Count
    $result = [ordered]@{
        recorded_at = Get-UtcNow
        run = $Run
        finished = $Finished
        checks = $script:checks
        failed = $failed
        machine = $script:machine
    }
    Write-Utf8 $resultFile ($result | ConvertTo-Json -Depth 6)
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

# What is left of an installation or of the automated test, by a name for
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

# Removes everything the script and the automated test can have left, with
# Warden's own uninstall first and Windows' tools after it, there or not.
function Remove-Everything {
    if (Test-Path -LiteralPath $warden) {
        $null = Invoke-Warden 'service uninstall --remove-state'
    }
    $null = Invoke-Tool "sc.exe stop $serviceName"
    $null = Invoke-Tool "sc.exe delete $serviceName"
    $null = Invoke-Tool "net user $testUser /delete"
    foreach ($folder in @($programs, $state, $work)) {
        if (Test-Path -LiteralPath $folder) {
            # The closed folder is closed to nobody who has administrator
            # rights switched on, which this script has.
            Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# The time at which the service's program was started, or nothing if it does
# not run.
function Get-ServiceStart {
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if (($null -eq $service) -or (-not $service.ProcessId)) {
            return $null
        }
        $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)"
        return $process.CreationDate.ToUniversalTime()
    } catch {
        return $null
    }
}

# How many scans a status says have ended, or -1 if it does not say.
function Get-Finished([string]$Status) {
    if ($Status -match '(?m)^Scans finished\s+([0-9][0-9,. ]*?)\s*$') {
        return [int]($Matches[1] -replace '[^0-9]', '')
    }
    return -1
}

# --- The checks that both runs make -------------------------------------------------
# Asks the service how it is and for a scan, with and without administrator
# rights. $When is a word for the name of each check: "after the install" or
# "after the restart".
function Invoke-Questions([string]$When) {
    Write-Host ''
    Write-Host "Asking the service, $When" -ForegroundColor Cyan

    $said = Invoke-Warden 'service status'
    $held = ($LASTEXITCODE -eq 0) -and ($said -match 'Installed\s+for all users') -and ($said -match 'Calling as .*, with administrator rights')
    Add-Check "$When, asked with administrator rights: the installed service answers, and takes its caller for one with those rights" $held $said

    # What the program is that Windows starts without those rights, asked
    # from inside it: whether Windows counts it among the administrators,
    # and its groups by their numbers, which read the same in every language
    # of Windows. S-1-5-4 among them stands for somebody who is logged on at
    # the keyboard, which is whom the service's pipe lets in. A pass or a
    # refusal after this is then not for some other reason.
    #
    # Its level is written down and not asked for. `runas /trustlevel`
    # switches the administrators' group off and does no more: started from
    # a program with those rights, as this script is, the program kept the
    # level of one on the machine of the continuous integration, S-1-16-12288
    # and not the S-1-16-8192 of a program that a user starts. What is open
    # and closed to it follows from its groups, which is what this kit asks
    # about. The automated test has the other kind of caller: a second user,
    # whose programs are ordinary in every respect.
    $slug = $When -replace ' ', '-'
    $role = Invoke-WithoutRights "powershell.exe -NoProfile -Command `"(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`"" "role-$slug"
    $groups = Invoke-WithoutRights 'whoami /groups /fo csv /nh' "groups-$slug"
    $level = @([regex]::Matches($groups.said, 'S-1-16-[0-9]+') | ForEach-Object { $_.Value }) -join ','
    $atTheKeyboard = ($groups.said -match '"S-1-5-4"')
    $held = $role.ran -and ($role.code -eq 0) -and ($role.said -eq 'False') -and $groups.ran -and ($groups.code -eq 0)
    Add-Check "$When, the program that Windows starts without administrator rights has none: Windows does not count it among the administrators" $held "among the administrators: $($role.said); its level: $level; logged on at the keyboard: $atTheKeyboard"

    $asked = Invoke-WithoutRights "`"$installed`" service status" "status-$slug"
    $held = $asked.ran -and ($asked.code -eq 0) -and ($asked.said -match 'Installed\s+for all users') -and ($asked.said -match '(?m)^Calling as\s+S-1-5-21-[0-9-]+\s*$') -and ($asked.said -notmatch 'with administrator rights')
    Add-Check "$When, asked without administrator rights: the installed service answers, and takes its caller for one without them" $held "exit code $($asked.code): $($asked.said)"
    # How many scans each of the two callers is told have ended, before
    # the two scans that follow.
    $endedWithRights = Get-Finished $said
    $endedWithout = Get-Finished $asked.said

    $report = Join-Path $OutDir "service-kit-scan-with-rights-$slug.json"
    $said = Invoke-Warden "service scan `"$scanned`" --no-progress --report `"$report`""
    $code = $LASTEXITCODE
    $held = $false
    $detail = "exit code ${code}: $said"
    if (($code -eq 1) -and (Test-Path -LiteralPath $report)) {
        $read = Get-Content -LiteralPath $report -Raw -Encoding UTF8 | ConvertFrom-Json
        $held = ($read.stats.detections -eq 2) -and ($read.stats.folders_skipped -eq 0)
        $detail = "$($read.stats.files_scanned) files, $($read.stats.detections) detected, $($read.stats.folders_skipped) folders skipped"
    }
    Add-Check "$When, a scan with administrator rights finds both files, the one in the closed folder too" $held $detail

    $report = Join-Path $OutDir "service-kit-scan-without-rights-$slug.json"
    if (Test-Path -LiteralPath $report) {
        Remove-Item -LiteralPath $report -Force
    }
    $asked = Invoke-WithoutRights "`"$installed`" service scan `"$scanned`" --no-progress --report `"$report`"" "scan-$slug"
    $held = $false
    $named = $true
    $detail = "exit code $($asked.code): $($asked.said)"
    if ($asked.ran -and ($asked.code -eq 1) -and (Test-Path -LiteralPath $report)) {
        $text = Get-Content -LiteralPath $report -Raw -Encoding UTF8
        $read = $text | ConvertFrom-Json
        $held = ($read.stats.detections -eq 1) -and ($read.stats.folders_skipped -eq 1)
        $named = ($text -match 'kept-from-users') -or ($asked.said -match 'kept-from-users')
        $detail = "$($read.stats.files_scanned) files, $($read.stats.detections) detected, $($read.stats.folders_skipped) folders skipped"
    }
    Add-Check "$When, a scan without administrator rights finds the file that is open to it, and reports the closed folder as closed" $held $detail
    Add-Check "$When, that scan names the file in the closed folder nowhere" (-not $named) ''

    # Whose scans a caller is told of. The two scans were asked for by one
    # user, once with administrator rights and once without. The caller
    # with them is told of both. The caller without them is told of its own
    # and not of the other, as if that were another user's: a program that
    # runs without those rights is not to learn of, or to stop, what its
    # user does with them.
    $said = Invoke-Warden 'service status'
    $asked = Invoke-WithoutRights "`"$installed`" service status" "status-after-the-scans-$slug"
    $moreWithRights = (Get-Finished $said) - $endedWithRights
    $moreWithout = (Get-Finished $asked.said) - $endedWithout
    $held = $asked.ran -and ($asked.code -eq 0) -and ($endedWithRights -ge 0) -and ($endedWithout -ge 0) -and ($moreWithRights -eq 2) -and ($moreWithout -eq 1)
    Add-Check "$When, of the two scans the caller with administrator rights is told of both, and the caller without them of its own only" $held "scans that have ended, as the caller with administrator rights is told: $moreWithRights more than before the two; as the caller without them is told: $moreWithout more"
}

# --- Run 1 -------------------------------------------------------------------------
function Invoke-FirstRun {
    $left = Get-Leftovers
    if ($left.Count -gt 0) {
        throw "this machine has something of Warden's service already: $($left -join ', '). Run the script with -Reset first."
    }
    New-Item -ItemType Directory -Force -Path $work | Out-Null

    if (Test-Path -LiteralPath $tests) {
        Write-Host ''
        Write-Host 'The automated test of the installed service' -ForegroundColor Cyan
        $testOutput = Join-Path $OutDir 'service-kit-tests.txt'
        # Only for the test program, and only here: the two variables that
        # say this machine may be changed, and where the two programs are.
        $env:WARDEN_SERVICE_INSTALL_TESTS = 'this-machine-may-be-changed'
        $env:WARDEN_SECOND_USER_TESTS = 'this-machine-may-be-changed'
        $env:WARDEN_KIT_PROGRAMS = $kit
        try {
            $said = Invoke-Tool "`"$tests`" --nocapture --test-threads=1"
            $code = $LASTEXITCODE
        } finally {
            Remove-Item Env:WARDEN_SERVICE_INSTALL_TESTS -ErrorAction SilentlyContinue
            Remove-Item Env:WARDEN_SECOND_USER_TESTS -ErrorAction SilentlyContinue
            Remove-Item Env:WARDEN_KIT_PROGRAMS -ErrorAction SilentlyContinue
        }
        Write-Utf8 $testOutput ($said + "`n")
        $ran = ($said -match 'the installed service''s pipe, .* belongs to S-1-5-18')
        Add-Check 'the automated test of the installed service ran here, and passed' (($code -eq 0) -and $ran) "exit code $code; see service-kit-tests.txt"
        $withUser = ($said -match 'started by the second user')
        Add-Check 'it had a second user of the computer start the command line' $withUser ''
        $left = Get-Leftovers
        Add-Check 'it left nothing behind: no service, no folder, no account' ($left.Count -eq 0) ($left -join ', ')
        if ($left.Count -gt 0) {
            throw 'the automated test left something behind, and the rest of the run would trip over it.'
        }
    }

    Write-Host ''
    Write-Host 'Installing the service' -ForegroundColor Cyan
    # Two harmless files, one of them in a folder that only administrators
    # and the system may read, and a signature database that names both.
    New-Item -ItemType Directory -Force -Path $closed | Out-Null
    Write-Utf8 $openFile 'harmless bytes that the kit''s database calls a threat, open to all users'
    $null = Invoke-Tool "icacls `"$closed`" /inheritance:r /grant *S-1-5-32-544:^(OI^)^(CI^)F /grant *S-1-5-18:^(OI^)^(CI^)F"
    if ($LASTEXITCODE -ne 0) {
        throw 'the folder that is to be closed to users could not be closed.'
    }
    Write-Utf8 $closedFile 'harmless bytes that the kit''s database calls a threat, in a folder closed to users'
    $hashes = Join-Path $work 'hashes.txt'
    $lines = @($openFile, $closedFile) | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant() }
    Write-Utf8 $hashes (($lines -join "`n") + "`n")
    $said = Invoke-Warden "sigdb build --hashes `"$hashes`" --name Test.WardenKit --out `"$sigdb`""
    if ($LASTEXITCODE -ne 0) {
        throw "the signature database could not be made: $said"
    }

    $said = Invoke-Warden "service install --sigdb `"$sigdb`""
    Write-Utf8 (Join-Path $OutDir 'service-kit-install.txt') ($said + "`n")
    Add-Check 'warden service install installs the service and it runs' ($LASTEXITCODE -eq 0) $said
    if ($LASTEXITCODE -ne 0) {
        throw 'the service could not be installed.'
    }

    $record = Invoke-Tool "sc.exe qc $serviceName"
    $privileges = Invoke-Tool "sc.exe qprivs $serviceName"
    $query = Invoke-Tool "sc.exe query $serviceName"
    Write-Utf8 (Join-Path $OutDir 'service-kit-registration.txt') ("$record`n`n$privileges`n`n$query`n")
    $quoted = "`"$programs\warden-service.exe`" service"
    $held = ($record -match [regex]::Escape($quoted)) -and ($record -match 'SERVICE_START_NAME\s*:\s*LocalSystem') -and ($record -match 'START_TYPE\s*:\s*2\s+AUTO_START')
    Add-Check 'Windows has it registered with its path in quotes, as the system, to start with the computer' $held $record
    $named = @([regex]::Matches($privileges, 'Se[A-Za-z]+Privilege') | ForEach-Object { $_.Value } | Sort-Object)
    $held = (($named -join ',') -eq 'SeChangeNotifyPrivilege,SeImpersonatePrivilege')
    Add-Check 'Windows has two privileges on record for it and no other' $held ($named -join ', ')
    Add-Check 'Windows says that it runs' ($query -match 'STATE\s*:\s*4\s+RUNNING') $query

    $started = ''
    if (Test-Path -LiteralPath $log) {
        $started = @(Get-Content -LiteralPath $log | Where-Object { $_ -match ' starts as ' } | Select-Object -Last 1) -join ''
    }
    $held = ($started -match ' starts as S-1-5-18, with the privileges SeChangeNotifyPrivilege, SeImpersonatePrivilege$')
    Add-Check 'its log says that it runs as the system, with those two privileges and no other' $held $started

    Invoke-Questions 'after the install'

    # What a program without administrator rights must not be able to do.
    $asked = Invoke-WithoutRights "type `"$log`"" 'read-the-log'
    $held = $asked.ran -and ($asked.code -ne 0) -and ($asked.said -notmatch ' starts as ')
    Add-Check 'a program without administrator rights cannot read the service''s log' $held "exit code $($asked.code): $($asked.said)"
    $asked = Invoke-WithoutRights "sc.exe stop $serviceName" 'stop-the-service'
    $query = Invoke-Tool "sc.exe query $serviceName"
    $held = $asked.ran -and ($asked.code -ne 0) -and ($query -match 'STATE\s*:\s*4\s+RUNNING')
    Add-Check 'a program without administrator rights cannot stop the service' $held "exit code $($asked.code): $($asked.said)"
    # With a command that fails where it cannot write. A line that sends
    # its output to the file and to the results at once would say nothing
    # about the first of the two.
    $planted = Join-Path $programs 'rules.wrb'
    $asked = Invoke-WithoutRights "copy /y `"$openFile`" `"$planted`"" 'plant-rules'
    $held = $asked.ran -and ($asked.code -ne 0) -and (-not (Test-Path -LiteralPath $planted))
    Add-Check 'a program without administrator rights cannot put a rule bundle next to the service' $held "exit code $($asked.code): $($asked.said)"

    Write-Utf8 $firstRunEnded (Get-UtcNow)
    Write-Utf8 $stageFile '2'
    Save-Result 1 $false
    Write-Host ''
    Write-Host 'Now restart Windows, and run this script again.' -ForegroundColor Yellow
}

# --- Run 2 -------------------------------------------------------------------------
function Invoke-SecondRun {
    Write-Host ''
    Write-Host 'After the restart' -ForegroundColor Cyan
    # First of all, before anything can have started it.
    $query = Invoke-Tool "sc.exe query $serviceName"
    Add-Check 'the service runs when the script comes back' ($query -match 'STATE\s*:\s*4\s+RUNNING') $query

    $ended = [DateTime]::Parse((Get-Content -LiteralPath $firstRunEnded -Raw).Trim()).ToUniversalTime()
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    $started = Get-ServiceStart
    $detail = "the first run ended $($ended.ToString('u')), Windows started $($boot.ToString('u')), the service's program started $(if ($null -ne $started) { $started.ToString('u') } else { 'never' })"
    # The two that only a restart can make true.
    Add-Check 'after the restart: Windows was started after the first run ended' ($boot -gt $ended) $detail
    Add-Check 'after the restart: the service''s program was started after that, by Windows and nobody else' (($null -ne $started) -and ($started -gt $ended) -and ($started -ge $boot.AddSeconds(-5))) $detail

    $starts = @()
    if (Test-Path -LiteralPath $log) {
        $starts = @(Get-Content -LiteralPath $log | Where-Object { $_ -match ' starts as S-1-5-18, with the privileges SeChangeNotifyPrivilege, SeImpersonatePrivilege$' })
    }
    Add-Check 'after the restart: its log has a second start, as the system and with the two privileges' ($starts.Count -ge 2) "$($starts.Count) such lines"

    Invoke-Questions 'after the restart'

    Write-Host ''
    Write-Host 'Taking the service off' -ForegroundColor Cyan
    Copy-Item -LiteralPath $log -Destination (Join-Path $OutDir 'service-kit-service.log') -Force -ErrorAction SilentlyContinue
    $said = Invoke-Warden 'service uninstall --remove-state'
    Write-Utf8 (Join-Path $OutDir 'service-kit-uninstall.txt') ($said + "`n")
    Add-Check 'warden service uninstall takes the service off' ($LASTEXITCODE -eq 0) $said
    $left = Get-Leftovers
    Add-Check 'nothing of it is left: no service, no folder' ($left.Count -eq 0) ($left -join ', ')

    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Save-Result 2 $true
}

# --- Run ------------------------------------------------------------------------
Write-Host ''
Write-Host '== Warden: the installed service ==' -ForegroundColor Cyan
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
    Remove-Everything
    Send-Line 'WARDEN-KIT DONE reset'
    Close-Serial
    Write-Host 'Everything the script makes is removed.' -ForegroundColor Green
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
# The checks of the run before this one.
$earlier = Read-Result
if (($stage -gt 1) -and ($null -ne $earlier)) {
    foreach ($check in @($earlier.checks)) {
        $script:checks += [ordered]@{ check = $check.check; held = [bool]$check.held; detail = [string]$check.detail }
    }
}

$failure = $null
try {
    if ($stage -eq 1) {
        Invoke-FirstRun
    } else {
        Invoke-SecondRun
    }
} catch {
    $failure = "$($_.Exception.Message)"
}

if ($failure) {
    Save-Result $stage $false
    Send-File $resultFile
    Send-Line "WARDEN-KIT FAILED $failure"
    Close-Serial
    Write-Host ''
    Write-Host "FAILED: $failure" -ForegroundColor Red
    Write-Host 'To remove what this run left behind, run the script with -Reset.' -ForegroundColor Yellow
    exit 2
}

$failed = @($script:checks | Where-Object { -not $_.held }).Count
foreach ($file in @(Get-ChildItem -LiteralPath $OutDir -Filter 'service-kit*' | Sort-Object Name)) {
    Send-File $file.FullName
}
Send-Line "WARDEN-KIT DONE $(Get-UtcNow) run=$stage checks=$($script:checks.Count) failed=$failed"
Close-Serial
Write-Host ''
if ($failed -eq 0) {
    Write-Host "Run $stage of 2 is done: $($script:checks.Count) checks so far, all held." -ForegroundColor Green
} else {
    Write-Host "Run $stage of 2 is done: $failed of $($script:checks.Count) checks so far did not hold." -ForegroundColor Red
}
Write-Host "Results: $OutDir"
if ($failed -eq 0) {
    exit 0
}
exit 1
