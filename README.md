# Warden

A Windows anti-malware scanner written in Rust.

Warden is a portfolio project by Vevang Technologies. It is built in phases,
each ending with something that can be run and tested. The aim is depth in
the scan engine, a clean architecture and measured results.

It is developed with an AI agent. The agent writes the code, and the
project's author makes the design decisions, tests each phase on real
hardware and reviews it before the next one starts:
[How this project is built](#how-this-project-is-built).

> **Status: phases 1 to 5 of 11 are done. Phase 6, a service and scans
> that run on a schedule, has begun: the first of its four pieces is
> built, the second but for its run in a virtual machine, and of the
> third the first three of five steps, and the fourth on a branch of
> its own that is not merged. Of the fourth piece, a quarantine that
> the service keeps for the whole computer, the first two steps of
> five are built, on a branch of its own as well.** The scan
> engine has three detection layers: hash matching, YARA rules, and
> heuristics that judge a Windows executable by its structure. It looks
> inside zip archives, and it reads a path as it is written, so a file
> cannot hide behind a name that Windows takes for another file or for a
> device. On Windows it checks who signed a file before it
> reports the match of a published rule. A file can be moved into a
> quarantine and put back exactly as it was, and on Windows the entries
> that start it go and come back with it. The service runs as a program
> in a terminal, and the command line can ask it for a scan, see the
> scan's progress and cancel it. On Windows it can also be installed:
> Windows then starts it with the system's rights, and it scans for
> each user with that user's own rights. It keeps its settings from one
> run to the next, with a record of who changed them, and only an
> administrator changes them. It keeps a history of its scans, of
> which a user is shown that user's own and an administrator
> everybody's. And an administrator can name folders that its scans
> leave out: each is left out for where it really is and for which
> folder it is, whatever path a scan comes by, a scan says what it
> left out, and an entry of the list ends when its folder is gone or
> replaced. That has run on the machines of the continuous
> integration and nowhere else yet. An administrator can also set a
> scan for a time of day, and the service starts it when that time
> comes, with its own rights. The installed service has run such
> scans on the machines of the continuous integration, and not yet in
> the virtual machine. And a file can be taken into a quarantine that
> the service keeps for the whole computer, with the rights of
> whoever asks: a file that the caller could not delete is not taken.
> An administrator can have it put back, into a folder that the
> service opens with that administrator's rights and through no link,
> or have its entry removed for good.
> Everything is driven from the command line: there is no GUI, no
> installer and no real-time protection yet.
> Warden is not a replacement for your antivirus; it runs next to
> Microsoft Defender.

## What works today

`warden scan` on a folder that holds the EICAR test file in three forms: as
it is, with a line ending appended, and inside a zip archive.

```
Warden 0.1.0

Scanned     3 files, 324 B in 1.6 ms
Speed       1,888 files/s, 0.2 MB/s on 2 threads
Signatures  1 built-in
Rules       1 built-in YARA rule
Archives    1 unpacked, 1 file inside (68 B)

3 detections

  MALICIOUS   EICAR-Test-File
    D:\a\warden\warden\testdata\eicar-zone\eicar-padded.com
    sha256 8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71 (70 bytes)
    yara [test file]: YARA rule Warden_EICAR_Test_File matched: the EICAR antivirus test file, a harmless file that every scanner detects on purpose
    yara [test file]: Patterns found: $first at offset 0x0, $second at offset 0x21
    yara [test file]: Rule score 100 of 100, written by Vevang Technologies, see https://www.eicar.org/download-anti-malware-testfile/

  MALICIOUS   EICAR-Test-File
    D:\a\warden\warden\testdata\eicar-zone\eicar.com
    sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f (68 bytes)
    hash [test file]: SHA-256 matches the EICAR antivirus test file, a harmless file that every scanner detects on purpose
    yara [test file]: YARA rule Warden_EICAR_Test_File matched: the EICAR antivirus test file, a harmless file that every scanner detects on purpose
    yara [test file]: Patterns found: $first at offset 0x0, $second at offset 0x21
    yara [test file]: Rule score 100 of 100, written by Vevang Technologies, see https://www.eicar.org/download-anti-malware-testfile/

  MALICIOUS   EICAR-Test-File
    D:\a\warden\warden\testdata\eicar-zone\eicar.zip
    sha256 483e573bb46d8ff69634d5c6672f1be44bef82a60c7231f8485c744b14ec7c55 (186 bytes)
    inside: eicar.com (68 bytes, sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f)
      hash [test file]: SHA-256 matches the EICAR antivirus test file, a harmless file that every scanner detects on purpose
      yara [test file]: YARA rule Warden_EICAR_Test_File matched: the EICAR antivirus test file, a harmless file that every scanner detects on purpose
      yara [test file]: Patterns found: $first at offset 0x0, $second at offset 0x21
      yara [test file]: Rule score 100 of 100, written by Vevang Technologies, see https://www.eicar.org/download-anti-malware-testfile/
```

The first file is found by its hash and by a rule. The second has a
different hash, so only the rule finds it. The third is found after
unpacking, and the finding says where inside the archive it is.

That is output from Windows: the CI run for phase 2, in which the check
script wrote the three files and scanned them. (Since phase 3 the header
has one more line, for the heuristics.) Screenshots arrive with the desktop
app.

The third layer judges files that no signature and no rule knows.
`warden inspect` shows what it sees in one file, here an inert test file
that is built like a packed loader:

```
Indicators that add to the score
   +10  A section is both writable and executable: sections "UPX0", "UPX1"
    +9  An executable section looks compressed or encrypted: section "UPX1" has an entropy of 7.99 bits per byte
    +5  A quarter of the file or more sits after the last section: 16384 of 33280 bytes come after the last section
    +8  The program imports nothing: the import table is empty or missing
    +5  The header holds no checksum: the checksum field is zero
    +4  The program has no resources: the header points to no resource table

Score       41
Verdict     suspicious: a file counts as suspicious from a score of 32
```

(Shortened: every line comes with an explanation.) The weights are not
guesses. They are fitted to the 2.3 million labelled files of the training
weeks of the public EMBER2024 dataset, and a test fails if the code and the
data disagree. [docs/HEURISTICS.md](docs/HEURISTICS.md) has the method, the
numbers, and what the layer cannot do.

A file that should be out of the way goes into the quarantine, and comes
back from it exactly as it was:

```
> warden quarantine add files/report.txt --reason "trying it out"
Quarantined  /tmp/qtrial/files/report.txt
  entry      40425e45425cdc2b
  sha256     e75abf67266a5bb7fdc0724872be882a0058795a27bba69fe4734f86f3787d49 (20 bytes)

> warden quarantine restore 4042
Restored  /tmp/qtrial/files/report.txt
  sha256  e75abf67266a5bb7fdc0724872be882a0058795a27bba69fe4734f86f3787d49 (20 bytes), as recorded
  Its timestamps and permissions are what they were.
```

(From Linux, and shortened by a line of advice each.) In between, the file
lies in the quarantine under a cipher, so that it cannot be started and no
other scanner trips over it. On Windows it comes back with its access
rights, its attribute bits and the mark that says it was downloaded. An
operation that is cut off is finished or undone the next time the
quarantine is opened; the tests stop every operation after every step,
the way a program that dies would. A file that Windows itself signed is
left where it is, because Windows may not start without it, and so is a
driver that Windows loads while it starts, whoever made it. For each, a
flag that has to be typed out takes the file all the same.
[docs/QUARANTINE.md](docs/QUARANTINE.md) has the format, the reasoning and
the limits.

A program that wants to stay makes Windows start it again. On Windows,
the quarantine takes what starts a file together with the file: values
under the Run keys, scheduled tasks, services, and shortcuts in the
Startup folders. `warden autostart find` shows them and changes nothing;
here for a harmless file on a Windows runner in CI, with entries that
Windows' own tools had made:

```
C:\Users\RUNNER~1\AppData\Local\Temp\Warden test scene SAfFxL\threat.exe is started by 7 entries:
  the value "WardenTestThreat32" under HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run (as 32-bit programs see it)
      C:\Users\RUNNER~1\AppData\Local\Temp\WARDEN~1\threat.exe
  the scheduled task \Warden Test\Threat at boot
      "C:\Users\RUNNER~1\AppData\Local\Temp\Warden test scene SAfFxL\threat.exe" --from-boot-task
  the service WardenTestThreat
      "C:\Users\RUNNER~1\AppData\Local\Temp\Warden test scene SAfFxL\threat.exe" --service
  the shortcut C:\Users\runneradmin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\WardenTestThreat.lnk
      C:\Users\runneradmin\AppData\Local\Temp\Warden test scene SAfFxL\threat.exe --from-shortcut
```

(Four of the seven, one of each kind.) Each entry is written down whole
before it is removed, and `warden quarantine restore` puts it back as it
was. The test of that does not ask Warden: it compares what `reg`,
`schtasks` and `sc` print about each entry before and after. The first
run on Windows failed that comparison in two places, and
[docs/REMEDIATION.md](docs/REMEDIATION.md) says what they were, where
Warden looks, and where it does not.

A published rule is sometimes wrong about clean software, and for a file
of Windows there is better evidence than a rule: its signature.
`warden trust check` shows what Warden makes of one, here for two files on
a Windows runner in CI. The first is a file of Windows that carries no
signature at all; Windows lists it in a catalogue. The second was made for
the test: it is validly signed, Windows says so too, and the certificate
names Microsoft Corporation, but the root above it was made on the spot.

```
C:\Windows\System32\whoami.exe
  Trusted     yes: signed for Microsoft Windows, a publisher on the trust list, found in a catalogue of Windows
  SHA-256     23240ef9f8b0a9a324110b1c2331de31dc1b0e08f5359cb707e51a939af56cd3
  In the file no signature
  Catalogue   a signature that holds, in Microsoft-Windows-Utilities-Package~31bf3856ad364e35~amd64~~10.0.26100.4202.cat (by SHA-256)
              signed for Microsoft Windows (Microsoft Corporation)
              chain: Microsoft Windows < Microsoft Windows Production PCA 2011 < Microsoft Root Certificate Authority 2010
              the chain ends in a root of Microsoft's: yes; revocation: checked, nothing revoked
  Package     no signature

D:\a\_temp\warden-signed\lookalike.exe
  Trusted     no: signed for Microsoft Corporation, found in the file itself; the trust list has a publisher with these names, but only with a chain that ends in one of Microsoft's own root certificates, which this signature does not have
  SHA-256     eff004b4ae5bd10333cfbbaa08d3dd8b3da09dbf513710c7c8400dad8fc5c96a
  In the file a signature that holds
              signed for Microsoft Corporation
              chain: Microsoft Corporation < Warden Test Root
              the chain ends in a root of Microsoft's: no; revocation: could not be checked
  Catalogue   not tried: the file has a signature table, which the hash in a catalogue does not cover
  Package     no signature
```

A valid signature is not trust: malware is signed too. Warden trusts a
short list of publishers that is part of the program, today Microsoft
Corporation and Microsoft Windows, each by its names and by the root its
chain has to end in. With such a signature, the match of a rule from a
rule bundle is put on record and not reported. A hash match is reported
whoever signed the file. [docs/TRUST.md](docs/TRUST.md) has the three
routes to a signature, the list, and the limits.

| Command | What it does |
|---|---|
| `warden scan <path>...` | Scans files and folders in parallel, including the files inside zip archives. Exit code 0 means clean, 1 means something was detected, 2 means an error. `--rules <bundle>` adds a rule bundle, `--json` prints the full report, `--no-trust` reports every rule match whoever signed the file. |
| `warden-service run --console` | Runs Warden's service in this terminal, as the user who starts it and for that user, until Ctrl-C. It keeps the scan engine and scans for the programs that ask it. Nothing is installed. `--endpoint <name>` says where it listens, and `--state <folder>` where it keeps its settings and the history of its scans from one run to the next; without that it keeps nothing. |
| `warden service scan <path>...` / `status` | Asks the service for a scan and prints the report that `warden scan` prints, with the scan's progress while it runs there. Ctrl-C cancels the scan in the service. The exit codes are those of `warden scan`, and one more: 3 if nothing was scanned because all of it is in folders that scans leave out, which is not a clean result. `status` says how the service is doing, what it scans with, what it is set to and how many folders its scans leave out. They talk to the installed service if there is one, and to one in a terminal otherwise. |
| `warden service settings` / `set <setting> on\|off` / `changes` | Shows what the service is set to; changes one setting; shows who changed what and when. The one setting so far is `archives`: whether scans look inside zip archives. A scan goes by the settings as they are when it starts. Every user may read them. At the installed service, changing one and reading who did take an administrator's rights. |
| `warden service history` | Shows the scans that the service ran, the newest last: when each began, how it ended, what was scanned and the worst of the files that were reported. A user is shown the scans that the same user asked for without an administrator's rights, and a terminal with those rights everybody's, with who asked. A scan that was running when the service ended is there as one that did not finish. `--limit <n>` for more or fewer than twenty, `--json` for the answer as it came. |
| `warden service exclusions` / `add <folder>` / `remove <number>` | Shows the folders that scans through the service leave out; names one; takes one back by its number. A folder is left out for where it really is and for which folder it is: a link to it, a drive letter that a user made up or another spelling leads to the same folder, and a folder that somebody puts in its place later is scanned: the scan that sees it takes the entry out of the list and says so, and the record of changes has what is needed to name the folder again. The list says of each folder who else can write into it, because whoever can write there can hide there. At the installed service all three take an administrator's rights, and every user is told how many folders the list has. |
| `warden service schedules` / `add <days> <time> <folder>...` / `remove <number>` | Shows the scans that are set for a time of day; sets one; takes one back by its number. `<days>` is `daily` or a day of the week, `<time>` is a time of day as `03:00`, by the clock of the computer that the service runs on, and `--everything` in place of folders is every drive that is built into the computer. Every user is shown when each schedule runs and how much it scans; which folders it names, whoever may set one. At the installed service, setting one and taking one back take an administrator's rights. When its time comes the service starts the scan itself, with its own rights and each place of the schedule by itself, and the command shows of each schedule when its last scan ran, how it ended, and whether it scanned all that the schedule names. The installed service has run its schedules on CI's Windows, and not yet in the virtual machine. |
| `warden service quarantine add <file>...` / `list` / `info <entry>` / `restore <entry>` / `delete <entry>...` | Takes files into the quarantine that the service keeps for the whole computer, in a folder that the users of the computer cannot read. The service opens a file with the rights of whoever asks, for reading and deleting at once, so a file that the caller could not delete is not taken. `add` leaves a file of Windows and a driver that Windows loads while it starts, unless `--even-if-signed-by-windows` or `--even-if-loaded-at-boot` is given. A file that has more names than the one given keeps the others: the command says so and ends with the exit code 4. `list` and `info` show a user the entries that this user asked for, and an administrator all, with who asked and where the file really was. `restore` and `delete` take administrator rights, whoever asked for the entry: `restore` puts the file back where it really was, or at the path after `--to`, into a folder that the service opens with the rights of that terminal, from the top of its drive down and through no link, and `--overwrite` lets it take the place of a file, never of a folder or a link; `delete` removes entries for good. **Two steps of five**: what starts a file is not removed, and a program that runs from a file is not stopped. A user's own quarantine is `warden quarantine`. |
| `warden service install` / `uninstall` | With an administrator's rights, on Windows: copies the programs into `C:\Program Files\Warden`, registers the service with Windows and starts it, or stops it and takes all of that off again. Installed, it runs as the system, starts with the computer, and scans for every user who is logged on, each with that user's own rights. `--rules <bundle>` and `--sigdb <file>` give it a rule bundle and a signature database of its own. |
| `warden trust check <file>...` / `list` / `survey <folder>` | Says who signed a file, by which of three routes, and whether that publisher is on the trust list; prints the list; or checks every file of a folder and counts. Windows only. |
| `warden quarantine add` / `list` / `info` / `restore` / `delete` | Moves files into the quarantine, shows what is in it, puts a file back with its content, timestamps and permissions, or removes an entry for good. `add` leaves a file that Windows itself signed where it is, unless `--even-if-signed-by-windows` is given, and a driver that Windows loads while it starts, unless `--even-if-loaded-at-boot` is given. On Windows, `add` also removes what starts the file, and `restore` puts it back. |
| `warden autostart find <file>` / `list` / `remove <entry>` | Shows which Run values, scheduled tasks, services and Startup shortcuts start a file; lists every such entry of the machine; or goes on removing what starts a quarantined file. `find` and `list` change nothing. Windows only. |
| `warden inspect <file>` | Shows what the heuristics see in one Windows executable: its sections, imports and header, every indicator that applies with its weight, the score and the threshold. |
| `warden rules build <path>... --out <file>` | Compiles YARA rule files, folders or a YARA Forge package into a rule bundle. `--exclusions <list>` leaves out rules that are known to flag clean files. The bundle keeps its contents under a cipher, so that an antivirus does not take it for the malware its rules describe. |
| `warden rules info <file>` | Shows what a bundle holds: how many rules lead to which verdict, the rule files it was built from, the rules that were left out on purpose, the licences the rules name. |
| `warden false-positives <path>...` | Scans files that are expected to be clean and lists every one that was flagged, and what it could not read. |
| `warden sigdb build` | Builds a signature database from lists of SHA-256 hashes. |
| `warden sigdb info` / `lookup` | Inspects a database, or looks up one hash. |
| `warden bench <folder>` | Measures scan throughput: files/sec and MB/sec over several runs. |
| `warden hash <file>...` | Prints SHA-256 digests. |
| `warden eicar write <dir>` | Writes the harmless EICAR test file in three forms, for demos. |

Every command has `--help`. A command whose output is cut off, as in
`warden hash * | head -1`, stops quietly with exit code 2: it did not get
to say everything it had found.

## Building

You need [Rust](https://rustup.rs) and, on Windows, the Visual Studio Build
Tools with the "Desktop development with C++" workload. The compiler version
is pinned in `rust-toolchain.toml`; `rustup` fetches it on first use.

```
cargo build --release
cargo run --release -- scan C:\some\folder
```

The programs are `warden.exe` and `warden-service.exe` in cargo's target
folder, which is `target\release\` unless you have configured another one.

On Windows, `scripts\win\check.cmd` builds Warden, checks EICAR detection,
runs the test suite, measures scan speed and scans a folder through the
service in one go.

### Trying the service

The service is a second program. For now it runs in a terminal, with the
rights of whoever starts it, and nothing is installed:

```
warden-service run --console
```

Then, in a second terminal:

```
warden service status
warden service scan C:\some\folder
```

The scan runs in the first program. The second shows how it goes and
prints the report, and Ctrl-C there cancels the scan in the service.
Ctrl-C in the first terminal ends the service.

Started with a folder for its state, the service keeps its settings
from one run to the next:

```
warden-service run --console --state C:\some\folder\for\it
```

```
warden service settings
warden service set archives off
warden service changes
```

A scan through the service then leaves archives closed, and says so in
its report. And the service remembers what it scanned:

```
warden service history
```

```
2026-12-22T20:42:24Z  finished  3 files, 1 detected, 5.0 ms
    /tmp/try2/files
    malicious  /tmp/try2/files/sub/eicar.com  (EICAR-Test-File)
2026-12-22T20:42:24Z  failed: cannot scan /tmp/try2/not-there: No such file or directory (os error 2)
    /tmp/try2/not-there
These are the scans that this user asked for without administrator rights. Others are shown to administrators.
```

That is output from the Linux container in which the agent builds: a
service in a terminal, asked by a user without administrator rights
for a scan of a folder with the EICAR test file in it, and for one of
a folder that is not there.

A folder can be left out of every scan through the service, and a scan
says so:

```
warden service exclusions add /tmp/try5/files/games
```

```
Left out of every scan through the service from now on, as number 1.

Scans through the service leave out what is in this folder:

  1  /tmp/try5/files/games
     named 2026-12-23T03:55:11Z by uid 0
     scans leave it out
     Note: when it was named, 1 folder below it was looked at, and none was found that others can write into
```

```
warden service scan /tmp/try5/files/games
```

```
Left out    /tmp/try5/files/games
            Asked for, and not scanned: an administrator has set that scans through the service leave it out.

Scanned     0 files, 0 B in 3.0 ms
...
Nothing was scanned: all that this scan came to is left out. That is not a clean result.
```

The same container, with the service started by its one user, who is
the system's administrator there. The scan ended with the exit code
3, and a scan of the folder above it read the one file next to
`games`, said "Left out    1 folder", and ended with 0.

An entry is for the folder that was named, and it ends with that
folder. `games` was then removed, and a new folder made under its
name. The list said what it saw:

```
  1  /tmp/try5/files/games
     named 2026-12-23T03:55:11Z by uid 0
     NOT LEFT OUT: something else is at its place
     Note: there is another folder at its place now, which is scanned. The next scan takes this entry out of the list: name the folder that is to be left out, if one is
```

The next scan of the folder above read the file in the new `games`
with the one next to it, and began with a note, which goes to standard
error:

```
note: 1 folder of the list of what scans leave out was not left out by this scan: it was not there, was not the folder that was named, or could not be looked at. The service has taken 1 folder out of that list: the folder that was named is gone, or something else is at its place. Name the folder again if it is to be left out. `warden service exclusions` shows the list, and `warden service changes` what was taken out of it, to an administrator.
...
Scanned     2 files, 12 B in 0.0 ms
...
No threats found.
```

After it the list was empty, and `warden service changes` had who
named the folder and what became of the entry:

```
2026-12-23T03:55:11Z  uid 0  exclusions.added: null -> {"id":1,"as":"/tmp/try5/files/games","place":"/tmp/try5/files/games"}
2026-12-23T03:55:11Z  the service  exclusions.ended: {"id":1,"as":"/tmp/try5/files/games","place":"/tmp/try5/files/games","named_by":"uid 0","named_at":"2026-12-23T03:55:11Z"} -> null: when scan 3 started, there was another folder at its place. An entry is for the folder that was named and for no other, so the service took it out of the list; nobody asked for that. What is at that place is scanned. To leave a folder there out, name it
```

On Windows the service can be installed instead, from a terminal that
was started with "Run as administrator":

```
warden service install
warden service status
warden service uninstall
```

That changes the computer: it puts the two programs into `C:\Program
Files\Warden`, makes `C:\ProgramData\Warden` for the service's log,
its settings and the history of its scans, and registers a service
that Windows starts with the computer, as the system. Every user who is logged on can then ask it for a scan, and
gets a scan of what that user may read and of nothing else. `uninstall`
takes all of it off again, and leaves that folder unless
`--remove-state` is given. It has run on the hosted Windows machines of the continuous
integration, which are thrown away after each run, and on no other
machine so far, so a virtual machine is the place to try it.
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#installed) says what the
installed service does and does not do with the system's rights.

### Trying the EICAR detection

EICAR is a harmless 68-byte file that every antivirus product detects on
purpose. Microsoft Defender will remove it before Warden can scan it, unless
the folder is excluded. [docs/TESTING.md](docs/TESTING.md) explains how to
exclude one dedicated folder, and how to undo it.

```
warden eicar write testdata\eicar-zone
warden scan testdata\eicar-zone
```

### Scanning with a real rule set

Warden ships one YARA rule, the one for the EICAR test file. Real rule sets
are not stored in this repository, because their rules belong to their
authors. The scripts below download one pinned release of the
[YARA Forge](https://yarahq.github.io/) core package, about 5,100 rules
collected from 35 public repositories, and check its SHA-256.

```
powershell -ExecutionPolicy Bypass -File scripts\win\fetch-rules.ps1
warden rules build rules\vendor\yara-forge-rules-core.zip --exclusions rules\exclusions.toml --out rules\vendor\rules.wrb
warden scan C:\some\folder --rules rules\vendor\rules.wrb
```

On Linux the first line is `scripts/fetch-rules.sh`. On Windows,
`scripts\win\check.cmd -Rules` does all of this and then counts false
positives in the System32 folder. [docs/RULES.md](docs/RULES.md) explains
how a rule's score becomes a verdict.

Public rules flag clean files now and then, and Warden has two answers.
About 1,600 of the package's rules were generated by a tool from malware
samples, and such a rule also matches library code that those samples
share with clean software. Its match counts only together with a sign
from another layer; alone it is kept on record and changes nothing. For a
rule that is wrong in a way of its own,
[`rules/exclusions.toml`](rules/exclusions.toml) names the rules that
Warden leaves out, each with the evidence: the clean file it flagged, that
file's SHA-256, the day and the machine.

Microsoft Defender blocks that package: a rule file is full of the byte
patterns it describes, and Defender takes it for the real thing. The fetch
script then names the one folder to exclude, `rules\vendor`. A bundle
that Warden builds keeps its contents under a cipher for the same reason.
[docs/RULES.md](docs/RULES.md#rule-files-and-your-antivirus) has the
details and what has been measured of it.

## How detection works

Warden is a layered engine. Each layer exists to catch what the one before
it cannot.

| Layer | Phase | Catches | Weakness |
|---|---|---|---|
| Hash match | 1, done | Exact copies of known files | One changed byte evades it |
| YARA rules | 2, done | Patterns shared by a malware family | Packing hides the patterns |
| PE heuristics | 3, built | Executables nobody has seen that are built the way malware often is | Clean software is packed too; says little about libraries and .NET |
| ML classifier | optional | Statistical resemblance to known malware | Only as good as its training data |

Today's layers work like this:

1. A walker thread enumerates the folders. It does not follow links, and it
   does not download cloud-only files.
2. Worker threads read every file exactly once and compute its SHA-256.
3. The hash is looked up in the signature database: a sorted table of
   digests with a 16-bit prefix index, memory-mapped and verified in full
   when opened. A lookup among a million entries takes tens of nanoseconds.
4. The YARA rules run over the same bytes. The rule engine is
   [YARA-X](https://virustotal.github.io/yara-x/); every worker thread has a
   scanner of its own, and the compiled rules are shared.
5. If the file is a Windows executable, the heuristic layer reads its
   structure with a reader written for hostile input, asks 43 yes-or-no
   questions about it, and adds up the weights of the 13 that are scored.
   A score of 32 or more makes the file suspicious, never malicious.
6. A zip archive is unpacked in memory and its members go through steps 3
   to 5, archives inside archives included. Limits on depth, member count,
   size and compression ratio keep a zip bomb from getting anywhere.
7. Every match becomes a finding with reasons attached: which hash or rule,
   where in the file, who wrote the rule, which indicators with which
   weights. A separate verdict policy turns the findings into clean,
   suspicious or malicious, so every detection can answer "why was this
   flagged?". Some findings count only together with a second sign from
   another layer; one that stays alone is kept on record, so "why was this
   not flagged?" has an answer too.
8. Before the match of a rule from a bundle is reported, Warden asks who
   signed the file: in the file, in a catalogue of Windows, or in the
   signature of its app package. If that is a publisher on the trust
   list, the match is put on record and not reported. Nothing else yields
   to a signature, and a file inside an archive is never asked about.
9. Files that could not be read, and files that could only be checked in
   part (too large, a password-protected member, a limit reached), are
   listed with the reason, never silently dropped. So is a file of more
   than 4 GiB, which a scan does not read. A folder that could not
   be opened is listed as a folder and counted apart: what is in it was
   not scanned, and nobody knows how much that is.

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/RULES.md](docs/RULES.md), [docs/HEURISTICS.md](docs/HEURISTICS.md),
[docs/TRUST.md](docs/TRUST.md), [docs/QUARANTINE.md](docs/QUARANTINE.md)
and [docs/SIGDB_FORMAT.md](docs/SIGDB_FORMAT.md).

## What Warden is not

- **Not a match for a commercial product's detection quality.** That quality
  comes from a research team and telemetry, not from engine design. Warden's
  signatures come from public feeds.
- **Not able to block a file before it runs.** That needs a kernel driver,
  which cannot be distributed without Microsoft's signature. Real-time
  protection, when it arrives, will detect and respond.
- **Not protected against an administrator.** User-mode self-protection
  stops unprivileged tampering, nothing more.

## Testing without malware

Warden is developed without writing, generating, modifying or handling live
malware. Tests use the EICAR file, harmless generated fixtures, published
detection rules and a public dataset that holds features and labels of
files, not the files.

One consequence is stated plainly wherever numbers appear: detection rates
on live samples are **not measured**, by design. What is measured is scan
speed, false positives on clean files, and how the heuristic score does on
the labelled feature records of the EMBER2024 dataset. See
[docs/TESTING.md](docs/TESTING.md).

## Benchmarks

[docs/BENCHMARKS.md](docs/BENCHMARKS.md) has the numbers and how they were
produced. In short, as of phase 5:

- **Speed.** A 16-thread desktop with Microsoft Defender running scans its
  System32 folder (27,646 files, 10 GB) from the file cache in 8 seconds
  with the default layers, heuristics included, and in 22 seconds with
  5,132 YARA rules as well. On two cores of a cloud container, a 7 GB Linux
  tree of small files runs at 800 MB/s with hash matching alone and at
  52 MB/s with the 5,138 rules of the full rule package; those two figures
  are from phase 2.
- **False positives of the heuristic layer:** none in 447,994 files that
  were expected to be clean, on a GitHub-hosted Windows runner and on a
  Windows 11 desktop in daily use, the 310,849 files of the desktop's
  installed programs included. (It judges the executables among them.)
- **False positives of the public YARA rules:** in the first runs, ten
  rules flagged 35 clean files among about 448,000 on the two machines,
  all as suspicious and none as malicious. Six of the ten are on
  the [exclusion list](rules/exclusions.toml), each with its evidence.
  The other four were generated by a tool, and for rules of that kind the
  verdict policy changed in phase 4: a match counts only together with a
  second sign. With them back in the bundle, no file was flagged in
  535,859 on the runner, the desktop and a Linux tree. A later scan of the
  desktop's programs with administrator rights reached 52,636 files more,
  and one of those was flagged: a file of the Microsoft Defender app, by a
  hand-written rule. With that rule on the list as a seventh, the scan
  flagged none of 311,415 files. Since phase 5 the rule is back in the
  bundle: Microsoft signed that file, and the match of a public rule in a
  file that a trusted publisher signed is recorded and not reported. The
  same scan with the rule in the bundle flags none of 312,347 files; the
  rule's match in that one file is on record with the reason.
  Across all runs,
  generated rules match 23 clean files on three machines, and all are on
  record with a clean verdict. Eight are the files that such rules had
  flagged before; the other fifteen came up after the change, and nothing
  had to be done about them. What the second sign costs in detection is
  not measured.
- **Who signed what.** On a GitHub-hosted Windows runner, Warden finds a
  signature of a trusted publisher for 97.5 % of the 8,760 executables in
  System32: for 19 % in the file itself, and for 78 % only through a
  catalogue of Windows. In the folder of the apps from the Microsoft
  Store it covers all 1,054 executables and 1,091 of 1,124 other files,
  1,505 of the two together through the signature of their package. Among
  the software installed there, 99 % of the executables are validly
  signed and 28 % are trusted: the trust list names two signing
  identities of Microsoft's and nobody else. A check takes 4 to 8 ms at
  the median, and 154 ms through a catalogue on a machine that is asked
  for the first time. A scan asks only about a file with a rule match
  that it would otherwise report, which was no file of 112,675 on that
  runner and one of 312,347 among the programs of a desktop. On that
  desktop, 13,440 files of other publishers' apps from the Microsoft
  Store are not trusted, although nearly all of them are signed under a
  root of Microsoft's: the list names signers, not roots.
- **Signatures that have to be turned down.** CI makes them: Windows'
  own tool calls a signed program with bytes added next to its signature
  "Valid", and one that is signed for "Microsoft Corporation" under a
  root made on the spot as well. Warden trusts neither, and says why.
- **What starts programs.** Reading every Run value, scheduled task,
  service, driver and Startup shortcut of a GitHub-hosted Windows runner,
  900 entries, takes the whole program 141 to 212 ms. On the desktop,
  with 1,099 entries and Microsoft Defender's real-time protection on, it
  takes 237 to 451 ms. In the virtual machine, with 930 entries and that
  protection on as well, it takes 193 to 207 ms, and two seconds the
  first time the program is started from the CD image. Putting one entry
  back takes a tenth of a millisecond for a Run value, 2 to 3 ms for a
  service and about 10 ms for a scheduled task, in a debug build on the
  runner.
- **Whether Windows really stops starting a quarantined program.** In
  the virtual machine a harmless program was registered in seven places
  and quarantined. After a restart Windows had started nothing and no
  entry was back. After a restore and another restart Windows had started
  it through each of the seven. All 22 checks of the script held, in two
  passes, and all 24 in a third that also ran the automated tests there.
  In the first pass one restart of the virtual machine never finished,
  and the machine was reset by hand. That machine does so with and
  without Warden: of twenty more restarts, one of each kind did not go as
  usual, two of the ten after Warden had run and two of the ten after it
  had not. Why is not known.
- **On a Windows 11 that was installed for the test**, with nothing else
  on it, no file is flagged: none of 153,317 with the built-in rule and
  the heuristic layer, and none of 153,370 with the 5,132 public rules as
  well. That machine's Defender blocked the rule bundle of the first run,
  as the desktop's did. A bundle keeps its contents under a cipher since.
  In the second run Defender left that bundle alone and blocked the old
  one, which the kit carried for comparison. No script of this project
  changes an antivirus setting.
- **The heuristic score on EMBER2024**, on the twelve weeks it was not
  fitted to: it flags 24.6 % of the malicious Windows executables and
  0.0056 % of the benign ones (15 of 269,813). Among programs it is 29.6 %;
  among libraries and .NET assemblies it is 1 % and less. Of 4,868
  malicious files that no antivirus product detected when they first
  appeared, it flags none.
- **Detection rate on live malware:** not measured, by design.

## Roadmap

[docs/ROADMAP.md](docs/ROADMAP.md) lists every phase with its exit
criterion. Phase 5, the last one that is done: Warden checks who signed a
file, so that a match of a published rule in a file from a trusted
publisher is recorded instead of reported; the quarantine leaves a file
that Windows itself signed where it is, and a driver that Windows loads
while it starts; and it removes the autostart entries that start a
quarantined file and puts them back on restore. The run in a virtual
machine, where Windows is restarted to see that it no longer starts the
program, and starts it again after a restore, was done on 2026-11-27 and
held. Phase 6 is under way: a service that a terminal without
administrator rights can ask for a scan, a history and schedules that
outlast a restart, and a quarantine that can take the file of a program
that runs. Its first piece is built: the service as a program in a
terminal, a scan through it with progress while it runs, and a cancel
that reaches it. It is not installed yet and serves only the user who
started it, or, started with administrator rights, the administrators.
The service gives up on a caller that stops talking or stops listening.
[The second piece](docs/ROADMAP.md#the-second-piece-as-planned) is
planned in four steps, and three are built. The service knows who is
calling, and a scan belongs to the user who asked for it; one that was
asked for with an administrator's rights is the administrators' alone.
A service that has more rights than its caller scans with the
caller's. And `warden service install` has Windows run it as the
system: on CI's Windows a second user got a scan of what was open to
it, and of nothing else, from a service that could have read all of
it. The installed service keeps two of the system's privileges,
listens where no user can, and reads its rules from a folder that no
user can write to. The fourth step is the piece's criterion, clause by
clause. On CI it is [gone through](docs/ROADMAP.md#the-fourth-step-so-far)
with a program that Windows starts for the second user. One clause
asks for requests that only the later pieces bring, and is not counted
as met. The run in a virtual machine, through a restart, has not been
made: its kit is written and has been rehearsed on CI.
[The third piece](docs/ROADMAP.md#the-third-piece-as-planned) is
planned in five steps, and the first three are built:
[the settings](docs/ROADMAP.md#the-third-pieces-first-step-as-built),
[the history of scans](docs/ROADMAP.md#the-third-pieces-second-step-as-built)
and [the folders that scans leave out](docs/ROADMAP.md#the-third-pieces-third-step-as-built).
The service keeps its settings in a small file that is replaced as a
whole, and the first setting is whether scans look inside archives. An
administrator changes it, a user reads it and is refused the change,
and who changed what is written down. A file of the service's state
that cannot be used does not stop the service and is not passed over
in silence, and the installed service uses no file that a user could
have changed, wherever it lies. A file there that even the system is
refused, which takes an administrator to make, does not keep it from
starting either: it begins a new log in the place of such a log, and
leaves settings and a record like that as they are, the settings until
an administrator changes one and the record until an administrator
removes it. Its reach ends at a file like that which is marked
read-only besides: that one an administrator has to remove, and the
service says so. On CI's Windows the setting was still there after
Windows had stopped the service and started it again. The reviews of
the step are [written up](docs/ROADMAP.md#the-third-pieces-first-step-as-built)
with what was done about each point. With the second step, every scan
through the service leaves a line when it starts, on the disk before
the scan begins, and one when it ends. `warden service history` shows
a user that user's own scans and an administrator everybody's, a scan
that the end of the service cut off is there as one that did not
finish, and one user's many scans do not push another's few out of
the file. On CI's Windows the installed service's process was ended
from outside in the middle of a scan, and the next start had the scan
as not finished; the second user was shown that user's own six scans
of ten, and could not read the files. With the third step, an
administrator names folders that scans through the service leave
out. A path says how a file was reached and not where it is, so a
scan asks the system where each open file really is, and an entry of
the list keeps which folder it means: by a number that the folder has
for as long as it exists, by who owns it, and by a mark that the file
system keeps with it. A review of the step as it was built showed
that a folder made by somebody else can have the first two, and CI's
Windows showed that the third can be carried by whoever may write
into the folder. So an entry ends with its folder: a scan that finds
the folder gone or replaced takes the entry out of the list, says so
to its caller, and leaves a line in the record of changes as the
service's own. A file that has a second name outside
of such a folder is read by that name. The service takes every folder that it is given and
says what it sees: who else can write into it, what it found below
it, and whether it is a whole drive or the folder of Windows itself.
A scan names what it left out, and one that came to nothing else
says "Nothing was scanned" and not "No threats found". On CI's
Windows the second user's scan left the folder out by the folder
above, by a drive letter of that user's own making and by the
folder's own name; a new folder and then a link that the same user
put where the folder had been were called what they are by the list,
that user's own scan read what the link leads to, and the service
took the entry out; and the list was there after Windows had stopped
the service and started it again. Of the fourth step, the scans on a
schedule, what an administrator sets is built: a scan for a time of
day, every day or on one day of the week, of everything or of named
folders, which the service keeps with where those folders really are.
Every user is shown when each schedule runs and how much it scans.
And the way by which such a scan, which reads with the service's own
rights and so goes by no path, still finds that a file belongs to a
signed app from the Store: by where Windows says that the open file
is. The scheduler itself is built, in
[two cuts](docs/ROADMAP.md#the-schedulers-second-cut-as-built): a
scan starts at its time, once, each place of its schedule by itself,
and every user is told when the last one ran, how it ended and how
many places it did not scan. A scan that the end of the service cut
off is run once more and no more often, a schedule whose scans keep
ending so rests for a week, and a scan that does not move for thirty
looks at the clock is given up, so that the next one has its turn.
The service that Windows runs has run its schedules by the computer's
own clock on CI's Windows: a scan for the minute after next, a folder
that a second user had replaced by a link, which was not scanned, a
signed app of the Store, and everything. That run also put a number to
a price that was known. The installed service asks nothing of the
network, so that a file cannot make the system call a server of the
file's choosing, and where Windows has nothing stored about a
signature's certificates the service clears no file by a signature:
of 169 signed files of that app, a rule that matches every file was
reported in all of them, and the same check with the network, asked
about three of them, called them trusted.
[What is done about that](docs/ROADMAP.md#open-decisions) is being
worked out: to ask the network only about a signature that holds and
is a listed publisher's. The branch is not merged, and none of it has run in the
virtual machine, so this is still for nobody but a test. For that
machine there is a second kit now,
[written and rehearsed on CI's Windows](docs/TESTING.md#the-second-kit-for-the-virtual-machine-rehearsed):
it shuts the machine down under a scan on a schedule, has it started
again by hand, and looks at what the service made of both. In the
rehearsal, where the service manager stops the service in the place of
a shutdown, the scan was run once more after the next start and to its
end. A review has read the script and run its reasoning through twelve
cases, with stand-ins where Windows and the service would be, and
what it found is in.

A trial for the phase's fourth piece then found a fault in what was
built. Since scans through the service walk on what is open, the
service had refused every scan on a stick, a card, a disc or the image
of a disc: the file systems of those do not answer the question that
it asked of what it had opened. It asks them
[the plain way](docs/ROADMAP.md#after-that-a-stick-and-a-disc) now,
and a test on CI's Windows scans through it on two such disks and two
images of a disc that Windows makes for the test.

[The fourth piece](docs/ROADMAP.md#the-fourth-piece-as-laid-out), a
quarantine for the whole machine in the service, is laid out and has
been read by a review. Its first step is that trial: a test that asks
Windows what it does wherever the layout counts on Windows, and prints
it. It has run on CI's Windows, on six kinds of medium, and
[the layout is set right by it](docs/ROADMAP.md#the-trial-as-run):
how a file is removed through its handle is not what was first laid
out.

[The first step of the building](docs/ROADMAP.md#the-fourth-pieces-first-step-as-built)
is there: `warden service quarantine add` has the service take a
file, and `list` and `info` show what it holds. The rule of the piece
is that a file leaves its place with the rights of whoever asked,
through something that is opened once, and that the service's own
rights change nothing outside the service's own folder. So the
service opens the file as the caller, for reading and deleting in the
same opening, and asks everything else of what it holds: where the
file really is, who signed it, its content, its removal. A user sees
that user's own entries and an administrator all, and somebody else's
entry is answered as one that does not exist. The store has limits,
so that one user cannot fill it for good. Right before a file goes,
the service tells its caller, and a caller that has gone away by then,
because the command was ended with Ctrl+C, keeps its file. On CI's
Windows the
installed service took a file for a second user, refused one that the
user may read and not delete, also through a junction that the user
had made, and left a file of Windows and a boot driver where they
were.

[A review read the step](docs/ROADMAP.md#the-review-of-the-first-step)
and found two faults in it, each by trying. The name of a copy was not
written through to its disk before the file was removed: with the
quarantine on one disk and the file on another, a power cut at the
wrong moment could have left neither. The same was so in the
quarantine of phases 4 and 5, and both are mended. And a program could
hold the service up by holding one small part of a file. Neither had
shown in a test: no test cuts the power, and none had held that part.

[The second step](docs/ROADMAP.md#the-fourth-pieces-second-step-as-built) is the way
back: `warden service quarantine restore` and `delete`, for a terminal
with administrator rights, whoever asked for the entry. A program
with the system's rights that puts files back where a user says is
how antivirus products have been made to plant files: the user has a
file quarantined, swaps its folder for a link into a folder of
Windows, and asks to have it back. So a user cannot ask at all, and
for an administrator the service opens the folder as that
administrator, from the top of its drive down, each folder from the
one above it and through no link, makes the file by one name from the
folder that it holds, and names it within that folder. A link where a
folder was ends the way and is named. The file comes back with what
was kept with it, never in the place of a folder or a link, and its
name is on its disk before its entry goes. What a power cut leaves of
a putting back is marked at the next start, without a look outside
the store; an administrator who asks for such an entry is told what
is at the place, and the next `restore` or `delete` takes away what
was left there. On CI's Windows the installed service refused the
second user in the same words whatever the user named, and refused
the administrator a file whose folder that user had swapped for a
junction into a folder that users may only read. The first run there
also found a fault: the service answered for a file a moment before
it had let go of it. And reading, not a run, found another, in both
steps: a program can hold a file so that Windows asks it before the
file is removed or renamed, Windows waits for its answer without a
limit, and the service waited with it.
[Each such call is given up after three seconds now](docs/ROADMAP.md#a-removal-and-a-naming-waited-for-a-program),
and on CI's Windows a test holds files that way and never answers,
with a plain removal beside the service's to show the wait.
[The review then read the step](docs/ROADMAP.md#the-review-of-the-second-step)
and found three things, each mended with a test. A file that is made
for a putting back and cannot be removed again was not named to
whoever asked on one of the ways out. The note of where a cut putting
back may have left a file could go with its entry unread. And a file
at the place that a program simply has open was answered as missing
rights, because Windows has one answer for both: the service asks
Windows now who has the file, and answers a file in use, with the
program named. What starts a file and stopping a program are the
steps after this one. Neither is built. For the first,
[three things were asked of Windows](docs/ROADMAP.md#before-the-third-step-three-things-asked-of-windows)
before any code takes something away from a real place that starts
programs: with a user's rights from the pipe on its thread, a program
that is the system as the installed service is was refused an
administrator's task and service, which it removed by itself
afterwards.

## How this project is built

Warden is developed with an AI agent, Claude. The agent writes the code,
the tests and these documents, and runs the checks; the commit log names
it as the author of its commits. What the project's author does:

- **The design decisions.** The agent proposes, the author decides. Each
  decision is in the [decision log](docs/ROADMAP.md#decisions) with its
  date, from the choice of libraries to which public rules are left out
  of the rule bundle.
- **Testing on real hardware.** The acceptance script and the scans run on
  a Windows 11 desktop and in a virtual machine with a fresh Windows, and
  what they measure is in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) next to
  the numbers from CI. Several false positives were only found there.
- **Review of each phase.** A phase is one pull request that says what
  can be run and what was measured. It is merged when the author has run
  it and accepted it, and no phase starts before that.

## Licence

Warden is released under the MIT License: see [LICENSE](LICENSE).

Two things it works with are other people's:

- The counts in [`calibration/`](calibration/) were computed from the
  EMBER2024 dataset by Robert J. Joyce, Gideon Miller, Phil Roth, Richard
  Zak, Elliott Zaresky-Williams, Hyrum Anderson, Edward Raff and James
  Holt ([paper](https://arxiv.org/abs/2506.05074),
  [dataset](https://huggingface.co/datasets/joyce8/EMBER2024)), which is
  published under the
  [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). The
  dataset itself is not in this repository.
- The YARA rules that a rule bundle is built from are not in this
  repository either. They belong to their authors and carry their own
  licences ([docs/RULES.md](docs/RULES.md)).
