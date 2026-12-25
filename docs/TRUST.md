# Who signed a file

A rule that was written to find malware describes byte patterns, and clean
software has byte patterns too. Sooner or later a published rule matches a
file of Windows or of a well-known program. For such a file there is better
evidence than the rule: a signature that says who the file comes from.

This document covers how Warden finds that signature, which publishers it
trusts and how one gets on that list, what a trusted signature changes
about a scan, and what it does not protect against. The code is the crate
[`warden-trust`](../crates/warden-trust); the measured numbers are in
[BENCHMARKS.md](BENCHMARKS.md#who-signed-what).

Signatures can only be checked on Windows. On Linux a scan says so in its
summary, asks nobody, and reports every match.

## Why

On 2026-11-20 a scan of a desktop's installed programs flagged one file of
310,910: `xpdAgent.exe` of the Microsoft Defender app, matched by
`RUSSIANPANDA_Purecrypter`, a rule that asks for little
([RULES.md](RULES.md#rules-that-are-left-out)). The file carries a valid
signature of Microsoft Corporation. Warden could not read it, so the only
remedy was to leave the rule out of the bundle, for every file on every
machine.

Leaving a rule out costs detection: the rule no longer finds what it was
written for either. A signature costs less. The rule stays, and its match
is set aside only in a file whose publisher is known and trusted.

That is how it went. The rule is back in the bundle, and on 2026-11-25
the same scan flagged none of 312,347 files: the rule matched
`xpdAgent.exe` as before, Warden found the signature of Microsoft
Corporation in the file, and the match went on record with that reason
([BENCHMARKS.md](BENCHMARKS.md#the-desktops-programs-with-the-rule-back-in-the-bundle)).

## A valid signature is not trust

A signature says two things: who signed the file, and that the file has not
been changed since. It does not say that the file is harmless. Malware is
signed too, with certificates that were bought under a made-up company name
or stolen from a real one, and such a signature is as valid as any other
until the certificate is revoked.

So Warden never asks "is this file signed?". It asks "did one of a few
named publishers sign this file?", and a valid signature of anybody else
changes nothing.

## Three routes to a signature

A file on Windows can be signed in three ways. A check that knows only the
first misses most of Windows: on a Windows runner in CI, 19 % of the
executables in System32 carry a signature that Warden trusts, and another
78 % are vouched for in a catalogue
([BENCHMARKS.md](BENCHMARKS.md#by-which-route)).

| Route | Where the signature is | What it is typical of |
|---|---|---|
| Embedded | Inside the executable, in a table at its end | Applications, and the parts of Windows that are needed before the catalogues can be read |
| Windows catalogue | In a catalogue: a signed list of file hashes that Windows keeps in `System32\CatRoot` | Most files of Windows itself, which carry nothing |
| Package | In `AppxSignature.p7x` in the folder of an app package | The files of apps from the Microsoft Store, under `C:\Program Files\WindowsApps` |

Warden tries them in that order and stops at the first that finds a
signature of a publisher on the list. `warden trust check` tries all three
and shows what each found.

### Embedded

Windows checks the signature, through `WinVerifyTrust`. Warden does one
thing first that Windows does not do by default.

The table that holds the signature cannot be covered by the signature: the
signature is in it. Bytes added inside that table leave the signature
valid. Windows has had a stricter check since 2013, and it is still
something an administrator has to switch on
([CVE-2013-3900](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900)):
switched on, it makes existing software that keeps data there count as
unsigned. A malware campaign that was described in January 2022 used the
gap: it added a script to a library that Microsoft had signed, the
signature stayed valid, and a tool of Windows ran the script
([Check Point Research](https://research.checkpoint.com/2022/can-you-trust-a-files-digital-signature-new-zloader-campaign-exploits-microsofts-signature-verification-putting-users-at-risk/)).

Warden reads the table itself, without Windows, before it asks about the
signature. The table has to hold exactly one signature, the signature has
to fill its entry up to the padding that the format calls for, and the
table has to be the last thing in the file. Anything else and the file's
signature does not count. This is done in
[`sigarea.rs`](../crates/warden-trust/src/sigarea.rs), with no `unsafe`
code and with its own fuzz target.

CI makes such a file to test with: a signed program with forty bytes added
inside the table. On the hosted runner, a Windows Server 2025, PowerShell's
`Get-AuthenticodeSignature` calls it "Valid". Warden says that bytes follow
the signature inside its entry, and does not trust it.

### Windows catalogue

Windows works out the hash by which its catalogues list a file, finds the
catalogues that list that hash, and checks the signature of the catalogue.
Warden asks for all of that through the catalogue functions of Windows and
`WinVerifyTrust`, with SHA-256 first and SHA-1 for older catalogues.

The hash a catalogue lists is the same kind of hash an embedded signature
covers, so it leaves the signature table out as well. A file that is listed
in a catalogue stays listed when somebody adds a signature table to it with
anything in it. So Warden looks a file up in the catalogues only if it has
no signature table at all.

### Package

Windows unpacks an app from the Microsoft Store into a folder of its own,
and the files in it are not signed one by one. Two files in the folder
carry the signature of the whole package:

- `AppxBlockMap.xml` lists every file of the package with its length and
  the SHA-256 of each 64 KiB block of it.
- `AppxSignature.p7x` is the signature. What it signs is a short list of
  digests, and one of them is the SHA-256 of the block map.

A file is covered if its blocks hash to what the block map says, the block
map hashes to what the signature says, and the signature holds. Warden does
the first two steps itself, which is arithmetic, and asks Windows about the
third with the very bytes it read. Every byte of the file is covered this
way, so this is the one route that also works for a file that is no
executable.

Three files of a package are not in its block map, because they are what
describes it: the block map itself, `[Content_Types].xml`, and
`AppxMetadata\CodeIntegrity.cat` where a package has one. The signature
names each of them by a digest of its own, the SHA-256 of the whole file,
and Warden compares. That leaves one file of a package that nothing covers:
`AppxSignature.p7x`. A signature cannot cover itself.

Both files lie in a folder that anyone with the rights may have written to,
so they are read with a limit on every size, the block map is parsed only
after Windows has accepted the signature, and a block map with a document
type declaration is refused.

A package is found by names: by the folders above a file, and by the two
files' names in one of them. The check goes there only where the scan
that asks says that it may, which is every scan that reads with the
rights of whoever asked for it. A scan that reads with more rights than
the people who can write where it scans goes by no name, since whoever
may write there could lead a name elsewhere. A scan that the service
starts on a schedule is of that kind, and no other scan is.

For such a scan there is a second way to a package, which a program
hands to the check if it has one: **by where the open file is.** The
service has it, and its programs hand it to the check: a scan on a
schedule goes that way, and no scan that a caller asks for does. The
open file is asked where it is, which is the system's answer and nobody's
text. The folders on that way are opened from the top of the volume,
each by its name from the one before it, as what it is and through no
link, and each only to be told about it. The two files are asked for by
their names from the file's own folder upwards, as a scan opens a file
from an open folder: the first folder that has both is the package,
nothing above it is asked, and 32 folders are asked at the most, as by
names. The check is handed the two files open, with the names that
lead from the package's folder to the file, and holds what they say
against the bytes that were scanned, exactly as on the other way: the
signature has to hold and to lead to a publisher of the list, the
block map has to be the one that was signed, and the file's blocks
have to be in it under those names.

| What is under one of the two names | What the search does |
|---|---|
| Nothing | This folder is no package, and the search goes on upwards |
| A folder, or on Windows a link that was made as a folder's, wherever it leads | The same: it is not the file, and nothing is gone into |
| A link that was made as a file's, and on other systems any link | The search ends with no package. The link is not gone through |
| Something that the system refuses, or a file that another program holds | The search ends with no package |
| A file whose content is not on this disk | The search ends with no package, and nothing is read through what was opened |

Before either name is asked for in a folder, the folder itself is
asked whether its content is kept elsewhere, as a folder is that a
cloud service fills in. At such a folder the search ends, and no name
is asked for in it: a name that is not there can be a question to that
service, which answers when it likes. A scan does not go into such a
folder, so this is about the folders above where a scan starts, which
no listing has shown it.

Where the search ends, the finding stays, and its reason says where
the search ended and why: "the search for the file's package ended
before it came to one", and then the name, how many folders above the
file's it was asked for, and what was found there. No name of a folder
is in it.

The two names are asked for as they are written, in a layer of Windows
that can tell upper and lower case apart. As Windows is set up unless
somebody changed it, it takes the two for the same there as well: a
review opened both files so in each of 177 packages that a person had
installed, and 9 of them write the names in other letters. On a
Windows that was told to tell the two apart, such a package is
probably not found on this way, and a finding in it stays: that was
not tried.

Between the question whether a file's content is on this disk and the
reading of it, the content can be moved away, and the reading would
then fetch it. The scan of any file has the same moment.

In two of the rows this way is stricter than the search by names, on
purpose. That one goes through a link and asks whether a file is at
its end, and reads every refusal as a name that is not there, so it
goes on where this one ends.

Nothing is remembered on this way. What a package is worth is read
anew for every file that is asked about, where the search by names
keeps it for the next file of the same folder.

Where a program has no such way, a scan that goes by no name looks for
no package, and where nothing else vouches for a file, the reason says
"a package was not looked for, because this scan goes by no name".

### Files that are no executables

A signature inside a file is only looked for in Windows executables, and
only those are looked up in the catalogues. Scripts and installer packages
can be signed as well, each format in its own way, and for those Warden
could not say which part of the file the signature leaves uncovered. A file
that is no executable can be trusted as part of a package and no other way.

## The same bytes

The check has to be about the bytes that the scan read, and the file
must not change while the check lasts. A path does not give that. It is
gone through anew every time something is opened by it, so between the
scan's reading and the check the file at a path can be another one,
with a good signature, and be the first again afterwards. And the usual
opening of a file by its path can be kept waiting by another program
for as long as that program likes.

So a scan does not hand the check a path. It hands over the file as it
read it, still open, and the check goes by that:

- It has the system open that same file once more, from the open file
  and by no name. What is opened so is the file that was read, whatever
  has its name by now. On Windows this is one call of the layer below
  the usual one.
- That second opening shares the file with readers only. Until the
  check is done, nobody can open the file to write to it, to rename it
  or to delete it, and if somebody has it open in such a way already,
  the opening is refused and the check says that it could not be made.
- It does not wait for another program. A file that a program holds
  back is said to be held, the check could not be made, and the finding
  is reported.
- The check computes the SHA-256 of what it reads through that opening
  and compares it with the SHA-256 the scan computed. If they differ,
  the file is not trusted. Windows is asked through the same opening.

For a scan that reads with rights that it was handed, the second
opening is made with those rights on: Windows asks who is asking at
every opening, also when a file is opened from itself.

The check that somebody asks for by naming a file, with
`warden trust` or before a quarantine, opens the file by that path,
shared with readers only, with the rights of whoever runs the program.

This is the one place where Warden keeps other programs from writing to a
file, for as long as one check takes. A scan asks about very few files, see
[below](#what-a-trusted-signature-changes).

## What Windows is asked

Whether a signature holds is a question for Windows, which owns the
certificates and the rules. Warden does not rebuild any of that. For each
route it calls `WinVerifyTrust`, with no user interface, after the
catalogue functions of Windows have found the catalogue where one is
needed. From the answer it reads:

- **who signed**: the name and the organisation in the signer's
  certificate, and the chain of certificates up to the root, each with its
  SHA-256;
- **whether the chain ends in one of Microsoft's own roots**, by Windows'
  own check of the root's key
  (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`). A root that somebody installed
  under Microsoft's name does not pass it, because it has another key;
- **whether revocation was checked** for every certificate below the root.

Windows takes a name beside the open file that it is to read. It reads
the file through what is open, and the name picks one thing: for kinds
of files that Windows tells by the ending of their name, scripts for
one, which of its readers of signatures looks at the file. A signed
program that is called a script is read as a script, and its signature
does not fit: a review of this project tried that, and CI's Windows
showed the same. So Warden tells Windows one name of its own for every
file, `checked.exe`, which says no more than what Warden has seen for
itself before it asks, that the file is a Windows executable. The
file's path does not reach Windows.

All of this is in one module,
[`windows.rs`](../crates/warden-trust/src/windows.rs), the only one in the
crate with `unsafe` code.

## The trust list

[`trust/publishers.toml`](../trust/publishers.toml) names the publishers
Warden trusts. It is compiled into the program: whoever can write next to
`warden.exe` cannot add a publisher. `warden trust list` prints it, and
every scan report carries its SHA-256.

### What an entry holds

```toml
[[publisher]]
name = "Microsoft Corporation"
common_name = "Microsoft Corporation"
organization = "Microsoft Corporation"
anchor = "microsoft-root"
signs = "Microsoft's own applications, ..."
reason = "A rule written by hand flagged a file of the Microsoft Defender app ..."
added = 2026-11-21

[[publisher.evidence]]
file = 'C:\Program Files\WindowsApps\Microsoft.6365217CE6EB4_...\MicrosoftSecurityApp\xpdAgent.exe'
sha256 = "86f95974cb32af876d64a85b647b042e5aa3d215d8daff481d1f876b1373a8ec"
route = "embedded"
seen = 2026-11-21
machine = "Windows 11 desktop"
```

An entry is a signing identity, not a company:

- `common_name` and `organization` are the two fields of the signer's
  certificate that say who it is for. Both have to match exactly.
- `anchor` is what ties those names to somebody who was checked. A name
  alone is worth nothing: anyone who runs a certificate authority of their
  own can issue a certificate that says "Microsoft Corporation". The anchor
  is either `"microsoft-root"`, which means the chain ends in one of
  Microsoft's own roots by Windows' check of the root's key, or
  `"sha256:..."`, a certificate that has to be in the chain: the
  publisher's own, the one of the authority that issued it, or the root.
- `operating_system = true` marks an identity that signs the operating
  system itself. A scan does nothing with it. The quarantine goes by it:
  [a file with such a signature stays where it is](QUARANTINE.md#the-guard)
  unless it is taken on purpose. Only an entry with the anchor
  `"microsoft-root"` can carry the mark, and an entry without it is not
  the operating system.
- `revocation_hosts` names the computers that may be asked for the lists
  of revoked certificates of this identity's chain, by
  [a check that asks about listed signers](#a-check-that-asks-about-listed-signers):
  full names in lower case, with a port only where it is not the usual
  one. An entry without it has nobody asked. A computer gets on here as
  a publisher gets on the list, by being seen: in the certificates of a
  real file.
- `signs` says in words what this identity is used for, and what it is not.
- `reason` says why the entry is there: which false positive it answers.
- `evidence` is at least one real file that was seen with such a signature:
  its path, its SHA-256, the route, the day and the machine, and a note on
  how it was read where that helps.

An entry without evidence is refused, and so are a field the format does
not know and a second entry for the same names and anchor. A test loads the
list in this repository, so a mistake in it fails in CI.

A signature that carries the two names of a listed publisher without the
chain is somebody else's, and the file is not trusted. `warden trust check`
then says which chain the list asks for, so that the answer does not read
"Microsoft Corporation is not on the list".

### Who is on it

Two signing identities, both Microsoft's, both added on 2026-11-21:

| Publisher | Names in the certificate | What it signs | Evidence |
|---|---|---|---|
| Microsoft Corporation | name and organisation "Microsoft Corporation" | Microsoft's applications, and the packages of the apps Microsoft itself publishes in the Microsoft Store | `xpdAgent.exe` of the Microsoft Defender app on a desktop; `pwsh.exe` of PowerShell 7 on the CI runner |
| Microsoft Windows | name "Microsoft Windows", organisation "Microsoft Corporation" | Windows itself: its system files, through the catalogues and in the file | `ntdll.dll`, which carries its signature, and `whoami.exe`, which a catalogue lists, on the CI runner |

For both, the chain has to end in one of Microsoft's own roots. Microsoft
Windows is the one that is marked as the operating system.

Microsoft signs under many more names than these two, and they are not on
the list: ".NET" for the .NET runtime, "Microsoft Windows Hardware
Compatibility Publisher" for other companies' drivers, "Microsoft 3rd Party
Application Component" for other people's code that Microsoft ships. A
chain that ends in a root of Microsoft's says that Microsoft signed, not
that Microsoft wrote the code. How many files each of those names signs on
a Windows machine is in
[BENCHMARKS.md](BENCHMARKS.md#who-is-not-on-the-list).

The apps of other publishers in the Microsoft Store are the plainest
case. The Store signs a package with a certificate that names the app's
publisher and chains to a root of Microsoft's. On a desktop, 13,440 files
sit in packages whose signer the list does not name, nearly all of them
under a root of Microsoft's, and none of them is trusted: the list names
signers, not roots ([BENCHMARKS.md](BENCHMARKS.md#on-the-desktop)).

### How a publisher gets on the list

The list is narrow on purpose. Every entry is a publisher whose key, if it
is stolen, signs malware that a published rule will no longer report.

1. **There has to be a false positive.** A rule from the bundle flagged a
   clean file of this publisher in a run over clean software
   ([TESTING.md](TESTING.md#false-positives)). Nobody gets on the list
   because their software is popular.
2. **The signature is read with Warden**: `warden trust check FILE` shows
   the route, the two names, the chain and whether revocation was checked.
3. **The anchor is chosen as narrow as it can be**: for anybody but
   Microsoft, the SHA-256 of the publisher's own certificate or of the
   issuing authority's, not a root that signs for thousands of companies.
   A certificate that is pinned by its SHA-256 has to be pinned again when
   the publisher renews it; that is the price, and it is paid on purpose.
4. **The entry is written with the evidence**, in a commit of its own that
   says which run flagged which file.
5. **The run is repeated**, and both results go into
   [BENCHMARKS.md](BENCHMARKS.md).

A publisher comes off the list the same way it came on: with a commit that
says why. A stolen key is reason enough.

Where the choice is between the trust list and the
[exclusion list](RULES.md#rules-that-are-left-out), the trust list comes
first. An exclusion takes a rule away from every file; a trusted publisher
takes its match away from that publisher's files only. The exclusion list
is for rules that flag clean files nobody on the trust list signed.

## Revocation and the network

A certificate authority revokes a certificate when its key is stolen or
was obtained by fraud. A check that does not ask about revocation trusts
such a key for as long as the certificate runs.

Windows is asked to check every certificate of the chain below the root. It
looks in what it has stored from earlier checks, and where it has nothing
it asks the certificate authority over the network. If it cannot find out,
because the machine is offline, or the answer does not come, or a
certificate names no place to ask, the signature does not count, even if it
is of a publisher on the list. The finding is then reported, and it says
that revocation could not be checked.

This is the strict choice. Windows itself is more lenient and accepts a
signature whose revocation it could not check. Warden errs on the side of
reporting: what is at stake is whether a rule match is shown, and showing
one too many is the smaller mistake.

`--offline` keeps Windows from using the network. Only what it has stored
is used then, and a certificate it knows nothing about counts as not
checked.

The service that Windows runs never has Windows ask: the address that
Windows would call comes out of the file that is scanned, and the
service would call it
[as the computer](ARCHITECTURE.md#with-the-callers-rights). What
Windows has stored is little for the account that such a service runs
as, and what going by that alone costs was seen on CI's Windows. A
scan on a schedule found a signature of a listed publisher to hold for
169 files of an app of the Store, the app's own signature of Microsoft
Corporation for at least 165 of them, and cleared none, each for the
reason `revocation_unknown`; the same check with the network, asked
about three of those files by the test's own process, called them
trusted. So the service has a way of its own between the two, which is
next, and a setting that says whether it goes that way. At the end of
a scan on a schedule the service's log says whom the check asked, how
many files it vouched for, and why not for the others.

### A check that asks about listed signers

A third way between the two, for the service that Windows runs. It is
built on a branch of its own, with
[how it came to be so](ROADMAP.md#a-signature-in-the-installed-service-as-laid-out),
and that branch is not merged yet.

Windows is asked about a signature with what it has stored, as on the
offline way. Only where that finds a signature that holds, of a
publisher on the trust list, and Windows cannot say whether a
certificate of the chain was revoked, is anybody asked: for each
certificate of the signer's chain below the root, the check fetches
the list of revoked certificates that the certificate's issuer keeps,
from where the certificate says that it is, and hands it to Windows,
which says whether the certificate is on it. If none is, the signature
counts. If one is, the signature does not hold. If nothing can be
found out about one of them, the file is `revocation_unknown`, as
before.

Windows itself fetches nothing on this way.
[A trial on CI's Windows](TESTING.md#what-windows-asks-about-a-certificate-tried)
went before it, and showed what Windows' own fetcher does with the
rights of whoever asks: asked about a signature, it also asks about
the certificates of the signature's time stamp, which come with the
file; it goes where an address sends it on to; it reads on after its
question is over, into the memory of the process that asked; and at
the computer's own number it offers a login. So the request is the
check's own. It goes to a computer that the publisher's entry on the
trust list names and nowhere else, follows nothing, has no login to
offer, takes a megabyte at most, and names no file, no certificate and
no program. What comes back is bytes until Windows has called them a
list: Windows checks that the certificate's issuer signed it, that it
is in its time, and that it is a list for this certificate.

Two things are different from what Windows does when it asks by
itself, and both are on the careful side:

- **Where the check asks, revoked now is revoked.** A certificate that
  is on the list which the check fetched costs the signature its
  standing, whenever the signature was made. Windows lets a signature
  stand that was made before its certificate was revoked, by the day
  that the list gives; and where Windows has the list stored itself,
  nobody is asked, and that rule of Windows' is the one that holds. So
  one file can be told two things: trusted on a computer where Windows
  knows the list, and not on one where the check had to ask. The
  computer that knows less is the stricter one, and nothing is cleared
  by this that is not cleared today.
- **Lists only.** Some authorities answer about one certificate at a
  time in place of keeping a list, or beside it. Such an authority is
  not asked. A certificate that names no list at a computer of the
  trust list is not found out about, and its file is left as it was.

And one thing it does not do: go against Windows. A computer can be
set so that Windows turns a signature down when it cannot find out
whether a certificate was revoked. Windows does not say then what
exactly it missed, so the check asks nobody about such a signature,
and the file is left as it was.

What a question came to is remembered for a quarter of an hour, and
"not revoked" no longer than the list that said so is in its time. A
chain has six seconds for all of its questions.

**With the service's own rights.** A scan that a caller asked for is
read with the caller's rights, which the service has on around each
opening and at no other time. The question about a certificate is not
one of those moments, and the check does not take that on trust: it
looks at its thread before it asks, and a thread that has anybody's
identity on asks nobody. The request would otherwise be the caller's
errand at the publisher's computer, and Windows would judge the list
as the caller.

**The setting.** Whether the installed service goes this way is a
setting, `revocation_lists`, which an administrator changes and every
user may read:

```text
warden service set revocation-lists off
```

Switched off, the service asks nothing of the network, as with
`--offline`: its scans then have the check that every scan of the
service had before there was this way, and the check that fetches is
asked about no file. A scan reads the setting once, when it starts,
and goes one way from its start to its end, so no report is half of
one and half of the other: a scan that runs when the lists are
switched off goes on asking to its end, and the answer to the command
says so. As the program comes, the setting is on, and `warden service
install` says that, with the computers that may be asked. `warden
service status` says how the service is set and whom its check asks,
and so does every report: [below](#in-a-report).

One thing holds the setting back. If the file that the settings are
kept in cannot be used, what it held is not known: somebody may have
switched the lists off in it. The lists are off then, the setting is
shown as off, and the service says why. They stay off when an
administrator changes another setting, which the answer to that change
says, and they are on again when an administrator switches them on:

```
warden service set revocation-lists on
```

The setting is the installed service's. A service in a terminal has
the one way that it was started with, which is Windows' own unless
`--offline` was given, and where that is another way than the setting
says, the service says so in its notes.

## What a trusted signature changes

One thing: the match of a rule that came with a rule bundle is recorded and
not reported.

| Finding | With a trusted signature |
|---|---|
| A hash match against the signature database | Reported, as always. A hash names one exact file, and no signature makes that file something else |
| The match of a rule that is part of the program | Reported |
| The match of a rule from a bundle | Recorded with low confidence, with the publisher and the route as the reason. It does not change the verdict, and it is no second sign for a finding of another layer |
| A finding about the structure of an executable | Reported |

Warden cannot tell a published rule in a bundle from one its user wrote, so
all rules of a bundle are treated alike.

The check is asked only when it matters: when a file has a match of a
bundle's rule that would otherwise be reported. Most files have no finding
at all and are never asked about, and the report says how many were. In
the scans of 112,675 files on a Windows runner that was none; where it is
asked, a check takes a few milliseconds, or a tenth of a second and more
through a catalogue on a machine that has not been asked before
([BENCHMARKS.md](BENCHMARKS.md#what-a-check-costs)).

Two kinds of content are never asked about:

- **A file inside an archive.** Its bytes are not a file on disk, and the
  signature of the archive around it does not cover it for certain, see
  [Limits](#limits).
- **Bytes that were handed to the engine in memory.** There is no file to
  ask about.

### In a report

A scan report (from schema 5 on) and a false-positive result (schema 4) carry:

- `trust_check`: whether signatures could be checked, the SHA-256 of the
  trust list, how many publishers are on it, and, from schema 10 on,
  whom the check asked whether a certificate was revoked (`network`):
  `never` for nobody, `listed_signers` for the lists of listed
  publishers, fetched by the check itself, or `as_the_system_sees_fit`
  where Windows asked. A scan that asked nobody vouches for fewer
  files than one that asked, on the same computer and on the same day,
  and its report says which it was;
- `trust_checks` and `files_trusted`: how many files were asked about, and
  how many of them a trusted publisher had signed;
- `trust` on each file that was asked about: the publisher and the route,
  or the reason the file is not trusted;
- `yields_to_trust` on each finding that would have yielded.

A file whose match yielded keeps a clean verdict and is listed among the
files with findings on record, so "why was this not flagged?" has an
answer.

## The commands

```text
warden trust check FILE...     who signed these files, route by route
warden trust list              the publishers that are part of the program
warden trust survey FOLDER...  check every file and count
```

`check` exits with 1 if a file is not trusted. `survey` counts files and
executables by publisher and route, by reason where a file is not trusted,
and how long a check takes. It names no signer that is not on the list
unless `--signers` is given, and no file unless `--examples` is: a survey
of a private machine shows which programs are installed on it.

`warden scan`, `false-positives` and `bench` check signatures unless
`--no-trust` is given.

`warden quarantine add` asks the same check another question: whether a
file is part of Windows. It leaves such a file where it is
([QUARANTINE.md](QUARANTINE.md#the-guard)).

## Limits

- **A stolen or abused key of a listed publisher.** A file signed with it
  is trusted until the certificate is revoked and Windows learns of it.
  That is what the list being short is for.
- **Data inside the signature itself.** Warden makes sure the table holds
  one signature and nothing beside it. A signature is itself a structure
  with parts that it does not cover, such as timestamps and further
  signatures, and data can be put there without breaking it. A rule match
  on such data in a trusted file is set aside like any other. The program
  in that file is still the publisher's and does nothing with the data;
  something else has to read it, and that something is a file of its own.
- **Archives.** For the reason above, a signed file can hold an archive
  that its signature does not cover. So nothing inside an archive is ever
  trusted because of the file around it, and a match there is reported.
- **A trusted program that is used for something bad.** A signature says
  who made a program, not what it is being used for. Tools of Windows are
  used in attacks all the time. Warden's rules do not report the tool; this
  check would not either.
- **Files with a signature table that a catalogue lists.** They are not
  looked up in the catalogues, so they are trusted only if their own
  signature is of a publisher on the list.
- **Files that are no executables**, outside a package: signed scripts and
  installer packages are not recognised as signed.
- **A file that another program has open to change it, or holds back.**
  It cannot be opened for the check in a way that keeps it as it is, so
  it is not checked, and its finding is reported.
- **Packages, in a scan that goes by no name.** See
  [above](#package): such a scan comes to a package only by where the
  open file is, in a program that has that way: the service has it,
  for its scans on a schedule. Where the search ends early, at a link, at a
  refusal or at a file that is held, a file of an app from the Store
  that a rule matches is reported.
- **Machines that are offline.** Without stored answers about revocation,
  no signature counts.
- **A list of revoked certificates on its way**, for
  [a check that asks about listed signers](#a-check-that-asks-about-listed-signers).
  The lists are fetched over plain HTTP, as the certificates name
  them, and somebody on the way can answer in the authority's place. A
  list of such a one's own making counts for nothing: Windows takes a
  list only if the certificate's issuer signed it. Two things are
  left. A list can be held back, and then the file is left as it was.
  And an older list of the same issuer can be sent that is still in
  its time, in which a certificate that was revoked since is not named
  yet. How long that works is the issuer's to say, and some say
  nothing: of the lists that Microsoft's computers served
  [on CI's Windows](TESTING.md#a-check-that-asks-about-listed-signers),
  one names no day on which it runs out. Such a list never grows too
  old to be taken. Windows' own fetching has both limits. One thing
  more is Windows' own way and is left so: a list whose time has not
  come yet is taken as one that is in its time.
- **The other two ways still ask through Windows.** `warden scan`,
  `warden trust` and the service in a terminal have Windows ask the
  network, in their own process and as whoever started them. Windows'
  fetcher goes where an address sends it on to, as above. The process
  ends with the scan, or is one that a person started and watches.
- **A computer that reaches the network only through a proxy** gets no
  answer on the way that asks about listed signers: its request goes
  straight to the computer that is named.
- **The certificates of a time stamp.** A signature carries a time
  stamp, which says when it was made, and the time stamp has a chain
  of certificates of its own. Whether a chain was checked for
  revocation is read off the signer's chain alone, in every scan.
  Windows itself asks about the time stamp's certificates when it is
  asked with the network, and
  [on CI's Windows](TESTING.md#what-windows-asks-about-a-certificate-tried)
  it called a signature good where it knew the signer's chain and not
  the time stamp's. So a time stamp whose authority's certificate was
  revoked can go unnoticed where Windows has nothing stored about it,
  and a check that asks about listed signers does not ask about it
  either. To use that, somebody needs the stolen key of a publisher on
  the list and the key of such an authority as well. Closing it is
  [a piece of its own](ROADMAP.md#a-signature-in-the-installed-service-as-laid-out).
- **The machine's own Windows is believed.** Whoever controls Windows as an
  administrator controls what it answers. Such a program does not need to
  hide from a rule match.
- **Windows only.**

## How it is tested

Without Windows, with a stand-in that answers for it; with damaged input
for the three readers; and on Windows in CI against signatures that are
made there for the purpose, including the ones that have to be turned down.
See [TESTING.md](TESTING.md#signatures). What a scan hands to the check,
and what the second opening of a file is on Windows, is in
[the tests of the check in a scan on what is open](TESTING.md#who-signed-a-file-in-a-scan-on-what-is-open).
