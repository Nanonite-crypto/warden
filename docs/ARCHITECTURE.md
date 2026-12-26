# Architecture

This document describes the design Warden is being built towards and marks
what exists today. The phases are in [ROADMAP.md](ROADMAP.md).

**Implemented so far (phases 1 to 5, and part of phase 6):** the
engine library, the signature database, hash matching, YARA rules, zip
scanning, the heuristic layer, a verdict policy in which a finding can
depend on a second sign and can yield to a trusted signature, the
quarantine with the entries that start a file, the check of who signed a
file, the command-line tool, and the service as a program in a terminal
that the command line can ask for a scan. Of the service that Windows
runs for every user, what makes it safe is built and tested, and
installing it is not: it knows who is calling, and it scans with the
caller's rights.

## Scope

Warden is a second-opinion scanner for Windows that runs next to Microsoft
Defender. It is a portfolio project, and its goal is depth in the scan
engine, a clean architecture and measured results, not feature parity with a
commercial product.

What a product such as Malwarebytes has and Warden will not:

- **Threat intelligence.** A vendor's detection quality comes from its
  research team, its telemetry and constant updates. Warden's signatures come
  from public feeds, so its coverage will trail a vendor's by a wide margin.
- **Kernel components for distribution.** Blocking a file before it runs,
  behaviour-based ransomware protection, exploit protection, web filtering
  and rootkit scanning all need kernel drivers. Distributing one requires
  Microsoft's signature, which requires an EV certificate.
- **Protected-process status and Security Center registration.** Both are
  reserved for vendors in Microsoft's Virus Initiative, which is for
  commercially available products.

What Warden does instead is stated as a threat model: it resists
unprivileged malware and casual tampering, detects modification of its own
files, and does not resist an attacker with administrator rights.

## Processes

```mermaid
flowchart TB
    app["Desktop app<br/>Tauri + React, user rights"]
    cli["CLI<br/>benchmarks, scripts, CI"]
    pipe(["Named pipe IPC<br/>requests down, events back"])
    subgraph service["Core service: Windows service running as SYSTEM"]
        jobs["Job manager"]
        engine["Scan engine<br/>hash, YARA, PE, ML"]
        vault["Quarantine vault"]
        realtime["Real-time monitor"]
        store["Data store<br/>signatures, history"]
        remediation["Remediation"]
        isolation["Remote access isolation"]
        realtime --> jobs --> engine --> vault --> remediation
        store --> engine
        isolation --> vault
    end
    events["Windows event sources<br/>file changes, process starts, connections"]
    app <--> pipe
    cli <--> pipe
    pipe <--> service
    events --> realtime
    events --> isolation
```

- **Core service** (phase 6, begun). A Windows service running as SYSTEM.
  It owns the engine, the signature store, the quarantine vault,
  remediation, the real-time monitor, remote access isolation and all
  state. Anything that needs privilege, or must keep running with nobody
  logged in, lives here. What exists of it is the program that scans
  for its callers, in a terminal or [installed](#installed): see [the
  service and its callers](#the-service-and-its-callers).
- **Desktop app** (phase 7). Tauri with a React front end, running with the
  user's normal rights. A thin client with no engine code; it cannot delete
  or restore anything by itself.
- **CLI** (phase 1, exists). The same engine linked directly, for
  benchmarks, CI and scripting. It is also the service's first caller:
  `warden service scan`.

The processes talk over a local named pipe with length-prefixed JSON:
requests go down, progress and detection events come back. The service
treats every client as untrusted and checks each request against the
caller's Windows token. Anything that weakens protection (restoring from
quarantine, adding exclusions, switching real-time protection off) needs an
elevated caller.

## The service and its callers

**What exists (phase 6: the first piece, the second but for its run in
a virtual machine, and the first three of the third piece's five
steps):** the service as a program that runs in one of two ways, and
the command line as its first caller: `warden service scan` and
`status`, and for [what the service keeps](#what-the-service-keeps),
`settings`, `set`, `changes`, `history` and `exclusions`.

- **In a terminal**, `warden-service run --console`: with the rights of
  whoever started it, for callers that have those rights. Nothing is
  installed.
- **[Installed](#installed)**, on Windows, `warden service install`:
  Windows starts it with the computer, with the system's rights, for
  every user who is logged on. It knows its callers, and it reads [with
  the caller's rights](#with-the-callers-rights) and not with its own.

The installed one keeps its settings from one run to the next, with a
record of who changed them, a history of its scans, the folders that
its scans leave out, and a log. The one in a terminal keeps its
settings, its history and those folders if it is given a folder for
them, and nothing if it is not.

### The conversation

A caller connects to the service's endpoint: a named pipe on Windows, and
a Unix socket elsewhere, which is what the tests on other systems use.
What goes over it is frames, and in each frame one message.

- **A frame** is four bytes of length, least significant first, and then
  that many bytes: at least one, at most a mebibyte. A length outside of
  that ends the conversation, and no memory is set aside for a length
  before the bytes arrive.
- **A message** is one JSON object whose `type` says what it is. The
  caller's first message is `hello` with the version of the protocol it
  speaks. The service answers with its own `hello`, or with `refused` and
  the versions it speaks. The version is 4. It counts up with every step
  of the work that adds requests, so that two builds never say one
  number and mean different things, and the two programs are installed
  together.

| Caller | Service |
|---|---|
| `scan`: these paths | `accepted` with the scan's job number; then `progress` a few times a second and `detection` for each file as it is found; then the report, as `report_part` as often as it takes and `finished`. With `finished` comes what the service has to say that the report cannot: how many folders of the list of what scans leave out the scan did not leave out, and how many the service took out of that list |
| `cancel`: that job, over another connection | `cancelled`, and whether such a scan was running |
| `status` | `status`: the versions, how long the service has run, the scans that run, how many have ended; what it scans with, in the layout of a scan's report; what it is set to; how many folders the list of what scans leave out has, and for a caller who may read that list, how many of them are not left out at this moment and into how many of the others somebody else can write; and what there is to know about its state |
| `settings` | `settings`: what the service is set to, and what there is to know about how that is kept |
| `set`: one setting, and what it is to be | `settings`, as they are after it. From a caller who may not: `error` with the code `needs_administrator`, and nothing was changed |
| `changes`: at most so many | `changes`: who changed what and when, the newest last, and how many older ones were left out. A change that the service made by itself is there as the service's, with the reason. From a caller who may not: `needs_administrator` |
| `history`: at most so many | `history`: the scans that the service ran, the newest last: the caller's own, or everybody's for a caller with an administrator's rights, and which of the two it is |
| `exclusions` | `exclusions`: the folders that scans leave out, each with how it stands at this moment and what there is to know about it. From a caller who may not: `needs_administrator` |
| `exclude`: this folder | `exclusions`, as the list is after it, with the number that the folder got. From a caller who may not: `needs_administrator`, and nothing was changed |
| `include`: the folder with that number | `exclusions`, as the list is after it, with the entry that was taken back |
| `quarantine_add`: this file, the guards that it is waved past, and what a person said about why | `quarantine_removing`, once, right before the file is removed, and then `quarantined`: the entry that the file is now, how many other names lead to its content still, and to an administrator which. Or `error` with [the code of the reason](#the-quarantine-for-the-whole-computer), without the first |
| `quarantine_list` | The entries that are this caller's to know of, the oldest first, as `quarantine_part` as often as it takes, and `quarantine_list` with how many there were and what is to be known about the store |
| `quarantine_info`: an entry, by its identifier or the beginning of it | `quarantine_info`: the entry. For one that is not this caller's to know of: `not_found`, as for an identifier that no entry has |
| anything else | `error`, with a code for a program and a sentence for a person |

A connection is always one side talking and the other listening. While a
scan runs the service reads nothing from the scan's connection, which is
why a scan is cancelled over a second one, by its job number. So neither
side needs more than a read that waits and a write that waits, and the
service needs no runtime for it: a thread for each caller.

**A report comes in parts.** A report has five lists that grow with what a
scan meets: the detections, the files with findings on record, what was
skipped, what was scanned in part, and what was left out for where it
is. A scan of a whole disk by a user who may not read all of it fills
them beyond what a frame holds. So the lists travel ahead of the report
in `report_part` messages, and `finished` carries the rest. Every
message fits a frame, whatever the scan met.

### Every caller is a stranger, and so is the service

The service is written to run with more rights than its callers, so it
reads what a caller sends the way the engine reads a file from the
internet.

- **A path has to mean what it says, on this computer.** A full path,
  without `..`. On Windows a path on a drive: no share on another
  computer, no device, no pipe, none of the `\\?\` forms, no name that
  Windows takes for a device (`NUL`, `COM1`), and none that it cuts a dot
  or a space off. A service that opens whatever path it is given can be
  made to log on to a computer of the caller's choosing.
- **Limits.** Two scans at a time and 32 callers by default, and 64 paths
  in a request. One more is told that the service is busy.
- **Who a caller is, is asked of the connection.** Never of the caller,
  and before the caller has said a word. On Windows the pipe knows with
  whose rights its caller opened it. The service's thread takes that
  identity on, keeps a handle to what describes it, and lays it down
  again in the next statements: it reads the user from the handle, and
  whether the administrators' group is in it in a way that counts,
  which it is not for an administrator's program that was started
  without those rights. A caller is whoever opened the pipe, and stays
  that whoever writes on the connection later: a program can be handed
  a connection that somebody else made. Windows also lets a caller have
  its identity taken along with each message instead. Such a caller is
  nobody when it connects, and the service lets it go. If the identity
  cannot be laid down, the service ends itself, because a thread that
  is somebody else must not go on. On other systems the socket is a
  file that only its owner may open, so a caller is the owner.
- **A scan belongs to whoever asked for it.** That user may stop it and
  is told that it runs, and so is a caller with an administrator's
  rights. Anybody else who asks to stop it, by a number that is easy to
  guess, gets the answer for a scan that is not there, and the scan goes
  on. `status` says the caller's own scans and who the service takes the
  caller for. What is kept from others is whose scans run, not that
  scans run: the numbers count up for everybody.
- **What was asked for with an administrator's rights is the
  administrators' alone.** To Windows an administrator's programs with
  those rights and without them are one user, and the service tells
  them apart. A scan that was asked for with the rights is not shown to
  the same user's programs without them, and they cannot stop it: they
  get the answer for a scan that is not there. The programs without the
  rights are where one runs that its user did not mean to start, and
  Windows does not let such a program reach into a program that has the
  rights. The service must not be the way around that. The same will
  hold for what a scan leaves behind: a history that named the files of
  a scan with those rights to a program without them would tell it of
  files that are closed to it. The price is that a scan which was
  started from a terminal with the rights is stopped from one that has
  them, or by Ctrl-C where it runs. And one case is odd and harmless: a
  service that an ordinary user runs in a terminal does not show that
  user a scan which the same user asked it for from a terminal with the
  rights. The user can end the whole service.
- **The group counts, and not the level.** Windows also gives every
  program a level: low for what it trusts least, medium for ordinary
  programs, high for those with an administrator's rights. The service
  does not ask for the level. A caller is an administrator's if the
  administrators' group counts in what describes it, and is not if the
  group does not count, at whatever level: a program that
  `runas /trustlevel` starts from one with the rights has the group
  switched off and still runs at the high level, and it is a caller
  without the rights. Below medium nobody calls at all, and two things
  see to that. A pipe that says nothing about its level counts as
  medium, and Windows lets nothing write to what is above it. So a
  program at the low level, such as the part of a browser that reads
  web pages, cannot open the pipe as every caller has to that wants
  something: Windows turns it away at the opening. That rule is about
  writing, though. Windows lets the same program open the pipe only to
  read, which asks for nothing and would still hold a place, as an
  administrator if it has the group. So the service asks every caller
  for its level as well, and lets one from below medium go at once:
  before it has a name or a place, and without the wait for its first
  word. The log gets a line for the first such caller, the tenth, the
  hundredth and so on, not for each, because a program can send them
  without end. Tests hold both halves, with a user's program and with
  one that has the administrators' group.
- **A share of the places, and of the scans.** One user can be held to
  so many of the places for callers and to so many of the scans that run
  at a time, and places can be kept for administrators, so that a
  service that is full of others can still be asked how it is and told
  to stop a scan. A caller with an administrator's rights is in no
  user's share and is held only to what the service takes in all. That
  is not generosity: to Windows an administrator's programs with those
  rights and without them are the same user, and a count that took them
  together would let the second kind keep the first out of the places
  that are kept for it. The service in a terminal has one user and uses
  none of this. The installed service holds every user to two of its
  four scans and to eight of its 32 places, and keeps two places for
  administrators. A caller has one of its user's places from the moment
  it connects, not from its first word, so connecting again and again
  and saying nothing is held to the share like everything else.
- **A scan does not wait for its caller.** What a scan says while it runs
  goes into a queue, and a second thread writes the queue to the caller.
  If the caller reads slowly, what does not fit is dropped: progress is
  out of date a moment later, and every detection is in the report again.
  So a caller that stops reading cannot hold a scan up, a scan can always
  be cancelled, and a caller that is gone has its scan stopped at the
  service's next word to it, a tenth of a second later.
- **No file can cost a scan its report.** Each entry of a report is
  measured before it is sent. One that is larger than a frame has its
  weaker findings dropped and counted until it fits. The engine's limits
  keep an entry far below that, and the service measures anyway.
- **Every wait for a caller has an end.** A caller takes one of the
  service's places and a thread, so a caller that the service waited for
  without limit would keep both for as long as it liked. There are four
  waits, and each has its time:

  | The service waits | For | Then |
  |---|---|---|
  | For `hello`, once a caller has connected | 10 s | The caller is told `timeout`, and the connection ends |
  | For the rest of a message, from its first byte | 10 s | The same. The time is for the whole message: a byte now and then does not buy more |
  | For the next request of a caller with nothing under way | 10 min | The same. A new connection can be made at once |
  | For the caller to take one message | 30 s | The caller counts as gone. A scan of its that still runs is stopped, and a report that is not through is dropped |

  On Windows a read from a pipe or a write to one has no time limit of
  its own. The service's end of the pipe is opened for overlapped work:
  an operation is started, waited for, and cancelled when its time is up.
  What this does not stop is a caller that keeps asking. That is what
  the shares above are for, of the places and of the scans.

  The thirty seconds are why the command line reads what the service
  says on one thread and writes to the terminal on another. A terminal
  can stop taking output: in a console window of Windows, text that is
  selected holds up everything written to it. A program that read and
  wrote in one go would then stop reading, the service would see a
  caller that does not listen, and the scan would be given up for a
  mouse that was left on a word.

The other direction gets the same care. Whoever has the endpoint's name
first serves it, and a caller cannot see the program at the other end.
What comes back is printed only after it was made safe to print, the
names that the engine itself writes included, and a report of another
layout than the caller reads is turned down by its number.

On Windows there is more at stake than what is printed: a program that
serves a pipe can ask Windows to let it act as its caller. A caller
decides how far that goes when it opens the pipe, and it cannot take
the decision back. Opened so that the other end may act for the caller,
a pipe hands the caller over at that moment, whether the caller ever
writes or not. The installed service has to be let, because acting as
the caller is how it scans. Nobody else has to be. So who serves a
pipe has to be settled before the command line opens it that way, and
it is settled from two things that a program without an
administrator's rights cannot make up:

- **Where the pipe is.** Windows keeps a part of its pipe names for
  administrators and the system. Under
  `\\.\pipe\ProtectedPrefix\Administrators\` nobody else can create a
  pipe, whatever name it asks for, so nobody else can take the
  service's name while the service is not running. The installed
  service's pipe is there.
- **Whose the pipe is.** A user cannot make something that the system
  owns.

The command line connects to the two kinds of place in two ways.

A pipe that is not in the protected part is opened in the way that
lets the other end see who is calling and nothing more, and that is
the connection. The service in a terminal is such a pipe: somebody's
own program, which is told who calls and no more.

A pipe in the protected part is the installed service's or it is
nothing, and connecting to it takes two looks. The first opens the
pipe in that same way and reads the owner. If that is not the system,
connecting fails, and not a word was said: whatever answers there is
not Warden's service, and what it would say is not to be printed as if
it were. The second look opens the pipe again, now letting the other
end act for the caller, reads the owner once more on that connection,
and speaks only if it is the system still.

Two cases are left as they are, on purpose:

- **An administrator's program that pretends.** A program with an
  administrator's rights could serve a pipe in the protected part and
  write the system in as its owner. Such a program can do what it likes
  on the computer without anybody's pipe, so it is handed nothing that
  it did not have.
- **A program that is talked into calling.** The other side of "a
  caller is whoever opened the pipe": a program with more rights than
  a user could be made to open the service's pipe itself, as the file
  for its output perhaps. It is then the caller, and rightly, because
  what it writes there is its own doing. For that to become a scan it
  would have to write the service's protocol, and whoever talked it
  into this does not get to read the answer.

**Two wrong turns on the way here**, both found before anything used
them. The first version of the second look rested on a sentence in
Windows' documentation, that a program cannot act as a pipe's caller
before it has read from the pipe. Then a caller could open any pipe in
the lending way, look at its owner, and leave without a word. The test
that was written to show the refusal showed the service's own listener
naming a caller that had said nothing. The sentence is about a second
way to open a pipe, in which the caller's identity travels with each
message, and the second version opened the pipe that way. A review
then pointed at what that does to the question who is calling: the
caller becomes whoever wrote the message that was read last, and a
program can be handed a connection that somebody else opened. So the
pipe is opened the plain way after all, the caller is whoever opened
it, and the service takes no other kind. All of it is tests on Windows
now. A caller is known from the opening. A caller of the second kind
is nobody until the service has read a message of its, whether one was
written already or not, so the service's question, which comes before
it reads, has no race in it. A caller that lets nobody see who it is,
is nobody throughout. The service lets go of a caller that it cannot
name. And a pipe in the protected part that is an administrator's and
not the system's is refused by connecting as the command line does.

### With the caller's rights

A service that runs as the system can open every file on the computer.
A caller without administrator rights cannot, and a scan for that
caller must not either: its report would say what is in files that are
closed to the caller, by name, by hash, and by whether a rule matches.
So a service that has more rights than its callers does not scan with
its own. The service in a terminal has its callers' rights and no
more, and scans with them as before.

**The engine's part** is one more seam of the kind it has for
signatures. A client hands a scan on what is open the rights to read
with, as something that can be taken on and laid down again, and the
engine has them on where it does something by a name, and nowhere
else:

| Where | For how long |
|---|---|
| The opening of each path that the caller named | That one opening. It is the only thing that a scan through the service opens by a path of the caller's. The check below looks for a file's package by the names of the folders above the file, and opens no file by its path |
| The thread that lists the folders and opens them, each by its one name | For as long as it walks. It does nothing else |
| The opening of each file, by its one name from its open folder | The opening. What is open is read without them: Windows asks who is asking when a file is opened, and not again when it is read |
| The check of who signed a file | Each time that check opens something: the file once more, from the open file and by no name, and for a file in a package's folder the search for that folder and the two files that describe the package, by their names |

Everything else runs with the service's own rights: the detectors,
unpacking, and every question that the signature check puts to Windows.
That is the narrower of two ways to build it, and it was chosen for
that. The other is to let the threads of a scan take the caller's
rights on once and keep them to the end. But while a thread acts for
somebody else, a name can mean what that somebody made it mean. On
Windows every user gives drive letters meanings of their own, and a
thread that opened one of the service's own files in that state, or
loaded a library, could be handed the caller's in its place. So the
state lasts for a listing or for one opening, and nothing is done in it
that goes by a name the service chose.

If the rights cannot be taken on, what was to be done with them is not
done. A scan that has not started does not start. Later, a file is
reported as skipped and a listing as broken off, and the report says
which. Nothing is ever done with the service's own rights instead:
that is the one mistake all of this is there to prevent.

**The service's part.** When a caller says `hello`, the service asks
its connection twice: who is calling, and for the caller's rights. On
Windows both answers are read off one thing, which Windows calls the
caller's token and which the pipe hands over. It is taken once, when
the caller has connected, and kept for as long as the conversation
lasts. So the user that a scan belongs to and the user that it reads
as cannot come apart, and nothing depends on what the pipe would say
if it were asked again later, or on who writes on the connection.
Three checks keep it honest:

- **Looked at, or acted for.** The token says how far the caller let
  the other end go. A caller that only let itself be looked at gets no
  scan from a service that scans as its callers. It is told why, with
  the error `not_allowed`, before anything is done with what it named;
  not even whether a path is there is asked. It is still a caller, and
  gets everything that needs no rights of its own.
- **Less than was asked for.** Windows hands a program that may not act
  for others a token that only lets it look, and reports success. Every
  open would then fail, and the scan would end with nothing found
  because nothing was looked at. So the first time a thread has a token
  on, the thread is asked what it now has, and less than acting for the
  caller is a failure.
- **A thread that cannot become itself again** ends the service. What
  it did next, it would do as the caller.

**The signature check** used to open the file a second time by its
path. In a service that was the service opening, with its own rights,
a path that the caller chose, which can lead to another computer. Now
it opens with the scan's rights whatever it opens, and what one
caller's rights opened of a package is not remembered for the next
caller. Windows is asked as before, with the service's own rights,
about the file that is open and about bytes that were read. It is
handed the file's path as well, because its interface takes one, and
it must not open that path itself. A test on Windows asks it about
files of its own with a path that is not there, and with the path of
another file, and gets the answers that the right path got: the path
is a name to it.

**Folders that scans leave out** are compared with where an open file
really is, and not with the text it was opened by: a caller's drive
letter can stand for any folder. A file is asked once it is open, with
the service's own rights, since the question goes by no name. A folder
that the thread which lists asks about is asked while that thread has
the caller's rights on, like everything that it does: [the folders
that scans leave out](#the-folders-that-scans-leave-out).

**Two things a scan as the caller does not do yet, or cannot.**

- *What is slow by somebody's doing.* A user can make the usual
  opening of a file of its own wait for as long as it likes, and the
  usual listing of a folder too. A scan through the service does not
  wait at either any more: it opens what it starts at, and every
  folder and file below, with a word not to wait, tries what was held
  once more half a second later, and then names it and goes on:
  [the walk on what is open](#the-walk-on-what-is-open). Two things
  are left. A path on another computer, where that computer decides
  how long an opening takes; and a file that is slow to read once it
  is open. A thread of the scan then waits, where a request to stop
  does not reach it. With a share of the scans for each user, that
  costs the user its own share and nobody else's, and a service that
  is stopped waits ten seconds for its scans and then ends.
- *What Windows fetches.* To learn whether a certificate was revoked,
  Windows may ask a server that the certificate names, and for a
  service it does so as the computer. The address comes out of the file
  that is being scanned, so a caller could have the system call where
  the caller likes. The installed service therefore checks signatures
  with what Windows has stored and asks nothing of the network, as
  `warden scan --offline` does. The price is known: a certificate that
  Windows has nothing stored about counts as not checked, its file is
  not trusted, and the match of a published rule in it is reported
  where it might have been held back. A caller's report says so with
  the finding, and for a scan on a schedule the service's log says
  [how many files that was](#scans-that-are-set-for-a-time-of-day).
  On CI's runner it was every signed file of the package that was
  scanned: [169 of 169](ROADMAP.md#the-fifth-step-as-built).

### The endpoint

On Windows the service creates its pipe as the first of its name, so that
a program that took the name first is not joined: the service does not
start. Windows refuses that with "access denied", and in the protected
part of the pipe names it says the same to a program without an
administrator's rights, whether the name is taken or not. So the
listener looks at whose rights were judged, by the token that its
thread has on, and says which of the two it was: a second service that
is not there is a poor thing to go looking for. The pipe turns callers
from other computers away. For the service
in a terminal its access rights name the owner and nobody else; without
that, Windows lets every user of the computer open a pipe for reading.
The owner is the user who started the service, with one exception that
is Windows' own: what a program makes that runs with an administrator's
rights switched on belongs to the administrators as a group. On CI's
Windows, where the tests run that way, a caller that asks who owns the
pipe is told the group. A service that was started with those rights is
therefore for callers that have them switched on, and turns away the
same user's programs without them, which is the right way round: such a
service scans with those rights.

A service for every user of the computer needs a pipe that every user
may call at, and that is a second set of access rights: everything for
the pipe's owner, for the system and for the administrators, and for
the users who are logged on at this computer the rights that calling
takes, written out one by one.

| A user may | And may not |
|---|---|
| Read what the service sends and write to it | Add an instance of the pipe |
| Read and write the attributes of its end of the pipe | Change who may do what, or who the owner is |
| Read who owns the pipe, which is the look it takes before it speaks | |
| Wait for a read or a write to end, as every read and write does | |

They are written out because the short way of writing "read and write"
would be wrong here. For a pipe, Windows keeps the right to add an
instance in the bit that for a file is the right to append, and "write"
includes it. A user who could add an instance could answer the
service's callers in the service's place. The command line asks for
its rights one by one for the same reason: asking for "write" would be
asking for the bit that it is not given. When the program is the
system, it writes itself in as the pipe's owner. Left to itself,
Windows makes the administrators the owner of what the system creates,
and the look above looks for the system. The installed service's pipe
is in the protected part of the pipe names, where the look also wants
it, under a name that is fixed in the program:
`\\.\pipe\ProtectedPrefix\Administrators\Warden\service`.

The listener keeps an instance of the pipe at all times, because a pipe
whose last instance is closed has given up its name. On other systems the
socket is a file with access for its owner only, and a socket that an
earlier service left behind is replaced only if nobody answers at it.
There a service is for its own user, and the pipe for everybody has no
counterpart.

### Installed

`warden service install`, with an administrator's rights, puts the
service on a computer, and `warden service uninstall` takes it off. In
between, Windows' service manager starts it when the computer starts
and stops it when the computer shuts down. It has run that way on CI's
Windows and nowhere else so far:
[TESTING.md](TESTING.md#the-installed-service) has what was seen.

| What | Where | Who can change it |
|---|---|---|
| The programs, and a rule bundle and a signature database if they were named when it was installed | `C:\Program Files\Warden` | The system and the administrators. Users may read and run |
| [What the service keeps](#what-the-service-keeps): its settings, the record of who changed them, the history of its scans, and its log | `C:\ProgramData\Warden` | The system and the administrators. Closed to users |
| The registration, as `WardenService` | Windows' service manager | Administrators |
| The pipe | `\\.\pipe\ProtectedPrefix\Administrators\Warden\service` | Nobody: the service makes it when it starts, as its owner |

A program with the system's rights that takes orders from everybody is
where an antivirus turns into the hole in a computer. What follows is
decided in the program. No option, file or variable changes any of it.

**It is started with nothing.** The service manager starts the program
as `warden-service service`. Started that way it takes no options, on
its command line or from the environment: where it listens, what it
reads and what it lets its callers do are fixed. The other way to start it, in a
terminal, takes options and has none of the system's rights. Started
the manager's way by hand, it has no manager to answer to, says so and
ends.

**It reads with the caller's rights and holds every user to a share**,
as described [above](#with-the-callers-rights): the installed service
is the one that all of that was built for.

**It keeps two of the system's privileges.** The system's account can
do two kinds of things that a user's cannot. Most files of a computer
name the system in their access rights, and the service uses that for
its own files and for nothing that a caller asks. And the system holds
privileges that go past access rights altogether: to read and write
any file whatever its access rights say, to take any file for its own,
to look into any program that runs, to load a driver. None of those is
of use to a service that scans with its callers' rights, and each
would make a fault in it worse. So the registration names the two
privileges that the service needs, to pass through folders on the way
to a file and to act as a caller that has let it, and the service
manager takes all others off the program before it starts. The service
writes into its log what it runs as and what it holds. On CI's Windows:

```
Warden's service 0.1.0 starts as S-1-5-18, with the privileges SeChangeNotifyPrivilege, SeImpersonatePrivilege
```

It is a rule and not only a line in the log: a service that finds any
other privilege on itself, or cannot read what it holds, does not run.
Then it was registered some other way than by `warden service
install`, and what it holds is not left to that.

This narrows what a fault in the service can reach. It is no wall
around it. A program that runs as the system is still the system to
every access list on the computer, and can get privileges back in
other ways, by registering a service of its own for one. The wall is
that the service does nothing for a caller with its own rights.

The registration is made in three steps, so that none of them, cut
off, leaves a service that Windows would start with everything: it is
registered switched off, then told what it keeps, and only then set to
start with the computer.

**Its two folders are its own, or it does not use them.** What the
service reads from the first it reads as the system, and what it
writes into the second it writes as the system. A user who could put a
file there, or a link in place of one, would have the system read or
write for him. The folder for programs is in a place where only
administrators can make folders. The one for the state is not: the
folder that Windows has for the data of programs lets every user make
a folder in it, and whoever makes one owns it. So:

- A folder is made together with its access rights, in one step, which
  fails if a folder of that name is there. Made first and closed
  afterwards, it would be open for a moment.
- A folder that is there is opened, as what it is and without
  following a link, and everything is asked of what was opened: that
  it is a folder and not a link, that the system or the administrators
  own it, and that every entry of its access rights is for one of
  those two, or, for the programs, for the users to read and run. Any
  other entry, or an entry of a kind that Warden does not write, and
  the folder is somebody else's. The installer refuses then and says
  why.
- The service looks again each time it starts: it is the one that
  reads and writes there. If the folder for its state is not its own,
  it does not start.
- **A folder's access rights say who may put a file into it, and not
  who may write to a file that is there.** A file has rights of its
  own. One that an administrator moves into the folder brings them
  along from where it was, and one that is written over keeps what it
  had. So the installer does not write over a file that is in the way:
  it removes it and makes the file new, which takes its rights from
  the folder, and then looks at the file as it looked at the folder.
  And the service looks at each file that it is about to read with
  the system's rights, by the same rule.

A user who makes `C:\ProgramData\Warden` before Warden is installed
has not gained anything by it, and has kept Warden from being
installed until an administrator removes the folder: the installer
says whose it is and stops.

**It reads rules and signatures from its own folder, and from nowhere
else.** A rule bundle is a file that a parser with the system's rights
reads, so it is never one that a caller names. `warden service install
--rules <bundle>` copies a bundle next to the service's program under
a fixed name, and the service uses a file of that name if it is there.
Without one it goes by the rules and signatures that are part of the
program. If one is there and a user could have written it, because the
folder or the file itself is not closed, the service does not start.
An earlier version went on without the file then. That is a service
which says "nothing found" with fewer rules than whoever installed it
believes it has, and a service that is down, with a number that says
why, is the more honest of the two.

**Its log** is a file in the folder of the state: when it started and
as what, where it listens, each scan when it starts and when it ends,
with its counts, a request to stop one, and a caller that it could not
name or whose rights it could not get. Of what a user scans it has
counts and no names, with one exception: a scan that could not be
started is there with its reason, and the reason names the path that
was asked for, cut to 300 characters. The log does not grow past a
mebibyte. A full file is put aside in place of the one before it, so
the two are never more than twice that, however long the service runs
and whatever its callers do to make it write; what is lost that way is
the oldest of it. So a user who makes the service write a great deal
can push old lines out. What is not taken as a caller cannot: a caller
that is let go before it has a name, because the connection does not
say who it is or because it runs below the level of an ordinary
program, leaves a line for the first of its kind, the tenth, the
hundredth and so on, with the count. Each of the two reasons is counted
by itself, and the counts start again with the service. The log is a
diary for whoever looks after the computer, and not evidence. A line
is one line: control characters are taken out of what is written, so
the text of an error, or of a path, cannot make a line that the
service did not write.

**When it cannot run, it says why.** The service manager is told a
number, which `sc query WardenService` shows as `SERVICE_EXIT_CODE`
and which the command line puts into words:

| Number | The service stopped because |
|---|---|
| 1 | The folder for its state is not closed to the users of the computer, or its log cannot be written: a file may be in its place that the service can neither use nor replace |
| 2 | The rule bundle or the signature database in the folder of its programs cannot be used: it is not what it should be, or a user could have written it |
| 3 | The name of its pipe was taken by another program |
| 4 | Taking callers failed again and again |
| 5 | A fault in the program |
| 6 | It holds more of the system's privileges than it is to have |

**Which service the command line talks to.** `warden service scan`,
`status` and the others without `--endpoint` ask Windows' service
manager whether Warden's service is registered, which no user can make
it say wrongly.
If it is, they talk to the installed service, and to no other: when
that one does not run, they say how it stopped and end. They do not go
looking for a service in a terminal then, because where that one
listens, any program can, and a scan that came back clean from there
would be worth nothing. If no service is registered, they talk to one
in a terminal, as before.

While a service is installed, nothing but an `--endpoint` that was
typed on the command line names another one, and the command says so
when one is typed. The variable `WARDEN_ENDPOINT`, which names the
endpoint of a service in a terminal, is not used then, and the command
says that too. Any program of a user's can write a variable into that
user's environment for good. The user's next terminal has it, also one
that is started as administrator, and the scan would be asked of a
stranger and its "nothing found" printed.

**Stopping.** A service is told to stop by a flag, and is made to look
at the flag by a caller of its own that connects and leaves at once.
On Windows a listener is told of a caller that has left again before
it was taken, and the first version passed over such a caller and
waited for the next. The one that was sent to wake the service was
then lost whenever it came while the service was not waiting, between
two callers or right after the service had said that it runs, and the
service hung in "stopping" until somebody called. A review found that
by reading, a test showed it on CI, and now the listener hands such a
caller back to the loop that serves, which looks at the flag. The
service then waits ten seconds for the scans that run, or two when the
computer shuts down, because Windows gives a service about five then.
Scans only read, so one that is cut off loses its report and nothing
else.

**Uninstalling** stops the service, takes it off Windows' list, and
removes the files that the installer put there, by their names, and
each folder only if it is empty after that. A folder is never removed
together with whatever is in it: what a path leads to is not always
what its name says. What the service kept stays unless `--remove-state`
asks for it as well: the log, the settings, the record of changes, and
whatever of those the service put aside, each by its name. A program
cannot remove its own file while it runs, so the command says what is
left if it was started from the folder that it empties.

### What the service keeps

The first thing that the service keeps from one run to the next is its
settings, and the first setting is whether scans look inside archives.
It is a real one: it changes what a scan finds, so a test can see it,
and switching it off weakens what the service does for everybody.

| File in the folder of the state | What it is |
|---|---|
| `settings.json` | The settings, as JSON, with the number of the file's layout |
| `changes.jsonl`, and `changes.jsonl.1` before it | Who changed what: one line of JSON for each change, at most 2,042 bytes long. 256 KiB, then the file is put aside in place of the one before it. If that cannot be done, nothing is dropped: the file grows on, and says so |
| `scans-users.jsonl` and `scans-administrators.jsonl` | [The history of scans](#the-history-of-scans): two lines of JSON for each scan, at most 4,096 bytes each. 512 KiB for each file, then it is cut to its newer half |
| `exclusions.json` | [The folders that scans leave out](#the-folders-that-scans-leave-out), as JSON, with the number of the file's layout. At most 64 folders |
| `quarantine`, and `quarantine-users.jsonl` | [The quarantine for the whole computer](#the-quarantine-for-the-whole-computer), and what users' requests changed in it |
| `service.log`, and `service.log.1` | The installed service's log. A mebibyte each |
| any of these with `.broken-1`, `-2`, ... | A file that the service could not use and put aside. With `.seen` after it, one that an administrator has seen to since |

The installed service has `C:\ProgramData\Warden` for this. A service
in a terminal keeps its state where `--state <folder>` says, and
without that it keeps nothing: its settings are the defaults and
cannot be changed, because a setting that the next start forgets would
be worse than none.

**Who may ask for what.** Every caller may read the settings. Changing
one, and reading who changed what, takes an administrator's rights at
the installed service, by the same word of Windows about the caller's
end of the pipe that decides whose scans a caller sees. A caller
without them gets an error with a code of its own on a connection that
goes on, so that the command line can say "open a terminal as
administrator" and not only "no". At a service in a terminal, whose
callers are its owner and nobody else, whoever may call it may set it.

**A scan goes by the settings as they are when it starts**, to its end.
One that runs while archives are switched off goes on unpacking them
and says so in its report; the next one does not unpack, and its
report says that too, also if it met no archive, because nobody
looked. The service's log has it with each scan.

**A file is replaced as a whole.** A change is written to a new file,
written through to the disk, and put in the old one's place in one
step, so the file is the old one or the new one and never half of
each. Only then is the caller answered. The new file is always of the
service's own making: one that is in the way under its name is removed
first, so that what takes the settings' place has the access rights
that the folder gives a new file. The step is tried five times,
because on Windows a program that looks at every new file can hold
this one for a moment. What is not promised is that a change which
was answered outlasts the power going in that same moment: the file's
content is written through, and on Windows the change of the name is
not, because the standard library's rename does not ask for it.

**A file that cannot be used does not stop the service, and is not
passed over in silence.** A file that is not there means the defaults.
Otherwise:

| The file | What the service does |
|---|---|
| cannot be opened or read at this moment: a backup holds it, the disk fails | Tries five times. Then the defaults, the file is left where it is, and changes are refused: a file that was only busy must not be written over |
| was read and is not what it should be: no JSON, no layout, a field missing, a field that this program does not know, more than a mebibyte | Puts it aside under a numbered name, never over one that was put aside before, and uses the defaults |
| has a newer layout than the program | Leaves it alone, uses the defaults, refuses changes |
| has an older layout | Reads it as the program that wrote it meant it. There is one layout so far; a file of it is kept among the tests, for the day when there are two |
| could have been changed by a user (the installed service only, see below) | As for one that is not what it should be |
| is one that the service itself is refused, the look at it or the opening (the installed service only) | Tries five times, then puts it aside in the same way |
| is one of those two and cannot be put aside either: it is [in the way](#a-file-that-is-in-the-way) | Uses the defaults and says why at every start. It does not replace the file by itself. The next change by an administrator tries to put a new file in its place, and the record says who did that. If the new file is refused too, so is the change, with what is to be done |
| is the service's own and marked read-only, on Windows | Reads it, and takes the mark off when the file is to be written: the mark is not what says who may change the service's files |

In each case `status`, `settings` and the log say so for as long as it
is so. For a file that was put aside that is until an administrator
has set the settings again, and it is told from the file that is still
there, not from a note in memory that the next start would not have.
The defaults are the safe side for the one setting there is.

**The folder is closed, and a file in it has rights of its own.** The
access rights of `C:\ProgramData\Warden` say who may put a file there.
They do not say who may write to a file that is there: a file that an
administrator moved in brought its rights along, and by default
Windows does not ask the folders above a file when a program opens
the file by its full name. On CI's Windows a user without
administrator rights [wrote such a file](TESTING.md#the-settings-with-two-real-users)
in the folder that the same user can neither list nor read the
service's own files in.
So the installed service looks at every file of its state before it
reads it or adds to it, with the look that it has for its rules and
signatures: the system or the administrators own it, and nobody else
has any right to it. Settings that do not pass are not the settings,
well formed as they may be. A record of changes or a log that does not
pass is not added to, since its lines would stand among lines that
anybody could have written. Each is put aside, and the new file begins
by saying so.

**Who changed what** is written down when a setting changes: when, who
as Windows writes a user, which setting, from what, to what. The
setting is on the disk first and the line follows, written through, so
a line says what happened and never what was only tried. A line says
whether a caller made it or the service itself, in a field of its own
and not by a name where a user's would be. The service's lines are
about its own state: a file of the settings or of the record that it
put aside, with the reason. And setting the settings after one of
their files was put aside leaves a line too, also when nothing was
changed by it: that is how the note about the file goes away, and the
record says who made it go. So does a change that put a new file in
the place of settings that were in the way, and that line has all the
settings as they are from then on.

A line is written as it is, or not at all. The file refuses a line
that it would have to cut, because a line of JSON that was cut is no
JSON and would be passed over when the record is read. The one field
that can be long is a reason, which has the words of the system's
errors in it: it is shortened before the line is made, to the longest
beginning with which the line fits, and ends in ` [cut]`.

What the record lacks, it says:

- A line that cannot be written leaves the change standing. The log
  has it, whoever reads the record is told how many lines it lacks,
  and the next line that can be written is preceded by one of the
  service's own that says how many are missing before it. The count
  is gone with the next start; the line is not. A line that is in the
  file and could not be written through to the disk is not missing:
  the log says so, and it is not counted.
- A record that is full is put aside in place of the one before it. If
  that cannot be done, because another program holds that file, the
  record is not emptied, as the log is in that case. It grows on, the
  next line tries again, and whoever reads it is told.
- A record whose file cannot be opened when the service starts,
  because another program holds it at that moment, is not given up
  for the run. Every change tries the file again, the lines that
  cannot be written meanwhile are counted like any others, and
  administrators are told for as long as it is so. A file that cannot
  even be looked at then, in five tries, is not kept for that run.
- A file of the record that is there and cannot be read when somebody
  asks is named in the answer. An empty list that was really a file
  that a backup held would read as "nobody changed anything". The
  record before the current one is named like that too if it is
  [in the way](#a-file-that-is-in-the-way), and is then not read at
  all.
- A line that cannot be read back is passed over and counted. A line
  that was cut off, by the end of the program or by a write that
  failed halfway, does not take the next one with it.

The record is for knowing what happened, among those who may change
the settings. It is no protection against one of them: an
administrator can change the file.

#### The history of scans

The second thing that the service keeps is what it scanned. Every scan
that got a number leaves a line when it starts and a line when it
ends, and `warden service history` shows them.

**The first line is on the disk before the scan begins.** It is
written through before the caller is told that its scan was taken,
and if it is in the file and cannot be written through, the log says
so. So
a scan that the end of the service cuts off, by a fault in the program
or by the power, is in the history as one that did not finish, and
nobody has to write that down at the next start: a start without an
end says it. The line about the end is written while the scan still
has its place among those that run. A scan that `status` counts as
ended is then in the history as ended, and a service that Windows
stops in good order, which waits for its scans, has written how each
one ended before its program ends. If something takes a scan's thread
down without an end, an end is written for it that says so.

[On CI's Windows](TESTING.md#the-history-with-two-real-users) the
installed service's process was ended from outside in the middle of a
scan, and the next start had the scan as one that did not finish. The
same scan, running when the service manager stopped the service, was
there as stopped after the next start, and its caller had its report.

| A scan reads as | When |
|---|---|
| running | It has a start and no end, and the service holds it as one that runs |
| finished, stopped or failed | Its end says so. A failed one says why, in the words that its caller was told; so does a scan whose caller was gone before it began |
| not finished | It has a start and no end, and is of an earlier run of the service: that run ended while the scan ran |
| ended, how is not known | It has a start and no end, is of this run, and does not run: the line about its end could not be written. After this run it reads as not finished, because nothing else is known then |

**What a line has.** The start: who asked, as Windows writes a user;
whether with an administrator's rights; how the scan came to be, which
so far is always that a user asked; with whose rights it reads;
whether it looks inside archives, which is the setting as it was at
that moment; and what was to be scanned, as the caller wrote it. The
end: who and with which rights once more, so that an end whose start
is gone can still be shown to the right caller and to nobody else; how
it ended; how many files were read and how many reported; how long it
took; and eight of the files that were reported, each with its
verdict and the name of the first finding about it. They are the
worst eight, and among files of one verdict the first by their paths:
a report has its files by path alone, and the one malicious file
after eight that are only suspicious is the file that somebody opens
the history for.

No line is refused for its length, and none is cut. What can be long
is shortened before the line is made. The first eight paths are named
and the rest counted. A path is whole if the line has room for it:
a path of the 260 characters that Windows ordinarily allows is, in
any script, when the line names one or a few. If the line has not,
the path keeps its beginning and its end, where the file's name is,
with a mark between them, and less of its middle the less room there
is. With its middle gone a path does not lead to its file
any more, so that is the last thing to give up but one. The finished
line is what is measured, because JSON writes a backslash with two
bytes and a control character with six, and when every path is as
short as a path gets, names are taken off the line's end until it
fits.

**Who is told of which scans** is the rule for the scans that run. A
caller with an administrator's rights is told of everybody's, in the
order in which they ran. A caller without them is told of the scans
that the same user asked for without them, and of nothing else: not
that there are others, and not how many. So what an answer leaves out
for its size is counted after the others' scans were taken out, and
such a caller is not told what a scan is called, because the numbers
in the names count up for everybody. The answer says which of the two
it is, and the command line ends a user's list with that.

**Two files**, one for the scans that were asked for without an
administrator's rights and one for those that were asked for with
them, so that a user's thousands of small scans cannot push out the
one scan of an administrator that found something. A user's question
reads the first file only. A line that does not say with which rights
its scan was asked for is the administrators', wherever it lies. Each
file has a lock of its own, and neither is held together with the
lock of the settings: a scan's two lines do not wait behind somebody's
change. Between the two files, the names of the scans decide the
order, which are the moment at which the service started and the
number of the job in that run; a time is written to the second, and
two scans of one second would come out in the wrong order by it. A
clock that was set back between two runs gives the later run the
earlier name. Each file keeps its own order then, and between the
files a scan of the later run can come before scans of the earlier
one. Nothing is done about that: it would take a count that outlasts
the service.

Both files are in the folder that is closed to the users of the
computer: on CI's Windows the second user was refused the reading of
either. The installed service looks at each before it uses it, as at
every file of its state. A file that does not pass is put aside
and a new one begun, and administrators are told for as long as the
file that was put aside is there: the scans in it are not shown.

**When a file is full**, a new one is written and put in its place in
one step, written through first, as the settings are. It begins with a
line that says how many scans have gone since the file was begun, and
holds about half of what a file may hold:

- the start lines of the scans that run, whatever their age;
- then the newest scans, shared out among the users who have scans in
  the file. No user has more than an even share of the room while
  another user's scans would have to go for it, and what is left over
  goes to the newest of all. One user's thousand scans do not push out
  the five of another. They do push out that same user's older scans:
  a program that runs as a user is that user to the history;
- a scan with both its lines, or not at all;
- a line that is not about a scan, one of the service's own or one
  that cannot be read, if it is in the newest part of the old file,
  as much of it as the new file may hold. Such a line has no user in
  whose share it could stay. No line that stays is written anew.

If the new file cannot be put in place, the old one is added to past
its size, and the cut is tried again when the file has grown by an
eighth of its size: a cut reads and writes the whole file, and must
not be paid for with every scan. A file that has grown to four times
its size is not added to any more. Its lines are counted as missing
from then on, and administrators are told why. Such a file has no
size left to grow by, so there the cut is tried again with every 64th
line that is refused: what kept the file from being cut may be gone,
and a service runs for months without being started anew.

**What the history lacks, it says.**

- A line that cannot be written costs no scan. The log has it, the
  line is counted, and the next line that can be written is preceded
  by one of the service's own that says how many are missing before
  it. Administrators are told the number, with `status` and with the
  history. A user is told in general words that scans of the user's
  own may be missing: a number would say how much others scan.
- A file that another program holds when the service starts is tried
  again with every line. A file that is not there is made by the
  first line, so a service through which nobody scans leaves none.
- A file that cannot be read at the moment somebody asks is named in
  the answer to an administrator, and a user is told that the history
  is not whole. An empty list alone would read as "nothing was
  scanned".
- A line that cannot be read is one of three things, and they are
  told apart to administrators. It is damaged: no JSON, or half a
  line. It is of a newer layout, which a newer Warden wrote. Or it is
  of this layout with a word that this program does not know, for how
  a scan ended, say: then the scan is shown, and the word reads as
  "other".
- A file that is [in the way](#a-file-that-is-in-the-way) is not
  replaced. The service keeps no history in that file for the run and
  says what ends that; the other file is kept as before.
- A service that was given no folder keeps no history, and whoever
  asks is told that, by an error: it is not the same as a history in
  which nothing happened.

An answer has at most 256 scans and about 256 KiB, the newest, and
says how many of the caller's own it leaves out. Four callers are
answered out of the history at a time, two of them at most for one
user, and one more is told to ask again: every user may ask, an
answer reads a file, and one user who asks without end must not make
the others hear "busy". A caller with an administrator's rights is in
no user's share, as with the scans.

The history is for knowing what the service did. It keeps the newest
and not everything, and like the record it is no protection against
an administrator, who can change its files.

#### The folders that scans leave out

The third thing that the service keeps is a list of folders that its
scans leave out: a folder of games, a build folder, whatever is large
and an administrator vouches for. `warden service exclusions` shows
the list, `... add <folder>` names a folder, and `... remove <number>`
takes one back.

It is the most dangerous thing that the service keeps. A folder that
is not scanned is where a program goes that does not want to be found,
and the scans that it is left out of are everybody's: a user's own
scans through the service too. So an entry is as narrow as it can be
made, the service says what it sees about every folder that it is
given, and nothing is ever left out in silence.

**Who may ask for what.** Naming a folder and taking one back take an
administrator's rights at the installed service, like changing a
setting, and at a service in a terminal whoever may call it may do
both. **The list is for administrators to read.** [The phase's
table](ROADMAP.md#phase-6-a-service-and-scans-on-a-schedule) gave it
to every user at first, like the settings.
[The plan for this piece](ROADMAP.md#the-third-piece-as-planned)
argued against that: a list of what is not scanned is a map for
whatever wants to hide, and Microsoft took the same list out of the
sight of users without administrator rights. The author left the
choice to the agent on 2026-12-25, and the table has had it so since.
Only a caller who may change the list is shown it, and that is one
function.

That keeps less back than it looks, and the first write-up of it said
more than is so. Either way:

- every caller is told how many folders the list has, with `status`;
- a scan's report names what that scan left out, by the path that the
  scan came by, so nobody is told "no threats" about files that nobody
  read;
- so a user who scans a whole drive is told which folders of the list
  that scan came to, and a scan of one folder says whether that one is
  left out.

What only the list says is who named a folder and when, what was found
about it, the folders that such a scan does not come to, and the
entries that rest.

**An entry means one folder.** The path that an administrator writes
is opened once, with that caller's rights, and what is open is asked
where it really is. Everything after that is asked of the place, with
the service's own rights: the folder there is opened, and asked which
folder it is.

- *Where it is* is a volume and the names from its top, as [the
  engine](#the-scan-pipeline) compares them. On Windows the volume is
  named without a drive letter (`\\?\Volume{...}\`), since a drive
  letter is each user's own to define, and the names are as they are
  written on the disk. A link in the path, a short name or another
  spelling of upper and lower case all lead to the same answer.
- *Which folder it is* is three things of the folder itself: a number
  that it has for as long as it exists, who owns it, and a mark that
  the file system keeps with it. On Windows the number is the volume's
  with the file's 128-bit one, on a file system that says of itself
  that a file can be opened by its number, as NTFS does, and the mark
  is what NTFS calls a file's object identifier: 16 bytes that the
  file system makes up for a file that asks for one. On Linux the
  number is the device, the file's number and the moment it was made,
  and that moment does what the mark does, since no user can set it.

All of it is kept. The place is what a scan compares. But a place is
only where something is: the folder that was named can be gone a year
later, and whoever may make a folder at that place could make one
there and have it left out. So before every scan, each entry's place
is opened once, with the service's own rights and without following a
link at its end, and the entry counts only if what is there has the
entry's number, its owner and its mark. The scan is then handed the
place that this very folder has at that moment, which also covers a
folder whose name was written in other letters since. What is put
there while a scan runs is, for that scan, what was there when it
started; when the scan has ended the folders are looked at once more,
and the log says if one of them is no longer the same.

**How a place is opened: one name at a time.** The first builds
opened an entry's place as one path. "Without following a link at its
end" was then all that the opening did: Windows resolves a whole path
in one go, through any link in the middle of it, and the option that
opens a link as what it is holds for the last name only. A link
further up, which somebody who may write above the folder can put
there, was gone through by the opening itself, with the service's own
rights, and what it led to had been spoken to before the service
asked where the opened folder was. [A review found
it](ROADMAP.md#the-third-pieces-fourth-step-as-laid-out). A test on
CI's Windows then showed it: a symbolic link further up that leads to
a pipe brought a caller to the pipe each time, by the computer's own
pipes and by the computer's name on the network, which is the way to
another computer.

So the service opens the top of the volume, by the volume's own name
among the names that hold for everybody, and every name below it from
the folder before it, as what it is. What was opened is asked what it
is, and a link ends the way:

| What the way stops at | What it means for the entry |
|---|---|
| A name that is not there, or a file where a folder of the way was | Nothing is at its place: an answer, by which the entry ends |
| A link at a name on the way | No answer. The folder may be where it was, behind a name that somebody changed, and the service does not go through the link to see. The entry rests, and says at which name the link is |
| A link, or a file, at the last name | Something else is at its place: an answer |
| Windows refuses the opening, or another program holds a folder back | No answer: the entry rests. Each opening is told not to wait for a program that holds a folder back, by the option that Windows has for it; no test has such a program |

A link is told by the part of its mark that says that it stands for
another name: junctions and symbolic links have it, whoever made
them, and a folder that a cloud service fills in has not, by Windows'
description of these marks, and is gone into. The folders below a folder are listed through the open folder
and not by its path. On Windows this is the layer below the one that
programs usually call, which takes one name and a folder to look it up
in; on Linux the names are looked up through the link that the system
keeps to an open file, with the option not to go through a link. In
the same test the pipe now sees nobody.

A folder on the way is opened to be asked what it is, and for nothing
more. The next name is opened from it without a right to pass through,
because Windows lets a program pass through folders anyway, unless
somebody took that privilege away, and the installed service keeps it
by its registration. A whole path asks no folder on its way for more,
so the way name by name stops at no folder that a whole path goes
through: on CI a folder that gives nobody the right to pass through
was passed both ways.

What it costs: an opening for each name of a place at each look. And
one thing that the first builds did is gone: a folder that was moved,
and was still reached by its old name through a link that somebody
put where a folder above it had been, was left out where it then was.
Its entry now rests, and the folder is scanned.

**Why three things, and what they do not settle.** The first build
kept the number alone, and the second the number and the owner. [A
review of the second](ROADMAP.md#the-review-of-the-step-as-it-was-built)
showed that neither is enough, and the mark that it asked for turned
out to have a limit of its own.

- *The number comes round.*
  [Microsoft's documentation](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information)
  says of such numbers that a file system is free to use one again
  once its file is gone, and for NTFS it says how: the number is where
  the file's record lies in the master file table, in 48 bits, and
  [a 16-bit count](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/d4bc551b-7aaf-4b4f-ba0e-3a75e7c528f0)
  that goes up [each time that place is given up](https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header).
  The reviewer steered it on a Windows 11: a program made and removed
  941 folders a second in one record, and a folder made on purpose
  3,000 uses on had the number that was predicted for it. The whole
  round of 65,535 was not run to its end there; at that rate it is
  about 70 seconds.
- *The owner does not tell enough apart.* Nobody without administrator
  rights can make a folder that belongs to somebody else, which is
  true and is not enough: such a user can have a folder that belongs
  to the administrators without having made it, one that a program
  with an administrator's rights made where the user may rename it,
  move it and write into it. The reviewer did all three to one. And
  where the folder that was named belongs to the user's own account,
  the owner says nothing.
- *The mark cannot be made up, and it can be carried.* A folder that
  is named is given a mark if it has none, as the last step of naming
  it, and that is the one thing the service ever writes to a folder of
  the list; before a scan the mark is only read.
  [Microsoft's description of the file systems](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/63dff554-eabf-4c95-88ac-112523b04c06)
  says that a mark of a caller's choosing is set only for a caller
  with the right to restore files, and that no two files of a volume
  have the same. On CI's Windows a program with an administrator's
  token that had not switched that right on was refused, and the
  reviewer saw the same without such a token. But Windows itself
  carries a mark from one file to another: a program that has moved a
  file by copying it tells Windows so, and Windows gives the copy the
  mark of the original, so that a shortcut still finds the file.
  Microsoft describes that
  [for a move between two volumes of one computer](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dltw/122116f1-15d2-4fe4-b947-5e2e2ccffda6).
  [Asked on CI's Windows](TESTING.md#what-windows-answered-about-folders)
  by a program that could write to both and had not switched on the
  right to restore files, the mark went from a file or a folder to
  another within a volume every time, in every run, and between two
  volumes on about half of the machines, always those whose disk is
  connected in one of two ways. The
  reviewer asked as a user without an administrator's token, on one
  volume of a Windows 11: the mark went over where both were opened to
  read and to write, three times of three, and did not where they
  were opened for less.

So the mark tells the folder that was named from one that somebody
made who never could write into it, and from no other. That covers a
folder which an administrator keeps closed, and it covers the folder
that a program with an administrator's rights happened to make.
Somebody who could write into the folder that was named can take its
mark off, keep it, and put the number, the owner and the mark on
another folder once the first is gone.

**An entry ends with its folder.** For that reason an entry does not
wait for its folder to come back. If a look finds that the folder is
gone from a volume that is there, or that a link, a file or another
folder is at its place, the entry is over, and the service takes it
out of the list. A folder that is put there later is another folder,
whatever it is made to look like, because no entry is left that it
could count for. This also takes away the old entry of a folder that
was named again, which is exactly what a mark that somebody kept would
fit.

- *The looks* are the one before every scan, the one when a scan has
  ended, and one when the service has started. That one is taken
  beside the callers, after Windows was told that the service runs,
  and not before: it opens up to 64 folders, a disk that is asleep or
  failing can take long over that, and a service should not fail to
  start for a folder that it leaves out. Nothing is lost by it, since
  every scan looks for itself. Reading the list or the status takes
  nothing out: the list says what is at the entry's place and that the
  next scan takes the entry out.
- *Only an answer ends an entry.* A drive that is not there may have
  the folder on it still, and a folder that could not be opened or
  asked may be the one that was named. Such an entry rests: nothing is
  left out for it, the list, the status and every scan say so, and it
  counts again once the folder is seen to be the same. "Nothing is
  there" is an answer only from a volume that answers: on Windows one
  whose top opens, and elsewhere one that the nearest folder above the
  place is on. It is put together from two looks, and a drive can
  arrive between them, so it has to be said twice before it stands.
- *Only the volume that the folder was named on can give that answer.*
  By how Windows keeps the names of its volumes, which the review read
  on a machine of its own, a name can stand for a drive and not for
  what is in it: a card reader would keep its name whatever card is in
  it. So an answer that would end an entry is first held against the
  volume that is there, which costs one more question in the rare case
  that it is asked: a folder's number begins with its volume's own
  serial number, and the top of the volume says which one is there. On
  another volume the entry rests like one whose drive is away, and the
  list says so. The volume is asked after the look, so a medium that
  was changed between the two would have its "yes" given to an answer
  about another one: the place is therefore looked at once more after
  the volume has said yes, and that look is the answer. What is left
  is a medium that is changed twice by hand within that moment. A volume that was made anew under its old name is
  another volume too, so its entries stay until an administrator takes
  them back: nothing is left out for them, and nothing can be made to
  fit them, since no folder of the new volume has a number that begins
  as theirs do. Elsewhere a volume is known by the number of its
  device, and another medium under the same number is not told apart.
  No card reader was at hand: this was read and not tried.
- *The look is done without the lock on the state*, because it opens
  folders. Under the lock an entry is taken out only if it is still,
  field for field, the one that was looked at: one that was taken back
  and named anew in between stays.
- *If the shorter list cannot be written*, the entry stays and rests,
  the log says so, the scan goes on, and the next look tries again.
- *The record of changes* has a line for it, `exclusions.ended`, as
  the service's own and not as anybody's act: with the path as the
  folder was named, who named it and when, and what was seen. That is
  what an administrator needs to name the folder again. The scan's
  caller is told how many folders the service took out of the list.

This is the one change of the list that no administrator makes. Any
scan can cause it, a user's too. It only ever leads to more being
scanned, and nobody brings it about without having changed the folder,
or one above it, first.

What it costs: an entry does not outlive a folder that a program
replaces with a new one, as an updater may, nor one that is moved away
at the moment a scan starts and back a moment later. And what it
leaves open is the time between a folder going and the next look: a
folder with the number, the owner and the mark of the one that was
named, put there within that time, counts as the one that was named.
Step 4 brings scans on a schedule; a look now and then without a scan
would shorten that time further and is not built.

**What cannot be left out.**

| What was named | Why not |
|---|---|
| A file | Only a folder can be left out |
| A folder on a file system that does not say of itself that a file can be opened by its number. Microsoft documents of FAT that a file's number there can change; no such volume was tried | It could not be told from another folder that is put in its place. To go by the place alone for such a folder was considered and not built |
| A folder on another computer | A path that names a share is turned down like a path to scan. One that only leads to another computer, through a link or a drive letter, has no place: Windows is not asked where such a file is, because it may have to open the folders above it one by one to answer, and the service would do that with the system's rights on a computer that a caller chose |
| A folder on a file system that keeps no mark for a folder. Microsoft describes ReFS as one, which is what a Dev Drive of Windows 11 is; no such volume was tried | A folder that was made to have its number and its owner could not be told from it. To take such a folder by its number alone, which is 128 bits wide on ReFS, was not looked into |
| A folder that the service itself cannot open by its place, or of which the system does not say who owns it | It could not tell before a scan whether the folder is still the same |
| A folder whose place takes more than 2,000 bytes to write, or a path longer than that | The list and its file have bounds |
| A folder that is in the list, by its own number, its owner and its mark | It is told which number it has there |
| A 65th folder | Whoever needs more names a folder that holds several, and is told what that means. A list that is full says so before the folder is opened, so that a folder which is not taken is not given a mark |

**What an entry says about itself.** Leaving a folder out is safe only
as far as nobody but an administrator can put a file into it. That is
not the service's to decide, so it takes the folder and says what it
sees, when the folder is named and every time the list is read. What
the folder is comes first, because that a whole drive or the system
itself is left out is the most that can be said of an entry, and
nothing that is said is cut: the sentences about who can write are
bounded, with a count of those that are not shown, and the folders of
the list that an entry lies in are one sentence.

- *What it is*, if it is a whole drive, the folder of Windows itself
  or one that holds it or lies in it, the folder that holds the users'
  folders, or on a drive that can be taken out, where another drive
  that is made to look like it would be left out as well. A drive
  counts as one that can be taken out if Windows calls it so, or if
  its disk is connected by USB, by FireWire or as a card: a disk in a
  case with a cable is a fixed disk to Windows.
- *Who else can write into the folder itself*, read from its owner and
  its access rights at that moment. On Windows what counts is who is
  allowed to put something into the folder or to change who may, other
  than the system, the administrators and the installer of Windows:
  "every user of this computer can put files into it" for the groups
  that every user is in, and other users and groups by name. An entry
  of the access list that refuses something is not worked out against
  the ones that allow, so the answer errs on the side of naming
  somebody.
- *What was found below it.* A folder like the one that holds the
  users' own folders is closed itself and open one step further down.
  So when a folder is named, the folders below it are looked at, the
  nearest first, for the first one that somebody else can write into:
  at most 2,000 of them, and for at most three seconds. What that
  found is kept with the entry, with how many folders were opened and
  asked and whether that was all of them. The look is not done again
  when the list is read. An entry never says that nobody can write
  below it.
- *That other entries leave it out already*, by their numbers.

Before every scan each folder is also asked who else can write into
it, without the names, and the scan's line in the log says into how
many. The status tells a caller who may read the list how many of its
folders are left out at that moment, how many are not, and into how
many of the first somebody other than an administrator can write. One
that could not be looked at for that counts with the open ones.

There is no look at the folders above an entry. Whoever can put
another folder in its place, or in the place of one above it, gets a
folder that is scanned: that is what the folder's number, its owner
and its mark are for.

**In a scan.** The scan's line in the log says how many folders it
leaves out, into how many of them others can write, and how many
folders of the list it does not leave out; the line about its end says
the last again. The caller is told that count with the end of the
scan, next to the report and not in it, since the report is the
engine's and knows nothing of the list: the command line prints it as
a note on standard error, and the history has it with the scan. An
administrator who set the list has no other way to find out that a
folder is scanned after all. The engine does the rest, by
[its rules](#the-scan-pipeline): a folder that really lies in one of
them is passed over whole, and a file that the scan opens is left out
only if it is really in such a folder and has no second name
anywhere. The report's fifth list has what was left out. The command line prints it, never
with a number of files next to a folder that was passed over, and a
scan that came to nothing but what is left out says "Nothing was
scanned" where a clean scan says "No threats found", and ends with an
exit code of its own, 3. The history has the two counts with each
scan, and says it the same way. If the system did not say where some
file or folder is, that file was scanned and that folder was walked,
the report counts them, and the log says so once for the scan with
the first reason.

**The file** is `exclusions.json`, a part of the state like the
settings: replaced as a whole, looked at before it is read, put aside
if it cannot be used. What differs is what "cannot be used" leads to.
It always means that no folder is left out, never that more is:

- an entry that lacks its volume, its names, its number, its owner or
  its mark makes the whole file one that is not what it should be,
  because an entry without names would be a whole volume, and one
  without its number, its owner or its mark would be more folders than
  the one that was named;
- so does an entry that the service could not have written: a name
  that is no name of a file, a number that the list has not given out,
  the same folder twice, more folders than the list takes;
- every caller is told with `status` that the list could not be used,
  since every caller's scans read more than they did before, and the
  record of changes has a line of the service's own about it.

A number is not given out twice for as long as the file lasts, so a
number in the record of changes names one entry. The record has a
line for every folder that was named, every one that was taken back,
and every one that the service took out, with the path as it was
written and the place.

**What a real Windows showed.** [On CI's
Windows](TESTING.md#the-folders-that-scans-leave-out-with-two-real-users),
with the service installed and a second user without administrator
rights: that user's scan left a folder of the list out by the folder
above it, by a drive letter of the user's own making and by the
folder's own name, and the last of these did not end like a clean
scan. A file in the folder that the user gave a second name elsewhere
was read. A new folder that the user made where the folder had been,
and then a link in its place, were said by the list to be what they
are; the user's own scan read what the link leads to where it lies,
said that a folder of the list was not left out, and the service took
the entry out. The folder carried the mark that the list has, by
Windows' own tool. A folder whose name was written in other letters
after it was named was still left out. The thread that lists was told
where a folder is while it acted as the user. And a folder that is
reached through the computer's own share [was not asked where it
is](TESTING.md#what-windows-answered-about-folders), by either of the
two looks.

**What it costs.** A scan through a service whose list is empty asks
nothing. With a folder in the list, every file that a scan opens is
asked where it is: between 18 and 47 millionths of a second for a file
on CI's Windows, by the machine that a run was given, and half a second in a scan of sixteen
on Linux.
[BENCHMARKS.md](BENCHMARKS.md#what-leaving-a-folder-out-costs-a-scan)
has both.

**What this does not do.**

- *It does not make a folder that others can write into safe to leave
  out.* It says so and takes it: the administrator decides. A file in
  such a folder that others may write to is not looked for either,
  only folders are.
- *It does not follow a folder that changes hands, or one that is
  moved.* An administrator who takes a folder of the list over, gives
  it to somebody or moves it has to name it again. It is scanned from
  then on, and the next look takes its entry out.
- *It does not keep a folder from being changed while a scan runs.*
  The folders are not held open: a folder that scans leave out should
  not be one that cannot be removed or made anew because of the
  scanner. A folder that is swapped while a scan runs is, for that
  scan, what was there when it started, and the look at the end says
  so in the log and ends the entry.
- *A folder on a drive that can be taken out* is known by nothing that
  a drive made elsewhere could not have: its number, its owner and its
  mark are all on the drive. The entry says so.
- *A file with a second name is not left out for the system's
  answer.* The system may answer with any of a file's names, so a file
  that has more than one is read wherever a scan opens it: by its
  other name, and by its name in the folder too when a scan is given
  that file. The report counts such files. A folder of the list is
  still passed over as a whole, with whatever is in it.
- *Deny entries, and entries that allow on a condition.* Neither is
  worked out. The first can name somebody who is refused elsewhere,
  the second counts as one that allows.
- *A drive that can be taken out* is known by its kind and by how its
  disk is connected. A disk that is plugged in by a connection that is
  also used inside a computer, as one over Thunderbolt can be, is not
  told from one that is built in. No drive that can be taken out was
  met in a test.
- *The smallest right that carries a mark* was not looked for. It is
  more than the right to write a file's attributes and no more than
  the right to read and to write it.
- *The name of a user or group of a domain* may be asked of the
  domain's controller when the list is read, for the at most four that
  a sentence names.
- *A folder that a cloud service fills in on demand* can be left out.
  What the look below it does there, which lists folders, was not
  tried.
- *The time bound of the look below* is checked between two folders. A
  folder that takes long to open holds it up for that long.
- *On Linux* all of this is there for the service in a terminal, and so
  that most of what is decided from the answers is tested against a
  real system. Who may write is read from the owner and the mode
  alone.

#### Scans that are set for a time of day

An administrator sets a scan for a time of day, every day or on one
day of the week, of everything or of up to 16 folders. When its time
comes, the service starts the scan itself: with its own rights, since
nobody is there whose rights it could read with, and so by no name.
What is here is what follows from that. It was built in two cuts,
[a scan that goes well](ROADMAP.md#the-schedulers-first-cut-as-built)
and [a scan that does not come to its end](ROADMAP.md#the-schedulers-second-cut-as-built),
and the service that Windows runs has started no such scan yet: that
is the step after them.

**Two files.** `schedules.json` is what an administrator set, and
changes only when an administrator changes it. `served.json` is what
the service remembers about each schedule, by its number: up to which
moment it is served, how its last scan ended, how many scans in a row
had no end, until when it rests. They are two so that what somebody
set is not a file that the service writes every night, and nothing in
the second is anybody's setting: without it every schedule counts as
served up to now, which makes up no scan and runs none twice. They are
written one after the other, so they can disagree, and the rule for
that is one-sided: what is remembered about a number that no schedule
has is dropped, and a schedule that is set has what is remembered
about its number written anew and written first.

**A schedule names a place, and a moment is what the clock shows.**
A scan on a schedule reads with the service's own rights, so it must
not go where a user sends it. The path that an administrator wrote is
opened once, as that caller, and the schedule keeps where the folder
really is: [the same seam](#the-folders-that-scans-leave-out) that
says where a folder of the list is. And a schedule for 03:00 means the
03:00 that the computer's clock shows, so the service keeps "the 03:00
of the 24th was served" as a date and a time of day, and never as a
point in time: a point in time has to be compared with a time of day
that depends on the zone, and a user may set the zone.

**The look at the clock is a call.** `Server::look_at_the_clock` is
all that makes a schedule run. The two programs call it from a thread
once a minute, and a test calls it after it has turned a clock of its
own, which is how every row of the rule is tested without waiting for
a night. For each schedule, in the order of their numbers, one
function says whether it is due: the last moment that the schedule
names and the clock has reached is later than the one that is
remembered as served. A computer that was off makes one moment due,
however many passed; a clock that is set back makes none due; and a
served moment that lies further ahead than any schedule can be served
was left by a wrong clock, and is taken back. For three minutes after
its first look, and after a jump of the clock, a look does nothing
about a schedule.

**One scan at a time, on a thread of its own.** A look that finds
something due starts a thread, which runs what is due one scan after
the other and ends when nothing is. Such a scan has a place of its own
beside the callers' scans: no caller is told "busy" for a scan that
the caller cannot see, and callers who hold every place cannot hold up
the night. It is for a caller with an administrator's rights to see
and to stop.

**What is written, and when.** Before a scan starts, `served.json`
says that it starts: the moment counts as served, the scan has no end,
and it is counted among the scans without one. If that cannot be
written, the scan does not start, because a scan whose start is not on
the disk could be started again after every end of the service. When
the scan has ended, its end is written to the same notes, if they are
still about that scan. The history has the scan like any other, among
the administrators' scans and as nobody's: its start line says which
schedule started it.

**A scan that does not come to its end.** The service writes down
that a scan starts before it starts it, so after any end of the
service the notes say what was going on. What follows is one function
of a schedule, its notes and a look at the clock, `schedules::turn`,
and one rule stands above its rows: no moment gets more than two
scans. A scan that was stopped with the service is run once more for
its moment. A scan under which the service ended is found at a look
at which no scan on a schedule runs: the look marks it, and that mark,
the time among those at which scans had no end, and a rest if one is
due are one writing of the file, so a scan is counted once whatever
becomes of the service next. The first such scan in a row is run once
more. After the second, the schedule rests for a week and has one scan
after that. And after two such scans within a day, of whatever
schedules, no scan on a schedule starts for a day: twice in a day is
as often as Windows is to start the service again by itself, once the
registration tells it to, which it does
[not yet](#what-is-not-there-yet), and a third end would then leave
the computer without the service. A rest and that day are times in
UTC, and neither holds for longer than it was meant to from any look:
a clock can be wrong when one is written. The same goes for the times
from which the day is reckoned, of which the last two are kept. One
that lies more than a day after the time that is being written was
left by a wrong clock and is forgotten then: kept, it would stay the
later of the two for good, the two would never again be within a day
of each other, and the rule would never hold again.

**Notes that cannot be written, or cannot be used.** An end that
cannot be written when its scan has ended is kept and written at a
later look. Until then the service goes by the notes as they would be
with it, so that such a scan is not found as one without an end.
Notes that could not be read when the service started are read again
with every look, and a file of them that is in the way is tried to be
put aside again with every look; the scheduler writes over neither,
and until one of the two has worked no scan on a schedule starts and
every caller is told so. The service keeps the look at a file that it
was started with for this, which is the one place where a part of the
state is read while the service runs.

**The watch.** A scan can come to a call of the system that does not
come back. Every later moment of its schedule would count as served by
it, and every other schedule would wait behind it. So the looks at the
clock watch the scan that runs. A scan counts its steps on the token
that it is stopped by: a name listed, a file begun, a piece read, a
member unpacked, a result counted. A look that finds the count where
the look before left it counts one, and after thirty in a row the scan
is given up. Looks are counted, and not the time between them: a
computer that slept for a night has made one look when it wakes. A
scan that is given up is told to stop, has its end in the history,
with the files that its threads were at, and in the notes, and has no
place among the scans any more, so the next look starts what is due.

The watch is over the scan from its first question, which drives
there are, to the look at the list of folders to leave out that
follows it: that look asks the system about folders as the scan does,
so the scan's thread makes it before it claims the scan to write its
end. It is kept also when no schedule is left: a scan whose schedule
was taken back runs on to its end, and can wait in a call like any
other.

The looks at the list that the clock's own thread makes once an hour,
and that the start of the service makes, are watched by nothing. If
the clock's thread waited in one of them, no look at the clock would
be made, and nothing starts a scan but a look. That is said, where it
cannot be mended from inside: the service keeps when it last looked
at its clock, in time that no setting of a clock moves, and once that
is more than five minutes ago while a schedule is set, every caller is
told that no scan on a schedule starts and for how many minutes the
service has not looked. Nothing is written about it, since the look
that would write is the one that does not come. The service cannot
tell a look that waits from a computer that slept: where the count of
time goes on during a sleep, which by what is known here it does on
Windows and which was not tried, a caller who asks in the minute after
the computer has woken is told the same though nothing is wrong. So
the sentence says how to tell the two apart, which is to ask again a
minute later.

Nothing reaches into the call that such a scan waits in. Its thread
is left where it is until it comes back or the service ends. It holds
no lock and no place among the scans, and the end of the service does
not wait for it. What it does hold is what it had open: the folders on
its way and the file that it was at stay open for as long as it waits,
so a drive that it was reading may not be taken out cleanly before the
service is started anew, which was not tried. Whose the scan is, its
thread's or the look's, is settled by one word that each side changes
in one step. The thread takes it before it writes that the scan has
started and again before it writes how it ended, and the look takes it
to give the scan up; whichever is second finds that it is, and a
thread that comes back to a scan which was given up writes nothing.
Neither does one that a fault in the service ends where it waited: the
thread knows which scan it was in, and of a scan that was given up it
takes back its count among the threads that are left behind and
nothing else, since what the looks keep is about the next scan by
then. No more than two such threads are left behind: after the second,
no scan on a schedule starts until one of them comes back, or the
service or the computer is started anew.

**Each place by itself, and said when it was not scanned.** A caller's
scan fails as a whole when one of its paths cannot be opened, because
the caller is there to be told. A scan on a schedule opens each place
by itself, from the top of its volume and through no link, and scans
what it could open. A place that another program holds is tried once
more when the others are open. To keep a folder from being scanned is
what somebody with something to hide in it would do, so a place that
was not scanned is said as loudly as a finding: a line of the log for
each, the history names each with why, and every caller is told how
many there were and when a scan last scanned them all. What the scan
passed over inside a place, a file that was held back or a folder that
lay too deep, is kept in the history too, since nobody has its report.

**What the check of who signed a file said.** In a caller's report
every finding that gives way to a signature says what the check found.
Nobody is handed the report of a scan on a schedule. Its end in the
history has counts and a few names, and whoever reads there that a
night's scan reported the files of a signed program is not told why
the signature did not count. So the service writes one line about it
at the end of such a scan, if the check was asked at all: how many
files it was asked about, how many it vouched for, and for the files
that are reported why not, by the check's
[own word for the reason](TRUST.md), the reason of the most files
first, each with what the check said of the first such file. That
names who signed a file and no place, and it is cut and made
printable, since a name in a certificate is somebody else's text. For
the installed service the line matters more than elsewhere: it
[asks nothing of the network](#with-the-callers-rights), so
`revocation_unknown` is what it says of a signature that holds
wherever Windows has nothing stored about the certificates.

**Who is told what.** Every caller is told when each schedule runs,
how much it scans, when its last scan ran, how that ended, and how
many places it did not scan. Which folders a schedule names, who set
it and when, is told to a caller that may set one, and what a scan
found is in the administrators' history. That is less than
[the phase's table](ROADMAP.md#phase-6-a-service-and-scans-on-a-schedule)
gave a user at first; it has had it so since 2026-12-25. It is one
function.

**The clock is a seam.** The service is given its clock as it is given
the system that it asks about folders, and a test turns one. A reading
is the local date and time of day, the same instant in UTC, and a
count of time that no setting of a clock moves. A local time that no
zone of the world has, more than 14 hours ahead of UTC or more than 12
behind, is not believed, and whoever sets a schedule then is told that
the schedules go by UTC.

**A file's package, without a name.** A scan on a schedule goes by no
name, and the check of who signed a file finds a file's package by
names. So the service has a second way to a package, `packages.rs`,
which its program hands to the check when it builds its scanner: the
open file is asked where it is, every folder on that way is opened
from the top of the volume and kept open, and the two files of a
package are asked for in them from the file's own folder upwards. It
is the third thing that goes
[one name at a time from the top of a volume](#the-folders-that-scans-leave-out),
after a folder of the list and a place that a schedule names, and the
one that keeps every folder on the way: each is opened to be told
about it and for no more, so that a program which holds a folder above
a package cannot take the package from the files in it. What the
search does with what it finds under one of the two names is in
[TRUST.md](TRUST.md#package). Only a scan with the service's own
rights goes this way, and a scan on a schedule is the only such scan.
When one has ended, the service takes the way's count and says in its
log for how many files the search ended before it came to a package.

#### The quarantine for the whole computer

A user's own quarantine is a folder of that user's, and
[`warden quarantine`](QUARANTINE.md) works on it with the user's
rights. The service keeps another, for the whole computer, in the
folder of its state where the users of the computer are kept out, and
a caller asks the service to put a file into it:
`warden service quarantine add`, with `list` and `info` beside it, and
`restore` and `delete` for an administrator. What is built are the
first two steps of
[the piece of the roadmap that lays it out](ROADMAP.md#the-fourth-piece-as-laid-out):
taking a file and the list, and putting a file back and removing an
entry for good. Stopping a program and what starts a file are the
steps after them.

**The rule.** A file leaves its place, and comes back to one, with the
rights of whoever asked, through something that is opened once. And
the service's own rights change nothing outside the service's own
folder, and open no file there. An antivirus that removes files for
its callers with its own rights is a program that deletes on request
whatever the system may delete, and one that puts files back with its
own rights writes on request wherever the system may write. So:

- The service opens the file *as the caller*, for reading and for
  deleting in the same opening. Whether a caller "could delete" a file
  is then Windows' answer to the caller, and nothing that the service
  works out from an access list.
- Everything after that is asked of what is open: where the file
  really is, who signed it, its content and what is kept with it, its
  removal. No path is read a second time.
- A file comes back into a folder that the service opens *as the
  caller* too, from the top of its volume down and through no link,
  and is made by its one name from the folder that is held. Where a
  file can be put is then Windows' answer to the caller as well.
- That holds for an administrator too.

**How a file is taken**, in the order in which the code does it
(`server/quarantined.rs`):

1. *The opening, as the caller.* The path is checked as text, by the
   rules for a path to scan. Then the folder of the path is opened by
   that path, links on the way gone through, because it is the caller's
   path; and the file by its one name from the open folder, in one
   call, told to go through no link and to open nothing that is a
   folder, for reading and for deleting, shared for reading alone. That
   is the way a scan opens a file that it reads, for the same reason: a
   link under the name is refused before anything behind it is spoken
   to, and a file that Windows keeps in another form, compressed for
   one, is read as its content. A file whose content is not on the
   disk, because a cloud service keeps it, is refused: taking it would
   fetch it. Between the two openings the folder is asked what the
   file cannot be asked before it is open: whether it is on this
   computer, and whether its volume can be written to at all. In
   [the trial](TESTING.md#what-windows-lets-tried-for-the-quarantine)
   the image of a disc refused the opening for deleting with the
   answer that Windows has for missing rights, so the volume is asked
   first, and the refusal says what is so. The opening does not wait
   for a program that holds the file, and neither does the opening of
   the stream beside its content, which a program can hold by itself.
   The removal at the end cannot be told not to wait, and is kept from
   it another way:
   [below](#a-program-that-is-asked-before-the-file-goes).
2. *Where it really is* and how many names it has, asked of what is
   open.
3. *The guards* look at what is open: [below](#the-guards-handed-the-file-open).
4. *Room is held* in the store, and the file is copied into it: its
   content, and what the quarantine keeps with a file, each asked of
   the open file. The mark that Windows keeps with a file from the
   internet lies in a stream beside the content, which is opened from
   the file's own handle. With the entry goes a record of who asked,
   with which rights, by which path, and where the file really was, as
   a volume and names. The record is written first, then the copy,
   and when the copy has its name, that name is written through to
   the store's disk: by a flush of the copy behind its rename on
   Windows, which has no call for a folder, and by writing the folder
   through elsewhere. If the disk does not take it, the copy is taken
   out again and the file is not asked to go. The store and the file
   can lie on two disks, and two disks keep no order between them: a
   file that is gone from one while its copy has no name on the other
   would be a file that is lost.
   [A review found](ROADMAP.md#the-review-of-the-first-step) that the
   name was not written through on Windows as this was first built.
5. *The caller is told* that the file goes now, in a message of its
   own, `quarantine_removing`. That is how the service finds out
   whether its caller is still there: a caller that has gone away does
   not take the message, and then the file is not removed, and the
   copy is taken out of the store again. So ending the command while
   a large file is copied, with Ctrl+C for one, leaves the file where
   it is. Ending it after that message does not: the file is taken,
   and is in the list. A user cannot get a file back without an
   administrator, which is why the moment has to be a clear one.
6. *The removal*, through what is held. If the file does not go, the
   entry is taken out of the store again, and the file is where it
   was. That is so too when a program holds the file and does not let
   go of it within three seconds.

The system's side (`places/windows/taking.rs`, and
`places/unix/taking.rs` for the service in a terminal on other systems)
takes the caller's rights on for each opening that it makes and lays
them down after it: the folder, the file, the stream, for an
administrator the folders in which the file's other names lie, and on
a stick the second opening that takes a read-only mark off. Nothing
else is done with them on. The copy reads through what is held with
the service's own rights, and the store is written with them.

**The removal has two ways on Windows**, and the choice between them
is in one place, `quarantine::removal`, in plain code over the answers
of a handle, so that a stand-in for Windows can take it through every
turn. What Windows does at each was asked of Windows before anything
was built: [the trial](ROADMAP.md#the-trial-as-run).

- Where the file system has the newer way to remove, which the volume
  says and which is so on NTFS and ReFS: that way, with three flags
  together. One passes over a read-only mark. One has Windows look for
  programs that use the file as a program or a library, whatever other
  names the file has. One takes the name when the handle is closed and
  not when the last reader lets go. Refused, which is one answer of
  Windows and no other: a program uses it, and only then is Windows
  asked which programs have the file, for the answer. If Windows calls
  the question itself wrong, the other way is taken.
- Where it has not, which is FAT32 and exFAT: a read-only mark is
  taken off first, the removal is set the usual way, and then Windows
  is asked which programs have the file. If it names one, the removal
  is taken back and the mark put back: there the name would stay for
  as long as that program has the file, and a stick is pulled out. A
  question that failed never counts as "nobody".
- A removal that was set, finds a program on the file, and cannot be
  taken back is a file that goes when it is let go. That is answered
  as a file that was taken, with a note that says what is so until
  then: an answer of "not taken" would take the entry out of the store
  and be followed by the file's end.

**A file with more names** is taken by the name that was given, and the
content is still on the disk under the others. The answer says so, with
how many there are, and the command ends with the exit code 4. Which
names, an administrator is told, where the system names them, which
Windows does of the open file; a user is told the number, because a
name can lie in a folder that the user may not read.

##### A program that is asked before the file goes

A program can hold a file so that others go on reading it, and so that
Windows asks the holder before the file is removed or given another
name under it. Windows calls that an oplock for the handle. File
servers hold files so for the computers that they serve, and so do
programs that keep files open to be quicker with them: the holder is
told, closes what it kept open, and the file goes. Windows waits for
the holder's answer, and has no limit for it.

An opening can be told not to wait for such a program, and every
opening that the service makes for a caller is. A removal and a naming
through what is held cannot be told so. And the opening of a file that
is to be taken does not end such a hold, because the holder may go on
reading: so the first call that waited was the removal, with the copy
in the store already, for as long as the holder liked.

Such a call is made with a watch beside it
(`places/windows/waiting.rs`): a thread that, when the call has not
come back after three seconds, tells Windows to give up what the
calling thread is waiting for.
[Microsoft documents](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/breaking-oplocks)
that a call which waits for a holder can be given up, and that it ends
then with a word of its own. Nothing was done by a call that ended so:
the file is where it was, the copy is taken out of the store again,
and the answer is a file in use, with the programs that Windows names
as having the file. A holder that lets go when it is told is waited
for, and the file is taken.

- *Three seconds* is the service's choice, and one number for every
  such call. A program that answers at all answers in a moment, and
  whoever asked can ask again.
- *The watch gives up a call only while that call is not over.* The
  calling thread says "over" and the watch gives up under one lock, so
  the thread is still in the call then, or waiting for that lock.
  Nothing that the request does afterwards is given up by the watch of
  an earlier call.
- *The watch is a thread of its own*, started before the call and
  ended with it, and never started with a caller's rights on: a call
  that needs them takes them on inside.
- *It is the same for every call of the quarantine that Windows has
  wait so*: the removal of a taking on both ways, and on the way back
  the naming of the file, the removal of a file that is thrown away
  and the removal of what a cut putting back left behind. The
  emptying of a file that is thrown away is watched too. By
  Microsoft's list it waits only for kinds of hold that nobody else
  can have on a file while the service has it open, and a list that
  was read is not a run.
- *The waits add up.* A taking makes one such call, and a removal of
  an entry at most one. A putting back makes up to four, one after
  the other: the removal of what an earlier one left behind, the
  naming, and where the file is thrown away after that, its emptying
  and its removal. So one request can stand for twelve seconds, by
  the code. What a run showed is each call by itself, at three
  seconds.

No run had shown the wait. After
[a review found](ROADMAP.md#the-review-of-the-first-step) that the
opening of the stream beside the content waited for a program that
held it,
[Microsoft's description](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/irp-mj-set-information2)
of which calls ask a holder first was read against every call that the
quarantine makes, and it names the removal and the naming. Closing a
file is on that list as a call that
[never waits](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/irp-mj-cleanup2).
What CI's Windows did with a holder that never answers, with a call
that nobody keeps from waiting beside each of the service's, is in
[TESTING.md](TESTING.md#a-program-that-holds-a-file-and-is-asked-first).

##### The way back

Putting a file back and removing an entry are for a caller with an
administrator's rights, whoever asked for the entry. Putting back is
the strongest request there is: a file, with the owner and the access
rights that it had, in a place of the caller's choosing. A caller
without the rights is told so before any entry is looked up, in the
same words whatever it named, so the answer says nothing about what is
in the store. A user cannot get a file back without an administrator.

**How a file is put back**, in the order in which the code does it
(`server/returned.rs`):

1. *The entry* is found, by its identifier or the beginning of it, and
   held for this request: a second request for the same entry is told
   that one is at it.
2. *Where to.* The place that the entry's record has, as a volume and
   names, which is where the file really was and not the path that its
   caller once gave. Or the path that the request names, `--to`: its
   folder is opened by that path as the caller, links gone through
   because it is the caller's own path, and asked where it really is.
   Two things are looked at before the record's place is gone by. The
   record of who asked has a number for its layout, and one that this
   program does not write is left to the Warden that wrote it, with a
   place named or without: such a record may ask for more on the way
   back than this program does. And the record lies beside the entry,
   where the entry's own record lies under the entry's digest: the
   two said the same place when they were made, and if they do not,
   the place is not gone by and the request has to name one.
3. *What an earlier putting back left behind*, if one was cut off, is
   removed: see below.
4. *The way.* The folder that is to hold the file is opened from the
   top of its volume down: the top by the volume's own name, and each
   folder by its one name from the folder above, as what it is, with
   the caller's rights on. A link is opened as the link, asked what it
   is, and ends the way: it is named in the refusal, and nothing
   behind it is spoken to. That is the answer to a folder that
   somebody swapped for a link since the taking, and the service's
   log has it too, with who asked and for which entry. Every folder
   of the way stays open until the file has its name.
5. *The open folder is asked where it is*, and what has the file's
   name in it. Something there is refused, unless it is a file and the
   request says to replace it. A folder or a link is never replaced.
6. *The file is made* in the open folder by one name, a name of the
   moment that nobody could know beforehand, and only if nothing has
   that name. On Windows it gets two things at once, before any
   content: the mark of a file from the internet, without which the
   way through the quarantine would take that mark off a file, and
   the access rights that the entry holds for it, so that what is
   written is under the original's rights from its first byte, as
   far as the caller may give them. Then the
   quarantine's crate writes the content into it and checks it
   against the entry's record on the way: a file whose content is not
   what was taken is thrown away again and not put back. So is one
   that the disk does not take. Then its times, through its handle.
7. *It is given its name* within the same open folder, through its own
   handle: without the word to replace, only if nothing has the name.
   A naming that is refused, or that waits for
   [a program that holds one of the two files](#a-program-that-is-asked-before-the-file-goes)
   for longer than three seconds, changes nothing: the file is thrown
   away again and the entry stays. A file at the name that a program
   has open is not replaced either, and that is said as a file in
   use: see below. Then, on Windows, the read-only
   mark, and its access rights once more, which is where it is said
   what could not be put back of them. And the file and its name are
   written through to the disk.
8. *The entry goes.* Its disk can be another than the file's, and two
   disks keep no order between them: if the file's disk does not take
   the name, the file is there and the entry is kept, and the answer
   says both.

The service hands the quarantine's crate something that makes the
file (`quarantine::back`), as it hands it something that removes one
at a taking. The crate goes to no place, and the system's side
(`places/windows/returning.rs`, `places/unix/returning.rs`) does the
openings.

**What Windows is asked for on the way**, each with the caller's
rights on:

- No opening is made with the word for a program that may back files
  up. With it, a caller that holds that privilege switched on would
  pass every access right on the way. What an administrator may open
  decides.
- The folder that the file goes into is opened to have a file added,
  so a caller that may not add one there is told before anything is
  made, and without the word that shares deleting: nobody can remove
  it or give it another name until the file has its name. The folders
  above it are held by the one below each, since Windows gives no
  other name to a folder while something in it is open. The top of a
  volume is opened as everybody opens it.
- The access rights are put back with the caller's rights on too,
  though that is a call on a handle: Windows asks there whether
  whoever is on the thread may make somebody the owner of a file, and
  with the service's own rights on the answer would be the service's.
  An owner that an administrator may not give stays the
  administrator's, and a note says so.
- They go on the file before its content, and not when it has its
  name, where the quarantine of phases 4 and 5 puts them. That one
  names a file by its path, which the rights of the original can
  forbid. Here everything after the making goes through the one
  handle, and a handle keeps what it was opened with whatever the
  rights say afterwards: the content, the times, the naming, the
  removal if it comes to that. Only the mark of the internet takes a
  second opening, so it is made first.
- In the place of a file: what has the name is looked at as what it
  is, a read-only mark is taken off it through an opening of its own
  and put back if the file stays after all, and the new file takes
  the name. Between the look and the naming something else can get
  the name. A folder there is refused by Windows itself. A link that
  is put there in that moment is replaced as the link, and nothing is
  written through it.
- A file that a program has open is not replaced. The call that
  names the file is refused then, however that program shares the
  file, and Windows refuses with the word that it has for missing
  rights:
  [Microsoft's list of the call's answers](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1d2673a8-8fb9-4868-920a-775ccaa30cf8)
  has a target that is open under that answer. The two call for
  different things of whoever asked: to end a program, or to name
  another place. So after such a refusal two things are asked about
  the file that has the name.
  - *Who has it*, of Windows, through the opening that looks at the
    file: the question that a taking asks when its removal is
    refused. It changes nothing and keeps nobody out, and the
    programs that Windows names are in the answer.
  - *The file itself*: by one opening for deleting that shares the
    file with nobody, with the caller's rights on. It waits for
    nobody and is closed again at once; for that moment nobody else
    can open the file. Windows refuses it for want of rights if the
    caller may not remove the file, and looks at that first; it
    refuses it as a file in use if anybody has the file open for its
    content or for deleting.

  Both are asked every time. Where the caller may not remove the
  file, the answer is `not_with_these_rights`, in words that say so,
  whoever has the file open: ending a program would change nothing,
  and the words name one that has the file open as well. Otherwise a
  program that either finds makes the answer `in_use`. Where neither
  finds anything, nothing told the two apart, and the answer is
  `not_with_these_rights` in words that say both.
  On CI's Windows the first question named a program that had the
  file open for its attributes alone. The second does not find such
  a program, since an opening like that takes no part in sharing:
  [a run that had the second alone](TESTING.md#the-way-back-on-a-windows-with-the-real-calls)
  said both things for it.
  The way back has not been run in the place of a file that a
  program runs from. [The review](ROADMAP.md#the-review-of-the-second-step)
  that found the wrong answer tried the naming there, and it is
  refused; [the trial](ROADMAP.md#the-trial-as-run) asked Windows who
  has such a file, and Windows named the program. Stopping a program
  is a step that is not built. The refusal belongs to the form of the
  call that the way back uses.
  [A newer form](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)
  replaces a file while programs have it open, and they keep what
  they had open. The way back does not use it:
  [weighed and turned down](ROADMAP.md#the-mends-of-the-second-step-read-again).
- No call on the way waits for a program for as long as that program
  likes. The file that is made is shared with nobody, so no program
  reads or writes it while it is written. It can be found in its
  folder all the same, and Windows lets a program open it without a
  right to its content and hold it through that opening. So the
  naming, and the removal of a file that is thrown away, are made
  with [the watch](#a-program-that-is-asked-before-the-file-goes)
  beside them, as the removal of a taking is. And the stream of the
  mark is made by an opening that does not wait: if a program got
  there first and holds it, in the moment between the making of the
  file and that opening, the file comes back without the mark and a
  note says so.
- A file that is thrown away is emptied before it is removed, through
  what is held. If it does not go, because a program holds it or for
  another reason, what is left under the name of the moment has none
  of the content, and the answer names it. Nothing in the store
  remembers such a file. So whoever asked is told of it whatever else
  the answer is about, a content that was given up among it, and the
  service's log has a line of it: an answer can be read by nobody,
  and if the emptying failed too, which the line says then, the file
  still has content.

**Removing an entry** opens nothing outside the store, so it needs no
rights of the caller's but to be an administrator. An entry file that
cannot be used is no entry to anybody; an administrator is told that
it is there, and removes it by its identifier in full. The one thing
outside the store that a removal touches is what a putting back that
was cut off left behind, with the caller's rights: see below.

**What is cut off.** A putting back that the end of the service or of
the power cuts off leaves the entry whole, and at the place nothing,
or the file under its name of the moment, or the file under its own
name. The next start settles it inside the store only, as for a
taking: the entry gets a mark, which says where the file was going,
as a path and as the folder that the system named, and which name it
had while it was written. Nothing at the place is looked at then.

What a cut leaves under the name of the moment is not emptied by
anybody: it has what was written of the content, until the next
putting back or a removal of the entry takes it away. Who can read it
there is who could read the original. On Windows the access rights
that the entry holds were put on the file before its content, as far
as the caller could give them; an entry that holds none, of a file
from a stick for one, has those of its folder, as it will have when it
is back. On the other systems the file is made so that only its owner
can read it, and gets the original's permission bits before its name.

- The mark is shown with the entry to whoever may see the entry, and
  `status` says how many entries have one. Where the file was going is
  told to administrators only: it is an administrator's word, and can
  name a folder that is not a user's to know of.
- When an administrator looks at an entry with a mark,
  `warden service quarantine info`, the service looks at the place
  with that caller's rights, by the way that a file is put back, and
  says what is there at that moment: nothing, a file of the entry's
  size or of another, something else. It changes nothing, and it does
  not read the file: a file of the entry's size is not said to be the
  entry's file. The same for the mark of a taking that was cut off,
  whose file may still be at its place.
- The next putting back, and a removal of the entry, take away what
  the cut left under the name of the moment: in the folder that the
  mark names as the system named it, reached by the same way with the
  same rights, and only a file whose name is one of the quarantine's
  own making. A mark that only has a path, or names something else,
  has nothing removed for it, and the answer says what may still lie
  where.
- The mark is read by itself for that, apart from everything else
  that the store has about the entry: an entry file that cannot be
  used is removed too, and what a cut left goes with it. A mark that
  cannot be read says nothing of where. The entry goes all the same,
  or its file comes back, and a note says that a putting back was cut
  off and that what it may have left was not looked for.
- The mark goes with its entry. From then on nothing in the store
  says where a file may lie, so whenever a mark goes while something
  may still lie there, not looked for or not removed, the service's
  log keeps what the answer said.
- An entry has one mark. If what a first cut left could not be
  removed, and the next putting back is cut off as well, the second
  mark takes the place of the first, and nothing names what the first
  cut left: the answer that would have said so was cut off with the
  request.
- A file that had its name already stays where it is. A second
  putting back is then refused, because something is at the place,
  and the administrator removes the entry.

##### The guards, handed the file open

The two guards of `warden quarantine` look here too, each with its word
that takes a file past it: a file that is part of the operating system
stays where it is, and so does a driver that Windows loads while it
starts. Each is handed the file open and answers for what is held.

- *Files of Windows.* The check of who signed the file reads through
  what is held, by a second handle to the same opening: a second
  opening that keeps the file from changing would have to forbid
  deleting, which the first holds the right to. It asks nobody over
  the network, on purpose, and it looks for no package of the file: a
  package is found by the folders above a file and vouched for by two
  files in it, and those would have to be opened by a name, or with
  the service's own rights. So a file that only its package says is
  part of the operating system is not known to this guard, which
  `warden quarantine` knows. A file that carries its signature, and
  one that a catalogue of Windows names, is.
- *Boot drivers.* Which files Windows loads while it starts is in the
  services' keys of the registry, which every user can read. They are
  read anew for each file, with the service's own rights, and compared
  with where the held file really is, in the full names that Windows
  writes. A driver whose key writes its path in the short names of an
  older Windows is not known by this comparison: telling would take a
  question by a name, which is not asked here. And one key that could
  not be read is enough for every file to stay, with what could not be
  read in the answer: it can be the key of a driver whose file this
  is. `warden quarantine` goes by the keys that it could read.

##### Who is told of what, and how much the store holds

| | A user | With an administrator's rights |
|---|---|---|
| Take a file | A file that Windows lets this caller open for reading and for deleting | The same, with the administrator's rights |
| The list, and one entry | The entries that this user asked for without an administrator's rights: what the file was called, when, its size and hash, and the marks of a taking or a putting back that was cut off | Every entry, with who asked and where the file really was; of an entry with a mark, where a file was being put back to and, asked for the one entry, what is at the place at that moment |
| An entry that is somebody else's | The answer for an identifier that no entry has: the same code, the same words, and a count that leaves it out | |
| Put a file back, remove an entry | Refused, in the same words whatever is named, before anything is looked up | Any entry, whoever asked for it |
| How many entries there are, in `status` | How many are this user's to see, and how many of those have a mark | The same of all entries |

At a service in a terminal every caller is its owner, and is told of
all.

What a user puts in, the user cannot take out, so without limits one
user could fill the store for good:

| Limit | For whom |
|---|---|
| The store never takes its disk below 2 GB free or 5 hundredths of it, whichever is more | Everybody |
| One file is at most 4 GiB, as no scan reads a larger one | Everybody |
| What users' requests put in is at most 10 hundredths of the disk together | Users |
| One user has at most 1,000 entries | Users |

A request holds its room from before the copy until it has ended, so
the limits hold when two requests come at once, and the store is not
held closed while one of them copies. An entry that is on its way is in
no list: it may still be taken out again.

**A refusal has a code of its own for each reason**, so that the
command line can say what to do about it:

| Code | What it means |
|---|---|
| `not_with_these_rights` | Windows does not let this caller open the file for reading and for deleting |
| `left_by_a_guard` | A guard left it. The message says which, and which word takes a file past it |
| `in_use` | A program holds the file so that it cannot be opened, or holds a part of it, such as the stream beside its content, or uses the file and Windows does not let it go, or holds it so that Windows asks that program first and does not let go within three seconds |
| `on_another_computer` | The file is on another computer |
| `read_only_medium` | It lies on a medium that can only be read |
| `too_large`, `no_room`, `over_a_limit` | The limits above |
| `not_taken` | Something else that the message says: a cloud service keeps the file's content, the system did not say where the file is, or it answered the removal with something of its own, as for a drive that was taken out |
| `not_found`, `bad_request`, `not_allowed`, `unavailable` | As for a scan: nothing is there, or a folder or a link; the path is none for the service; the caller's rights are not to be had; the service keeps no quarantine |

And for the way back, where the entry is still in the store after
each:

| Code | What it means |
|---|---|
| `needs_administrator` | Putting back and removing take an administrator's rights |
| `a_link_on_the_way` | A link is where a folder of the way should be. The message names it |
| `something_there` | Something has the file's name at the place. A file is replaced with `--overwrite`, a folder or a link never |
| `needs_a_place` | Where the file was is not known, or not gone by: the entry has no record of who asked, or the record does not say what the entry itself says. `--to` names a place |
| `not_with_these_rights` | The caller may not add a file to the folder, or may not remove the file that is to be replaced. Or Windows refused to put the file in the place of another with its one answer for missing rights and for a file that a program uses, and nothing told the two apart: the message says both then |
| `in_use` | Another program holds a folder of the way; or has the file open that is to be replaced, with the programs that Windows names; or holds that file, or the one that was written, so that Windows asks it first, and does not let go within three seconds |
| `read_only_medium`, `on_another_computer` | The folder is on a medium that can only be read, or on another computer |
| `not_found` | No entry begins so, or a folder of the way is not there, with its name |
| `busy` | Another request is putting this entry back or removing it |
| `not_put_back` | Something else that the message says: the content is not what the entry's record says, the record is of a layout that a later Warden wrote, the disk did not take the file, or the file is back and its disk did not take its name, so that the entry was kept |

Whatever the code, a refusal that ends with "a file was left in"
names a file that was made for the putting back and did not go when
it was thrown away, and says whether it was emptied.

**What is on the disk.**

| In the folder of the state | What it is |
|---|---|
| `quarantine` | The store, in the layout of every quarantine, by the crate that keeps one: an entry is the content under a cipher with its record behind it. A file `through-handles` marks it as a store that a program which works by paths does not open: `warden quarantine --dir` is turned away with a sentence. The service holds its lock for as long as it runs, and a service that finds it held starts without a quarantine and says so to every caller |
| `quarantine\attached\<entry>.asked` | Who asked for the entry: the record that decides whose it is. It is on the disk before the entry has its name |
| `quarantine\attached\<entry>.cut-off`, `<entry>.put-back-cut-off` | The marks of a taking and of a putting back that were cut off, made when the service next started |
| `quarantine-users.jsonl` | What users' requests changed in the quarantine, a line of JSON each, in the form of the record of who changed what. A record of its own, because a few thousand lines of users' files would push every line about an administrator out of the other, where an administrator's taking is written |

After a start, what a run that was cut off left is settled inside the
store's folder, and nothing outside of it is looked at. Half a copy is
removed. A copy that is whole is kept and marked, because its file
may or may not be gone from its place: with its name, or given it
then. A whole copy is never removed there, since nothing looks
whether the file is still where it was. The entry says so to whoever
may see it.

A file that Windows keeps encrypted for its user is read as the
caller, and lies in the store as its content, under the store's own
cipher with the key beside it: an administrator can read it there.
That follows from how the file is read, and no test has such a file.

A service that is told to stop takes no more files, and lets go of the
folder when the last taking has ended. `warden service uninstall`
removes a quarantine that holds nothing with the rest of the state,
and leaves one that holds entries where it is, with the folder around
it: what is in it are people's files.

#### A file that is in the way

A file in the folder whose access rights give the system nothing, or
refuse it by name, is one that the service can neither look at nor
move away: it has kept none of the system's privileges that would let
it. No user can make such a file there; it takes an administrator.

What the service can still do is put a new file in its place.
[On CI's Windows](TESTING.md#a-file-that-the-service-itself-is-refused)
it did, to a file that leaves the system out and to one that refuses
it by name. That fits what Windows documents:
[a right on a folder](https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants)
to delete what is in it, `FILE_DELETE_CHILD`, and the service has
every right on its folder. The test did not take that right off the
folder to see the other side. The review of this step did, on another
Windows, and the new file was refused there.

The new file takes what the old one held with it, so whether the
service does this depends on what the file is:

| The file that is in the way | What the service does |
|---|---|
| `service.log` | Puts a new log in its place and starts. The new log says so in its first line. A log's lines are worth less than a service that runs and says what it found |
| `service.log.1` | Leaves it where it is, until the current log is full and takes its place |
| `settings.json` | Nothing by itself: it has not read what the file holds, and that may be what somebody set. The defaults hold and every caller is told. The next change by an administrator tries to put a new file in its place. If that works, the record says who did it, what was the matter with the old file, and all the settings as they are from then on: what the old file said about each of them is not known |
| `changes.jsonl` | Does not replace it, and keeps no record for this run. Changes are made and go to the log, and administrators are told to remove the file |
| `changes.jsonl.1` | Leaves it where it is and keeps the record. Its lines are not read back, also where they could be, and whoever reads the record is told that they are missing. When the current record is full it is not put over this file: it grows on and says so, until the file is gone |
| `scans-users.jsonl` or `scans-administrators.jsonl` | Does not replace it, and keeps no history in that file for this run. Scans run and are in the log, the other file is kept as before, and administrators are told to remove the file. The users whose scans would be in it are told that the history is not whole |
| `exclusions.json` | As for the settings: nothing by itself. No folder is left out and every caller is told. The next change of the list by an administrator tries to put a new file in its place, and the record says who did that and how many folders the list has from then on. This is the code that the settings use, with the list's words; no test has a list that is in the way |

The same goes for a file that the look finds open to other users and
that cannot be moved. A file of the service's own making that is only
held by another program, and one that a newer Warden wrote, are never
replaced like this: each may be what somebody set.

**Marked read-only besides, such a file cannot be replaced either.**
Windows does not put a file in the place of one that is marked so, and
the service may not take the mark off a file that gives it nothing.
On CI's Windows settings like that stayed the defaults, and an
administrator's change was refused with a sentence that says what is
to be done: remove the file, which may be marked read-only. A log like
that kept the service from starting, with its number 1. This is where
the service's reach ends, and it says so. The mark alone is no such
case: from a file of its own the service takes it off.

What an administrator can do to the service's files belongs to the
phase about a service that protects itself. What this step sees to is
that the service runs, uses nothing that it cannot vouch for, destroys
no settings and no record on its own, and says what it found.

### What is not there yet

- **The second piece's criterion in the virtual machine.** On CI's
  Windows it was gone through clause by clause with a second user, as
  a thread of the test and as a program that Windows starts for the
  user. The run in the virtual machine, with a restart in it, is the
  rest of the last step: [the plan](ROADMAP.md#the-second-piece-as-planned).
- **Most of what only an administrator may ask.** Changing a setting,
  reading who changed it, naming a folder that scans leave out and
  setting a scan for a time of day are there. To restore from the
  quarantine comes with the piece that brings it.
- **Getting a file out of the service's quarantine.** A file is taken
  into [it](#the-quarantine-for-the-whole-computer) and listed.
  Putting it back, removing an entry for good, stopping a program that
  runs from a file and removing what starts it are the steps after
  this one, so until they are built an entry stays where it is. The
  record of what users changed in the quarantine is written and is not
  read back through the service. And a file whose name Windows reads
  as something else, with a dot or a space at its end, is refused as a
  path to scan is; `warden quarantine` takes such a file into the
  user's own quarantine.
- **Starting again after a failure.** If the service stops with one of
  its numbers, or its program ends, it stays down until the computer
  starts again or an administrator starts it. Windows can be told to
  start a service again, and is not told so yet.
- **Scans on a schedule, for anybody but a test.** A schedule can be
  set, shown and taken back, the service starts its scan when the time
  comes, and what becomes of a scan that does not come to its end is
  built:
  [scans that are set for a time of day](#scans-that-are-set-for-a-time-of-day).
  The service that Windows runs has run schedules by the computer's
  clock on CI's Windows, which is
  [the last step](ROADMAP.md#the-fifth-step-as-built). The branch that
  all of it is on is not merged, none of it has run in the virtual
  machine, and that Windows starts the service again after a failure
  waits for the second piece's run there.
- **A signature that counts for the installed service** on a computer
  where Windows has nothing stored about its certificates: there the
  service clears no file by a signature, as that step found on CI's
  runner. The author left the choice of what to do about it to the
  agent on 2026-12-25. What the agent took is the review's proposal,
  to ask the network only about a signature that holds and is a listed
  publisher's: it is [being worked out](ROADMAP.md#open-decisions) on
  a branch of its own, and nothing of it is built.

## Design rules

1. **The engine is a plain library.** No user interface, no service code and
   no Windows-only APIs beyond a few file-opening hints. It can be tested,
   benchmarked and fuzzed in isolation, on any platform. Where it needs
   something that only Windows can answer or do, it says what it needs as
   a trait and a client hands it over: who signed a file, and reading
   with the rights of somebody else.
2. **Detectors report, a policy decides.** A detector returns findings, each
   with a confidence and human-readable reasons. A separate verdict policy
   turns the findings for a file into clean, suspicious or malicious. Every
   detection can therefore answer "why was this flagged?", and a new
   detector never needs to know what the product does about a finding. A
   detector may also say that its finding is not enough alone; whether
   something backs it up is again for the policy to see, not for the
   detector.
3. **Nothing is destroyed.** Quarantine is journaled and reversible. A
   guard belongs to this rule: a file that Windows itself signed stays
   where it is, because a false positive there can stop Windows from
   starting, and then nothing is left to undo it with. The quarantine
   states what it asks before it takes a file as a trait, `Guard`, and
   `warden` answers it with `warden-trust`; taking such a file all the
   same needs a flag that has to be given on purpose. Nothing is
   quarantined yet unless a person names the file.
4. **Files are hostile input.** Parsers get limits, and fuzz targets from
   phase 3 on. A file that cannot be read is reported as skipped with a
   reason, and a file that could only be checked in part is reported as
   such, with what was left out. Neither is ever silently dropped. A
   folder that cannot be opened is reported as a folder and counted apart
   from files, because nobody knows how many files it stands for. A
   detector that panics costs one file, not the scan.
5. **A path names one file.** Windows does not take a path as it is
   written: it drops a dot or a space from the end of a name and takes
   `NUL` or `COM1` for a device in any folder, while the file system
   underneath keeps such names apart. A scanner that opens files the
   ordinary way can be hidden from by a name, and a quarantine can be
   made to take the wrong file. So Warden walks, opens, takes and puts
   back by the form of a path that Windows takes as written, the one that
   begins with `\\?\`, and it reads a path that it is given as it is
   written. See [paths](#paths-as-they-are-written).

## Workspace layout

```
crates/
  warden-path/      how a path is written so that it names one file: the
                    form to open a file by, the form to show, and which
                    names Windows reads as something else
  warden-sigdb/     signature database: format, builder, reader, importers
  warden-engine/    detector interface, verdict policy, the parallel scan
                    pipeline, zip unpacking, the hash detector, and the
                    four things it asks a client for: who signed a
                    file, rights to read with, where an open file is,
                    and what is in an open folder, by its names
  warden-yara/      YARA layer: rule bundles and the detector that runs them
  warden-pe/        heuristic layer: a reader for Windows executables, the
                    indicators with their weights, the score, the detector,
                    and inert executables for tests
  warden-quarantine/
                    the quarantine: the entry format, the journal that
                    settles interrupted operations, what a file has
                    besides its content on Unix and on Windows, and the
                    guard it asks before it takes a file
  warden-trust/     who signed a file: the three routes to a signature,
                    the trust list, and the one module that asks Windows
  warden-autostart/ what makes Windows start a file: the four places, the
                    record of an entry, the rules for removing and putting
                    back, and the one module that asks Windows
  warden-layers/    the scanner as Warden ships it: the engine with its
                    detection layers put together, the same for every
                    program that scans
  warden-ipc/       what the service and its callers say to each other:
                    the messages, how they are framed, the caller's half
                    of a conversation, where the service is reached, and
                    the look a caller takes at a pipe before it speaks
  warden-service/   the service: the scans that run, a conversation with
                    one caller, the checks on what a caller asks, who a
                    caller is and with whose rights its scans read, the
                    one module that asks Windows for a pipe and for a
                    caller's token, and the installed service: what it
                    does under Windows' service manager, its folders, its
                    log, and how it gets onto a computer and off again;
                    what it keeps: the settings, who changed what, the
                    history of scans and the folders that scans leave
                    out, with the one module that asks Windows about a
                    folder
  warden-cli/       the `warden` command-line tool
  warden-calibrate/ development tool: measures the indicators on a public
                    dataset and fits their weights; not part of the scanner
  warden-dummy/     test program: a harmless stand-in for a program that
                    starts with Windows; not part of the scanner
calibration/        the counts the weights are fitted to, and the report
docs/               this document, the roadmap, format specs, testing, benchmarks
fuzz/               fuzz targets for the parsers
rules/              which public rule release the rule bundle is built from,
                    and which of its rules are left out, with the evidence
trust/              the publishers whose signature Warden trusts, with the
                    evidence
scripts/            fetch and check scripts, for Linux and Windows
```

The YARA layer is a crate of its own because its rule engine is a large
dependency. The engine crate stays small and builds in seconds; only what
needs YARA pays for it. The heuristic layer is a crate of its own for the
opposite reason: it depends on nothing but the engine's detector interface,
so the calibration tool and the fuzzers can use it without the rest.

The quarantine depends on neither the engine nor the detection layers: it
moves files, whoever asks. Of the other crates it uses one function, the
signature database's helper that writes bytes as hexadecimal.

The signature check is a crate of its own because it is the one part of a
scan that talks to Windows at length, through functions that need `unsafe`
code. It implements a trait of the engine, as the detection layers do, and
the engine never learns what a certificate is.

The autostart entries are a crate of their own for the same reason, and
for a second one: they need Microsoft's `windows` crate for the Task
Scheduler and for shortcuts, which are COM interfaces. Every other crate
uses the smaller `windows-sys`, which leaves COM out by design. The larger
one is built for this crate alone, on Windows alone.

The messages are a crate of their own so that a caller needs nothing of
the service to talk to it, and so that the fuzzer can read them without
either. The crate does not know the scan engine: a detection or a report
travels as the JSON that the engine writes.

The assembly of the scanner is a crate of its own because two programs
scan, the command line and the service, and each would otherwise put the
layers together by itself. It is forty lines, and the one place that says
in which order the layers run.

Crates planned for later phases: `realtime`, `netwatch` and `isolate` for
remote access isolation, and the Tauri app.

## The scan pipeline

Implemented in `warden-engine`.

```mermaid
flowchart LR
    walker["Walker thread<br/>enumerates roots"] -- paths --> workers["Worker threads<br/>read once, hash, run detectors"]
    workers -- outcomes --> collector["Calling thread<br/>tallies, notifies observer"]
    walker -- skips --> collector
    collector --> report["Scan report"]
```

1. A **walker** thread enumerates the scan roots and queues every regular
   file. It does not follow symbolic links or junctions, and it skips cloud
   placeholders (OneDrive files that are not on disk), because reading them
   would download them.
2. **Worker** threads take paths from a bounded queue. Each file is opened
   without blocking other programs and read exactly once. Its SHA-256 is
   computed on the way.
3. Files up to a size limit are buffered once and shared by all detectors.
   Larger files are still hashed, in a streaming fashion with constant
   memory, and still checked by hash; the report lists them as checked in
   part. A file of more than 4 GiB is not read: the report lists it as
   skipped, and the scan goes on.
4. Each **detector** inspects the file and returns findings. A detector is
   shared and read-only: signatures, compiled rules. What a thread needs to
   itself, such as a YARA scanner, lives in a **session** that the detector
   hands out once per worker thread.
5. If the file is a zip archive, its members are unpacked in memory and go
   through the same detectors, see [Archives](#archives).
6. The **verdict policy** first settles which findings count, then
   decides clean, suspicious or malicious from those, the file's members
   included. See [the verdict policy](#the-verdict-policy). If a finding
   that yields to a trusted signature would be reported, the worker first
   asks [who signed the file](#who-signed-a-file).
7. The **calling thread** collects outcomes, so an observer (the command
   line's progress line, or the service's queue of what to tell its
   caller) needs no locking.

Both queues are bounded, which gives back-pressure: the walker cannot run
far ahead of the workers and fill memory with paths. A scan can be cancelled
at any time and still returns a report of what it covered.

**Two scans.** The engine has two. The steps above hold for both, and
they differ in how a file is come to. `Scanner::scan` finds its files
by their paths, with the rights of the program, and is the scan of a
program that its user runs: the command line.
`Scanner::scan_open_folders_as` is handed open folders and files to
start at and no path, and opens everything below by its one name from
an open folder: [the walk on what is open](#the-walk-on-what-is-open),
which is how the service scans. The
two things below belong to the second alone. Both were built for the
scan by paths first, and that scan could be handed them until the walk
on what is open had taken everything over that the service does. Then
they were taken out of it: what a path leads to can change between a
listing and an opening, so a scan that goes by paths is no scan for
somebody else's rights, and no scan to leave anything out for
everybody.

**With other rights than the program's.** A scan on what is open can
be handed rights to read with. The walker then has them on while it
lists and opens folders, and a worker while it opens a file, and steps
3 to 6 run without them. A program that scans for somebody with fewer
rights than its own needs that: [with the caller's
rights](#with-the-callers-rights).

**Leaving folders out, by where they are.** A scan on what is open can
be handed folders to leave out, as places and not as paths, with
something that says where an open file is. A path says how a file was
reached and not where it is: a link, a drive letter of a user's own or
another spelling reaches the same file by another path. So the engine
asks about what it has open, and goes by five rules.

1. Without folders to leave out, nothing is asked.
2. Every file is asked after it is opened and before its first byte is
   read. It is left out if its place lies in a folder to leave out and
   it has exactly one name. No answer, a name that is not text, or a
   second name somewhere: it is scanned.
3. A folder that the scan was given is asked, as it was handed over
   open, and left out whole if it lies in one. A file that the scan
   was given goes by rule 2.
4. Below it, the walker keeps for every folder the place that the
   folder should have if nothing on the way there is a link. Only a
   folder whose place by that reckoning lies in a folder to leave out
   is asked once it is open, and it is passed over only if the answer
   agrees. So a scan that leaves out one folder asks about one folder
   and not about every folder that it walks.
5. Links are not followed, as before.

A place is a volume and the names from its top, and two places are
compared name by name, exactly as each is written: a folder in which
upper and lower case are different names is not taken for its
neighbour, and what does not match is scanned. The report names what
was left out by the path that led there, counts folders and files
apart, and has no number of files for a folder that was passed over,
because nobody counted them. A scan that read no file and left
something out says that nothing was scanned, which is not a clean
result. On Linux the engine asks the system itself. On Windows the
answer takes calls that the engine does not make, and the service
brings it: [the folders that scans leave
out](#the-folders-that-scans-leave-out).

This is not the engine's older way to leave something out, by a path
that a client names, which goes by the text of paths. That one is for
a program that scans with its own rights for its own user, where
nobody else chooses a path.

**What cancelling leaves.** A cancelled scan starts no further file, and it
does not finish the ones it is reading either: a file of many gigabytes
that is being hashed and an archive that is being unpacked are left where
they are. Such a file is in the report neither as scanned nor as skipped,
like the files that the scan never reached; the report says that it was
cancelled. Half an archive would be no result to stand by. What runs to
its end is one pass of the detectors over the file or the archive member
at hand, and the limits on those sizes bound it. Before, a cancelled scan
read every file at hand to its end, which for the image of a disk is
minutes.

**A bound on one file.** A scan reads no file of more than 4 GiB
(`ScanOptions::max_file_bytes`). The system is asked for the size of
the open file before its first byte is read, and the reading holds to
the bound as well: a file can grow while it is read, and some say
nothing true of their size, so a file from which more bytes come than
the bound is left where that shows. Either way the file is in the
report as skipped, with the reason `too_large_to_read`, and the scan
goes on. Without a bound, a file of terabytes that holds nothing,
which takes a second to make, keeps a scan at one place for hours. The
word is another than `too_large`, the reason of a file that is larger
than the limit for content and so was checked by its hash alone: that
one is among the files that were scanned in part, this one among those
that were skipped, and a program that reads a report tells them apart
by the word. No detector that reads content loses a file by the bound,
since it is larger than that limit. What a file over the bound loses
is the check of its hash, and a list of hashes does not say how large
the files are that it names.

The bound is for one file and not for a scan. A thousand files of just
under 4 GiB are some four terabytes to hash, and a scan that hashes
them takes a step with every piece that it reads, so nothing that
[watches it](#scans-that-are-set-for-a-time-of-day) gives it up.
Whether a scan on a schedule is to have a longest time as a whole is
[not decided](ROADMAP.md#open-decisions).

**Steps.** A scan counts its steps on the token that it is cancelled
by: a name that a walker lists, a file that a worker begins, a piece
that is read, a member of an archive that is unpacked, a result that
is counted. The part of a file that is kept for the detectors is read
four megabytes at a time and what is only hashed a quarter of a
megabyte at a time, so a piece is never long in coming from a disk
that answers, and a scan that is told to stop leaves a file between
two. Nobody is told the steps one by one. They are there for whoever
watches over a scan from outside: a scan whose count stands still is
one that waits in a call, however large the file is that it reads, and
a token that was made to be watched also says which files the workers
are at. The service watches the scans that
[it starts itself](#scans-that-are-set-for-a-time-of-day) so.

### Paths, as they are written

Implemented in `warden-path`, and used by everything that touches a file
by its name.

A path has two forms. The **exact** form is the one a file is opened by.
On Windows it begins with `\\?\`: `\\?\C:\Users\me\setup.exe.` is the file
with the dot, and `\\?\C:\Users\me\NUL` is a file. It is made from the text
of a path alone: the path is made full, `.` and `..` are worked out, `/`
counts as `\`, and no name is changed. The **shown** form is for people
and for reports: the ordinary `C:\Users\me\file.txt` wherever that names
the same file, and the exact form where it would not. So a path in a
report, a quarantine record or a message always names its file, and can
be handed back to Warden as it stands. The command line prints a path in
the exact form in quotes, because what makes a name odd can be a space at
its end.

| | Given | Opened by | Shown as |
|---|---|---|---|
| An ordinary name | `C:\dir\file.txt` | `\\?\C:\dir\file.txt` | `C:\dir\file.txt` |
| A dot at the end | `C:\dir\setup.exe.` | `\\?\C:\dir\setup.exe.` | `"\\?\C:\dir\setup.exe."` |
| A device's name | `C:\dir\NUL` | `\\?\C:\dir\NUL` | `"\\?\C:\dir\NUL"` |
| On a share | `\\server\share\file` | `\\?\UNC\server\share\file` | `\\server\share\file` |
| A device | `\\.\NUL` | Turned down | |

A scan makes its roots and its exclusions exact, walks from there, and
writes the shown form into its report. The quarantine makes the path
exact that it is asked to take or to put back to, and keeps the shown
form in its record; a record from before reads the same. Which names
count as odd is the longest list that Microsoft documents, so a path that
is shown the ordinary way is read the same by every version of Windows.

Two things stay as they were. A path that comes from Windows' own
configuration, what an autostart entry starts, is first read the way
Windows reads it, because that is the file Windows would start. And of
the paths that begin with `\\?\`, only those on a drive or a share are
taken: a file that can be named through a volume's or an object's name
can be named in more ways than can be compared.

On other systems a name is what it says, and both forms are the path made
full.

### By its name, from an open folder

A scan finds its files by their paths: it lists a folder by its path,
and later opens each file by its path. A path is gone through anew at
every opening, and whoever may write on the way can change what it
leads to between the two. For a scan with its caller's rights that
leads nowhere that the caller could not have gone. A scan that reads
with the service's own rights, which is what a scan on a schedule will
be, has to open what it listed and nothing else:
[the plan for it](ROADMAP.md#the-second-part-of-it-as-laid-out).

Its four steps are built, and since the third every scan through the
service goes so, a caller's as well: an opening by a path also waits
where another program holds what is there, and an opening by name
from an open folder can be told not to. Since the fourth, the check
of [who signed a file](#who-signed-a-file) is handed each file open
and opens none by its path. The engine has a
fourth seam, `Tree`, with three
questions: the file called by one name in an open folder, to be read;
the folder called by one name there, to be listed; and the listing of
an open folder. [The walk on what is open](#the-walk-on-what-is-open)
is made of the three. First the opening of a file:

| What holds for the opening | How, on Windows | How, on Linux |
|---|---|---|
| What is opened is in the folder that is open, whatever a path to that folder leads to by now | One call of the layer below the usual one, with the open folder and the one name | The name is looked up through the link that the system keeps to the open folder |
| No link is gone through, and nothing that one leads to is spoken to | The call is told to go through no link, and Windows refuses one by itself | What has the name is looked at without being opened and without going through it |
| Only a file is opened | The call is told to open nothing that is a folder | What was looked at has to be a file, so a pipe or a device is never opened |
| It does not wait for a program that holds the file back | The call is told to come back at once, and what it opened then is closed unread | The opening is told not to wait |
| Nobody is kept out by it | Opened with everything shared | Nothing on Linux keeps others out |

Each of the five has a test. The fourth got its own with the third
step: a lease on Linux, and on Windows programs that hold a file, as
threads of the test.

The file is not opened "as what it is", which is how a folder on the
way to a place is opened. That option opens a link as the link. It
also tells the parts of Windows that put a file's content together to
stay out of the way, and what is then read of a file that is kept in
another form is not its content. On CI's Windows a file that `compact`
keeps compressed was opened by its name, said of itself that it is
kept in another form, and was read as its content, with the finding
that the test had put there. And a link where a file had been listed,
which led to a pipe, brought nobody to the pipe, where the same call
without the word to go through no link brought somebody both times:
[TESTING.md](TESTING.md#a-file-opened-by-its-name-from-an-open-folder).

A file that is handed over open is asked what it is before its first
byte is read: whether it is a file, and whether its content is on this
disk. The walk asks a folder's listing that, and a listing can be
older than the opening.

### The walk on what is open

`Scanner::scan_open_folders` is handed open folders to start at, each
with the path that a report is to show for it, and no path to open.
From there it goes by three things only: the listing of a folder that
is open, a folder by its one name from the folder that it was listed
in, and a file by its one name in the same way. So what it reads is
what it listed. The walk by paths, which the command line's own scan
uses, was shown to read what a path leads to by the time of the
opening: in the test, a file with a finding that was put there in
between. Every scan through the service walks on what is open, with
the rights of the scan, which are its caller's where the service has
more than its callers.

**Where it starts.** A caller names paths, and the walk needs
something open. So the service opens each path once, with the rights
of the scan on, and hands the walk what is open with the path to show
for it: a folder to walk, or a file, which is then all that is read of
that start.

| What holds for the opening of a start | How, on Windows | How, on Linux |
|---|---|---|
| It is the caller's path, among the caller's own names for drives | One call of the layer below the usual one, by the exact path under the name that this layer has for the drives of whoever the thread is at that moment | The path as it is |
| Links are gone through, on the way and at the end | The call is not told otherwise, and whatever a link leads to learns who asked and cannot act for the asker | As the system does by itself |
| It does not wait for a program that holds what is there | The call is told to come back at once. What is held is an error that says so, and what is in use keeps Windows' own words | The opening is told not to wait |
| What is opened is a folder or a file, and it says so itself | The call is neither told to open only a folder nor only a file, so nothing can be put there between two calls. What was opened is asked: it has to be of a disk, and its attributes say which of the two it is | A look first, so that a pipe or a device is not opened to be asked; then what was opened is asked, and that answer decides |
| Nothing else is opened so | Only a path on a drive, in the exact form, and none with a colon behind the drive's own, which would open a whole volume or a stream of a file | |

A path that cannot be opened is an error of the request, and nothing
is scanned: a scan that left one of its paths out would be another
scan than the one that was asked for. A scan that is told to stop
while its paths are being opened opens no further one, and ends as a
scan that was cut short.

| What the walk does | Why |
|---|---|
| It is a loop with its own list of the folders that it is in, and goes into a folder when the listing names it | A tree can be made as deep as somebody likes, and a call inside a call for every level would end the program. Nothing is collected first, however many names a folder has |
| It goes no deeper than its caller says, and names a folder below that as too deep | Every level that it is in is an open folder. For the service's scans the bound is 1,024 on Windows and 256 elsewhere, where a level is two open files |
| A file that waits to be read is its one name and its open folder, and no path | A path for every waiting file would grow with the square of the depth. The path that a report shows is put together from the names on the way when something is said of the file, each name as it is written |
| No more than 128 names wait, however many readers the scan has | Every name that waits keeps its folder open. A scan by paths lets 64 paths wait for every reader, and a path costs nothing but its length |
| A reader lets go of the folder before it reads the file | A folder is held for as long as a name in it waits to be opened, not for as long as its files take to be read |
| The listing is asked whether a file's content is on this disk, before the file is opened, and the open file is asked again | By Microsoft's description, opening such a file can fetch content already, and only a listing says so beforehand |
| A folder of which the listing says that it is not on this disk is named and not gone into | Listing it would have a cloud service fetch what is in it, for as long as that service likes |
| A file that another program holds back is not waited for: its name is put aside and tried once more, half a second after the first try at the earliest and when everything else is read | How long a holder keeps a file is the holder's to decide: on Windows a program that never lets go keeps an opening that waits for as long as Windows gives it, and Linux gives a holder 45 seconds. The first try has told the holder to let go, so one that held the file for an honest reason has let go by the second |
| It puts aside 64 names at the most, over a whole scan, and names a held file beyond them at once | A name that is put aside keeps its folder open, and whoever can hold one file can hold many |

With that a scan has at most this many folders open at a time: one for
every level that the walk is in, one for every name that waits, and
one for every reader that has taken a name and not opened its file
yet. On Linux a test counts what the process has open, and it was what
the bounds come to: at most 139 more than before the scan for 1,200
folders with one file each and four readers, at most 515 for 256
folders one in the other, and 64 or 65 at the second tries of 70 files
that are held, each in a folder of its own, in the runs so far.

**What an open folder costs others.** On Windows nobody can rename or
move a folder above one that is open; the open folder itself can be
renamed, and a tree can be removed while a folder deep in it is open.
The reviewer tried the three on a Windows 11, and the tests here
rename and remove folders that the walk has open. So for as long as
the walk is in a tree, and for as long as a name in a folder waits,
the folders above cannot be renamed. The bounds above are what keeps
that short, and how long it is in a real scan was not measured.

**What the report says.** The reports of the two walks are the same
for a tree that both can read, which a test asserts for a tree with
links, a folder that may not be listed, a name that is no text and a
long path. With a folder to leave out, which only the walk on what is
open is handed, the same test holds what that walk says against what
is in the tree. A folder below the bound has
a reason of its own, `too_deep`, in layout 8 of the report, and the
last lines of a report say it next to the result. A file that was held
back at both tries has the reason `held_back`, and a folder that
another program holds is `in_use` in both walks and counted apart from
the files, because it can hide any number of them. Each of the three
has a line with its number before the result. And "No threats found."
stands alone only over a scan that went into every folder that it came
to, in which no file was held back and no part of which broke down:
otherwise the result is "No threats found in what was scanned." The
walk by paths still waits for a file that is held back, so the two do
not say the same of such a file yet. A folder that is held is tried
once more as a file is, out of the same 64, and what is in it is
walked then if it was let go of. By what the reviewer tried, the first
try does not tell the holder of a folder to let go, as it does the
holder of a file: the second try helps where the holder lets go by
itself. And the usual listing waits at a folder that is held so, which
is why a scan as its caller lists through what it opened as well: on
CI's Windows the usual listing of such a folder was still waiting
after five seconds, and a scan had named the folder and ended in half
a second.
[TESTING.md](TESTING.md#the-walk-on-what-is-open) has what was run and
what Windows said, and
[here](TESTING.md#files-and-folders-that-another-program-holds) for
what is held.

### Detection layers

| Layer | Phase | What it catches | Its weakness |
|---|---|---|---|
| Hash match | 1, done | Exact copies of known files | One changed byte evades it |
| YARA rules | 2, done | Byte patterns and structure shared by a family | Packing and encryption hide the patterns |
| PE heuristics | 3, built | Executables nobody has seen that are built the way malware often is: packed, with no imports, with the entry point where no linker puts it | Clean software is packed too, and malware can be built to look plain. Says little about libraries and .NET assemblies |
| ML classifier | 11, optional | Statistical resemblance to known malware | Opaque, and only as good as its training data |

The layers run in that order, the most certain first, and a file gets the
verdict of its strongest finding that counts. The heuristic layer can make
a file suspicious and never malicious.

Whether a file carries a signature is not part of the heuristic score,
because the presence of a signature proves nothing: one can be appended to
any file. A signature that Windows has checked is another matter, and since
phase 5 Warden has such a check. What it changes is narrow: the valid
signature of a publisher on a short list sets aside the match of a rule
that came with a bundle. It does not lower a heuristic score, and it does
not touch a hash match or the match of a built-in rule. See
[Who signed a file](#who-signed-a-file).

How a rule match becomes a verdict, where rules come from, which rules are
left out because they flag clean files, and what a rule bundle looks like on
disk is in [RULES.md](RULES.md).

### The verdict policy

Implemented in `warden-engine`. A finding says how it counts, in one of
three ways:

| A finding counts | Who reports such a finding | What the policy does with it |
|---|---|---|
| alone | The hash layer, hand-written YARA rules, the heuristic layer from its threshold on | Takes it as it is |
| with a second sign | A YARA rule that a tool generated | Lets it count if another detector has something to say about the same file. Otherwise it stays on record and the verdict is what it would be without it |
| as a second sign | The heuristic layer, for a score below its threshold and above a lower bar | Uses it to back up a finding of the second kind. If none waits for it, it is dropped |

Two rules keep this honest. A detector does not back itself: two generated
rules that match one file are one layer saying the same thing twice. And
it is settled per file, and inside an archive per member: a rule match in
one member and an odd structure in another do not add up.

A finding can also say that it **yields to a trusted signature**. That is
for evidence that is known to be wrong about clean software now and then:
the match of a rule from a bundle says it, and nothing else does. If such a
finding would be reported, the worker asks who signed the file. With the
signature of a trusted publisher, the yielding findings are set aside
before anything else is settled: they stay on record with low confidence,
say why, and are nobody's second sign. Every other finding counts as it
would without the signature.

After that the strongest finding that counts decides, as before: high
confidence is malicious, medium is suspicious, low changes nothing.

A scan report keeps the findings that did not count, in a list apart from
the detections. So a report can answer "why was this file not flagged?",
and a false-positive run can show that a file was scanned and what
happened to its finding. Why generated rules are treated this way, and
what it costs, is in [RULES.md](RULES.md#generated-rules).

### The heuristic layer

Implemented in `warden-pe`, in three steps that can each be used alone.

1. A **reader** turns the bytes of a Windows executable into facts: its
   sections with sizes, flags and entropy, what it imports, which tables
   its header points to, what follows its last section. It is written for
   hostile input: every offset and count comes from the file, so each is
   checked against the file before use and every loop has a limit.
2. **Indicators** are yes-or-no questions about those facts, such as "is a
   section both writable and executable?". Each has a weight.
3. The **score** is the sum of the weights of the indicators that apply. A
   file whose score reaches the threshold is reported as suspicious, with
   one reason per indicator. A score below the threshold and above a lower
   bar is reported as a second sign, which counts only next to a finding
   that waits for one.

The reader is Warden's own, and small, for two reasons. A general-purpose
parser treats a file that contradicts itself as an error; for this layer it
is a finding. And the facts are exactly those that the
EMBER2024 dataset records for its files, so the same indicator code runs
over a file on disk and over a record of the dataset. That is what lets the
weights be fitted to data and not chosen by hand. The reader is checked
against the `object` crate on every test fixture and on 1,500 real
executables in CI.

[HEURISTICS.md](HEURISTICS.md) explains the indicators, where the weights
and the threshold come from, and what the score does on files it was not
fitted to.

### Archives

Implemented in `warden-engine`, for zip archives. That covers plain zips
and everything built on the format: Office documents, Java archives,
installers that carry a zip behind a program.

- **In memory, never to disk.** A member is unpacked into a buffer, hashed,
  handed to the detectors and dropped. Nothing is written anywhere, so a
  member named `..\..\evil.exe` is only a name.
- **A finding says where.** The detection is the file on disk, because that
  is what can be quarantined. The finding carries the path inside it, for
  example `inner.zip > tools/setup.exe`, with the member's own size and
  hash.
- **Every limit is reported.** An archive is hostile input: a few kilobytes
  can claim to unpack to petabytes. When a limit stops the unpacking, the
  file is listed as checked in part, with the limit that stopped it.

| Limit | Default | Guards against |
|---|---|---|
| Nesting depth | 3 archives | Archives inside archives without end |
| Members per scanned file, all levels together | 10,000 | Millions of tiny members |
| Size of one member, unpacked | 64 MiB | One member that fills memory |
| Unpacked total per scanned file | 512 MiB | Many members that add up |
| Compression ratio of one member | 250 to 1, for members above 1 MiB | A small member that explodes |

The member limit matches the default of ClamAV's `MaxFiles`. A member is
never trusted about its own size: unpacking stops at the limit, whatever
the archive's directory says.

Also reported instead of silently skipped: members that are
password-protected, members packed with a method that this build does not
unpack (it unpacks stored, deflate and deflate64), and archives that are
damaged. A damaged member is still checked as far as it unpacks, so a
deliberately broken tail is not a way past the scanner.

Known gaps, by decision:

- Archives larger than the content limit (128 MiB) are not unpacked, and
  other formats (7z, rar, cab, iso) are not unpacked at all.
- Warden reads an archive the way Windows Explorer and 7-Zip do, through
  its central directory. A file crafted so that other tools see different
  members than that directory lists is not detected as such.
- The most compact zip bombs list the same packed data under many directory
  entries. That overlap is not detected as such either: each entry is
  unpacked as a member of its own, and the limits above end it.

## Who signed a file

Implemented in `warden-trust`, behind the engine's `TrustCheck` trait.
[TRUST.md](TRUST.md) has the details; in short:

- **Three routes to a signature**, tried in order: inside the executable,
  in a catalogue of Windows, and in the signature of the app package the
  file belongs to. Most of Windows is signed only the second way, and the
  files of apps from the Microsoft Store only the third.
- **Windows answers what only Windows can**: whether a signature holds,
  whether a certificate was revoked, whether a chain ends in a root of
  Microsoft's, which catalogue lists a file. Warden asks through
  `WinVerifyTrust` and the catalogue functions, in one module, the only
  one in the crate with `unsafe` code.
- **Warden does what Windows does not**: it holds the file open against
  writing and compares its SHA-256 with the scan's, so that the answer is
  about the bytes that were scanned. It looks through the part of an
  executable that no signature covers. It follows a package's signature
  down to the bytes of the file.
- **In a scan, through what is open.** A scan hands the check the file
  as it read it, still open, and no path to open. The check has the
  system open that same file once more, from the open file and by no
  name, shared with readers only and told not to wait for a program
  that holds the file: on Windows one call of the layer below the usual
  one. So the check is about the file that was read, whatever has its
  name by then, and no program decides how long it takes. A file that
  cannot be opened so is not checked another way: the answer is that
  it could not be checked, and the finding is reported. Windows is told
  one name of the check's own beside the open file, and no path.
- **By a name, only for whoever asked.** One route goes by names: a
  file's package is found by the folders above the file. A scan says
  with each question whether the check may go there. A scan with the
  rights of whoever asked for it may: the command line's, a scan
  through the service with its caller's rights, and one through the
  service in a terminal, whose rights are its user's. A scan that
  reads with more rights than the people who can write where it scans,
  which a scan on a schedule is, goes by no name. It comes to a
  package by where the open file is, if the program hands the check a
  way to: the service has one, `packages.rs`, which opens the folders
  on the real way from the top of the volume to the file and asks in
  them for the two names, and [TRUST.md](TRUST.md#package) says what it
  does with what it finds there. Without such a way the check looks
  for no package, and the reason that is reported with a finding says
  so.
- **A valid signature is not trust.** A list that is compiled into the
  program names the publishers that count, each by the two names in its
  certificate and by what its chain has to pass through, each with a real
  file as evidence. Today those are Microsoft Corporation and Microsoft
  Windows.
- **It is asked rarely.** Only about a file with a rule match that would
  otherwise be reported, never about a file inside an archive.
- **For somebody else, with their rights.** A scan that reads with
  rights it was handed hands them on to the check. The check then
  opens with them what it opens, the file once more and what it finds
  by a name, and asks Windows about the open file with the program's
  own. What it learned of a package that way it does not keep for the
  next check.

Everything but the module that calls Windows runs and is tested on any
system, with a stand-in that answers for Windows.

## Signature database

Implemented in `warden-sigdb`. A sorted table of SHA-256 digests with a
16-bit prefix index, memory-mapped and verified in full on open. The format
is specified in [SIGDB_FORMAT.md](SIGDB_FORMAT.md).

## Quarantine

Implemented in `warden-quarantine` and driven by `warden quarantine`.
[QUARANTINE.md](QUARANTINE.md) has the details; in short:

- **One entry file per quarantined file**: the content under a stream
  cipher, then a record of what the file was. The key is in the record.
  The cipher keeps nothing secret; it makes sure that the bytes on disk are
  not the file, so that they cannot be started and a resident antivirus
  does not remove the quarantine's copy.
- **A journal against interruptions.** Moving a file takes three steps
  that cannot happen at once. A note of the intention is written first,
  and the next time the quarantine is opened, an operation that was cut
  off is undone if the copy had not reached its destination and finished
  if it had. At no point is the only copy of a file an incomplete one.
- **A restore checks before it trusts.** The content is checked against
  the recorded SHA-256 as it is written under a temporary name, and the
  file gets its real name in one step. A file that has taken its place is
  not replaced unless that is asked for.
- **What a file has besides its content comes back too**: timestamps, on
  Unix the owner and permission bits, on Windows the attribute bits, the
  security descriptor and the mark of a downloaded file.
- **A guard has the last look.** Before a file is taken, the quarantine
  asks a `Guard`, if it was given one. `warden` gives it one that asks
  `warden-trust` whether Windows itself signed the file, and such a file
  stays. The quarantine learns nothing about signatures, and
  `warden-trust` nothing about quarantines; the command-line program is
  where the two meet.

It runs with the rights of whoever calls it and keeps its folder in that
user's own data folder. What a quarantine for a whole machine needs comes
with the service in phase 6: a folder closed to ordinary users, and a
restore that refuses to write, on behalf of a user, to a place that user
could not write to. A privileged restore through a junction into a system
folder is the classic way an antivirus product gets turned against the
machine it protects.

## Remediation

Implemented in `warden-autostart` and driven by `warden quarantine` and
`warden autostart`. [REMEDIATION.md](REMEDIATION.md) has the details; in
short:

- **Four places are read**: Run and RunOnce values, scheduled tasks,
  services and drivers, and shortcuts in the Startup folders. Each entry
  is kept in the form Windows has it in, so that it can be given back.
- **An entry starts a file if the file's full path stands in its command
  line**, as the program or as something passed to one, with the variables
  filled in for the user the entry belongs to.
- **Record first, then remove.** Everything an entry is goes into a record
  that the quarantine keeps with the file's entry. Entries are removed one
  at a time and the record is written after each, so a run that is cut off
  leaves every entry in its place, in the record, or in both.
- **Both directions look before they act.** An entry is removed only if it
  is still what the record holds. It is put back only if its place is
  empty, and what is there afterwards is read and compared with the
  record.
- **What could not be put back is not removed**: a task or a service that
  runs with a stored password, and the copy of a service that Windows
  makes for each user.

The rules are ordinary code behind a trait, `System`, with five functions:
survey, the spellings of a path, read one entry, remove one, create one.
The tests run them against a stand-in that keeps entries in memory. One
module implements the trait for Windows and holds all of the crate's
`unsafe` code. It asks Windows wherever Windows owns the format: the Task
Scheduler for tasks, the service manager for services, the shell for
shortcuts.

The crate knows the quarantine, because that is where its records and the
shortcuts go. The quarantine does not know the crate: it keeps a record
with an entry for whoever asks, and does not read it.

Quarantining the file of a program that runs is not built: Windows does
not let such a file be removed. It makes sense only together with stopping
the program, which takes the rights of a service, and comes with the
service of phase 6.

The same look at what starts programs feeds the quarantine's second guard:
a file that Windows loads as a driver while it starts stays where it is
([QUARANTINE.md](QUARANTINE.md#drivers-that-windows-loads-while-it-starts)).

## Real-time protection (phase 9)

- A watcher on high-risk folders (Downloads, Desktop, Temp, AppData, startup
  folders) scans files as they land.
- A process-start monitor scans each new process image. A malicious verdict
  kills the process and quarantines the file.
- An alert fires when a new autostart entry appears.

User mode hears about events after they happen, so a file can start running
before the verdict arrives. This is detect-and-respond, not prevention, and
the measured delay will be published. Blocking before execution needs a
filter in the kernel's I/O path that holds the operation until a scanner
answers; that is the optional, VM-only phase 13.

## Remote access isolation (phase 10)

Planned, and nothing of it is built. The service will notice a program
that opens a channel for remote control, cut that program off from the
network, and leave what happens next to the user.

- It reads what Windows already publishes about process starts,
  connections and name lookups. No driver is involved.
- It cuts with filters of the Windows Filtering Platform. A program that
  hosts other code, such as a Java runtime, loses one destination. A
  program of its own that is unsigned and downloaded, or that a scan
  flags, loses its network access as a whole.
- Nothing is deleted or stopped by it. An alert offers to keep the
  program isolated, to quarantine it or to allow it.
- It has a mode that only watches and records, which is how its false
  positives are measured before it may cut anything.

A filter added from user mode comes after the connection it reacts to, so
the first packets get out. The design is written up under `docs/design/`
at the portfolio checkpoint.

## Self-protection (phase 11)

In user mode the service will:

- run as SYSTEM with tightened service and process permissions, so that
  unprivileged processes cannot stop it, kill it or inject into it;
- lock its install folder, signature store, vault and registry keys with
  explicit ACLs, and hold critical files open so they cannot be swapped
  while it runs (the signature database already does this);
- verify its own binaries and signatures against a signed manifest at
  startup, which detects tampering but does not prevent it;
- restart through the service manager if killed;
- avoid being the vulnerability itself: quoted service path, safe DLL
  loading, nothing user-writable in its load chain.

Where that stops is an administrator. With the debug privilege enabled, a
process's security descriptor no longer limits what `OpenProcess` hands out,
and administrators hold that privilege by default. An administrator can also
stop or delete the service, rewrite its ACLs or load a driver. Vendors get
past this with kernel help: protected-process status, which depends on an
early-launch driver that only Virus Initiative members can have signed, and
drivers that strip dangerous rights from handles opened to their processes.

One of an administrator's ways is known from phase 6, and is to be
looked at again here: a file in the service's own folder whose access
rights give the system nothing. The service can neither read such a file
nor move it out of the way, [as CI showed](TESTING.md#a-file-that-the-service-itself-is-refused).
It can put a new file in its place, and [does that](#a-file-that-is-in-the-way)
for its log, so such a file no longer keeps it from starting, unless
it is marked read-only besides: that one the service can do nothing
about. And it does not replace a record of changes, which it would be
destroying unread: while such a file is in the record's place, changes
are written to the log only. Whether that is the right price, and
whether the service should take back a privilege to deal with such
files instead, is this phase's question.

## References

- [Microsoft: WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)
- [Microsoft: CertVerifyCertificateChainPolicy, with the policy for Microsoft's own roots](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy)
- [Microsoft: CVE-2013-3900, data added next to a signature](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900)
- [Microsoft: Driver signing](https://learn.microsoft.com/windows-hardware/drivers/install/driver-signing)
- [Microsoft: Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/desktop/Services/protecting-anti-malware-services-)
- [Microsoft: Early launch antimalware prerequisites](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-prerequisites)
- [Microsoft Virus Initiative criteria](https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria)
- [Microsoft: OpenProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess)
- [Microsoft: security products and Windows Security Center](https://support.microsoft.com/en-us/kb/5011295)
- [Microsoft: Scanner file system minifilter sample](https://learn.microsoft.com/en-us/samples/microsoft/windows-driver-samples/scanner-file-system-minifilter-driver)
- [Microsoft: Breaking oplocks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/breaking-oplocks), with [the calls that ask a holder when something is set on a file](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/irp-mj-set-information2) and [when a file is closed](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/irp-mj-cleanup2)
- [Microsoft: CIFS and SMB timeouts in Windows](https://learn.microsoft.com/en-us/archive/blogs/openspecification/cifs-and-smb-timeouts-in-windows)
- [Microsoft: the answers of the call that gives a file another name](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1d2673a8-8fb9-4868-920a-775ccaa30cf8), and [the structure of that call, with its newer form](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)
