# prostall

Diagnose why ArcGIS Pro is slow on this workstation, and never report a finding the machine did
not produce. Read-only by default: nothing changes. By default it contacts three kinds of host.
These are ArcGIS Online (or the portal `--portal` names) and the revocation hosts that portal's
certificate names. The third kind is the database servers named in your `.sde` connection files.
`--offline` contacts no host.
Three flags write: `--report` creates three new files in a folder you name, `--html` writes one web
page, and `--apply` runs two gated fixes. `prostall.bat` runs it with one double-click.

Reads cross the network without being asked only for a folder Pro already uses that lives on a
share. Pro reads those folders too. The folders are:

- a project, an add-in folder, TEMP, the cache and the log folder;
- the administrator settings folder and a start-up configuration folder;
- a redirected AppData folder and a conda environment folder;
- a folder a GIS variable such as GDAL_DATA names.

Each such read has a 5-second deadline. A share that missed it is not asked again in the run.

An editor tells you Pro takes five minutes to open. It hangs for two or three minutes in the middle
of an edit. Sometimes the work they saved before the hang is gone afterwards. There is no error
message. There is no crash dump, because they ended the hang with Task Manager and that
writes no dump at all.

So you run a diagnostic. It prints a red line at the top of the report, under "act on these first",
naming a database fault as the root cause. Then you read the same check's own evidence line, three
lines further down, and it says "not observable from this workstation". The check had set its
status to Fail before the branch that would have gone and measured anything. It never contacted the
database. It could not have.

That is the defect this tool was rebuilt around. Two checks did it, and they were the two most
serious lines in the report. Once an operator sees one verdict contradict its own evidence, every
other check is worth nothing to him either. The three checks that could not be measured from a
workstation are gone. What replaced them is a rule the record constructor enforces. A check that
says it did not measure cannot carry a verdict. The self-test asserts this rule on every status, on
every check, and across a whole run.

The next round went after the causes the first one never measured. On the first day, the same rule
caught a new liar. Ask Microsoft Defender for its exclusion lists from the editor's own
session, and it does not refuse. It answers, and where each list should be it puts one line:
`N/A: Must be an administrator to view exclusions`. Compare that line against the folders Pro
needs, and every folder reads as missing. The report then asks the security team for exclusions
that may already exist, off a list it never saw. prostall recognises that line, says the lists are
hidden, and gives no verdict. The same run on the test workstation showed the pattern twice more.
The network adapter's power setting came back empty. The SMB client log answered "Access is
denied". Both are reported as unread, not as healthy.

```
$ python prostall.py --self-test
----------------------------------------------------------------------
the status contract: a verdict needs a measurement
PASS  Pass is an accepted status
PASS  Warn is an accepted status
PASS  Fail is an accepted status
PASS  Info is an accepted status
PASS  Skipped is an accepted status
PASS  a sixth status is refused, which is what lets the summary be summed
PASS  a check saying it is not observable from the workstation cannot carry Pass  <-- pinned defect
PASS  a check saying it is not observable from the workstation cannot carry Warn  <-- pinned defect
PASS  a check saying it is not observable from the workstation cannot carry Fail  <-- pinned defect
PASS  the same text is fine on Info, which claims nothing
PASS  the same text is fine on Skipped, which claims nothing
PASS  measured=False refuses a verdict even when the text reads clean  <-- pinned defect
PASS  a fixable flag with no fix text is refused, because the summary offers it to the operator by id
PASS  an absent setting is not an unmeasured check: a settings list full of <absent> can still carry a real verdict  <-- pinned defect
...
----------------------------------------------------------------------
containment: a probe that dies is skipped, never warned
PASS  a body that throws records Skipped, not Warn: every fix gates on Warn or Fail, so Warn would let a fix fire on a determination that was never made  <-- pinned defect
PASS  the skipped record names the exception, so the operator sees which probe died
PASS  a body that emits nothing is Skipped, because saying nothing reads as saying Pass  <-- pinned defect
PASS  a body that dies after one record keeps it
PASS  a body that pairs a verdict with no measurement is contained as Skipped, not a traceback  <-- pinned defect
----------------------------------------------------------------------
the act-first roll-up owns no id list
PASS  act-first is exactly the data-loss checks that failed or warned
PASS  a data-loss check demoted to Info is not promoted back by a hardcoded id list: a roll-up that keeps a finding the check itself withdrew is a verdict nobody measured  <-- pinned defect
PASS  a failing check that does not bear on data loss stays out
PASS  and it is ordered worst first, which is the order the summary prints: a tally led by Pass buries the finding under the count of everything that was fine  <-- pinned defect
PASS  two records under one id answer with the first, not the last: the apply gate reads by id, and answering with a later Pass would let a fix run against a failure nothing withdrew  <-- pinned defect
PASS  a run whose only record is Skipped exits 3, not 0: a wrapper reading the code cannot see the stderr note, and 0 told it the machine was fine when nothing was read  <-- pinned defect
----------------------------------------------------------------------
path handling answers for the path, not for the host
PASS  a Windows drive is recognised on THIS host, whichever host it is: os.path is the module the host happens to run, and on Linux it finds no drive in a Windows path at all  <-- pinned defect
PASS  a Known Folder Move root is matched by its name segment, because the OneDrive variable is unset in an elevated shell  <-- pinned defect
PASS  a folder that merely starts with the word does not match
PASS  network beats OneDrive: the share latency is the problem to fix first, whether or not the folder also syncs
PASS  and exactly a kilobyte is one: the unit boundary is inclusive, so no size falls through and prints in the unit below itself  <-- pinned defect
PASS  a percent variable is expanded from the environment this run reads, never from the host process: on Linux the standard expander leaves %NAME% untouched and the check would read the wrong folder  <-- pinned defect
...
PASS  fourteen files of which all fourteen are orphaned is stale: the absolute count this replaced was dead code on a folder Pro keeps under fifty files, and reported PASS on exactly the state its own expected text calls the failure  <-- pinned defect
PASS  half stale is not stale: the trigger is proportional, not a count
PASS  one file under it is not: both size triggers are pinned to their numbers, so reading the constant back would not prove them
PASS  of two cache files aged twenty and forty days one is stale: the window is thirty days, and the forty-day log sitting beside them is not counted because it is not a cache file  <-- pinned defect
----------------------------------------------------------------------
every decision, on both sides of its branch
...
PASS  and the result says so, instead of printing the accusation with a PASS in front of it  <-- pinned defect
PASS  no Offline Files policy value: undetermined, and deliberately NOT inferred from the service start value, which is boot-started on stock Windows either way  <-- pinned defect
PASS  no crash dump is Info, never Pass: a hang ended from Task Manager writes no dump at all, so no dump is absence of evidence  <-- pinned defect
PASS  a portal answering in 800 ms passes, though the same 800 ms would warn against the database: the portal is allowed to be slower, and each probe carries its own allowance  <-- pinned defect
PASS  a leftover folder holding a project file warns, because it is a recovery lead for the vanished edits and not disk churn  <-- pinned defect
PASS  but a registry that could not be read at all is Info: unreadable and absent are different answers, and only one of them is a finding  <-- pinned defect
PASS  memory that could not be read is Info: without that guard a failed read computed zero and told the operator to replace memory that was probably fine  <-- pinned defect
PASS  ten gigabytes free of forty is twenty-five percent, well clear of the percentage floor, and still warns: the gigabyte floor fires on its own  <-- pinned defect
PASS  fifty gigabytes free of a thousand clears the gigabyte floor and warns on five percent: the ten percent floor fires on its own too  <-- pinned defect
PASS  the high performance plan passes by its identifier alone, under a name that says nothing: a managed image renames the plan, so the guid is the only part that survives  <-- pinned defect
PASS  the symbology check is always Info: no client setting was found that governs it, and none is invented here  <-- pinned defect
----------------------------------------------------------------------
network power, the event timeline, SMB, share latency, Defender and the .aprx
PASS  one adapter that reads Disabled beside one nobody could read is Info, never Pass: a Pass off a partial reading is a verdict about a device nobody measured  <-- pinned defect
PASS  a reply that is not XML is an unread log, not an empty one  <-- pinned defect
PASS  a Winlogon 1002 is not an Application Hang, even naming the same program: the id alone would report a Pro hang on a machine where Pro never hung  <-- pinned defect
PASS  no event in the logs that were read is Info, never Pass: a hang the editor waits out leaves no event at all  <-- pinned defect
PASS  and the log that could not be read is named rather than counted as quiet  <-- pinned defect
PASS  400 ms warns: the boundary is inclusive  <-- pinned defect
PASS  the text an unprivileged read gets in place of the lists is recognised as hidden, and decides nothing  <-- pinned defect
PASS  and it is never compared as a path, which reported every baseline folder missing on a machine that may exclude them all  <-- pinned defect
PASS  lists hidden by policy are not read as empty  <-- pinned defect
PASS  an exclusion written as %APPDATA% does not cover the editor's folder: Defender expands it as LocalSystem, under the system profile  <-- pinned defect
PASS  but it does not stand for three folders  <-- pinned defect
PASS  and when nobody knows whether Pro runs, it is not opened either  <-- pinned defect
PASS  a home folder stored as '.' is resolved against the project folder before it is classified, so a project on a share has its home on the share, not on no drive at all  <-- pinned defect
PASS  a project only partly read is Info, never Pass: the timer could be in the part the cap left out  <-- pinned defect
...
----------------------------------------------------------------------
no fix runs off a determination that was never made
PASS  a failing check with a fix lets that fix run
PASS  a healthy check does not
PASS  and a SKIPPED check refuses by name: its probe determined nothing, so a fix off that record acts on an answer nobody has  <-- pinned defect
PASS  a per-user fix under the wrong profile is refused rather than reporting success and changing nothing for the editor  <-- pinned defect
----------------------------------------------------------------------
a whole run against a stand-in workstation
PASS  the sick workstation reports DL-05 Fail  [got Fail]
PASS  the sick workstation reports DL-06 Fail  [got Fail]
...
PASS  every registered check produced exactly one record
PASS  not one record in a whole run pairs a verdict with text saying it measured nothing, which is the defect this tool shipped  <-- pinned defect
PASS  the data-loss block runs and prints first, ahead of every performance finding
PASS  with --apply absent the applied collection stays empty across a whole run  <-- pinned defect
PASS  the cache fix is refused while Pro is running, because clearing a live cache corrupts the session  <-- pinned defect
PASS  with Pro running, not one project file was opened in a whole run  <-- pinned defect
PASS  the timeline lists the Pro hang and leaves out the Winlogon event and the other program's crash
PASS  when the Pro check itself dies, the project file is not opened: not knowing whether Pro runs is not the same as knowing it is closed  <-- pinned defect
PASS  a project folder on a share that takes 650 ms to list warns, with the number in the report
PASS  with Pro closed the project file is read, and the layer on a thirty-second timer is named
PASS  of three leftover session folders, the two holding a project file or a scratch table with rows in it are named, and the one holding a bare table header is not: an empty scratch geodatabase is a husk, not a recovery lead  <-- pinned defect
PASS  a file that is not a dump is not counted as one, because a Windows name filter also matches the short alias  <-- pinned defect
PASS  a project folder the walk could not open is reported as unreadable rather than as clean: a scan that returns nothing for a folder it could not read says the tree is fine when it has no idea  <-- pinned defect
PASS  and every per-user fix is refused under that profile, even with --apply, rather than reporting success and changing nothing for the editor  <-- pinned defect
PASS  nothing is promoted to the act-first list off an unread machine  <-- pinned defect
PASS  exactly one check can still answer on a machine that reads back nothing: whether Pro is open. The graphics preference is Info with no Pro to set it for. Every other check reports Info or Skipped rather than a verdict  <-- pinned defect
PASS  the account check is Info when no profile folder can be found: it was a Pass that said no other account had Pro data, off a profiles folder nobody listed  <-- pinned defect
PASS  the cache folder is renamed aside, never deleted  <-- pinned defect
PASS  when there was a previous value, the undo restores that value rather than deleting the setting  <-- pinned defect
...
----------------------------------------------------------------------
the command line: nothing dangerous is on by default
PASS  --apply is off by default, so a plain run changes nothing  <-- pinned defect
PASS  and no host is named by default: prostall picks Pro's default portal and the servers in the .sde files  <-- pinned defect
PASS  a unique prefix of --apply is refused, so a short flag cannot arm the fix path  <-- pinned defect
PASS  there is no password option at all: nothing here signs in to anything, and a connection file is never opened
PASS  --self-test wins over every other flag, so a test run can neither apply a fix, nor probe a host, nor write a file  <-- pinned defect
...
----------------------------------------------------------------------
the reading layer, against a real temporary tree and a real socket
PASS  a depth of one stops at the first level, because a full walk of a synced profile can itself hydrate every file it touches
PASS  renaming a folder aside moves it and leaves nothing behind, which is what the cache fix does instead of deleting
PASS  a listening port is reported open
PASS  a port with nothing behind it is reported closed
PASS  and the probe returns inside its own timeout. Not faster than it: Linux refuses a dead loopback port at once, Windows retransmits and times out, and the connect this replaced blocked for tens of seconds against a dead host  <-- pinned defect
PASS  off Windows every Windows read answers absence, never a guess
PASS  a reader program that is not installed is a reason, not a traceback and not an empty answer
PASS  a log that does not exist is an error, not an empty timeline  <-- pinned defect
PASS  a real project-shaped zip yields its three JSON entries and skips the image
PASS  memory answers both numbers or neither, so no check can compute a verdict from half a reading  <-- pinned defect
----------------------------------------------------------------------
the tool end to end on the machine running this, read-only
PASS  a real run exits 0, 1, 2 or 3, whatever this machine turns out to be
PASS  a plain run applies nothing to the machine it is run on  <-- pinned defect
PASS  and not one record of a real run pairs a verdict with text saying it measured nothing  <-- pinned defect
PASS  --report writes exactly three files, and creates the directory
----------------------------------------------------------------------
a verdict needs a measurement: the first review round
PASS  --ap is a usage error, exit 64 and never the lost-edits code 2  <-- pinned defect
PASS  and --help still exits 0
PASS  a host name that does not resolve is open=None with the reason, not open=False  <-- pinned defect
PASS  an unresolved name is Info and unmeasured: DL-10 is a data-loss check, and a Fail on a typo blamed a server nobody reached  <-- pinned defect
PASS  while tasklist failing is None, not an empty list  <-- pinned defect
PASS  an unreadable process list makes DL-12 Info and unmeasured  <-- pinned defect
PASS  an SMB-only timeline is Info and stays out of the act-first list: its Warn said Pro hangs on a laptop that was off the VPN  <-- pinned defect
PASS  one folder timed fast and one unreadable is Info, never Pass, and names the unreadable one: the folder nobody could list is the likely culprit, and DL-04 refuses the same partial reading  <-- pinned defect
PASS  a project folder on a mapped drive is a share: DL-05 fails it  <-- pinned defect
...
----------------------------------------------------------------------
boundaries and defaults that a mutation sweep found unpinned
PASS  options that never mention --apply apply nothing: the default is off, so a caller that forgets the key cannot arm the fixes  <-- pinned defect
PASS  a cache folder that is gone, or never named, is left alone  <-- pinned defect
PASS  one unreadable log of three is a quiet timeline and three of three is an unread one  <-- pinned defect
...
----------------------------------------------------------------------
the harness records a failure as a failure
PASS  a false check, a missing exception, a wrong exception and an accepted argument list are four failures, so a broken tool turns this self-test red  <-- pinned defect
PASS  not one of those four counted as a pass
PASS  and every one of them printed a line the operator can see
----------------------------------------------------------------------
NNN assertions, 0 failed, 0 skipped
```

That output is shortened. The last line gives the real count. The count grows with every check
that is added, so this page does not state it.

## Requirements

Python 3.9 or newer. It uses the standard library only:

- at the top of the file: `argparse`, `collections`, `csv`, `decimal`, `email.utils`, `json`,
  `ntpath`, `os`, `re`, `socket`, `stat`, `struct`, `sys`, `textwrap`, `threading` and `time`;
- inside the functions that need them: `winreg`, `ctypes`, `subprocess`, `shutil`, `zipfile`,
  `zlib`, `base64`, `uuid`, `http.client`, `urllib`, `ssl` and `traceback`;
- for the parsers: `xml.etree`;
- for the self-test: `io`, `tempfile`, `unittest.mock`, `http.server`, `runpy` and `types`.

It runs on ArcGIS Pro's Python and on a plain `python3`. `arcpy` is not used and the `arcgis`
package is not needed.

Supported Pro releases: 3.6, 3.7 and 3.8, including 3.8 Patch 1. Only 3.8 with Patch 1 was run
live (see the next section). The self-test drives every check through a stand-in machine for
3.6, 3.7, 3.8, 3.8 Patch 1 and a release it cannot read. These checks change with the release:

- PF-36: Concurrent Use is a `Warn` from 3.7.
- PF-46: the Windows list applies from 3.6.
- PF-39: WebView2 from 3.6.
- DL-16: OneDrive support from 3.8.
- DL-05 and DL-06: a work or school OneDrive with protected access passes from 3.8.
- DL-03: OneDrive project backups stay on the computer from 3.8.

Treat a result on 3.6 or 3.7 as proven against the stand-in only.

```
git clone https://github.com/uhsear/prostall.git
python prostall.py --self-test
```

`--self-test` needs no ArcGIS install, so you can check the tool before you point it at
somebody's workstation. It never writes to the registry. It contacts no host on the network, with
or without `--offline`. It reads the registry of the machine it runs on, read-only, and binds
loopback sockets. It writes temporary directories that it removes afterwards, and starts a few
small child programs of its own. It drives every check through a stand-in machine that answers
inside the process. There are five stand-in machines: a healthy one, a sick one, and one that reads
back nothing. The other two are one whose registry provider dies mid-run, and one logged in under
the wrong profile. It also exercises the reading layer itself against a real temporary directory
and a real loopback socket. Then it runs the whole tool once, read-only, on the machine you run it
on. That run is captured, not printed.

The same assertions pass on Windows (Python 3.13) and on Linux (Python 3.9 and 3.12), with
identical labels. That matters more than it sounds. The path logic answers questions about Windows
paths. Two of the bugs it pins are cases where the standard library answers for the host instead
of for the path. Most reads that only exist on Windows are run twice, once with the platform
switched off. So each host walks the branch the other one takes. Some cases need a real
Windows: the long-path walk, the generated PowerShell, and the launcher. Two blocks need
`prostall.bat` or `README.md` beside the script. Such a block can run on another host, or for a
lone copy of `prostall.py`. Then it prints one `SKIP` line with its reason and the number of cases
it stands for. The last line counts the skipped cases apart. So the assertions plus the skipped
cases are the same on every host. Where each of those blocks runs, it also asserts that it ran exactly
the number its `SKIP` line states.

On Windows the tool starts four programs that ship with Windows. All of them only read:

- `powershell.exe`, for these reads:
  - `Get-MpPreference`, `Get-NetAdapter`, `Get-NetAdapterPowerManagement` and
    `Get-SmbClientConfiguration`;
  - `Get-CimInstance` and `Get-Partition`, for the disk type under the drives Pro uses;
  - the `Shell.Application` object, for BitLocker;
  - `Get-ScheduledTask` and `Get-ScheduledTaskInfo`, for Pro's indexing task;
  - `Get-Process`, for the indexing server;
  - one read of PowerShell's language mode.
- `wevtutil qe`, for the event logs.
- `tasklist`, for the process list.
- `powercfg /getactivescheme`, for the power plan. The tool reads the power plan through the
  Windows power API (`powrprof`) first, and runs `powercfg` only when that fails.

While Windows Search is running, PowerShell also asks its index how many items sit under each
project folder (PF-43). The tool asks the service control manager for the state of that service
through `advapi32`. It also asks for the state of Windows Time (PF-41) this way. It never asks the
index while the service is stopped or disabled. It reads a project file with `zipfile` and never
writes one. PF-45 and PF-46 also ask Windows directly through `ctypes` and change nothing. They ask
for the power state, the priority of each Pro process and the processor's features.

## Verified on ArcGIS Pro 3.8

The tool was run on 2026-12-07 on a Windows 11 workstation with ArcGIS Pro 3.8 (build 4371) and
Patch 1 installed. Every run was read-only. `--apply` was not used.

- **Version.** The registry key `HKLM\SOFTWARE\ESRI\ArcGISPro` holds `Version = 3.8.0.4371`,
  `RealVersion = 3.8.0` and `BuildNumber = 4371`. `ArcGISPro.exe` carries file version
  3.8.1.4371. PF-04 reported "ArcGIS Pro 3.8.1 (file 3.8.1.4371; registry 3.8.0; Patch 1
  installed)."
- **Whole run.** `python prostall.py --json` returned a record for all 58 checks. None of them
  died. Six were `Skipped`: DL-10, PF-19, PF-32, PF-40 and PF-57 because no `--sde-server` or
  `--portal` was given, and PF-50 because it found no server to test. PF-17 said `Info`
  because Defender shows its exclusions only to an administrator, and the session was not
  elevated. The run exited 2.
- **Pro's own Python.** Pro 3.8 ships Python 3.13. `--self-test` passed with zero failures under
  `C:\Program Files\ArcGIS\Pro\bin\Python\envs\arcgispro-py3\python.exe -I`. A `--json` run under
  that Python gave the same check counts as one under the system Python.
- **Pro's files.** The checks read `user.config` (DL-03, PF-05, PF-08), the recent `.aprx`
  projects (PF-22), the graphics preference (PF-11), the cache folder (PF-06) and the add-in
  folders (PF-33). Each gave a result from what it read.

Not tested on 3.8: an elevated run, a run with `--sde-server` or `--portal`, `--apply`, and any
other Pro release. Treat a result from those as unproven until you have run it.

The self-test exercised the conditions below against a stand-in machine only. No real run covered
them, so treat a result on such a machine as unproven:

- Windows Server 2019, 2022 and 2025. This includes the Server branches of PF-34 (RDSH), PF-42
  and PF-46, and the path where Security Center is not available.
- Windows 10, and a Windows display language other than English.
- An ARM64 machine, and a 32-bit Python.
- A multi-session host: Remote Desktop Services, Citrix, PCoIP or Blast.
- A per-user Pro install, found through `HKCU\Software\ESRI\ArcGISPro`.
- Constrained Language Mode that AppLocker or WDAC enforces. The self-test sets that mode in a
  normal session. In that mode it runs the cache guard, the soft reset, the Python-variable script
  and the Desktop lookup. It has not run on a machine where WDAC enforces it.
- A real SMB share that stops answering.
- Real GPU reset (Display 4101), low-memory (2004), disk and Ntfs events.

## The existing alternatives

ArcGIS Pro ships the [Diagnostic Monitor](https://doc.esri.com/en/arcgis-pro/latest/get-started/arcgis-diagnostic-monitor.html),
opened with Ctrl+Alt+M while Pro is open, and it is the right tool for what it does. It traces Pro
from inside the process: performance counters, a task log that records unresponsive events, an
HTTP request viewer and an event log. It cannot
see the workstation around Pro: Known Folder Move, Offline Files, the adapter's power setting or
Defender's lists. A session that never finished opening gives it nothing to trace.

Spatineo publishes a diagnostics tool for ArcGIS Pro in a
[distribution-only repository](https://github.com/spatineo/arcgis-diagnostics-tool-public). It
ships without source, and this author has not run it, so no comparison is made here.

Event Viewer shows the same events as DL-13, one log at a time. Microsoft's
[performance analyzer for Defender](https://learn.microsoft.com/en-us/defender-endpoint/tune-performance-defender-antivirus)
(`New-MpPerformanceRecording`) proves which files on-access scanning actually slows. Run it, elevated,
before you ask for any exclusion PF-17 lists. prostall puts these readings side by side in one
report, from the editor's own session, and says which of them it could not read.

## Quick start

Run it in the editor's own session, without elevation, while Pro is closed.

Run it unelevated by default. Elevate only to read Defender's exclusions (PF-17), the SMB client
log (DL-13) or an adapter's power settings (DL-04). An unelevated run asks Windows once, through a
UAC prompt, to read the exclusions, and `--no-elevate` skips that prompt. To elevate yourself,
start the shell as administrator under the editor's own account. A different administrator account
makes DL-00 `Fail`, because the report then describes the wrong profile. An elevated run has not
been tested on a real machine.

The simplest way is to double-click **`prostall.bat`**, kept in the same folder as `prostall.py`.
It:

- finds a Python 3.9 or later. It tries ArcGIS Pro's own Python first, in the folder the registry
  names for the install and then in the two usual folders. Then it tries the `py` launcher, and
  then `python`. It reads the
  64-bit registry view and the 64-bit Program Files folder, so a 32-bit `cmd.exe` finds Pro too. A
  Python older than 3.9, such as the one ArcMap installs, is passed over;
- runs the check with `--report "%LOCALAPPDATA%\prostall\reports"`, with Python started isolated
  (`-I`), so a stray `PYTHONHOME` or `PYTHONPATH` cannot stop it;
- opens the web page;
- ends with a one-line result and waits for a key, so the window does not close on you. A code
  that is not a result, such as 64 or 70, says so and names no report folder.

It only checks. It refuses `--apply` with exit 64 and tells you to run `python prostall.py --apply`
from a command prompt with Pro closed. To add options to every run, such as `--sde-server`, set
`PROSTALL_ARGS` at the top of the file. To send the reports elsewhere, change `REPORT_DIR` there.
Options typed after it on a command line are passed through, for example
`prostall.bat --no-open`.

From PowerShell, use **`prostall.ps1`**. It does the same as `prostall.bat`. It finds the same
Python in the same order and refuses `--apply`. It writes the reports to
`%LOCALAPPDATA%\prostall\reports` and prints the same one-line result. It does not wait for a key.
It runs in Windows PowerShell 5.1 and PowerShell 7, from a 32-bit PowerShell, and under Constrained
Language Mode.

If `prostall.py` is not in the same folder, `prostall.ps1` downloads it from this repository into
`%LOCALAPPDATA%\prostall` and runs that copy. So you need only this one file. To get it and run it
in one step, paste this into PowerShell:

```
$f = "$env:TEMP\prostall.ps1"
Invoke-WebRequest https://raw.githubusercontent.com/uhsear/prostall/main/prostall.ps1 -OutFile $f -UseBasicParsing
powershell -NoProfile -ExecutionPolicy Bypass -File $f
```

Read the script before you run it, as you would any script from the internet. To download from
another branch or tag, set `PROSTALL_REF` first, for example `$env:PROSTALL_REF = 'v2.0'`. Options
after the file name go to `prostall.py`, for example `-File $f --no-open`.

From a command prompt:

```
python prostall.py
```

That reads the machine and prints the report. Nothing is written and no setting is changed. It
contacts ArcGIS Online (Pro's default portal) unless `--portal` names another. It also contacts the
revocation hosts that portal's certificate names. It contacts up to three database servers named in
your `.sde` connection files. Only the SERVER and INSTANCE values are read, never a credential. Add
`--offline` to contact no host. Apart from that it reads a folder Pro already uses that sits on a
share. The introduction lists those folders.

```
python prostall.py --sde-server gisdb01 --portal gis.example.org --report C:\Temp\properf
```

That adds two TCP connects and a name lookup for the database server (PF-32), which `--timeout`
does not bound. `--portal` adds more requests:

- one HTTPS `HEAD /` to the portal (PF-41);
- a TLS handshake with the portal (PF-40);
- a TCP connect to each of up to 6 revocation and issuer hosts its certificate names (PF-40);
- a fetch of the PAC script if Windows has one (PF-35);
- one name lookup for the portal host (PF-57).

PF-57 reuses the PF-32 lookup for the database server. Each TCP connect tries only the
first four addresses its name resolves to. Each of them gets the whole `--timeout`. So one connect
can take up to four times `--timeout`. The certificate and Windows name the revocation hosts and the PAC host,
not you. It also writes the report as text, JSON and HTML, and
opens the HTML page in your browser. Add `--no-open` to keep the page closed.

## Usage

| Flag | Default | What it does |
|---|---|---|
| `--self-test` | off | Run the offline assertions and exit. Wins over every other flag. An exception inside one section of the self-test is one failure that names the section. The sections after it still run. An exception outside the sections stops the self-test. The footer still counts what ran, with the crash as a failure. The exit is 70. |
| `--verbose` | off | Print the evidence, expected values and details for every check, not only the ones that need action. |
| `--json` | off | Print the report as JSON on stdout instead of the console form. Stdout is that one document and nothing else, also with `--report`. |
| `--report DIR` | none | Write the text, JSON and HTML reports into this directory, creating it, and open the HTML report in your browser unless `--no-open` is given. Without it or `--html`, nothing is written. |
| `--html FILE` | none | Write the report as one web page to this file, creating its folder, and open it in the browser. See [The HTML report](#the-html-report). |
| `--no-open` | off | Write the HTML report but do not open it. |
| `--offline` | off | Contact no host: no portal, no database server, no revocation host. The checks that need one are reported as not checked, and the defaults for `--portal` and `--sde-server` are not applied. |
| `--no-elevate` | off | Do not ask for the Windows admin prompt (UAC). Without this flag, a run that is not elevated starts one helper through UAC that only reads Defender's exclusions for PF-17. The rest of prostall stays a normal user. If you decline, or the prompt is unavailable, PF-17 stays `Info` and says so. |
| `--sde-server HOST` | from `.sde` files | TCP-probe this geodatabase host. Connect only, no credential. Without it prostall tests up to three distinct servers named in the `.sde` connection files it finds, and reports which file each came from. With no `.sde` file, DL-10 and PF-32 report that no enterprise geodatabase connection is in use and list the folders searched. Give the host name only. A URL, a path, a space, `host,port`, `host:port` or `host\instance` is refused with exit 64. |
| `--sde-port PORT` | `1433` | Port for that probe. A named SQL Server instance listens on its own port. Oracle and PostgreSQL do not use 1433. So give the port the server really uses. It must be 1 to 65535. Otherwise DL-10 reports a closed port as a problem. |
| `--portal HOST` | `www.arcgis.com` | TCP-probe this portal host on 443 (PF-19), and let PF-41 send it one HTTPS `HEAD /` to read its `Date` header. With it, PF-40 also makes a TLS handshake with the portal and a TCP connect to each revocation host it names. PF-35 then fetches a PAC script if Windows has one. Without it the portal is ArcGIS Online, `www.arcgis.com`, Pro's default portal, and the report says so. Refused like `--sde-server`. |
| `--timeout MS` | `4000` | Bound on each network probe, at least 1. A TCP connect gives the whole bound to each of the first four addresses its name resolves to. It tries no later address. So one connect can take up to four times this value. |
| `--apply` | off | Run the gated fixes. Each is refused unless its check found a problem (`Warn` or `Fail`), prints its own undo, and never deletes anything. |

Every parser error is exit 64, including a refused abbreviation such as `--ap`. No abbreviation is
accepted, so a prefix of `--apply` cannot arm the fix path.

There is no password option and no connection string. Nothing here signs in to anything. A `.sde`
connection file is recorded by path and never opened, because those files can carry a saved
credential.

## Configuration

The block at the top of `prostall.py` holds everything an operator is expected to change. Edit it
and run as usual.

| Setting | Shipped value | What it does |
|---|---|---|
| `CHECKS_ENABLED` | every check `True` | One entry per check id. `False` turns that check off. |
| `ALLOW_APPLY` | `True` | `False` refuses `--apply` with exit 64, so that copy can never change the machine. |
| `FIXES_ENABLED` | both `True` | `False` turns off one fix: `AP-01` (cache aside) or `AP-02` (GPU preference). |
| `SDE_SERVER`, `SDE_PORT`, `PORTAL`, `TIMEOUT_MS`, `REPORT_DIR`, `HTML_FILE` | `None`, `1433`, `None`, `4000`, `None`, `None` | What a run uses when the matching flag is not given. A flag always wins. |
| Thresholds | as listed in the file | Memory, disk, cache, latency, event window, share listing and `.aprx` bounds. |
| `OPEN_HTML` | `True` | Open the HTML report in the default browser after writing it. `False` never opens it. |
| `HTML_ORG_NAME` | `""` | The line above the title of the HTML report. `""` prints none. |
| `DEFAULT_PRO_EXE` | `C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe` | Where Pro is assumed to be when the registry does not say. prostall reads `InstallDir` from the all-users key, then from the per-user key. Then it tries this path, `%ProgramFiles%\ArcGIS\Pro` and `%LOCALAPPDATA%\Programs\ArcGIS\Pro` in that order. It uses the first `ArcGISPro.exe` that exists. |

A check turned off is still in both reports, as Skipped with "turned off in CHECKS_ENABLED". A
check that vanished would read as one that passed. A fix whose check is off is refused, even under
`--apply`. An id in either table that no check or fix owns stops the run with exit 64. A value that
is not `True` or `False` does the same. So a typo cannot leave a check running that you meant to
turn off.

Nothing in the block arms `--apply`; it stays a command-line flag. The self-test clears
`SDE_SERVER`, `PORTAL`, `REPORT_DIR`, `HTML_FILE` and `OPEN_HTML` while it runs, and puts them back
afterwards. Setting them there therefore never makes `--self-test` probe a host, write a report or
open a browser. While it runs, it also sets `ALLOW_APPLY` to `True` and `HTML_ORG_NAME` to `""`.
It sets every id in `CHECKS_ENABLED` and `FIXES_ENABLED` to `True` too. So a locked copy passes its
own self-test. Changing any other value, such as a threshold, can still fail the assertions that pin a
verdict at the shipped value.

## What it checks

Fifty-eight checks. The sixteen that bear on lost edits run first and print first, because
silent edit loss outranks every performance finding.

**Data loss**, in the order they run and print.

| Id | What it measures |
|---|---|
| DL-00 | Whether the tool is running as the account that actually edits. The running profile is the folder `USERPROFILE` names, not the user name, so `jsmith.CORP` and `jsmith.000` are handled. It looks only in the folder that holds the running profile, and the `Pass` names that folder. It fails only when another profile carries the Pro data and the running one does not. Two profiles with Pro data, or a profile this account could not read, is `Info`. The result lists at most 10 unreadable profiles and shows the total. |
| DL-05 | Where the recently opened projects live: local disk, a share, or a synced folder. It reads Pro's recent-project list, the Windows `.aprx` shortcuts and the default project folder. A listed project that is not on disk is shown as not checked and left out of the counts. Such a project can sit in a OneDrive folder, or have a path of 248 characters or longer. Then DL-05 is `Info`, not `Pass`, because the project may still exist where it matters. Some OneDrive projects are in a setup Esri supports: Pro 3.8 or later, a work or school account, and protected access on. Such a project is not counted as off the disk. Two kinds of OneDrive folder are `Info`, because syncing was not confirmed. One is a folder that only the `OneDrive` variable names while no OneDrive account is signed in. The other is a folder whose Esri support could not be read. |
| DL-03 | The project backup interval, and that it is not an edit autosave. It copies the project file, never the edit session. It warns only for a share. A OneDrive project's backups stay on the computer from Pro 3.8, which is Esri's statement and is reported as unconfirmed for older or unreadable versions. A setting that `user.config` does not store is resolved in a fixed order. First comes a locked administrator value, then `user.config`, then an unlocked administrator value, then Esri's default (backups on, every 5 minutes). The result names its source. If any recent project is on a share, the check judges the backups as on a share. The worst of all measured recent projects decides. |
| DL-04 | Whether Windows may turn off each physical network adapter that is up, to save power. |
| DL-06 | Whether Documents is redirected into OneDrive by Known Folder Move. On Pro 3.8 or later, a Documents folder in a work or school OneDrive with protected access on passes, as DL-16 does. A known gap fails, and the result names the release, account or setting that rules it out. If the support facts could not be read, or no OneDrive account is signed in, DL-06 is `Info`, as DL-16 is. |
| DL-07 | Dehydrated Files-On-Demand placeholders in `Documents\ArcGIS\Projects` and in the folder of each recent OneDrive project DL-05 found, read from the recall attribute bits. Each walk goes two folder levels down, plus the component files inside each `.gdb`, and the result names every folder scanned. A junction or symbolic link is not a placeholder. A default geodatabase outside these folders is not scanned, and a Pass says so. A folder that cannot be opened is not scanned and is never counted as a placeholder. A scan that reaches its 3000-entry limit, or a project folder that cannot be opened, is `Info`, never `Pass`. It also warns when a Storage Sense policy can turn a OneDrive project on the system drive online-only later. |
| DL-08 | The Offline Files cache, read from the policy value and from the Windows cache state (`Win32_OfflineFilesCache`: enabled, running). Neither readable is Info, never a pass. |
| DL-09 | Crash dumps, and what dump collection is configured if there are none. Dumps that other Esri processes write under `ESRI\ArcGISPro` are listed by prefix and never counted as Pro crashes. A Windows Error Reporting `DumpFolder` outside those folders, such as `D:\Dumps`, is listed too, and its `ArcGISPro*.dmp` files count. If it cannot be listed, the result says so and is not measured. |
| DL-10 | A bounded TCP connect to the geodatabase host, with its latency. Only the connect is graded: the name lookup is reported beside it and judged by PF-32. Only the first four addresses the name resolves to are tried. Each gets the whole `--timeout`, so the connect can take up to four times `--timeout`. A name that does not resolve is `Info`, not `Fail`: nothing reached the server. The port is `--sde-port`, 1433 by default. A named SQL Server instance and a database that is not SQL Server listen elsewhere. So a closed port there is not a fault. Give their real port. |
| DL-11 | Connection files on the box, by path, including the copies cached under the search index. A file in a OneDrive folder is reported as synced, not as off this computer. |
| DL-12 | Whether Pro is running right now, which blocks the cache fix and the project-file read. A process list that could not be read is `Info`, and blocks both too. Pro in another logon session counts only when that session belongs to this account, because it shares this account's cache. Another user's Pro is a line under `Pass`. Pro in a session whose account cannot be read makes it `Info`, and blocks both, because that Pro may be this account's. |
| DL-13 | The event timeline for the last 14 days. It lists Pro crashes and hangs (including .NET Runtime 1026 for Pro), and dirty shutdowns. It lists display driver resets (Display 4101) and low virtual memory events (Resource-Exhaustion-Detector 2004). It lists disk and file system errors (disk 7, 51 and 153, Ntfs 55 and 98, storage driver 129). It also lists SMB client connectivity warnings. SMB events alone are `Info`; any of the others makes it `Warn`. The SMB log is read only by an elevated run; an unelevated run says so and decides from the Application and System logs. |
| DL-14 | Whether Controlled Folder Access, a Defender setting, has blocked Pro from writing in the last 14 days. A logged block of a Pro process under block mode is `Fail`. With no block logged, it is `Warn` only when a project folder is protected and Pro is not shown as allowed, worded as "might". Off, audit-only, and Defender not being the active scanner are `Pass` or `Info`. |
| DL-15 | OneDrive conflict copies: files in a OneDrive project folder, or inside its `.gdb` folders, named `<name>-<this computer>` (with an optional `-<number>`). Only this computer's name can be matched. |
| DL-16 | Whether a OneDrive project is in a setup Esri supports. That setup is Pro 3.8 or later, a work or school account, and protected access turned on. Protected access is `OptInOneDrive` in `Pro.settingsConfig`. |
| PF-07 | Leftover session folders, and which of them still hold a project file or a scratch table with rows in it. A folder with more than 4000 entries is read only in part. It is named as partly listed and never called empty. |

**Performance**

| Id | What it measures |
|---|---|
| PF-02 | The SMB client settings, with multichannel graded only when a recent project is on a share. |
| PF-03 | How long one listing takes in each of the first two share folders that hold a recent project. The result says how many further folders were not timed. A share that does not answer within 5 seconds is `Fail` and is not opened again by PF-22 or PF-33. One folder that cannot be listed for another reason makes it `Info`. |
| PF-04 | The installed release and patch, read from `ArcGISPro.exe` and compared with the registry. It is `Info`, and `Warn` when the executable and the registry name different releases. |
| PF-05 | The display settings, read only, from user.config (the folder for the installed Pro release) and an administrator's `Pro.settingsConfig`. A locked admin value beats user.config; an unlocked one is used only when user.config does not store the setting. The rendering engine is reported, not graded. Pro 3.5 and 3.6 store it (DirectX12, DirectX11, OpenGL) under the name `StereoscopicMode`. With no display key (Pro 3.8), the report says DirectX 12, Esri's default (KB 000041173). |
| PF-06 | The local cache: size, how much of it is orphaned, and whether its folder is local, on a share or in OneDrive. When Cache Path points elsewhere, the old default cache is listed too, and reported as no longer used if its files are older. A cache on a share is read with a 5-second deadline. A cache that PF-03 found not answering is not read. Either way the result is `Info`. |
| PF-08 | The catalog search index, and whether it indexes network connections (Info: Esri calls it time-consuming; many cached connection files warn). A setting no source holds is reported as not stored. It also reads Pro's scheduled indexing task (state and last result), the indexed paths in `IndexingConfig.cfg`, and the indexing server's memory. These add notes and never a verdict. Anything that could not be read says "not read". The task's name carries your account, so it is never read or printed. |
| PF-11 | Which graphics adapter Windows hands Pro. It is `Info` when Pro's exe cannot be found. It is also `Info` when the machine has one hardware display adapter, because the setting then changes nothing. Adapters are counted the PF-59 way, so software, virtual and emulated display adapters are not counted. |
| PF-12 | Installed and free memory, the system commit charge against the commit limit, the page file setting, and the low virtual memory events DL-13 found. |
| PF-13 | Free space on every volume Pro writes to. A volume warns when it has less than 32 GB free, or less than 10% free. It reads the same volumes as PF-44. These are the system drive, the install, the cache, TEMP, ARCTMPDIR, the registry TEMP and TMP values, and the conda environments. They also include the conda root and any local or OneDrive-synced project. A volume that cannot be read is named, never passed. |
| PF-15 | The active power plan. A high performance plan passes by its processor class, not its name. Any other plan on a desktop is judged by its settings on mains power: the minimum processor state and the core parking floor. If either cannot be read and the other shows no slowdown, the result is `Info`, not measured. A Modern Standby PC, a laptop and a virtual machine get `Info`. |
| PF-17 | Whether Microsoft Defender excludes the Pro install folder, the editor's ESRI folders and `ArcGISPro.exe`, graded only while Defender is the active scanner. In passive, EDR block, not running or not installed it is `Info` and names the product Windows Security Center shows as on. A status read can fail for another reason, such as Constrained Language Mode. Then the result is `Info`, says the status was not read, and names the mode. Other antivirus products beside a working Defender are named and never change the verdict. Defender shows its exclusions only to an administrator. So a run that is not elevated asks Windows (UAC) once for a helper that only reads them. `--no-elevate` stops that request. A declined prompt keeps `Info`. |
| PF-19 | A bounded TCP connect to the portal. A name that does not resolve is `Info`, like DL-10. The connect is direct: it does not use the Windows proxy or PAC script that PF-35 reports. |
| PF-22 | Layer refresh timers and the default geodatabase, read from inside the three newest recent `.aprx` files, only while DL-12 shows Pro closed. The result says how many older ones were not read. A project on a share that PF-03 found not answering is not opened. A default geodatabase in a supported OneDrive setup (see DL-16) is not a warning. |
| PF-26 | Whether the ESRI settings folder lives on a roaming profile or a network-redirected AppData (Warn), or in an FSLogix or Citrix profile container (Info). |
| PF-27 | Symbology that does not refresh after a field calculation. |
| PF-30 | Why Pro may sit at "Creating geoprocessing cache". It looks for Python variables (`PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`) set for every program. It looks for Pro pointed at a conda environment cloned under an older release. It looks for a named environment that is in no conda folder, including the `envs_dirs` folders a `.condarc` names. The `.tar.bz2` backups an environment upgrade leaves are reported as `Info`, safe to delete once the upgraded environment works. The `g*.cache` files and the geoprocessing XML log folder are listed, not graded. A cache folder that could not be listed, or an active environment whose folder was not verified, makes it `Info` and not a `Pass`. |
| PF-31 | The SQL Server ODBC drivers installed, an older driver beside a supported one, and ODBC tracing left on. |
| PF-32 | How long the database server's name takes to resolve, apart from the connect DL-10 times. The DNS suffix search list and the DNS Client timeout events (1014) are shown beside it. It reports the first lookup, the one DL-10 made, because a second lookup is answered by the Windows DNS cache. It looks up each server the run tests (`--sde-server`, or the `.sde` files). |
| PF-33 | Add-in folders Pro reads at every start, and whether any is on a share or no longer reachable. A folder on a share that does not answer within 5 seconds counts as unreachable. |
| PF-34 | Whether this is a remote or virtual desktop, and whether a Windows Server host runs more than one active session. Esri does not support several concurrent Pro sessions on one server. |
| PF-38 | Compatibility settings Windows stores for `ArcGISPro.exe` (run as administrator, an older-Windows mode, a reduced colour mode), read from the user, machine and 32-bit machine keys. A high-DPI setting alone is `Info`. |
| PF-39 | The .NET runtimes named in Pro's `ArcGISPro.runtimeconfig.json`, and the WebView2 runtime Pro 3.6 and later needs at version 132 or later. |
| PF-47 | `PROJ_LIB`, `PROJ_DATA`, `GDAL_DATA` and `GDAL_DRIVER_PATH` set for every program and pointing away from Pro; certificate-bundle and conda variables are listed as `Info`. |
| PF-48 | The Diagnostic Monitor log folder (`EventLogLocation`, HKLM before HKCU, else under Documents). It reports whether logs were written in the last 7 days, and whether that folder is on a share or in OneDrive. Also whether an administrator turned off the Diagnostic Monitor shortcut, so the advice names the Help tab. A log folder on a share is read with a 5-second deadline. A log folder that PF-03 found not answering is not read. Either way the result is `Info`. |
| PF-49 | The start-up paths under HKLM (`AdminSettingsPath`, `ConfigurationFolder`, `Configuration Folders`) that are missing, on a share or in OneDrive. It also lists the registry values under Pro's Settings keys that Esri's registry-keys page does not list. A folder on a share is checked with a 5-second deadline. A folder that does not answer, or that PF-03 found not answering, is named as such. It is never called missing. |
| PF-50 | Seven settings Esri recommends for work on remote data, read from `user.config` and the admin `Pro.settingsConfig`. Runs unless `--offline` is given with no server, portal or favorites connection file. |
| PF-59 | The graphics adapters, from the display class key. It reports whether a real card exists, its video memory and whether the displays need more. It also reports the driver's age and whether Microsoft supplied it. |
| PF-36 | How Pro is licensed, read from the `Licensing` key in both the machine and the user hive. Concurrent Use or Float on Pro 3.7 or later is a `Warn`: Esri says Concurrent Use is not valid from 3.7. Leftover Single Use values, an offline license and Concurrent Use on an older Pro are `Info`. No license server is contacted. |
| PF-41 | Whether Windows Time is set to sync and running, from the registry and the service manager. With `--portal`, also how far this clock is from the portal's `Date` header. |
| PF-56 | The length of each recent project's path, of the `.gdb` folders beside it, and of the files directly inside each `.gdb`. It compares them with this tool's 200-character margin and the 259-character file limit. A project folder on a share is listed with a 5-second deadline. A project folder that PF-03 found not answering is not listed. A folder left unlisted makes the result `Info`, never `Pass`. |
| PF-44 | The kind of disk (HDD, SSD or USB) under the drives Pro uses. These drives hold the system, the install folder, the display cache, TEMP and ARCTMPDIR. They also hold the conda root and each local recent project. |
| PF-53 | Where TEMP, TMP and ARCTMPDIR point, in Esri's order, and whether each folder is local and exists. |
| PF-58 | Whether BitLocker protects the drives Pro uses. `Info` or `Pass`, never a `Warn`. |
| PF-43 | Whether the Windows Search indexer is crawling your recent project folders. It counts the indexed items under each local folder, up to 1000, and only while the service is running. Asking the index can start a stopped service, so a stopped or disabled service is never queried. It is `Pass` or `Info`, never `Warn`. The reason: it is not established whether the indexer locks geodatabase files. The result says how many project folders were not queried. |
| PF-45 | Whether Windows is throttling Pro. It looks for Efficiency mode on a Pro process in this logon session, and for Battery saver. It also looks for running on battery, and for the Better Battery power mode. |
| PF-46 | Windows build, installation type, processor and architecture against Pro's published requirements. These are Windows 11 or Windows Server 2019 and later, 4 logical processors, AVX and AVX2, and x64. |
| PF-51 | How many enabled filter drivers are registered in the antivirus altitude range (320000 to 329999). Two or more is `Info`, never a verdict: registered is not loaded, and a slowdown from two is unconfirmed. |
| PF-35 | The Windows proxy settings Pro takes its proxy from: a manual proxy, a PAC script, auto-detect (WPAD). With `--portal`, a PAC script is fetched and timed. |
| PF-37 | Network drives Windows remembers, asked with `WNetGetConnectionW`. A drive that is not connected warns only when a recent project or connection file sits on its letter. It never warns when the run is elevated. |
| PF-40 | For the portal (ArcGIS Online unless `--portal` names another): whether the revocation and issuer hosts named in the portal's TLS certificate accept a TCP connection. |
| PF-42 | The Windows 11 24H2/25H2 slowdown against network shares, from the build and revision numbers and the recent projects. It warns below revision 7705 only when a project is on a share, and says it cannot see the server type. |
| PF-57 | The kind of network link (wired, Wi-Fi, mobile, VPN or tunnel) Windows uses to reach the database servers and the portal. Skipped with `--offline`. |

PF-07 keeps its performance id and runs in the data-loss block on purpose. An earlier version
reported those folders as a count and a size and called it disk churn. That routed a possible
recovery lead for the lost work into the performance section and out of the act-first list.

### How the newer checks stay honest

- **PF-30, geoprocessing cache.** Python variables are read from the registry (the user and
  machine environment), not from prostall's own process. The reason: the launcher that started
  prostall may set Python variables of its own. A clone's release is read from its `conda-meta`
  record names (`arcpy-3.2.0-....json`), without starting its Python. An old clone Pro is not using
  is listed and not graded. If which environment Pro uses cannot be read, an old clone makes the
  check `Info`, not a verdict either way. The same holds when the Pro release cannot be read:
  with clones present and nothing to compare them with, the check is `Info`. Reading files cannot
  tell a third-party package or add-in that breaks the cache build apart from a working one. So
  the fix names it and the check does not grade it. The folder of geoprocessing XML logs is listed
  and never graded, because no source ties it to a slow start. Besides the default
  `ESRI\conda\envs` folder, it lists the folders named in `envs_dirs` in two files. These are
  `%USERPROFILE%\.condarc` and a file `%CONDARC%` names. Other `.condarc` locations and
  `CONDA_ENVS_PATH` are not read. A named environment that is in none of those folders, nor in the
  `envs` folder of `PythonCondaRoot`, warns. Pro's own `arcgispro-py3` is only judged missing when
  that `envs` folder can be listed. An environment upgrade leaves a `.tar.bz2` archive of the old
  one beside it. That archive is a backup, so it is `Info` and never a failed upgrade.
- **PF-38, compatibility settings.** Windows stores one value per program path under
  `AppCompatFlags\Layers`. The three keys are matched on the path in any case. The check cannot see
  a shortcut's Run as administrator box, a Group Policy setting, or Pro started from another
  folder, and the result says so. An elevated Pro "can lose" mapped drives is worded as a
  possibility, because that effect is UNCONFIRMED. Settings the check does not know are listed as
  `Info` and not graded.
- **PF-39, .NET and WebView2.** The runtimeconfig is read up to 64 KB. The runtime folders are
  listed under `DOTNET_ROOT`, the registered install location and the 64-bit Program Files. The
  check never runs `dotnet`. A newer major version never satisfies the requirement. .NET 11 does
  not stand in for 10, and a prerelease does not stand in for a release. `rollForward` in the file
  is honoured. The WebView2 floor of 132 applies to Pro 3.6 and later: the 3.6, 3.7 and 3.8 system
  requirements pages all say 132. The 3.5 page says 117 and is not graded. A Fixed Version WebView2
  has no registry key, so "not registered" says that it could not be seen. A runtimeconfig that is
  missing or unusable makes the check `Info`, never a verdict.
- **PF-47, environment variables.** Read from the registry, as PF-30 does. A machine environment
  key with no values at all is treated as an unreadable registry, because a real one always holds
  `Path`. A PROJ or GDAL variable warns when any entry is outside Pro's install, `PythonCondaRoot`
  or the clone folder. It also warns when an entry names a folder that is not there. 8.3 short
  paths are not resolved. The
  effect on Pro's own GDAL is UNCONFIRMED, so the text names pyproj, rasterio and GDAL tools run
  with Pro's or a cloned Python. `SSL_CERT_FILE` is never said to replace the certificate store.
- **PF-31, ODBC.** "SQL Server", the driver every copy of Windows carries, is never counted as a
  second installed version. It cannot be removed, and the Expected text and the evidence say so.
  With no supported driver, the check is `Info` unless a host was given on the SQL Server port.
  The reason: the geodatabase may not be SQL Server at all.
- **PF-32, name lookup.** The lookup is skipped without `--sde-server`, so no lookup is made
  unasked. The 200 ms allowance is this tool's. The DNS suffix search list is read from the
  registry (a Group Policy list wins over the Tcpip one). Its count is a lower bound, because
  per-adapter lists, the primary suffix and devolution add more. More than 10 suffixes is `Info`,
  and only for a host name with no dot. Event 1014 in the System log counts toward a host only when
  its `QueryName` is that host or a name under it. The reason: a machine logs 1014 for unrelated
  public names. With no host, more than 10 events in 7 days is `Info`. An unreadable System log is
  reported as unread, never as zero events. What event 1014 means is UNCONFIRMED by a Microsoft page.
- **PF-48, Diagnostic Monitor logs.** It sees that logs exist, how recent they are and where they
  sit. It cannot see a debug level left on: Esri's two pages disagree on whether that persists,
  and where Pro stores it is unconfirmed. Old log files are never called a slowdown. Esri names a
  minor cost only while the monitor is open and logging. An `EventLogLocation` whose folder is
  not there falls back to the next location, as Esri describes. A default folder on a share that
  does not answer is `Info`, not a pass.
- **PF-49, start-up paths.** Esri documents these values under HKLM, so an HKCU copy is listed as
  not documented and is not tested as a path. A path with an unset `%VARIABLE%` is `Info`, because
  this tool cannot test it. A share is not called wrong: Esri's own example is a UNC path, so the
  warning says a slow or unreachable share delays start. The values Esri does not list are named.
  They are never described as settings that change anything. Esri does not say Pro reads them, and
  several look written by Pro itself. Empty Settings keys are `Info`, since an absent key and an
  unreadable one read the same.
- **PF-50, recommended settings.** The table is Esri's; the sample Pro ships contradicts it on
  `EnableServerSideProcessingByDefault` and is not used. A setting that is not stored is read at
  Esri's default. Four of the seven defaults are below the recommendation. So a profile that stores
  none of them is `Info`, worded "at Esri's default". A locked admin value beats
  `user.config`, and an unlocked one never masks a different user value. An admin file that cannot
  be read, or is longer than 1 MB, is `Info`, never `Pass`. Copies under Pro's search index do
  not count as remote-data use. The `user.config` names and their True/False spelling are
  unconfirmed against a profile that changed them.
- **PF-59, graphics.** Video memory is read from the 64-bit `HardwareInformation.qwMemorySize`. The
  32-bit `MemorySize` and WMI `AdapterRAM` saturate near 4 GB, so a 12 GB card reads as 4 GB. When
  only the 32-bit value exists the check says it is capped and does not judge memory. A real
  adapter is a PCI or ACPI device. Some adapters are listed and not counted, and their outputs add
  no pixels to the display total. These are virtual and indirect display drivers (`root\`), and
  Hyper-V Video (`vmbus\`). They are also the Microsoft basic display driver and an emulated card
  such as VMware SVGA. An emulated card is told by its name, which only ever excludes. Without a
  real adapter the check warns on a client console and is `Info` on a server or a remote session.
  Three allowances are this tool's, not Esri's. These are the 7.5 GB floor (Esri recommends 8 GB
  and sets no minimum), the 4K pixel total and the 24-month driver age.
  Integrated graphics is told by name, which is a heuristic.
- **PF-34, remote sessions.** Reads `GetSystemMetrics(SM_REMOTESESSION)`, the session count from
  `WTSEnumerateSessionsW` (counts only, no names, active sessions other than session 0) and the
  installation type. A server warns only with more than one active session, and the text says it
  "may be multi-session", because Windows Server allows two administrator sessions. A Windows 11
  multi-session host (edition `ServerRdsh`) is `Info` and is never called a server, because Esri's
  position on multi-session client editions was not checked. A remote
  session is `Info` when it has a real graphics adapter and when PF-59 gave no answer, and warns
  when it has none. `SESSIONNAME` only names the protocol. PCoIP and Blast may leave the remote
  metric at 0, which is unconfirmed.
- **PF-36, licensing.** Both hives are shown side by side, because Esri does not say which one
  wins. A blank `AUTHORIZATION_TYPE` is read as Named User, which Esri's text does not confirm.
  Values Esri does not document (`FlexNetService`, `DESKTOP_CONFIG` and others) and values that
  differ from Esri's list (`ARCPRO_AUTH_TYPE=STANDARD`) are shown as found and never judged. The
  Pro release is compared as numbers, so 3.10 is later than 3.7. With no release, Concurrent Use
  is `Info`. An offline license is reported as checked out to this computer for a set time.
- **PF-41, clock.** Nothing here runs `w32tm` or reads its text, which changes with the display
  language. A Windows Time policy overrides the service's own settings. A workgroup computer
  with the domain sync type is `Info`. The domain is told from the primary DNS suffix, which a
  suffix set by hand can fool. The portal skew is a stand-in for the domain controller difference
  Kerberos cares about. It is graded at 300 s inclusive, in either direction, and called
  approximate. A portal that gives no usable `Date` header, or any request error, is
  shown as unknown and never as a `Warn`.

- **PF-44, disk type.** The media type and bus come from `MSFT_PhysicalDisk` through CIM, as whole
  numbers. `Get-PhysicalDisk` prints enum names, and casting one to an integer throws. A hard disk
  warns only under the cache, TEMP, ARCTMPDIR or a recent project. A USB bus warns under any role,
  because a USB SSD still reports a USB bus. A drive with no matching disk, or one that reports
  media type 0 (a virtual disk or a RAID set), is `Info`, never `Pass`. A folder on a share has no
  local disk and is never asked about. `SpindleSpeed` is not read.
- **PF-53, TEMP and ARCTMPDIR.** Read from the user and system environment in the registry, with a
  user value replacing the system value, because a newly started Pro inherits those. A variable
  set only in the shell that started prostall is `Info`. A bad ARCTMPDIR (a share, OneDrive, a
  missing, empty, relative or unexpandable path) warns. A bad TMP or TEMP is `Info`, because a
  missing folder can be a mapped letter this session cannot see. A share is never tested with
  `isdir`, which can hang. A TEMP moved to another local drive is `Info`, and the text does not say
  Esri forbids it: no Esri page found says so. An 8.3 name for the profile folder is not a move.
- **PF-58, BitLocker.** The padlock value is the undocumented
  `System.Volume.BitLockerProtection` shell property. 2 reads as off. 1, 3 and 5 read as on, which
  is a community mapping and not confirmed. Any other value is unknown, and one unknown drive
  beside an off drive stops a `Pass`. The encryption method needs an elevated session and is shown
  only then. The text never suggests undoing the encryption.
- **PF-06, cache location.** The cache folder is the administrator's `LocalCacheFolderPath` in
  `Pro.settingsConfig`, else `Cache Path`, else the default. PF-06, PF-30, AP-01 and the cache
  scripts all use that one folder. The value is expanded, so a path typed with `%LOCALAPPDATA%` is not
  reported as missing, and a trailing separator is dropped. `LocalCachePath` is never read: no Esri page documents it. A cache on a
  share or in OneDrive warns and is not renamed by `--apply` or by the offered scripts. Esri allows
  a share, and the OneDrive reasoning is this tool's own. A configured folder that does not exist
  is `Info`, because Pro falls back to the default under local app data.
- **PF-45, Efficiency mode.** Pro's priority class decides: idle priority is what Efficiency mode
  sets. The EcoQoS bit is read too and also warns when set. But Microsoft documents that read as
  unsupported, so a failed read says nothing and never clears a process. Only Pro processes in this
  logon session are read. A Pro process that cannot be opened makes the check `Info`, never `Pass`. With
  Pro closed the power settings alone decide, and the result says the process state was not
  measured. The power mode is read from registry value names Microsoft does not document, so an
  absent value is the default mode and not an error. `PowerThrottlingOff` is shown and not graded.
- **PF-46, Windows and processor.** The Windows 10 warning applies from Pro 3.6. That is the first
  release whose system requirements page drops Windows 10 (the 3.6, 3.7 and 3.8 pages were read).
  The warning applies only to client builds below 22000. Windows Server 2019 and 2022 are older
  than that and are listed. When the Pro release is unknown or older than 3.6, the Windows list is
  not applied. A Pass then says so instead of claiming the build meets it. AVX and AVX2 are trusted
  only from build 14393, because an older system answers 0 for a feature it does not know. The 4
  logical processor floor is this tool's reading of Esri's "2 cores with SMT". A hypervisor can
  hide AVX from a virtual machine. An unread core count is shown as unread, is not guessed from the
  logical count, and stops a `Pass`. An unread installation type is `Info`, never a server warning.
- **PF-35, proxy.** The flags come from the `DefaultConnectionSettings` registry value, laid out as
  Microsoft's .NET reference source reads it. When the `ProxySettingsPerUser` policy is 0, they come
  from the machine's copy. A value that is too short, or whose struct size is under 60, is `Info`
  and unmeasured. It is not read as auto-detect the way .NET reads it. Only a direct
  connection is `Pass`. A manual proxy, a PAC script or auto-detect is `Info`, because none of them
  is a fault by itself. Only with `--portal` is the PAC script fetched, with the system proxy
  ignored, only over http or https, and at most 1 MiB is read. A fetch that fails, or takes over
  1000 ms (this tool's allowance), is `Warn`. Only the PAC host is printed, never a user name or a
  query string. Programs built on WinHTTP use a separate setting that this check does not read.
- **PF-37, remembered drives.** The drive letters come from `HKCU\Network`, and each is asked with
  `WNetGetConnectionW`. Nothing opens, lists or tests the drive, because that can block for tens of
  seconds on a dead link. A remembered drive often reads as not connected until it is first used.
  It also reads so in an elevated or other logon session. So a not-connected drive is `Info` unless
  Pro uses its letter, and is never a `Warn` in an elevated run. An elevated run that finds no drives is `Info`.
  The slow-open effect is community-reported and not measured here.
- **PF-40, revocation hosts.** Skipped without `--portal`. The portal's certificate is read from a
  verified TLS handshake. Each distinct `http://` host in its CRL, OCSP and CA-issuer addresses
  gets one TCP connect, at most six. `ldap://` and `https://` addresses are skipped. `Pass`
  means the hosts are reachable. It does not mean a revocation check succeeds, because no HTTP
  request is sent. A network that sends all web traffic through a proxy can show a false `Warn`.
  A handshake that fails is `Info` and unmeasured, because PF-19 owns plain reachability. Whether a
  blocked revocation host slows Pro is a hypothesis, UNCONFIRMED.
- **PF-42, Windows 24H2/25H2 share slowdown.** It reads the build and revision from the registry.
  The slowdown needs a share host that is not Windows, or older than Server 2019, and prostall
  cannot see the host. The `Warn` is conditional for that reason. Revision 7705 and later is `Info`
  ("mitigation present"), never "fixed". Signing required on this client is shown as a note, not as
  the cause.
- **PF-57, network link.** It names the interface Windows uses for the first address of each
  `--sde-server` and `--portal` host, from its interface type and its driver description. A VPN
  client that presents as wired Ethernet is matched by its description, which is a short list of
  common names and a heuristic. A split-tunnel VPN reads as the adapter that carries that host. It
  does not time the link.

- **DL-04, adapter power.** One adapter that reads `Disabled` beside one nobody could read is
  `Info`, never `Pass`. An unelevated `Get-NetAdapterPowerManagement` often answers nothing, and did
  on the test workstation. The tool then reads the WMI class `MSPower_DeviceEnable` and the
  adapter's `PnPCapabilities` registry value. Only WMI can say `Enabled`. A clear bit or a missing
  value is the driver default, which is `Info`, not `Warn`.
- **DL-13, event timeline.** Each log is queried with `wevtutil qe`. A log that answers "Access is
  denied", or a reply that is not XML, is named as unreadable. It is never counted as a quiet log.
  Events are matched on the provider as well as the id, because Winlogon also writes event 1002.
  No event is `Info`, never `Pass`: a hang the editor waits out leaves no event at all. The SMB
  client events are listed by id and level and are not interpreted. So a log holding only those is
  `Info` and stays out of the act-first list. A laptop off the VPN raises them without any Pro hang.
  The Application log holds the Pro crash and hang events. If it cannot be read, the check can be
  `Info` and unmeasured. That happens when no crash, freeze or dirty shutdown was found in the logs
  that were read. A crash, freeze or dirty shutdown found in another log still makes it `Warn`. Each
  source has its own query and its own 200-event cap. So one noisy provider (disk 7 can repeat
  hundreds of times) cannot hide a Kernel-Power 41. Event ids repeat across providers, so each is
  matched on both. Hyper-V also writes a 129. Ntfs 98 is usually level 4 ("volume is healthy"), so
  it counts only at level 3 or worse. `wevtutil` rejects the XPath `starts-with` ("This operator is
  unsupported"). So the storage drivers behind event 129 are listed by name: `storahci`,
  `stornvme`, `storport`, `iaStorA`, `iaStorAC` and `iaStorAVC`. That list, the provider that writes Ntfs
  98 and the casing of the `Process_N_Name` field in event 2004 are UNCONFIRMED. Disk events are not
  tied to a drive, because the drive is in message text that Windows translates. Event 2004 is a
  record of a past low-memory condition, not a current fault.
- **DL-03, PF-05 and PF-08, user.config.** A `user.config` that cannot be read or is not XML
  leaves these checks `Info` and unmeasured, instead of reporting settings nobody saw. A setting
  missing from a readable file prints as `<absent>` and is not called "off". DL-03 is the exception:
  it resolves a missing backup setting as its row in the check table says.
- **PF-12, commit and page file.** The commit limit is never compared with the installed memory.
  A system-managed page file puts it above RAM on a healthy machine (1.39 times on the test
  workstation). The commit figures come from `GetPerformanceInfo`, not from the page-file fields
  of `GlobalMemoryStatusEx`, which hold the smaller of the system and the calling process. Two
  verdicts are this tool's proposed thresholds (UNCONFIRMED): no page file at all, and commit
  charge at 90% of the limit. The 90% rule applies only to a fixed-size page file. On a
  system-managed one, 90% is where Windows grows the file by design. So there only the DL-13 count
  of event 2004 speaks. Some values can be unreadable: a page file setting, a commit figure or an
  event count. Such a value is shown as unknown or not read, never as zero or as a Pass.
- **PF-02 and PF-03, SMB and share latency.** Multichannel is on by default in Windows. Off, it
  warns only when a recent project is on a share. The listing time is graded at 400 ms (Warn) and
  1500 ms (Fail). Those are this tool's allowances, not a published figure. Only the first two
  share folders are timed. One folder that cannot be listed turns an otherwise fast reading into
  `Info`, because the folder nobody could list is the likely culprit. Some reads are abandoned when
  they have not returned after 5 seconds: a listing, a project read or an add-in folder check. The
  reason: Windows would wait tens of seconds per call on a dead share. A share that never answers
  is a `Fail`, not a gap. The same deadline holds for the administrator settings file, the start-up
  folders and a cache on a share. DL-03 and others read these before PF-03 runs. A share that
  misses the deadline once is not asked again in the run. So a dead administrator share costs 5
  seconds, not 5 seconds per check.
- **PF-17, Defender.** The `N/A: Must be an administrator to view exclusions` line is recognised and
  never compared as a path. So is any entry in the path list that does not start like a path (a
  drive, `\\`, `%` or `*`). The reason: Defender may word that line in the Windows language.
  Whether it does is unconfirmed. Real-time scanning off, or lists hidden by
  `HideExclusionsFromLocalAdmins`, are `Info` too. Defender expands variables as LocalSystem, so an
  exclusion written as `%APPDATA%\ESRI` covers the system profile, not the editor's folder, and is
  reported that way. An asterisk in a folder path stands for exactly one folder, and the folders it
  names and their subfolders are covered. The baseline is this tool's, not an Esri list. Review it
  against your antivirus standard. The running mode (`AMRunningMode`) is read first, as text that
  Windows does not translate. Only `Normal` makes Defender the scanner whose exclusions are graded.
  Take a client with another antivirus and no Defender for Endpoint. Windows usually switches
  Defender off there, which shows as a failed read, not as a mode. Windows Security Center's
  `productState` is decoded with two masks. `0xF000` is for on, snoozed, expired or off, and `0xF0`
  is for current signatures. A product whose program file is gone is called a leftover entry. Under a 32-bit Python,
  `%ProgramFiles%` is read as the 64-bit folder (`ProgramW6432`), as Defender expands it.
  `HideExclusionsFromLocalUsers` is shown when Defender reports it and decides nothing.
- **DL-14, Controlled Folder Access.** Controlled Folder Access protects Documents, Pictures,
  Music, Videos and Favorites, in the user's folders and in Public, and a redirected folder where
  it now lives. It works only while Defender is the active scanner with real-time protection on.
  Block-disk-modification and audit-disk-modification modes (3 and 4) touch boot sectors only, so
  they never block a project save. Blocks (event 1123) and audits (1124) are read from the
  Defender log by field name. Event 1127 and 1128 are sector writes and are ignored. The User
  field is never printed, and the profile name is taken out of every path. An unreadable allowed
  list is unknown. Windows also trusts apps by reputation, and no list shows them. So the check
  never says Pro is "not allowed" from a hidden list.
- **PF-51, antivirus filters.** Each service under `HKLM\SYSTEM\CurrentControlSet\Services` with an
  `Instances` key and a `Start` other than 4 is read for its `Altitude`, which is a decimal string.
  `fltmc` needs administrator rights, so it is not used. Only `Services\<name>\Instances` is
  scanned. A passive-mode Defender still registers `WdFilter`.
- **PF-22, the `.aprx`.** The project file is opened only when DL-12 found Pro closed. Pro running,
  or a process list that could not be read, refuses the read. The reason: a read holds the file
  open while Pro may be saving it. Only the three newest recent projects are opened.
  `defaultFolder` and `defaultGeoDatabase` are resolved against the project folder before they are
  classified. The reason: Pro stores `.` for a home folder that is the project folder. A project read
  only in part, because a size or count cap was reached, is `Info`, never `Pass`.

- **DL-10, PF-19 and DL-12, a name or a list nobody could read.** A host name that does not resolve
  is `Info` and unmeasured. It is not `Fail`, because nothing reached the server, and it does not
  reach the act-first list. A refused or timed-out connect to a name that did resolve still fails.
  A `tasklist` that fails is `Info`, never an empty list that reads as a closed Pro. Only Pro run
  by this account counts, in this session or in another one, because it shares this account's
  cache. Another user's Pro on a terminal server, or one whose owner cannot be read, is a note
  under `Pass`. The rows are read as CSV by column, so a localized Windows does not change the
  answer.

- **DL-15, conflict copies.** Only file names are read. No file is opened, so no placeholder is
  downloaded. Each project folder and each folder directly under it is listed one level deep. Every
  `.gdb` is listed on its own. So a geodatabase's hundreds of files do not use up the project
  folder's budget. A listing that reaches its limit, or a folder that cannot be read, is
  `Info`, never `Pass`. Esri's own `_aprx.status` and `cloudStatus` files do not match. The exact
  suffix OneDrive writes for a long or localized computer name is not confirmed. A junction or
  symbolic link is read from the link itself, not its target, and is not followed.
- **DL-16, OneDrive support.** The account type comes from the `Personal` and `Business<N>`
  subkeys under `HKCU\Software\Microsoft\OneDrive\Accounts`. Protected access is an administrator
  setting, so for a work or school account a missing `OptInOneDrive`, or no `AdminSettingsPath`,
  is read as off and warns. A project under no account folder has an unknown account type, which
  is `Info` unless `OptInOneDrive` is explicitly false.
  `AdminSettingsPath` names a folder, and the file in it is parsed without resolving external
  entities. A settings file that is missing or malformed is `Info`. A run under the wrong account
  (DL-00) is `Info`, because the OneDrive account list belongs to the other user.
- **DL-07, Storage Sense.** The warning needs three things. These are a OneDrive project on the
  system drive, a policy that does not switch Storage Sense off, and a dehydration threshold above
  zero. Windows keeps numeric values under `StoragePolicy` for this user. They are printed as raw
  facts and never graded, because Microsoft does not document most of them.
- **PF-56, path length.** Folders are listed through the `\\?\` prefix, because a plain listing
  cannot see the paths over 259 characters this check looks for. Every other file test and read
  of a path of 248 characters or more uses the prefix too. So a long recent project is found,
  stat-ed and opened rather than reported as missing. `LongPathsEnabled` is shown and
  does not change the verdict: Esri recommends staying under 260 characters even with it on. A
  `.gdb` that is a junction or symbolic link is not followed.
  Error 001409 concerns a tool's output path, so the 200-character margin leaves room for it.

Three checks were deleted rather than rewritten. Two read a geodatabase the workstation cannot see,
and the third read an attribute rule definition that lives on the server. All three printed
findings a workstation had no way to produce.

## The five statuses

| Status | Console label | Means |
|---|---|---|
| `Pass` | `OK` | Measured, and it is what it should be. |
| `Warn` | `WARNING` | Measured, and it is a contributing cause. |
| `Fail` | `PROBLEM` | Measured, and it is a cause. |
| `Info` | `INFO` | Read, and it decides nothing. |
| `Skipped` | `NOT CHECKED` | Not read at all. The probe threw, produced nothing, was turned off, or was never asked to run. |

The JSON report keeps the five status names; the labels are only how the console prints them.

`Pass`, `Warn` and `Fail` are verdicts. `Info` and `Skipped` are not, and the difference is
enforced rather than documented:

- The record constructor refuses a verdict on a check whose evidence text says it did not measure.
  It also refuses one on a check that declares itself unmeasured.
- A check body that throws is recorded `Skipped`, never `Warn`. Every fix gates on `Warn` or
  `Fail`, so `Warn` would let a fix fire on a determination nobody made.
- A check body that records nothing at all is recorded `Skipped` too, because saying nothing reads
  as saying `Pass`.
- The act-first list is exactly the data-loss checks in `Warn` or `Fail`, computed from the
  records. It carries no list of ids. The version this replaced kept two ids in the roll-up so they
  stayed listed "even if a future branch demotes them". That is a report promoting a finding the
  check itself had withdrawn.

## Exit codes

| Code | Means |
|---|---|
| 0 | Nothing to act on, and at least one check other than DL-00 and DL-12 passed. |
| 1 | Performance findings, none of them bearing on lost edits. |
| 2 | At least one finding bearing on lost edits. |
| 3 | No finding, and nothing was determined either. In practice this is a host that is not Windows, where the registry cannot be read. |
| 64 | A usage error, a Python older than 3.9, or `--report` or `--html` could not write all its files. |
| 70 | prostall stopped on an unexpected error of its own and produced no result. |

Code 3 exists because a wrapper reads the exit code and never sees the note on stderr. A run on a
host whose registry could not be read has no finding, and 0 would tell the wrapper the machine is
fine. DL-00 (who runs the tool) and DL-12 (whether Pro runs) can answer on a machine that read
nothing else. So a `Pass` from either does not make a run determined. A finding outranks code 3.

Blocked PowerShell is not code 3. The registry checks still answer, so the run exits 0, 1 or 2.
The checks that read through PowerShell, such as DL-04, DL-14, PF-02 and PF-17, report `Info`
instead.

Code 70 is a bug in prostall, not a finding about the workstation. It prints one line with the
error and where to report it, <https://github.com/uhsear/prostall/issues>, and `--verbose` adds the
trace. If `--apply` was given, a fix may already have been made before the stop. Then run prostall
again without it to see the current state. An uncaught Python error would exit 1, the code for
performance findings, which is why it is caught.

## The fixes

`--apply` runs two fixes, and only two. Both are per-user, both are gated, and both print the
command that undoes them.

| Id | Acts on | What it does |
|---|---|---|
| AP-01 | PF-06 | Renames the local cache folder aside so Pro rebuilds it. Refused while Pro is running, and for a cache on a share or in OneDrive. Also refused for a drive root, and for a Windows shell folder (Desktop, Documents, the profile, a OneDrive root). Also refused for any folder that holds a project, a geodatabase or a toolbox within four folder levels of the cache. These are `.aprx`, `.gdb`, `.gdbtable` and `.atbx` items. One deeper than that is not seen, and the undo puts the folder back. A listing that stops at 30000 entries, or meets a folder it cannot open, is refused too, because a project there would go unseen. PF-06 still warns about such a folder but offers no fix. |
| AP-02 | PF-11 | Writes the high-performance graphics preference for ArcGIS Pro, keeping any other flag already in the value, such as `SwapEffectUpgradeEnable=1;`. Refused when Pro's exe is not on disk. |

A fix passes five gates, in order:

1. The check must exist.
2. It must not be `Skipped`.
3. It must be in `Warn` or `Fail`. An `Info` check is refused as not determined, never called
   healthy.
4. It must carry an automatic fix. PF-06 does not when its folder is on a share or in OneDrive, is
   a drive root or a shell folder, or holds project files.
5. A per-user fix is refused unless the session check (DL-00) is a `Pass`.

A `Fail`, an `Info`, a `Skipped` or a DL-00 turned off in `CHECKS_ENABLED` all refuse it.

On a shared host (RDS, Citrix, AVD multi-session, a lab PC) a standard user cannot open other
users' profiles. There DL-00 is `Info`, so `--apply` refuses every per-user fix. Run it as an
account that can read the profiles, or make the change by hand.

AP-01 also needs DL-12 to be a `Pass`. Pro running, or a process list nobody could read, refuses it.
AP-01 asks again for the process list right before the rename, because the checks between DL-12
and the fix take time. It refuses if Pro has opened or the list cannot be read.

The session gate matters on a remoted-in support session. There the per-user fix would write into
the support account's hive and report success while changing nothing for the editor.

AP-01 renames. It does not delete. A diagnostic that deletes a folder is how the last copy of
something disappears. The undo is one PowerShell line. Pro has usually rebuilt the folder by the
time anyone runs it. So the line first renames the rebuilt folder to `<name>.rebuilt-<time>`. Then
it renames the saved one back. It never moves the old folder inside the new one. It stops with a
message, and changes nothing, if the saved folder is gone (for example because the undo already
ran). The console and the HTML report print each undo as "To undo (paste into PowerShell)", because
the same line fails in a command prompt.

Nothing else is automated, on purpose. These items are reported and never touched:

- OneDrive redirection, the project location and the power plan;
- Defender, the adapter power setting and the SMB client;
- the project file, dump collection and anything inside a geodatabase.

Those are policy decisions or reviewed operator actions. A script that makes them for you is a
script nobody will run twice.

## Output

While it runs, prostall writes one line to stderr, such as `checking: Windows Offline Files ...`.
It writes the line before a check starts its first child program or share read. So a slow run is
not silent. The lines never go into the report, and `--json` turns them off.

The console report has three parts. Every check prints its status and one plain sentence saying
what it found. A `PROBLEM` or `WARNING` also says why it matters, lists the evidence, and points at
its step in the to-do list. `OK`, `INFO` and `NOT CHECKED` print just the sentence; `--verbose`
prints the evidence for those too.

```
== RISKS TO SAVED EDITS =======================================================

OK           Account being checked  [DL-00]
             prostall ran as editor, and no other profile under C:\Users has
             ArcGIS Pro data.

PROBLEM      Where projects are stored  [DL-05]
             1 of 1 recent project(s) are stored in a OneDrive-synced
             folder, which is on this computer but synced over the network.
             Why it matters: Pro reads and writes many small files while you
             work. Over a network or a sync folder this makes projects slow to
             open, causes freezes, and a save that times out can lose edits.
             What to do: see step 1 below.
             Found:
               Read from: Pro's recent-project list.
               ONEDRIVE 2026-09-16 20:59  C:\Users\editor\OneDrive - Example\Documents\...
```

The last part, `WHAT TO DO NEXT`, is a numbered to-do list. The steps that bear on lost edits come
first, then the ones that affect speed. After the list come:

- the changes `--apply` can make;
- any automatic fix that was held back, and the check that held it;
- what `--apply` changed, with the command to undo each change;
- the checks that could not be completed, each with how to check it by hand.

When almost nothing could be measured, the report says it cannot tell whether anything needs
fixing, rather than calling the machine fine.

`--report` writes the same thing as text, an HTML page (below), and a JSON document:

```json
{
 "prostall": 2,
 "taken": "2026-09-17 20:59",
 "user": "editor",
 "elevated": false,
 "powershell_language_mode": "FullLanguage",
 "act_first": ["DL-05", "DL-03", "DL-06"],
 "fixable": ["PF-06"],
 "apply_requested": false,
 "counts": {"Fail": 2, "Warn": 3, "Pass": 7, "Info": 8, "Skipped": 2},
 "applied": [],
 "notes": ["would apply [AP-01] Rename the ESRI local cache folder aside so Pro rebuilds it.",
           "skip [AP-02] PF-11 is already healthy (Pass)"],
 "checks": [{"id": "DL-06", "category": "Storage", "status": "Fail", "dataloss": true,
             "title": "Documents folder synced by OneDrive",
             "result": "The Documents folder has been moved into OneDrive, ...",
             "observed": "...", "expected": "...", "impact": "...", "fix": "...",
             "autofixable": false, "measured": true, "detail": "", "paths": []}]
}
```

Report format 2 added `result` and `measured` to every check. `paths` lists the folders a check
measured. DL-07, DL-09, PF-06 and PF-30 fill it. Their scripts and Open folder links use it.
With `--json` and `--report`
together, stdout stays one JSON document and the `report :` lines go to stderr.

Diff that JSON against a workstation that is known to be fast. That is the fastest way to find what
is different about this one. It is also why every timestamp in the report is UTC. Otherwise two
machines in different time zones would disagree on every dated line.

A check-only run still evaluates the fix gates and prints what it would have done. `applied` is
empty unless `--apply` was given, and the self-test asserts that across a whole run.

### The HTML report

`--html FILE` (and `--report`) writes the same report as one web page, styled after the NYCEM
brand guide. The page has an NYCEM Blue header, Electric Blue headings and Sky Blue accents. The
status badges use the program colours. The type is Aptos (Owners when it is installed). It is a single file with nothing
fetched from the internet, so it opens the same on a locked-down workstation as in an email.

Once the page is written it opens in your default browser. With both `--html` and `--report`,
only the `--html` page opens. `--no-open`, or `OPEN_HTML = False` in the configuration block, turns
this off. A plain run writes no page, so it opens nothing. Off Windows it opens only when there
is a desktop session, so it never starts a text browser in your terminal. If the page cannot be
opened, the run says so and carries on.

It has the same checks in the same order as the text report, with the evidence folded under
each card. In "What to do next", each step also has:

- **Folders involved**: every folder or file path the check found, with a **Copy path** button and
  an **Open folder** link. A long list of files is shown as the folders that hold them.
- **Scripts that can help**: short PowerShell scripts for the cleanup the step describes, each with
  a **Copy script** button. prostall never runs them; you paste them into PowerShell yourself.

| Step | Script | Changes anything? |
|---|---|---|
| Leftover session folders (PF-07) | List the session folders with size and project count | No |
| Leftover session folders (PF-07) | Move session folders older than 7 days aside | Previews first; `$Preview = $false` renames them to `<name>.aside-<time>` and prints the undo. Keeps any folder with a project file and any the report flagged. They still take their disk space until you remove them yourself |
| Pro local cache (PF-06) | Move the cache aside, as `--apply` does | Renames the folder and prints the undo. Refuses the same folders as AP-01, with the same four-level look for projects. Not offered for a cache on a share or in OneDrive |
| ArcGIS Pro crash files (DL-09) | Zip the crash files onto the Desktop for a support case | Only writes the zip. The name holds the date and time, and the script never writes over an earlier zip |
| Crashes and freezes (DL-13) | Save the events to a CSV on the Desktop, with the same event queries the check runs | Only writes the CSV. If a log could not be read, for example one that needs an administrator, the last line says how many |
| Online-only OneDrive files (DL-07) | "Always keep on this device" for each inspected folder that is an `ArcGIS\Projects` folder or below one | Downloads the files. Never offered for any other folder, so a project folder elsewhere is listed by DL-07 but not pinned. Reports a missing folder or a failed `attrib`, and warns when the drive has less free room than the folder holds. The `attrib -P` undo also pins again any item that was pinned before, up to 25 of them |
| Power plan (PF-15) | Switch to High performance | Yes, and prints the command to switch back |
| Free disk space (PF-13) | List the biggest folders in the profile; open Storage Sense | No |
| Graphics card (PF-11) | Open Windows graphics settings | No |
| Geoprocessing cache (PF-30) | Remove the Python variables from your account | Yes, and prints each old value to put back |
| Geoprocessing cache (PF-30) | Switch Pro back to `arcgispro-py3` with `proswap` | Yes; the old clone is left in place |
| Geoprocessing cache (PF-30) | Clear the geoprocessing cache files; move the log files aside | Moves them aside and prints the undo |
| Database drivers (PF-31) | Turn off ODBC tracing for your account; list the SQL Server drivers | The first does, and prints the undo |
| Name lookup (PF-32) | Time the lookup three times and show the DNS servers | No |
| Add-ins (PF-33) | List the add-in folders; clear the add-in cache | The second moves it aside and prints the undo |

After the steps, every report, a healthy one included, has an **Optional clean-up** section. A
cache can slow Pro down while every measurement reads healthy, so these are offered whatever the
checks found. They are listed lightest first, and any or all of them can be run with Pro closed:

| Script | What it moves aside |
|---|---|
| Clear the geoprocessing cache files | Only the `g*.cache` files in the local cache, into a dated folder beside it |
| Move the whole local cache aside | The local cache folder (map, tile and geoprocessing caches) |
| Rebuild the search index | `%LOCALAPPDATA%\ESRI\Index` |
| Clear the add-in cache | `%LOCALAPPDATA%\ESRI\ArcGISPro\AssemblyCache` |
| Move the geoprocessing log files aside | `%APPDATA%\ESRI\ArcGISPro\ArcToolbox\History` |
| Do all of the above at once | All four folders, in one paste |
| Reset ArcGIS Pro's settings (soft reset) | Esri's soft reset: the `ArcGISPro*` folders under `%LOCALAPPDATA%\ESRI`, `%APPDATA%\ESRI\ArcGISPro`, and the `HKCU\Software\ESRI\ArcGISPro` key after a `.reg` backup on the Desktop. Previews first; `$Preview = $false` resets. Favorites, recent projects, sign-in and options go back to defaults |

Pro rebuilds every one of these on its next start, so that first start is slower than usual.

No script deletes a file or a folder. The one exception is the undo of the geoprocessing cache
script, which removes the empty `.gp-aside-<time>` folder it emptied, and only when it is empty.
No script calls `[Environment]::` or `[Text.Encoding]`, which Constrained Language Mode blocks, and
none starts a PowerShell with administrator rights. A script that needs the Desktop reads it from
the registry. Each multi-line script is one `& { }` block. So when a guard stops it, the whole
paste stops. A guard stops it, for example, because ArcGIS Pro is still open. A script that moves
Pro's files checks that Pro is closed first. Only a Pro in your own logon session counts, so
another user's Pro on a shared host does not stop it.

Every step that changes something stops on its own error and says what failed. A rename or move
that fails never prints "Moved aside" or an undo. The all-at-once script prints "Done" only when
every folder moved or was not there. A cache it leaves alone, on a share or in OneDrive, counts as
not moved. The soft reset checks that `reg export` wrote its backup before it renames the
registry key. The undo lines are built while the script runs, and double any apostrophe in a path.
So a profile called `o'brien` still gives a line that parses.

## Limits

- It reads a workstation. It does not read a server. Nothing here opens a geodatabase, runs a
  query, or signs in to a portal. The two network probes are TCP connects that send nothing. The
  portal is ArcGIS Online unless `--portal` names another. For the portal, PF-41 also sends one
  HTTPS `HEAD /` with no credential and follows no redirect. PF-40 makes a TLS handshake with it.
  PF-35 fetches a PAC script if Windows has one. With `--sde-server`, PF-32 also times the name
  lookup for that host. That lookup asks the DNS server and sends nothing to the host. PF-57
  reuses that lookup and looks up the `--portal` host once. Then it asks Windows which interface
  would carry a packet to each address. It sends nothing there either.
- Off Windows almost every check reports `Info` or `Skipped`, and the run exits 3. That is correct
  behaviour and not a port. An unreadable registry is not an absent value, and the tool says so
  rather than guessing.
- Several readings need Pro's own configuration. Run it in the editor's session. DL-00 exists to
  tell you when you did not.
- The OneDrive redirection bitmask is printed and deliberately not decoded. The value most guides
  name does not exist on current builds. On a machine whose folders were all redirected, it
  rendered as absent. So the line contradicted the finding. The verdict comes from the Documents
  path, which is measured directly.
- The event log is read through `wevtutil`, unelevated. The Application and System logs answer
  there. The SMB client connectivity log answered "Access is denied" on the test workstation. Only
  administrators may read it. So an unelevated run skips it, and DL-13 says that SMB events need an
  elevated run. An elevated run that still cannot read it lists it as unreadable. The only
  scheduled task read is Pro's own indexing task, for PF-08.
- The `Application Hang` provider name is the one Windows Error Reporting writes, but the test
  workstation had no hang event to read it from. The query that names it ran there and returned
  an empty list, not an error. `Application Error`, `Microsoft-Windows-Kernel-Power` and `EventLog`
  were read from real events on that machine.
- PF-17 approximates Defender's matching: an exact or parent folder, one folder per asterisk, a
  question mark for one character, and the LocalSystem variables. A contextual exclusion (one with
  `\:{...}`) is not counted, because it may not apply to on-access scanning. Prove a slow scan
  with the Defender performance analyzer before asking for an exclusion.
- PF-22 reads projects that store their contents as JSON, which is the layout of current releases.
  A project with no JSON inside is reported unreadable. The read is capped at 300 entries, 4 MB per
  entry and 32 MB in all.
- PF-03 was exercised against a real local folder and a stand-in machine's listing, never against a
  real file server. The clock it uses is the system clock, so a clock step during a listing gives a
  wrong elapsed time.
- It finds recently opened projects from three places: Pro's own `RecentProjects` list in
  `user.config`, the `.aprx` shortcuts in `%APPDATA%\Microsoft\Windows\Recent`, and a scan of
  `Documents\ArcGIS\Projects`. Pro keeps no list in the registry. Esri does not document
  `RecentProjects`, so it can change, and an older Pro that does not write it gives an empty list.
  A project that appears in none of them is not seen. When only the folder scan found projects,
  DL-05 is `Info` and says which folder it scanned instead of passing. A project file that OneDrive
  has not downloaded is listed but never opened, so PF-22 reports it as online-only and unread.
  Projects with a shortcut rank first, by the shortcut's time. Projects only in Pro's list follow in
  Pro's own order, because a share path is never stat-ed and has no time. Projects only the folder
  scan found rank last, so they never push a listed project past the limit of 12. Each listed path
  is checked with one file stat, at most 24 of them, and never opened. A listed project whose file
  cannot be found (deleted, or on a drive letter that is no longer mapped) is left out of the
  ranking. DL-05 names it as not checked and passes only for the projects it measured, so it cannot
  fill a PF-22 slot.
- It does not diagnose a network. `DL-10` says the host answered in so many milliseconds, and PF-03
  says how long a share took to list a folder. Why it was slow is somebody else's tool.
- You can measure the branch coverage of the self-test with `coverage run --branch prostall.py
  --self-test`. The `coverage` package is not a dependency of this repo. This page states no
  figure, because the figure changes with every commit. Some code is proved against a stand-in and
  not against the real thing. `Env.reg_write` is the one registry write that only `--apply`
  reaches. It runs against a stand-in `winreg` module and never touches the real registry. The
  kill of a hung child runs against a child that sleeps. A mistake in how the real registry
  reacts would show only under `--apply`.
- SMB client connectivity events are listed by id and level only and are not interpreted.
- DL-04 cannot tell which adapter carries the session, so it warns on any physical adapter that is
  up. A Wi-Fi adapter left at the Windows default beside a wired adapter warns even when it carries
  no database session.
- Defender puts a text in place of hidden lists. A localised version of that text is recognised in
  the path list only, because it does not start like a path. If it appears only in the process list,
  with an empty path list, it is not recognised. Whether Defender localises that text at all is
  UNCONFIRMED.
- Four Defender strings are UNCONFIRMED, because no Microsoft page lists them and no machine here
  produced them. Two are the running modes `SxS Passive Mode` and `Not running`. The third is the
  layout of a Controlled Folder Access event. That layout uses the field names `Path` and `Process
  Name`, and the seventh and eighth values as the fallback. The fourth is the `productState` bit
  layout, which is community knowledge checked on one machine. A block read by position is a `Warn` marked UNCONFIRMED layout, never a `Fail`.
  The Passive, SxS, EDR block, third-party and Controlled Folder Access block branches were
  exercised against a stand-in machine only.
- PF-17 reads an exclusion that ends in `\*` as covering the folders below the ESRI folder, not
  the ESRI folder itself. So a trailing-wildcard exclusion reports `NOT EXCLUDED`. It also drops a
  contextual exclusion whatever it restricts, even one that restricts only `ScanTrigger:OnAccess`.
- PF-22 counts a `refreshRate` only when it is a number above zero. A string, a boolean or a key
  in another letter case is not a timer.
- An entry inside a project that cannot be decoded or parsed is not counted. So a project with one
  such entry beside readable ones can still pass.
- A damaged, encrypted or malformed project is named as unreadable in PF-22, with the reason, and
  the other projects are still read. A `defaultFolder` that is not text is ignored.
- The 32 MB project cap trusts the sizes in the zip header. A project that understates its size can
  use more memory than the cap.
- The name lookup for the two TCP probes is not bounded by `--timeout`, only the connects are.
- It starts `powershell.exe`, `wevtutil`, `tasklist` and `powercfg` by name. Windows also searches
  the current directory for a program name. So run it from a folder you control.
- When PowerShell fails, the reason shown is its first line on stderr, which can be unhelpful.
- Every child process (`powershell.exe`, `wevtutil`, `tasklist`, `powercfg`) is given 30 seconds.
  One that is slower is reported as unread.
- All child processes of one run share a budget of 120 seconds. When the budget is used up, no
  further child is started. Its read is reported as unread with the reason "run budget used up".
  Child processes therefore add at most two minutes to a run.
- Each share read has its own 5-second deadline beside that. A share that missed it is not asked
  again.
- Under Constrained Language Mode the UTF-8 output setting is skipped, so a non-ASCII adapter name
  can print wrongly. The reads themselves are unchanged.
- That mode was tested only by switching a normal session to it, not on a machine that enforces
  it. The pasteable fix scripts are written for FullLanguage, and some of them stop with an error
  in that mode.
- The checks that keep a cache script off a profile, Documents, OneDrive or network folder use no
  blocked type. If such a check cannot run, the script leaves the cache alone.
  `wevtutil` output is decoded as UTF-8 with replacement characters, so a non-ASCII event field can
  be garbled.
- A character that the console code page cannot hold prints as a `\uXXXX` escape when output is
  redirected. The `--report`, `--html` and `--json` output is encoded for you and is not affected.
- The report carries the account name, local paths, connection file names (names only, never
  contents), exclusion paths and layer names. Read it before you send it to anyone.
- `prostall.bat` waits for a key at the end, so it is for people, not for scheduled tasks. Call
  `prostall.py` directly from a script. Add `--no-open` when the script uses `--report` or
  `--html`, or the run opens the HTML page in a browser. Set `OPEN_HTML = False` in the
  configuration block to turn that off for every run.
- `prostall.bat` must keep Windows line endings (`.gitattributes` makes git keep them). Saved with
  Unix line endings, cmd.exe can fail to find its labels.
- `prostall.ps1` must stay ASCII. Windows PowerShell 5.1 reads a script without a byte order mark
  in the system code page, so a non-ASCII character can change meaning. The self-test checks this
  and runs a copy of `prostall.ps1` the same way it runs `prostall.bat`.
- A `prostall.py` that `prostall.ps1` downloads is not checked against a hash. It comes over HTTPS
  from this repository's `main` branch, or from `PROSTALL_REF`. For a pinned copy, keep
  `prostall.py` beside `prostall.ps1`, and the launcher then never downloads.
- On Windows the self-test also runs a copy of `prostall.bat` in a temporary folder. Beside it is a
  stand-in `prostall.py` that only prints and exits with a code it is given. That checks every exit
  branch of the launcher and its refusal of `--apply` without diagnosing anything. The launcher
  reads `InstallDir` from `HKLM\SOFTWARE\ESRI\ArcGISPro`, then from `HKCU\Software\ESRI\ArcGISPro`
  (read only), to find a Python.
- If `--report` or `--html` cannot be written, the exit code is 64 whatever the findings were.
  Every output that was asked for is still tried, each failure is named with its reason, and the
  files that were written are listed.
- Report files are named `prostall_<host>_<date>_<time>_<process id>`, with a number added if that
  name is taken. So two runs, or two workstations writing to one share, never overwrite each other.
- The HTML report finds paths in the evidence text by pattern, except for DL-07, DL-09, PF-06 and
  PF-30. These four list the folders the check measured. A path in an unusual sentence can be cut
  short or missed; the full evidence is always under the card. The scripts for DL-07, DL-09, PF-06
  and PF-30 never use a pattern match: they act only on the measured folders.
- The **Open folder** link uses `file:///`. Some browsers and policies block those links from a
  page; **Copy path** and pasting into File Explorer's address bar always works.

## Sources

Every Windows, Esri and Defender behaviour the newer checks rely on, and where it is documented:

- `wevtutil qe` with `/q`, `/c`, `/rd`, `/f:xml` and `/e` for the root element:
  [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil).
- Kernel-Power 41 and EventLog 6008:
  [Event ID 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart).
- Ntfs 55 and 98 as corruption signals, and Ntfs 98 as usually level 4:
  [data corruption and disk errors](https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors)
  and [Event ID 55](https://learn.microsoft.com/en-us/archive/blogs/askcore/event-id-55-when-good-bits-go-bad).
  The pages on Display 4101, event 129 and event 153 were not fetched, so what those ids mean is
  UNCONFIRMED here.
- Commit charge and commit limit:
  [PERFORMANCE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-performance_information).
  The 90% growth point and the no-page-file limit:
  [page file size for 64-bit Windows](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/how-to-determine-the-appropriate-page-file-size-for-64-bit-versions-of-windows).
  Event 2004 is documented only for Server 2008, as "a normal condition":
  [event 2004](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc774731(v=ws.10)).
  That it is unchanged on Windows 10, 11 and Server 2016 and later is UNCONFIRMED.
- `AllowComputerToTurnOffDevice` values `Unsupported`, `Disabled`, `Enabled`:
  [MSFT_NetAdapterPowerManagementSettingData](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/hh872363(v=vs.85)),
  an archived 2015 page. The current
  [Get-NetAdapterPowerManagement](https://learn.microsoft.com/en-us/powershell/module/netadapter/get-netadapterpowermanagement)
  page names the cmdlet and its output class and does not list the values.
- Remote session metrics: [GetSystemMetrics](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getsystemmetrics),
  and Esri on [virtualization](https://doc.esri.com/en/arcgis-pro/latest/get-started/virtualization-overview.html)
  and [Citrix](https://doc.esri.com/en/arcgis-pro/latest/get-started/citrix-on-premises-vdi.html).
- Graphics: [ArcGIS Pro system requirements](https://doc.esri.com/en/arcgis-pro/latest/get-started/arcgis-pro-system-requirements.html)
  for video memory, 4K and driver advice. Microsoft documents `AdapterRAM` as a 32-bit value in
  [Win32_VideoController](https://learn.microsoft.com/en-ie/Windows/Win32/cimwin32prov/win32-videocontroller).
  `qwMemorySize` is not documented there and was confirmed only on a test workstation.
- Mapped drive letters: [GetDriveTypeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew)
  answers `DRIVE_REMOTE` (4) for a remote (network) drive.
- The Diagnostic Monitor shortcut and its six tabs:
  [ArcGIS Diagnostic Monitor](https://doc.esri.com/en/arcgis-pro/latest/get-started/arcgis-diagnostic-monitor.html).
- Multichannel on by default:
  [Manage SMB Multichannel](https://learn.microsoft.com/en-us/windows-server/storage/storage-spaces/manage-smb-multichannel).
  The settings read: [Set-SmbClientConfiguration](https://learn.microsoft.com/en-us/powershell/module/smbshare/set-smbclientconfiguration).
- Exclusions hidden from `Get-MpPreference` by `HideExclusionsFromLocalAdmins`:
  [Configure custom exclusions](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-configure).
  Wildcards and system variables:
  [Exclusions in Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-overview).
  An asterisk in a folder path matches one folder, and the matched folders' subfolders are
  covered. System variables are expanded as LocalSystem. So `%USERPROFILE%`, `%APPDATA%`,
  `%LOCALAPPDATA%`, `%TEMP%` and `%TMP%` resolve somewhere other than the user's location.
  The `N/A: Must be an administrator to view exclusions` line is not in that documentation. It was
  read from a real unelevated `Get-MpPreference` on the test workstation.
- `refreshRate` and `refreshRateUnit` on several layer types (for example `CIMGroupLayer` and
  `CIMKMLLayer`), and `defaultFolder` and `defaultGeoDatabase` on
  `CIMGISProject`: the [CIM specification](https://github.com/Esri/cim-spec) (`CIMLayer.md` and
  `CIMDocument.md`). The specification does not say that an `.aprx` holds those documents as JSON
  inside a zip. That was read from real Pro projects on the test workstation, where the relative
  `.` home folder was resolved as described above.
- The geoprocessing cache as `g*.cache` files in the local cache, built once per release. Also the
  causes named for a slow build: old Python environments, Python variables, a third-party package.
  Sources:
  [How to delete ArcGIS Pro temporary files](https://support.esri.com/en-us/knowledge-base/how-to-delete-arcgis-pro-temporary-files-000026912),
  [Optimise and improve Creating Geoprocessing Cache](https://community.esri.com/t5/arcgis-pro-ideas/optimise-and-improve-creating-geoprocessing-cache/idi-p/1638656),
  [Creating Geoprocessing Cache sits there forever](https://community.esri.com/t5/arcgis-pro-questions/arcgis-pro-2-8-creating-geoprocessing-cache-sits/td-p/1085889).
- The soft reset folders and registry key:
  [How to perform an ArcGIS Pro soft reset](https://support.esri.com/en-us/knowledge-base/how-to-perform-an-arcgis-pro-soft-reset-000027631).
- Several ODBC driver versions installed side by side:
  [Underlying DBMS error](https://support.esri.com/en-us/knowledge-base/error-arcgis-pro-database-connection-underlying-dbms-er-000039635).
- Three facts are not yet confirmed on the test workstation. Check them against a real one before
  you trust the verdict:
  - the `PythonCondaEnv` registry value PF-30 reads for the active environment;
  - the geoprocessing history folder path;
  - whether an add-in folder is registered as a value name or as its data (PF-33 accepts either).

## Related

Other single-file tools in this portfolio that pair with this one:

- [cimscan](https://github.com/uhsear/cimscan) - once the workstation is ruled out, report what the
  project actually points at. It refuses to call an unreadable project a clean one
- [gdbxray](https://github.com/uhsear/gdbxray) - read the geodatabase schema behind the layers the slow project draws
- [gdbfence](https://github.com/uhsear/gdbfence) - keep a File Geodatabase out of the places this tool finds them in

## Contributing

Open an issue or pull request on GitHub.

## Author

Built by [Asir Khan](https://www.linkedin.com/in/asir-khan-310317264/).

## License

MIT.
