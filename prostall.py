#!/usr/bin/env python
r"""Diagnose why ArcGIS Pro is slow on this workstation, and never report a finding the machine did not produce.

An editor says Pro takes five minutes to open, hangs mid-edit, and sometimes
their saved edits are gone. There is no error message. The causes are spread
across the registry, the filesystem, OneDrive's redirection state, Offline
Files and the per-app GPU preference, and no single pane shows them together.
The deeper problem is the diagnostic itself. A check that prints a verdict on
something it never measured teaches the operator to distrust the whole report,
and the report is the only thing standing between them and a rebuild.

ArcGIS Pro ships a Diagnostic Monitor, and it is the right tool for what it
does: it traces Pro from inside the process, timestamps every event, and hands
Esri support a log they can read. It cannot see the workstation. Known Folder
Move, a dehydrated project file, Offline Files, the GPU Windows chose, the
storage class of the project folder - all of that is outside the process, and a
session that never finished opening produces no trace at all. That is the gap
this fills, from the outside, before the case is opened.

Check by default. A plain run reads and prints. --apply is the only path that
changes machine state, every applied change prints its own undo, and nothing
here deletes anything. The network probes are opt-in: without --sde-server and
--portal no host is contacted. The one exception is a project folder that
already lives on a share: reading it crosses the network, as Pro does when it
opens the project, and PF-03 times one listing of it.

    python prostall.py --self-test
    python prostall.py
    python prostall.py --sde-server gisdb01 --portal gis.example.org --verbose
    python prostall.py --report C:\Temp\properf
    python prostall.py --apply

Exit codes: 0 nothing to act on, 1 performance findings only, 2 at least one
finding bearing on lost edits, 3 no finding but nothing was determined either,
64 usage error or a report that could not be written.
"""

from __future__ import print_function

import argparse
import collections
import csv
import decimal
import json
import ntpath
import os
import re
import socket
import stat
import struct
import sys
import textwrap
import time

# =============================================================================
# CONFIGURATION. Everything an operator is expected to change lives here.
# =============================================================================

# -- Which checks run ---------------------------------------------------------
# False turns a check off. It still appears in both reports, as Skipped with
# "turned off in CHECKS_ENABLED", because a check that silently vanished would
# read as one that passed. A fix whose check is off is refused. An id not
# listed here runs; an id listed here that no check owns is a startup error.
CHECKS_ENABLED = {
    # Data loss
    "DL-00": True,   # Account being checked
    "DL-05": True,   # Where projects are stored
    "DL-03": True,   # Project backup setting
    "DL-04": True,   # Network adapter power saving
    "DL-06": True,   # Documents folder synced by OneDrive
    "DL-07": True,   # Online-only OneDrive files in project folders
    "DL-08": True,   # Windows Offline Files
    "DL-09": True,   # ArcGIS Pro crash files
    "DL-10": True,   # Connection to the database server
    "DL-11": True,   # Database connection files (.sde)
    "DL-12": True,   # ArcGIS Pro open during the check
    "DL-13": True,   # Crashes and freezes in the Windows event log
    "DL-14": True,   # Controlled Folder Access blocking Pro writes
    "PF-07": True,   # Leftover ArcGIS Pro session folders
    # Performance
    "PF-02": True,   # Network file-share (SMB) settings
    "PF-03": True,   # Network share speed
    "PF-04": True,   # ArcGIS Pro version
    "PF-05": True,   # Pro display settings
    "PF-06": True,   # Pro local cache
    "PF-08": True,   # Pro search index
    "PF-11": True,   # Graphics card used by Pro
    "PF-12": True,   # Memory (RAM)
    "PF-13": True,   # Free disk space
    "PF-15": True,   # Power plan
    "PF-17": True,   # Antivirus exclusions (Microsoft Defender)
    "PF-19": True,   # Connection to the portal
    "PF-22": True,   # Layer refresh timers and default geodatabase
    "PF-26": True,   # Roaming profile
    "PF-27": True,   # Map not redrawing after a field calculation
    "PF-30": True,   # Geoprocessing cache and Python setup
    "PF-31": True,   # Database drivers (ODBC)
    "PF-32": True,   # Name lookup for the database server
    "PF-33": True,   # Add-ins loaded at start-up
    "PF-45": True,   # Efficiency mode, battery saver and power mode
    "PF-46": True,   # Windows, processor and architecture
    "PF-51": True,   # Antivirus filter drivers registered
}

# -- Which fixes --apply may run ----------------------------------------------
# ALLOW_APPLY False refuses --apply outright, so no run on this copy can change
# the machine. FIXES_ENABLED turns off one fix at a time. Neither one arms
# anything: a fix still needs --apply on the command line.
ALLOW_APPLY = True
FIXES_ENABLED = {
    "AP-01": True,   # Rename the ESRI local cache folder aside (acts on PF-06)
    "AP-02": True,   # Pin Pro to the high-performance GPU (acts on PF-11)
}

# -- Run defaults -------------------------------------------------------------
# What a run uses when the matching flag is not given. A flag always wins.
# None for a host means that probe is skipped and no packet is sent.
SDE_SERVER = None       # --sde-server, such as "gisdb01"
SDE_PORT = 1433         # --sde-port
PORTAL = None           # --portal, such as "gis.example.org"
TIMEOUT_MS = 4000       # --timeout, the bound on each network probe
REPORT_DIR = None       # --report, None writes no file
HTML_FILE = None        # --html, such as r"C:\Temp\prostall.html"
OPEN_HTML = True        # open the HTML report in the browser once written;
                        # --no-open turns it off for one run

# The line printed above the title of the HTML report. "" prints none.
HTML_ORG_NAME = ""

# Where Pro is assumed to be installed when the registry does not say.
DEFAULT_PRO_EXE = r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe"

# -- Thresholds ---------------------------------------------------------------
SDE_LATENCY_WARN_MS = 250       # a LAN SQL host answers far inside this
PORTAL_LATENCY_WARN_MS = 1500   # a portal over the WAN is allowed to be slower
MIN_MEMORY_GB = 16.0            # below this, enterprise SDE editing pages
MEMORY_RESERVED_GB = 1.0        # usable memory reads this far under installed
LOW_FREE_MEMORY_GB = 2.0
# Commit charge at or over this share of the commit limit, on a fixed-size
# page file, is a Warn. A proposed prostall threshold (UNCONFIRMED): Microsoft
# documents 0.90 only as the point where a system-managed page file grows.
COMMIT_WARN_RATIO = 0.90
MIN_FREE_DISK_GB = 20.0
MIN_FREE_DISK_PCT = 10.0
CACHE_BIG_BYTES = 2 * 1024 ** 3
CACHE_BIG_FILES = 20000
CACHE_STALE_DAYS = 30
CACHE_STALE_RATIO = 0.8
CRASH_RECENT_DAYS = 45
PROTEMP_MANY = 25
INDEX_MANY_CONNECTIONS = 10

# DL-07 stats this many entries under the project folders, geodatabase
# component files included. One file geodatabase holds hundreds, so the cap is
# well above the project count. Past it the check reports Info, not Pass.
PLACEHOLDER_SCAN_LIMIT = 3000

# The event timeline reads this many days back, and at most this many events
# per query. A log that hits the cap is reported as capped, not as complete.
EVENT_WINDOW_DAYS = 14
EVENT_MAX = 200

# Where Controlled Folder Access writes its blocks (1123) and audits (1124).
CFA_LOG = "Microsoft-Windows-Windows Defender/Operational"

# One directory listing on the project share. These are this tool's
# allowances, not a published figure: Pro lists folders many times while it
# opens a project, so a single listing in the hundreds of milliseconds is
# already the slow open the editor describes.
SHARE_LIST_WARN_MS = 400
SHARE_LIST_FAIL_MS = 1500
SHARE_LIST_LIMIT = 500
SHARE_FOLDERS_TIMED = 2

# The .aprx read is bounded, because a project on a share is exactly where a
# full read is slow.
APRX_MAX_PROJECTS = 3
RECENT_LINK_CAP = 40               # newest .aprx shortcuts read
RECENT_LINK_BYTES = 64 * 1024     # a shortcut is a few hundred bytes
APRX_MAX_ENTRIES = 300
APRX_MAX_ENTRY_BYTES = 4 * 1024 ** 2
APRX_MAX_BYTES = 32 * 1024 ** 2

# Database start-up. This is this tool's allowance, not a published figure. A
# name lookup on a LAN answers in a few milliseconds; Pro looks the database
# host up again for every connection it opens at start-up.
DNS_WARN_MS = 200

# =============================================================================
# THE STATUS CONTRACT. This is the whole point of the tool.
# =============================================================================

# Five statuses, and no sixth. A check that wants to say something else is
# saying one of these badly.
STATUSES = ("Pass", "Warn", "Fail", "Info", "Skipped")

# A verdict about the machine. Only a check that measured something may carry
# one of these.
DETERMINED = ("Pass", "Warn", "Fail")

# Not a verdict. Info means "here is what I read, it decides nothing"; Skipped
# means "I did not read it at all". Neither one reaches the act-first list and
# neither one lets a fix run.
UNDETERMINED = ("Info", "Skipped")

# The canonical sentences a check body uses when it did not measure. A body
# that puts one of these in its Observed text has declared itself undetermined,
# and make_check refuses to pair that text with a verdict.
#
# This exists because of a shipped defect. Two geodatabase checks set their
# status to Fail before the branch that would have gone and measured anything,
# so on a workstation that had never contacted the database host they both
# printed FAIL, were listed under ACT ON THESE FIRST, and said
# "Not observable from the workstation" in the same breath. The verdict and the
# evidence contradicted each other on the two most serious lines of the report.
# Both checks are gone. This gate is what stops the next one.
NOT_MEASURED = (
    "not observable from this workstation",
    "not observable from the workstation",
    "was not measured",
    "not measured this run",
    "could not be read",
    "could not be parsed",
    "could not be determined",
    "returned nothing",
    "not re-verified",
)

# The symptoms the checks map onto, kept generic. An Impact line that does not
# name one of these is describing a machine, not a complaint.
SYMPTOMS = (
    ("S1", "the project opens slowly, minutes rather than seconds"),
    ("S2", "the session hangs for minutes mid-edit, sometimes to a force-close"),
    ("S3", "saved edits are silently gone after such a hang (most serious)"),
    ("S4", "a field-calculated value updates the table but the map does not redraw"),
    ("S5", "copy or paste of a feature does nothing for many seconds, and "
           "retries duplicate it"),
)

# Report format version. Bumped when the JSON shape changes, so a diff against
# an older report from a known-good workstation fails loudly instead of quietly.
# 2 added the plain-language "result" sentence to every check.
REPORT_VERSION = 2

# Get-MpPreference does not fail for a caller who may not see the exclusion
# lists. It puts this text where each list would be. Compared as a path, it
# reports every exclusion missing on a machine that may have them all.
DEFENDER_SENTINEL = re.compile(r"^\s*N/A\s*:|must be an administrator",
                               re.IGNORECASE)
# The sentinel above is English, and whether Defender localizes it is
# UNCONFIRMED. A real exclusion path starts with a drive (? is a wildcard
# drive), a UNC or extended prefix, a variable or a wildcard. Anything else in
# a non-empty ExclusionPath list is not a path and is read as unreadable too.
# Never applied to ExclusionProcess, which holds bare names like ArcGISPro.exe.
DEFENDER_PATH_SHAPE = re.compile(r"^(?:[A-Za-z?]:\\|\\\\|%|\*)")

# Defender expands variables in an exclusion as LocalSystem, not as the user.
# These five resolve under the system profile, so an exclusion written with
# one of them never covers the editor's own folder.
LOCALSYSTEM_PROFILE_VARS = {
    "USERPROFILE": r"System32\config\systemprofile",
    "APPDATA": r"System32\config\systemprofile\AppData\Roaming",
    "LOCALAPPDATA": r"System32\config\systemprofile\AppData\Local",
    "TEMP": r"TEMP",
    "TMP": r"TEMP",
}

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# An empty file geodatabase table file is a bare header. Anything larger holds
# rows, which is the difference between the husk of a crashed session and the
# unsaved scratch work that session never wrote out.
EMPTY_GDBTABLE_BYTES = 4096

HIGH_PERFORMANCE_PLAN = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
# The Best performance power-mode overlay of Windows 11. Microsoft documents
# the overlay GUIDs, but PowerGetEffectiveOverlayScheme answered all zeros on
# the machine this was written on, so the call is UNCONFIRMED end to end.
POWER_OVERLAY_BEST = "ded574b5-45a0-4f42-8737-46345c09c238"
# What the processor personality of a plan means. UNCONFIRMED against the
# Microsoft pages: the value is read through PowerReadACValueIndex and a
# high-performance plan answered 1 here.
POWER_PERSONALITY = {0: "power saver", 1: "high performance", 2: "balanced"}
BIOS_KEY = r"HKLM\HARDWARE\DESCRIPTION\System\BIOS"
# DL-04 reads each adapter through up to three sources, in order, because the
# NetAdapter provider refuses a standard user on some machines ("A device
# attached to the system is not functioning"). Every source sits in a try
# block, so a failure falls through and never ends the run.
#   1. Get-NetAdapterPowerManagement.
#   2. The root/wmi class MSPower_DeviceEnable, matched by the adapter's
#      PnPDeviceID. A standard user could read it on the one machine tested;
#      elsewhere that is UNCONFIRMED. WMI is the only source that may say
#      Enabled.
#   3. PnPCapabilities in the adapter's class key. A standard user may not
#      open one subkey (Properties), so the listing keeps what it could
#      read. The bit semantics are UNCONFIRMED: "bit 0x08 set" is taken as
#      power saving off, and a clear bit or an absent value is the driver
#      default (state Default), not proof that it is on.
# A state of Default or null leaves the check undetermined.
NIC_POWER_SCRIPT = (
    "$classKey = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\"
    "Class\\{4d36e972-e325-11ce-bfc1-08002be10318}'; "
    "$r = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | "
    "ForEach-Object { $a = $_; $state = $null; "
    "try { $state = [string](Get-NetAdapterPowerManagement -Name $a.Name "
    "-ErrorAction Stop).AllowComputerToTurnOffDevice } "
    "catch { $state = $null }; "
    "if (-not $state -and $a.PnPDeviceID) { try { "
    "$w = @(Get-CimInstance -Namespace root/wmi "
    "-ClassName MSPower_DeviceEnable -ErrorAction Stop | "
    "Where-Object { $_.InstanceName.StartsWith("
    "$a.PnPDeviceID, [StringComparison]::OrdinalIgnoreCase) }); "
    "if ($w.Count -gt 0 -and $w[0].Enable -is [bool]) { "
    "$state = if ($w[0].Enable) { 'Enabled' } else { 'Disabled' } } "
    "} catch { $state = $null } }; "
    "if (-not $state -and $a.InterfaceGuid) { try { "
    "$p = Get-ChildItem -LiteralPath $classKey "
    "-ErrorAction SilentlyContinue | "
    "ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath "
    "-ErrorAction SilentlyContinue } | Where-Object { "
    "$_.NetCfgInstanceId -eq $a.InterfaceGuid } | Select-Object -First 1; "
    "if ($p -and $p.PnPCapabilities -is [int] -and "
    "($p.PnPCapabilities -band 8)) { $state = 'Disabled' } "
    "elseif ($p) { $state = 'Default' } } catch { $state = $null } }; "
    "[pscustomobject]@{name = $a.Name; description = $a.InterfaceDescription; "
    "state = $state} }); ConvertTo-Json -Compress -InputObject $r")
# A hypervisor puts its own name in the firmware strings. The CPUID
# hypervisor bit is no use: a physical PC running Windows on top of Hyper-V
# (virtualization-based security) sets it too.
VIRTUAL_MACHINE = re.compile(
    r"\b(?:vmware|virtual|qemu|kvm|bochs|innotek|parallels|openstack|xen\b"
    r"|google compute engine|amazon ec2)", re.IGNORECASE)

# PF-45. The Windows 11 power mode slider is stored as an "overlay" GUID beside
# the plan. 961cc777 is Better Battery (Best power efficiency in Windows 11);
# a missing or all-zero value means the default, Better Performance (381b4222).
# The value names are UNCONFIRMED: Microsoft documents the GUIDs, not where
# Windows stores the choice, so they are read here and said to be undocumented.
POWER_OVERLAY_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes"
POWER_THROTTLING_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling"
OVERLAY_BETTER_BATTERY = "961cc777-2547-4f9d-8174-7d86181b8a7a"
IDLE_PRIORITY_CLASS = 0x40          # what Efficiency mode sets
BELOW_NORMAL_PRIORITY_CLASS = 0x4000

# PF-46. Pro 3.8's published floor: Windows 11, or Windows Server 2019 and
# later with Desktop Experience. 4 logical processors is this tool's reading of
# Esri's "2 cores with SMT". AVX and AVX2 are read only on builds new enough
# to know the constants; 14393 (Windows 10 1607) is UNCONFIRMED as the minimum.
PRO_OS_RELEASE = (3, 8)
MIN_CLIENT_BUILD = 22000
MIN_SERVER_BUILD = 17763
MIN_LOGICAL_CPUS = 4
MIN_PHYSICAL_CORES = 4
MIN_AVX_BUILD = 14393
MACHINE_ARM64 = 0xAA64
MACHINE_AMD64 = 0x8664
WINDOWS_NT_KEY = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

GPU_PREFERENCE_KEY = r"HKCU\Software\Microsoft\DirectX\UserGpuPreferences"
GPU_PREFERENCE_WANTED = "GpuPreference=2;"
PRO_REG_KEY = r"HKLM\SOFTWARE\ESRI\ArcGISPro"
PRO_USER_KEY = r"HKCU\Software\ESRI\ArcGISPro"

# Where Windows keeps the environment variables a newly started Pro inherits.
# Read from the registry and not from this process: the launcher that started
# prostall may have set Python variables of its own.
ENVIRONMENT_KEYS = (
    ("user", r"HKCU\Environment"),
    ("machine",
     r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
)
PYTHON_VARIABLES = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP")

# PagingFiles (REG_MULTI_SZ) lists the page files. The key and value name
# are the ones the Windows System Properties dialog writes.
MEMORY_MGMT_KEY = (r"HKLM\SYSTEM\CurrentControlSet\Control"
                   r"\Session Manager\Memory Management")

# Each installed ODBC driver is one subkey here. ODBC tracing writes every
# database call to a log file, and is switched on per user or per machine.
ODBC_DRIVERS_KEY = r"HKLM\SOFTWARE\ODBC\ODBCINST.INI"
ODBC_TRACE_KEYS = (("user", r"HKCU\Software\ODBC\ODBC.INI\ODBC"),
                   ("machine", r"HKLM\SOFTWARE\ODBC\ODBC.INI\ODBC"))
# The SQL Server drivers ArcGIS Pro 3.x supports. "SQL Server" alone is the
# driver every copy of Windows carries, and it is never counted as a second
# installed version.
ODBC_SUPPORTED = ("ODBC Driver 17 for SQL Server", "ODBC Driver 18 for SQL Server")
ODBC_BUILTIN = "SQL Server"

# Add-in folders Pro reads at every start, set per user or by an administrator.
ADDIN_FOLDER_KEYS = (
    ("user", PRO_USER_KEY + r"\Settings\Add-In Folders"),
    ("machine", PRO_REG_KEY + r"\Settings\Add-In Folders"),
)


class UnmeasuredFinding(ValueError):
    """A check tried to pair a verdict with text saying it measured nothing."""


def says_unmeasured(text):
    """True when this Observed text declares that the check did not measure."""
    low = (text or "").lower()
    for phrase in NOT_MEASURED:
        if phrase in low:
            return True
    return False


def _join(value):
    """Observed and Detail accept a list of lines or a single string."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "\n".join(["%s" % line for line in value])
    return "%s" % value


def make_check(cid, category, title, status, observed, expected="", impact="",
               fix="", autofixable=False, dataloss=False, detail="",
               measured=True, result="", paths=()):
    """Build one check record, or refuse.

    Four refusals, each one a defect somebody shipped:

    1. A status outside the five. The original enforced this with a
       ValidateSet, and it is the only reason the report can be summed at all.
    2. A verdict on a check whose own text says it did not measure.
    3. A verdict on a check that passed measured=False. The text test catches a
       body that lies by accident; this catches one that lies on purpose.
    4. AutoFixable with no fix text. The summary offers those to the operator
       by id, so a fixable flag with nothing behind it is an offer of nothing.

    paths is the folders the check measured, as the probe read them. A script
    that acts on a folder is built from this list and never from the report
    text: a path scraped from prose ends at the first " and " or ", ", which
    turns a tenant named "Department of Planning and Development" into the
    user's whole profile.
    """
    if status not in STATUSES:
        raise ValueError("status %r is not one of %s"
                         % (status, ", ".join(STATUSES)))
    if not cid or not category or not title:
        raise ValueError("a check needs an id, a category and a title")
    observed = _join(observed)
    detail = _join(detail)
    if status in DETERMINED and (not measured or says_unmeasured(observed)):
        raise UnmeasuredFinding(
            "%s carries status %s but its Observed text says it measured "
            "nothing: %r" % (cid, status, observed[:120]))
    if autofixable and not fix.strip():
        raise ValueError("%s is marked auto-fixable with no fix text" % cid)
    return {
        "id": cid,
        "category": category,
        "title": title,
        "status": status,
        "result": result,
        "dataloss": bool(dataloss),
        "observed": observed,
        "expected": expected,
        "impact": impact,
        "fix": fix,
        "autofixable": bool(autofixable),
        "measured": bool(measured),
        "detail": detail,
        "paths": [p for p in paths],
    }


def add_check(checks, **kwargs):
    """Append one record to the run. Every check body ends here."""
    rec = make_check(**kwargs)
    checks.append(rec)
    return rec


def safe_check(checks, cid, category, title, body, dataloss=False):
    """Run one check body under containment.

    A probe that throws must not end the run, and must not be recorded as Warn.
    Skipped, deliberately, not Warn: every fix gates on Warn or Fail, so a
    crashed probe recorded as Warn is indistinguishable from a real defect and
    lets the fix fire on a determination that was never made. An apply must
    never act on a check whose body threw.

    Records the body already appended are kept. They were measured; the
    exception says only that the body did not finish.
    """
    before = len(checks)
    try:
        body(checks)
    except Exception as exc:   # any probe failure, including a refused verdict
        add_check(checks, cid=cid, category=category, title=title,
                  status="Skipped", dataloss=dataloss, measured=False,
                  result="Not checked: the check stopped with an error.",
                  observed="Probe failed and was not measured this run: "
                           "%s: %s" % (type(exc).__name__, exc),
                  expected="The check completes and records a value.",
                  impact="This possible cause is neither confirmed nor ruled "
                         "out, and no automatic fix will act on it.",
                  fix="Run prostall again. If the same error appears, check "
                      "this item by hand and report the error as a bug in "
                      "prostall.")
        return
    if len(checks) == before:
        # A body that emitted nothing is a bug in the body, not a healthy
        # machine. Saying nothing reads as saying Pass, which is the failure
        # this whole tool exists to prevent.
        add_check(checks, cid=cid, category=category, title=title,
                  status="Skipped", dataloss=dataloss, measured=False,
                  result="Not checked: the check finished without a result.",
                  observed="The check produced no record, so nothing about it "
                           "was measured.",
                  expected="At least one record.",
                  impact="This possible cause is neither confirmed nor ruled "
                         "out.",
                  fix="Check this item by hand, and report the empty result "
                      "as a bug in prostall.")


# =============================================================================
# ROLL-UPS. Pure functions over the finished check list.
# =============================================================================

def act_first(checks):
    """The findings that bear on lost edits, in the order they were recorded.

    Membership is a property of the record: flagged as bearing on data loss,
    and carrying a verdict of Warn or Fail. The original kept an explicit id
    list here so two named checks stayed listed "even if a future branch
    demotes them" - which is a roll-up promoting a finding the check itself had
    withdrawn. A check owns its own status. If it is Info, it belongs nowhere
    near the top of the report.
    """
    return [c for c in checks
            if c["dataloss"] and c["status"] in ("Fail", "Warn")]


def fixable(checks):
    """Findings a fix exists for, and that are actually in a failing state."""
    return [c for c in checks
            if c["autofixable"] and c["status"] in ("Fail", "Warn")]


def counts(checks):
    """Status tally, in the fixed order the summary prints."""
    return [(status, len([c for c in checks if c["status"] == status]))
            for status in ("Fail", "Warn", "Pass", "Info", "Skipped")]


def by_id(checks, cid):
    """The first record with this id, or None."""
    for c in checks:
        if c["id"] == cid:
            return c
    return None


# These two checks can answer Pass on a machine that read nothing else, so a
# Pass from either one proves nothing about the workstation.
ALWAYS_ANSWERING = ("DL-00", "DL-12")


def exit_code(checks):
    """0 clean, 1 performance findings only, 2 a finding bearing on lost edits,
    3 no finding and nothing was measured either.

    3 exists because a wrapper reading the code cannot see the stderr note. A
    run that could read nothing (PowerShell blocked, a host that is not
    Windows) has no finding, and 0 would tell the wrapper the machine is fine.
    """
    if act_first(checks):
        return 2
    if [c for c in checks if c["status"] in ("Fail", "Warn")]:
        return 1
    if not [c for c in checks if c["status"] == "Pass"
            and c["id"] not in ALWAYS_ANSWERING]:
        return 3
    return 0


# =============================================================================
# PURE PATH AND PARSE HELPERS
# =============================================================================

def format_bytes(size):
    """Human-readable size. Deterministic, so two reports diff cleanly."""
    size = float(size)
    for unit, scale in (("GB", 1024.0 ** 3), ("MB", 1024.0 ** 2),
                        ("KB", 1024.0)):
        if size >= scale:
            return "%.2f %s" % (size / scale, unit)
    return "%d B" % int(size)


def is_network_path(path, network_drives=()):
    """True for a UNC path or a path on a mapped network drive.

    ntpath, not os.path, on purpose. os.path is whichever module the host
    happens to be running, so on Linux os.path.splitdrive(r"C:\\GIS")
    returns no drive at all and a Windows path is silently misclassified. The
    question here is about the path, not about the host reading it.
    """
    if not path or not path.strip():
        return False
    path = path.replace("/", "\\")
    if path.startswith("\\\\"):
        return True
    drive = ntpath.splitdrive(path)[0]
    if drive and drive.rstrip("\\").upper() in [d.upper() for d in network_drives]:
        return True
    return False


# A Known Folder Move root is named "OneDrive - <Tenant>". Match the segment as
# well as the environment variable: OneDrive is commonly unset in an elevated
# shell even though the interactive user's Documents are redirected.
_ONEDRIVE_SEGMENT = re.compile(r"[\\/]onedrive( -|[\\/])", re.IGNORECASE)


def is_onedrive_path(path, onedrive_roots=()):
    """True when this path sits inside a OneDrive-synced tree."""
    if not path or not path.strip():
        return False
    norm = path.replace("/", "\\")
    low = norm.lower()
    for root in onedrive_roots:
        if root and low.startswith(root.replace("/", "\\").lower()):
            return True
    return bool(_ONEDRIVE_SEGMENT.search("\\" + norm))


def path_class(path, onedrive_roots=(), network_drives=()):
    """NETWORK, ONEDRIVE or LOCAL.

    Network wins over OneDrive: a redirected folder on a share pays SMB latency
    whether or not it also syncs, and the fix for the share is the one that
    matters first.
    """
    if is_network_path(path, network_drives):
        return "NETWORK"
    if is_onedrive_path(path, onedrive_roots):
        return "ONEDRIVE"
    return "LOCAL"


def path_root(path):
    """The drive or share root of a Windows path, or an empty string."""
    if not path:
        return ""
    return ntpath.splitdrive(path.replace("/", "\\"))[0]


def expand_vars(env, text):
    """Expand %NAME% against the environment this run is reading.

    Not the standard expander. os.path is whichever module the host happens to
    be running, so on Linux it expands $NAME and leaves %NAME% untouched, and a
    Windows shell folder value would come back unexpanded - the check reading
    it would then report a path that does not exist and call the folder absent.
    Expanding from the Env also means the stand-in machine in the self-test
    answers, instead of the real process environment leaking into a test.
    """
    def replace(match):
        return env.getenv(match.group(1)) or match.group(0)
    return re.sub(r"%([A-Za-z_][A-Za-z0-9_]*)%", replace, text or "")


def parse_user_config(text):
    """Read the setting name/value pairs out of a Pro user.config.

    Read-only, always. Hand-editing user.config is unsupported by Esri and is
    overwritten whenever Pro next saves its settings, so this tool reports what
    it finds and never writes it back. First value wins: the names are unique
    within a section, and a later duplicate is a merge artefact.

    Returns None when there is no text or it is not XML, and {} when the XML
    holds no settings. The two differ: None is a file nobody could read, and
    {} is a file that was read and names nothing.

    ElementTree's default parser does not resolve external entities and does
    not expand custom ones - it raises on an undefined entity instead - so a
    user.config cannot make this read a file off a share. Malformed XML is a
    missing answer, not a traceback: the check that called this then says the
    settings could not be parsed and stays undetermined.
    """
    from xml.etree import ElementTree   # imported here so a run with no
                                        # user.config never pays for it

    if not text or not text.strip():
        return None
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return None
    out = {}
    for node in root.iter("setting"):
        name = node.get("name")
        if not name or name in out:
            continue
        value = node.find("value")
        out[name] = "" if value is None or value.text is None else value.text
    return out


def parse_recent_projects(text):
    """The project paths in Pro's own RecentProjects setting, newest first.

    Pro stores the list in user.config as an array of "path|" strings. Anything
    after the bar is ignored and anything that is not an .aprx path is dropped.
    Malformed XML is an empty list, as in parse_user_config.
    """
    from xml.etree import ElementTree

    if not text or not text.strip():
        return []
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return []
    out = []
    for node in root.iter("setting"):
        if node.get("name") != "RecentProjects":
            continue
        for item in node.iter():
            if item.tag.rsplit("}", 1)[-1] != "string":
                continue
            path = (item.text or "").split("|")[0].strip()
            if path.lower().endswith(".aprx"):
                out.append(path)
        break
    return out


# The 20 bytes every shell link starts with: HeaderSize 0x4C, then the
# LinkCLSID {00021401-0000-0000-C000-000000000046}.
LNK_MAGIC = (b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00"
             b"\xc0\x00\x00\x00\x00\x00\x00\x46")


def _lnk_text(buf, offset, wide):
    """A NUL-terminated string at offset, or None when the offset is 0."""
    if offset == 0:
        return None
    if offset < 0 or offset >= len(buf):
        raise ValueError("string offset outside the structure")
    if not wide:
        # shortcut: ANSI is read as cp1252. The Unicode copy is used whenever
        # the link has one, which is every link Windows 10 and 11 write.
        return buf[offset:buf.index(b"\0", offset)].decode("cp1252", "replace")
    end = offset
    while buf[end:end + 2] != b"\0\0":
        if end >= len(buf):
            raise ValueError("unterminated string")
        end += 2
    return buf[offset:end].decode("utf-16-le", "replace")


def _lnk_link_info_path(info):
    """The path inside a LinkInfo block, or None. MS-SHLLINK 2.3."""
    header_size, flags = struct.unpack_from("<II", info, 4)
    local_off, network_off, suffix_off = struct.unpack_from("<III", info, 16)
    local_wide = suffix_wide = 0
    if header_size >= 0x24:
        local_wide, suffix_wide = struct.unpack_from("<II", info, 28)
    suffix = (_lnk_text(info, suffix_wide, True) if suffix_wide
              else _lnk_text(info, suffix_off, False)) or ""
    if flags & 1:
        base = (_lnk_text(info, local_wide, True) if local_wide
                else _lnk_text(info, local_off, False))
    elif flags & 2 and network_off:
        net = info[network_off:]
        name_off = struct.unpack_from("<I", net, 8)[0]
        name_wide = (struct.unpack_from("<I", net, 20)[0]
                     if name_off > 0x14 else 0)
        base = (_lnk_text(net, name_wide, True) if name_wide
                else _lnk_text(net, name_off, False))
    else:
        return None
    if not base:
        return None
    return ntpath.join(base, suffix) if suffix else base


def parse_lnk_target(data, lnk_folder=""):
    """The path a Windows shortcut points at, or None.

    Pure and tolerant: a truncated, garbled or foreign file is None, never an
    exception. Reads the LinkInfo local base path (Unicode copy first), then
    the network share name, then the relative path, which is resolved against
    the folder the shortcut sits in. The shell item list is not decoded.
    """
    if not data or len(data) < 76 or data[:20] != LNK_MAGIC:
        return None
    try:
        flags = struct.unpack_from("<I", data, 20)[0]
        pos = 76
        if flags & 0x1:
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        target = None
        if flags & 0x2:
            size = struct.unpack_from("<I", data, pos)[0]
            target = _lnk_link_info_path(data[pos:pos + size])
            pos += size
        wide = bool(flags & 0x80)
        for bit in (0x4, 0x8):          # name, then relative path
            if not flags & bit:
                continue
            count = struct.unpack_from("<H", data, pos)[0]
            width = 2 if wide else 1
            raw = data[pos + 2:pos + 2 + count * width]
            if len(raw) < count * width:
                raise ValueError("string runs past the end of the file")
            pos += 2 + count * width
            if bit == 0x8 and target is None and raw:
                relative = raw.decode("utf-16-le" if wide else "cp1252",
                                      "replace")
                target = ntpath.normpath(ntpath.join(lnk_folder, relative))
    except (struct.error, ValueError, IndexError):
        return None
    if not target or not ntpath.isabs(target):
        return None
    return target


def cfg(settings, name):
    """One setting, or None. Kept separate so <absent> prints in one place."""
    if settings and name in settings:
        return settings[name]
    return None


def cfg_line(settings, name):
    """A printable 'name = value' line, marking a genuinely absent value."""
    value = cfg(settings, name)
    return "%s = %s" % (name, "<absent>" if value is None else value)


def cache_triggers(total_bytes, files, cache_files, stale_files):
    """Size and staleness are separate triggers. Returns (big, stale, ratio).

    files counts every file and gates the size trigger. cache_files counts the
    *.cache files alone, and stale_files is how many of those are old, so the
    stale ratio has the same population on both sides.

    The original tested staleness with an absolute count, which was dead code
    on a folder Pro keeps well under fifty files: fourteen files, of which all
    fourteen were orphaned caches two years old, reported Pass - exactly the
    state the check's own Expected text calls the failure. It is proportional
    now. An age backstop on the single oldest file was removed: any folder
    older than three months holds one old file, so it fired on nearly every
    machine and printed "mostly old files (0%)".
    """
    big = (total_bytes >= CACHE_BIG_BYTES or files >= CACHE_BIG_FILES)
    ratio = (float(stale_files) / float(cache_files)) if cache_files else 0.0
    stale = stale_files > 0 and ratio >= CACHE_STALE_RATIO
    return big, stale, ratio


# =============================================================================
# THE DECISIONS. One function per check, all pure. Each returns the keyword
# arguments for make_check, so a test can read the verdict without a machine.
# =============================================================================

def decide_session(me, profile, current_has_data, others, unreadable,
                   elevated):
    """DL-00. Is this diagnostic reading the profile that actually edits?

    Pro leaves a roaming ESRI folder per profile. If a profile other than the
    one running this carries that folder, and the running one does not, every
    per-user check below read the wrong hive, and its "absent" results mean
    nothing. That is more dangerous than a plain failure, because absent reads
    as healthy.

    profile is the running profile's folder name, which is not the user name:
    jsmith.CORP and jsmith.000 are common. current_has_data is None when that
    folder could not be identified or read. others are the other profiles that
    carry the folder; unreadable are the ones this account could not look
    inside. Two profiles with Pro data, or any profile that could not be read,
    is Info: the tool cannot tell which one the editor uses.
    """
    title = "Account being checked"
    lines = ["Running as: %s  (elevated: %s)" % (me, elevated),
             "Profile folder: %s" % (profile or "<unknown>")]
    for name in others:
        lines.append("Other profile carrying ArcGIS Pro user data: %s" % name)
    for name in unreadable:
        lines.append("Profile that could not be read from this account: %s"
                     % name)
    if current_has_data is None:
        return dict(
            cid="DL-00", category="Session", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not tell which account prostall is running as, so "
                   "whether the per-user results describe the editor was not "
                   "determined.",
            observed=lines,
            expected="The running profile's folder is found and readable.",
            impact="Treat the per-user results in this report as unchecked, "
                   "and no per-user fix will run.",
            fix="Run prostall again from the editor's own logged-on session.")
    if others and not current_has_data:
        lines.append("Every per-user check in this report read the current "
                     "profile, not that one.")
        return dict(
            cid="DL-00", category="Session", dataloss=True, status="Fail",
            title=title,
            result="Wrong account. prostall ran as %s, but ArcGIS Pro is "
                   "used from %s. The per-user results in this report "
                   "describe the wrong account." % (me, ", ".join(others)),
            observed=lines,
            expected="The tool runs in the editor's own logged-on session, so "
                     "the ESRI folders, user.config, project paths, OneDrive "
                     "state and local caches it reads are the editor's.",
            impact="Settings that look missing in this report may only be "
                   "missing from this account. Treat every per-user result "
                   "as unchecked.",
            fix="Sign in as the owner of %s and run prostall again, without "
                "\"Run as administrator\". The machine-wide results in this "
                "report are still valid." % ", ".join(others))
    if others or unreadable:
        return dict(
            cid="DL-00", category="Session", dataloss=True, status="Info",
            title=title,
            result="Not determined. %s" % (
                "More than one profile on this computer has ArcGIS Pro data, "
                "so prostall cannot tell which one the editor uses."
                if others else
                "Some profiles on this computer could not be read from this "
                "account, so another one may hold the ArcGIS Pro data."),
            observed=lines,
            expected="Only the running profile carries ArcGIS Pro user data, "
                     "and every other profile could be read.",
            impact="The per-user results describe this profile. If the editor "
                   "uses another one, they say nothing about the editor, and "
                   "no per-user fix will run.",
            fix="Run prostall in the editor's own logged-on session, without "
                "\"Run as administrator\".")
    return dict(
        cid="DL-00", category="Session", dataloss=True, status="Pass",
        title=title,
        result="prostall ran as %s, and no other account on this computer "
               "has ArcGIS Pro data." % me,
        observed=lines,
        expected="No other profile on this machine carries ArcGIS Pro user data.")


def decide_backup(config_path, settings, home_class):
    """DL-03. The project backup interval, and what it does not protect.

    Editors read "Create backups of project" as an autosave for their edits; it
    backs up the project file and nothing else, so a stranded version state is
    stranded regardless of this setting. On a network or synced home folder a
    short interval is also a recurring multi-second stall, which is the pause
    the editor calls "the refresh".
    """
    title = "Project backup setting"
    if not config_path:
        return dict(
            cid="DL-03", category="ArcGISPro", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: Pro's settings file (user.config) was "
                   "not found for this account.",
            observed="No user.config was located for this profile, so the "
                     "backup settings could not be read.",
            expected="A readable user.config for the installed Pro release.",
            fix="In Pro, open Project > Options > General and look at "
                "\"Create backups of project\".")
    if settings is None:
        return dict(
            cid="DL-03", category="ArcGISPro", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: Pro's settings file (user.config) could "
                   "not be read or parsed.",
            observed="user.config at %s could not be read or parsed, so the "
                     "backup settings were not measured this run."
                     % config_path,
            expected="A readable user.config for the installed Pro release.",
            fix="In Pro, open Project > Options > General and look at "
                "\"Create backups of project\".")
    enabled = cfg(settings, "CreateProjectBackups")
    interval = cfg(settings, "CreateProjectBackupsIntervalMinutes")
    limit = cfg(settings, "SaveProProjectLimit")
    try:
        minutes = int(str(interval).strip())
    except (TypeError, ValueError):
        minutes = 0
    status = "Info"
    # A short interval plus a remote home folder is the combination that
    # stalls. Either one alone is a setting, not a finding.
    if (str(enabled) == "True" and 0 < minutes <= 5
            and home_class in ("NETWORK", "ONEDRIVE")):
        status = "Warn"
    if status == "Warn":
        result = ("Pro backs up the project every %d minutes to a folder "
                  "on a network drive or in OneDrive, which causes a short "
                  "freeze each time." % minutes)
        fix = ("In Pro, open Project > Options > General > \"Create "
               "backups of project\". Set the interval to 15 minutes or "
               "more, or turn backups off while the project is on a network "
               "or OneDrive folder. Tell the editor this setting does not "
               "save their edits.")
    elif str(enabled) == "True":
        result = "Project backups are on, every %s minutes." % interval
        fix = ""
    elif enabled is None:
        result = ("The backup setting is not written in user.config, so Pro "
                  "is using its default.")
        fix = ""
    else:
        result = "Project backups are off."
        fix = ""
    return dict(
        cid="DL-03", category="ArcGISPro", dataloss=True, status=status,
        title=title, result=result,
        observed=[cfg_line(settings, "CreateProjectBackups"),
                  cfg_line(settings, "CreateProjectBackupsIntervalMinutes"),
                  cfg_line(settings, "SaveProProjectLimit"),
                  "recent project storage: %s" % home_class,
                  "user.config: %s" % config_path],
        expected="Understood as a project-file backup only. On a network or "
                 "synced home folder an interval of five minutes or less is a "
                 "recurring multi-second stall.",
        impact="This backup copies the project file only. It does not protect "
               "the edits themselves, so it will not bring back lost edits.",
        fix=fix,
        detail="Read-only parse. Hand-editing user.config is unsupported and "
               "is overwritten the next time Pro saves settings.")


def decide_storage(entries, info=None):
    """DL-05. Where the recently opened projects actually live.

    entries: (path, when, class) newest first.
    info: what recent_projects read, or None when every entry is a recent
    project. "scanned" lists the folders walked, "listed" counts the entries
    that came from Pro's own list or the Windows shortcuts, "sources" names
    where they came from and "online_only" lists the cloud-only files that
    were not opened.

    One title per check, and the outcome in the result. A title that stated
    the problem made a healthy machine print "[PASS] Active projects live on
    network storage", which reads as the failure.

    A folder walk is not a recent list. When the walk found every project and
    nothing else did, the result says what was scanned and is not a verdict:
    a project opened from a share never sits in the default folder.
    """
    info = info or {}
    scanned = info.get("scanned") or []
    listed = info.get("listed", len(entries))
    online_only = set(ntpath.normcase(p) for p in info.get("online_only") or [])
    missing = info.get("missing") or []
    gone = ["Not checked, file not found or drive not connected: %s" % p
            for p in missing]
    title = "Where projects are stored"
    if not entries:
        if missing:
            return dict(
                cid="DL-05", category="Storage", dataloss=True,
                status="Info", measured=False, title=title,
                result="Could not check: the %d recent project(s) named "
                       "could not be found, and nothing else was found."
                       % len(missing),
                observed=gone,
                expected="Projects used for active editing on a local disk.",
                fix="Ask the editor to open their project, then look at "
                    "Project > Options > General > Current Settings > Home "
                    "Folder.")
        return dict(
            cid="DL-05", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: no recently opened project was found.",
            observed="No recently opened project was found, so where the "
                     "editor works could not be determined.",
            expected="Projects used for active editing on a local disk.",
            fix="Ask the editor to open their project, then look at Project "
                "> Options > General > Current Settings > Home Folder.")
    lines = []
    if info.get("sources"):
        lines.append("Read from: %s." % ", ".join(info["sources"]))
    remote = []
    for path, when, cls in entries:
        note = ("  [online-only, not opened]"
                if ntpath.normcase(path) in online_only else "")
        lines.append("%-8s %s  %s%s" % (cls, when, path, note))
        if cls in ("NETWORK", "ONEDRIVE"):
            remote.append(path)
    lines.extend(gone)
    if remote:
        noun = ("recent project(s)" if listed
                else "project(s) found under %s" % ", ".join(scanned))
        return dict(
            cid="DL-05", category="Storage", dataloss=True, status="Fail",
            title=title,
            result="%d of %d %s are stored on a network drive "
                   "or in OneDrive, not on this computer."
                   % (len(remote), len(entries), noun),
            observed=lines,
            expected="Projects used for active editing on a local disk. File "
                     "geodatabases and project files are chatty - many small "
                     "metadata round trips per operation - and every one pays "
                     "the latency of the share.",
            impact="Pro reads and writes many small files while you work. Over "
                   "a network or a sync folder this makes projects slow to "
                   "open, causes freezes, and a save that times out can lose "
                   "edits.",
            fix="Copy the project folder, and any file geodatabase it uses, "
                "to a folder on this computer (for example C:\\GIS\\Projects) "
                "and edit it there. Keep only enterprise geodatabase layers "
                "on the server. prostall will not move projects for you.",
            detail="remote=%d of %d recent project(s)" % (len(remote),
                                                          len(entries)))
    if not listed:
        folders = ", ".join(scanned)
        named = ("Pro's recent-project list and the Windows shortcuts named "
                 "only projects that could not be found"
                 if missing else
                 "Neither Pro's recent-project list nor the Windows "
                 "shortcuts named a project")
        lines.insert(0, "%s, so only %s was scanned. A project opened from "
                        "anywhere else was not measured." % (named, folders))
        return dict(
            cid="DL-05", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check the recent projects: only %s was "
                   "scanned, and the %d project(s) found there are on this "
                   "computer." % (folders, len(entries)),
            observed=lines,
            expected="Projects used for active editing on a local disk.",
            fix="Ask the editor to open their project, then look at Project "
                "> Options > General > Current Settings > Home Folder.")
    return dict(
        cid="DL-05", category="Storage", dataloss=True, status="Pass",
        title=title,
        result=("Every recent project that could be checked is stored on "
                "this computer. %d listed project(s) could not be found "
                "and were not checked." % len(missing) if missing
                else "Every recent project is stored on this computer.")
               + (" Also scanned: %s." % ", ".join(scanned) if scanned
                  else ""),
        observed=lines,
        expected="Projects used for active editing on a local disk.")


def decide_kfm(documents, onedrive_root, account_lines):
    """DL-06. Are the user's documents redirected into OneDrive?

    The verdict is the Documents path, which is measured directly. The
    redirection bitmask is printed as supporting evidence and is not decoded:
    the value most guides name does not exist on current OneDrive builds, and
    rendered as absent on a box whose Desktop, Documents and Pictures were all
    redirected, so the line contradicted the finding. Every account subkey is
    enumerated, because a second tenant lands on its own key.
    """
    title = "Documents folder synced by OneDrive"
    lines = ["Documents (Personal) = %s" % (documents or "<unreadable>"),
             "OneDrive root        = %s" % (onedrive_root or "<unset>")]
    lines.extend(account_lines or
                 ["KFM: no OneDrive account subkey for this profile."])
    if not documents:
        return dict(
            cid="DL-06", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: the location of the Documents folder "
                   "could not be read.",
            observed=lines + ["The Documents shell folder could not be read, "
                              "so redirection was not determined."],
            expected="GIS projects outside every OneDrive-synced tree.",
            fix="Right-click the Documents folder, choose Properties, and "
                "look at the Location tab. If it points into OneDrive, "
                "projects saved there are synced.")
    redirected = is_onedrive_path(
        documents, [onedrive_root] if onedrive_root else [])
    if not redirected:
        return dict(
            cid="DL-06", category="Storage", dataloss=True, status="Pass",
            title=title,
            result="The Documents folder is a normal local folder, not "
                   "synced by OneDrive.",
            observed=lines,
            expected="GIS projects and geodatabases outside every "
                     "OneDrive-synced tree.")
    return dict(
        cid="DL-06", category="Storage", dataloss=True, status="Fail",
        title=title,
        result="The Documents folder has been moved into OneDrive, so "
               "anything saved under Documents, including Pro's default "
               "project folder, is synced to the cloud.",
        observed=lines,
        expected="GIS projects and geodatabases outside every OneDrive-synced "
                 "tree. Esri does not support ArcGIS Pro against cloud-sync "
                 "storage.",
        impact="Esri does not support ArcGIS Pro on cloud-synced folders. "
               "OneDrive can lock or half-sync a geodatabase file while Pro "
               "is writing it, which causes freezes and lost edits.",
        fix="Keep projects in a local folder outside OneDrive, such as "
            "C:\\GIS\\Projects. If your organisation manages OneDrive "
            "centrally, ask IT to exclude that folder. prostall will not "
            "change this setting.")


def decide_placeholders(roots, inspected, placeholders, truncated=False):
    """DL-07. Dehydrated Files-On-Demand items under the project tree.

    A geodatabase whose component files are split between cloud-only
    placeholders and local copies stalls on every recall, and OneDrive can hold
    a lock on one of them while Pro writes another.

    truncated: the scan hit its entry cap, so entries were left unchecked. A
    clean result on a partial scan is not a Pass; a placeholder that was
    found still warns, because it is real.
    """
    title = "Online-only OneDrive files in project folders"
    if not roots:
        return dict(
            cid="DL-07", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: no project folder was found to look in.",
            observed="No project folder was found to inspect, so placeholder "
                     "state was not measured this run.",
            expected="Any project folder fully local, with no Files-On-Demand "
                     "placeholders.",
            fix="If projects are kept somewhere else, look in that folder for "
                "files with a cloud icon (\"available when online\").")
    if placeholders:
        return dict(
            cid="DL-07", category="Storage", dataloss=True, status="Warn",
            title=title,
            result="%d file(s) in the project folders are online-only: "
                   "OneDrive has to download them before Pro can read them."
                   % len(placeholders),
            observed=(["%d placeholder item(s) in %d inspected "
                       "entries:" % (len(placeholders), inspected)]
                      + list(placeholders[:15])
                      + (["The scan stopped at its %d-entry limit, so more "
                          "may exist." % inspected] if truncated else [])),
            expected="No dehydrated item anywhere Pro reads a project or a "
                     "geodatabase.",
            impact="Pro freezes while each file downloads, and OneDrive can "
                   "lock a file while Pro is writing to it.",
            fix="Move the projects out of OneDrive (see DL-05 and DL-06). "
                "Until then, right-click the project folder and choose "
                "\"Always keep on this device\".",
            paths=list(roots))
    if truncated:
        return dict(
            cid="DL-07", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not finish checking: the project folders hold more "
                   "files than this scan covers, and none of the %d it "
                   "inspected was online-only." % inspected,
            observed="The scan stopped at its %d-entry limit under %s, so the "
                     "remaining files were not measured this run."
                     % (inspected, "; ".join(roots)),
            expected="Any project folder fully local, with no Files-On-Demand "
                     "placeholders.",
            fix="In File Explorer, look in the project folders for files with "
                "a cloud icon (\"available when online\").",
            paths=list(roots))
    return dict(
        cid="DL-07", category="Storage", dataloss=True, status="Pass",
        title=title,
        result="No online-only files in the project folders.",
        observed="%d entries inspected under %s; no dehydrated item found."
                 % (inspected, "; ".join(roots)),
        expected="No dehydrated items.", paths=list(roots))


def decide_offline_files(policy_value):
    """DL-08. The Offline Files (CSC) client-side cache.

    Deliberately not the CSC service start value. That minifilter is
    boot-started on stock Windows whether or not the cache is enabled, so
    reading it as a stand-in reported the cache ENABLED and raised a warning on
    a machine whose cache was off - and it only ever ran on the one path where
    nobody could cross-check it, on a check that bears on data loss. Only the
    policy value states intent, so an unset policy is reported as unknown.
    """
    title = "Windows Offline Files"
    if policy_value is None:
        return dict(
            cid="DL-08", category="Network", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: no Offline Files policy is set, so "
                   "whether it is on is unknown.",
            observed="No Offline Files policy value is set, so the cache state "
                     "could not be determined. The CSC service start value is "
                     "not used as a stand-in: it is boot-started on stock "
                     "Windows regardless of the cache, and inferring from it "
                     "produced a false warning.",
            expected="Offline Files disabled where geodatabases are accessed.",
            fix="Open Control Panel > Sync Center > Manage offline files and "
                "see whether Offline Files is enabled.")
    enabled = bool(policy_value)
    if not enabled:
        return dict(
            cid="DL-08", category="Network", dataloss=True, status="Pass",
            title=title,
            result="Offline Files is turned off.",
            observed="The Offline Files cache is disabled by policy (value "
                     "%s)." % policy_value,
            expected="Disabled.")
    return dict(
        cid="DL-08", category="Network", dataloss=True, status="Warn",
        title=title,
        result="Offline Files is turned on. Windows may keep its own copies "
               "of files from network drives.",
        observed="The Offline Files cache is ENABLED by policy (value %s)."
                 % policy_value,
        expected="Disabled. A cached copy of a geodatabase component file can "
                 "be served to Pro while the share holds a newer one.",
        impact="Pro can be handed an old copy of a geodatabase file, or have "
               "its writes held back. Both look exactly like lost edits.",
        fix="Ask IT to turn off Offline Files for the GIS network shares "
            "(Control Panel > Sync Center > Manage offline files). It is a "
            "machine-wide setting that other work may rely on, so prostall "
            "does not change it.")


def decide_crash(dumps, recent, wer_lines, wer_configured, total=None):
    """DL-09. Crash artefacts, and the honest reading of finding none.

    No dump is not health. Ending a hang with Task Manager writes no minidump
    at all, and per-process dump collection is off by default, so absence of a
    dump is absence of evidence. Reporting Pass here would be the same green
    light on a value that was never going to exist that this tool exists to
    stop, so the empty branch reports what collection is configured instead.

    dumps is the list shown, and total the count found, which may be larger:
    recent is counted over every dump, so a count taken from the shown list
    let "recent" exceed the total.
    """
    title = "ArcGIS Pro crash files"
    if total is None:
        total = len(dumps)
    if dumps:
        return dict(
            cid="DL-09", category="ArcGISPro", dataloss=True,
            status="Warn" if recent else "Info",
            title=title,
            result="Found %d crash file(s) from ArcGIS Pro, %d from the last "
                   "%d days." % (total, recent, CRASH_RECENT_DAYS),
            observed=(list(dumps) if total <= len(dumps) else
                      list(dumps) + ["%d more not listed (the newest %d are "
                                     "shown)" % (total - len(dumps),
                                                 len(dumps))]),
            expected="No recent ArcGIS Pro dump. A dump timestamped inside an "
                     "editing window is the moment the session died.",
            impact="Each crash file marks the moment Pro crashed. Compare the "
                   "times with when the editor lost work.",
            fix="Keep these files for the Esri support case; their names "
                "identify the exact Pro build. Pro never deletes them, so "
                "remove them only after the case is closed.")
    return dict(
        cid="DL-09", category="ArcGISPro", dataloss=True, status="Info",
        title=title,
        result="No crash files found. This does not rule out a crash: "
               "closing a frozen Pro from Task Manager leaves no crash file.",
        observed=wer_lines,
        expected="Dump collection configured for ArcGISPro.exe before the next "
                 "hang, so there is an artefact to timestamp.",
        impact="Without a crash file there is no record of when Pro died.",
        fix=("Crash file collection is already set up; keep it."
             if wer_configured else
             "No dump collection is configured, so the next crash will leave "
             "no record. Ask IT to turn on Windows Error Reporting crash dumps "
             "(the LocalDumps registry key) for ArcGISPro.exe. It is a "
             "machine-wide setting, so prostall does not change it."))


def tcp_failure_kind(error):
    """Name why a TCP connect failed, from the error text of Env.tcp.

    "refused", "timeout", "unreachable", "dns" or "other". A refusal returns
    in a few milliseconds and points at the port or a firewall. A timeout
    points at the path to the host. They go to different teams, so the report
    must not word one as the other.
    """
    text = (error or "").lower()
    for kind, words in (("refused", ("10061", "refused", "errno 111")),
                        ("timeout", ("10060", "timed out", "no answer")),
                        ("unreachable", ("10051", "10065", "unreachable")),
                        ("dns", ("11001", "getaddrinfo", "did not resolve",
                                 "name or service"))):
        if [w for w in words if w in text]:
            return kind
    return "other"


def decide_tcp(cid, category, title, host, port, probe, warn_ms, impact, fix,
               dataloss=False, flag="--sde-server"):
    """DL-10 and PF-19. One bounded TCP connect, reported honestly.

    probe: None when no host was given, else (open, elapsed_ms, error). open
    is None when the host name did not resolve.

    Connect only. No credential is read, sent or stored, and nothing is written
    to the socket after the handshake.
    """
    if not host:
        return dict(
            cid=cid, category=category, dataloss=dataloss, status="Skipped",
            measured=False, title=title,
            result="Not checked: no server name was given.",
            observed="No host was given, so nothing was measured this run. "
                     "Network probes are opt-in.",
            expected="A reachable host.",
            fix="To test it, run prostall again with %s <server name>."
                % flag)
    opened, elapsed, error = probe
    kind = tcp_failure_kind(error)
    if opened is None or (opened is False and kind == "dns"):
        return dict(
            cid=cid, category=category, dataloss=dataloss, status="Info",
            measured=False, title=title,
            result="Could not check: the name %s was not found on the network."
                   % host,
            observed="%s:%d did not resolve (%s), so the server was not "
                     "measured this run." % (host, port, error),
            expected="A host name that resolves.",
            fix="Check the spelling of the server name and that the VPN is "
                "connected, then run prostall again.")
    observed = "%s:%d open=%s elapsed=%d ms%s" % (
        host, port, opened, elapsed, (" (%s)" % error) if error else "")
    if not opened:
        status = "Fail"
        if kind == "refused":
            result = ("%s refused the connection on port %d after %d ms. The "
                      "host was reached, but nothing accepts connections on "
                      "that port, or a firewall rejected it."
                      % (host, port, elapsed))
        elif kind == "unreachable":
            result = ("%s could not be reached on port %d: the network has "
                      "no route to it (%d ms)." % (host, port, elapsed))
        elif kind == "timeout":
            result = ("%s did not answer on port %d within %d ms."
                      % (host, port, elapsed))
        else:
            result = ("%s did not accept a connection on port %d after %d ms."
                      % (host, port, elapsed))
    elif elapsed > warn_ms:
        status = "Warn"
        result = ("%s answered, but slowly: %d ms (should be under %d ms)."
                  % (host, elapsed, warn_ms))
    else:
        status = "Pass"
        result = "%s answered in %d ms." % (host, elapsed)
        impact = fix = ""
    return dict(
        cid=cid, category=category, dataloss=dataloss, status=status,
        title=title, result=result, observed=observed,
        expected="A TCP connect well inside %d ms. Connect only: no "
                 "credential is used." % warn_ms,
        impact=impact, fix=fix)


def decide_sde_files(paths, index_copies):
    """DL-11. Connection files on this box. Paths only, contents never opened.

    A .sde file can embed a saved credential, so this tool records where they
    are and never opens, reads, prints or copies one.

    The extension is re-checked after the scan. A Windows filename filter also
    matches the short 8.3 alias, so a glob for the .sde extension returns
    .sdeold and .sdebak strays too, which inflated both this inventory and the
    index count that gates on it.
    """
    title = "Database connection files (.sde)"
    if not paths:
        return dict(
            cid="DL-11", category="Geodatabase", dataloss=True, status="Info",
            title=title,
            result="No database connection files were found.",
            observed="No connection file under the ESRI favorites or index "
                     "folders.",
            expected="A small, curated set of connection files.")
    lines = []
    risky = []
    for path, cls in paths:
        lines.append("%s%s" % (path, "" if cls == "LOCAL" else " [%s]" % cls))
        if cls != "LOCAL":
            risky.append(path)
    status = "Info"
    if risky or index_copies >= INDEX_MANY_CONNECTIONS:
        status = "Warn"
    if status == "Warn":
        reasons = []
        if index_copies >= INDEX_MANY_CONNECTIONS:
            reasons.append("%d old copies are kept in Pro's search index"
                           % index_copies)
        if risky:
            reasons.append("%d are stored off this computer" % len(risky))
        if index_copies >= INDEX_MANY_CONNECTIONS:
            result = ("Found %d connection files, more than needed: %s."
                      % (len(paths), " and ".join(reasons)))
        else:
            result = ("Found %d connection file(s); %d stored off this "
                      "computer." % (len(paths), len(risky)))
    else:
        result = "Found %d connection file(s)." % len(paths)
    return dict(
        cid="DL-11", category="Geodatabase", dataloss=True, status=status,
        title=title, result=result,
        observed=(["%d connection file(s); %d cached under the search index:"
                   % (len(paths), index_copies)] + lines[:40]),
        expected="One connection file per environment, stored locally, pointed "
                 "at the version the editor is supposed to edit. Stale copies "
                 "cached under the search index bloat the index and re-open "
                 "dead connections at startup.",
        impact="Pro checks every connection when it starts, which slows "
               "opening. With several to choose from, it is easy to edit "
               "through the wrong version, which looks like lost edits.",
        fix="Delete the connection files nobody uses, and keep one per "
            "database. To clear the cached copies, close Pro and empty the "
            "ESRI ResourceIndex folder. Never open or copy a connection "
            "file to inspect it: they can contain saved passwords."
            if status == "Warn" else "")


def decide_pro_running(processes):
    """DL-12. Pro must be closed before any cache fix, and before a save is safe.

    processes: the matching process lines, or None when the process list could
    not be read. None is not an empty list: an unreadable list reported as a
    closed Pro opened the project file and let the cache fix run.
    """
    title = "ArcGIS Pro open during the check"
    if processes is None:
        return dict(
            cid="DL-12", category="ArcGISPro", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check whether ArcGIS Pro is open, so the "
                   "project-file check and the cache fix were not run.",
            observed="The process list could not be read, so whether Pro is "
                     "running was not measured this run.",
            expected="A readable process list.",
            fix="Close ArcGIS Pro yourself, then run prostall again.")
    if processes:
        return dict(
            cid="DL-12", category="ArcGISPro", dataloss=True, status="Warn",
            title=title,
            result="ArcGIS Pro is open, so some checks and the cache fix "
                   "could not run safely.",
            observed=processes,
            expected="Pro closed. Cache and index state cannot be cleared "
                     "safely while Pro holds it, and an open edit session must "
                     "be saved and closed first.",
            impact="While Pro is open, prostall will not read the project "
                   "file or touch the cache, and --apply refuses the cache fix.",
            fix="Ask the editor to save their edits, stop editing and close "
                "ArcGIS Pro. Then run prostall again.")
    return dict(
        cid="DL-12", category="ArcGISPro", dataloss=True, status="Pass",
        title=title,
        result="ArcGIS Pro is closed.",
        observed="No ArcGIS Pro process is running.",
        expected="Pro closed.")


def decide_protemp(folders, temp_root):
    """PF-07. Leftover session folders, read as a recovery lead.

    folders: (name, when, bytes, project_files, non_empty_tables) newest first.

    This keeps its performance id and runs in the data-loss block. The earlier
    version reported a count and a size and called it disk churn, which routed
    a possible recovery lead for the lost work into the performance section and
    out of the act-first list. What matters is which of these folders still
    holds content: an empty scratch geodatabase is a husk, a project file or a
    non-empty scratch table is unsaved work worth opening before deleting.
    """
    title = "Leftover ArcGIS Pro session folders"
    if not folders:
        return dict(
            cid="PF-07", category="Cache", dataloss=True, status="Info",
            title=title,
            result="No leftover session folders, so there is no unsaved work "
                   "to recover from them.",
            observed="No leftover session folder under %s, so there is no "
                     "unsaved scratch work to recover from one." % temp_root,
            expected="None, or a few that can be inspected.")
    lines = []
    with_work = []
    total = 0
    for name, when, size, projects, tables in folders:
        total += size
        works = (projects > 0 or tables > 0)
        if works:
            with_work.append(name)
        lines.append("%s  %-28s %10s  project files=%d non-empty scratch "
                     "tables=%d%s"
                     % (when, name, format_bytes(size), projects, tables,
                        "   <-- MAY HOLD UNSAVED WORK" if works else ""))
    observed = ["%d folder(s), %s total, under %s"
                % (len(folders), format_bytes(total), temp_root)]
    observed.extend(lines[:30])
    if len(folders) > 30:
        observed.append("... %d more folder(s) not listed."
                        % (len(folders) - 30))
    observed.append("%d of %d folder(s) still hold a project file or a "
                    "non-empty scratch table."
                    % (len(with_work), len(folders)))
    status = "Info"
    if with_work or len(folders) >= PROTEMP_MANY:
        status = "Warn"
    if with_work:
        result = ("%d of %d leftover session folders may hold unsaved work "
                  "from a session that ended unexpectedly."
                  % (len(with_work), len(folders)))
        fix = ("Before deleting anything, open the folders marked MAY HOLD "
               "UNSAVED WORK and check them against the date the edits were "
               "lost. After that, with Pro closed, delete session folders "
               "older than a few days. prostall never deletes these, because "
               "they may hold the last copy of the work.")
    else:
        result = ("%d leftover session folders, none holding work."
                  % len(folders))
        fix = ("With Pro closed, delete the ArcGISProTemp folders older than "
               "a few days." if status == "Warn" else "")
    return dict(
        cid="PF-07", category="Cache", dataloss=True, status=status,
        title=title, result=result,
        observed=observed,
        expected="One per live session. Pro does not clean these up, so the "
                 "count is a rough session history and not a crash count - but "
                 "a folder from a session that died can still hold the scratch "
                 "project that session never saved.",
        impact="A folder from a session that crashed can still hold the "
               "project that was never saved. It may be the only copy of the "
               "lost work.",
        fix=fix,
        detail=("Inspect first: " + "; ".join(with_work)) if with_work
               else "No folder holds a project file or a non-empty scratch "
                    "table.")


# ------------------------------------------------------- performance section

def decide_pro_version(version, real, build, install_dir, exe_version):
    """PF-04. The installed release. Always Info: a version is a fact.

    A verdict would need a support matrix that goes stale, so this records the
    build for the case instead of grading it.
    """
    title = "ArcGIS Pro version"
    if not version and not exe_version:
        return dict(
            cid="PF-04", category="ArcGISPro", status="Info", measured=False,
            title=title,
            result="Could not check: ArcGIS Pro was not found in the registry "
                   "or on disk.",
            observed="The ArcGIS Pro registry key and the executable were both "
                     "absent, so the installed version could not be read.",
            expected="A resolvable installed version.",
            fix="Confirm ArcGIS Pro is installed for all users, then run "
                "prostall again.")
    return dict(
        cid="PF-04", category="ArcGISPro", status="Info",
        title=title,
        result="ArcGIS Pro %s is installed%s." % (
            real or version or exe_version,
            (", build %s" % build) if build else ""),
        observed=["Version = %s" % (version or "<absent>"),
                  "RealVersion = %s" % (real or "<absent>"),
                  "BuildNumber = %s" % (build or "<absent>"),
                  "InstallDir = %s" % (install_dir or "<absent>"),
                  "ArcGISPro.exe file version = %s" % (exe_version or "<absent>")],
        expected="The current patch for the installed release.",
        impact="Some display problems are specific to a Pro release, so "
               "support will ask for this.",
        fix="Note this version on any support case, and check whether Esri "
            "has released a patch for it before changing settings.")


def decide_rendering(config_path, settings):
    """PF-05. The display settings, read only.

    None of these cause edit loss. They are the draw-performance levers, and
    they are here so the report can be diffed against a workstation that is
    known to be fast.
    """
    title = "Pro display settings"
    if not config_path:
        return dict(
            cid="PF-05", category="Display", status="Info", measured=False,
            title=title,
            result="Could not check: Pro's settings file (user.config) was "
                   "not found for this account.",
            observed="No user.config was located, so the display settings "
                     "could not be read.",
            expected="A readable user.config.",
            fix="In Pro, open Project > Options > Display to see them.")
    if settings is None:
        return dict(
            cid="PF-05", category="Display", status="Info", measured=False,
            title=title,
            result="Could not check: Pro's settings file (user.config) could "
                   "not be read or parsed.",
            observed="user.config at %s could not be read or parsed, so the "
                     "display settings were not measured this run."
                     % config_path,
            expected="A readable user.config.",
            fix="In Pro, open Project > Options > Display to see them.")
    names = ("RenderingEngine", "RenderingQuality", "EnableRenderingAntialiasing",
             "AntialiasingMode", "TextAntialiasingMode", "EnableVSync",
             "StereoscopicMode", "ManageFeatureCaching",
             "ClearCacheWhenAppClosing")
    stereo = cfg(settings, "StereoscopicMode")
    status = "Info"
    if stereo and stereo.upper() != "OFF":
        status = "Warn"
    return dict(
        cid="PF-05", category="Display", status=status,
        title=title,
        result=("Stereoscopic (3D) display mode is on (%s), which slows "
                "drawing." % stereo if status == "Warn" else
                "Display settings were read; nothing unusual found."),
        observed=[cfg_line(settings, n) for n in names],
        expected="A rendering engine matching a stable driver path for this "
                 "graphics adapter, stereoscopic mode off, feature caching on. "
                 "None of these cause edit loss.",
        impact="Makes maps draw more slowly. It does not affect saved data.",
        fix=("In Pro, open Project > Options > Display and turn off "
             "stereoscopic mode. Change display settings only there: Pro "
             "overwrites any hand edit to user.config."
             if status == "Warn" else ""),
        detail="Source: %s" % config_path)


# How deep the cache scan looks. The generated PowerShell uses depth - 1.
CACHE_SCAN_DEPTH = 4

# What a folder holds when it is somebody's work and not a cache.
WORK_SUFFIXES = (".aprx", ".gdb", ".gdbtable", ".atbx")


def _folder_key(path):
    return (path or "").replace("/", "\\").rstrip("\\").lower()


def cache_target_problem(path, shell_folders, names):
    """Why this folder must not be moved aside as a cache, or None.

    The Cache Path setting names whatever folder somebody typed into it, and
    renaming that folder breaks every project path that runs through it. A
    drive or share root, a Windows shell folder (or any folder that holds
    one), and a folder with project or geodatabase files in it are never a
    cache, so they are refused whatever their size.
    """
    key = _folder_key(path)
    if not key:
        return "no cache folder is named"
    parts = [p for p in key.split("\\") if p]
    if re.match(r"^[a-z]:$", key) or (key.startswith("\\\\")
                                      and len(parts) <= 2):
        return "it is a drive or share root"
    for folder in shell_folders:
        other = _folder_key(folder)
        if other and (other == key or other.startswith(key + "\\")):
            return "it is, or holds, %s" % folder
    for name in names:
        if name.lower().endswith(WORK_SUFFIXES):
            return "it holds project or geodatabase files (%s)" % name
    return None


def decide_caches(path, exists, total_bytes, files, oldest, cache_files,
                  stale_files, problem=None):
    """PF-06. The local display and geoprocessing cache.

    Not a data-loss cause. It is the one folder that grows unattended and that
    Pro does not reliably purge, so it is the cheapest thing to fix first.
    problem is why cache_target_problem refused the folder: the check still
    reports, but it offers no fix and no script that would rename it.
    """
    title = "Pro local cache"
    if not exists:
        return dict(
            cid="PF-06", category="Cache", status="Info",
            title=title,
            result="There is no local cache folder yet.",
            observed="%s  <absent>" % path,
            expected="Present, modest and self-clearing.", paths=[path])
    big, stale, ratio = cache_triggers(total_bytes, files, cache_files,
                                       stale_files)
    if big or stale:
        why = []
        if big:
            why.append("is large (%s in %d files)"
                       % (format_bytes(total_bytes), files))
        if stale:
            why.append("is mostly old cache files Pro no longer uses (%d of "
                       "%d, %.0f%%, are older than %d days)"
                       % (stale_files, cache_files, ratio * 100.0,
                          CACHE_STALE_DAYS))
        result = "The local cache %s." % " and ".join(why)
    else:
        result = ("The local cache is a normal size (%s)."
                  % format_bytes(total_bytes))
    observed = [path,
                "%s in %d files; oldest %s; %d cache file(s) older than %d days"
                % (format_bytes(total_bytes), files, oldest, stale_files,
                   CACHE_STALE_DAYS),
                "stale fraction %.0f%%; size trigger %s; staleness trigger %s"
                % (ratio * 100.0, big, stale)]
    if problem:
        observed.append("not safe to move aside: %s" % problem)
    return dict(
        cid="PF-06", category="Cache", status="Warn" if (big or stale) else "Pass",
        title=title, result=result, paths=[path],
        observed=observed,
        expected="A display and geoprocessing cache Pro is actually reusing, "
                 "not months of orphaned cache files. Pro does not reliably "
                 "purge these.",
        impact="A bloated cache slows Pro's start-up and map drawing over "
               "time. It does not affect saved data.",
        fix=(("The cache folder is set to %s, and prostall will not move it "
              "aside: %s. Point Pro's local cache at a folder of its own, "
              "then run prostall again. " % (path, problem)) if problem else
             "With Pro closed, run prostall with --apply to move the cache "
             "folder aside; Pro builds a fresh one on the next start. "
             "prostall renames the folder and never deletes it, and prints "
             "the command to undo. ")
            + "To stop it growing, tick \"Clear cache when the "
              "application closes\" in Project > Options > Display.",
        autofixable=not problem)


def decide_index(res_bytes, res_files, connection_copies, status_stamp,
                 settings):
    """PF-08. The catalog search index.

    Indexing a network connection walks the share at startup and again on every
    incremental pass, which is one of the two ways a five-minute open happens
    on a machine that is otherwise healthy.
    """
    lines = ["ResourceIndex: %s in %d files" % (format_bytes(res_bytes),
                                                res_files),
             "Cached connection files indexed: %d" % connection_copies,
             "Index status last written: %s" % status_stamp]
    if settings is None:
        lines.append("user.config settings: could not be read or parsed, so "
                     "they were not measured this run.")
    else:
        lines.extend([cfg_line(settings, n) for n in
                      ("IndexLocalContent", "IndexNetworkConnections",
                       "SkipServerConnections", "RunEvenLoggedOut")])
    network = cfg(settings, "IndexNetworkConnections")
    status = "Info"
    if connection_copies >= INDEX_MANY_CONNECTIONS or network == "True":
        status = "Warn"
    why = []
    if network == "True":
        why.append("indexes network folders")
    if connection_copies >= INDEX_MANY_CONNECTIONS:
        why.append("holds %d cached connection files" % connection_copies)
    if settings is None and status == "Info":
        return dict(
            cid="PF-08", category="ArcGISPro", status="Info", measured=False,
            title="Pro search index",
            result="Could not check: Pro's settings file (user.config) could "
                   "not be read or parsed, so the index settings are unknown.",
            observed=lines,
            expected="Network-connection indexing off on a machine whose data "
                     "is on a share, and a handful of connection copies, not "
                     "dozens.",
            fix="In Pro, open Project > Options > General > Search Index to "
                "see the settings.")
    return dict(
        cid="PF-08", category="ArcGISPro", status=status,
        title="Pro search index",
        result=("Pro's search index %s, which slows start-up."
                % " and ".join(why) if why else
                "The search index settings look normal."),
        observed=lines,
        expected="Network-connection indexing off on a machine whose data is "
                 "on a share, and a handful of connection copies, not dozens.",
        impact="Indexing network folders means Pro scans the share at every "
               "start-up and again in the background.",
        fix=("In Pro, open Project > Options > General > Search Index and "
             "turn off indexing of network connections. To rebuild the index "
             "from scratch, close Pro and empty the ESRI ResourceIndex folder."
             if status == "Warn" else ""))


def decide_gpu_preference(exe, value, readable=True):
    """PF-11. Which adapter Windows hands ArcGIS Pro.

    With no value Windows decides, and on a hybrid laptop that regularly means
    the integrated adapter. Setting it is one registry string, it is per-user,
    and it is exactly what the Graphics page of Settings writes.
    """
    title = "Graphics card used by Pro"
    if not readable:
        return dict(
            cid="PF-11", category="Hardware", status="Info", measured=False,
            title=title,
            result="Could not check: the Windows graphics setting could not "
                   "be read.",
            observed="The registry could not be read on this platform, so the "
                     "graphics preference is unknown. An unreadable value is "
                     "not an absent one.",
            expected="%s, high performance." % GPU_PREFERENCE_WANTED,
            fix="Look under Settings > System > Display > Graphics.")
    if not value:
        return dict(
            cid="PF-11", category="Hardware", status="Warn",
            title=title,
            result="ArcGIS Pro is not set to use the high-performance "
                   "graphics card, so Windows may give it the slower "
                   "built-in one.",
            observed="No value named %s under %s, so Windows picks the adapter "
                     "automatically, which on a hybrid machine can mean the "
                     "integrated one." % (exe, GPU_PREFERENCE_KEY),
            expected="%s, high performance." % GPU_PREFERENCE_WANTED,
            impact="Maps draw slowly and may not redraw properly. It does not "
                   "affect saved data.",
            fix="Run prostall with --apply to set it (it prints the command to "
                "undo), or set it yourself: Settings > System > Display > "
                "Graphics > ArcGIS Pro > High performance.",
            autofixable=True)
    good = GPU_PREFERENCE_WANTED.rstrip(";") in value
    return dict(
        cid="PF-11", category="Hardware", status="Pass" if good else "Warn",
        title=title,
        result=("ArcGIS Pro is set to use the high-performance graphics card."
                if good else
                "ArcGIS Pro is set to a graphics option other than high "
                "performance (%s)." % value),
        observed="%s = %s" % (exe, value),
        expected="%s. 0 lets Windows decide, 1 is power saving and the "
                 "integrated adapter, 2 is high performance."
                 % GPU_PREFERENCE_WANTED,
        impact="" if good else "Maps draw more slowly.",
        fix="Run prostall with --apply to set it, or set it yourself in "
            "Settings > System > Display > Graphics. If the machine has only "
            "one graphics card, also check the card maker's control panel.",
        autofixable=True)


def parse_paging_files(value):
    """How Windows is set to page: none, managed, fixed, or None if unread.

    value is the PagingFiles registry value: a list of "path [initial max]"
    entries. "?:\\pagefile.sys", a path alone, or sizes of 0 0 let Windows
    size the file. Any managed entry makes the answer managed, because that
    file can still grow. Absent (None) is unknown, never "none": a missing
    key is not a machine with no page file.
    """
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return None
    entries = [e.strip() for e in value if isinstance(e, str) and e.strip()]
    if not entries:
        return "none"
    for entry in entries:
        parts = entry.rsplit(None, 2)
        sizes = parts[1:] if len(parts) == 3 else []
        if (entry.startswith("?:") or not sizes
                or not [n for n in sizes if n.isdigit() and int(n) != 0]):
            return "managed"
    return "fixed"


def commit_note(commit):
    """The commit-charge lines for PF-12, and the ratio (None when unread)."""
    if not commit or not commit.get("commit_limit"):
        return ["Commit charge: unknown (Windows gave no figure)."], None
    gib = float(1024 ** 3)
    limit = commit["commit_limit"]
    ratio = commit["commit_total"] / float(limit)
    return ["Commit charge %.1f GiB of a %.1f GiB limit (%.0f%%); peak since "
            "boot %.1f GiB (%.0f%% of the current limit)."
            % (commit["commit_total"] / gib, limit / gib, ratio * 100,
               commit["commit_peak"] / gib,
               commit["commit_peak"] * 100.0 / limit)], ratio


def memory_pressure(commit, paging, low_vm):
    """(observed lines, warnings, fix steps) from commit, page file, 2004.

    Thresholds are proposed ones (UNCONFIRMED): no page file, and commit
    charge at COMMIT_WARN_RATIO of the limit on a fixed-size page file. On a
    system-managed file that ratio is where Windows grows the file by design,
    so only the low-memory events speak there.
    """
    lines, ratio = commit_note(commit)
    lines.append("Page file: %s." % {
        "none": "none configured", "managed": "system-managed",
        "fixed": "fixed size", None: "not read"}[paging])
    lines.append("Low virtual memory events (Resource-Exhaustion-Detector "
                 "2004) in the last %d days: %s." % (
                     EVENT_WINDOW_DAYS,
                     "not read" if low_vm is None else low_vm))
    warns = []
    fixes = []
    if paging == "none":
        warns.append("No page file is set, so the commit limit is slightly "
                     "less than the installed memory and a crash leaves no "
                     "dump")
        fixes.append("Ask IT to turn the page file back on (System Properties "
                     "> Advanced > Performance > Virtual memory).")
    if paging == "fixed" and ratio is not None and ratio >= COMMIT_WARN_RATIO:
        warns.append("Memory is committed to %.0f%% of a fixed-size limit"
                     % (ratio * 100))
        fixes.append("Ask IT to let Windows manage the page file size, or "
                     "to raise the fixed size.")
    if low_vm:
        warns.append("Windows logged %d low virtual memory event(s), "
                     "evidence of a past low-memory event" % low_vm)
        fixes.append("Close other large programs while a big job runs.")
    return lines, warns, fixes


def decide_memory(total_gb, free_gb, commit=None, paging=None, low_vm=None):
    """PF-12. Installed and free memory, commit pressure and page file.

    Without the unread guard a failed read computed zero and rendered as
    "Fail, total 0 GB" - a hardware verdict off a value nobody read, telling
    the operator to replace memory that is probably fine. The commit limit
    is never compared with the installed memory: a system-managed page file
    puts it well above RAM on a healthy machine, and a "limit under 1.5x
    RAM" rule would fail that machine. commit: dict of bytes from
    Env.perf_info, or None. paging: parse_paging_files. low_vm: the DL-13
    count of event 2004, or None when DL-13 did not read it.

    The total is the installed memory when Windows reports it, else the usable
    memory, which firmware and an integrated GPU keep a gigabyte or so below
    it. A 16 GB machine read 15.7 and failed a 16 GB floor, so the floor
    allows MEMORY_RESERVED_GB for that reservation.
    """
    title = "Memory (RAM)"
    if total_gb is None:
        return dict(
            cid="PF-12", category="Hardware", status="Info", measured=False,
            title=title,
            result="Could not check: the amount of memory could not be read.",
            observed="Installed and free memory could not be read on this "
                     "platform, so no verdict is given. This is a failed read, "
                     "not a hardware finding.",
            expected="At least %.0f GB for enterprise editing." % MIN_MEMORY_GB,
            fix="Check the installed memory in Task Manager > Performance > "
                "Memory.")
    if total_gb < MIN_MEMORY_GB - MEMORY_RESERVED_GB:
        status = "Fail"
        result = ("This computer has %.1f GB of memory; at least %.0f GB is "
                  "recommended for editing." % (total_gb, MIN_MEMORY_GB))
        fix = ("Ask IT to upgrade the memory to at least %.0f GB (%.0f GB is "
               "comfortable)." % (MIN_MEMORY_GB, MIN_MEMORY_GB * 2))
    elif free_gb < LOW_FREE_MEMORY_GB:
        status = "Warn"
        result = ("Only %.1f GB of %.1f GB memory was free during the check."
                  % (free_gb, total_gb))
        fix = ("Close other large programs (browsers, other GIS sessions) "
               "while editing, and check Task Manager for what is using the "
               "memory.")
    else:
        status = "Pass"
        result = ("%.1f GB of memory, %.1f GB free." % (total_gb, free_gb))
        fix = ""
    impact = ("" if status == "Pass" else
              "When memory runs short Windows swaps to disk, which makes Pro "
              "slow to open and freeze while drawing.")
    lines, warns, fixes = memory_pressure(commit, paging, low_vm)
    if warns:
        # Fail stays Fail: the extension only ever raises a Pass to a Warn.
        result = (("%s %s." % (result, "; ".join(warns))) if status != "Pass"
                  else "%s." % "; ".join(warns))
        status = "Fail" if status == "Fail" else "Warn"
        impact = (impact + " Large geoprocessing jobs fail or stall when "
                  "Windows cannot promise more memory.").strip()
        fix = " ".join([fix] + fixes).strip()
    return dict(
        cid="PF-12", category="Hardware", status=status,
        title=title, result=result,
        observed=["Total %.1f GB; free %.1f GB at the time of the check, "
                  "which is a live snapshot and not a specification."
                  % (total_gb, free_gb)] + lines,
        expected="At least %.0f GB for enterprise editing; %.0f GB comfortable."
                 % (MIN_MEMORY_GB, MIN_MEMORY_GB * 2),
        impact=impact,
        fix=fix,
        detail="The commit limit is not compared with the installed memory. "
               "A fixed-size page file at %.0f%% commit charge, and no page "
               "file at all, are proposed prostall thresholds (UNCONFIRMED), "
               "not Microsoft figures." % (COMMIT_WARN_RATIO * 100))


def decide_disk(volumes):
    """PF-13. Free space on the system volume and on any local project volume.

    volumes: (name, total_bytes, free_bytes).
    """
    title = "Free disk space"
    if not volumes:
        return dict(
            cid="PF-13", category="Hardware", status="Info", measured=False,
            title=title,
            result="Could not check: no drive could be read.",
            observed="No volume could be read, so free space was not measured "
                     "this run.",
            expected="At least %.0f GB and %.0f%% free."
                     % (MIN_FREE_DISK_GB, MIN_FREE_DISK_PCT),
            fix="Check free space in File Explorer > This PC.")
    lines = []
    low = []
    for name, total, free in volumes:
        free_gb = free / float(1024 ** 3)
        total_gb = total / float(1024 ** 3)
        pct = (100.0 * free / total) if total else 0.0
        lines.append("%s %.2f GB free of %.2f GB (%.1f%%)"
                     % (name, free_gb, total_gb, pct))
        floors = []
        if free_gb < MIN_FREE_DISK_GB:
            floors.append("%.0f GB" % MIN_FREE_DISK_GB)
        if pct < MIN_FREE_DISK_PCT:
            floors.append("%.0f%%" % MIN_FREE_DISK_PCT)
        if floors:
            low.append("%s has %.1f GB free, %.1f%% of the drive (at least %s "
                       "is recommended)" % (name.rstrip("\\"), free_gb, pct,
                                            " and ".join(floors)))
    return dict(
        cid="PF-13", category="Hardware", status="Warn" if low else "Pass",
        title=title,
        result=("Low disk space: %s." % "; ".join(low) if low else
                "Enough free disk space on every drive checked."),
        observed=lines,
        expected="At least %.0f GB and %.0f%% free on the volume holding the "
                 "caches, the scratch workspace and any local project."
                 % (MIN_FREE_DISK_GB, MIN_FREE_DISK_PCT),
        impact="" if not low else
               "Pro needs free space for its cache and for geoprocessing. A "
               "nearly full drive makes it slow and can make it freeze.",
        fix="" if not low else
            "Free up space. Start with Pro's local cache (PF-06) and old "
            "session folders (PF-07), which grow on their own.")


def is_virtual_machine(maker, product):
    """True when the firmware strings name a hypervisor, False when they do
    not, None when the machine gave no strings."""
    if not maker and not product:
        return None
    return bool(VIRTUAL_MACHINE.search("%s %s" % (maker or "", product or "")))


def decide_power_plan(guid, name, personality=None, aoac=None, batteries=None,
                      overlay=None, virtual=None):
    """PF-15. The active power plan.

    Not a data-loss cause on its own, but a throttled processor lengthens the
    window in which a save can time out, and a timed-out save is how an edit
    ends up stranded.

    personality is the plan's processor class (0 power saver, 1 high
    performance, 2 balanced) and does not depend on the plan's name, so a
    renamed, duplicated or translated plan reads the same. aoac and batteries
    come from the power capabilities, overlay is the Windows 11 power mode.
    Each is None when it could not be read. The plan's name decides only when
    the personality could not be read.
    """
    title = "Power plan"
    expected = ("High performance while docked, so the processor is not "
                "parked during a long draw or a long save.")
    if not guid:
        return dict(
            cid="PF-15", category="System", status="Info", measured=False,
            title=title,
            result="Could not check: the active power plan could not be read.",
            observed="The active power scheme could not be parsed, so no "
                     "verdict is given.",
            expected="High performance, or a balanced plan with no processor "
                     "cap while on mains power.",
            fix="Look in Control Panel > Power Options.")
    kind = POWER_PERSONALITY.get(personality)
    observed = ["%s  (%s)" % (name or "<unnamed>", guid),
                "Processor class of the plan: %s" % (kind or "<unreadable>")]
    if overlay:
        observed.append("Power mode overlay: %s" % overlay)
    high = (personality == 1 or guid.lower() == HIGH_PERFORMANCE_PLAN
            or (overlay or "").lower() == POWER_OVERLAY_BEST
            or (kind is None and bool(re.search(
                r"high performance|ultimate", name or "", re.IGNORECASE))))
    if high:
        return dict(
            cid="PF-15", category="System", status="Pass", title=title,
            result="The power plan is \"%s\"." % (name or "unnamed"),
            observed=observed, expected=expected)

    def info(result, fix, measured=True):
        return dict(cid="PF-15", category="System", status="Info",
                    measured=measured, title=title, result=result,
                    observed=observed, expected=expected, fix=fix)

    if virtual:
        return info("This is a virtual machine, so the host's power plan "
                    "decides how fast the processor runs, not this one.",
                    "Check the power plan of the host.")
    if aoac:
        return info("The power plan is \"%s\". This PC reports a low-power "
                    "idle design (Modern Standby), which has no High "
                    "performance plan." % (name or "unnamed"),
                    "Set Power mode to Best performance in Settings > System "
                    "> Power & battery while the PC is plugged in.")
    if kind is None:
        return info("Could not check: the plan's processor class could not "
                    "be read, and its name says nothing in this language.",
                    "Look in Control Panel > Power Options.", measured=False)
    if aoac is None or batteries is None:
        return info("Could not check: whether this PC has a battery or uses "
                    "Modern Standby could not be read.",
                    "Look in Control Panel > Power Options.", measured=False)
    if batteries:
        return info("The power plan is \"%s\" (%s). This PC has a battery, "
                    "and the plan on mains power cannot be told from the plan "
                    "on battery." % (name or "unnamed", kind),
                    "While docked, choose High performance in Control Panel "
                    "> Power Options.")
    return dict(
        cid="PF-15", category="System", status="Warn", title=title,
        result="The power plan is \"%s\" (%s), which can slow the processor "
               "down to save power." % (name or "unnamed", kind),
        observed=observed, expected=expected,
        impact="A slowed processor makes Pro slower to open and draw, and "
               "gives a save longer to time out.",
        fix="Switch to the High performance power plan in Control Panel > "
            "Power Options. If that plan is hidden by your organisation, ask "
            "IT to raise the minimum processor state instead. It is a "
            "machine-wide setting, so prostall does not change it.")


def _overlay_guid(value):
    """A stored power-mode value as a bare lowercase GUID, or None when unset.

    Missing and all-zero both mean the default mode, which is not an error:
    a desktop or a Server SKU may have no overlay values at all.
    """
    text = ("%s" % (value or "")).strip().strip("{}").lower()
    if not text.strip("0-"):
        return None
    return text


def decide_power_efficiency(status, ac_overlay, dc_overlay, throttling_off,
                            procs):
    """PF-45. Efficiency mode, battery saver and the power mode slider.

    PF-15 reads the plan only. Windows 11 also throttles a program through the
    power mode overlay, battery saver and per-process EcoQoS (Efficiency mode
    in Task Manager), whatever the plan is.

    status: (ACLineStatus, SystemStatusFlag) or None. ac_overlay and
    dc_overlay: the stored power-mode GUIDs, or None. throttling_off: the
    PowerThrottlingOff value, observed and not graded. procs: None when the
    process list could not be read, else [(pid, priority_class, ecoqos)] for
    ArcGISPro.exe in this session, with priority_class None for a process
    whose state was not read. The priority class decides: reading the EcoQoS
    bit is documented as unsupported, so a failed read says nothing.
    """
    title = "Efficiency mode, battery saver and power mode"
    warns = []
    infos = []
    seen = []
    ac = flag = None
    if status is not None:
        ac, flag = status
        if ac == 0:
            seen.append("Mains power: no, running on battery")
            infos.append("The computer is running on battery, where Windows "
                         "slows the processor to save power.")
        elif ac == 1:
            seen.append("Mains power: yes")
        else:
            seen.append("Mains power: Windows cannot tell (ACLineStatus %s)"
                        % ac)
            infos.append("Windows cannot say whether the computer is on "
                         "mains power.")
        seen.append("Battery saver: %s" % ("on" if flag == 1 else "off"))
        if flag == 1:
            warns.append("Battery saver is on, so Windows limits the "
                         "processor and background work.")
        stored = dc_overlay if ac == 0 else ac_overlay
        which = "battery" if ac == 0 else "mains"
        guid = _overlay_guid(stored)
        seen.append("Power mode (%s value, an undocumented registry name): %s"
                    % (which, guid or "not set, so Better Performance"))
        if guid == OVERLAY_BETTER_BATTERY:
            infos.append("The power mode is set to Better Battery (Best power "
                         "efficiency), which favours battery life over speed.")
        if ac not in (0, 1):
            seen.append("The mains value was used because the power source "
                        "is unknown")
    if throttling_off is not None:
        seen.append("PowerThrottlingOff = %s (observed only: whether it also "
                    "overrides Efficiency mode on one program is UNCONFIRMED)"
                    % throttling_off)
    in_session = procs or []
    unread = [p for p in in_session if p[1] is None and p[2] is None]
    for pid, priority, ecoqos in in_session:
        if priority is None and ecoqos is None:
            seen.append("ArcGISPro.exe PID %s: state not read (access "
                        "denied or the process ended)" % pid)
            continue
        label = ("priority 0x%X" % priority) if priority is not None else \
            "priority not read"
        seen.append("ArcGISPro.exe PID %s: %s, EcoQoS %s"
                    % (pid, label,
                       "unknown" if ecoqos is None else
                       ("on" if ecoqos else "off")))
        if priority == IDLE_PRIORITY_CLASS or ecoqos is True:
            warns.append("ArcGISPro.exe (PID %s) is in Efficiency mode, so "
                         "Windows gives it less processor time." % pid)
        elif priority == BELOW_NORMAL_PRIORITY_CLASS:
            infos.append("ArcGISPro.exe (PID %s) runs at below-normal "
                         "priority." % pid)
    if procs is None:
        process_note = ("Pro process state not measured: the process list "
                        "could not be listed")
    elif not procs:
        process_note = ("Pro process state not measured: ArcGISPro.exe is "
                        "not running in this session")
    else:
        process_note = None
    if process_note:
        seen.append(process_note)
    gap = procs is None or bool(unread)
    measured = status is not None and not gap
    if warns:
        outcome, result = "Warn", " ".join(warns)
    elif status is None:
        outcome = "Info"
        result = ("Could not check: the power state could not be read on "
                  "this platform.")
    elif gap:
        outcome = "Info"
        result = ("Could not check Pro's own state: %s."
                  % ("the process list could not be listed" if procs is None
                     else "ArcGISPro.exe could not be opened"))
    elif infos:
        outcome, result = "Info", " ".join(infos)
    else:
        outcome = "Pass"
        result = ("Battery saver, the power mode and the power source are not slowing Pro down.%s"
                  % ((" " + process_note[0].upper() + process_note[1:] + ".")
                     if process_note else ""))
    return dict(
        cid="PF-45", category="System", status=outcome, title=title,
        measured=outcome == "Warn" or measured, result=result,
        observed=seen or "No power state was read, so no verdict is given.",
        expected="Mains power, Battery saver off, a power mode other than "
                 "Better Battery, and Pro not in Efficiency mode.",
        impact="" if outcome == "Pass" else
               "An Esri Community idea reports that Windows 11 Efficiency "
               "mode degrades Pro performance. Battery saver and the power "
               "mode slow the processor the same way, whatever the power "
               "plan is.",
        fix="" if outcome == "Pass" else
            "In Task Manager > Processes, right-click ArcGIS Pro and turn "
            "off Efficiency mode. For Battery saver and the power mode, use "
            "Settings > System > Power & battery. prostall does not change "
            "them.")


def decide_platform(build, installation_type, pro_release, cpu):
    """PF-46. Windows, processor and architecture against Pro's requirements.

    build: Windows build number or None. installation_type: Client, Server,
    Server Core, Nano Server, or None. pro_release: the installed Pro release
    or None. cpu: dict with logical, physical, avx, avx2 and native (each None
    when not read), or None. The OS list applies only from Pro 3.8, because
    that is the page that was read. Every check below is a number or an enum
    name, never Windows text.
    """
    title = "Windows, processor and architecture"
    cpu = cpu or {}
    logical = cpu.get("logical")
    physical = cpu.get("physical")
    native = cpu.get("native")
    trust_avx = build is not None and build >= MIN_AVX_BUILD
    avx = cpu.get("avx") if trust_avx else None
    avx2 = cpu.get("avx2") if trust_avx else None
    release = major_minor(pro_release)
    pro_tuple = tuple([int(n) for n in release.split(".")]) if release else None
    warns = []
    infos = []
    seen = ["Windows build = %s" % (build if build is not None else "<not read>"),
            "InstallationType = %s" % (installation_type or "<not read>"),
            "Pro release = %s" % (release or "<unknown>"),
            "Logical processors = %s"
            % (logical if logical is not None else "<not read>"),
            "Physical cores = %s"
            % (physical if physical is not None else "<not read>"),
            "AVX = %s, AVX2 = %s"
            % tuple([("<not read>" if v is None else ("yes" if v else "no"))
                     for v in (avx, avx2)]),
            "Native architecture = %s"
            % (("0x%X" % native) if native is not None else "<not read>")]
    os_listed = pro_tuple is not None and pro_tuple >= PRO_OS_RELEASE
    if os_listed and build is not None:
        if installation_type == "Client" and build < MIN_CLIENT_BUILD:
            warns.append("Windows build %s is Windows 10, which Pro %s does "
                         "not list. Pro needs Windows 11." % (build, release))
        elif installation_type != "Client" and build < MIN_SERVER_BUILD:
            warns.append("Windows build %s is older than Windows Server 2019, "
                         "which Pro %s needs." % (build, release))
    if installation_type in ("Server Core", "Nano Server"):
        warns.append("This is %s. Pro needs Windows Server with Desktop "
                     "Experience." % installation_type)
    if native == MACHINE_ARM64:
        warns.append("This processor is ARM64. Pro is built for x64 only.")
    if logical is not None and logical < MIN_LOGICAL_CPUS:
        warns.append("Only %d logical processor(s), below the %d derived from "
                     "Esri's minimum of 2 cores with SMT."
                     % (logical, MIN_LOGICAL_CPUS))
    if avx is False:
        warns.append("The processor reports no AVX, which some geoprocessing "
                     "tools need. Hypervisors can mask AVX from a virtual "
                     "machine.")
    if physical is not None and physical < MIN_PHYSICAL_CORES:
        infos.append("%d physical core(s); Esri recommends %d or more."
                     % (physical, MIN_PHYSICAL_CORES))
    if avx2 is False:
        infos.append("The processor reports no AVX2, which tool suggestions "
                     "and semantic search need.")
    gaps = [name for name, value in (("the Windows build", build),
                                     ("the logical processor count", logical),
                                     ("the architecture", native),
                                     ("AVX", avx), ("AVX2", avx2))
            if value is None]
    if warns:
        outcome, result = "Warn", " ".join(warns)
    elif gaps:
        outcome = "Info"
        result = ("Could not check %s, so no verdict is given."
                  % ", ".join(gaps))
        if infos:
            result += " " + " ".join(infos)
    elif infos:
        outcome, result = "Info", " ".join(infos)
    else:
        outcome = "Pass"
        arch = ("an x64 processor"
                if native == MACHINE_AMD64 else "this architecture")
        if os_listed:
            result = ("Windows build %s, %d logical processors and %s meet "
                      "the published requirements." % (build, logical, arch))
        else:
            result = ("%d logical processors and %s meet the published "
                      "requirements. The Windows build was not checked "
                      "against the Windows list, because %s."
                      % (logical, arch,
                         "the Pro release is unknown" if pro_tuple is None
                         else "that list was read for Pro %d.%d and later"
                         % PRO_OS_RELEASE))
            seen.append("The Windows list was not applied.")
    return dict(
        cid="PF-46", category="Hardware", status=outcome, title=title,
        measured=outcome == "Warn" or not gaps, result=result, observed=seen,
        expected="Windows 11 or Windows Server 2019 and later with Desktop "
                 "Experience, an x64 processor with AVX and AVX2, at least "
                 "%d logical processors and %d or more physical cores."
                 % (MIN_LOGICAL_CPUS, MIN_PHYSICAL_CORES),
        impact="" if outcome == "Pass" else
               "Pro is built and tested for this platform. On anything else "
               "it can be slow, unsupported, or missing tools.",
        fix="" if outcome == "Pass" else
            "Compare with Esri's ArcGIS Pro system requirements page. A "
            "change to the operating system or the hardware is a decision "
            "for IT, so prostall does not touch it.")


def decide_roaming(roaming_configured, esri_bytes, esri_files,
                   redirected=(), fslogix=False, citrix=False):
    """PF-26. Pro's settings folder kept on a profile that lives off this disk.

    A roaming profile is copied down at logon and up at logoff, which adds to
    both the logon time and the first-launch delay. A redirected AppData folder
    (redirected is a list of "source = path" lines) puts every settings write
    on the network. Both are Warn, and a Warn beats the Info for a profile
    container (FSLogix, Citrix), because a container is only a place to look.
    """
    title = "Roaming profile"
    esri_line = ("Roaming ESRI folder = %s in %d files"
                 % (format_bytes(esri_bytes), esri_files))
    container = []
    if fslogix:
        container.append("FSLogix profile container attached = True")
    if citrix:
        container.append("Citrix Profile Management policy present = True")
    if roaming_configured is None and not redirected:
        return dict(
            cid="PF-26", category="System", status="Info", measured=False,
            title=title,
            result="Could not check whether this account uses a roaming "
                   "profile.",
            observed=["The roaming profile state could not be read.",
                      esri_line] + container,
            expected="The roaming ESRI folder excluded from the roaming "
                     "profile, or a local profile.",
            fix="Ask IT whether this account uses a roaming profile.")
    expected = ("The roaming ESRI folder excluded from the roaming profile, "
                "or a local profile, and AppData on the local disk.")
    if roaming_configured or redirected:
        parts = []
        if roaming_configured:
            parts.append("This account uses a roaming profile, and it copies "
                         "Pro's settings folder (%s) at every sign-in and "
                         "sign-out." % format_bytes(esri_bytes))
        if redirected:
            parts.append("AppData is on a network path (%s), so Pro reads "
                         "and writes its settings over the network."
                         % ", ".join([r.split(" = ")[0] for r in redirected]))
        return dict(
            cid="PF-26", category="System", status="Warn", title=title,
            result=" ".join(parts),
            observed=["RoamingConfigured = %s"
                      % ("unknown" if roaming_configured is None
                         else roaming_configured)]
                     + list(redirected) + [esri_line] + container,
            expected=expected,
            impact="Sign-in and the first Pro start of the day are slower, "
                   "because the folder is copied down from the server first."
                   if roaming_configured else
                   "Pro's settings, history and favorites are read and "
                   "written over the network, so a slow share slows every "
                   "start and save.",
            fix="Ask IT to exclude the ESRI folders (in AppData\\Roaming and "
                "AppData\\Local) from the roaming profile and from folder "
                "redirection, so they stay on the local disk.")
    if container:
        return dict(
            cid="PF-26", category="System", status="Info", title=title,
            result=" ".join(
                (["FSLogix has attached a profile container for this "
                  "account (profile container stored over SMB)."]
                 if fslogix else [])
                + (["A Citrix Profile Management policy is set, so profile "
                    "sync may be in use."] if citrix else [])),
            observed=["RoamingConfigured = False", esri_line] + container,
            expected=expected,
            impact="If the profile store is slow, Pro's settings and the "
                   "sign-in that loads them are slower too.",
            fix="Ask IT whether the ESRI folders are excluded from the "
                "profile container or sync. prostall does not change it.")
    return dict(
        cid="PF-26", category="System", status="Pass", title=title,
        result="This account does not use a roaming profile, and AppData is "
               "on the local disk.",
        observed=["RoamingConfigured = False",
                  "AppData redirected to a network path = False", esri_line],
        expected=expected)


def decide_symbology(feature_caching):
    """PF-27. Symbology that does not refresh after a field calculation.

    Always Info, and deliberately. No client setting was found that governs
    symbology invalidation after an attribute edit made outside the map, and
    none is invented here. Saying "probably the feature cache" in a verdict
    field would be exactly the guess this tool refuses to make.
    """
    return dict(
        cid="PF-27", category="Display", status="Info",
        title="Map not redrawing after a field calculation",
        result="No setting controls this, so there is nothing to check. "
               "It is a known Pro display issue.",
        observed="ManageFeatureCaching = %s. No client setting was found that "
                 "governs symbology invalidation after an attribute edit made "
                 "outside the map, and none is invented here."
                 % ("<absent>" if feature_caching is None else feature_caching),
        expected="A redraw after a field calculation. The renderer draws from "
                 "the in-memory feature cache, and closing and reopening the "
                 "map pane discards that cache, which is why that workaround "
                 "works.",
        impact="If the map does not update after a field calculation, the "
               "data is still saved: this does not mean the change was lost. "
               "Check the value in the attribute table before treating it as "
               "lost data.",
        fix="If it happens, refresh the map, or close and reopen the map "
            "pane. Report it to Esri with the Pro version (PF-04).")


# ------------------------------------- geoprocessing and database start-up

def major_minor(version):
    """"3.4.2" -> "3.4", or None. A release is compared on these two parts."""
    match = re.match(r"\s*(\d+)\.(\d+)", "%s" % (version or ""))
    return "%s.%s" % match.groups() if match else None


_ARCPY_META = re.compile(r"^arcpy(?:-base)?-(\d+\.\d+)[.\-]", re.IGNORECASE)


def arcpy_version(meta_names):
    """The arcpy release a conda environment holds, from its conda-meta names.

    conda names each installed package's record <name>-<version>-<build>.json,
    so the record says which Pro release the environment was cloned from
    without starting its Python.
    """
    for name in meta_names:
        match = _ARCPY_META.match(name)
        if match and name.lower().endswith(".json"):
            return match.group(1)
    return None


def decide_geoprocessing(pro_version, cache_path, gp_files, python_vars,
                         active_env, clones, history):
    """PF-30. Why Pro sits at "Creating geoprocessing cache".

    Esri builds that cache once per release, and a first build takes seconds
    on a supported machine. One that is rebuilt at every start, or takes
    minutes, has a cause, and the three this reads are the ones Esri names:
    Python variables that point Pro's Python at another installation, an
    environment cloned under an older release, and a third-party package that
    breaks the build. The last cannot be told apart from a working package by
    reading files, so it is named in the fix and not graded.

    The geoprocessing history folder is listed and never graded. Pro writes
    one XML file per tool run when logging is on, and no source ties a long
    folder to a slow start. A report with 1260 log files, no cache file to
    time and no other cause warned that start-up was slowed, off a count.

    pro_version: "3.4" or None. gp_files: [(name, size, age_days)] or None
    when the cache folder could not be read. python_vars: [(scope, name,
    value)]. active_env: the environment Pro is set to use, or None when that
    could not be read. clones: [(name, arcpy release or None)]. history:
    (path, files, bytes) or None when the folder is absent.
    """
    title = "Geoprocessing cache and Python setup"
    if not pro_version and gp_files is None:
        return dict(
            cid="PF-30", category="ArcGISPro", status="Info", measured=False,
            title=title,
            result="Could not check: neither ArcGIS Pro nor its cache folder "
                   "was found.",
            observed="No Pro version in the registry and no local cache "
                     "folder, so the geoprocessing setup could not be read.",
            expected="A readable Pro install and cache folder.",
            fix="Run prostall as the editor, on a machine with ArcGIS Pro "
                "installed.")
    release = major_minor(pro_version)
    stale = [(name, ver) for name, ver in clones
             if release and ver and major_minor(ver) != release]
    active_name = ntpath.basename((active_env or "").rstrip("\\/")) or None
    active_stale = [name for name, _ver in stale
                    if active_name and name.lower() == active_name.lower()]
    problems = []
    if python_vars:
        problems.append("%s set for every program, so Pro's Python can load "
                        "another installation's packages"
                        % " and ".join(sorted(set([n for _s, n, _v
                                                   in python_vars]))))
    if active_stale:
        problems.append("Pro is set to use %s, an environment cloned from an "
                        "older release" % active_stale[0])

    observed = ["Pro release = %s" % (pro_version or "<absent>")]
    if gp_files is None:
        observed.append("%s  <could not list the geoprocessing cache files>"
                        % (cache_path or "<no cache folder>"))
    elif not gp_files:
        observed.append("%s  no geoprocessing cache file yet (g*.cache)"
                        % cache_path)
    else:
        newest = min([age for _n, _s, age in gp_files])
        observed.append("%s  %d geoprocessing cache file(s), %s, newest "
                        "written %.1f day(s) ago"
                        % (cache_path, len(gp_files),
                           format_bytes(sum([s for _n, s, _a in gp_files])),
                           newest))
    for scope, name, value in python_vars:
        observed.append("%s = %s  (%s variable)" % (name, value, scope))
    if not python_vars:
        observed.append("PYTHONPATH, PYTHONHOME, PYTHONSTARTUP: not set")
    observed.append("active environment = %s"
                    % (active_env or "<not recorded in the registry>"))
    for name, ver in clones:
        observed.append("cloned environment %s: arcpy %s%s"
                        % (name, ver or "<unknown>",
                           "  <older release>" if (name, ver) in stale else ""))
    if history:
        observed.append("%s  %d log file(s), %s  (listed, not graded)"
                        % (history[0], history[1], format_bytes(history[2])))

    measured = True
    if problems:
        status = "Warn"
        result = "Geoprocessing start-up is slowed: %s." % "; ".join(problems)
    elif release is None and clones:
        # With no release there is nothing to compare a clone against, so
        # "no stale clone" is a verdict nobody measured.
        status = "Info"
        measured = False
        observed.append("Clone age was not measured this run: no Pro release "
                        "to compare the cloned environments with.")
        result = ("Could not check: the Pro release could not be read, so the "
                  "cloned environments could not be compared with it.")
    elif stale and not active_name:
        status = "Info"
        result = ("An environment cloned from an older release is on this "
                  "machine, and which environment Pro uses could not be read.")
    else:
        status = "Pass"
        result = ("Nothing found that makes Pro rebuild its geoprocessing "
                  "cache.")
    return dict(
        cid="PF-30", category="ArcGISPro", status=status, title=title,
        measured=measured, result=result, observed=observed,
        expected="No Python variables set for every program, Pro using its "
                 "own environment or a clone made under this release, and a "
                 "geoprocessing cache built once per release in seconds.",
        impact="Pro shows \"Creating geoprocessing cache\" at start-up and "
               "geoprocessing tools are slow to open until it finishes. This "
               "is a slow project open, not lost data.",
        fix="With Pro closed, use the scripts in the HTML report: remove the "
            "Python variable, switch Pro back to arcgispro-py3 (or re-clone "
            "it under this release), then move the geoprocessing cache files "
            "aside so Pro builds them once, cleanly. If the wait comes back at "
            "the next start, a third-party package or add-in is the usual "
            "cause: test with add-ins turned off, and see PF-33.",
        autofixable=False)


def decide_odbc(readable, drivers, traces, sql_server_named):
    """PF-31. The SQL Server drivers and ODBC tracing.

    Pro reaches a SQL Server geodatabase through a Microsoft ODBC driver. Esri
    asks for one supported driver, and advises removing an older one that sits
    beside it. Tracing writes every database call to a log file, which turns
    each connection Pro opens at start-up into disk work.

    drivers: installed driver names. traces: [(scope, path)] where tracing is
    on. sql_server_named: a server was given on the SQL Server port.
    """
    title = "Database drivers (ODBC)"
    if not readable:
        return dict(
            cid="PF-31", category="Geodatabase", status="Info", measured=False,
            title=title,
            result="Could not check: the registry could not be read.",
            observed="The ODBC driver list could not be read on this platform.",
            expected="A readable driver list.",
            fix="Run prostall on the Windows workstation itself.")
    sql = [d for d in drivers if "sql server" in d.lower()]
    supported = [d for d in sql if d in ODBC_SUPPORTED]
    older = [d for d in sql if d not in ODBC_SUPPORTED and d != ODBC_BUILTIN]
    problems = []
    if traces:
        problems.append("ODBC tracing is on (%s), so every database call is "
                        "written to a log file"
                        % ", ".join([s for s, _p in traces]))
    if supported and older:
        problems.append("an older SQL Server driver (%s) is installed beside "
                        "the supported one" % ", ".join(older))
    if not supported and sql_server_named:
        problems.append("no supported SQL Server driver is installed (Pro "
                        "needs %s)" % " or ".join(ODBC_SUPPORTED))
    observed = ["SQL Server drivers: %s" % (", ".join(sql) or "<none>"),
                "ODBC tracing: %s" % (", ".join(["on (%s, %s)" % (s, p)
                                                  for s, p in traces])
                                       or "off")]
    if problems:
        status = "Warn"
        result = "Database connections are slowed: %s." % "; ".join(problems)
    elif not supported:
        status = "Info"
        result = ("No supported SQL Server driver is installed. That is fine "
                  "unless the geodatabase is SQL Server.")
    else:
        status = "Pass"
        result = "%s is installed and ODBC tracing is off." % supported[-1]
    return dict(
        cid="PF-31", category="Geodatabase", status=status, title=title,
        result=result, observed=observed,
        expected="One supported driver (%s), no older SQL Server driver "
                 "beside it, and tracing off." % " or ".join(ODBC_SUPPORTED),
        impact="Each connection Pro reopens at start-up waits on the driver, "
               "so a slow driver setup is a slow project open.",
        fix="Turn ODBC tracing off with the script in the HTML report (or in "
            "ODBC Data Sources (64-bit) > Tracing > Stop Tracing Now). Ask IT "
            "to remove an older SQL Server driver, or to install ODBC Driver "
            "18 for SQL Server.",
        autofixable=False)


def decide_dns(host, lookup):
    """PF-32. How long the database server's name takes to resolve.

    DL-10 times the name lookup and the connect together. A lookup that is
    slow on its own is a DNS or VPN problem, and Pro repeats it for every
    connection it opens, so it is split out here.

    lookup: None when no host was given, else (addresses, elapsed_ms, error).
    """
    title = "Name lookup for the database server"
    if not host:
        return dict(
            cid="PF-32", category="Network", status="Skipped", measured=False,
            title=title,
            result="Not checked: no server name was given.",
            observed="No host was given, so nothing was measured this run. "
                     "Network probes are opt-in.",
            expected="A name that resolves quickly.",
            fix="To test it, run prostall again with --sde-server <server "
                "name>.")
    addresses, elapsed, error = lookup
    if addresses is None:
        return dict(
            cid="PF-32", category="Network", status="Info", measured=False,
            title=title,
            result="Could not check: the name %s was not found." % host,
            observed="%s did not resolve after %d ms (%s), so the lookup "
                     "time was not measured this run." % (host, elapsed, error),
            expected="A host name that resolves.",
            fix="Check the spelling and that the VPN is connected.")
    observed = "%s -> %s in %d ms" % (host, ", ".join(addresses[:4]), elapsed)
    if elapsed > DNS_WARN_MS:
        return dict(
            cid="PF-32", category="Network", status="Warn", title=title,
            result="Finding %s on the network took %d ms (should be under "
                   "%d ms)." % (host, elapsed, DNS_WARN_MS),
            observed=observed,
            expected="A lookup well inside %d ms." % DNS_WARN_MS,
            impact="Pro looks the server up for each connection it opens, so "
                   "a slow lookup is paid many times over in a slow project "
                   "open.",
            fix="Give these results to the network team: the DNS servers this "
                "machine uses, or the VPN's, are slow to answer. Connecting by "
                "the server's full name (server.domain) can help.")
    return dict(
        cid="PF-32", category="Network", status="Pass", title=title,
        result="%s was found in %d ms." % (host, elapsed),
        observed=observed,
        expected="A lookup well inside %d ms." % DNS_WARN_MS)


def decide_addins(folders, cache_path, cached):
    """PF-33. Add-ins Pro loads at every start.

    Pro reads each registered add-in folder at start-up, and a folder on a
    share, or one that no longer exists, makes it wait on the network first.
    Add-ins are also the usual third-party cause of a geoprocessing cache that
    is rebuilt at every start.

    folders: [(scope, path, class, exists)]. cache_path: the add-in cache
    folder, or None when the profile could not be found. cached: how many
    add-ins are in it.
    """
    title = "Add-ins loaded at start-up"
    if cache_path is None:
        return dict(
            cid="PF-33", category="ArcGISPro", status="Info", measured=False,
            title=title,
            result="Could not check: the user profile was not found.",
            observed="LOCALAPPDATA was not set, so the add-in cache could not "
                     "be read.",
            expected="A readable add-in cache.",
            fix="Run prostall in the editor's own session.")
    slow = [(s, p) for s, p, cls, ok in folders if cls == "NETWORK" and ok]
    gone = [(s, p) for s, p, _c, ok in folders if not ok]
    observed = ["%s  %d add-in(s) cached" % (cache_path, cached)]
    observed += ["add-in folder (%s): %s  %s%s"
                 % (s, p, cls, "" if ok else "  <not reachable>")
                 for s, p, cls, ok in folders]
    if not folders:
        observed.append("no add-in folders registered")
    problems = []
    if gone:
        problems.append("%d add-in folder(s) cannot be reached (%s)"
                        % (len(gone), ", ".join([p for _s, p in gone])))
    if slow:
        problems.append("%d add-in folder(s) are on a network share (%s)"
                        % (len(slow), ", ".join([p for _s, p in slow])))
    if problems:
        return dict(
            cid="PF-33", category="ArcGISPro", status="Warn", title=title,
            result="Pro waits on the network for add-ins at start-up: %s."
                   % "; ".join(problems),
            observed=observed,
            expected="Add-in folders on this computer, or reachable quickly.",
            impact="Pro reads every add-in folder before it opens, so a slow "
                   "or missing share is a slow start every time.",
            fix="Ask IT to remove the add-in folders that no longer exist, "
                "and to copy add-ins from the share to this computer. If the "
                "add-ins misbehave, the HTML report has a script that moves "
                "the add-in cache aside so Pro rebuilds it.",
            autofixable=False)
    return dict(
        cid="PF-33", category="ArcGISPro", status="Pass", title=title,
        result="%d add-in(s) cached; no add-in folder is on the network."
               % cached,
        observed=observed,
        expected="Add-in folders on this computer, or reachable quickly.",
        impact="If Pro still rebuilds its geoprocessing cache at every start, "
               "an add-in is the usual cause even when its folder is local.")


# ------------------------------------------------ the causes added in 1.6

def as_list(value):
    """A PowerShell JSON answer as a list. One object arrives bare, not listed."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def decide_nic(adapters, error):
    """DL-04. May Windows turn the network adapter off to save power?

    adapters: (name, description, state) per physical adapter that is up,
    where state is Enabled, Disabled, Unsupported, or None when unreadable.

    An adapter whose setting nobody could read keeps the check undetermined,
    even beside an adapter that reads Disabled. Pass on a partial reading is
    a verdict about a device nobody measured.
    """
    title = "Network adapter power saving"
    by_hand = ("Open Device Manager, open each network adapter, and on the "
               "Power Management tab check \"Allow the computer to turn off "
               "this device to save power\".")
    if error is not None:
        return dict(
            cid="DL-04", category="Network", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: the list of network adapters could not "
                   "be read.",
            observed="The adapter list could not be read: %s" % error,
            expected="Allow the computer to turn off this device: Disabled on "
                     "every adapter that carries the database session.",
            fix=by_hand)
    if not adapters:
        return dict(
            cid="DL-04", category="Network", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: no connected network adapter was found.",
            observed="No physical adapter reported up, so the power setting "
                     "could not be determined.",
            expected="At least one physical adapter up.",
            fix=by_hand)
    lines = []
    enabled = []
    unknown = []
    for name, description, state in adapters:
        lines.append("%s [%s] AllowComputerToTurnOffDevice = %s"
                     % (name, description, state or "<unreadable>"))
        if state == "Enabled":
            enabled.append(name)
        elif state not in ("Disabled", "Unsupported"):
            unknown.append(name)
    if enabled:
        return dict(
            cid="DL-04", category="Network", dataloss=True, status="Warn",
            title=title,
            result="Windows is allowed to switch off the network adapter "
                   "(%s) to save power." % ", ".join(enabled),
            observed=lines,
            expected="Disabled on every adapter that carries the database "
                     "session.",
            impact="If Windows switches the adapter off during an edit "
                   "session, Pro loses its connection to the database and "
                   "unsaved edits can be lost.",
            fix="Ask IT (it needs administrator rights) to open Device "
                "Manager > %s > Power Management and clear \"Allow the "
                "computer to turn off this device to save power\"."
                % " and ".join(enabled),
            detail="Adapters to change: %s" % ", ".join(enabled))
    if unknown:
        return dict(
            cid="DL-04", category="Network", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check every adapter: the setting could not be "
                   "read for %s." % ", ".join(unknown),
            observed=lines + ["The setting could not be read for %d adapter(s), "
                              "so a Pass here would be a guess."
                              % len(unknown)],
            expected="A readable setting on every adapter that is up. The "
                     "provider often answers nothing for a docking or USB "
                     "adapter, or when the session is not elevated.",
            fix="Run prostall again as administrator, or check by hand: "
                + by_hand)
    return dict(
        cid="DL-04", category="Network", dataloss=True, status="Pass",
        title=title,
        result="Windows will not switch off any network adapter to save power.",
        observed=lines,
        expected="Disabled or unsupported on every adapter that is up.")


# The timeline row text that marks each kind of event. decide_events tells
# an SMB event, a GPU reset, a low-memory event and a disk error from a Pro
# hang or a dirty shutdown by these prefixes, and counts each kind itself.
SMB_EVENT_PREFIX = "SMB client connectivity event"
SMB_EVENT_LOG = "Microsoft-Windows-SMBClient/Connectivity"
SMB_NEEDS_ADMIN = "SMB connectivity events need an elevated run"
GPU_EVENT_PREFIX = "Display driver stopped responding"
LOW_VM_EVENT_PREFIX = "Windows ran low on virtual memory"
DISK_EVENT_PREFIX = "Disk or file system error"

# Providers and ids for the system-level events. Event ids repeat across
# providers, so every one is matched on both.
LOW_VM_PROVIDER = "Microsoft-Windows-Resource-Exhaustion-Detector"
LOW_VM_EVENT_ID = 2004
DISK_EVENT_IDS = (7, 51, 153)
# Which provider writes Ntfs 98 is UNCONFIRMED, so both names are accepted.
NTFS_PROVIDERS = ("Ntfs", "Microsoft-Windows-Ntfs")
# Event 129 names the storage driver that timed out. The driver list is
# UNCONFIRMED, and the names are listed in full: wevtutil rejects the XPath
# function starts-with ("This operator is unsupported by this
# implementation of the filter"), so a prefix cannot be asked for. Hyper-V
# also writes a 129, so the provider is always part of the match.
STORAGE_PROVIDERS = ("storahci", "stornvme", "storport", "iaStorA",
                     "iaStorAC", "iaStorAVC")
# Levels 1, 2 and 3 are critical, error and warning. Ntfs 98 is usually
# level 4, "volume is healthy", and must not count.
PROBLEM_LEVELS = (1, 2, 3)

# .NET Runtime 1026 holds every field in one unnamed block, whose first line
# names the program. The label in front of it may be localized, so the match
# is on the program name alone.
PRO_EXE_PATTERN = re.compile(r"(?<![\w.-])arcgispro\.exe\b", re.I)
# Resource-Exhaustion-Detector 2004 lists the biggest memory users as Data
# fields. The exact casing of the name is UNCONFIRMED.
PROCESS_NAME_PATTERN = re.compile(r"^Process_\d+_Name$", re.I)


def low_vm_processes(event):
    """The process names an event 2004 lists, as bare file names."""
    return [ntpath.basename(value or "")
            for name, value in event.get("named", {}).items()
            if PROCESS_NAME_PATTERN.match(name)]


def classify_event(log, event):
    """What one event means for the timeline, or None when it is not ours.

    Matched on the provider as well as the id. Event 1002 is also written by
    Winlogon, and a timeline that counted it would report a Pro hang on a
    machine where Pro never hung.
    """
    provider = event["provider"]
    eid = event["id"]
    if log == "Application":
        if provider == ".NET Runtime" and eid == 1026:
            if [d for d in event["data"]
                    if PRO_EXE_PATTERN.search((d or "").strip().split("\n")[0])]:
                return ("ArcGIS Pro crashed on an unhandled .NET exception "
                        "(.NET Runtime 1026)")
            return None
        if not [d for d in event["data"]
                if ntpath.basename(d or "").lower() == "arcgispro.exe"]:
            return None
        if provider == "Application Error" and eid == 1000:
            return "ArcGIS Pro crashed (Application Error 1000)"
        if provider == "Application Hang" and eid == 1002:
            return "ArcGIS Pro hung and was ended (Application Hang 1002)"
        return None
    if log == "System":
        if provider == "Microsoft-Windows-Kernel-Power" and eid == 41:
            return "Windows restarted without a clean shutdown (Kernel-Power 41)"
        if provider == "EventLog" and eid == 6008:
            return "the previous shutdown was unexpected (EventLog 6008)"
        if provider == "Display" and eid == 4101:
            return "%s and was reset (Display 4101)" % GPU_EVENT_PREFIX
        if provider == LOW_VM_PROVIDER and eid == LOW_VM_EVENT_ID:
            named = ""
            if [n for n in low_vm_processes(event)
                    if n.lower() == "arcgispro.exe"]:
                named = "; ArcGISPro.exe was one of the processes it listed"
            return ("%s (Resource-Exhaustion-Detector 2004)%s"
                    % (LOW_VM_EVENT_PREFIX, named))
        if provider == "disk" and eid in DISK_EVENT_IDS:
            return "%s (disk %d)" % (DISK_EVENT_PREFIX, eid)
        if provider in NTFS_PROVIDERS and (
                eid == 55 or (eid == 98 and event["level"] in PROBLEM_LEVELS)):
            return "%s (Ntfs %d)" % (DISK_EVENT_PREFIX, eid)
        if eid == 129 and provider in STORAGE_PROVIDERS:
            return ("%s (%s 129, the storage driver reset the device)"
                    % (DISK_EVENT_PREFIX, provider))
        return None
    if event["level"] in (1, 2, 3):
        return ("%s %d, level %d, uninterpreted"
                % (SMB_EVENT_PREFIX, eid, event["level"]))
    return None


def parse_events(text):
    """The events in one wevtutil XML answer, or None when it is not XML.

    Unparsable output is an unread log, not an empty one: an empty timeline
    off a reply nobody could read is the same lie as a verdict with no
    measurement.
    """
    from xml.etree import ElementTree

    try:
        root = ElementTree.fromstring(text or "")
    except ElementTree.ParseError:
        return None
    out = []
    for node in root.iter(EVENT_NS + "Event"):
        system = node.find(EVENT_NS + "System")
        if system is None:
            continue
        provider = system.find(EVENT_NS + "Provider")
        created = system.find(EVENT_NS + "TimeCreated")
        try:
            eid = int(system.findtext(EVENT_NS + "EventID", "").strip())
            level = int(system.findtext(EVENT_NS + "Level", "0").strip() or 0)
        except ValueError:
            continue
        when = (created.get("SystemTime", "") if created is not None else "")
        out.append({
            "provider": provider.get("Name", "") if provider is not None else "",
            "id": eid,
            "level": level,
            "when": when[:19].replace("T", " "),
            "data": [d.text or "" for d in node.iter(EVENT_NS + "Data")],
            "named": dict([(d.get("Name"), d.text or "")
                           for d in node.iter(EVENT_NS + "Data")
                           if d.get("Name")]),
        })
    return out


def event_kind(what):
    """Which kind of timeline row this is: smb, gpu, lowvm, disk or pro."""
    for kind, prefix in (("smb", SMB_EVENT_PREFIX), ("gpu", GPU_EVENT_PREFIX),
                         ("lowvm", LOW_VM_EVENT_PREFIX),
                         ("disk", DISK_EVENT_PREFIX)):
        if what.startswith(prefix):
            return kind
    return "pro"


# Per kind of serious event: how it is counted in the result, what it means,
# and what to do. A Pro hang or a dirty shutdown is "pro".
EVENT_KIND_TEXT = (
    ("pro", "%d Pro crash, freeze or unexpected shutdown event(s)",
     "These times show when a Pro session ended without saving. A freeze "
     "closed from Task Manager leaves no crash file (DL-09), but it does "
     "leave one of these events.",
     "Compare the times listed under DL-13 with when the editor lost work, "
     "and include them in any support case."),
    ("gpu", "%d display driver reset(s)",
     "Windows reset the graphics driver after it stopped answering, which "
     "can blank or close a map in the middle of drawing.",
     "Install the graphics driver from the card maker's website, not the "
     "older one Windows Update offers."),
    ("lowvm", "%d low virtual memory event(s) (past, not current)",
     "Windows ran out of memory it could promise to programs. Large "
     "geoprocessing is the first thing to fail then, even with free RAM.",
     "Close other large programs while a big job runs, and let Windows "
     "manage the page file (PF-12 shows the commit limit)."),
    ("disk", "%d disk or file system error event(s)",
     "Windows could not read or write a disk reliably. Files saved around "
     "those times can be damaged, and a project on that drive is at risk.",
     "Back up the project now, then ask IT to check the drive's health. The "
     "event text in Event Viewer names the drive."),
)


def decide_events(rows, unreadable, queried, capped, needs_admin=()):
    """DL-13. The wall-clock record of hangs, crashes and dirty shutdowns.

    rows: (when, what). unreadable: (log, reason). queried: the logs that were
    asked, which excludes needs_admin. capped: logs that hit the event cap.
    needs_admin: logs left unread because the run is not elevated; they are
    a note, not a fault, and never count as unreadable. No event is never
    Pass: a hang the editor waits out leaves no event at all, so an empty
    window is absence of evidence. The Application log holds the Pro crash
    and hang events, so an empty timeline with that log unread is not
    measured.
    """
    title = "Crashes and freezes in the Windows event log"
    lines = ["Window: the last %d days, newest first, times in UTC."
             % EVENT_WINDOW_DAYS]
    for log, reason in unreadable:
        lines.append("%s: unreadable (%s)" % (log, reason))
    for log in capped:
        lines.append("%s: capped at %d events, so older ones are not shown"
                     % (log, EVENT_MAX))
    lines.extend(needs_admin)
    serious = [r for r in rows if event_kind(r[1]) != "smb"]
    if rows:
        ordered = sorted(rows, reverse=True)
        lines.extend(["%s  %s" % pair for pair in ordered[:40]])
        if len(ordered) > 40:
            lines.append("... %d more event(s) not listed."
                         % (len(ordered) - 40))
    quiet_note = ("No Pro crash or hang and no dirty shutdown in the logs "
                  "that were read. That is not a clean bill of health: a hang "
                  "the editor waits out leaves no event, and the incident may "
                  "be older than the window.")
    if serious:
        kinds = [event_kind(r[1]) for r in serious]
        found = [entry for entry in EVENT_KIND_TEXT if entry[0] in kinds]
        return dict(
            cid="DL-13", category="System", dataloss=True, status="Warn",
            title=title,
            result="The event log records %s in the last %d days."
                   % (", ".join([entry[1] % kinds.count(entry[0])
                                 for entry in found]), EVENT_WINDOW_DAYS),
            observed=lines,
            expected="No ArcGIS Pro crash or hang, no unexpected shutdown, no "
                     "display driver reset, no low virtual memory event and "
                     "no disk error.",
            impact=" ".join([entry[2] for entry in found]),
            fix=" ".join([entry[3] for entry in found]),
            detail="Sources: Application (Application Error 1000, Application "
                   "Hang 1002, .NET Runtime 1026, all naming ArcGISPro.exe); "
                   "System (Kernel-Power 41, EventLog 6008, Display 4101, "
                   "Resource-Exhaustion-Detector 2004, disk 7, 51 and 153, "
                   "Ntfs 55 and 98, storage driver 129); SMB client "
                   "connectivity warnings and errors, ids printed "
                   "uninterpreted. Disk events are not tied to a drive here, "
                   "because the drive is in message text that Windows "
                   "translates.")
    if len(unreadable) == queried:
        return dict(
            cid="DL-13", category="System", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: the Windows event logs could not be read.",
            observed=lines + ["No log could be read, so the timeline was not "
                              "measured this run."],
            expected="Readable Application and System logs.",
            fix="Open Event Viewer and look in the Application and System "
                "logs for ArcGIS Pro errors and unexpected shutdowns.")
    if any(log == "Application" for log, _reason in unreadable):
        # The Application log holds the Pro crash and hang events. Without it
        # an empty or SMB-only timeline says nothing about Pro.
        return dict(
            cid="DL-13", category="System", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: the Application event log, which records "
                   "Pro crashes and hangs, could not be read.",
            observed=lines + ["Pro crashes and hangs were not measured this "
                              "run."],
            expected="A readable Application log.",
            fix="Open Event Viewer and look in the Application log for "
                "Application Error and Application Hang events naming "
                "ArcGISPro.exe.")
    if rows:
        # SMB events alone say nothing about a Pro hang or a crash. A laptop
        # off the VPN raises them, and a Warn titled "Pro hangs" on that
        # machine is a verdict the logs did not produce.
        return dict(
            cid="DL-13", category="System", dataloss=True, status="Info",
            title=title,
            result="No Pro crash or freeze recorded, only network file-share "
                   "(SMB) connection events.",
            observed=lines + [quiet_note],
            expected="No ArcGIS Pro crash or hang, and no unexpected "
                     "shutdown.",
            impact="Network file-share connection problems can come before a "
                   "freeze on a project stored on a share.",
            fix="Compare these times with when the editor lost work. If a "
                "project is on a network share, see PF-02 and PF-03 too.")
    lines.append(quiet_note)
    return dict(
        cid="DL-13", category="System", dataloss=True, status="Info",
        title=title,
        result="Nothing recorded in the last %d days. This does not rule out "
               "a freeze: one that the editor waited out leaves no event."
               % EVENT_WINDOW_DAYS,
        observed=lines,
        expected="No ArcGIS Pro crash or hang, and no unexpected shutdown.",
        fix="If the lost edits are older than %d days, look for the same "
            "events in an archived log." % EVENT_WINDOW_DAYS)


def decide_smb(config, error, share_projects):
    """PF-02. The SMB client settings, read for the share the projects use.

    Multichannel is on by default. Off, it is a departure worth a line only
    when a recent project actually lives on a share; otherwise the setting
    is recorded for the diff and decides nothing.
    """
    title = "Network file-share (SMB) settings"
    if config is None:
        return dict(
            cid="PF-02", category="Network", status="Info", measured=False,
            title=title,
            result="Could not check: the file-share settings could not be "
                   "read.",
            observed="The SMB client configuration could not be read: %s"
                     % error,
            expected="A readable SMB client configuration.",
            fix="Run Get-SmbClientConfiguration in PowerShell to see them.")
    names = ("EnableMultiChannel", "RequireSecuritySignature",
             "DirectoryCacheLifetime", "FileInfoCacheLifetime",
             "SessionTimeout")
    lines = ["%s = %s" % (n, config.get(n, "<absent>")) for n in names]
    lines.append("recent projects on a share: %d" % share_projects)
    status = "Info"
    if config.get("EnableMultiChannel") is False and share_projects:
        status = "Warn"
    return dict(
        cid="PF-02", category="Network", status=status,
        title=title,
        result=("SMB Multichannel, a Windows feature that speeds up network "
                "shares, is turned off, and %d recent project(s) are on a "
                "share." % share_projects if status == "Warn" else
                "File-share settings were read; nothing unusual found."),
        observed=lines,
        expected="Multichannel on, which is the Windows default, wherever a "
                 "project is opened from a share.",
        impact="Projects on a network share open and save more slowly.",
        fix=("Ask the desktop or network team to turn SMB Multichannel back "
             "on (it is the Windows default). It is a machine-wide setting, "
             "so prostall does not change it." if status == "Warn" else ""))


def decide_share_latency(rows, omitted=0):
    """PF-03. One directory listing on the share each remote project uses.

    rows: (folder, elapsed_ms or None, entries, error). omitted: how many
    share folders the cap left untimed. A folder that could not be listed
    keeps a fast reading from becoming a Pass, the same rule DL-04 follows:
    the unreadable folder is the likely culprit.
    """
    title = "Network share speed"
    if not rows:
        return dict(
            cid="PF-03", category="Network", status="Info",
            title=title,
            result="No recent project is on a network share, so there was "
                   "nothing to time.",
            observed="No recent project lives on a share, so there was no "
                     "share folder to time.",
            expected="Projects on a local disk.")
    lines = []
    timed = []
    for folder, elapsed, entries, error in rows:
        if elapsed is None:
            lines.append("unreadable  %s  (%s)" % (folder, error))
            continue
        timed.append(elapsed)
        lines.append("%6d ms  %d entries  %s" % (elapsed, entries, folder))
    if omitted:
        lines.append("%d more share folder(s) holding a recent project were "
                     "not timed." % omitted)
    if not timed:
        return dict(
            cid="PF-03", category="Network", status="Info", measured=False,
            title=title,
            result="Could not check: no project folder on the share could be "
                   "opened.",
            observed=lines + ["No share folder could be listed, so the latency "
                              "was not measured this run."],
            expected="A listable project folder.",
            fix="Check that the network share opens in File Explorer from "
                "this account.")
    worst = max(timed)
    if worst >= SHARE_LIST_FAIL_MS:
        status = "Fail"
    elif worst >= SHARE_LIST_WARN_MS:
        status = "Warn"
    elif len(timed) < len(rows):
        return dict(
            cid="PF-03", category="Network", status="Info", measured=False,
            title=title,
            result="Could not check every share: at least one project folder "
                   "could not be opened.",
            observed=lines + ["At least one share folder could not be listed, "
                              "so a Pass here would be a guess."],
            expected="A listable project folder.",
            fix="Check that every project folder on the share opens in File "
                "Explorer from this account.")
    else:
        status = "Pass"
    if status == "Pass":
        result = ("Listing a project folder on the share took %d ms, which is "
                  "fine." % worst)
    else:
        result = ("Listing a project folder on the share took %d ms (should be "
                  "under %d ms). Pro does this many times while opening a "
                  "project." % (worst, SHARE_LIST_WARN_MS))
    return dict(
        cid="PF-03", category="Network", status=status,
        title=title, result=result,
        observed=lines,
        expected="One listing of at most %d entries well under %d ms. Pro "
                 "lists folders many times while it opens a project."
                 % (SHARE_LIST_LIMIT, SHARE_LIST_WARN_MS),
        impact="" if status == "Pass" else
               "Every folder Pro opens on the share costs this long, so "
               "projects open slowly.",
        fix="" if status == "Pass" else
            "Copy the project to a folder on this computer for editing (see "
            "DL-05). If it has to stay on the share, give this time to the "
            "network team.")


def _pattern_covers(pattern, target, same_depth=False):
    """Does a Defender exclusion pattern cover this path?

    Segment by segment, because Defender's asterisk in a folder path matches
    exactly one folder, and once the named folders match, everything below is
    covered. A process exclusion names one file, so it must match at the same
    depth.
    """
    def parts(path):
        return [p for p in path.replace("/", "\\").lower().rstrip("\\")
                .split("\\")]
    want = parts(pattern)
    have = parts(target)
    if len(want) > len(have) or (same_depth and len(want) != len(have)):
        return False
    for w, h in zip(want, have):
        rx = "^%s$" % re.escape(w).replace("\\*", ".*").replace("\\?", ".")
        if not re.match(rx, h):
            return False
    return True


def defender_expand(entry, system_env):
    """Expand %NAME% in an exclusion the way Defender does, as LocalSystem.

    An unknown variable stays as written, so it matches nothing rather than
    matching the editor's folder by accident.
    """
    def replace(match):
        return system_env.get(match.group(1).upper(), match.group(0))
    return re.sub(r"%([A-Za-z_()0-9]+)%", replace, entry or "")


def _decide_exclusions(prefs, error, base_paths, pro_exe, system_env):
    """PF-17, the exclusion verdict. Is Defender scanning the folders Pro
    reads and writes most? Only meaningful while Defender is the scanner.

    prefs: the Get-MpPreference fields, or None. The sentinel text an
    unprivileged read gets in place of each list is recognised as unreadable,
    never compared as a path: compared, it reported every baseline folder
    missing on a machine that may already exclude them all.
    """
    title = "Antivirus exclusions (Microsoft Defender)"
    if prefs is None:
        return dict(
            cid="PF-17", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check: the Defender settings could not be read. "
                   "Another antivirus product may be in use.",
            observed="The Defender preferences could not be read: %s. Another "
                     "product may be the scanner here." % error,
            expected="A readable Defender configuration.",
            fix="Ask the security team which antivirus product scans files "
                "on this computer.")
    paths = [p for p in as_list(prefs.get("ExclusionPath")) if p]
    procs = [p for p in as_list(prefs.get("ExclusionProcess")) if p]
    lines = ["DisableRealtimeMonitoring = %s"
             % prefs.get("DisableRealtimeMonitoring")]
    if prefs.get("HideExclusionsFromLocalUsers") is not None:
        # Observed only. Older platforms do not report it, and its
        # documentation is UNCONFIRMED, so it decides nothing.
        lines.append("HideExclusionsFromLocalUsers = %s"
                     % prefs.get("HideExclusionsFromLocalUsers"))
    baseline = (["path     %s" % p for p in base_paths]
                + ["process  %s" % pro_exe])
    shown = [p for p in paths + procs if DEFENDER_SENTINEL.search("%s" % p)]
    shown += [p for p in paths if p not in shown
              and not DEFENDER_PATH_SHAPE.match("%s" % p)]
    if shown:
        return dict(
            cid="PF-17", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check: Defender only shows its exclusions to "
                   "an administrator.",
            observed=lines + ["Defender put \"%s\" where each list should "
                              "be, so what is excluded could not be "
                              "determined. Baseline that would be checked:"
                              % shown[0][:120]]
                     + ["  " + b for b in baseline],
            expected="A read that returns the real lists.",
            impact="This does not mean the exclusions are missing.",
            fix="Run prostall again as administrator, or ask the security "
                "team for the exclusion list. Do not request new exclusions "
                "based on this run: it could not see the existing ones.")
    if prefs.get("DisableRealtimeMonitoring") is True:
        return dict(
            cid="PF-17", category="Security", status="Info",
            title=title,
            result="Defender real-time scanning is off, so its exclusions do "
                   "not matter. Another antivirus product may be scanning "
                   "instead.",
            observed=lines,
            expected="Exclusions decide nothing while real-time scanning is "
                     "off. Another product may be scanning instead.",
            fix="Ask the security team which antivirus product scans files "
                "on this computer.")
    if prefs.get("HideExclusionsFromLocalAdmins") is True and not paths:
        return dict(
            cid="PF-17", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check: a policy hides the Defender exclusion "
                   "list.",
            observed=lines + ["HideExclusionsFromLocalAdmins = True and no "
                              "list came back, so what is excluded could not "
                              "be determined."],
            expected="A read that returns the real lists.",
            fix="Ask the security team for the exclusion list.")
    expanded = [defender_expand(p, system_env) for p in paths
                if "\\:{" not in p]
    missing = [b for b in base_paths
               if not [p for p in expanded if _pattern_covers(p, b)]]
    image = ntpath.basename(pro_exe).lower()
    proc_ok = [p for p in procs
               if ("\\" not in p and p.lower() == image)
               or ("\\" in p and _pattern_covers(defender_expand(p, system_env),
                                                 pro_exe, same_depth=True))]
    lines.append("Configured path exclusions: %d; process exclusions: %d"
                 % (len(paths), len(procs)))
    lines.extend(["  path     %s" % p for p in paths[:20]])
    lines.extend(["  process  %s" % p for p in procs[:20]])
    lines.extend(["NOT EXCLUDED  path     %s" % m for m in missing])
    if not proc_ok:
        lines.append("NOT EXCLUDED  process  %s" % pro_exe)
    gaps = len(missing) + (0 if proc_ok else 1)
    return dict(
        cid="PF-17", category="Security",
        status="Warn" if gaps else "Pass",
        title=title,
        result=("Defender scans %d of the folders or programs ArcGIS Pro "
                "uses most (marked NOT EXCLUDED below)." % gaps if gaps else
                "Defender already skips the folders and program ArcGIS Pro "
                "uses most."),
        observed=lines,
        expected="The Pro install folder and the editor's ESRI folders "
                 "excluded, and ArcGISPro.exe excluded as a process. This "
                 "baseline is this tool's, not an Esri list: review it against "
                 "the organisation's antivirus standard.",
        impact="" if not gaps else
               "Scanning every file Pro opens can make it slow to start and "
               "draw. Confirm this first with the Defender performance "
               "analyzer.",
        fix="" if not gaps else
            "Ask the security team to review the items marked NOT EXCLUDED "
            "under PF-17. Give them full paths, not %APPDATA%: Defender reads "
            "variables as the system account, so %APPDATA% does not point at "
            "the editor's folder. Exclusions are a security decision, so "
            "prostall does not change them.")


# The part of PF-17 that decides whether Defender is the scanner at all. The
# exclusion verdict above is graded only when it is.

# 0x800106ba is the HRESULT Get-MpComputerStatus throws when the Defender
# service is not running, which is what a client with another antivirus gets.
# Only this code and CommandNotFound are read as "not running" and "not
# installed". Any other failure is an unread mode, never a verdict.
DEFENDER_NOT_RUNNING_CODE = "0x800106ba"
SECURITY_CENTER_NO_NAMESPACE = "0x8004100e"


def defender_mode(prefs):
    """(class, raw mode text) of how Defender says it is running.

    Classes: legacy (the status was never asked for), normal, passive (also
    SxS passive and EDR block), not_running, not_installed, unrecognized (a
    string this tool does not know) and unknown (empty, or a read that threw
    something else). The match is on the AMRunningMode enum text, which
    Windows does not localise. The strings "SxS Passive Mode" and "Not
    running" are UNCONFIRMED: no Microsoft page fetched lists them.
    """
    errors = prefs.get("Errors")
    if not isinstance(errors, dict):
        return "legacy", ""
    raw = prefs.get("AMRunningMode")
    raw = raw.strip() if isinstance(raw, str) else ""
    fault = ("%s" % (errors.get("status") or "")).lower()
    if fault:
        # The error id is read, never the message: the message is localised.
        if "commandnotfound" in fault:
            return "not_installed", raw
        if DEFENDER_NOT_RUNNING_CODE in fault:
            return "not_running", raw
        return "unknown", raw
    low = raw.lower()
    if "passive" in low or "edr block" in low:
        return "passive", raw
    if "not running" in low:
        return "not_running", raw
    if "normal" in low:
        return "normal", raw
    return ("unrecognized" if low else "unknown"), raw


def describe_products(raw, path_exists):
    """The Security Center products as dicts, from the decoded productState.

    The state is read from the two masks that were checked on a real machine:
    0xF000 says on (0x1000), snoozed (0x2000), expired (0x3000) or off (0),
    and 0xF0 says whether the signatures are current. The middle-byte rule
    some guides give reads "Windows Defender" 397568 (0x061100) as off. The
    bit layout is community knowledge, UNCONFIRMED by any Microsoft page.
    A single product arrives as a bare object, so the list is normalised.
    path_exists(path) answers for a file path only: an empty path, or a URI
    such as windowsdefender://, is never stale.
    """
    out = []
    for item in as_list(raw):
        if not isinstance(item, dict):
            continue
        state = item.get("productState")
        word, current = "unknown", None
        if isinstance(state, int) and not isinstance(state, bool):
            word = {0x1000: "on", 0x2000: "snoozed", 0x3000: "expired",
                    0: "off"}.get(state & 0xF000, "unknown")
            current = (state & 0xF0) == 0
        path = ("%s" % (item.get("pathToSignedProductExe") or "")
                ).strip().strip('"')
        out.append({
            "name": "%s" % (item.get("displayName") or "unnamed product"),
            "state": word, "current": current,
            "stale": bool(path) and "://" not in path
                     and not path_exists(path),
            "defender": path.lower().startswith("windowsdefender:")})
    return out


def _product_line(product):
    state = product["state"]
    if state in ("on", "off"):
        word = state
    elif state == "unknown":
        word = "state not decoded"
    else:
        word = "not on (%s)" % state
    text = "%s: %s" % (product["name"], word)
    if state == "on" and product["current"] is not None:
        text += (", signatures current" if product["current"]
                 else ", signatures out of date")
    if product["stale"]:
        text += ", its program file is missing (a leftover entry)"
    return text


def _center_lines(prefs, products):
    """Observed lines for the Security Center list, as read."""
    fault = ("%s" % ((prefs.get("Errors") or {}).get("products") or "")).lower()
    if fault:
        if SECURITY_CENTER_NO_NAMESPACE in fault:
            return ["Windows Security Center product list: not applicable "
                    "here (the namespace is absent, as on Windows Server)."]
        return ["Windows Security Center product list: not available (%s)."
                % fault]
    if not products:
        return ["Windows Security Center product list: no product reported."]
    return ["Windows Security Center lists: " + "; ".join(
        [_product_line(p) for p in products])]


def _defender_inactive(prefs, mode, raw, products):
    """PF-17 when Defender is not the scanner. Never Warn, never Fail."""
    title = "Antivirus exclusions (Microsoft Defender)"
    others = [p for p in products if p["state"] == "on" and not p["defender"]]
    active = others or [p for p in products if p["state"] == "on"]
    names = ", ".join([p["name"] for p in active])
    shown = ("<Defender is not installed>" if mode == "not_installed"
             else raw or "<none reported>")
    lines = ["Defender running mode: %s" % shown]
    if prefs.get("DisableRealtimeMonitoring") is not None:
        lines.append("DisableRealtimeMonitoring = %s"
                     % prefs.get("DisableRealtimeMonitoring"))
    lines.extend(_center_lines(prefs, products))
    if mode == "passive":
        result = ("Defender is in passive mode, so its exclusions decide "
                  "nothing. %s Its exclusions cannot be read from here."
                  % ("%s is the product Security Center shows as on."
                     % names if names else
                     "Security Center names no product that is on."))
        fix = ("Ask the security team which product scans files and whether "
               "it excludes the Pro install folder and the editor's ESRI "
               "folders. prostall reads Microsoft Defender's list only.")
    else:
        result = ("Defender is not the scanner here (it is %s). %s"
                  % ("not installed" if mode == "not_installed" else
                     "not running" if mode == "not_running" else
                     "not reporting a running mode",
                     "%s is shown as on." % names if names else
                     "No other product is shown as on."))
        fix = ("Ask the security team which antivirus product scans files "
               "on this computer.")
    return dict(
        cid="PF-17", category="Security", status="Info",
        measured=bool(others) or mode == "passive", title=title,
        result=result, observed=lines,
        expected="Defender exclusions matter only while Defender is the "
                 "active scanner.",
        fix=fix)


def decide_defender(prefs, error, base_paths, pro_exe, system_env,
                    products=None):
    """PF-17. Is Defender scanning the folders Pro reads and writes most?

    Grades the exclusions only while Defender is the active engine. In
    passive, EDR block, not running or not installed it is Info and says
    why. Whatever another antivirus product is installed beside a working
    Defender is named, and never changes the exclusion verdict.

    prefs: the one PowerShell read (see Env.defender_preferences), or None.
    products: describe_products() output. prefs without an Errors key is a
    read that never asked for the running mode: the exclusion verdict stands
    and no mode is claimed.
    """
    products = products or []
    if prefs is None:
        return _decide_exclusions(prefs, error, base_paths, pro_exe,
                                  system_env)
    mode, raw = defender_mode(prefs)
    if mode in ("passive", "not_running", "not_installed", "unknown"):
        return _defender_inactive(prefs, mode, raw, products)
    fault = (prefs.get("Errors") or {}).get("prefs")
    rec = _decide_exclusions(None if fault else prefs, fault or error,
                             base_paths, pro_exe, system_env)
    notes = []
    if mode == "normal":
        notes.append("Defender running mode: %s" % raw)
    if mode == "unrecognized":
        notes.append("Defender reported the running mode %r, which this tool "
                     "does not recognise, so the exclusions are graded as "
                     "if Defender were the scanner." % raw)
    if mode != "legacy":
        notes.extend(_center_lines(prefs, products))
    if prefs.get("DisableScanningNetworkFiles") is not None:
        notes.append("DisableScanningNetworkFiles = %s (read only, not "
                     "graded)" % prefs.get("DisableScanningNetworkFiles"))
    if notes:
        rec["observed"] = _join(rec["observed"]) + "\n" + "\n".join(notes)
    return rec


# ------------------------------------------------ DL-14, Controlled Folder Access

CFA_MODES = {0: "off", 1: "block", 2: "audit",
             3: "block disk modification only",
             4: "audit disk modification only"}
CFA_BLOCKED = 1123
CFA_AUDITED = 1124
CFA_NETWORK_NOTE = ("Microsoft notes that Controlled Folder Access can slow "
                    "down network shares. That is background, not something "
                    "this check measured, and no Esri document covers it.")


def cfa_mode(value):
    """The EnableControlledFolderAccess preference as an int, or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def scrub_profile(path, profile=""):
    """A path with the account name taken out, for a report that gets shared."""
    path = path or ""
    root = (profile or "").rstrip("\\/")
    if root and (path.lower() == root.lower()
                 or path.lower().startswith(root.lower() + "\\")):
        path = "%USERPROFILE%" + path[len(root):]
    return re.sub(r"(?i)^([A-Za-z]:\\Users\\)[^\\]+", r"\1<user>", path)


def cfa_default_folders(profile, documents, public):
    """The folders Controlled Folder Access protects without being told.

    Documents is the real shell folder, because a redirected folder (Known
    Folder Move) is protected where it now lives. The list the cmdlet offers
    for this needs elevation, so it is built here instead.
    """
    out = [documents or ntpath.join(profile, "Documents")] if (
        documents or profile) else []
    if profile:
        out.extend([ntpath.join(profile, n)
                    for n in ("Favorites", "Music", "Pictures", "Videos")])
    out.extend([ntpath.join(public, n)
                for n in ("Documents", "Music", "Pictures", "Videos")])
    return out


def _field_key(name):
    return re.sub(r"[^a-z]", "", (name or "").lower())


def cfa_log(text, error, pro_dirs):
    """The Pro rows of one Defender log reply, as a dict.

    Events 1123 (blocked) and 1124 (audited) only. 1127 and 1128 are writes
    to disk sectors and say nothing about a project save, so they are not
    asked for. EventData is read by Data Name first. The positional fallback
    (Path is the 7th value, Process Name the 8th) is UNCONFIRMED: no 1123
    has been captured, so a row read that way is marked. The User field is
    never read. A row is Pro's when its process is ArcGISPro.exe, or any exe
    under the Pro install folder or a conda folder.
    """
    from xml.etree import ElementTree

    out = {"error": error, "rows": [], "other": 0, "unparsed": 0,
           "total": 0}
    if error is not None:
        return out
    try:
        root = ElementTree.fromstring(text or "")
    except ElementTree.ParseError:
        out["error"] = "the reply was not XML"
        return out
    for node in root.iter(EVENT_NS + "Event"):
        system = node.find(EVENT_NS + "System")
        if system is None:
            continue
        try:
            eid = int(system.findtext(EVENT_NS + "EventID", "").strip())
        except ValueError:
            continue
        if eid not in (CFA_BLOCKED, CFA_AUDITED):
            continue
        out["total"] += 1
        created = system.find(EVENT_NS + "TimeCreated")
        when = (created.get("SystemTime", "") if created is not None else "")
        data = list(node.iter(EVENT_NS + "Data"))
        named = dict([(_field_key(d.get("Name")), d.text or "")
                      for d in data if d.get("Name")])
        path, process = named.get("path"), named.get("processname")
        positional = False
        if (path is None or process is None) and len(data) >= 8:
            path, process = data[6].text or "", data[7].text or ""
            positional = True
        leaf = ntpath.basename(process or "").lower()
        if not leaf:
            out["unparsed"] += 1
        elif leaf == "arcgispro.exe" or (
                leaf.endswith(".exe")
                and [d for d in pro_dirs if _pattern_covers(d, process)]):
            out["rows"].append({"id": eid, "when": when[:19].replace("T", " "),
                                "path": path or "", "process": process,
                                "positional": positional})
        else:
            out["other"] += 1
    return out


def _app_listed(entries, exe, expand):
    """Is this program on the Controlled Folder Access allowed list?

    Entries expand as the user, unlike a Defender exclusion, which expands
    as LocalSystem. Apps trusted by reputation are on no list, so False here
    means "not listed", never "blocked".
    """
    image = ntpath.basename(exe).lower()
    for entry in entries:
        shown = expand(entry)
        if ("\\" not in shown and shown.lower() == image) or (
                "\\" in shown and _pattern_covers(shown, exe,
                                                  same_depth=True)):
            return True
    return False


def decide_cfa(prefs, error, log, defaults, candidates, pro_exe, expand,
               profile):
    """DL-14. Could Controlled Folder Access stop Pro saving a project?

    Fail only on a logged block of a Pro process under mode 1. A visible
    allowed list that now names that program, or a row read by position,
    caps it at Warn. Without a block, mode 1 warns only with "might".
    """
    title = "Controlled Folder Access blocking Pro writes"
    note = CFA_NETWORK_NOTE

    def rec(status, result, lines, measured=True, impact="", fix=""):
        return dict(cid="DL-14", category="Security", dataloss=True,
                    status=status, measured=measured, title=title,
                    result=result, observed=lines,
                    expected="Controlled Folder Access off, or ArcGISPro.exe "
                             "allowed, so project saves are not blocked.",
                    impact=impact, fix=fix, detail=note)

    def unread(why, lines=()):
        return rec("Info", "Could not check: %s" % why,
                   list(lines) + [why],
                   measured=False,
                   fix="Open Windows Security, Virus and threat protection, "
                       "Ransomware protection, and see whether Controlled "
                       "folder access is on.")

    if prefs is None:
        return unread("the Defender settings could not be read (%s)."
                      % error)
    fault = (prefs.get("Errors") or {}).get("prefs")
    if fault:
        return unread("the Defender settings could not be read (%s)."
                      % fault)
    mode = cfa_mode(prefs.get("EnableControlledFolderAccess"))
    if mode not in CFA_MODES:
        return unread("the Controlled Folder Access setting held no mode "
                      "this tool knows.")
    engine, raw = defender_mode(prefs)
    lines = ["Controlled Folder Access mode: %d (%s)" % (mode, CFA_MODES[mode]),
             "Defender running mode: %s" % (raw or "<none reported>")]
    if engine not in ("normal", "passive", "not_running", "not_installed"):
        return unread("Defender did not report a running mode this tool "
                      "recognises, so whether it enforces anything is "
                      "unknown.", lines)
    blocked = [r for r in log["rows"] if r["id"] == CFA_BLOCKED]
    audited = [r for r in log["rows"] if r["id"] == CFA_AUDITED]

    def rows_text(rows, verb):
        return ["%s  %s  %s  wrote  %s" % (r["when"], verb,
                                           scrub_profile(r["process"], profile),
                                           scrub_profile(r["path"], profile))
                for r in rows[:20]]

    why = None
    if engine != "normal":
        why = ("Defender is %s, and it works only while Defender is the "
               "active scanner."
               % ("not installed" if engine == "not_installed" else
                  "not running" if engine == "not_running" else
                  "in passive or EDR block mode"))
    elif (prefs.get("RealTimeProtectionEnabled") is False
          or prefs.get("DisableRealtimeMonitoring") is True):
        why = "Real-time protection is off, and it needs real-time protection."
    elif mode == 0:
        why = "It is set to off (mode 0)."
    elif mode == 3:
        why = ("It is set to block disk modification only: that covers "
               "disk sectors only, and no folder.")
    elif mode == 4:
        why = ("It is set to audit disk modification only: that records "
               "disk sector writes, never a file in a folder.")
    if why:
        if blocked:
            lines.append("Earlier blocks of Pro in the log (nothing is "
                         "enforced now):")
            lines.extend(rows_text(blocked, "blocked"))
        elif log["error"] is not None:
            lines.append("The Defender log was not read, so earlier blocks "
                         "are not listed.")
        return rec("Pass", "Controlled Folder Access is not active. %s" % why,
                   lines)

    if log["error"] is not None:
        return unread("the Defender log could not be read (%s)."
                      % log["error"], lines)
    if log["unparsed"]:
        lines.append("%d block or audit event(s) carried no process name and "
                     "were not matched to Pro." % log["unparsed"])
    if log["total"] >= EVENT_MAX:
        lines.append("The log answered %d events, the cap, so older ones are "
                     "not shown." % EVENT_MAX)
    allowed_raw = [p for p in as_list(
        prefs.get("ControlledFolderAccessAllowedApplications")) if p]
    hidden = (not allowed_raw
              or bool([p for p in allowed_raw
                       if DEFENDER_SENTINEL.search("%s" % p)]))
    allowed = [] if hidden else allowed_raw
    if hidden:
        lines.append("Allowed apps: hidden. Windows shows that list to an "
                     "administrator only, so whether Pro is on it is "
                     "unknown. Apps trusted by reputation are on no list.")
    else:
        lines.append("Allowed apps: %d listed; ArcGISPro.exe %s"
                     % (len(allowed), "is listed" if _app_listed(
                         allowed, pro_exe, expand) else "is not listed"))

    if mode == 2:
        if blocked:
            lines.append("Earlier blocks of Pro in the log (nothing is "
                         "enforced now):")
            lines.extend(rows_text(blocked, "blocked"))
        if audited:
            lines.append("Pro writes Controlled Folder Access would have "
                         "blocked in block mode:")
            lines.extend(rows_text(audited, "audited"))
            return rec("Info",
                       "Audit mode logged %d Pro write(s) that would be "
                       "blocked if enforced." % len(audited), lines,
                       impact="If this mode is switched to block, saves to "
                              "those folders fail.",
                       fix="Before block mode is switched on, ask the "
                           "security team to allow ArcGISPro.exe.")
        return rec("Pass", "Controlled Folder Access is only auditing, and "
                           "logged no Pro write in the last %d days."
                   % EVENT_WINDOW_DAYS, lines)

    if blocked:
        lines.append("Blocks of Pro in the last %d days:" % EVENT_WINDOW_DAYS)
        lines.extend(rows_text(blocked, "blocked"))
        open_rows = [r for r in blocked if hidden
                     or not _app_listed(allowed, r["process"], expand)]
        firm = [r for r in open_rows if not r["positional"]]
        if not open_rows:
            return rec("Warn", "Pro was blocked %d time(s), and the program "
                               "is on the allowed list now. Restart Pro: an "
                               "allowed app takes effect only after it "
                               "restarts." % len(blocked), lines,
                       fix="Restart ArcGIS Pro, then save a project again.")
        if not firm:
            lines.append("UNCONFIRMED layout: these rows were read by "
                         "position, because the event carried no field names.")
            return rec("Warn", "Controlled Folder Access may have blocked "
                               "Pro %d time(s) (UNCONFIRMED layout)."
                       % len(blocked), lines,
                       fix="Open Event Viewer, Microsoft, Windows, Windows "
                           "Defender, Operational, and look at event 1123.")
        return rec("Fail", "Controlled Folder Access blocked ArcGIS Pro "
                           "%d time(s) in the last %d days."
                   % (len(blocked), EVENT_WINDOW_DAYS), lines,
                   impact="A blocked write is a save that failed. The editor "
                          "can lose the work and may see no clear error.",
                   fix="Ask the security team to add ArcGISPro.exe, with its "
                       "full path, to the allowed apps for Controlled "
                       "folder access, then restart Pro. prostall does not "
                       "change Defender settings.")

    if not candidates:
        return unread("no project folder is known to compare with the "
                      "protected folders.", lines)
    protected = list(defaults) + [expand(p) for p in as_list(
        prefs.get("ControlledFolderAccessProtectedFolders"))
        if p and not DEFENDER_SENTINEL.search("%s" % p)]
    exposed = [c for c in candidates
               if [f for f in protected if _pattern_covers(f, c)]]
    lines.append("Projects under a protected folder: %s"
                 % ("; ".join([scrub_profile(c, profile)
                               for c in exposed[:5]]) or "none"))
    if not exposed:
        return rec("Pass", "No recent project or default project folder "
                           "lies under a protected folder.", lines)
    if not hidden and _app_listed(allowed, pro_exe, expand):
        return rec("Pass", "Pro saves under a protected folder, and "
                           "ArcGISPro.exe is on the allowed list.", lines)
    return rec("Warn", "Controlled Folder Access might block Pro when it "
                       "saves to a protected folder. No block is logged, "
                       "but Pro is not shown as allowed.", lines,
               impact="If Windows decides Pro is not trusted, saves to those "
                      "folders fail. Reputation trust is on no list, so this "
                      "may never happen.",
               fix="Ask the security team whether ArcGISPro.exe is allowed "
                   "for Controlled folder access. Watch Event Viewer for "
                   "event 1123.")


# ------------------------------------------------ PF-51, antivirus minifilters

MINIFILTER_LOW = decimal.Decimal("320000")
MINIFILTER_HIGH = decimal.Decimal("330000")
SERVICES_KEY = r"HKLM\SYSTEM\CurrentControlSet\Services"


def altitude_in_range(value):
    """The altitude text when it lies in 320000 up to 329999.x, else None.

    The altitude is a string with a decimal point allowed ("385250.5"), so it
    is read as a Decimal. A DWORD, bytes, an empty string, text that is not a
    number and NaN are all ignored.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        altitude = decimal.Decimal(value.strip())
        # NaN raises InvalidOperation here, and infinity is out of range.
        if MINIFILTER_LOW <= altitude < MINIFILTER_HIGH:
            return value.strip()
    except (decimal.InvalidOperation, TypeError, ValueError):
        pass
    return None


def decide_minifilters(services_seen, found):
    """PF-51. How many filter drivers are registered as antivirus filters?

    found: (service, group, [altitudes]) for each enabled service with an
    instance in the range. Only Services\\<name>\\Instances is read: wcifs
    keeps its instances under Parameters\\Instances at 189xxx, so no
    antivirus filter hides there. Registered is not loaded, and loaded is not
    scanning, so the words used are "registered in the range".
    """
    title = "Antivirus filter drivers registered"
    lines = ["Services read: %d" % services_seen]
    if not services_seen:
        return dict(
            cid="PF-51", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check: no service keys could be read here.",
            observed=lines + ["The Services key listed no subkeys, so the "
                              "filter drivers were not measured."],
            expected="A readable Services key.",
            fix="Run prostall from the editor's own session.")
    lines.extend(["%s  altitude %s%s" % (name, ", ".join(alts),
                                          "  (%s)" % group if group else "")
                  for name, group, alts in found])
    if len(found) < 2:
        return dict(
            cid="PF-51", category="Security", status="Pass", title=title,
            result="%s registered in the antivirus altitude range."
                   % ("One filter driver is" if found else
                      "No filter driver is"),
            observed=lines,
            expected="At most one filter driver registered in the antivirus "
                     "altitude range (320000 to 329999).")
    return dict(
        cid="PF-51", category="Security", status="Info", title=title,
        result="%d filter drivers are registered in the antivirus altitude "
               "range: %s." % (len(found),
                               ", ".join([f[0] for f in found])),
        observed=lines,
        expected="At most one filter driver registered in the antivirus "
                 "altitude range (320000 to 329999).",
        impact="Every file open passes through each filter registered. Two "
               "antivirus-class filters can slow file access, but that is "
               "UNCONFIRMED: no source gives a figure. Defender in passive "
               "mode still registers WdFilter, and a registered driver may "
               "not be loaded.",
        fix="Ask the security team whether both products are meant to be "
            "installed. prostall does not remove a driver.")


def scan_aprx(path, texts, onedrive, network_drives=()):
    """What one project file says about its home folder and its refresh timers.

    texts: (entry name, JSON text) from inside the .aprx. defaultFolder and
    defaultGeoDatabase are resolved against the project folder before they
    are classified: Pro stores "." for a home folder that is the project
    folder itself, and "." on its own is never a share.
    """
    folder = ntpath.dirname(path)
    out = {"path": path, "home": None, "gdb": None, "refresh": [],
           "parsed": 0}

    def walk(node, name):
        if isinstance(node, dict):
            rate = node.get("refreshRate")
            if isinstance(rate, (int, float)) and not isinstance(rate, bool) \
                    and rate > 0:
                out["refresh"].append("%s: %s refreshRate = %s %s"
                                      % (name, node.get("name", "<unnamed>"),
                                         rate,
                                         node.get("refreshRateUnit", "")))
            for value in node.values():
                walk(value, name)
        elif isinstance(node, list):
            for value in node:
                walk(value, name)

    for name, text in texts:
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        out["parsed"] += 1
        if isinstance(doc, dict):
            for key, slot in (("defaultFolder", "home"),
                              ("defaultGeoDatabase", "gdb")):
                raw = doc.get(key)
                if raw and out[slot] is None:
                    full = ntpath.normpath(ntpath.join(folder, raw))
                    out[slot] = (raw, full,
                                 path_class(full, onedrive, network_drives))
        walk(doc, name)
    return out


def decide_aprx(pro_state, projects, omitted=0):
    """PF-22. Layer refresh timers and the default geodatabase, from the .aprx.

    pro_state: "closed", "running" or "unknown". The read is refused unless
    Pro is known to be closed. Reading a project file holds it open, and a
    save that lands while it is held can fail, which would make this
    diagnostic cause the failure it was run to explain. Not knowing whether
    Pro runs refuses it too.

    projects: dicts from scan_aprx, or {"path", "error"} for one that could
    not be opened, each with "truncated". omitted: how many older recent
    projects the cap left unread.
    """
    title = "Layer refresh timers and default geodatabase"
    if pro_state != "closed":
        return dict(
            cid="PF-22", category="ArcGISPro", status="Info", measured=False,
            title=title,
            result="Not checked: %s, and reading the project file while Pro "
                   "might save it is not safe."
                   % ("ArcGIS Pro is open" if pro_state == "running"
                      else "prostall could not tell whether ArcGIS Pro is "
                           "open"),
            observed="No project file was opened: %s, and reading one holds "
                     "it open while Pro may be saving it. The project file "
                     "was not measured this run."
                     % ("ArcGIS Pro is running" if pro_state == "running"
                        else "whether ArcGIS Pro is running was not "
                             "determined"),
            expected="Pro closed, so the project can be read without "
                     "contending with a save.",
            fix="Close ArcGIS Pro and run prostall again. Until then, check "
                "each layer's refresh interval in its Properties.")
    if not projects:
        return dict(
            cid="PF-22", category="ArcGISPro", status="Info", measured=False,
            title=title,
            result="Could not check: no recent project was found to read.",
            observed="No recent project was found, so no project file was "
                     "read.",
            expected="A recent project to read.",
            fix="Check each layer's refresh interval in its Properties.")
    lines = []
    hits = []
    remote_gdb = []
    incomplete = []
    for p in projects:
        if p.get("error") or not p.get("parsed"):
            incomplete.append(p["path"])
            lines.append("unreadable  %s  (%s)"
                         % (p["path"], p.get("error")
                            or "no JSON document inside, which is the layout "
                               "of an older release"))
            continue
        lines.append(p["path"])
        for label, slot in (("home folder", "home"),
                            ("default gdb", "gdb")):
            value = p.get(slot)
            if value is None:
                lines.append("   %-12s: <absent>" % label)
                continue
            lines.append("   %-12s: %s -> %s  [%s]" % (label, value[0],
                                                      value[1], value[2]))
            if slot == "gdb" and value[2] != "LOCAL":
                remote_gdb.append(value[1])
        for hit in p["refresh"]:
            hits.append(hit)
            lines.append("   refresh     : %s" % hit)
        if p.get("truncated"):
            incomplete.append(p["path"])
            lines.append("   scan capped, so this project was not read in "
                         "full")
    if omitted:
        lines.append("%d older recent project(s) were not read." % omitted)
    found = []
    steps = []
    if hits:
        found.append("%d layer(s) refresh on a timer" % len(hits))
        steps.append("In each layer listed under PF-22, open Properties and "
                     "clear the refresh interval.")
    if remote_gdb:
        found.append("the default geodatabase is on a network drive or in "
                     "OneDrive")
        steps.append("Point the project's default geodatabase at a folder on "
                     "this computer.")
    if found:
        status = "Warn"
        result = "In the recent projects, %s." % " and ".join(found)
    elif incomplete:
        status = "Info"
        result = ("Could not read every project file in full; no refresh "
                  "timers were found in the parts that were read.")
    else:
        status = "Pass"
        result = ("No layer refreshes on a timer, and the default "
                  "geodatabase is on this computer.")
    return dict(
        cid="PF-22", category="ArcGISPro", status=status, title=title,
        result=result,
        observed=lines,
        expected="No layer on a refresh timer against a slow source, and the "
                 "default geodatabase on a local disk.",
        impact="" if status != "Warn" else
               "A layer with a refresh timer re-queries its data every few "
               "seconds even when nobody touches the map, which feels like the "
               "project freezing. A default geodatabase on a network share "
               "slows every geoprocessing tool.",
        fix=" ".join(steps + ["prostall never edits the project file."])
            if steps else "",
        detail=("Not read in full: " + "; ".join(incomplete)) if incomplete
               else "Every project listed was read in full.")


# =============================================================================
# THE PLATFORM SURFACE. Every read the checks make goes through one object, so
# the whole diagnostic can be driven from a stand-in machine in the self-test.
# =============================================================================

Entry = collections.namedtuple("Entry", "path name size mtime attrs isdir")

# Files-On-Demand marks a dehydrated item with one of these attributes. Pro
# stalls on every recall when geodatabase component files carry them.
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
# FILE_ATTRIBUTE_REPARSE_POINT (0x400) is deliberately absent: it marks any
# junction or symbolic link, and a hydrated placeholder needs no download.
PLACEHOLDER_ATTRS = (FILE_ATTRIBUTE_RECALL_ON_OPEN
                     | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)

HIVES = ("HKCU", "HKLM", "HKCR", "HKU")


def stamp(epoch):
    """UTC timestamp for a report line.

    UTC, not local time, everywhere. The report exists to be diffed against a
    known-good workstation, and two machines in different time zones would
    otherwise disagree on every line that carries a date.
    """
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(epoch))


def decode_output(raw, oem="oem"):
    """Text of a child's output bytes, whatever codepage it was written in.

    UTF-8 (with or without a BOM) is taken when the bytes are valid UTF-8.
    Anything else is the console's OEM codepage: Windows PowerShell and
    wevtutil write that to a pipe when the UTF-8 switch did not take. The
    'oem' codec exists on Windows only, so elsewhere it falls back to
    replacement characters rather than a traceback.
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode(oem, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def without_psmodulepath(environ):
    """A copy of the environment minus PSModulePath, whatever its case.

    A child of PowerShell 7 inherits PowerShell 7's module path, and Windows
    PowerShell started from an intermediate process like this one then loads
    PowerShell 7's modules. Windows upper-cases the key, so a plain
    pop("PSModulePath") would miss it.
    """
    return dict((k, v) for k, v in environ.items()
                if k.upper() != "PSMODULEPATH")


def powershell_reason(env, error):
    """The reason a PowerShell read failed, naming Constrained Language Mode.

    The mode comes from its own read of an enum string, never from the
    wording of the error, which is localized. Whether the in-box modules the
    probes use load under a real WDAC or AppLocker policy is UNCONFIRMED, so
    the text says the mode can block the read, not that it did.
    """
    if env.language_mode() == "ConstrainedLanguage":
        return ("%s (PowerShell is in Constrained Language Mode (CLM), which "
                "can block this read)" % error)
    return error


def power_capabilities_type():
    """The SYSTEM_POWER_CAPABILITIES structure of winnt.h, 76 bytes.

    The caller reads fields by name, so no offset is counted by hand.
    """
    import ctypes

    class Capabilities(ctypes.Structure):
        _fields_ = ([(n, ctypes.c_ubyte) for n in (
            "PowerButtonPresent", "SleepButtonPresent", "LidPresent",
            "SystemS1", "SystemS2", "SystemS3", "SystemS4", "SystemS5",
            "HiberFilePresent", "FullWake", "VideoDimPresent",
            "ApmPresent", "UpsPresent", "ThermalControl",
            "ProcessorThrottle", "ProcessorMinThrottle",
            "ProcessorMaxThrottle", "FastSystemS4", "Hiberboot",
            "WakeAlarmPresent", "AoAc", "DiskSpinDown",
            "HiberFileType", "AoAcConnectivitySupported")]
            + [("spare3", ctypes.c_ubyte * 6),
               ("SystemBatteriesPresent", ctypes.c_ubyte),
               ("BatteriesAreShortTerm", ctypes.c_ubyte),
               ("BatteryScale", ctypes.c_uint32 * 6)]
            + [(n, ctypes.c_uint32) for n in (
                "AcOnLineWake", "SoftLidWake", "RtcWake",
                "MinDeviceWakeState", "DefaultLowLatencyWake")])

    return Capabilities


def parse_tasklist_pids(text, image):
    """PIDs from `tasklist /FO CSV /NH` output, for one image name.

    Reads columns, never words: the message tasklist prints when nothing
    matches is localized, and a row is only a row when column 1 is the image
    and column 2 is a number.
    """
    pids = []
    for row in csv.reader(text.splitlines()):
        if (len(row) >= 2 and row[0].lower() == image.lower()
                and row[1].strip().isdigit()):
            pids.append(int(row[1]))
    return pids


def count_core_records(buf):
    """Core records in a GetLogicalProcessorInformationEx(RelationProcessorCore)
    buffer, or None when the buffer is malformed or holds none.

    Each record starts with Relationship and Size (two DWORDs), and Size is the
    only safe way to reach the next one: the records are not a fixed length.
    """
    count = offset = 0
    while offset < len(buf):
        if offset + 8 > len(buf):
            return None
        relationship, size = struct.unpack_from("<II", buf, offset)
        if size < 8 or offset + size > len(buf):
            return None
        if relationship == 0:
            count += 1
        offset += size
    return count or None


class Env(object):
    """Reads the real machine. Off Windows every Windows-only read says so.

    Nothing here decides anything. A method that cannot answer returns None or
    an empty result, and the decision function above it turns that into an
    undetermined record rather than a verdict.
    """

    windows = (os.name == "nt")

    def now(self):
        return time.time()

    def getenv(self, name):
        return os.environ.get(name)

    def username(self):
        return (os.environ.get("USERNAME") or os.environ.get("USER")
                or "<unknown>")

    def registry_readable(self):
        """Whether a registry read can mean anything on this platform.

        Absent and unreadable are different answers, and a check that cannot
        tell them apart reports a missing setting on a machine that has one.
        """
        return self.windows

    def elevated(self):
        if not self.windows:
            return False
        try:
            import ctypes   # imported here so a non-Windows run never loads it
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    # -- registry ----------------------------------------------------------

    def _open_key(self, path):
        import winreg   # imported here so --self-test and a Linux run never
                        # need it
        hive_name, sub = path.split("\\", 1)
        hive = {"HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE,
                "HKCR": winreg.HKEY_CLASSES_ROOT,
                "HKU": winreg.HKEY_USERS}[hive_name.upper()]
        return winreg.OpenKey(hive, sub, 0,
                              winreg.KEY_READ | winreg.KEY_WOW64_64KEY)

    def reg(self, path, name):
        """One registry value, or None when the key or the value is absent.

        Absent is a normal, reportable outcome here, so it is a return value
        and not an exception.
        """
        if not self.windows:
            return None
        try:
            import winreg
            key = self._open_key(path)
            try:
                return winreg.QueryValueEx(key, name)[0]
            finally:
                key.Close()
        except Exception:
            return None

    def reg_subkeys(self, path):
        """The immediate subkey names, or an empty list."""
        if not self.windows:
            return []
        out = []
        try:
            import winreg
            key = self._open_key(path)
            try:
                index = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(key, index))
                    except OSError:
                        break
                    index += 1
            finally:
                key.Close()
        except Exception:
            return []
        return out

    def reg_values(self, path):
        """Every value under one key as {name: data}, or an empty dict."""
        if not self.windows:
            return {}
        out = {}
        try:
            import winreg
            key = self._open_key(path)
            try:
                index = 0
                while True:
                    try:
                        name, data, _kind = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    out[name] = data
                    index += 1
            finally:
                key.Close()
        except Exception:
            return {}
        return out

    def reg_write(self, path, name, value):
        """Write one string value. Only reached from --apply."""
        import winreg
        hive_name, sub = path.split("\\", 1)
        hive = {"HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive_name.upper()]
        key = winreg.CreateKeyEx(hive, sub, 0, winreg.KEY_SET_VALUE)
        try:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        finally:
            key.Close()

    # -- filesystem --------------------------------------------------------

    def isdir(self, path):
        try:
            return bool(path) and os.path.isdir(path)
        except OSError:
            return False

    def dir_state(self, path):
        """"dir", "absent" or "unreadable". isdir cannot tell these apart.

        Another user's profile is unreadable to a standard account, and an
        unreadable folder is not an empty one.
        """
        try:
            return "dir" if stat.S_ISDIR(os.stat(path).st_mode) else "absent"
        except (FileNotFoundError, NotADirectoryError):
            return "absent"
        except (OSError, ValueError):
            return "unreadable"

    def isfile(self, path):
        try:
            return bool(path) and os.path.isfile(path)
        except OSError:
            return False

    def subdirs(self, path):
        """Immediate subdirectory names, newest first is not promised."""
        if not self.isdir(path):
            return []
        try:
            return sorted([n for n in os.listdir(path)
                           if os.path.isdir(os.path.join(path, n))])
        except OSError:
            return []

    def scan(self, root, depth=3, limit=5000):
        """Depth-bounded walk. Returns (entries, unreadable, truncated).

        Bounded on purpose: a full recursive walk of a synced profile is
        minutes slow and can itself trigger the hydration of every file it
        touches, which is the condition the caller is trying to measure.

        The walk reports the folders it could not open. A scanner that returns
        nothing for a folder it could not read tells you the tree is clean when
        it has no idea, which is the same lie as a verdict with no measurement.

        truncated is True when the limit stopped the walk with an entry still
        waiting. A caller that reports "nothing found" must check it, or the
        cap becomes a silent clean bill of health.
        """
        entries = []
        unreadable = []
        if not self.isdir(root):
            return entries, unreadable, False
        base = root.rstrip("\\/").count(os.sep)
        for folder, dirs, names in os.walk(root,
                                           onerror=lambda e: unreadable.append(
                                               "%s: %s" % (getattr(e, "filename",
                                                                   root), e))):
            children = list(dirs)
            # The names are captured BEFORE the prune. Clearing dirs is what
            # stops os.walk descending, and it also empties the list this loop
            # is about to read, so the deepest level came back with its files
            # but without its folders.
            if folder.rstrip("\\/").count(os.sep) - base + 1 >= depth:
                dirs[:] = []
            for name in children + list(names):
                if len(entries) >= limit:
                    return entries, unreadable, True
                path = os.path.join(folder, name)
                try:
                    st = os.stat(path)
                except OSError as exc:
                    unreadable.append("%s: %s" % (path, exc))
                    continue
                entries.append(Entry(path, name, st.st_size, st.st_mtime,
                                     getattr(st, "st_file_attributes", 0),
                                     os.path.isdir(path)))
        return entries, unreadable, False

    def read_text(self, path):
        """File contents, or None. Never called on a connection file."""
        try:
            handle = open(path, "rb")
        except (OSError, IOError):
            return None
        try:
            return handle.read().decode("utf-8", "replace")
        finally:
            handle.close()

    def read_bytes(self, path, limit):
        """At most limit bytes of a file, or None."""
        try:
            with open(path, "rb") as handle:
                return handle.read(limit)
        except (OSError, IOError):
            return None

    def stat_file(self, path):
        """(mtime, attributes) of a file, or None. Never reads its contents,
        so it does not download an online-only file."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        return st.st_mtime, getattr(st, "st_file_attributes", 0)

    def rename(self, src, dst):
        os.rename(src, dst)

    def open_file(self, path):
        """Open a file with its default program. None, or why it could not.

        Off Windows it opens only when there is a desktop to open it on: with
        no display, a text-mode browser could take over the terminal.
        """
        path = os.path.abspath(path)
        try:
            if self.windows:
                os.startfile(path)
                return None
            if sys.platform == "darwin":
                argv = ["open", path]
            elif self.getenv("DISPLAY") or self.getenv("WAYLAND_DISPLAY"):
                argv = ["xdg-open", path]
            else:
                return "there is no desktop session to open it in"
            import subprocess
            devnull = open(os.devnull, "wb")
            subprocess.Popen(argv, stdout=devnull, stderr=devnull)
            return None
        except (OSError, AttributeError) as exc:
            return "%s" % exc

    # -- processes, hardware, network --------------------------------------

    def session_id(self):
        """This process's Windows session number, or None when unreadable."""
        if not self.windows:
            return None
        try:
            import ctypes   # imported here so a non-Windows run never loads it
            session = ctypes.c_ulong()
            if not ctypes.windll.kernel32.ProcessIdToSessionId(
                    os.getpid(), ctypes.byref(session)):
                return None
            return session.value
        except Exception:
            return None

    def processes(self, image):
        """Lines for every process with this image name in this session.

        None when the list could not be read: off Windows, no session number,
        or tasklist failed. An empty list means tasklist ran and found none.

        tasklist lists every session. On a terminal server another editor's Pro
        is not this editor's, so rows are kept only for this session. The CSV
        form has the same columns in every language: image name, PID, session
        name, session number, memory. Its header and its "no tasks" message
        are localized, which is why neither is matched.
        """
        session = self.session_id()
        if session is None:
            return None
        try:
            import csv
            import subprocess   # imported here so a plain run never spawns it
            out = subprocess.check_output(
                ["tasklist", "/FI", "IMAGENAME eq %s" % image,
                 "/FO", "CSV", "/NH"], stderr=subprocess.STDOUT)
            text = out.decode("utf-8", "replace")
            rows = list(csv.reader(text.splitlines()))
        except Exception:
            return None
        return [" ".join(row) for row in rows
                if len(row) >= 4 and row[0].lower() == image.lower()
                and row[3].strip() == str(session)]

    def memory(self):
        """(total_gb, free_gb), or (None, None) when it cannot be read.

        total_gb is the installed memory when Windows reports it. The usable
        figure that GlobalMemoryStatusEx gives excludes what firmware and an
        integrated GPU reserve, so 16 GB installed reads about 15.7. Some
        virtual machines report no installed figure, and then the usable one
        stands in.
        """
        if not self.windows:
            return None, None
        try:
            import ctypes

            class MemoryStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong),
                            ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = MemoryStatus()
            status.dwLength = ctypes.sizeof(MemoryStatus)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(
                    ctypes.byref(status)):
                return None, None
            gb = float(1024 ** 3)
            total = status.ullTotalPhys / gb
            try:
                installed_kb = ctypes.c_ulonglong(0)
                if (ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(
                        ctypes.byref(installed_kb)) and installed_kb.value):
                    total = installed_kb.value / 1024.0 ** 2
            except Exception:
                pass
            return total, status.ullAvailPhys / gb
        except Exception:
            return None, None

    def perf_info(self):
        """The system commit figures in bytes, or None when unreadable.

        GetPerformanceInfo, not the page-file fields of GlobalMemoryStatusEx:
        those are the smaller of the system and the calling process.
        """
        if not self.windows:
            return None
        try:
            import ctypes
            from ctypes import wintypes

            class PerformanceInfo(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD),
                            ("CommitTotal", ctypes.c_size_t),
                            ("CommitLimit", ctypes.c_size_t),
                            ("CommitPeak", ctypes.c_size_t),
                            ("PhysicalTotal", ctypes.c_size_t),
                            ("PhysicalAvailable", ctypes.c_size_t),
                            ("SystemCache", ctypes.c_size_t),
                            ("KernelTotal", ctypes.c_size_t),
                            ("KernelPaged", ctypes.c_size_t),
                            ("KernelNonpaged", ctypes.c_size_t),
                            ("PageSize", ctypes.c_size_t),
                            ("HandleCount", wintypes.DWORD),
                            ("ProcessCount", wintypes.DWORD),
                            ("ThreadCount", wintypes.DWORD)]

            func = ctypes.WinDLL("kernel32").K32GetPerformanceInfo
            func.argtypes = [ctypes.POINTER(PerformanceInfo), wintypes.DWORD]
            func.restype = wintypes.BOOL
            info = PerformanceInfo()
            if not func(ctypes.byref(info), ctypes.sizeof(info)):
                return None
            page = info.PageSize
            return {"commit_total": info.CommitTotal * page,
                    "commit_limit": info.CommitLimit * page,
                    "commit_peak": info.CommitPeak * page,
                    "physical_total": info.PhysicalTotal * page}
        except Exception:
            return None

    def disk(self, root):
        """(total_bytes, free_bytes) for a volume, or None."""
        try:
            import shutil
            usage = shutil.disk_usage(root)
            return usage.total, usage.free
        except Exception:
            return None

    def _power_scheme(self):
        """(guid, name, personality, overlay) through powrprof, or None.

        personality is None when its value could not be read, and overlay is
        None when Windows 10 has no such call or no overlay is active. Read
        only, and it needs no administrator rights unless policy restricts
        it. LocalFree on the GUID pointer follows the documented pattern of
        the Power* calls that allocate; the page for PowerGetActiveScheme was
        not reachable, so that rule is UNCONFIRMED.
        """
        try:
            import ctypes
            import uuid

            class Guid(ctypes.Structure):
                _fields_ = [("Data1", ctypes.c_uint32),
                            ("Data2", ctypes.c_uint16),
                            ("Data3", ctypes.c_uint16),
                            ("Data4", ctypes.c_ubyte * 8)]

            def guid_of(text):
                out = Guid()
                ctypes.memmove(ctypes.byref(out), uuid.UUID(text).bytes_le, 16)
                return out

            def guid_text(value):
                return str(uuid.UUID(bytes_le=bytes(bytearray(value))))

            powrprof = ctypes.WinDLL("powrprof")
            kernel = ctypes.WinDLL("kernel32")
            pointer = ctypes.POINTER(Guid)()
            if powrprof.PowerGetActiveScheme(None, ctypes.byref(pointer)):
                return None
            scheme = Guid()
            ctypes.memmove(ctypes.byref(scheme), pointer, 16)
            kernel.LocalFree(pointer)

            size = ctypes.c_uint32(0)
            powrprof.PowerReadFriendlyName(None, ctypes.byref(scheme), None,
                                           None, None, ctypes.byref(size))
            buffer = ctypes.create_string_buffer(size.value)
            name = None
            if size.value and not powrprof.PowerReadFriendlyName(
                    None, ctypes.byref(scheme), None, None, buffer,
                    ctypes.byref(size)):
                name = buffer.raw.decode("utf-16-le").rstrip("\0")

            value = ctypes.c_uint32(0)
            no_subgroup = guid_of("fea3413e-7e05-4911-9a71-700331f1c294")
            personality_setting = guid_of(
                "245d8541-3943-4422-b025-13a784f679b7")
            personality = None
            if not powrprof.PowerReadACValueIndex(
                    None, ctypes.byref(scheme), ctypes.byref(no_subgroup),
                    ctypes.byref(personality_setting), ctypes.byref(value)):
                personality = value.value

            overlay = None
            overlay_call = getattr(powrprof,
                                   "PowerGetEffectiveOverlayScheme", None)
            active = Guid()
            if (overlay_call is not None
                    and not overlay_call(ctypes.byref(active))
                    and any(bytearray(active))):
                overlay = guid_text(active)
            return guid_text(scheme), name, personality, overlay
        except Exception:
            return None

    def _power_capabilities(self):
        """(aoac, batteries) from SYSTEM_POWER_CAPABILITIES, or (None, None).

        aoac is True on a machine with the low-power idle (Modern Standby)
        model, a proxy for Modern Standby and not an exact test.
        """
        try:
            import ctypes

            caps = power_capabilities_type()()
            # SystemPowerCapabilities is information level 4.
            if ctypes.WinDLL("powrprof").CallNtPowerInformation(
                    4, None, 0, ctypes.byref(caps), ctypes.sizeof(caps)):
                return None, None
            return bool(caps.AoAc), bool(caps.SystemBatteriesPresent)
        except Exception:
            return None, None

    def _oem_codec(self):
        """The code page powercfg prints in. A console tool does not use the
        ANSI page, so decoding its text as UTF-8 garbles every accent."""
        import ctypes
        return "cp%d" % ctypes.windll.kernel32.GetOEMCP()

    def _powercfg_scheme(self):
        """(guid, name) from powercfg, or (None, None).

        The label before the GUID is localized, so the GUID is found by its
        shape. The name is the rest of the line, because a plan name may
        itself contain parentheses.
        """
        try:
            import subprocess
            out = subprocess.check_output(["powercfg", "/getactivescheme"],
                                          stderr=subprocess.STDOUT)
            text = out.decode(self._oem_codec(), "replace")
        except Exception:
            return None, None
        match = re.search(
            r"([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})"
            r"[^(\r\n]*(?:\((.*)\))?", text)
        if not match:
            return None, None
        return match.group(1), (match.group(2) or "").strip()

    def power_plan(self):
        """(guid, name, personality, aoac, batteries, overlay).

        Every part is None when it could not be read. powrprof is the first
        source. powercfg is the second, and gives no personality or overlay.
        """
        if not self.windows:
            return (None,) * 6
        aoac, batteries = self._power_capabilities()
        scheme = self._power_scheme()
        if scheme:
            guid, name, personality, overlay = scheme
            return guid, name, personality, aoac, batteries, overlay
        guid, name = self._powercfg_scheme()
        return guid, name, None, aoac, batteries, None

    def virtual_machine(self):
        """True on a hypervisor guest, False on hardware, None unreadable."""
        return is_virtual_machine(self.reg(BIOS_KEY, "SystemManufacturer"),
                                  self.reg(BIOS_KEY, "SystemProductName"))

    def power_status(self):
        """(ACLineStatus, SystemStatusFlag) from GetSystemPowerStatus, or None.

        ACLineStatus is 0 battery, 1 mains, 255 unknown. SystemStatusFlag 1
        means Battery saver is on (Windows 10 and later).
        """
        if not self.windows:
            return None
        try:
            import ctypes

            class PowerStatus(ctypes.Structure):
                _fields_ = [("ACLineStatus", ctypes.c_ubyte),
                            ("BatteryFlag", ctypes.c_ubyte),
                            ("BatteryLifePercent", ctypes.c_ubyte),
                            ("SystemStatusFlag", ctypes.c_ubyte),
                            ("BatteryLifeTime", ctypes.c_ulong),
                            ("BatteryFullLifeTime", ctypes.c_ulong)]

            status = PowerStatus()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(
                    ctypes.byref(status)):
                return None
            return status.ACLineStatus, status.SystemStatusFlag
        except Exception:
            return None

    def process_power(self, image):
        """[(pid, priority_class, ecoqos)] for this image in this session.

        None when the process list could not be read. A process whose state
        could not be opened comes back as (pid, None, None), never as a normal
        one. A process in another logon session is left out. ecoqos is None
        when the read failed: Microsoft documents GetProcessInformation for
        this as unsupported, so a failure says nothing about throttling.
        """
        if not self.windows:
            return None
        try:
            import subprocess
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH", "/FI",
                 "IMAGENAME eq %s" % image], stderr=subprocess.STDOUT)
            pids = parse_tasklist_pids(out.decode("utf-8", "replace"), image)
            import ctypes
            kernel = ctypes.windll.kernel32
            kernel.OpenProcess.restype = ctypes.c_void_p   # a 64-bit handle
            kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int,
                                           ctypes.c_ulong]
            kernel.GetPriorityClass.argtypes = [ctypes.c_void_p]
            kernel.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel.ProcessIdToSessionId.argtypes = [
                ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
            mine = ctypes.c_ulong()
            if not kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(mine)):
                return None
            found = []
            for pid in pids:
                session = ctypes.c_ulong()
                if not kernel.ProcessIdToSessionId(pid, ctypes.byref(session)):
                    found.append((pid, None, None))
                elif session.value == mine.value:
                    found.append(self._process_state(kernel, ctypes, pid))
            return found
        except Exception:
            return None

    @staticmethod
    def _process_state(kernel, ctypes, pid):
        """(pid, priority_class, ecoqos) for one process, closing its handle."""
        handle = kernel.OpenProcess(0x1000, False, pid)   # QUERY_LIMITED
        if not handle:
            return pid, None, None
        try:
            priority = kernel.GetPriorityClass(handle) or None

            class ThrottleState(ctypes.Structure):
                _fields_ = [("Version", ctypes.c_ulong),
                            ("ControlMask", ctypes.c_ulong),
                            ("StateMask", ctypes.c_ulong)]

            state = ThrottleState(1, 0, 0)
            getter = getattr(kernel, "GetProcessInformation", None)
            ecoqos = None
            if getter is not None and getter(
                    handle, 4, ctypes.byref(state), ctypes.sizeof(state)):
                ecoqos = bool(state.ControlMask & 1 and state.StateMask & 1)
            return pid, priority, ecoqos
        finally:
            kernel.CloseHandle(handle)

    def windows_build(self):
        """(build, ubr, installation_type, edition_id), or None.

        Read from the 64-bit registry view. ProductName is never used: it
        still says Windows 10 on Windows 11. build is an int; ubr is None when
        absent.
        """
        try:
            build = int(self.reg(WINDOWS_NT_KEY, "CurrentBuild"))
        except (TypeError, ValueError):
            return None
        ubr = self.reg(WINDOWS_NT_KEY, "UBR")
        return (build, ubr if isinstance(ubr, int) else None,
                self.reg(WINDOWS_NT_KEY, "InstallationType"),
                self.reg(WINDOWS_NT_KEY, "EditionID"))

    def cpu_info(self):
        """dict(logical, physical, avx, avx2, native), each None when unread.

        None off Windows. avx and avx2 are the raw IsProcessorFeaturePresent
        answers: a system that does not know the constant answers 0, so the
        decision gates them on the build. native is the machine type of the
        hardware (0x8664 x64, 0xAA64 ARM64), not of this Python.
        """
        if not self.windows:
            return None
        info = dict(logical=None, physical=None, avx=None, avx2=None,
                    native=None)
        try:
            import ctypes
            kernel = ctypes.windll.kernel32
        except Exception:
            info["logical"] = os.cpu_count()
            return info
        try:
            info["logical"] = int(kernel.GetActiveProcessorCount(0xFFFF)) or None
        except Exception:
            pass
        info["logical"] = info["logical"] or os.cpu_count()
        try:
            info["physical"] = self._physical_cores(kernel, ctypes)
        except Exception:
            pass
        try:
            info["avx"] = bool(kernel.IsProcessorFeaturePresent(39))
            info["avx2"] = bool(kernel.IsProcessorFeaturePresent(40))
        except Exception:
            pass
        try:
            info["native"] = self._native_machine(kernel, ctypes)
        except Exception:
            pass
        return info

    @staticmethod
    def _physical_cores(kernel, ctypes):
        """Physical core count from two calls: one to size, one to fill."""
        kernel.GetLogicalProcessorInformationEx.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        size = ctypes.c_ulong(0)
        kernel.GetLogicalProcessorInformationEx(0, None, ctypes.byref(size))
        if not size.value:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if not kernel.GetLogicalProcessorInformationEx(
                0, buf, ctypes.byref(size)):
            return None
        return count_core_records(buf.raw[:size.value])

    @staticmethod
    def _native_machine(kernel, ctypes):
        """The hardware's machine type. IsWow64Process2 reports ARM64 even
        under x64 emulation; it needs Windows 10 1709, so older systems fall
        back to GetNativeSystemInfo."""
        probe = getattr(kernel, "IsWow64Process2", None)
        if probe is not None:
            kernel.GetCurrentProcess.restype = ctypes.c_void_p
            probe.argtypes = [ctypes.c_void_p,
                              ctypes.POINTER(ctypes.c_ushort),
                              ctypes.POINTER(ctypes.c_ushort)]
            process, native = ctypes.c_ushort(), ctypes.c_ushort()
            if probe(kernel.GetCurrentProcess(), ctypes.byref(process),
                     ctypes.byref(native)) and native.value:
                return native.value
        buf = ctypes.create_string_buffer(48)
        kernel.GetNativeSystemInfo(buf)
        return {9: MACHINE_AMD64, 12: MACHINE_ARM64}.get(
            struct.unpack_from("<H", buf.raw)[0])

    def network_drives(self):
        """Drive letters that are network drives right now, such as ["Z:"].

        GetDriveTypeW answers DRIVE_REMOTE (4) for a mapped drive. Nothing
        else knows a letter is a share: without this, a project on H: is
        classified LOCAL.
        """
        if not self.windows:
            return []
        try:
            import ctypes
            kernel = ctypes.windll.kernel32
            mask = kernel.GetLogicalDrives()
            return ["%s:" % chr(65 + n) for n in range(26)
                    if mask & (1 << n)
                    and kernel.GetDriveTypeW(u"%s:\\" % chr(65 + n)) == 4]
        except Exception:
            return []

    def tcp(self, host, port, timeout_ms):
        """One bounded TCP connect. Returns (open, elapsed_ms, error).

        open is None, not False, when the name did not resolve: a name that
        never resolved says nothing about the server, and a Fail on it blamed
        a host nobody reached. Every address the name resolves to is tried,
        IPv6 included, inside one shared deadline. The name lookup itself is
        not bounded by the timeout.

        Bounded on purpose. The obvious connect blocks for tens of seconds
        against a dead host, which would dominate the runtime of a diagnostic
        whose whole job is to be run while somebody waits.
        """
        started = time.time()
        deadline = started + timeout_ms / 1000.0

        def took():
            return int((time.time() - started) * 1000)

        try:
            infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as exc:
            return None, took(), "the name did not resolve: %s" % exc
        error = "no address"
        for family, kind, proto, _canon, address in infos:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(max(deadline - time.time(), 0.001))
            try:
                sock.connect(address)
                return True, took(), None
            except Exception as exc:
                error = "%s" % exc
            finally:
                sock.close()
        return False, took(), error

    def resolve(self, host):
        """(addresses, elapsed_ms, None) or (None, elapsed_ms, reason).

        The name lookup on its own, which tcp() folds into its connect time.
        Nothing is sent to the host itself.
        """
        started = time.time()
        try:
            infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as exc:
            return None, int((time.time() - started) * 1000), "%s" % exc
        addresses = []
        for info in infos:
            if info[4][0] not in addresses:
                addresses.append(info[4][0])
        return addresses, int((time.time() - started) * 1000), None

    # -- read-only PowerShell, event log, share and project reads (1.6) ------

    powershell = "powershell.exe"
    wevtutil = "wevtutil"

    def _run(self, argv, timeout=120, env=None):
        """(returncode, stdout text, first stderr line) of one bounded child.

        env is the child's whole environment, or None to inherit ours.
        """
        import subprocess   # imported here so a plain non-Windows run never
                            # spawns anything
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()   # ponytail: a hung child is not reproducible offline
            proc.communicate()
            raise
        lines = [l.strip() for l in decode_output(err).splitlines()
                 if l.strip()]
        return (proc.returncode, decode_output(out),
                lines[0] if lines else "exit code %d" % proc.returncode)

    def _powershell_json(self, script):
        """(parsed JSON, None) or (None, reason). Never a guess between them.

        A script that throws exits non-zero under Stop, so a failed read comes
        back as a reason rather than as an empty answer.
        """
        if not self.windows:
            return None, "PowerShell is read on Windows only"
        try:
            code, out, err = self._run(
                [self.powershell, "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference = 'Stop'; try { "
                 "[Console]::OutputEncoding = [Text.Encoding]::UTF8 } "
                 "catch {}; " + script],
                env=without_psmodulepath(os.environ))
        except Exception as exc:
            return None, "%s: %s" % (type(exc).__name__, exc)
        if code != 0:
            return None, err
        try:
            return json.loads(out.lstrip(u"\ufeff").strip()), None
        except ValueError:
            return None, "PowerShell printed something that is not JSON"

    _language_mode = False   # not read yet; None once read and unavailable

    def language_mode(self):
        """FullLanguage, ConstrainedLanguage and so on, or None when unread.

        Its own read, never a side effect of another script. The answer is an
        enum string, so it does not depend on the Windows display language.
        """
        if self._language_mode is False:
            data, _reason = self._powershell_json(
                "ConvertTo-Json -Compress -InputObject @{LanguageMode = "
                "[string]$ExecutionContext.SessionState.LanguageMode}")
            mode = data.get("LanguageMode") if isinstance(data, dict) else None
            self._language_mode = mode if isinstance(mode, str) else None
        return self._language_mode

    def defender_preferences(self):
        """Everything PF-17 and DL-14 read about Defender, as a dict, or
        (None, reason).

        One PowerShell call that does not fail as a whole: each of the three
        reads runs in its own try, and a failure is kept as the error id
        (never the localised message) under Errors. Get-MpPreference gives
        the exclusions and Controlled Folder Access fields,
        Get-MpComputerStatus the running mode, and Security Center the
        products. Windows Server has no Security Center namespace, and a
        client running another antivirus has no Defender service. The lists
        a non-administrator may not see come back as a sentinel string.
        """
        return self._powershell_json(
            "$o = @{}; $e = @{}; $o.AMRunningMode = $null; "
            "$o.RealTimeProtectionEnabled = $null; $o.Products = @(); "
            "try { $p = Get-MpPreference; "
            "$o.DisableRealtimeMonitoring = $p.DisableRealtimeMonitoring; "
            "$o.HideExclusionsFromLocalAdmins = "
            "$p.HideExclusionsFromLocalAdmins; "
            "$o.HideExclusionsFromLocalUsers = "
            "$p.HideExclusionsFromLocalUsers; "
            "$o.DisableScanningNetworkFiles = $p.DisableScanningNetworkFiles; "
            "$o.ExclusionPath = @($p.ExclusionPath); "
            "$o.ExclusionProcess = @($p.ExclusionProcess); "
            "$o.EnableControlledFolderAccess = "
            "$p.EnableControlledFolderAccess; "
            "$o.ControlledFolderAccessProtectedFolders = "
            "@($p.ControlledFolderAccessProtectedFolders); "
            "$o.ControlledFolderAccessAllowedApplications = "
            "@($p.ControlledFolderAccessAllowedApplications) } "
            "catch { $e.prefs = [string]$_.FullyQualifiedErrorId }; "
            "try { $s = Get-MpComputerStatus; "
            "$o.AMRunningMode = [string]$s.AMRunningMode; "
            "$o.AMServiceEnabled = $s.AMServiceEnabled; "
            "$o.RealTimeProtectionEnabled = $s.RealTimeProtectionEnabled; "
            "$o.IsTamperProtected = $s.IsTamperProtected } "
            "catch { $e.status = [string]$_.FullyQualifiedErrorId }; "
            "try { $o.Products = @(Get-CimInstance -Namespace "
            "root/SecurityCenter2 -ClassName AntiVirusProduct | "
            "ForEach-Object { @{displayName = [string]$_.displayName; "
            "productState = [int64]$_.productState; "
            "pathToSignedProductExe = [string]$_.pathToSignedProductExe} }) } "
            "catch { $e.products = [string]$_.FullyQualifiedErrorId }; "
            "$o.Errors = $e; ConvertTo-Json -Compress -Depth 4 "
            "-InputObject $o")

    def nic_power(self):
        """[{name, description, state}] for each physical adapter that is up.

        state is Enabled, Disabled, Unsupported or Default, or null when no
        source could read it. See NIC_POWER_SCRIPT for the sources.
        """
        return self._powershell_json(NIC_POWER_SCRIPT)

    def smb_client(self):
        """The SMB client settings PF-02 reads, as a dict, or (None, reason)."""
        return self._powershell_json(
            "$c = Get-SmbClientConfiguration; ConvertTo-Json -Compress "
            "-InputObject @{EnableMultiChannel = $c.EnableMultiChannel; "
            "RequireSecuritySignature = $c.RequireSecuritySignature; "
            "DirectoryCacheLifetime = $c.DirectoryCacheLifetime; "
            "FileInfoCacheLifetime = $c.FileInfoCacheLifetime; "
            "SessionTimeout = $c.SessionTimeout}")

    def events(self, log, query, count):
        """(XML text, None) or (None, reason) for one bounded event query.

        A log with no matching event answers an empty root element and exit
        0. Access denied and a missing log answer non-zero, and come back as
        a reason, so an unread log can never pass for a quiet one.
        """
        if not self.windows:
            return None, "the event log is read on Windows only"
        try:
            code, out, err = self._run(
                [self.wevtutil, "qe", log, "/q:" + query, "/c:%d" % count,
                 "/rd:true", "/f:xml", "/e:Events"])
        except Exception as exc:
            return None, "%s: %s" % (type(exc).__name__, exc)
        if code != 0:
            return None, err
        return out, None

    def time_listdir(self, path, limit=SHARE_LIST_LIMIT):
        """(elapsed_ms, entries, None) or (None, entries, reason)."""
        started = time.time()
        count = 0
        try:
            with os.scandir(path) as listing:
                for _entry in listing:
                    count += 1
                    if count >= limit:
                        break
        except OSError as exc:
            return None, count, "%s" % exc
        return int((time.time() - started) * 1000), count, None

    def read_zip_json(self, path, max_entries=APRX_MAX_ENTRIES,
                      max_entry=APRX_MAX_ENTRY_BYTES, max_total=APRX_MAX_BYTES):
        """([(name, text)], truncated, None) or ([], False, reason).

        Only .json entries are read, each and all of them bounded.
        """
        import zipfile
        import zlib
        out = []
        truncated = False
        total = 0
        try:
            archive = zipfile.ZipFile(path)
        except (OSError, IOError, zipfile.BadZipfile) as exc:
            return [], False, "%s" % exc
        try:
            for info in archive.infolist():
                if not info.filename.lower().endswith(".json"):
                    continue
                if (len(out) >= max_entries or info.file_size > max_entry
                        or total + info.file_size > max_total):
                    truncated = True
                    continue
                total += info.file_size
                out.append((info.filename,
                            archive.read(info).decode("utf-8", "replace")))
        except (zipfile.BadZipfile, zlib.error, EOFError, NotImplementedError,
                RuntimeError, OSError) as exc:
            # A damaged member is this project's reason, not the whole
            # check's: the caller records it and still reads the others.
            return [], False, "%s: %s" % (type(exc).__name__, exc)
        finally:
            archive.close()
        return out, truncated, None


# =============================================================================
# THE PROBES. Each gathers facts and hands them to its decision function.
# =============================================================================

def pro_exe_path(env):
    """Where ArcGIS Pro is installed, falling back to the default location."""
    install = env.reg(PRO_REG_KEY, "InstallDir")
    if install:
        return ntpath.join(install.rstrip("\\/"), "bin", "ArcGISPro.exe")
    return DEFAULT_PRO_EXE


def user_config_path(env):
    """The live Pro user.config for this profile, or None.

    The registry points at it; the application-data search is only a fallback
    for when that value is missing.
    """
    path = env.reg(r"HKCU\Software\ESRI\ArcGISPro\Settings",
                   "UserConfigLocationRoaming")
    if path and env.isfile(path):
        return path
    appdata = env.getenv("APPDATA")
    if not appdata:
        return None
    entries, _, _ = env.scan(ntpath.join(appdata, "Esri"), depth=4, limit=4000)
    candidates = [e for e in entries
                  if not e.isdir and e.name.lower() == "user.config"]
    if not candidates:
        return None
    candidates.sort(key=lambda e: e.mtime, reverse=True)
    return candidates[0].path


def read_settings(env, path):
    """The parsed user.config, or None when there is none or it did not read.

    None and {} are different answers. A mapping, even an empty one, is a file
    that was read: a key missing from it is genuinely absent. None is a file
    that was never read, and the checks that take it say so and stay
    undetermined instead of reporting a setting nobody saw.
    """
    if not path:
        return None
    return parse_user_config(env.read_text(path))


def onedrive_roots(env):
    return [r for r in (env.getenv("OneDrive"),
                        env.getenv("OneDriveCommercial"),
                        env.getenv("OneDriveConsumer")) if r]


def documents_path(env, name="Personal"):
    """The Documents shell folder (or another one, by its value name), or None."""
    for key in (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"):
        value = env.reg(key, name)
        if value:
            return expand_vars(env, value)
    return None


def protected_folders(env):
    """The folders a cache must never be, or contain: where a person's work lives."""
    return [f for f in ([documents_path(env), documents_path(env, "Desktop"),
                         env.getenv("USERPROFILE")] + onedrive_roots(env)) if f]


def cache_problem(env, path, names):
    """cache_target_problem for this machine's shell folders."""
    return cache_target_problem(path, protected_folders(env), names)


SOURCE_PRO = "Pro's recent-project list"
SOURCE_LINKS = "Windows shortcuts"
SOURCE_FOLDER = "a scan of the default project folder"


def pro_recent_list(env):
    """The paths in Pro's own recent-project list, newest first.

    Pro 3.8 keeps it in the RecentProjects setting of user.config and has no
    registry copy. The roaming file is the live one, the local file is read
    too for builds that still write there.
    """
    paths = []
    seen = set()
    for config in (user_config_path(env),
                   env.reg(r"HKCU\Software\ESRI\ArcGISPro\Settings",
                           "UserConfigLocationLocal")):
        if not config or config.lower() in seen or not env.isfile(config):
            continue
        seen.add(config.lower())
        paths.extend(parse_recent_projects(env.read_text(config)))
    return paths


def shortcut_projects(env):
    """[(target, shortcut mtime)] newest first, from the Windows Recent folder.

    Only the newest RECENT_LINK_CAP .aprx shortcuts are read. The shortcut's
    own time is when the project was last opened.
    """
    appdata = env.getenv("APPDATA")
    if not appdata:
        return []
    folder = ntpath.join(appdata, "Microsoft", "Windows", "Recent")
    entries, _, _ = env.scan(folder, depth=1, limit=5000)
    links = sorted([e for e in entries if not e.isdir
                    and e.name.lower().endswith(".aprx.lnk")],
                   key=lambda e: e.mtime, reverse=True)
    out = []
    for e in links[:RECENT_LINK_CAP]:
        target = parse_lnk_target(env.read_bytes(e.path, RECENT_LINK_BYTES),
                                  folder)
        if target and target.lower().endswith(".aprx"):
            out.append((target, e.mtime))
    return out


def recent_projects(env, limit=12):
    """The most recently opened projects, newest first: (entries, info).

    Three sources, merged and de-duplicated without regard to case: Pro's own
    recent list, the .aprx shortcuts Windows keeps, and a scan of the default
    Documents\\ArcGIS\\Projects folder. entries are (path, when, class).
    info names what was read, how many entries came from a real recent list,
    which folders were scanned, which files are online-only and which
    entries are missing.

    An entry that is not on a share and whose file cannot be stat-ed is
    missing: the project was deleted, or its drive letter is no longer
    mapped. Nothing was measured about it, so it is left out of the entries
    and named in info["missing"]. Otherwise it would count as a local
    project and take one of the slots PF-22 reads.

    Ranked in three tiers. A project with a shortcut comes first, by the
    shortcut's time. A project only in Pro's list follows, in Pro's own order,
    because a share path is never stat-ed and has no time. A project that only
    the folder scan found comes last, by file time, so scan-only entries never
    push a listed project past the limit.

    Nothing here opens a project. A file is only stat-ed, and a file that
    OneDrive has not downloaded is recorded in info["online_only"] so the
    caller never opens it. A path on a share is not stat-ed: a dead share
    would stall the run, and its time and attributes are not needed.
    """
    onedrive = onedrive_roots(env)
    network = env.network_drives()
    merged = {}

    def add(path, opened, mtime, attrs, source):
        item = merged.setdefault(ntpath.normcase(path), {
            "path": path, "opened": None, "mtime": None, "attrs": None,
            "sources": []})
        for slot, value in (("opened", opened), ("mtime", mtime),
                            ("attrs", attrs)):
            if item[slot] is None:
                item[slot] = value
        if source not in item["sources"]:
            item["sources"].append(source)

    pro_list = pro_recent_list(env)
    for path in pro_list:
        add(path, None, None, None, SOURCE_PRO)
    for path, opened in shortcut_projects(env):
        add(path, opened, None, None, SOURCE_LINKS)
    scanned = []
    docs = documents_path(env)
    root = ntpath.join(docs, "ArcGIS", "Projects") if docs else None
    if root and env.isdir(root):
        scanned.append(root)
        entries, _, _ = env.scan(root, depth=2, limit=2000)
        for e in entries:
            if not e.isdir and e.name.lower().endswith(".aprx"):
                add(e.path, None, e.mtime, e.attrs, SOURCE_FOLDER)
    missing = []
    for key, item in list(merged.items()):
        if (item["attrs"] is None
                and path_class(item["path"], onedrive, network) != "NETWORK"):
            seen = env.stat_file(item["path"])
            if seen:
                item["mtime"], item["attrs"] = seen
            else:
                missing.append(item["path"])
                del merged[key]
    position = {}
    for index, path in enumerate(pro_list):
        position.setdefault(ntpath.normcase(path), index)

    def rank(item):
        if item["sources"] == [SOURCE_FOLDER]:
            return (2, -(item["mtime"] or 0))
        if item["opened"]:
            return (0, -item["opened"])
        return (1, position.get(ntpath.normcase(item["path"]), len(position)))

    ranked = sorted(merged.values(), key=rank)[:limit]
    entries = []
    for item in ranked:
        when = item["opened"] or item["mtime"]
        entries.append((item["path"], stamp(when) if when else "unknown",
                        path_class(item["path"], onedrive, network)))
    info = {
        "scanned": scanned,
        "missing": missing,
        "listed": len([i for i in ranked
                       if i["sources"] != [SOURCE_FOLDER]]),
        "sources": [name for name in (SOURCE_PRO, SOURCE_LINKS, SOURCE_FOLDER)
                    if [i for i in ranked if name in i["sources"]]],
        "online_only": [i["path"] for i in ranked
                        if (i["attrs"] or 0) & PLACEHOLDER_ATTRS]}
    return entries, info


# Folders under C:\Users that are never an editor's profile. Two are junctions
# a standard account cannot open, and would read as unreadable profiles.
NOT_PROFILE_FOLDERS = ("all users", "default", "default user", "defaultuser0",
                       "public")


def probe_session(env, facts):
    me = env.username()
    home = (env.getenv("USERPROFILE") or "").rstrip("\\/")
    profile = ntpath.basename(home)
    profiles_root = ntpath.dirname(home)
    suffix = ntpath.join("AppData", "Roaming", "ESRI", "ArcGISPro")
    if not profile or not env.isdir(profiles_root):
        return decide_session(me, profile, None, [], [], env.elevated())
    # The roaming folder may be redirected, so APPDATA is read as well.
    appdata = env.getenv("APPDATA")
    mine = [env.dir_state(ntpath.join(home, suffix))]
    if appdata:
        mine.append(env.dir_state(ntpath.join(appdata, "ESRI", "ArcGISPro")))
    if "dir" in mine:
        current = True
    else:
        current = None if "unreadable" in mine else False
    others = []
    unreadable = []
    for name in env.subdirs(profiles_root):
        folder = name.lower()
        if folder == profile.lower() or folder in NOT_PROFILE_FOLDERS:
            continue
        state = env.dir_state(ntpath.join(profiles_root, name, suffix))
        if state == "dir":
            others.append(name)
        elif state == "unreadable":
            unreadable.append(name)
    return decide_session(me, profile, current, others, unreadable,
                          env.elevated())


def probe_backup(env, facts):
    path = user_config_path(env)
    facts["user_config"] = path
    settings = read_settings(env, path)
    facts["settings"] = settings
    recent = facts.get("recent") or []
    home = recent[0][2] if recent else "unknown"
    return decide_backup(path, settings, home)


def probe_storage(env, facts):
    entries, info = recent_projects(env)
    facts["recent"] = entries
    facts["recent_online_only"] = set(ntpath.normcase(p)
                                      for p in info["online_only"])
    return decide_storage(entries, info)


def probe_kfm(env, facts):
    lines = []
    root = r"HKCU\SOFTWARE\Microsoft\OneDrive\Accounts"
    for account in env.reg_subkeys(root):
        now = env.reg("%s\\%s" % (root, account), "KfmFoldersProtectedNow")
        once = env.reg("%s\\%s" % (root, account), "KfmFoldersProtectedOnce")
        lines.append("KFM %s: FoldersProtectedNow = %s (bitmask, not decoded); "
                     "ProtectedOnce = %s"
                     % (account,
                        "<absent>" if now is None else now,
                        "<absent>" if once is None else once))
    return decide_kfm(documents_path(env), env.getenv("OneDrive"), lines)


def probe_placeholders(env, facts):
    docs = documents_path(env)
    roots = []
    if docs:
        candidate = ntpath.join(docs, "ArcGIS", "Projects")
        if env.isdir(candidate):
            roots.append(candidate)
    inspected = 0
    found = []
    truncated = False
    for root in roots:
        entries, unreadable, cut = env.scan(root, depth=2,
                                            limit=PLACEHOLDER_SCAN_LIMIT)
        truncated = truncated or cut
        # The project scan stops at the project folder, so a geodatabase's
        # component files sit one level below it. Each .gdb is listed on its
        # own, within the same entry budget.
        for gdb in [e.path for e in entries
                    if e.isdir and e.name.lower().endswith(".gdb")]:
            room = PLACEHOLDER_SCAN_LIMIT - len(entries)
            if room <= 0:
                truncated = True
                break
            inner, inner_bad, cut = env.scan(gdb, depth=1, limit=room)
            entries = entries + inner
            unreadable = unreadable + inner_bad
            truncated = truncated or cut
        inspected += len(entries)
        for e in entries:
            if e.attrs & PLACEHOLDER_ATTRS:
                found.append(e.path)
        for line in unreadable:
            found.append("%s  [unreadable, so its contents were not measured]"
                         % line)
    return decide_placeholders(roots, inspected, found, truncated)


def probe_offline_files(env, facts):
    value = env.reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetCache",
                    "Enabled")
    return decide_offline_files(value)


def probe_crash(env, facts):
    local = env.getenv("LOCALAPPDATA") or ""
    now = env.now()
    dumps = []
    recent = 0
    for root in (ntpath.join(local, "ESRI", "ErrorReports"),
                 ntpath.join(local, "CrashDumps")):
        entries, _, _ = env.scan(root, depth=2, limit=500)
        for e in entries:
            # The extension is re-checked rather than trusted to a filter: a
            # Windows name filter matches the short alias too, so .dmpold and
            # .dmpbak strays come back from a glob for the dump extension.
            if e.isdir or not e.name.lower().endswith(".dmp"):
                continue
            if "arcgis" not in e.name.lower() and "esri" not in root.lower():
                continue
            dumps.append("%s  %s  %s" % (stamp(e.mtime), format_bytes(e.size),
                                         e.path))
            if (now - e.mtime) / 86400.0 <= CRASH_RECENT_DAYS:
                recent += 1
    dumps.sort(reverse=True)
    wer = r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps"
    glob = env.reg(wer, "DumpFolder")
    pro = env.reg(wer + r"\ArcGISPro.exe", "DumpFolder")
    kind = env.reg(wer + r"\ArcGISPro.exe", "DumpType")
    lines = ["Windows Error Reporting LocalDumps (all processes): DumpFolder = %s"
             % ("<absent>" if glob is None else glob),
             "LocalDumps for ArcGISPro.exe: DumpFolder = %s; DumpType = %s"
             % ("<absent>" if pro is None else pro,
                "<absent>" if kind is None else kind)]
    return decide_crash(dumps[:20], recent, lines, bool(glob or pro),
                        len(dumps))


def probe_sde_reach(env, facts, opts):
    host = opts.get("sde_server")
    port = opts.get("sde_port")
    probe = env.tcp(host, port, opts["timeout"]) if host else None
    return decide_tcp(
        "DL-10", "Network", "Connection to the database server",
        host, port, probe, SDE_LATENCY_WARN_MS,
        impact="A slow or unreliable connection to the database server turns "
               "a save into a timeout, and a save that times out can lose "
               "edits.",
        fix="Check the network connection and VPN, and test again from a "
            "wired connection. If it is still slow or closed, give these "
            "results to the network or database team.",
        dataloss=True)


def probe_sde_files(env, facts):
    appdata = env.getenv("APPDATA") or ""
    local = env.getenv("LOCALAPPDATA") or ""
    roots = [ntpath.join(appdata, "ESRI", "ArcGISPro", "Favorites"),
             ntpath.join(local, "ESRI", "ArcGISPro", "Favorites"),
             ntpath.join(local, "ESRI", "Index", "Connections")]
    onedrive = onedrive_roots(env)
    network = env.network_drives()
    found = []
    index_copies = 0
    seen = set()
    for root in roots:
        entries, _, _ = env.scan(root, depth=3, limit=2000)
        for e in entries:
            if e.isdir or not e.name.lower().endswith(".sde"):
                continue
            if e.path in seen:
                continue
            seen.add(e.path)
            found.append((e.path, path_class(e.path, onedrive, network)))
            if "\\index\\connections\\" in e.path.lower().replace("/", "\\"):
                index_copies += 1
    found.sort()
    return decide_sde_files(found, index_copies)


def probe_pro_running(env, facts):
    processes = env.processes("ArcGISPro.exe")
    facts["pro_running"] = None if processes is None else bool(processes)
    return decide_pro_running(processes)


def probe_protemp(env, facts):
    temp = env.getenv("TEMP") or ""
    folders = []
    for name in env.subdirs(temp):
        low_name = name.lower()
        if not low_name.startswith("arcgisprotemp"):
            continue
        # the PF-07 script and its undo leave these behind on purpose
        if ".aside-" in low_name or ".rebuilt-" in low_name:
            continue
        root = ntpath.join(temp, name)
        entries, _, _ = env.scan(root, depth=4, limit=4000)
        size = 0
        newest = 0.0
        projects = 0
        tables = 0
        for e in entries:
            if e.isdir:
                continue
            size += e.size
            newest = max(newest, e.mtime)
            low = e.name.lower()
            if low.endswith(".aprx"):
                projects += 1
            elif (low.endswith(".gdbtable") and low.startswith("a")
                  and e.size > EMPTY_GDBTABLE_BYTES):
                tables += 1
        folders.append((name, stamp(newest or env.now()), size, projects,
                        tables))
    folders.sort(key=lambda row: row[1], reverse=True)
    return decide_protemp(folders, temp or "<TEMP unset>")


def probe_pro_version(env, facts):
    install = env.reg(PRO_REG_KEY, "InstallDir")
    exe = pro_exe_path(env)
    facts["pro_exe"] = exe
    exe_version = None
    if env.isfile(exe):
        exe_version = "present on disk"
    return decide_pro_version(env.reg(PRO_REG_KEY, "Version"),
                              env.reg(PRO_REG_KEY, "RealVersion"),
                              env.reg(PRO_REG_KEY, "BuildNumber"),
                              install, exe_version)


def probe_rendering(env, facts):
    return decide_rendering(facts.get("user_config"), facts.get("settings"))


def probe_caches(env, facts):
    path = env.reg(r"HKCU\Software\ESRI\ArcGISPro\Settings", "Cache Path")
    if not path:
        path = ntpath.join(env.getenv("LOCALAPPDATA") or "", "ESRI",
                           "Local Caches")
    facts["cache_path"] = path
    if not env.isdir(path):
        return decide_caches(path, False, 0, 0, "n/a", None, 0)
    entries, _, _ = env.scan(path, depth=CACHE_SCAN_DEPTH, limit=30000)
    files = [e for e in entries if not e.isdir]
    total = sum([e.size for e in files])
    now = env.now()
    oldest = min([e.mtime for e in files]) if files else now
    cache_files = [e for e in files if e.name.lower().endswith(".cache")]
    stale = len([e for e in cache_files
                 if (now - e.mtime) / 86400.0 > CACHE_STALE_DAYS])
    return decide_caches(path, True, total, len(files), stamp(oldest),
                         len(cache_files), stale,
                         cache_problem(env, path, [x.name for x in entries]))


def probe_index(env, facts):
    root = ntpath.join(env.getenv("LOCALAPPDATA") or "", "ESRI", "Index")
    entries, _, _ = env.scan(ntpath.join(root, "ResourceIndex"), depth=4,
                          limit=30000)
    files = [e for e in entries if not e.isdir]
    conn_entries, _, _ = env.scan(ntpath.join(root, "Connections"), depth=2,
                               limit=2000)
    connections = len([e for e in conn_entries
                       if not e.isdir and e.name.lower().endswith(".sde")])
    status_file = ntpath.join(root, "Config", "Status.cfg")
    status_stamp = "<absent>"
    if env.isfile(status_file):
        found, _, _ = env.scan(ntpath.join(root, "Config"), depth=1, limit=200)
        for e in found:
            if e.name.lower() == "status.cfg":
                status_stamp = stamp(e.mtime)
    return decide_index(sum([e.size for e in files]), len(files), connections,
                        status_stamp, facts.get("settings"))


def probe_gpu_preference(env, facts):
    exe = facts.get("pro_exe") or pro_exe_path(env)
    facts["pro_exe"] = exe
    facts["gpu_previous"] = env.reg(GPU_PREFERENCE_KEY, exe)
    return decide_gpu_preference(exe, facts["gpu_previous"],
                                env.registry_readable())


def probe_memory(env, facts):
    total, free = env.memory()
    paging = parse_paging_files(env.reg(MEMORY_MGMT_KEY, "PagingFiles"))
    return decide_memory(total, free, env.perf_info(), paging,
                         facts.get("low_vm_events"))


def probe_disk(env, facts):
    roots = []
    system = env.getenv("SystemDrive") or "C:"
    roots.append(system if system.endswith("\\") else system + "\\")
    for path, _when, cls in (facts.get("recent") or []):
        if cls != "LOCAL":
            continue
        root = path_root(path)
        if root and (root + "\\") not in roots:
            roots.append(root + "\\")
    cache_root = path_root(facts.get("cache_path"))
    if cache_root[1:] == ":" and (cache_root + "\\") not in roots:
        roots.append(cache_root + "\\")
    volumes = []
    for root in roots:
        usage = env.disk(root)
        if usage:
            volumes.append((root, usage[0], usage[1]))
    return decide_disk(volumes)


def probe_power_plan(env, facts):
    guid, name, personality, aoac, batteries, overlay = env.power_plan()
    return decide_power_plan(guid, name, personality, aoac, batteries, overlay,
                             env.virtual_machine())


def probe_power_efficiency(env, facts):
    return decide_power_efficiency(
        env.power_status(),
        env.reg(POWER_OVERLAY_KEY, "ActiveOverlayAcPowerScheme"),
        env.reg(POWER_OVERLAY_KEY, "ActiveOverlayDcPowerScheme"),
        env.reg(POWER_THROTTLING_KEY, "PowerThrottlingOff"),
        env.process_power("ArcGISPro.exe"))


def probe_platform(env, facts):
    # shortcut: until PF-04 publishes facts["pro_release"] from the exe, the
    # registry release is used. It is only compared on major.minor.
    release = (facts.get("pro_release")
               or env.reg(PRO_REG_KEY, "RealVersion")
               or env.reg(PRO_REG_KEY, "Version"))
    build, _ubr, kind, _edition = env.windows_build() or (None,) * 4
    return decide_platform(build, kind, release, env.cpu_info())


def probe_portal(env, facts, opts):
    host = opts.get("portal")
    probe = env.tcp(host, 443, opts["timeout"]) if host else None
    return decide_tcp(
        "PF-19", "Network", "Connection to the portal",
        host, 443, probe, PORTAL_LATENCY_WARN_MS,
        impact="A slow portal makes sign-in slower, and every portal layer "
               "in the project takes longer to load when it opens.",
        fix="Check the network connection and VPN. If it is still slow or "
            "closed, give these results to the network team before changing "
            "any Pro setting.",
        flag="--portal")


PROFILE_LIST_KEY = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
USER_SHELL_FOLDERS_KEY = (r"HKCU\Software\Microsoft\Windows\CurrentVersion"
                          r"\Explorer\User Shell Folders")
FSLOGIX_KEYS = (r"HKLM\SOFTWARE\FSLogix\Profiles",
                r"HKLM\SOFTWARE\Policies\FSLogix\Profiles")
CITRIX_UPM_KEY = r"HKLM\SOFTWARE\Policies\Citrix\UserProfileManager"


def redirected_profile_folders(env):
    """The AppData sources that point at a network path, as "source = path".

    The network drives are passed in: a folder redirected to a mapped Z: has
    no UNC prefix, so it is missed without them. An absent User Shell Folders
    value is the Windows default and is no finding.
    """
    drives = env.network_drives()
    found = []
    for label, path in (
            ("APPDATA", env.getenv("APPDATA")),
            ("LOCALAPPDATA", env.getenv("LOCALAPPDATA")),
            ("User Shell Folders AppData",
             expand_vars(env, env.reg(USER_SHELL_FOLDERS_KEY, "AppData"))),
            ("User Shell Folders Local AppData",
             expand_vars(env, env.reg(USER_SHELL_FOLDERS_KEY, "Local AppData"))),
            ("Pro user.config", user_config_path(env))):
        if is_network_path(path, drives):
            found.append("%s = %s" % (label, path))
    return found


def fslogix_attached(env, sid):
    """True when FSLogix is enabled and attached a container to this session.

    Enabled alone is not enough: the Sessions key exists for every logon, and
    Reason says why no container was attached (3 = a local profile exists, 1
    and 2 = group membership). Status 0 with Reason 0 is "profile attached".
    A missing key or value reads as not attached. Whether a standard user can
    read the Sessions key is UNCONFIRMED.
    """
    if not sid or not any([env.reg(k, "Enabled") == 1 for k in FSLOGIX_KEYS]):
        return False
    session = "%s\\Sessions\\%s" % (FSLOGIX_KEYS[0], sid)
    return (env.reg(session, "Status") == 0
            and env.reg(session, "Reason") == 0)


def probe_roaming(env, facts):
    appdata = env.getenv("APPDATA") or ""
    entries, _, _ = env.scan(ntpath.join(appdata, "ESRI"), depth=4, limit=20000)
    files = [e for e in entries if not e.isdir]
    roaming = None
    mine = None
    profile = (env.getenv("USERPROFILE") or "").rstrip("\\/").lower()
    for sid in env.reg_subkeys(PROFILE_LIST_KEY):
        image = env.reg("%s\\%s" % (PROFILE_LIST_KEY, sid), "ProfileImagePath")
        if image and expand_vars(env, image).rstrip("\\/").lower() == profile:
            roaming = bool(env.reg("%s\\%s" % (PROFILE_LIST_KEY, sid),
                                   "CentralProfile"))
            mine = sid
            break
    citrix = bool(env.reg_values(CITRIX_UPM_KEY)
                  or env.reg_subkeys(CITRIX_UPM_KEY))
    return decide_roaming(roaming, sum([e.size for e in files]), len(files),
                          redirected_profile_folders(env),
                          fslogix_attached(env, mine), citrix)


def probe_symbology(env, facts):
    return decide_symbology(cfg(facts.get("settings"), "ManageFeatureCaching"))


def probe_geoprocessing(env, facts):
    local = env.getenv("LOCALAPPDATA") or ""
    appdata = env.getenv("APPDATA") or ""
    cache = facts.get("cache_path")
    gp_files = None
    if cache and env.isdir(cache):
        entries, unreadable, _ = env.scan(cache, depth=1, limit=30000)
        if not unreadable:
            now = env.now()
            gp_files = [(e.name, e.size, (now - e.mtime) / 86400.0)
                        for e in entries if not e.isdir
                        and re.match(r"^g\d*\.cache$", e.name, re.IGNORECASE)]
    python_vars = []
    for scope, key in ENVIRONMENT_KEYS:
        values = dict([(k.upper(), v) for k, v in env.reg_values(key).items()])
        for name in PYTHON_VARIABLES:
            if values.get(name):
                python_vars.append((scope, name, values[name]))
    active = (env.reg(PRO_USER_KEY, "PythonCondaEnv")
              or env.reg(PRO_REG_KEY, "PythonCondaEnv"))
    clones = []
    envs_root = ntpath.join(local, "ESRI", "conda", "envs") if local else ""
    for name in env.subdirs(envs_root):
        meta = ntpath.join(envs_root, name, "conda-meta")
        entries, _, _ = env.scan(meta, depth=1, limit=5000)
        clones.append((name, arcpy_version([e.name for e in entries])))
    history = None
    folder = ntpath.join(appdata, "ESRI", "ArcGISPro", "ArcToolbox", "History")
    if appdata and env.isdir(folder):
        entries, _, _ = env.scan(folder, depth=1, limit=100000)
        files = [e for e in entries if not e.isdir]
        history = (folder, len(files), sum([e.size for e in files]))
    facts["gp_history"] = history
    return decide_geoprocessing(env.reg(PRO_REG_KEY, "Version"), cache,
                                gp_files, python_vars, active, clones, history)


def probe_odbc(env, facts, opts):
    drivers = env.reg_subkeys(ODBC_DRIVERS_KEY)
    traces = [(scope, key) for scope, key in ODBC_TRACE_KEYS
              if "%s" % env.reg(key, "Trace") == "1"]
    named = bool(opts.get("sde_server")) and opts.get("sde_port") == 1433
    return decide_odbc(env.registry_readable(), drivers, traces, named)


def probe_dns(env, facts, opts):
    host = opts.get("sde_server")
    return decide_dns(host, env.resolve(host) if host else None)


def probe_addins(env, facts):
    local = env.getenv("LOCALAPPDATA")
    if not local:
        return decide_addins([], None, 0)
    cache = ntpath.join(local, "ESRI", "ArcGISPro", "AssemblyCache")
    onedrive = onedrive_roots(env)
    network = env.network_drives()
    folders = []
    seen = set()
    for scope, key in ADDIN_FOLDER_KEYS:
        # An administrator registers a folder as a value name, a user often
        # as the data. Whichever of the two looks like a path is the folder.
        for name, data in sorted(env.reg_values(key).items()):
            for candidate in (name, "%s" % (data or "")):
                path = expand_vars(env, candidate.strip())
                if (re.match(r"^(?:[A-Za-z]:\\|\\\\)", path)
                        and path.lower() not in seen):
                    seen.add(path.lower())
                    folders.append((scope, path,
                                    path_class(path, onedrive, network),
                                    env.isdir(path)))
    return decide_addins(folders, cache, len(env.subdirs(cache)))


def probe_nic(env, facts):
    data, error = env.nic_power()
    if error is not None:
        return decide_nic(None, powershell_reason(env, error))
    return decide_nic([("%s" % r.get("name"), "%s" % r.get("description"),
                        r.get("state"))
                       for r in as_list(data) if isinstance(r, dict)], None)


def event_queries():
    """(log, XPath) for the timeline. Filtered by id here, by provider later."""
    since = ("TimeCreated[timediff(@SystemTime) <= %d]"
             % (EVENT_WINDOW_DAYS * 86400000))
    # One query per source, so a log that is full of one noisy event (disk 7
    # can repeat hundreds of times) cannot use up the cap and hide the rest.
    # Every query names the provider as well as the id.
    return [
        ("Application",
         "*[System[Provider[@Name='Application Error' or "
         "@Name='Application Hang'] and (EventID=1000 or EventID=1002) and "
         "%s]]" % since),
        ("Application",
         "*[System[Provider[@Name='.NET Runtime'] and EventID=1026 and "
         "%s]]" % since),
        ("System", "*[System[(EventID=41 or EventID=6008) and %s]]" % since),
        ("System",
         "*[System[Provider[@Name='Display'] and EventID=4101 and %s]]"
         % since),
        ("System",
         "*[System[Provider[@Name='%s'] and EventID=%d and %s]]"
         % (LOW_VM_PROVIDER, LOW_VM_EVENT_ID, since)),
        ("System",
         "*[System[Provider[@Name='disk'] and (%s) and %s]]"
         % (" or ".join(["EventID=%d" % n for n in DISK_EVENT_IDS]), since)),
        ("System",
         "*[System[(%s) and (EventID=55 or (EventID=98 and (%s))) and %s]]"
         % (" or ".join(["Provider[@Name='%s']" % n for n in NTFS_PROVIDERS]),
            " or ".join(["Level=%d" % n for n in PROBLEM_LEVELS]), since)),
        ("System",
         "*[System[EventID=129 and (%s) and %s]]"
         % (" or ".join(["Provider[@Name='%s']" % n
                         for n in STORAGE_PROVIDERS]), since)),
        (SMB_EVENT_LOG,
         "*[System[(Level=1 or Level=2 or Level=3) and %s]]" % since),
    ]


def probe_events(env, facts):
    rows = []
    unreadable = []
    capped = []
    needs_admin = []
    logs = []
    low_vm_read = False
    low_vm = 0
    for log, query in event_queries():
        # Only administrators may read this channel (wevtutil gl: its access
        # is O:BAG:SYD:(A;;0x5;;;BA)). Decided by elevation, never by the
        # localized "Access is denied" text.
        if log == SMB_EVENT_LOG and not env.elevated():
            if SMB_NEEDS_ADMIN not in needs_admin:
                needs_admin.append(SMB_NEEDS_ADMIN)
            continue
        if log not in logs:
            logs.append(log)
        if log in [name for name, _reason in unreadable]:
            continue
        text, error = env.events(log, query, EVENT_MAX)
        found = None if error else parse_events(text)
        if found is None:
            unreadable.append((log, error or "the reply was not XML"))
            continue
        if len(found) >= EVENT_MAX and log not in capped:
            capped.append(log)
        if "EventID=%d" % LOW_VM_EVENT_ID in query:
            low_vm_read = True
        for event in found:
            what = classify_event(log, event)
            if what:
                rows.append((event["when"], what))
                low_vm += event_kind(what) == "lowvm"
    if low_vm_read:
        # PF-12 reads this. Left unset when the 2004 query was not read, so
        # PF-12 says "not read" and never a count of zero.
        facts["low_vm_events"] = low_vm
    return decide_events(rows, unreadable, len(logs), capped, needs_admin)


def probe_smb(env, facts):
    config, error = env.smb_client()
    shares = len([1 for _p, _w, cls in (facts.get("recent") or [])
                  if cls == "NETWORK"])
    if not isinstance(config, dict):
        return decide_smb(None, powershell_reason(
            env, error or "the answer was not a settings object"), shares)
    return decide_smb(config, None, shares)


def probe_share_latency(env, facts):
    folders = []
    for path, _when, cls in (facts.get("recent") or []):
        folder = ntpath.dirname(path)
        if cls == "NETWORK" and folder not in folders:
            folders.append(folder)
    rows = []
    for folder in folders[:SHARE_FOLDERS_TIMED]:
        elapsed, entries, error = env.time_listdir(folder)
        rows.append((folder, elapsed, entries, error))
    return decide_share_latency(rows,
                                max(len(folders) - SHARE_FOLDERS_TIMED, 0))


def defender_system_env(env):
    """The variables Defender sees, as LocalSystem, keyed upper-case."""
    root = (env.getenv("SystemRoot") or r"C:\Windows").rstrip("\\/")
    out = {}
    for name in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData",
                 "ALLUSERSPROFILE", "PUBLIC", "SystemDrive", "SystemRoot",
                 "windir", "CommonProgramFiles"):
        value = env.getenv(name)
        if value:
            out[name.upper()] = value
    # A 32-bit Python sees ProgramFiles as the x86 folder. LocalSystem's
    # Defender expands %ProgramFiles% to the 64-bit one, which these name.
    for src, dst in (("ProgramW6432", "PROGRAMFILES"),
                     ("CommonProgramW6432", "COMMONPROGRAMFILES")):
        value = env.getenv(src)
        if value:
            out[dst] = value
    for name, tail in LOCALSYSTEM_PROFILE_VARS.items():
        out[name] = ntpath.join(root, tail)
    return out


def defender_read(env, facts):
    """The one Defender read of the run, shared by DL-14 and PF-17."""
    if "defender" not in facts:
        facts["defender"] = env.defender_preferences()
    prefs, error = facts["defender"]
    if not isinstance(prefs, dict):
        return None, powershell_reason(
            env, error or "the answer was not a settings object")
    return prefs, error


def probe_defender(env, facts):
    prefs, error = defender_read(env, facts)
    exe = facts.get("pro_exe") or pro_exe_path(env)
    base = [ntpath.dirname(ntpath.dirname(exe))]
    for name in ("LOCALAPPDATA", "APPDATA"):
        value = env.getenv(name)
        if value:
            base.append(ntpath.join(value, "ESRI"))
    products = None
    if prefs is not None:
        products = describe_products(
            prefs.get("Products"),
            lambda path: (env.isfile(expand_vars(env, path))
                          or env.isdir(expand_vars(env, path))))
    return decide_defender(prefs, error, base, exe, defender_system_env(env),
                           products)


def probe_cfa(env, facts):
    prefs, error = defender_read(env, facts)
    exe = facts.get("pro_exe") or pro_exe_path(env)
    local = env.getenv("LOCALAPPDATA")
    pro_dirs = [ntpath.dirname(ntpath.dirname(exe))]
    if local:
        pro_dirs.append(ntpath.join(local, "ESRI", "conda"))
    text, log_error = env.events(
        CFA_LOG, "*[System[(EventID=%d or EventID=%d) and TimeCreated"
                 "[timediff(@SystemTime) <= %d]]]"
                 % (CFA_BLOCKED, CFA_AUDITED, EVENT_WINDOW_DAYS * 86400000),
        EVENT_MAX)
    profile = (env.getenv("USERPROFILE") or "").rstrip("\\/")
    docs = documents_path(env)
    defaults = cfa_default_folders(profile, docs,
                                   env.getenv("PUBLIC") or r"C:\Users\Public")
    candidates = []
    if docs:
        candidates.append(ntpath.join(docs, "ArcGIS", "Projects"))
    for path, _when, _cls in (facts.get("recent") or []):
        if ntpath.dirname(path) not in candidates:
            candidates.append(ntpath.dirname(path))
    return decide_cfa(prefs, error, cfa_log(text, log_error, pro_dirs),
                      defaults, candidates, exe,
                      lambda entry: expand_vars(env, entry), profile)


def probe_minifilters(env, facts):
    services = env.reg_subkeys(SERVICES_KEY)
    found = []
    for name in services:
        base = SERVICES_KEY + "\\" + name
        # Most services have no Instances key, so that is read before Start.
        instances = env.reg_subkeys(base + r"\Instances")
        if not instances or "%s" % env.reg(base, "Start") == "4":
            continue
        altitudes = [altitude_in_range(env.reg(base + "\\Instances\\" + inst,
                                               "Altitude"))
                     for inst in instances]
        altitudes = [a for a in altitudes if a is not None]
        if altitudes:
            found.append((name, "%s" % (env.reg(base, "Group") or ""),
                          altitudes))
    return decide_minifilters(len(services), found)


def probe_aprx(env, facts):
    running = facts.get("pro_running")
    state = ("unknown" if running is None
             else "running" if running else "closed")
    if state != "closed":
        return decide_aprx(state, [])
    onedrive = onedrive_roots(env)
    network = env.network_drives()
    recent = facts.get("recent") or []
    projects = []
    online_only = facts.get("recent_online_only") or ()
    for path, _when, _cls in recent[:APRX_MAX_PROJECTS]:
        if ntpath.normcase(path) in online_only:
            projects.append({"path": path,
                             "error": "online-only, not opened so it is not "
                                      "downloaded"})
            continue
        texts, truncated, error = env.read_zip_json(path)
        if error:
            projects.append({"path": path, "error": error})
            continue
        found = scan_aprx(path, texts, onedrive, network)
        found["truncated"] = truncated
        projects.append(found)
    return decide_aprx(state, projects, max(len(recent) - APRX_MAX_PROJECTS, 0))


# =============================================================================
# THE RUN. Order in this list is the order of both reports.
# =============================================================================

def registrations(env, facts, opts):
    """Every check, data loss first. Do not reshuffle casually.

    Silent edit loss outranks every performance finding, so the block that
    bears on it runs first and prints first. One leftover-session check keeps
    its performance id and sits in this block anyway: a folder from a session
    that died can hold the unsaved work, which makes it a recovery lead rather
    than disk churn.
    """
    return [
        ("DL-00", "Session", "Account being checked", True,
         lambda: probe_session(env, facts)),
        ("DL-05", "Storage", "Where projects are stored", True,
         lambda: probe_storage(env, facts)),
        ("DL-03", "ArcGISPro", "Project backup setting", True,
         lambda: probe_backup(env, facts)),
        ("DL-04", "Network", "Network adapter power saving", True,
         lambda: probe_nic(env, facts)),
        ("DL-06", "Storage", "Documents folder synced by OneDrive", True,
         lambda: probe_kfm(env, facts)),
        ("DL-07", "Storage", "Online-only OneDrive files in project folders", True,
         lambda: probe_placeholders(env, facts)),
        ("DL-08", "Network", "Windows Offline Files", True,
         lambda: probe_offline_files(env, facts)),
        ("DL-09", "ArcGISPro", "ArcGIS Pro crash files", True,
         lambda: probe_crash(env, facts)),
        ("DL-10", "Network", "Connection to the database server", True,
         lambda: probe_sde_reach(env, facts, opts)),
        ("DL-11", "Geodatabase", "Database connection files (.sde)", True,
         lambda: probe_sde_files(env, facts)),
        ("DL-12", "ArcGISPro", "ArcGIS Pro open during the check", True,
         lambda: probe_pro_running(env, facts)),
        ("DL-13", "System", "Crashes and freezes in the Windows event log", True,
         lambda: probe_events(env, facts)),
        ("DL-14", "Security", "Controlled Folder Access blocking Pro writes",
         True, lambda: probe_cfa(env, facts)),
        ("PF-07", "Cache", "Leftover ArcGIS Pro session folders", True,
         lambda: probe_protemp(env, facts)),

        ("PF-02", "Network", "Network file-share (SMB) settings", False,
         lambda: probe_smb(env, facts)),
        ("PF-03", "Network", "Network share speed",
         False, lambda: probe_share_latency(env, facts)),
        ("PF-04", "ArcGISPro", "ArcGIS Pro version", False,
         lambda: probe_pro_version(env, facts)),
        ("PF-05", "Display", "Pro display settings", False,
         lambda: probe_rendering(env, facts)),
        ("PF-06", "Cache", "Pro local cache", False,
         lambda: probe_caches(env, facts)),
        ("PF-08", "ArcGISPro", "Pro search index", False,
         lambda: probe_index(env, facts)),
        ("PF-11", "Hardware", "Graphics card used by Pro", False,
         lambda: probe_gpu_preference(env, facts)),
        ("PF-12", "Hardware", "Memory (RAM)", False,
         lambda: probe_memory(env, facts)),
        ("PF-13", "Hardware", "Free disk space", False,
         lambda: probe_disk(env, facts)),
        ("PF-15", "System", "Power plan", False,
         lambda: probe_power_plan(env, facts)),
        ("PF-45", "System", "Efficiency mode, battery saver and power mode",
         False, lambda: probe_power_efficiency(env, facts)),
        ("PF-46", "Hardware", "Windows, processor and architecture", False,
         lambda: probe_platform(env, facts)),
        ("PF-17", "Security", "Antivirus exclusions (Microsoft Defender)", False,
         lambda: probe_defender(env, facts)),
        ("PF-51", "Security", "Antivirus filter drivers registered", False,
         lambda: probe_minifilters(env, facts)),
        ("PF-19", "Network", "Connection to the portal", False,
         lambda: probe_portal(env, facts, opts)),
        ("PF-22", "ArcGISPro", "Layer refresh timers and default geodatabase", False,
         lambda: probe_aprx(env, facts)),
        ("PF-26", "System", "Roaming profile", False,
         lambda: probe_roaming(env, facts)),
        ("PF-27", "Display", "Map not redrawing after a field calculation", False,
         lambda: probe_symbology(env, facts)),
        ("PF-30", "ArcGISPro", "Geoprocessing cache and Python setup", False,
         lambda: probe_geoprocessing(env, facts)),
        ("PF-31", "Geodatabase", "Database drivers (ODBC)", False,
         lambda: probe_odbc(env, facts, opts)),
        ("PF-32", "Network", "Name lookup for the database server", False,
         lambda: probe_dns(env, facts, opts)),
        ("PF-33", "ArcGISPro", "Add-ins loaded at start-up", False,
         lambda: probe_addins(env, facts)),
    ]


def check_ids():
    """Every registered check id, in report order. Probes are not called."""
    return [reg[0] for reg in registrations(None, {}, {})]


def fix_ids():
    return [fix[0] for fix in FIXES]


def config_problems(checks_enabled, fixes_enabled):
    """Why the configuration block cannot be used, as a list of sentences.

    An id nobody owns is a typo, and a typo in a switch that turns a check
    off would otherwise leave that check running while the operator believes
    it is off.
    """
    problems = []
    for name, table, known in (("CHECKS_ENABLED", checks_enabled, check_ids()),
                               ("FIXES_ENABLED", fixes_enabled, fix_ids())):
        for key in sorted(table):
            if key not in known:
                problems.append("%s names %r, which is not one of %s"
                                % (name, key, ", ".join(known)))
            elif not isinstance(table[key], bool):
                problems.append("%s[%r] is %r, not True or False"
                                % (name, key, table[key]))
    return problems


def run_checks(env, opts):
    """Run every check under containment. Returns (checks, facts).

    opts["checks_enabled"] maps an id to False to turn that check off. Without
    the key every check runs, which is what the self-test relies on.
    """
    checks = []
    facts = {}
    enabled = opts.get("checks_enabled") or {}
    for cid, category, title, dataloss, probe in registrations(env, facts,
                                                               opts):
        if enabled.get(cid, True) is False:
            add_check(checks, cid=cid, category=category, title=title,
                      status="Skipped", dataloss=dataloss, measured=False,
                      result="Not checked: turned off in CHECKS_ENABLED.",
                      observed="Turned off in CHECKS_ENABLED, so it was not "
                               "measured this run.",
                      expected="The check runs.",
                      impact="This possible cause is neither confirmed nor "
                             "ruled out, and no automatic fix will act on it.",
                      fix="To include it, set %s to True in CHECKS_ENABLED "
                          "at the top of prostall.py and run again." % cid)
            continue

        def body(target, probe=probe):
            add_check(target, **probe())
        safe_check(checks, cid, category, title, body, dataloss=dataloss)
    return checks, facts


# =============================================================================
# THE FIXES. Reached only with --apply, each one gated, reversible, and
# printing its own undo. Nothing here deletes anything.
# =============================================================================

def apply_gate(checks, target, per_user):
    """May a fix for this check run? Returns (allowed, reason).

    Skipped is called out by name rather than folded into "not failing". A
    skipped check is one whose probe threw or produced nothing, and a fix that
    fires off it acts on a determination that was never made. The same holds
    for DL-00: a per-user fix needs it to have passed, not merely not failed.
    """
    check = by_id(checks, target)
    if check is None:
        return False, "%s did not run, so there is nothing to act on" % target
    if check["status"] == "Skipped":
        return False, ("%s was skipped, so nothing about it was determined and "
                       "no fix may run off that record" % target)
    if check["status"] == "Info":
        return False, ("%s was read but not determined (Info), so there is "
                       "nothing known to fix" % target)
    if check["status"] not in ("Fail", "Warn"):
        return False, "%s is already healthy (%s)" % (target, check["status"])
    if not check["autofixable"]:
        return False, ("%s carries no automatic fix on this machine, so "
                       "--apply leaves it alone. Follow its fix text" % target)
    if per_user:
        session = by_id(checks, "DL-00")
        if session is not None and session["status"] == "Fail":
            return False, ("a per-user fix would write into this profile, not "
                           "the editor's. Re-run it in the editor's session")
        if session is None or session["status"] != "Pass":
            return False, ("the account check (DL-00) %s, so it is not known "
                           "that this is the editor's profile and a per-user "
                           "fix would write into it unverified. Re-run it in "
                           "the editor's session"
                           % ("did not run" if session is None
                              else "was %s" % session["status"]))
    return True, ""


class FixRefused(Exception):
    """A fix that checked the machine again and found it no longer safe."""


def fix_cache_aside(env, checks, facts):
    """Rename the ESRI local cache folder aside so Pro rebuilds it."""
    path = facts.get("cache_path")
    if not path or not env.isdir(path):
        return None
    entries, _, _ = env.scan(path, depth=CACHE_SCAN_DEPTH, limit=30000)
    why = cache_problem(env, path, [x.name for x in entries])
    if why:
        raise ValueError("%s was not renamed: %s" % (path, why))
    # DL-12 ran minutes ago, before the slower probes. Ask again right before
    # the rename, because Pro may have been opened since.
    if env.processes("ArcGISPro.exe") != []:
        raise FixRefused("ArcGIS Pro is open, or could not be checked, right "
                         "before the rename. Close it and run --apply again")
    moved = "%s.prostall-%s" % (path,
                                time.strftime("%Y%m%d%H%M%S",
                                              time.gmtime(env.now())))
    env.rename(path, moved)
    return {"id": "AP-01",
            "what": "Renamed the ESRI local cache folder aside. Pro rebuilds "
                    "it on the next launch.",
            "result": "%s -> %s" % (path, moved),
            "undo": _undo_aside_command(path, moved),
            "when": stamp(env.now())}


def fix_gpu_preference(env, checks, facts):
    """Pin ArcGIS Pro to the high-performance graphics adapter."""
    exe = facts.get("pro_exe")
    if not exe:
        return None
    previous = facts.get("gpu_previous")
    env.reg_write(GPU_PREFERENCE_KEY, exe, GPU_PREFERENCE_WANTED)
    if previous:
        undo = ('reg add "%s" /v "%s" /t REG_SZ /d "%s" /f'
                % (GPU_PREFERENCE_KEY, exe, previous))
    else:
        undo = 'reg delete "%s" /v "%s" /f' % (GPU_PREFERENCE_KEY, exe)
    return {"id": "AP-02",
            "what": "Pinned ArcGIS Pro to the high-performance graphics "
                    "adapter.",
            "result": "%s = %s  (previous: %s)"
                      % (exe, GPU_PREFERENCE_WANTED, previous or "<none>"),
            "undo": undo,
            "when": stamp(env.now())}


# (id, the check it acts on, is it per-user, extra gate, handler)
FIXES = (
    ("AP-01", "PF-06", True, "DL-12", fix_cache_aside),
    ("AP-02", "PF-11", True, None, fix_gpu_preference),
)


def apply_fixes(checks, env, facts, do_apply, enabled=None):
    """Returns (applied, notes). With do_apply false, applied is always empty.

    The gate is evaluated either way, so a check-only run still prints exactly
    which fixes would have run and which were refused, and why. enabled maps a
    fix id to False to turn that fix off; without it every fix is eligible.
    """
    applied = []
    notes = []
    for cid, target, per_user, blocker, handler in FIXES:
        if (enabled or {}).get(cid, True) is False:
            notes.append("off [%s] turned off in FIXES_ENABLED" % cid)
            continue
        allowed, why = apply_gate(checks, target, per_user)
        if not allowed:
            notes.append("skip [%s] %s" % (cid, why))
            continue
        if blocker:
            blocking = by_id(checks, blocker)
            if blocking is not None and blocking["status"] != "Pass":
                notes.append("refused [%s] %s: %s"
                             % (cid, blocker, blocking["title"]))
                continue
        summary = (handler.__doc__ or "").strip().splitlines()[0]
        if not do_apply:
            notes.append("would apply [%s] %s" % (cid, summary))
            continue
        try:
            record = handler(env, checks, facts)
        except FixRefused as exc:
            notes.append("refused [%s] %s" % (cid, exc))
            continue
        except Exception as exc:
            notes.append("failed [%s] %s: %s" % (cid, type(exc).__name__, exc))
            continue
        if record is None:
            notes.append("skip [%s] the target it would change is gone" % cid)
            continue
        applied.append(record)
    return applied, notes


def run(env, opts):
    """One whole diagnostic. Returns the report document."""
    checks, facts = run_checks(env, opts)
    applied, notes = apply_fixes(checks, env, facts, opts.get("apply", False),
                                 opts.get("fixes_enabled"))
    return {
        "prostall": REPORT_VERSION,
        "taken": stamp(env.now()),
        "user": env.username(),
        "elevated": env.elevated(),
        "powershell_language_mode": env.language_mode(),
        "checks": checks,
        "counts": dict(counts(checks)),
        "act_first": [c["id"] for c in act_first(checks)],
        "fixable": [c["id"] for c in fixable(checks)],
        "applied": applied,
        "notes": notes,
    }


# =============================================================================
# REPORTING
# =============================================================================

WIDTH = 79

# What each status is called in the console report. The JSON keeps the five
# status names; these are only how a person reads them.
STATUS_LABELS = {
    "Fail": "PROBLEM",
    "Warn": "WARNING",
    "Pass": "OK",
    "Info": "INFO",
    "Skipped": "NOT CHECKED",
}
LABEL_WIDTH = 13


def _wrap(text, first, rest=None):
    """Wrapped lines of one paragraph, or nothing for empty text."""
    if not (text or "").strip():
        return []
    return textwrap.wrap(text, WIDTH, initial_indent=first,
                         subsequent_indent=first if rest is None else rest,
                         break_long_words=False, break_on_hyphens=False)


def _heading(text):
    return "== %s %s" % (text, "=" * (WIDTH - len(text) - 4))


def undetermined(check):
    """Skipped, or Info on a check that says it did not measure."""
    return (check["status"] == "Skipped"
            or (check["status"] == "Info" and not check.get("measured", True)))


def next_steps(document):
    """The numbered to-do list: [(number, check)], data loss first.

    A step is a Fail or Warn that carries fix text. Numbering runs on across
    both groups, so the body of the report can point at a step by number.
    """
    found = [c for c in document["checks"]
             if c["status"] in ("Fail", "Warn") and c["fix"]]
    ordered = ([c for c in found if c["dataloss"]]
               + [c for c in found if not c["dataloss"]])
    return [(n + 1, c) for n, c in enumerate(ordered)]


def _fix_notes(document):
    """(fix id, plain sentence) for each fix that was held back or failed."""
    out = []
    titles = dict([(f[0], (f[4].__doc__ or "").strip().splitlines()[0])
                   for f in FIXES])
    for note in document["notes"]:
        match = re.match(r"(\w+(?: \w+)?) \[([\w-]+)\] ?(.*)$", note)
        if not match:
            continue
        kind, fid, rest = match.groups()
        what = titles.get(fid, fid).rstrip(".")
        if kind == "refused":
            bid = rest.split(":")[0]
            blocker = by_id(document["checks"], bid)
            out.append((fid, "%s: not done. Held back by \"%s\" [%s]."
                        % (what, blocker["title"] if blocker else bid, bid)))
        elif kind == "failed":
            out.append((fid, "%s: tried and failed (%s)." % (what, rest)))
        elif kind == "off":
            out.append((fid, "%s: turned off in FIXES_ENABLED." % what))
    return out


def render(document, verbose=False):
    """The console and text report, as a list of lines."""
    steps = next_steps(document)
    step_of = dict([(c["id"], n) for n, c in steps])
    tally = dict(counts(document["checks"]))
    lines = ["prostall: ArcGIS Pro workstation check",
             "Run on %s UTC as %s (%s)"
             % (document["taken"], document["user"],
                "as administrator" if document["elevated"]
                else "not as administrator"),
             ""]
    lines.extend(_wrap(
        "Overall: %d problem(s), %d warning(s), %d OK, %d for information, "
        "%d not checked." % (tally["Fail"], tally["Warn"], tally["Pass"],
                             tally["Info"], tally["Skipped"]), ""))
    for heading, wanted in (("RISKS TO SAVED EDITS", True),
                            ("PERFORMANCE", False)):
        lines.append("")
        lines.append(_heading(heading))
        for check in document["checks"]:
            if bool(check["dataloss"]) is not wanted:
                continue
            lines.append("")
            lines.extend(render_check(check, verbose,
                                      step=step_of.get(check["id"])))

    lines.append("")
    lines.append(_heading("WHAT TO DO NEXT"))
    first = [(n, c) for n, c in steps if c["dataloss"]]
    then = [(n, c) for n, c in steps if not c["dataloss"]]
    if not steps:
        lines.append("")
        if exit_code(document["checks"]) == 3:
            lines.extend(_wrap("Almost nothing could be checked on this "
                               "machine, so this report cannot say whether "
                               "anything needs fixing. See the list below.",
                               ""))
        else:
            lines.append("Nothing needs fixing based on what could be checked.")
    for intro, group in (("Start with these. They can cause lost edits:",
                          first),
                         ("Then these, which affect speed:", then)):
        if not group:
            continue
        lines.append("")
        lines.append(intro)
        for n, check in group:
            lines.append("")
            lines.extend(_wrap("%2d. %s [%s]" % (n, check["title"],
                                                 check["id"]),
                               "  ", "      "))
            lines.extend(_wrap(check["fix"], "      "))

    if document["fixable"]:
        lines.append("")
        lines.extend(_wrap("prostall can make %d of these changes for you. "
                           "Close ArcGIS Pro, then run prostall again with "
                           "--apply:" % len(document["fixable"]), ""))
        for cid in document["fixable"]:
            check = by_id(document["checks"], cid)
            lines.extend(_wrap("- %s [%s]" % (check["title"], cid),
                               "  ", "    "))
    held = _fix_notes(document)
    if held:
        lines.append("")
        lines.append("Automatic fixes not done this time:")
        for fid, text in held:
            lines.extend(_wrap("- [%s] %s" % (fid, text), "  ", "    "))
    if document["applied"]:
        lines.append("")
        lines.append("Changed by --apply:")
        for record in document["applied"]:
            lines.extend(_wrap("- [%s] %s" % (record["id"], record["what"]),
                               "  ", "    "))
            lines.append("    Result:  %s" % record["result"])
            lines.append("    To undo: %s" % record["undo"])

    unsure = [c for c in document["checks"] if undetermined(c) and c["fix"]]
    if unsure:
        lines.append("")
        lines.extend(_wrap("These could not be checked. Look at them by hand "
                           "if they might matter:", ""))
        for check in unsure:
            lines.append("")
            lines.extend(_wrap("- %s [%s]" % (check["title"], check["id"]),
                               "  ", "    "))
            lines.extend(_wrap(check["fix"], "    "))
    if verbose and document["notes"]:
        lines.append("")
        lines.append("Fix log:")
        for note in document["notes"]:
            lines.extend(_wrap(note, "  ", "    "))
    return lines


def render_check(check, verbose=False, step=None):
    """One check, as the report prints it.

    OK, INFO and NOT CHECKED print their one-line result; the evidence behind
    them is in --verbose. A PROBLEM or WARNING also prints why it matters and
    what was found, and points at its step in the to-do list.
    """
    pad = " " * LABEL_WIDTH
    lines = ["%-*s%s  [%s]" % (LABEL_WIDTH, STATUS_LABELS[check["status"]],
                               check["title"], check["id"])]
    lines.extend(_wrap(check["result"], pad))
    flagged = check["status"] in ("Warn", "Fail")
    if flagged or verbose:
        lines.extend(_wrap("Why it matters: %s" % check["impact"], pad)
                     if check["impact"] else [])
    if flagged and step is not None:
        lines.append("%sWhat to do: see step %d below." % (pad, step))
    if verbose and check["fix"] and step is None:
        lines.extend(_wrap("What to do: %s" % check["fix"], pad))
    if verbose and check["expected"]:
        lines.extend(_wrap("Expected: %s" % check["expected"], pad))
    if flagged or verbose:
        found = [l for l in check["observed"].split("\n") if l.strip()]
        if found:
            lines.append("%sFound:" % pad)
            lines.extend(["%s  %s" % (pad, l) for l in found])
    if verbose:
        for line in check["detail"].split("\n"):
            if line.strip():
                lines.append("%s| %s" % (pad, line))
    return lines


def write_report(document, directory, verbose=False):
    """Write the text, JSON and HTML reports. Returns the three paths."""
    if not os.path.isdir(directory):
        os.makedirs(directory)
    base = "prostall_%s" % time.strftime("%Y%m%d_%H%M%S",
                                         time.gmtime(time.time()))
    text_path = os.path.join(directory, base + ".txt")
    json_path = os.path.join(directory, base + ".json")
    html_path = os.path.join(directory, base + ".html")
    handle = open(text_path, "wb")
    try:
        handle.write(("\n".join(render(document, verbose)) + "\n")
                     .encode("utf-8"))
    finally:
        handle.close()
    handle = open(json_path, "wb")
    try:
        handle.write(json.dumps(document, indent=1, sort_keys=True)
                     .encode("utf-8"))
    finally:
        handle.close()
    write_html(document, html_path)
    return text_path, json_path, html_path


# -- The HTML report ----------------------------------------------------------
# One self-contained file: no web font, no script or stylesheet fetched from
# anywhere, so it opens the same on a locked-down workstation as on the desk of
# whoever it is mailed to. The colours and type follow the NYCEM brand guide:
# NYCEM Blue for the header, Electric Blue for headings and links, Sky Blue for
# accents, and the program colours for the status badges. Owners is an Adobe
# font a workstation will rarely have, so titles fall back to Aptos Black, the
# guide's own Microsoft substitute.

HTML_STATUS_CLASS = {
    "Fail": "fail",
    "Warn": "warn",
    "Pass": "ok",
    "Info": "info",
    "Skipped": "skip",
}

# A Windows path: a drive or a UNC share, then anything up to the first thing
# that ends a path in this tool's evidence lines. Paths hold single spaces
# ("Local Caches", "OneDrive - Example"), so a single space cannot end one; a
# double space, a column separator or a following word or number does.
_PATH_START = re.compile(r"(?:\b[A-Za-z]:\\|\\\\[\w.$-]+\\)")
_PATH_STOP = re.compile(r"\s{2}|\s[(=<\[]|\s->|[;,]\s|\s\d|\.\s|\.$|\s+$"
                        r"|\s(?:under|and|is|was|which|so|on|in|for|to|from|"
                        r"with|but|not)\s")
_FILE_EXT = re.compile(r"\.(aprx|dmp|sde|config|exe|xml|json|txt|log|zip)$",
                       re.IGNORECASE)


def find_paths(text):
    """The Windows paths in a block of evidence text, in order, once each."""
    found = []
    for line in (text or "").split("\n"):
        for start in _PATH_START.finditer(line):
            rest = line[start.start():]
            rest = rest.split('"')[0].split("<")[0]
            stop = _PATH_STOP.search(rest, 3)
            path = (rest[:stop.start()] if stop else rest).rstrip(".,;:)")
            if len(path) > 3 and path not in found:
                found.append(path)
    return found


def is_projects_root(path):
    """Is this the Projects folder, or something below it?

    A script that tells OneDrive to keep every file in a folder must never get
    a shallower one: Documents, a tenant root or the profile.
    """
    drive, rest = ntpath.splitdrive(path or "")
    parts = [p.lower() for p in re.split(r"[\\/]+", rest) if p]
    return bool(drive) and any([parts[n:n + 2] == ["arcgis", "projects"]
                                for n in range(len(parts))])


def folder_of(path):
    """The folder to open for a path: a file's parent, or the path itself."""
    return ntpath.dirname(path) if _FILE_EXT.search(path) else path


def check_paths(check):
    """The paths a person may want to open for this check.

    The folders the check measured come first and are used as they are. Only
    a check that carries none has its paths read out of its text.
    """
    if check.get("paths"):
        return list(check["paths"])
    paths = find_paths("\n".join([check["observed"], check["detail"]]))
    if check["id"] == "PF-07":
        # The session folders are listed by name under one root. The ones
        # worth opening are those the check says may hold unsaved work.
        root = (paths or [""])[0]
        names = re.findall(r"ArcGISProTemp\w+", check["detail"])
        if root and names:
            paths = [ntpath.join(root, name) for name in names] + paths
    if len(paths) > 5:
        # A long list of files (a dozen .sde files) reads better as the few
        # folders that hold them.
        folders = []
        for path in paths:
            if folder_of(path) not in folders:
                folders.append(folder_of(path))
        paths = folders
    return paths


# PowerShell ends a single-quoted string at any of these, not only at '.
_PS_SINGLE_QUOTES = re.compile("['\u2018\u2019\u201a\u201b]")


def _ps_quote(text):
    return "'%s'" % _PS_SINGLE_QUOTES.sub(lambda m: m.group(0) * 2, text)


# The undo for a folder renamed aside. Pro has usually rebuilt the folder by
# the time anyone runs it, so it first renames the rebuilt one out of the way
# (a rename onto an existing name fails, and `move` would nest the old folder
# inside the new one), then renames the saved one back. The same text is
# filled in here and, as a template, inside the generated scripts.
_UNDO_ASIDE = (
    "try { if (-not (Test-Path -LiteralPath @ASIDE@)) { throw 'The saved "
    "copy is not there, so there is nothing to put back.' }; if (Test-Path "
    "-LiteralPath @ORIG@) { Rename-Item -LiteralPath @ORIG@ -NewName "
    "(@REBUILT@ + (Get-Date -Format yyyyMMddHHmmss)) -ErrorAction Stop }; "
    "Rename-Item -LiteralPath @ASIDE@ -NewName @LEAF@ -ErrorAction Stop } "
    "catch { Write-Warning ('Undo stopped: ' + $_.Exception.Message) }")

# The same for the g*.cache files moved out of the local cache, one by one.
_UNDO_GP = (
    "try { $rebuilt = @REBUILT@ + (Get-Date -Format yyyyMMddHHmmss); foreach "
    "($f in Get-ChildItem -LiteralPath @DEST@ -File -ErrorAction Stop) { "
    "$now = Join-Path @CACHE@ $f.Name; if (Test-Path -LiteralPath $now) { "
    "New-Item -ItemType Directory -Path $rebuilt -Force -ErrorAction Stop | "
    "Out-Null; Move-Item -LiteralPath $now -Destination $rebuilt "
    "-ErrorAction Stop }; Move-Item -LiteralPath $f.FullName -Destination "
    "$now -ErrorAction Stop } } catch { Write-Warning ('Undo stopped: ' + "
    "$_.Exception.Message) }")


def _undo_aside_command(original, aside):
    """The PowerShell line that puts a folder renamed aside back."""
    leaf = ntpath.basename(original)
    return (_UNDO_ASIDE.replace("@ORIG@", _ps_quote(original))
            .replace("@REBUILT@", _ps_quote(leaf + ".rebuilt-"))
            .replace("@ASIDE@", _ps_quote(aside))
            .replace("@LEAF@", _ps_quote(leaf)))


_PRO_CLOSED = ("    if (Get-Process ArcGISPro -ErrorAction SilentlyContinue) {\n"
               "        Write-Warning 'Close ArcGIS Pro first, then run this "
               "again.'; return\n"
               "    }\n")


# -- the optional clean-up scripts ------------------------------------------
# Each moves a folder aside with a dated name and prints the command that puts
# it back. Pro rebuilds every one of these folders on its next start, so they
# are safe to run whenever Pro is closed, alone or all together. Every step
# that changes something stops on its first error (-ErrorAction Stop inside
# try/catch) and says so, so a script never reports "Moved" for a rename that
# failed.

_STAMP = "    $stamp = '{0:yyyyMMddHHmmss}' -f (Get-Date)\n"

# A script block that returns a path in single quotes, doubling any quote
# inside it. The undo lines are built while the script runs, so the quoting
# has to happen then: a profile called o'brien must still give a line that
# parses.
_QUOTE = (
    "    $q = { param($s) \"'\" + ($s -replace "
    "'[''\\u2018\\u2019\\u201a\\u201b]', '$0$0') + \"'\" }\n")

# A script block, defined once per script, that renames one folder aside. It
# returns $true when the folder is moved or was never there, $false when the
# rename failed, so a caller can tell.
_ASIDE = (
    _QUOTE +
    "    $undoAside = " + _ps_quote(_UNDO_ASIDE) + "\n"
    "    $undoLine = {\n"
    "        param($Original, $Aside)\n"
    "        $leaf = Split-Path $Original -Leaf\n"
    "        $undoAside.Replace('@ORIG@', (& $q $Original)).Replace("
    "'@REBUILT@', (& $q ($leaf + '.rebuilt-'))).Replace('@ASIDE@', "
    "(& $q $Aside)).Replace('@LEAF@', (& $q $leaf))\n"
    "    }\n"
    "    $aside = {\n"
    "        param($Folder)\n"
    "        if (-not (Test-Path -LiteralPath $Folder)) {\n"
    "            Write-Host \"Nothing to move: $Folder is not there.\"\n"
    "            return $true\n"
    "        }\n"
    "        $leaf = Split-Path $Folder -Leaf\n"
    "        $name = '{0}.aside-{1}' -f $leaf, $stamp\n"
    "        try {\n"
    "            Rename-Item -LiteralPath $Folder -NewName $name "
    "-ErrorAction Stop\n"
    "        } catch {\n"
    "            Write-Warning \"Could not move $Folder aside, so nothing "
    "changed there: $($_.Exception.Message) Close anything still using it "
    "(Pro, or the Catalog indexer) and run this again.\"\n"
    "            return $false\n"
    "        }\n"
    "        Write-Host \"Moved aside: $Folder\"\n"
    "        Write-Host (\"  To undo, close Pro and run: \" + (& $undoLine "
    "$Folder (Join-Path (Split-Path $Folder) $name)))\n"
    "        return $true\n"
    "    }\n")

_CACHE_PATH = (
    "    $cache = (Get-ItemProperty -LiteralPath "
    "'HKCU:\\Software\\ESRI\\ArcGISPro\\Settings' -Name 'Cache Path' "
    "-ErrorAction SilentlyContinue).'Cache Path'\n"
    "    if (-not $cache) { $cache = Join-Path $env:LOCALAPPDATA "
    "'ESRI\\Local Caches' }\n"
    # a trailing backslash would put the dated folder inside the cache
    "    $cache = $cache.TrimEnd('\\')\n")

# Pro's cache folder is whatever the Cache Path setting names, so the same
# refusal as cache_target_problem runs here, at the time the script runs. It
# leaves $why set to the reason, or empty when the folder may be moved.
_CACHE_GUARD = (
    "    $cacheUnsafe = {\n"
    "        param($p)\n"
    "        $full = $p.TrimEnd('\\')\n"
    "        if ($full -match '^[A-Za-z]:$' -or $full -match "
    "'^\\\\\\\\[^\\\\]+\\\\[^\\\\]+$') { return 'it is a drive or share root' }\n"
    "        $shell = @([Environment]::GetFolderPath('Desktop'), "
    "[Environment]::GetFolderPath('MyDocuments'), $env:USERPROFILE, "
    "$env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer) |\n"
    "                 Where-Object { $_ }\n"
    "        foreach ($s in $shell) {\n"
    "            $s = $s.TrimEnd('\\')\n"
    "            if ($s -eq $full -or $s.StartsWith($full + '\\', "
    "[StringComparison]::OrdinalIgnoreCase)) {\n"
    "                return \"it is, or holds, $s\"\n"
    "            }\n"
    "        }\n"
    "        $held = Get-ChildItem -LiteralPath $p -Recurse -Depth %d -Force "
    "-ErrorAction SilentlyContinue |\n"
    "                Where-Object { $_.Name -match "
    "'\\.(aprx|gdb|gdbtable|atbx)$' } | Select-Object -First 1\n"
    "        if ($held) { return \"it holds $($held.FullName)\" }\n"
    "    }\n"
    "    $why = & $cacheUnsafe $cache\n" % (CACHE_SCAN_DEPTH - 1))

# Each file moves on its own, so one that is locked is reported and left
# where it was while the rest still go, and the count is of files moved.
_GP_FILES = (
    "    $files = @(Get-ChildItem -LiteralPath $cache -File -Filter 'g*.cache' "
    "-ErrorAction SilentlyContinue |\n"
    "               Where-Object { $_.Name -match '^g\\d*\\.cache$' })\n"
    "    if (-not $files) {\n"
    "        Write-Host \"No geoprocessing cache files in $cache.\"\n"
    "        return\n"
    "    }\n"
    "    $dest = '{0}.gp-aside-{1}' -f $cache, $stamp\n"
    "    try {\n"
    "        New-Item -ItemType Directory -Path $dest -ErrorAction Stop | "
    "Out-Null\n"
    "    } catch {\n"
    "        Write-Warning \"Could not make $dest, so nothing was moved: "
    "$($_.Exception.Message)\"\n"
    "        return\n"
    "    }\n"
    "    $moved = 0\n"
    "    foreach ($f in $files) {\n"
    "        try {\n"
    "            Move-Item -LiteralPath $f.FullName -Destination (Join-Path "
    "$dest $f.Name) -ErrorAction Stop\n"
    "            $moved++\n"
    "        } catch {\n"
    "            Write-Warning \"Could not move $($f.Name), so it stays where "
    "it was: $($_.Exception.Message)\"\n"
    "        }\n"
    "    }\n"
    "    Write-Host \"Moved $moved of $($files.Count) geoprocessing cache "
    "file(s) to $dest\"\n"
    "    if ($moved) {\n"
    "        $undoGp = " + _ps_quote(_UNDO_GP) + "\n"
    "        Write-Host (\"  To undo, close Pro and run: \" + $undoGp.Replace("
    "'@REBUILT@', (& $q ($cache + '.gp-rebuilt-'))).Replace('@DEST@', "
    "(& $q $dest)).Replace('@CACHE@', (& $q $cache)))\n"
    "    }\n")

_FOLDERS = (
    ("index", "Join-Path $env:LOCALAPPDATA 'ESRI\\Index'"),
    ("addins", "Join-Path $env:LOCALAPPDATA 'ESRI\\ArcGISPro\\AssemblyCache'"),
    ("history", "Join-Path $env:APPDATA 'ESRI\\ArcGISPro\\ArcToolbox\\History'"),
)


def _aside_script(*folders):
    """One pasteable block that renames each named folder aside."""
    exprs = dict(_FOLDERS)
    body = "".join(["    $null = & $aside (%s)\n" % exprs[f] for f in folders])
    return "& {\n" + _PRO_CLOSED + _STAMP + _ASIDE + body + "}"


_CACHE_REFUSED = ("    if ($why) { Write-Warning \"Not touching $cache because "
                  "$why.\"; return }\n")


def _gp_cache_script():
    return ("& {\n" + _PRO_CLOSED + _STAMP + _QUOTE + _CACHE_PATH
            + _CACHE_GUARD + _CACHE_REFUSED + _GP_FILES + "}")


def _whole_cache_script():
    return ("& {\n" + _PRO_CLOSED + _STAMP + _ASIDE + _CACHE_PATH
            + _CACHE_GUARD + _CACHE_REFUSED + "    $null = & $aside $cache\n}")


def _everything_script():
    exprs = dict(_FOLDERS)
    return ("& {\n" + _PRO_CLOSED + _STAMP + _ASIDE + _CACHE_PATH
            + _CACHE_GUARD
            + "    $failed = 0\n"
            + "    if ($why) { Write-Warning \"Not touching $cache because "
              "$why.\"; $failed++ }\n"
              "    elseif (-not (& $aside $cache)) { $failed++ }\n"
            + "".join(["    if (-not (& $aside (%s))) { $failed++ }\n"
                       % exprs[f] for f in ("index", "addins", "history")])
            + "    if ($failed) {\n"
              "        Write-Warning \"$failed folder(s) could not be moved. "
              "The ones that were are listed above, each with its undo.\"; "
              "return\n"
              "    }\n"
              "    Write-Host 'Done. Pro rebuilds these folders the next time "
              "it starts, so the first start is slower than usual.'\n}")


_SOFT_RESET = (
    "& {\n"
    "    $Preview = $true    # change to $false to reset\n"
    + _PRO_CLOSED + _STAMP + _ASIDE +
    "    $folders = @(Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA "
    "'ESRI') -Directory -Filter 'ArcGISPro*' -ErrorAction SilentlyContinue |\n"
    "                 Where-Object { $_.Name -notmatch "
    "'\\.(aside|rebuilt)-' } | "
    "ForEach-Object { $_.FullName })\n"
    "    $folders += Join-Path $env:APPDATA 'ESRI\\ArcGISPro'\n"
    "    $key = 'HKCU:\\Software\\ESRI\\ArcGISPro'\n"
    "    if ($Preview) {\n"
    "        $folders | Where-Object { Test-Path -LiteralPath $_ } | "
    "ForEach-Object { Write-Host \"Would move aside: $_\" }\n"
    "        if (Test-Path -LiteralPath $key) { Write-Host \"Would back up "
    "and move aside: $key\" }\n"
    "        Write-Host 'Nothing changed. Set $Preview = $false to reset.'\n"
    "        return\n"
    "    }\n"
    "    $failed = 0\n"
    "    foreach ($f in $folders) { if (-not (& $aside $f)) { $failed++ } }\n"
    "    if ($failed) {\n"
    "        Write-Warning \"$failed folder(s) could not be moved, so the "
    "registry settings were left alone. Folders already moved are listed "
    "above, each with its undo. Close anything still using the rest and run "
    "this again.\"; return\n"
    "    }\n"
    "    if (Test-Path -LiteralPath $key) {\n"
    "        $backup = Join-Path ([Environment]::GetFolderPath('Desktop')) "
    "('ArcGISPro-settings-{0}.reg' -f $stamp)\n"
    "        reg export 'HKCU\\Software\\ESRI\\ArcGISPro' \"$backup\" /y | "
    "Out-Null\n"
    "        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath "
    "$backup)) {\n"
    "            Write-Warning \"Could not save a copy of $key to $backup, so "
    "the settings were left where they are.\"; return\n"
    "        }\n"
    "        try {\n"
    "            Rename-Item -LiteralPath $key -NewName "
    "\"ArcGISPro.aside-$stamp\" -ErrorAction Stop\n"
    "        } catch {\n"
    "            Write-Warning \"Could not move $key aside: "
    "$($_.Exception.Message) The copy in $backup is still good.\"; return\n"
    "        }\n"
    "        Write-Host \"Moved aside: $key (a copy is saved in $backup)\"\n"
    "        Write-Host (\"  To undo, close Pro and run: \" + (& $undoLine $key "
    "\"$key.aside-$stamp\"))\n"
    "    }\n"
    "    Write-Host 'Pro starts with default settings. Sign in again, and "
    "add your folder and database connections back from Favorites if they "
    "are missing.'\n"
    "}")


def optional_scripts():
    """[(title, what it does, PowerShell)] offered on every report.

    Lightest first. These are the folders Pro rebuilds on its own, so a
    person may clear them whatever the checks found: a cache can be the
    cause while every measurement reads healthy. The last one resets Pro's
    settings, and says so before it does anything.
    """
    return [
        ("Clear the geoprocessing cache files",
         "Moves only the g*.cache files out of the local cache, into a dated "
         "folder beside it. Pro builds them again once, at its next start. "
         "Try this first when Pro sits at \"Creating geoprocessing cache\".",
         _gp_cache_script()),
        ("Move the whole local cache aside",
         "Renames the local cache folder (map, tile and geoprocessing "
         "caches). Maps draw more slowly for a while as Pro refills it.",
         _whole_cache_script()),
        ("Rebuild the search index",
         "Renames the Catalog search index so Pro builds a new one. Searching "
         "in Catalog is incomplete until it finishes.",
         _aside_script("index")),
        ("Clear the add-in cache",
         "Renames the add-in cache so Pro unpacks each add-in again. Use it "
         "when an add-in misbehaves after an update.",
         _aside_script("addins")),
        ("Move the geoprocessing log files aside",
         "Renames the folder of geoprocessing XML log files. To stop them "
         "building up, turn off geoprocessing logging in Pro: Settings > "
         "Options > Geoprocessing.",
         _aside_script("history")),
        ("Do all of the above at once",
         "Moves the local cache, the search index, the add-in cache and the "
         "geoprocessing logs aside in one go, and prints how to undo each.",
         _everything_script()),
        ("Reset ArcGIS Pro's settings (soft reset)",
         "Esri's soft reset: renames Pro's settings folders and backs up and "
         "moves aside its registry settings. Projects and data are not "
         "touched, but Favorites, recent projects, sign-in and options go "
         "back to defaults. Run it as it is first: it only lists what it "
         "would do. Change $Preview to $false to reset.",
         _SOFT_RESET),
    ]


def _check_scripts(check):
    """The scripts for the checks added for geoprocessing and start-up."""
    cid = check["id"]
    out = []
    by_title = dict([(t, (t, w, c)) for t, w, c in optional_scripts()])
    if cid == "PF-30":
        if re.search(r"^PYTHON\w+ = ", check["observed"], re.MULTILINE):
            out.append((
                "Remove the Python variables",
                "Removes PYTHONPATH, PYTHONHOME and PYTHONSTARTUP from your "
                "user account and prints each old value so it can be put "
                "back. A variable set for the whole computer needs IT.",
                "& {\n" + _QUOTE +
                "    foreach ($name in 'PYTHONPATH', 'PYTHONHOME', "
                "'PYTHONSTARTUP') {\n"
                "        $value = [Environment]::GetEnvironmentVariable($name, "
                "'User')\n"
                "        if ($value) {\n"
                "            try {\n"
                "                [Environment]::SetEnvironmentVariable($name, "
                "$null, 'User')\n"
                "            } catch {\n"
                "                Write-Warning \"Could not remove ${name}: "
                "$($_.Exception.Message)\"; continue\n"
                "            }\n"
                "            Write-Host \"Removed $name (it was $value).\"\n"
                "            Write-Host (\"  To undo: [Environment]::"
                "SetEnvironmentVariable(\" + (& $q $name) + ', ' + (& $q "
                "$value) + \", 'User')\")\n"
                "        }\n"
                "        if ([Environment]::GetEnvironmentVariable($name, "
                "'Machine')) {\n"
                "            Write-Warning \"$name is also set for the whole "
                "computer. Ask IT to remove it.\"\n"
                "        }\n"
                "    }\n"
                "    Write-Host 'Sign out and back in (or restart) so Pro "
                "starts without them.'\n"
                "}"))
        if "<older release>" in check["observed"]:
            out.append((
                "Switch Pro back to its own Python environment",
                "Points Pro at arcgispro-py3, the environment installed with "
                "this release. The old clone is left in place; clone "
                "arcgispro-py3 again in Package Manager if you need extra "
                "packages.",
                "& {\n" + _PRO_CLOSED +
                "    $pro = (Get-ItemProperty -LiteralPath "
                "'HKLM:\\SOFTWARE\\ESRI\\ArcGISPro' -ErrorAction "
                "SilentlyContinue).InstallDir\n"
                "    if (-not $pro) { $pf = $env:ProgramW6432; "
                "if (-not $pf) { $pf = $env:ProgramFiles }; "
                "$pro = Join-Path $pf 'ArcGIS\\Pro' }\n"
                "    $swap = Join-Path $pro 'bin\\Python\\Scripts\\proswap.bat'\n"
                "    if (-not (Test-Path -LiteralPath $swap)) {\n"
                "        Write-Warning \"proswap.bat is not at $swap.\"; return\n"
                "    }\n"
                "    & $swap arcgispro-py3\n"
                "    if ($LASTEXITCODE -ne 0) {\n"
                "        Write-Warning \"proswap.bat failed (exit code "
                "$LASTEXITCODE), so Pro's Python environment was not "
                "changed.\"; return\n"
                "    }\n"
                "    Write-Host 'Pro uses arcgispro-py3 from its next start. To "
                "go back, pick the clone in Pro: Settings > Package Manager.'\n"
                "}"))
        out.append(by_title["Clear the geoprocessing cache files"])
        if re.search(r"ArcToolbox\\History  \d+ log", check["observed"]):
            out.append(by_title["Move the geoprocessing log files aside"])
    elif cid == "PF-31":
        if "tracing: on" in check["observed"]:
            out.append((
                "Turn off ODBC tracing",
                "Stops ODBC tracing for your account and prints the command to "
                "turn it back on. Tracing set for the whole computer needs "
                "IT.",
                "& {\n"
                "    $key = 'HKCU:\\Software\\ODBC\\ODBC.INI\\ODBC'\n"
                "    if ((Get-ItemProperty -LiteralPath $key -Name Trace "
                "-ErrorAction SilentlyContinue).Trace -eq '1') {\n"
                "        try {\n"
                "            Set-ItemProperty -LiteralPath $key -Name Trace "
                "-Value '0' -ErrorAction Stop\n"
                "            Write-Host 'ODBC tracing is off for your "
                "account.'\n"
                "            Write-Host \"  To undo: Set-ItemProperty "
                "-LiteralPath '$key' -Name Trace -Value '1'\"\n"
                "        } catch {\n"
                "            Write-Warning \"Could not turn ODBC tracing off: "
                "$($_.Exception.Message)\"\n"
                "        }\n"
                "    } else {\n"
                "        Write-Host 'ODBC tracing was not on for your account.'\n"
                "    }\n"
                "    if ((Get-ItemProperty -LiteralPath "
                "'HKLM:\\SOFTWARE\\ODBC\\ODBC.INI\\ODBC' -Name Trace "
                "-ErrorAction SilentlyContinue).Trace -eq '1') {\n"
                "        Write-Warning 'Tracing is also on for the whole "
                "computer. Ask IT to stop it in ODBC Data Sources (64-bit) > "
                "Tracing.'\n"
                "    }\n"
                "}"))
        out.append((
            "List the SQL Server drivers",
            "Read-only. Lists the 64-bit SQL Server ODBC drivers, to send to "
            "IT with the request.",
            "Get-OdbcDriver -Platform '64-bit' | Where-Object Name -like "
            "'*SQL Server*' | Format-Table Name, Platform -AutoSize"))
    elif cid == "PF-32":
        host = check["observed"].split(" -> ")[0].strip()
        if host and not re.search(r"[\s'\"]", host):
            out.append((
                "Time the name lookup again",
                "Read-only. Looks the server up three times and shows the DNS "
                "servers this computer asks, for the network team.",
                "& {\n"
                "    1..3 | ForEach-Object {\n"
                "        $ms = (Measure-Command { Resolve-DnsName -Name %s "
                "-DnsOnly -ErrorAction SilentlyContinue }).TotalMilliseconds\n"
                "        Write-Host (\"Lookup {0}: {1:N0} ms\" -f $_, $ms)\n"
                "    }\n"
                "    Get-DnsClientServerAddress -AddressFamily IPv4 | "
                "Where-Object ServerAddresses | Format-Table InterfaceAlias, "
                "ServerAddresses -AutoSize\n"
                "}" % _ps_quote(host)))
    elif cid == "PF-33":
        out.append((
            "List the add-in folders",
            "Read-only. Shows each add-in folder Pro reads at start-up and "
            "whether it can be reached now.",
            "& {\n"
            "    foreach ($key in 'HKCU:\\Software\\ESRI\\ArcGISPro\\Settings"
            "\\Add-In Folders', 'HKLM:\\SOFTWARE\\ESRI\\ArcGISPro\\Settings"
            "\\Add-In Folders') {\n"
            "        $item = Get-Item -LiteralPath $key -ErrorAction "
            "SilentlyContinue\n"
            "        if (-not $item) { continue }\n"
            "        foreach ($name in $item.GetValueNames()) {\n"
            "            $path = if ($name -match '^[A-Za-z]:\\\\|^\\\\\\\\') "
            "{ $name } else { $item.GetValue($name) }\n"
            "            [pscustomobject]@{ Folder = $path; Reachable = "
            "[bool](Test-Path -LiteralPath $path) }\n"
            "        }\n"
            "    }\n"
            "}"))
        out.append(by_title["Clear the add-in cache"])
    return out


def cleanup_scripts(check):
    """[(title, what it does, PowerShell)] that help with this check's step.

    These are offered, not run: the person copies one into PowerShell. Each is
    wrapped in & { } so a pasted script stops as a whole when a guard says
    stop, rather than one line at a time. Nothing here deletes a file or a
    folder. The ones that clear folders rename them aside and print the
    undo, and the session-folder one only after a preview run that changes
    nothing.
    """
    cid = check["id"]
    # The folders the check measured. Never check_paths: that reads prose.
    paths = list(check.get("paths") or [])
    out = []
    if cid == "PF-07":
        keep = re.findall(r"ArcGISProTemp\w+", check["detail"])
        out.append((
            "List the session folders",
            "Read-only. Shows each leftover session folder with its size and "
            "how many project files it holds, newest first.",
            "& {\n"
            "    Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter "
            "'ArcGISProTemp*' |\n"
            "        Sort-Object LastWriteTime -Descending |\n"
            "        ForEach-Object {\n"
            "            $files = Get-ChildItem -LiteralPath $_.FullName "
            "-Recurse -File -ErrorAction SilentlyContinue\n"
            "            [pscustomobject]@{\n"
            "                Folder   = $_.FullName\n"
            "                Modified = $_.LastWriteTime\n"
            "                SizeMB   = [math]::Round(($files | Measure-Object "
            "Length -Sum).Sum / 1MB, 1)\n"
            "                Projects = @($files | Where-Object Extension -eq "
            "'.aprx').Count\n"
            "            }\n"
            "        } | Format-Table -AutoSize\n"
            "}"))
        out.append((
            "Move old session folders aside",
            "Renames session folders older than 7 days to <name>.aside-<date> "
            "and prints the undo for each. It keeps any folder that holds a "
            "project file, and the ones this report says may hold unsaved "
            "work. Nothing is deleted: the renamed folders still take their "
            "space until you remove them yourself. The first run only lists "
            "what it would do; change $Preview to $false to act.",
            "& {\n"
            "    $Preview = $true    # change to $false to move the folders "
            "aside\n"
            "    $Days    = 7\n"
            "    $Keep    = @(" + ", ".join([_ps_quote(k) for k in keep])
            + ")\n"
            + _PRO_CLOSED + _STAMP + _ASIDE +
            "    $cutoff = (Get-Date).AddDays(-$Days)\n"
            "    Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter "
            "'ArcGISProTemp*' |\n"
            "        Where-Object { $_.LastWriteTime -lt $cutoff -and "
            "$_.Name -notmatch '\\.aside-' } |\n"
            "        ForEach-Object {\n"
            "            $held = Get-ChildItem -LiteralPath $_.FullName -Recurse "
            "-File -Filter '*.aprx' -ErrorAction SilentlyContinue\n"
            "            if ($held -or $Keep -contains $_.Name) {\n"
            "                Write-Host \"Kept, may hold unsaved work: "
            "$($_.FullName)\"; return\n"
            "            }\n"
            "            if ($Preview) { Write-Host \"Would move aside: "
            "$($_.FullName)\"; return }\n"
            "            $null = & $aside $_.FullName\n"
            "        }\n"
            "}"))
    elif cid == "PF-06" and paths and check["autofixable"]:
        out.append((
            "Move the cache aside",
            "Does what --apply does: renames the cache folder so Pro builds a "
            "fresh one. Nothing is deleted, and it prints the command to undo. "
            "Once Pro has worked well for a week, the renamed folder can go.",
            "& {\n"
            "    $Cache = " + _ps_quote(paths[0]) + "\n"
            + _PRO_CLOSED + _STAMP + _ASIDE + _CACHE_GUARD
            + _CACHE_REFUSED +
            "    if (-not (Test-Path -LiteralPath $Cache)) {\n"
            "        Write-Warning \"There is no cache folder at $Cache.\"; "
            "return\n"
            "    }\n"
            "    if (& $aside $Cache) {\n"
            "        Write-Host 'Pro builds a new cache when it next starts.'\n"
            "    }\n"
            "}"))
    elif cid == "DL-09":
        out.append((
            "Collect the crash files for a support case",
            "Copies Pro's crash files into one zip on the Desktop, ready to "
            "attach to an Esri support case. The originals are not touched.",
            "& {\n"
            "    $zip = Join-Path ([Environment]::GetFolderPath('Desktop')) "
            "('ArcGISPro-crash-files-{0:yyyyMMdd}.zip' -f (Get-Date))\n"
            "    $dumps = @(Get-ChildItem -LiteralPath (Join-Path "
            "$env:LOCALAPPDATA 'ESRI\\ErrorReports') -Recurse -File -Filter "
            "'*.dmp' -ErrorAction SilentlyContinue) +\n"
            "             @(Get-ChildItem -LiteralPath (Join-Path "
            "$env:LOCALAPPDATA 'CrashDumps') -File -Filter '*ArcGIS*.dmp' "
            "-ErrorAction SilentlyContinue)\n"
            "    if (-not $dumps) { Write-Host 'No crash files found.'; "
            "return }\n"
            "    try {\n"
            "        Compress-Archive -LiteralPath $dumps.FullName "
            "-DestinationPath $zip -Force -ErrorAction Stop\n"
            "    } catch {\n"
            "        Write-Warning \"Could not write $($zip): "
            "$($_.Exception.Message)\"; return\n"
            "    }\n"
            "    Write-Host \"Copied $($dumps.Count) crash file(s) into "
            "$zip\"\n"
            "}"))
    elif cid == "DL-13":
        out.append((
            "Save these events to a spreadsheet",
            "Read-only. Saves the Pro crash and freeze events and unexpected "
            "shutdowns from the last %d days to a CSV file on the Desktop, "
            "for a support case." % EVENT_WINDOW_DAYS,
            "& {\n"
            "    $since = (Get-Date).AddDays(-%d)\n"
            "    $csv = Join-Path ([Environment]::GetFolderPath('Desktop')) "
            "('ArcGISPro-events-{0:yyyyMMdd}.csv' -f (Get-Date))\n"
            "    $app = Get-WinEvent -FilterHashtable @{LogName='Application'; "
            "Id=1000,1002; StartTime=$since} -ErrorAction SilentlyContinue |\n"
            "        Where-Object { $_.Message -match 'ArcGISPro' }\n"
            "    $sys = Get-WinEvent -FilterHashtable @{LogName='System'; "
            "Id=41,6008; StartTime=$since} -ErrorAction SilentlyContinue\n"
            "    try {\n"
            "        @($app) + @($sys) | Sort-Object TimeCreated -Descending |\n"
            "            Select-Object TimeCreated, LogName, Id, ProviderName,\n"
            "                @{n='Message'; e={ ($_.Message -split "
            "\"`r?`n\")[0] }} |\n"
            "            Export-Csv -LiteralPath $csv -NoTypeInformation "
            "-ErrorAction Stop\n"
            "    } catch {\n"
            "        Write-Warning \"Could not write $($csv): "
            "$($_.Exception.Message)\"; return\n"
            "    }\n"
            "    Write-Host \"Saved to $csv\"\n"
            "}" % EVENT_WINDOW_DAYS))
    elif cid == "DL-07" and [p for p in paths if is_projects_root(p)]:
        # Only the project folders the check measured, quoted whole. A
        # shallower folder would pin every file in the profile.
        roots = [p for p in paths if is_projects_root(p)]
        out.append((
            "Keep the project folder on this computer",
            "Tells OneDrive to download everything in the project folder and "
            "keep it here, the same as right-clicking it and choosing "
            "\"Always keep on this device\". A stopgap until the projects "
            "move out of OneDrive.",
            "& {\n"
            "    foreach ($Folder in @(%s)) {\n"
            "        if ($Folder -notmatch '\\\\ArcGIS\\\\Projects(\\\\|$)') {\n"
            "            Write-Warning \"$Folder is not a project folder, so it "
            "was not pinned.\"; continue\n"
            "        }\n"
            "        attrib +P -U \"$Folder\"\n"
            "        attrib +P -U \"$Folder\\*\" /S /D\n"
            "        Write-Host \"OneDrive will download and keep everything "
            "under $Folder.\"\n"
            "    }\n"
            "}" % ", ".join([_ps_quote(p) for p in roots])))
    elif cid == "PF-15":
        out.append((
            "Switch to the High performance power plan",
            "Changes the active power plan and prints the command to switch "
            "back. If your organisation hides the plan, it says so and "
            "changes nothing.",
            "& {\n"
            "    $before = [regex]::Match((powercfg /getactivescheme | "
            "Out-String), '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-"
            "[0-9a-fA-F]{12}').Value\n"
            "    if (-not $before) {\n"
            "        Write-Warning 'The active plan could not be read, so it "
            "cannot be restored. Nothing was changed.'; return\n"
            "    }\n"
            "    powercfg /setactive %s\n"
            "    if ($LASTEXITCODE -ne 0) {\n"
            "        Write-Warning 'The High performance plan is not "
            "available here. Ask IT.'; return\n"
            "    }\n"
            "    powercfg /getactivescheme\n"
            "    Write-Host \"To undo: powercfg /setactive $before\"\n"
            "}" % HIGH_PERFORMANCE_PLAN))
    elif cid == "PF-13":
        out.append((
            "Find the biggest folders in your profile",
            "Read-only. Lists the 15 largest folders under your user profile. "
            "It can take a few minutes on a full disk.",
            "& {\n"
            "    Get-ChildItem -LiteralPath $env:USERPROFILE -Directory -Force "
            "-ErrorAction SilentlyContinue |\n"
            "        ForEach-Object {\n"
            "            $bytes = (Get-ChildItem -LiteralPath $_.FullName "
            "-Recurse -File -Force -ErrorAction SilentlyContinue |\n"
            "                      Measure-Object Length -Sum).Sum\n"
            "            [pscustomobject]@{ Folder = $_.FullName; SizeGB = "
            "[math]::Round($bytes / 1GB, 2) }\n"
            "        } | Sort-Object SizeGB -Descending | Select-Object "
            "-First 15 | Format-Table -AutoSize\n"
            "}"))
        out.append((
            "Open Storage Sense",
            "Opens the Windows settings page that clears temporary files and "
            "the Recycle Bin.",
            "Start-Process ms-settings:storagesense"))
    elif cid == "PF-11":
        out.append((
            "Open Windows graphics settings",
            "Opens the page where ArcGIS Pro can be set to High performance "
            "by hand, if you would rather not use --apply.",
            "Start-Process ms-settings:display-advancedgraphics"))
    else:
        out.extend(_check_scripts(check))
    return out


_HTML_CSS = """
:root {
  --nycem-blue: #222b4e; --electric-blue: #2b358e; --sky-blue: #b5cbe7;
  --hazard-orange: #f44e1c; --notify-red: #d70010; --ready-yellow: #f4e203;
  --cert-green: #59ad46; --ink: #1b2140; --muted: #4a5170; --line: #d5dbe8;
  --paper: #ffffff; --wash: #f2f5fa;
  --title-font: "Owners", "Aptos Black", "Aptos", "Segoe UI Black",
                "Arial Black", sans-serif;
  --body-font: "Aptos", "Segoe UI", Calibri, Arial, sans-serif;
  --code-font: Consolas, "Cascadia Mono", "Courier New", monospace;
}
* { box-sizing: border-box; }
html { background: var(--wash); }
body { margin: 0; color: var(--ink); background: var(--wash);
       font: 16px/1.5 var(--body-font); }
a { color: var(--electric-blue); }
header { position: relative; background: var(--nycem-blue); color: #fff;
         padding: 28px 16px 26px; overflow: hidden; }
header::after { content: ""; position: absolute; top: 0; right: 32px;
                width: 26px; height: 58px; background: var(--sky-blue); }
.wrap { max-width: 980px; margin: 0 auto; }
.org { margin: 0 0 6px; font: 700 13px/1.3 var(--body-font);
       letter-spacing: .06em; text-transform: uppercase; color: var(--sky-blue); }
h1, h2, h3 { font-family: var(--title-font); font-weight: 900; margin: 0; }
h1 { font-size: 32px; line-height: 1.15; }
.run { margin: 8px 0 0; color: #dfe6f3; font-size: 15px; }
main { padding: 0 16px 48px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
         gap: 12px; margin: 24px 0 12px; }
.tile { background: var(--paper); border: 1px solid var(--line);
        border-top: 6px solid var(--muted); padding: 12px 14px; }
.tile b { display: block; font: 900 30px/1 var(--title-font); }
.tile span { color: var(--muted); font-size: 14px; }
.tile.fail { border-top-color: var(--notify-red); }
.tile.warn { border-top-color: var(--hazard-orange); }
.tile.ok { border-top-color: var(--cert-green); }
.tile.info { border-top-color: var(--sky-blue); }
.verdict { background: var(--paper); border-left: 6px solid var(--electric-blue);
           padding: 14px 16px; margin: 0 0 8px; font-size: 17px; }
.verdict a { font-weight: 700; }
section { margin-top: 36px; }
section > h2 { color: var(--nycem-blue); font-size: 26px;
               padding-bottom: 6px; border-bottom: 3px solid var(--sky-blue);
               margin-bottom: 14px; }
.lede { color: var(--muted); margin: -6px 0 14px; font-style: italic; }
.card { background: var(--paper); border: 1px solid var(--line);
        border-left: 6px solid var(--line); padding: 14px 16px; margin: 0 0 10px; }
.card.fail { border-left-color: var(--notify-red); }
.card.warn { border-left-color: var(--hazard-orange); }
.card.ok { border-left-color: var(--cert-green); }
.card.info { border-left-color: var(--sky-blue); }
.card-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 10px; }
.card h3 { font: 700 18px/1.3 var(--body-font); color: var(--nycem-blue); }
.cid { color: var(--muted); font: 13px var(--code-font); }
.badge { display: inline-block; min-width: 96px; text-align: center;
         padding: 2px 8px; font: 800 12px/1.6 var(--body-font);
         letter-spacing: .05em; border-radius: 3px; }
.badge.fail { background: var(--notify-red); color: #fff; }
.badge.warn { background: var(--ready-yellow); color: var(--nycem-blue); }
.badge.ok { background: var(--cert-green); color: var(--nycem-blue); }
.badge.info { background: var(--sky-blue); color: var(--nycem-blue); }
.badge.skip { background: #e3e6ee; color: var(--nycem-blue); }
.result { margin: 6px 0 0; }
.why { margin: 8px 0 0; }
.why b, .todo b { color: var(--nycem-blue); }
.todo { margin: 8px 0 0; }
details { margin-top: 8px; }
summary { cursor: pointer; color: var(--electric-blue); font-weight: 700;
          font-size: 14px; }
pre { margin: 8px 0 0; padding: 10px 12px; background: var(--wash);
      border: 1px solid var(--line); font: 13px/1.45 var(--code-font);
      white-space: pre-wrap; overflow-wrap: anywhere; }
.kv { margin: 8px 0 0; font-size: 14px; color: var(--muted); }
.steps { list-style: none; margin: 0; padding: 0; counter-reset: none; }
.step { background: var(--paper); border: 1px solid var(--line);
        padding: 16px; margin: 0 0 12px; display: grid;
        grid-template-columns: 44px 1fr; gap: 0 12px; }
.step .num { width: 40px; height: 40px; display: grid; place-items: center;
             background: var(--nycem-blue); color: #fff;
             font: 900 20px/1 var(--title-font); }
.step.dataloss .num { background: var(--notify-red); }
.step h3 { font: 700 18px/1.3 var(--body-font); color: var(--nycem-blue);
           margin-top: 8px; }
.step-body { min-width: 0; }
.group-intro { font: 700 17px/1.4 var(--body-font); color: var(--nycem-blue);
               margin: 18px 0 10px; }
.paths { margin: 10px 0 0; padding: 0; list-style: none; }
.paths li { display: flex; flex-wrap: wrap; align-items: center; gap: 6px;
            margin: 0 0 6px; }
.path { font: 13px/1.4 var(--code-font); background: #eaf0f9;
        border: 1px solid var(--sky-blue); padding: 3px 8px;
        overflow-wrap: anywhere; min-width: 0; }
button.copy, a.open { font: 700 12px/1 var(--body-font); padding: 6px 10px;
        border: 1px solid var(--electric-blue); background: #fff;
        color: var(--electric-blue); cursor: pointer; text-decoration: none;
        border-radius: 3px; }
button.copy:hover, a.open:hover { background: var(--electric-blue); color: #fff; }
button.copy.done { background: var(--cert-green); border-color: var(--cert-green);
                   color: var(--nycem-blue); }
.script { margin: 12px 0 0; border: 1px solid var(--line); }
.script-head { display: flex; flex-wrap: wrap; justify-content: space-between;
               align-items: center; gap: 8px; background: var(--nycem-blue);
               color: #fff; padding: 8px 12px; }
.script-head b { font-size: 15px; }
.script-head button.copy { border-color: #fff; }
.script p { margin: 8px 12px 0; font-size: 14px; color: var(--muted); }
.script pre { margin: 8px 12px 12px; background: #0f1530; color: #e8edf8;
              border: 0; overflow-x: auto; white-space: pre; }
.sub { font: 700 15px/1.4 var(--body-font); color: var(--nycem-blue);
       margin: 14px 0 4px; }
.box { background: var(--paper); border: 1px solid var(--line);
       padding: 12px 16px; margin: 0 0 12px; }
.box ul { margin: 6px 0 0; padding-left: 20px; }
.box li { margin: 0 0 6px; }
.tip { font-size: 14px; color: var(--muted); }
footer { padding: 18px 16px 32px; color: var(--muted); font-size: 13px;
         border-top: 1px solid var(--line); }
@media (max-width: 560px) {
  h1 { font-size: 26px; }
  header::after { right: 16px; width: 18px; height: 40px; }
  .step { grid-template-columns: 1fr; }
  .step .num { margin-bottom: 6px; }
}
@media print {
  html, body { background: #fff; }
  button.copy, a.open { display: none; }
  details { display: block; }
  details > summary { display: none; }
  .card, .step, .script { break-inside: avoid; }
  .script pre { background: #fff; color: #000; border: 1px solid var(--line); }
}
"""

_HTML_JS = """
function copyText(text, button) {
  function done() {
    button.textContent = "Copied";
    button.classList.add("done");
    setTimeout(function () {
      button.textContent = button.getAttribute("data-label");
      button.classList.remove("done");
    }, 1600);
  }
  function fallback() {
    var area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); done(); } catch (e) {}
    document.body.removeChild(area);
  }
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done, fallback);
  } else {
    fallback();
  }
}
document.addEventListener("click", function (event) {
  var button = event.target.closest("button.copy");
  if (!button) { return; }
  var source = document.getElementById(button.getAttribute("data-for"));
  if (source) { copyText(source.textContent, button); }
});
"""


def _h(text):
    """Escape text for HTML."""
    return (("%s" % (text if text is not None else ""))
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _file_url(path):
    """A file:/// link for a local or UNC path."""
    if path.startswith("\\\\"):
        url = "file:" + path.replace("\\", "/")
    else:
        url = "file:///" + path.replace("\\", "/")
    return url.replace("%", "%25").replace(" ", "%20").replace("#", "%23")


class _Ids(object):
    """Unique element ids, so each Copy button finds its own text."""

    def __init__(self):
        self.n = 0

    def next(self):
        self.n += 1
        return "c%d" % self.n


def _html_paths(paths, ids):
    if not paths:
        return []
    out = ['<ul class="paths">']
    for path in paths:
        eid = ids.next()
        out.append('<li><code class="path" id="%s">%s</code>'
                   '<button class="copy" type="button" data-for="%s" '
                   'data-label="Copy path">Copy path</button>'
                   '<a class="open" href="%s">Open folder</a></li>'
                   % (eid, _h(path), eid, _h(_file_url(folder_of(path)))))
    out.append("</ul>")
    return out


def _html_scripts(scripts, ids):
    out = []
    for title, what, code in scripts:
        eid = ids.next()
        out.append('<div class="script"><div class="script-head">'
                   '<b>%s</b><button class="copy" type="button" '
                   'data-for="%s" data-label="Copy script">Copy script'
                   '</button></div><p>%s</p><pre id="%s">%s</pre></div>'
                   % (_h(title), eid, _h(what), eid, _h(code)))
    return out


def _html_check(check, step, ids):
    css = HTML_STATUS_CLASS[check["status"]]
    flagged = check["status"] in ("Warn", "Fail")
    out = ['<article class="card %s" id="%s">' % (css, _h(check["id"])),
           '<div class="card-head"><span class="badge %s">%s</span>'
           '<h3>%s</h3><span class="cid">%s</span></div>'
           % (css, STATUS_LABELS[check["status"]], _h(check["title"]),
              _h(check["id"]))]
    if check["result"]:
        out.append('<p class="result">%s</p>' % _h(check["result"]))
    if flagged and check["impact"]:
        out.append('<p class="why"><b>Why it matters:</b> %s</p>'
                   % _h(check["impact"]))
    if flagged and step is not None:
        out.append('<p class="todo"><b>What to do:</b> '
                   '<a href="#step-%d">see step %d</a>.</p>' % (step, step))
    found = [l for l in check["observed"].split("\n") if l.strip()]
    extra = []
    if check["impact"] and not flagged:
        extra.append('<p class="kv"><b>Why it matters:</b> %s</p>'
                     % _h(check["impact"]))
    if check["fix"] and step is None:
        extra.append('<p class="kv"><b>What to do:</b> %s</p>'
                     % _h(check["fix"]))
    if check["expected"]:
        extra.append('<p class="kv"><b>Expected:</b> %s</p>'
                     % _h(check["expected"]))
    if found:
        extra.append("<pre>%s</pre>" % _h("\n".join(found)))
    if check["detail"].strip():
        extra.append('<p class="kv">%s</p>'
                     % _h(check["detail"]).replace("\n", "<br>"))
    if extra:
        out.append("<details%s><summary>%s</summary>%s</details>"
                   % (" open" if flagged else "",
                      "What was found" if flagged else "Details",
                      "".join(extra)))
    out.append("</article>")
    return out


def render_html(document):
    """The report as one self-contained HTML page, returned as a string.

    Same content and order as the text report: each check with its result,
    then the numbered steps at the end. The steps add what the text report
    cannot: the folders involved, with a Copy button and a link, and short
    PowerShell scripts for the cleanups a person would otherwise type by hand.
    """
    ids = _Ids()
    steps = next_steps(document)
    step_of = dict([(c["id"], n) for n, c in steps])
    tally = dict(counts(document["checks"]))
    who = "%s UTC, as %s (%s)" % (
        document["taken"], document["user"],
        "as administrator" if document["elevated"] else "not as administrator")
    out = ["<!doctype html>", '<html lang="en">', "<head>",
           '<meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, '
           'initial-scale=1">',
           "<title>ArcGIS Pro Workstation Check</title>",
           "<style>%s</style>" % _HTML_CSS, "</head>", "<body>",
           '<header><div class="wrap">']
    if HTML_ORG_NAME:
        out.append('<p class="org">%s</p>' % _h(HTML_ORG_NAME))
    out.append("<h1>ArcGIS Pro workstation check</h1>")
    out.append('<p class="run">Run on %s</p>' % _h(who))
    out.append("</div></header>")
    out.append('<main><div class="wrap">')

    out.append('<div class="tiles">')
    for status, word in (("Fail", "problems"), ("Warn", "warnings"),
                         ("Pass", "OK"), ("Info", "for information"),
                         ("Skipped", "not checked")):
        out.append('<div class="tile %s"><b>%d</b><span>%s</span></div>'
                   % (HTML_STATUS_CLASS[status], tally[status], word))
    out.append("</div>")
    if steps:
        verdict = ('%d thing(s) need attention. '
                   '<a href="#next">Go to what to do next</a>.' % len(steps))
    elif exit_code(document["checks"]) == 3:
        verdict = ("Almost nothing could be checked on this machine, so this "
                   "report cannot say whether anything needs fixing. "
                   '<a href="#next">See what could not be checked</a>.')
    else:
        verdict = "Nothing needs fixing based on what could be checked."
    out.append('<p class="verdict">%s</p>' % verdict)

    for heading, lede, wanted in (
            ("Risks to saved edits",
             "Checks for causes of lost or unsaved work.", True),
            ("Performance", "Checks for causes of slowness and freezes.",
             False)):
        out.append("<section><h2>%s</h2><p class=\"lede\">%s</p>"
                   % (heading, lede))
        for check in document["checks"]:
            if bool(check["dataloss"]) is wanted:
                out.extend(_html_check(check, step_of.get(check["id"]), ids))
        out.append("</section>")

    out.append('<section id="next"><h2>What to do next</h2>')
    if not steps:
        out.append('<div class="box"><p>%s</p></div>' % (
            "Almost nothing could be checked on this machine, so this report "
            "cannot say whether anything needs fixing."
            if exit_code(document["checks"]) == 3 else
            "Nothing needs fixing based on what could be checked."))
    for intro, wanted in (("Start with these. They can cause lost edits:",
                           True),
                          ("Then these, which affect speed:", False)):
        group = [(n, c) for n, c in steps if bool(c["dataloss"]) is wanted]
        if not group:
            continue
        out.append('<p class="group-intro">%s</p><ol class="steps">' % intro)
        for n, check in group:
            out.append('<li class="step%s" id="step-%d">'
                       '<span class="num">%d</span><div class="step-body">'
                       '<h3>%s <a class="cid" href="#%s">%s</a></h3>'
                       '<p>%s</p>'
                       % (" dataloss" if wanted else "", n, n,
                          _h(check["title"]), _h(check["id"]),
                          _h(check["id"]), _h(check["fix"])))
            paths = check_paths(check)
            if paths:
                out.append('<p class="sub">Folders involved</p>')
                out.extend(_html_paths(paths, ids))
            scripts = cleanup_scripts(check)
            if scripts:
                out.append('<p class="sub">Scripts that can help</p>')
                out.extend(_html_scripts(scripts, ids))
            out.append("</div></li>")
        out.append("</ol>")
    if any([cleanup_scripts(c) for n, c in steps]):
        out.append('<p class="tip">To run a script: open Windows PowerShell '
                   'from the Start menu (not as administrator), paste it, '
                   'and press Enter. Scripts that change anything check that '
                   'ArcGIS Pro is closed first.</p>')

    if document["fixable"]:
        out.append('<div class="box"><p><b>prostall can make %d of these '
                   'changes for you.</b> Close ArcGIS Pro, then run prostall '
                   'again with <code>--apply</code>:</p><ul>'
                   % len(document["fixable"]))
        for cid in document["fixable"]:
            check = by_id(document["checks"], cid)
            out.append('<li><a href="#%s">%s</a> [%s]</li>'
                       % (_h(cid), _h(check["title"]), _h(cid)))
        out.append("</ul></div>")
    held = _fix_notes(document)
    if held:
        out.append('<div class="box"><p><b>Automatic fixes not done this '
                   'time:</b></p><ul>')
        out.extend(['<li>[%s] %s</li>' % (_h(fid), _h(text))
                    for fid, text in held])
        out.append("</ul></div>")
    if document["applied"]:
        out.append('<div class="box"><p><b>Changed by --apply:</b></p><ul>')
        for record in document["applied"]:
            eid = ids.next()
            out.append('<li>[%s] %s<br>Result: <code>%s</code><br>To undo: '
                       '<code id="%s">%s</code> <button class="copy" '
                       'type="button" data-for="%s" data-label="Copy">Copy'
                       '</button></li>'
                       % (_h(record["id"]), _h(record["what"]),
                          _h(record["result"]), eid, _h(record["undo"]), eid))
        out.append("</ul></div>")
    unsure = [c for c in document["checks"] if undetermined(c) and c["fix"]]
    if unsure:
        out.append('<div class="box"><p><b>These could not be checked.</b> '
                   'Look at them by hand if they might matter:</p><ul>')
        for check in unsure:
            out.append('<li><a href="#%s">%s</a> [%s]: %s</li>'
                       % (_h(check["id"]), _h(check["title"]),
                          _h(check["id"]), _h(check["fix"])))
        out.append("</ul></div>")
    out.append("</section>")

    out.append('<section id="cleanup"><h2>Optional clean-up</h2>'
               '<p class="lede">Caches and settings Pro rebuilds on its own. '
               'A cache can slow Pro down even when every check above reads '
               'OK, so these are offered on every report. Each script moves '
               'folders aside with a dated name, never deletes them, and '
               'prints the command to put them back. Run one, or all of '
               'them, with ArcGIS Pro closed. They are listed lightest '
               'first; the last one resets your Pro settings.</p>'
               '<details><summary>Show the clean-up scripts</summary>')
    out.extend(_html_scripts(optional_scripts(), ids))
    out.append('<p class="tip">To run a script: open Windows PowerShell from '
               'the Start menu (not as administrator), paste it, and press '
               'Enter.</p></details></section>')
    out.append("</div></main>")
    out.append('<footer><div class="wrap">prostall report format %d. '
               'Check results only: the scripts above run only if you paste '
               'them into PowerShell yourself.</div></footer>'
               % document["prostall"])
    out.append("<script>%s</script>" % _HTML_JS)
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def write_html(document, path):
    """Write the HTML report to one file, creating its folder."""
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        os.makedirs(folder)
    handle = open(path, "wb")
    try:
        handle.write(render_html(document).encode("utf-8"))
    finally:
        handle.close()
    return path


# =============================================================================
# SELF-TEST
# =============================================================================

def _norm(path):
    return (path or "").replace("/", "\\").rstrip("\\").lower()


class FakeEnv(Env):
    """A stand-in workstation. Every read the probes make is answered here.

    Every probe the self-test drives through this class reaches no registry,
    socket, process table or disk, which is why those assertions run
    identically on Windows and on Linux. The self-test also exercises the real
    Env separately, and runs the whole tool once on the machine it is on.
    """

    windows = True

    def __init__(self, reg=None, subkeys=None, tree=None, procs=(),
                 mem=(None, None), disks=None, power=(None,) * 6,
                 tcp_map=None, envvars=None, text=None, user="editor",
                 admin=False, clock=1700000000.0, unreadable=(), ps=None,
                 events=None, listing=None, zips=None, netdrives=(),
                 dns=None, blobs=None, perf=None, power_state=None,
                 proc_power=None, cpu=None):
        self._perf = perf
        self._reg = dict([(_norm(k), v) for k, v in (reg or {}).items()])
        self._subkeys = dict([(_norm(k), v)
                              for k, v in (subkeys or {}).items()])
        self._tree = dict([(_norm(k), (k, v)) for k, v in (tree or {}).items()])
        self._text = dict([(_norm(k), v) for k, v in (text or {}).items()])
        self._blobs = dict([(_norm(k), v) for k, v in (blobs or {}).items()])
        self._procs = None if procs is None else list(procs)
        self._mem = mem
        self._disks = dict([(_norm(k), v) for k, v in (disks or {}).items()])
        self._power = power
        self._tcp = dict(tcp_map or {})
        self._env = dict(envvars or {})
        self._user = user
        self._admin = admin
        self._clock = clock
        self._unreadable = set([_norm(p) for p in unreadable])
        self._ps = dict(ps or {})
        self._events = dict(events or {})
        self._listing = dict([(_norm(k), v) for k, v in (listing or {}).items()])
        self._zips = dict([(_norm(k), v) for k, v in (zips or {}).items()])
        self._netdrives = list(netdrives)
        self._dns = dict(dns or {})
        self._power_state = power_state
        self._proc_power = proc_power
        self._cpu = cpu
        self.zip_reads = []
        self.written = []

    def now(self):
        return self._clock

    def getenv(self, name):
        return self._env.get(name)

    def username(self):
        return self._user

    def elevated(self):
        return self._admin

    def reg(self, path, name):
        return self._reg.get(_norm(path), {}).get(name)

    def reg_subkeys(self, path):
        return list(self._subkeys.get(_norm(path), []))

    def reg_values(self, path):
        return dict(self._reg.get(_norm(path), {}))

    def reg_write(self, path, name, value):
        self._reg.setdefault(_norm(path), {})[name] = value
        self.written.append((path, name, value))

    def isdir(self, path):
        return _norm(path) in self._tree

    def dir_state(self, path):
        if _norm(path) in self._tree:
            return "dir"
        return "unreadable" if _norm(path) in self._unreadable else "absent"

    def isfile(self, path):
        if not path:
            return False
        parent = _norm(ntpath.dirname(path.replace("/", "\\")))
        leaf = ntpath.basename(path.replace("/", "\\")).lower()
        for name, _size, _age, _attrs, is_dir in self._tree.get(
                parent, ("", []))[1]:
            if name.lower() == leaf and not is_dir:
                return True
        return False

    def subdirs(self, path):
        return sorted([name for name, _s, _a, _t, is_dir
                       in self._tree.get(_norm(path), ("", []))[1] if is_dir])

    def scan(self, root, depth=3, limit=5000):
        entries = []
        unreadable = []
        key = _norm(root)
        if key not in self._tree:
            return entries, unreadable, False
        queue = [(key, 0)]
        while queue:
            current, level = queue.pop(0)
            shown, children = self._tree.get(current, (current, []))
            if current in self._unreadable:
                # The shape Env.scan records for a folder os.walk could not
                # open: the path as given, then the OSError text.
                unreadable.append("%s: [WinError 5] Access is denied: %r"
                                  % (shown, shown))
                continue
            for name, size, age_days, attrs, is_dir in children:
                if len(entries) >= limit:
                    return entries, unreadable, True
                path = ntpath.join(shown, name)
                entries.append(Entry(path, name, size,
                                     self._clock - age_days * 86400.0, attrs,
                                     is_dir))
                if is_dir and level + 1 < depth:
                    queue.append((_norm(path), level + 1))
        return entries, unreadable, False

    def read_text(self, path):
        return self._text.get(_norm(path))

    def read_bytes(self, path, limit):
        found = self._blobs.get(_norm(path))
        return None if found is None else found[:limit]

    def stat_file(self, path):
        parent = _norm(ntpath.dirname(path.replace("/", "\\")))
        leaf = ntpath.basename(path.replace("/", "\\")).lower()
        for name, _size, age_days, attrs, is_dir in self._tree.get(
                parent, ("", []))[1]:
            if name.lower() == leaf and not is_dir:
                return self._clock - age_days * 86400.0, attrs
        return None

    def rename(self, src, dst):
        key = _norm(src)
        # os.rename refuses a missing source and an existing destination, and
        # fix_cache_aside has to cope with both.
        if key not in self._tree:
            raise OSError("[WinError 2] The system cannot find the file "
                          "specified: %r -> %r" % (src, dst))
        if _norm(dst) in self._tree:
            raise OSError("[WinError 183] Cannot create a file when that "
                          "file already exists: %r -> %r" % (src, dst))
        self._tree[_norm(dst)] = (dst, self._tree.pop(key)[1])
        self.written.append(("rename", src, dst))

    # Every page a run asked to open, across instances, so a test can see
    # what main() did with an Env it built for itself.
    opened = []

    def open_file(self, path):
        FakeEnv.opened.append(path)
        return None

    def network_drives(self):
        return list(self._netdrives)

    def processes(self, image):
        if self._procs is None:
            return None
        return list(self._procs) if image.lower() == "arcgispro.exe" else []

    def memory(self):
        return self._mem

    def perf_info(self):
        return self._perf

    def disk(self, root):
        return self._disks.get(_norm(root))

    def power_plan(self):
        return self._power

    def power_status(self):
        return self._power_state

    def process_power(self, image):
        return self._proc_power if image.lower() == "arcgispro.exe" else []

    def cpu_info(self):
        return None if self._cpu is None else dict(self._cpu)

    def tcp(self, host, port, timeout_ms):
        if host in self._tcp:
            return self._tcp[host]
        if (self._dns.get(host) or (None,))[0] is None:
            # Env.tcp answers open=None for a name that does not resolve, and
            # resolve() says the same of it, so the two agree about one host.
            return (None, 5, "the name did not resolve: no such host on the "
                             "stand-in machine")
        return (False, timeout_ms, "no answer within %d ms" % timeout_ms)

    def resolve(self, host):
        return self._dns.get(host, (None, 5, "no such host on the stand-in "
                                              "machine"))

    def _answer(self, key):
        return self._ps.get(key, (None, "not available on the stand-in machine"))

    def language_mode(self):
        return self._answer("language_mode")[0]

    def defender_preferences(self):
        return self._answer("defender")

    def nic_power(self):
        return self._answer("nic")

    def smb_client(self):
        return self._answer("smb")

    def events(self, log, query, count):
        answer = self._events.get(log, (None, "no such log on the stand-in "
                                              "machine"))
        text, error = answer
        wanted = re.findall(r"EventID=(\d+)", query)
        chunks = re.findall(r"<Event .*?</Event>", text or "", re.S)
        if error or not wanted or not chunks:
            return answer
        # What wevtutil does with the XPath: each query gets only the events
        # whose id it names, so several queries on one log do not each
        # return the whole fixture.
        kept = [c for c in chunks
                if re.search(r"<EventID>(\d+)</EventID>", c).group(1) in wanted]
        return "<Events>\r\n%s</Events>\r\n" % "".join(kept[:count]), None

    def time_listdir(self, path, limit=SHARE_LIST_LIMIT):
        return self._listing.get(_norm(path),
                                 (None, 0, "not reachable on the stand-in "
                                           "machine"))

    def read_zip_json(self, path, max_entries=APRX_MAX_ENTRIES,
                      max_entry=APRX_MAX_ENTRY_BYTES, max_total=APRX_MAX_BYTES):
        self.zip_reads.append(path)
        found = self._zips.get(_norm(path))
        if found is None:
            return [], False, "not a zip on the stand-in machine"
        return found[0], found[1], None


USER_CONFIG_XML = """<?xml version="1.0" encoding="utf-8"?>
<configuration><userSettings><ArcGIS.Desktop.Settings>
  <setting name="CreateProjectBackups" serializeAs="String">
    <value>%s</value></setting>
  <setting name="CreateProjectBackupsIntervalMinutes" serializeAs="String">
    <value>%s</value></setting>
  <setting name="SaveProProjectLimit" serializeAs="String">
    <value>5</value></setting>
  <setting name="StereoscopicMode" serializeAs="String">
    <value>%s</value></setting>
  <setting name="ManageFeatureCaching" serializeAs="String">
    <value>True</value></setting>
  <setting name="IndexNetworkConnections" serializeAs="String">
    <value>%s</value></setting>
</ArcGIS.Desktop.Settings></userSettings></configuration>
"""


def with_recent(config_xml, *paths):
    """A user.config with Pro's RecentProjects list, the way Pro writes it."""
    items = "".join(["<string>%s|</string>" % p for p in paths])
    setting = ('<setting name="RecentProjects" serializeAs="Xml"><value>'
               '<ArrayOfString xmlns:xsi="http://www.w3.org/2001/XMLSchema-'
               'instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">%s'
               '</ArrayOfString></value></setting>' % items)
    return config_xml.replace("</ArcGIS.Desktop.Settings>",
                              setting + "</ArcGIS.Desktop.Settings>")


def event_xml(*events):
    """A synthetic wevtutil reply. events: (provider, id, when, data, level).

    A data item is a string, or a (name, value) pair for a named field.
    """
    body = []
    for provider, eid, when, data, level in events:
        body.append(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/"
            "event'><System><Provider Name='%s'/><EventID>%d</EventID>"
            "<Level>%d</Level><TimeCreated SystemTime='%s.1234567Z'/>"
            "<Computer>WS-EXAMPLE</Computer></System><EventData>%s"
            "</EventData></Event>"
            % (provider, eid, level, when,
               "".join(["<Data Name='%s'>%s</Data>" % d if isinstance(d, tuple)
                        else "<Data>%s</Data>" % d for d in data])))
    return "<Events>\r\n%s</Events>\r\n" % "".join(body)


QUIET_LOGS = {"Application": (event_xml(), None),
              "System": (event_xml(), None),
              CFA_LOG: (event_xml(), None),
              "Microsoft-Windows-SMBClient/Connectivity":
                  (None, "Access is denied.")}


def make_lnk(local=None, net=None, suffix="", relative=None, wide=True,
             name=None):
    """A synthetic Windows shortcut (MS-SHLLINK), built byte by byte.

    local: a LinkInfo local base path. net: a share name for the network
    form, with suffix the part below it. relative: the relative-path string
    that is the only target when there is no LinkInfo. wide: whether the
    Unicode copies are written beside the ANSI ones. name: the description
    string that sits before the relative path. suffix=None writes none.
    """
    flags = 0x1                       # a shell item list, as Windows writes
    if relative is not None or name is not None:
        flags |= 0x80
    if relative is not None:
        flags |= 0x8
    if name is not None:
        flags |= 0x4
    link = b""
    if local is not None or net is not None:
        flags |= 0x2
        head = 0x24 if wide else 0x1C
        chunks = []
        pos = [head]

        def put(blob):
            at = pos[0]
            chunks.append(blob)
            pos[0] += len(blob)
            return at

        def ansi(text):
            return text.encode("cp1252", "replace") + b"\0"

        def uni(text):
            return text.encode("utf-16-le") + b"\0\0"

        local_off = local_uni = net_off = 0
        if local is not None:
            info_flags = 1
            local_off = put(ansi(local))
            local_uni = put(uni(local)) if wide else 0
        else:
            info_flags = 2
            if wide:
                size = 0x1C + len(ansi(net)) + len(uni(net))
                cn = (struct.pack("<IIIIIII", size, 0, 0x1C, 0, 0,
                                  0x1C + len(ansi(net)), 0)
                      + ansi(net) + uni(net))
            else:
                cn = (struct.pack("<IIIII", 0x14 + len(ansi(net)), 0, 0x14,
                                  0, 0) + ansi(net))
            net_off = put(cn)
        suffix_off = put(ansi(suffix)) if suffix is not None else 0
        suffix_uni = put(uni(suffix)) if wide and suffix is not None else 0
        body = b"".join(chunks)
        link = (struct.pack("<IIIIIII", head + len(body), head, info_flags,
                            0, local_off, net_off, suffix_off)
                + (struct.pack("<II", local_uni, suffix_uni) if wide else b"")
                + body)
    data = LNK_MAGIC + struct.pack("<I", flags) + b"\0" * 52
    data += struct.pack("<H", 2) + b"\0\0"
    data += link
    if name is not None:
        data += struct.pack("<H", len(name)) + name.encode("utf-16-le")
    if relative is not None:
        data += (struct.pack("<H", len(relative))
                 + relative.encode("utf-16-le"))
    return data


def aprx_texts(home, gdb, rate):
    """The JSON documents inside a synthetic project file."""
    return [("GISProject.json",
             json.dumps({"type": "CIMGISProject", "defaultFolder": home,
                         "defaultGeoDatabase": gdb})),
            ("Map/map.json",
             json.dumps({"type": "CIMMapDocument", "layerDefinitions": [
                 {"type": "CIMFeatureLayer", "name": "Hydrants",
                  "refreshRate": rate,
                  "refreshRateUnit": "esriTimeUnitsSeconds"},
                 {"type": "CIMFeatureLayer", "name": "Streets",
                  "refreshRate": 0}]})),
            ("Index/thumbnail.json", "not json at all")]


# What the one Defender read answers on a workstation where Defender scans and
# Controlled Folder Access is off. Each fake machine overrides what it needs.
DEFENDER_NORMAL = {
    "DisableRealtimeMonitoring": False, "DisableScanningNetworkFiles": False,
    "EnableControlledFolderAccess": 0,
    "ControlledFolderAccessProtectedFolders": [],
    "ControlledFolderAccessAllowedApplications": [],
    "AMRunningMode": "Normal", "AMServiceEnabled": True,
    "RealTimeProtectionEnabled": True, "IsTamperProtected": True,
    "Products": [{"displayName": "Windows Defender", "productState": 397568,
                  "pathToSignedProductExe": "windowsdefender://"}],
    "Errors": {}}


def fake_healthy():
    """A workstation with nothing wrong with it."""
    home = r"C:\Users\editor"
    docs = home + r"\Documents"
    projects = docs + r"\ArcGIS\Projects"
    cache = home + r"\AppData\Local\ESRI\Local Caches"
    index = home + r"\AppData\Local\ESRI\Index"
    return FakeEnv(
        envvars={"USERPROFILE": home, "APPDATA": home + r"\AppData\Roaming",
                 "LOCALAPPDATA": home + r"\AppData\Local",
                 "TEMP": home + r"\AppData\Local\Temp",
                 "SystemDrive": "C:", "SystemRoot": r"C:\Windows",
                 "ProgramFiles": r"C:\Program Files"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders":
                 {"Personal": docs},
             r"HKCU\Software\ESRI\ArcGISPro\Settings":
                 {"UserConfigLocationRoaming": home + r"\user.config",
                  "Cache Path": cache},
             PRO_REG_KEY: {"Version": "3.4", "RealVersion": "3.4.0",
                           "BuildNumber": "55405",
                           "InstallDir": r"C:\Program Files\ArcGIS\Pro",
                           "PythonCondaEnv": "arcgispro-py3"},
             r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetCache": {"Enabled": 0},
             r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps":
                 {"DumpFolder": r"C:\ProgramData\CrashDumps"},
             GPU_PREFERENCE_KEY:
                 {r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe":
                      "GpuPreference=2;"},
             r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1":
                 {"ProfileImagePath": home},
             SERVICES_KEY + r"\WdFilter":
                 {"Start": 0, "Group": "FSFilter Anti-Virus"},
             SERVICES_KEY + r"\WdFilter\Instances\WdFilter Instance":
                 {"Altitude": "328010"}},
        subkeys={SERVICES_KEY: ["Tcpip", "WdFilter"],
                 SERVICES_KEY + r"\WdFilter\Instances": ["WdFilter Instance"],
                 r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList":
                     ["S-1-5-21-1"],
                 ODBC_DRIVERS_KEY: ["ODBC Drivers", "SQL Server",
                                    "ODBC Driver 18 for SQL Server"]},
        tree={r"C:\Users": [("editor", 0, 0, 0, True),
                            ("Public", 0, 0, 0, True)],
              home: [("Documents", 0, 0, 0, True), ("user.config", 900, 1, 0, False)],
              docs: [("ArcGIS", 0, 0, 0, True)],
              docs + r"\ArcGIS": [("Projects", 0, 0, 0, True)],
              projects: [("Roads.aprx", 240000, 2, 0, False)],
              r"C:\Program Files\ArcGIS\Pro\bin": [("ArcGISPro.exe", 900000, 30, 0, False)],
              cache: [("g1.cache", 1024, 2, 0, False),
                      ("g2.cache", 2048, 3, 0, False)],
              index: [("ResourceIndex", 0, 0, 0, True)],
              index + r"\ResourceIndex": [("seg0", 40960, 2, 0, False)],
              home + r"\AppData\Local\Temp": [],
              home + r"\AppData\Roaming\ESRI": [("settings.xml", 4096, 3, 0, False)]},
        text={home + r"\user.config": with_recent(
            USER_CONFIG_XML % ("False", "10", "OFF", "False"),
            projects + r"\Roads.aprx")},
        mem=(32.0, 12.0),
        disks={"c:\\": (500 * 1024 ** 3, 300 * 1024 ** 3)},
        power=(HIGH_PERFORMANCE_PLAN, "High performance", 1, False, False,
               None),
        ps={"defender": (dict(DEFENDER_NORMAL, **{
                "HideExclusionsFromLocalAdmins": False,
                "ExclusionPath": [r"%ProgramFiles%\ArcGIS\Pro",
                                  r"C:\Users\*\AppData\Local\ESRI",
                                  home + "\\AppData\\Roaming\\ESRI\\"],
                "ExclusionProcess": ["ArcGISPro.exe"]}), None),
            "nic": ([{"name": "Ethernet", "description": "Example 1GbE",
                      "state": "Disabled"}], None),
            "smb": ({"EnableMultiChannel": True,
                     "RequireSecuritySignature": False,
                     "DirectoryCacheLifetime": 10,
                     "FileInfoCacheLifetime": 10, "SessionTimeout": 60}, None)},
        events=QUIET_LOGS,
        zips={projects + r"\Roads.aprx": (aprx_texts(".", "Roads.gdb", 0),
                                          False)})


def fake_sick():
    """The workstation from the story. Everything that can be wrong, is."""
    home = r"C:\Users\editor"
    docs = home + r"\OneDrive - Example\Documents"
    projects = docs + r"\ArcGIS\Projects"
    cache = home + r"\AppData\Local\ESRI\Local Caches"
    index = home + r"\AppData\Local\ESRI\Index"
    temp = home + r"\AppData\Local\Temp"
    favorites = home + r"\AppData\Roaming\ESRI\ArcGISPro\Favorites"
    conda = home + r"\AppData\Local\ESRI\conda\envs"
    history = home + r"\AppData\Roaming\ESRI\ArcGISPro\ArcToolbox\History"
    return FakeEnv(
        envvars={"USERPROFILE": home, "APPDATA": home + r"\AppData\Roaming",
                 "LOCALAPPDATA": home + r"\AppData\Local",
                 "TEMP": temp, "SystemDrive": "C:", "SystemRoot": r"C:\Windows",
                 "ProgramFiles": r"C:\Program Files",
                 "OneDrive": home + r"\OneDrive - Example"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders":
                 {"Personal": docs},
             r"HKCU\Software\ESRI\ArcGISPro\Settings":
                 {"UserConfigLocationRoaming": home + r"\user.config",
                  "Cache Path": cache},
             PRO_REG_KEY: {"Version": "3.4",
                           "InstallDir": r"C:\Program Files\ArcGIS\Pro"},
             # an ArcMap-era variable, and Pro pointed at a clone made under
             # 3.2: the two named causes of a cache rebuilt at every start
             r"HKCU\Environment": {"PYTHONPATH": r"C:\Python27\ArcGIS10.8\Lib"},
             PRO_USER_KEY: {"PythonCondaEnv": conda + r"\arcgispro-py3-clone"},
             r"HKCU\Software\ODBC\ODBC.INI\ODBC": {"Trace": "1"},
             PRO_REG_KEY + r"\Settings\Add-In Folders":
                 {r"\\files\gis\addins": ""},
             r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetCache": {"Enabled": 1},
             r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1":
                 {"ProfileImagePath": "%USERPROFILE%",
                  "CentralProfile": r"\\server\profiles\editor"},
             SERVICES_KEY + r"\WdFilter": {"Start": 0},
             SERVICES_KEY + r"\WdFilter\Instances\WdFilter Instance":
                 {"Altitude": "328010"},
             SERVICES_KEY + r"\CsAgent": {"Start": 1},
             SERVICES_KEY + r"\CsAgent\Instances\CsAgent Instance":
                 {"Altitude": "321410"}},
        subkeys={SERVICES_KEY: ["CsAgent", "WdFilter"],
                 SERVICES_KEY + r"\WdFilter\Instances": ["WdFilter Instance"],
                 SERVICES_KEY + r"\CsAgent\Instances": ["CsAgent Instance"],
                 r"HKCU\SOFTWARE\Microsoft\OneDrive\Accounts": ["Business1"],
                 ODBC_DRIVERS_KEY: ["SQL Server", "SQL Server Native Client 11.0",
                                    "ODBC Driver 17 for SQL Server"],
                 r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList":
                     ["S-1-5-21-1"]},
        tree={r"C:\Users": [("editor", 0, 0, 0, True)],
              home: [("user.config", 900, 1, 0, False)],
              docs: [("ArcGIS", 0, 0, 0, True)],
              docs + r"\ArcGIS": [("Projects", 0, 0, 0, True)],
              projects: [("Addresses.aprx", 240000, 1, 0, False),
                         ("Addresses.gdb", 0,
                          1, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, True)],
              cache: [("g%d.cache" % n, 4096, 700, 0, False) for n in range(14)],
              index: [("ResourceIndex", 0, 0, 0, True),
                      ("Connections", 0, 0, 0, True)],
              index + r"\ResourceIndex": [("seg0", 400000, 400, 0, False)],
              index + r"\Connections": [("c%d.sde" % n, 800, 30, 0, False)
                                        for n in range(12)]
                                       + [("c0.sdeold", 800, 30, 0, False)],
              favorites: [("prod.sde", 900, 40, 0, False)],
              conda: [("arcgispro-py3-clone", 0, 400, 0, True)],
              conda + r"\arcgispro-py3-clone": [("conda-meta", 0, 400, 0, True)],
              conda + r"\arcgispro-py3-clone\conda-meta":
                  [("arcpy-3.2.0-py39_arcgispro_49690.json", 9000, 400, 0, False),
                   ("numpy-1.24.3-py39.json", 9000, 400, 0, False)],
              history: [("hist%04d.xml" % n, 2048, 1, 0, False)
                        for n in range(1200)],
              temp: [("ArcGISProTemp12345", 0, 0, 0, True),
                     ("ArcGISProTemp67890", 0, 0, 0, True),
                     ("ArcGISProTemp24680", 0, 0, 0, True)],
              temp + r"\ArcGISProTemp12345": [("scratch.aprx", 180000, 20, 0, False)],
              # a bare header, which is a husk of a session and not work
              temp + r"\ArcGISProTemp67890": [("a00000001.gdbtable", 40, 20, 0, False)],
              # rows in it, plus a subfolder for the walk to step through
              temp + r"\ArcGISProTemp24680": [("Default.gdb", 0, 21, 0, True)],
              temp + r"\ArcGISProTemp24680\Default.gdb":
                  [("a00000002.gdbtable", 250000, 21, 0, False),
                   ("gdb", 0, 21, 0, True)],
              home + r"\AppData\Local\ESRI\ErrorReports":
                  [("ArcGISPro_2026.dmp", 90 * 1024 ** 2, 3, 0, False),
                   ("ArcGISPro_2025.dmp", 40 * 1024 ** 2, 300, 0, False),
                   ("readme.txt", 40, 3, 0, False)],
              home + r"\AppData\Roaming\ESRI":
                  [("settings.xml", 900 * 1024 ** 2, 3, 0, False)],
              r"C:\Program Files\ArcGIS\Pro\bin":
                  [("ArcGISPro.exe", 900000, 30, 0, False)]},
        text={home + r"\user.config": USER_CONFIG_XML % ("True", "3", "FULL",
                                                         "True")},
        procs=["ArcGISPro.exe 9120 Console 1 2,100,480 K"],
        mem=(8.0, 1.0),
        disks={"c:\\": (500 * 1024 ** 3, 5 * 1024 ** 3)},
        power=("381b4222-f694-41f0-9685-ff5bb260df2e", "Balanced", 2, False,
               False, None),
        dns={"gisdb": (["10.20.0.15"], 900, None)},
        tcp_map={"gisdb": (False, 4000, "no answer within 4000 ms"),
                 "portal.example.org": (True, 2400, None)},
        ps={"defender": (dict(DEFENDER_NORMAL, **{
                "EnableControlledFolderAccess": 1,
                "ExclusionPath": [r"%APPDATA%\ESRI",
                                  r"%ProgramFiles%\ArcGIS\Pro"],
                "ExclusionProcess": []}), None),
            "nic": ([{"name": "Wi-Fi", "description": "Example wireless",
                      "state": "Enabled"},
                     {"name": "Dock", "description": "Example USB dock",
                      "state": None}], None),
            "smb": ({"EnableMultiChannel": False,
                     "RequireSecuritySignature": True,
                     "DirectoryCacheLifetime": 10,
                     "FileInfoCacheLifetime": 10, "SessionTimeout": 60}, None)},
        events={"Application": (event_xml(
                    ("Application Hang", 1002, "2026-09-02T14:31:07",
                     ["ArcGISPro.exe", "3.4.0.55405"], 2),
                    ("Application Error", 1000, "2026-09-01T09:12:44",
                     ["python.exe", "3.13.0"], 2),
                    ("Microsoft-Windows-Winlogon", 1002, "2026-09-01T08:00:00",
                     [r"C:\Windows\system32\userinit.exe"], 4)), None),
                "System": (event_xml(
                    ("Microsoft-Windows-Kernel-Power", 41,
                     "2026-09-02T14:40:02", ["0"], 1)), None),
                "Microsoft-Windows-SMBClient/Connectivity": (event_xml(
                    ("Microsoft-Windows-SMBClient", 30999,
                     "2026-09-02T14:29:55", [r"\\files\gis"], 3)), None),
                CFA_LOG: (event_xml(
                    ("Microsoft-Windows-Windows Defender", 1123,
                     "2026-09-02T14:20:11",
                     [("User", r"EXAMPLE\jdoe"),
                      ("Path", home + r"\Documents\ArcGIS\Projects\a.aprx"),
                      ("Process Name",
                       r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe")],
                     3)), None)},
        zips={projects + r"\Addresses.aprx":
                  (aprx_texts(".", "Addresses.gdb", 30), False)})


def fake_bare():
    """A machine where nothing can be read. Every check must stay undetermined."""
    return FakeEnv(envvars={}, tree={})


DEFAULT_OPTS = {"sde_server": None, "sde_port": 1433, "portal": None,
                "timeout": 4000, "apply": False}


def opts_with(**kwargs):
    merged = dict(DEFAULT_OPTS)
    merged.update(kwargs)
    return merged


def summarize(passed, failed):
    """The self-test footer as (lines, exit code)."""
    total = passed + len(failed)
    if failed:
        return (["%d assertions, %d failed" % (total, len(failed))]
                + ["  FAILED: %s" % item for item in failed]), 1
    return ["%d assertions, 0 failed" % total], 0


# The run defaults a self-test clears while it runs. A value the operator set
# in the configuration block would otherwise reach the live end-to-end run:
# a host to probe, a folder to write to, a browser to open.
_QUIET_DEFAULTS = (("SDE_SERVER", None), ("PORTAL", None),
                   ("REPORT_DIR", None), ("HTML_FILE", None),
                   ("OPEN_HTML", False))


def self_test():
    """Run the assertions with the run defaults cleared, then put them back.

    The finally clause restores the defaults whatever the body does, because
    a later caller in the same process must still see the operator's values.
    """
    saved = dict([(name, globals()[name]) for name, _quiet in _QUIET_DEFAULTS])
    for name, quiet in _QUIET_DEFAULTS:
        globals()[name] = quiet
    try:
        return globals()["_self_test_body"]()
    finally:
        globals().update(saved)


def _self_test_body():
    """Assertions over the whole diagnostic.

    Most of them read a stand-in workstation. The reading-layer section and
    the end-to-end run at the end are live: they read the real registry of the
    machine, bind loopback sockets, write temporary directories that they
    remove, and start small child programs such as tasklist and wevtutil.
    They send no packet to any host and write no report outside a temporary
    directory.
    """
    import ctypes
    import io
    import shutil
    import tempfile

    passed = [0]
    failed = []

    def check(cond, label):
        if cond:
            passed[0] += 1
            print("PASS  %s" % label)
        else:
            failed.append(label)
            print("FAIL  %s" % label)

    def raises(fn, label, kind=ValueError):
        try:
            fn()
        except kind:
            check(True, label)
        except Exception as exc:
            check(False, "%s (wrong exception %r)" % (label, exc))
        else:
            check(False, "%s (no error raised)" % label)

    def attempt(fn, *args):
        """The result of fn, or the exception it raised, so one defect is a
        FAIL line and not a traceback that ends the run."""
        try:
            return fn(*args)
        except Exception as exc:
            return exc

    def rejects(argv, label):
        """An argument list argparse must refuse.

        argparse prints its usage to stderr on the way out, which would
        otherwise land in the middle of the self-test output.
        """
        real_stderr = sys.stderr
        sys.stderr = io.StringIO()
        try:
            _parse(argv)
        except SystemExit:
            check(True, label)
        else:
            check(False, "%s (argparse accepted it)" % label)
        finally:
            sys.stderr = real_stderr

    good = dict(cid="X-1", category="Test", title="t", status="Pass",
                observed="measured 3 files")
    unmeasured = "Not observable from the workstation. Re-run against the server."

    # ------------------------------------------------- the status contract
    print("-" * 70)
    print("the status contract: a verdict needs a measurement")
    for status in STATUSES:
        check(make_check(**dict(good, status=status))["status"] == status,
              "%s is an accepted status" % status)
    raises(lambda: make_check(**dict(good, status="Unknown")),
           "a sixth status is refused, which is what lets the summary be summed")
    raises(lambda: make_check(**dict(good, cid="")),
           "a check with no id is refused")
    raises(lambda: make_check(**dict(good, category="")),
           "a check with no category is refused")
    raises(lambda: make_check(**dict(good, title="")),
           "a check with no title is refused")

    for status in DETERMINED:
        raises(lambda s=status: make_check(**dict(good, status=s,
                                                  observed=unmeasured)),
               "a check saying it is not observable from the workstation "
               "cannot carry %s  <-- pinned defect" % status,
               kind=UnmeasuredFinding)
    for status in UNDETERMINED:
        check(make_check(**dict(good, status=status,
                                observed=unmeasured))["status"] == status,
              "the same text is fine on %s, which claims nothing" % status)
    raises(lambda: make_check(**dict(good, status="Fail", measured=False)),
           "measured=False refuses a verdict even when the text reads clean  "
           "<-- pinned defect", kind=UnmeasuredFinding)
    check(make_check(**dict(good, status="Info", measured=False))["status"]
          == "Info", "measured=False is fine on Info")
    raises(lambda: make_check(**dict(good, status="Warn", autofixable=True,
                                     fix="   ")),
           "a fixable flag with no fix text is refused, because the summary "
           "offers it to the operator by id")
    check(make_check(**dict(good, status="Warn", autofixable=True,
                            fix="do this"))["autofixable"],
          "a fixable flag with a fix is accepted")
    check(make_check(**dict(good, observed=["a", "b"]))["observed"] == "a\nb",
          "an observed list becomes one newline-joined string")
    check(make_check(**dict(good, detail=("x", "y")))["detail"] == "x\ny",
          "a detail tuple is joined the same way")
    check(make_check(**dict(good, observed=None))["observed"] == "",
          "a missing observed becomes an empty string, not the word None")

    for phrase in NOT_MEASURED:
        check(says_unmeasured("something " + phrase.upper() + " here"),
              "%r is recognised whatever its case" % phrase)
    check(not says_unmeasured("StereoscopicMode = <absent>"),
          "an absent setting is not an unmeasured check: a settings list full "
          "of <absent> can still carry a real verdict  <-- pinned defect")
    check(not says_unmeasured(""), "empty text claims nothing either way")
    check(not says_unmeasured(None), "no text at all does not raise")

    # ---------------------------------------------------------- containment
    print("-" * 70)
    print("containment: a probe that dies is skipped, never warned")

    def boom(target):
        raise RuntimeError("the registry provider died")

    kept = []
    safe_check(kept, "Z-1", "Test", "t", boom, dataloss=True)
    check(len(kept) == 1, "a body that throws records exactly one check")
    check(kept[0]["status"] == "Skipped",
          "a body that throws records Skipped, not Warn: every fix gates on "
          "Warn or Fail, so Warn would let a fix fire on a determination that "
          "was never made  <-- pinned defect")
    check("RuntimeError" in kept[0]["observed"],
          "the skipped record names the exception, so the operator sees which "
          "probe died")
    check(kept[0]["dataloss"] is True,
          "a data-loss check that dies stays flagged as one")

    quiet = []
    safe_check(quiet, "Z-2", "Test", "t", lambda target: None)
    check(len(quiet) == 1 and quiet[0]["status"] == "Skipped",
          "a body that emits nothing is Skipped, because saying nothing reads "
          "as saying Pass  <-- pinned defect")

    def half(target):
        add_check(target, cid="Z-3a", category="Test", title="t",
                  status="Pass", observed="measured")
        raise IOError("died after the first record")

    partial = []
    safe_check(partial, "Z-3", "Test", "t", half)
    check(len(partial) == 2, "a body that dies after one record keeps it")
    check(partial[0]["status"] == "Pass" and partial[1]["status"] == "Skipped",
          "the record it managed to measure survives, and the failure is "
          "recorded beside it")

    def lies(target):
        add_check(target, cid="Z-4a", category="Test", title="t",
                  status="Fail", observed=unmeasured)

    caught = []
    safe_check(caught, "Z-4", "Test", "t", lies)
    check(len(caught) == 1 and caught[0]["status"] == "Skipped",
          "a body that pairs a verdict with no measurement is contained as "
          "Skipped, not a traceback  <-- pinned defect")
    check("UnmeasuredFinding" in caught[0]["observed"],
          "and the report names the refusal, so the bug is visible in the run")

    # -------------------------------------------------------------- roll-ups
    print("-" * 70)
    print("the act-first roll-up owns no id list")
    sample = [
        make_check("A-1", "c", "t", "Fail", "measured", dataloss=True),
        make_check("A-2", "c", "t", "Warn", "measured", dataloss=True),
        make_check("A-3", "c", "t", "Pass", "measured", dataloss=True),
        make_check("A-4", "c", "t", "Info", "measured", dataloss=True),
        make_check("A-5", "c", "t", "Skipped", "measured", dataloss=True),
        make_check("A-6", "c", "t", "Fail", "measured"),
    ]
    ids = [c["id"] for c in act_first(sample)]
    check(ids == ["A-1", "A-2"],
          "act-first is exactly the data-loss checks that failed or warned")
    check("A-4" not in ids,
          "a data-loss check demoted to Info is not promoted back by a "
          "hardcoded id list: a roll-up that keeps a finding the check itself "
          "withdrew is a verdict nobody measured  <-- pinned defect")
    check("A-5" not in ids, "and a skipped one is not promoted either")
    check("A-6" not in ids,
          "a failing check that does not bear on data loss stays out")
    check([c["id"] for c in act_first(sample[::-1])] == ["A-2", "A-1"],
          "act-first preserves the order of the run, which is the order the "
          "report prints")
    check(act_first([]) == [], "an empty run has nothing to act on")

    fixes = [make_check("B-1", "c", "t", "Warn", "measured", fix="f",
                        autofixable=True),
             make_check("B-2", "c", "t", "Pass", "measured", fix="f",
                        autofixable=True),
             make_check("B-3", "c", "t", "Fail", "measured")]
    check([c["id"] for c in fixable(fixes)] == ["B-1"],
          "a fix is only offered for a check that is actually failing")
    check(dict(counts(sample))["Fail"] == 2, "the tally counts both failures")
    check(dict(counts(sample))["Skipped"] == 1, "and the skipped one")
    check([n for _s, n in counts([])] == [0, 0, 0, 0, 0],
          "an empty run tallies five zeroes, not an empty table")
    check([s for s, _n in counts([])]
          == ["Fail", "Warn", "Pass", "Info", "Skipped"],
          "and it is ordered worst first, which is the order the summary "
          "prints: a tally led by Pass buries the finding under the count of "
          "everything that was fine  <-- pinned defect")
    check(by_id(sample, "A-3")["status"] == "Pass", "by_id finds a record")
    check(by_id(sample, "nope") is None, "and returns None for a stranger")
    twice = [make_check("A-9", "c", "t", "Fail", "the record the check made"),
             make_check("A-9", "c", "t", "Pass", "a later stray of the same id")]
    check(by_id(twice, "A-9")["status"] == "Fail",
          "two records under one id answer with the first, not the last: the "
          "apply gate reads by id, and answering with a later Pass would let "
          "a fix run against a failure nothing withdrew  <-- pinned defect")
    check(exit_code(sample) == 2, "a data-loss finding exits 2")
    check(exit_code([sample[5]]) == 1, "a performance finding alone exits 1")
    check(exit_code([sample[2]]) == 0, "a clean run exits 0")
    check(exit_code([sample[4]]) == 3,
          "a run whose only record is Skipped exits 3, not 0: a wrapper "
          "reading the code cannot see the stderr note, and 0 told it the "
          "machine was fine when nothing was read  <-- pinned defect")
    check(exit_code([]) == 3, "and so does a run with no record at all")
    always = [make_check("DL-00", "c", "t", "Pass", "measured", dataloss=True),
              make_check("DL-12", "c", "t", "Pass", "measured", dataloss=True)]
    check(exit_code(always) == 3,
          "the two checks that answer on a machine that read nothing else do "
          "not make a run determined  <-- pinned defect")
    check(exit_code(always + [sample[2]]) == 0,
          "one more Pass from any other check does")
    check(exit_code(always + [sample[5]]) == 1,
          "and a finding outranks the undetermined code")

    # --------------------------------------------------------- path handling
    print("-" * 70)
    print("path handling answers for the path, not for the host")
    check(is_network_path(r"\\server\share\Roads.aprx"),
          "a UNC path is a network path")
    check(is_network_path(r"Z:\Roads.aprx", ["Z:"]),
          "a mapped drive letter is a network path when it is mapped")
    check(not is_network_path(r"Z:\Roads.aprx"),
          "and is not one when nothing says it is mapped")
    check(not is_network_path(r"C:\GIS\Roads.aprx", ["Z:"]),
          "a local drive is not a network path")
    check(not is_network_path(""), "an empty path is not a network path")
    check(not is_network_path("   "), "and neither is whitespace")
    check(path_root(r"C:\GIS\Roads.aprx") == "C:",
          "a Windows drive is recognised on THIS host, whichever host it is: "
          "os.path is the module the host happens to run, and on Linux it "
          "finds no drive in a Windows path at all  <-- pinned defect")
    check(path_root(r"\\server\share\x") == r"\\server\share",
          "a UNC share root is the server and the share")
    check(path_root("") == "", "an empty path has no root")
    check(is_onedrive_path(r"C:\Users\ed\OneDrive - Example\Projects\a.aprx"),
          "a Known Folder Move root is matched by its name segment, because "
          "the OneDrive variable is unset in an elevated shell  <-- pinned "
          "defect")
    check(is_onedrive_path(r"C:\Users\ed\OneDrive\a.aprx"),
          "a plain OneDrive folder matches too")
    check(is_onedrive_path(r"D:\sync\a.aprx", [r"D:\sync"]),
          "a configured root matches by prefix")
    check(not is_onedrive_path(r"C:\Users\ed\OneDriveRelics\a.aprx"),
          "a folder that merely starts with the word does not match")
    check(not is_onedrive_path(""), "an empty path is not in OneDrive")
    check(path_class(r"\\server\OneDrive - Example\a.aprx") == "NETWORK",
          "network beats OneDrive: the share latency is the problem to fix "
          "first, whether or not the folder also syncs")
    check(path_class(r"C:\Users\ed\OneDrive - Example\a.aprx") == "ONEDRIVE",
          "a synced local folder is ONEDRIVE")
    check(path_class(r"C:\GIS\a.aprx") == "LOCAL", "and a plain one is LOCAL")
    check(path_class("C:/GIS/a.aprx") == "LOCAL",
          "forward slashes are normalised, because a shell folder value can "
          "carry either separator")

    check(format_bytes(0) == "0 B", "zero bytes prints as bytes")
    check(format_bytes(2048) == "2.00 KB", "kilobytes")
    check(format_bytes(5 * 1024 ** 2) == "5.00 MB", "megabytes")
    check(format_bytes(3 * 1024 ** 3) == "3.00 GB", "gigabytes")
    check(format_bytes(1023) == "1023 B", "just under a kilobyte stays bytes")
    check(format_bytes(1024) == "1.00 KB",
          "and exactly a kilobyte is one: the unit boundary is inclusive, so "
          "no size falls through and prints in the unit below itself  "
          "<-- pinned defect")
    check(format_bytes(1024 ** 2) == "1.00 MB", "exactly a megabyte the same")
    check(format_bytes(1024 ** 3) == "1.00 GB", "and exactly a gigabyte")

    check(expand_vars(fake_healthy(), r"%USERPROFILE%\Documents")
          == r"C:\Users\editor\Documents",
          "a percent variable is expanded from the environment this run reads, "
          "never from the host process: on Linux the standard expander leaves "
          "%NAME% untouched and the check would read the wrong folder  "
          "<-- pinned defect")
    check(expand_vars(fake_healthy(), "%NOPE%\\x") == "%NOPE%\\x",
          "an unset variable is left alone rather than becoming empty, so the "
          "report shows what was actually configured")
    check(expand_vars(fake_healthy(), "") == "", "empty text expands to empty")

    # ------------------------------------------------------- user.config
    print("-" * 70)
    print("reading the settings file")
    settings = parse_user_config(USER_CONFIG_XML % ("True", "3", "OFF", "False"))
    check(settings["CreateProjectBackups"] == "True", "a setting is read")
    check(settings["CreateProjectBackupsIntervalMinutes"] == "3",
          "and so is its neighbour")
    check(parse_user_config("") is None and parse_user_config(None) is None,
          "no text is None, a file nobody read, and not an empty mapping  "
          "<-- pinned defect")
    check(parse_user_config("<configuration>") is None,
          "malformed XML is a missing answer, not a traceback and not an "
          "empty mapping  <-- pinned defect")
    check(parse_user_config("<configuration/>") == {},
          "well-formed XML with no settings is an empty mapping, a file that "
          "was read")
    check(parse_user_config(
        "<c><setting name='A'><value>1</value></setting>"
        "<setting name='A'><value>2</value></setting></c>")["A"] == "1",
        "the first value wins, because a later duplicate is a merge artefact")
    check(parse_user_config("<c><setting name='A'/></c>")["A"] == "",
          "a setting with no value node reads as empty, not as absent")
    check(parse_user_config("<c><setting><value>1</value></setting></c>") == {},
          "a setting with no name is skipped")
    check(cfg(settings, "nope") is None, "an absent setting is None")
    check(cfg(None, "x") is None, "and so is any setting of nothing")
    check(cfg_line(settings, "nope") == "nope = <absent>",
          "an absent setting prints as absent rather than as None")
    check(cfg_line(settings, "CreateProjectBackups")
          == "CreateProjectBackups = True", "a present one prints its value")

    big, stale, ratio = cache_triggers(0, 14, 14, 14)
    check(stale and not big,
          "fourteen files of which all fourteen are orphaned is stale: the "
          "absolute count this replaced was dead code on a folder Pro keeps "
          "under fifty files, and reported PASS on exactly the state its own "
          "expected text calls the failure  <-- pinned defect")
    check(abs(ratio - 1.0) < 1e-9, "and the stale fraction is reported as 100%")
    check(cache_triggers(0, 100, 100, 50)[1] is False,
          "half stale is not stale: the trigger is proportional, not a count")
    check(cache_triggers(0, 100, 100, 85)[1] is True,
          "eighty-five percent stale is")
    check(cache_triggers(0, 100, 100, 79)[1] is False
          and cache_triggers(0, 100, 100, 80)[1] is True,
          "and the ratio boundary is eighty percent, inclusive")
    check(cache_triggers(0, 1000, 1000, 20)[1] is False,
          "a thousand files with twenty stale is not stale, however old the "
          "oldest one is: the oldest file is no longer an input at all  "
          "<-- pinned defect")
    check(cache_triggers(0, 100, 10, 10)[1] is True
          and abs(cache_triggers(0, 100, 10, 10)[2] - 1.0) < 1e-9,
          "ten cache files, all stale, among ninety fresh files of other "
          "kinds is stale: the ratio counts cache files on both sides, where "
          "it had divided by every file and read ten percent  "
          "<-- pinned defect")
    check(cache_triggers(0, 100, 0, 0)[1] is False,
          "a folder with no cache files in it is not stale")
    check(cache_triggers(2 * 1024 ** 3, 1, 1, 0)[0] is True,
          "two gigabytes is big by size")
    check(cache_triggers(2 * 1024 ** 3 - 1, 1, 1, 0)[0] is False,
          "one byte under it is not")
    check(cache_triggers(0, 20000, 1, 0)[0] is True,
          "and twenty thousand files is big by count")
    check(cache_triggers(0, 19999, 1, 0)[0] is False,
          "one file under it is not: both size triggers are pinned to their "
          "numbers, so reading the constant back would not prove them")
    check(cache_triggers(0, 0, 0, 0) == (False, False, 0.0),
          "an empty folder divides by nothing and triggers nothing")
    cache_root = r"C:\Users\editor\AppData\Local\ESRI\Local Caches"
    aged_cache = probe_caches(
        FakeEnv(envvars={"LOCALAPPDATA": r"C:\Users\editor\AppData\Local"},
                tree={cache_root: [("new.cache", 1024, 20, 0, False),
                                   ("old.cache", 1024, 40, 0, False),
                                   ("old.log", 1024, 40, 0, False)]}), {})
    check(aged_cache["status"] == "Pass"
          and "mostly old" not in aged_cache["result"],
          "and one of two is half, under the eighty percent ratio, so that "
          "cache passes")

    def cache_run(items):
        return probe_caches(
            FakeEnv(envvars={"LOCALAPPDATA": r"C:\Users\editor\AppData\Local"},
                    tree={cache_root: items}), {})

    one_ancient = cache_run([("g%d.cache" % n, 1024, 5, 0, False)
                             for n in range(49)]
                            + [("g49.cache", 1024, 400, 0, False)])
    check(one_ancient["status"] == "Pass"
          and "mostly old" not in one_ancient["result"],
          "one cache file four hundred days old among forty-nine fresh ones "
          "passes: the single oldest file used to trip a ninety-day "
          "backstop and print 'mostly old files (0%)'  <-- pinned defect")
    mixed_cache = cache_run([("a%d.cache" % n, 1024, 60, 0, False)
                             for n in range(10)]
                            + [("b%d.log" % n, 1024, 1, 0, False)
                               for n in range(90)])
    check(mixed_cache["status"] == "Warn"
          and "10 of 10" in mixed_cache["result"]
          and "100%" in mixed_cache["result"],
          "ten stale cache files beside ninety fresh logs warn, and the "
          "result names its population: ten of ten cache files, not ten of "
          "a hundred files  <-- pinned defect")
    check("1 cache file(s) older than 30 days"
          in _join(aged_cache["observed"]),
          "of two cache files aged twenty and forty days one is stale: the "
          "window is thirty days, and the forty-day log sitting beside them "
          "is not counted because it is not a cache file  <-- pinned defect")

    # ------------------------------------------------------- the decisions
    print("-" * 70)
    print("every decision, on both sides of its branch")
    check(decide_session("editor", "editor", True, [], [], False)["status"]
          == "Pass",
          "one profile with Pro data, and it is the one running: Pass")
    wrong = decide_session("helpdesk", "helpdesk", False, ["editor"], [], True)
    check(wrong["status"] == "Fail",
          "a second profile carrying Pro data, while the running one has none, "
          "fails the session check, because every per-user result below it "
          "read the wrong hive")
    check("editor" in wrong["fix"], "and the fix names the profile to re-run in")
    wrong_blind = decide_session("helpdesk", "helpdesk", False, ["editor"],
                                 ["other"], True)
    check(wrong_blind["status"] == "Fail"
          and "other" in _join(wrong_blind["observed"]),
          "a profile that could not be read does not hide one that was seen "
          "carrying the data: still Fail, and the unread one is listed")
    both = decide_session("jsmith", "jsmith.CORP", True, ["helpdesk"], [],
                          False)
    check(both["status"] == "Info" and "measured" not in both
          and "helpdesk" in _join(both["observed"])
          and make_check(**both)["status"] == "Info",
          "two profiles with Pro data is Info, not Fail: the tool cannot tell "
          "which one the editor uses, and a helpdesk account that opened Pro "
          "once must not condemn the editor's own run  <-- pinned defect")
    blind = decide_session("jsmith", "jsmith.CORP", True, [], ["helpdesk"],
                           False)
    check(blind["status"] == "Info"
          and "helpdesk" in _join(blind["observed"])
          and "could not be read" in blind["result"],
          "a profile this account could not open is Info, never the Pass "
          "that says no other account has Pro data  <-- pinned defect")
    unknown_me = decide_session("jsmith", "", None, [], [], False)
    check(unknown_me["status"] == "Info" and unknown_me["measured"] is False
          and make_check(**unknown_me)["status"] == "Info"
          and "<unknown>" in _join(unknown_me["observed"]),
          "a running profile that could not be identified is Info and "
          "unmeasured, not a Pass off a folder nobody found  "
          "<-- pinned defect")
    named = decide_session("jsmith", "jsmith.CORP", True, [], [], False)
    check(named["status"] == "Pass"
          and "Profile folder: jsmith.CORP" in _join(named["observed"]),
          "and the report names the profile folder, which is not the user "
          "name")

    check(decide_backup(None, {}, "LOCAL")["status"] == "Info",
          "no settings file: the backup interval is undetermined, not healthy")
    check(decide_backup("c", {"CreateProjectBackups": "True",
                              "CreateProjectBackupsIntervalMinutes": "3"},
                        "ONEDRIVE")["status"] == "Warn",
          "a three-minute backup onto synced storage is the stall the editor "
          "calls a refresh")
    check("on this computer" not in decide_backup(
        "c", {"CreateProjectBackups": "True",
              "CreateProjectBackupsIntervalMinutes": "3"},
        "ONEDRIVE")["result"],
          "and it does not call a OneDrive folder a place that is not on "
          "this computer  <-- pinned defect")
    check(decide_backup("c", {"CreateProjectBackups": "True",
                              "CreateProjectBackupsIntervalMinutes": "3"},
                        "LOCAL")["status"] == "Info",
          "the same interval on a local disk is a setting, not a finding")
    check(decide_backup("c", {"CreateProjectBackups": "True",
                              "CreateProjectBackupsIntervalMinutes": "notanumber"},
                        "ONEDRIVE")["status"] == "Info",
          "an interval that is not a number does not crash and does not warn")
    check("does not protect" in decide_backup("c", {}, "LOCAL")["impact"],
          "and the impact line says plainly that this does not protect "
          "the editor's feature edits, which is the whole reason the check is named that way")

    def backup(enabled, minutes, home):
        return decide_backup("c", {"CreateProjectBackups": enabled,
                                   "CreateProjectBackupsIntervalMinutes":
                                   minutes}, home)

    check(backup("True", "5", "ONEDRIVE")["status"] == "Warn"
          and "every 5 minutes" in backup("True", "5", "ONEDRIVE")["result"],
          "five minutes is still the stall: the interval is inclusive  "
          "<-- pinned defect")
    check(backup("True", "6", "ONEDRIVE")["status"] == "Info"
          and backup("True", "6", "NETWORK")["status"] == "Info",
          "and six minutes is a setting, not a finding  <-- pinned defect")
    check(backup("True", "5", "NETWORK")["status"] == "Warn"
          and backup("True", "1", "NETWORK")["status"] == "Warn",
          "a network home folder alone is enough, without OneDrive  "
          "<-- pinned defect")
    check(backup("True", "5", "LOCAL")["status"] == "Info",
          "and a local home folder never is, at the boundary either")
    check(backup("True", "0", "ONEDRIVE")["status"] == "Info"
          and backup("True", "-3", "NETWORK")["status"] == "Info",
          "an interval of zero or less is not read as a short one")
    off_short = backup("False", "3", "ONEDRIVE")
    check(off_short["status"] == "Info"
          and off_short["result"] == "Project backups are off."
          and backup(None, "3", "NETWORK")["status"] == "Info",
          "backups turned off, or never set, do not warn however short the "
          "interval and however remote the folder  <-- pinned defect")

    check(decide_storage([])["status"] == "Info",
          "no recent project: where the editor works is undetermined")
    local_only = decide_storage([(r"C:\GIS\a.aprx", "2026-01-01 00:00", "LOCAL")])
    check(local_only["status"] == "Pass", "every recent project local: Pass")
    check("every recent project is stored on this computer"
          in local_only["result"].lower(),
          "and the result says so, instead of printing the accusation with a "
          "PASS in front of it  <-- pinned defect")
    remote = decide_storage([(r"\\srv\s\a.aprx", "2026-01-01 00:00", "NETWORK"),
                             (r"C:\GIS\b.aprx", "2026-01-01 00:00", "LOCAL")])
    check(remote["status"] == "Fail", "one project on a share fails the check")
    check("remote=1 of 2" in remote["detail"], "and the detail counts them")

    check(decide_kfm(None, None, [])["status"] == "Info",
          "an unreadable Documents path leaves redirection undetermined")
    check(decide_kfm(r"C:\Users\ed\Documents", None, [])["status"] == "Pass",
          "a plain Documents folder is not redirected")
    kfm = decide_kfm(r"C:\Users\ed\OneDrive - Example\Documents", None,
                     ["KFM Business1: FoldersProtectedNow = 7 (bitmask, not "
                      "decoded); ProtectedOnce = 7"])
    check(kfm["status"] == "Fail", "Documents inside OneDrive fails")
    check("not decoded" in _join(kfm["observed"]),
          "and the bitmask is printed undecoded, because the value most guides "
          "name does not exist on current builds and contradicted the finding")

    check(decide_placeholders([], 0, [])["status"] == "Info",
          "no project folder: placeholder state is undetermined")
    check(decide_placeholders(["r"], 40, [])["status"] == "Pass",
          "forty entries inspected and none dehydrated: Pass")
    check(decide_placeholders(["r"], 40, ["x"])["status"] == "Warn",
          "one dehydrated item warns")

    check(decide_offline_files(None)["status"] == "Info",
          "no Offline Files policy value: undetermined, and deliberately NOT "
          "inferred from the service start value, which is boot-started on "
          "stock Windows either way  <-- pinned defect")
    check(decide_offline_files(0)["status"] == "Pass",
          "the policy says the cache is off")
    check(decide_offline_files(1)["status"] == "Warn", "and on, it warns")

    check(decide_crash([], 0, ["wer"], False)["status"] == "Info",
          "no crash dump is Info, never Pass: a hang ended from Task Manager "
          "writes no dump at all, so no dump is absence of evidence  "
          "<-- pinned defect")
    check("no dump collection is configured"
          in decide_crash([], 0, ["wer"], False)["fix"].lower(),
          "and the fix says to turn collection on before the next hang")
    check("keep it" in decide_crash([], 0, ["wer"], True)["fix"],
          "when collection is already on, the fix says to leave it alone")
    check(decide_crash(["a dump"], 0, [], True)["status"] == "Info",
          "an old dump is history")
    check(decide_crash(["a dump"], 1, [], True)["status"] == "Warn",
          "a recent one warns")
    many_dumps = decide_crash(["d%d" % n for n in range(20)], 35, [], True, 40)
    check("Found 40 crash file(s)" in many_dumps["result"]
          and "35 from the last" in many_dumps["result"],
          "the count in the result is the full count, so the recent count "
          "never exceeds it: it printed 'Found 20 crash file(s), 35 from the "
          "last 45 days'  <-- pinned defect")
    check(many_dumps["observed"][-1].startswith("20 more not listed")
          and len(many_dumps["observed"]) == 21,
          "and the list says how many more are not listed")
    check(decide_crash(["a", "b"], 1, [], True)["observed"] == ["a", "b"],
          "with nothing cut off, the list is the dumps alone")
    crash_root = r"C:\Users\editor\AppData\Local\ESRI\ErrorReports"
    crash_run = probe_crash(
        FakeEnv(envvars={"LOCALAPPDATA": r"C:\Users\editor\AppData\Local"},
                tree={crash_root: [("ArcGISPro%d.dmp" % n, 2048, n + 1, 0,
                                    False) for n in range(25)]}), {})
    check("Found 25 crash file(s)" in crash_run["result"]
          and "25 from the last" in crash_run["result"]
          and crash_run["observed"][-1].startswith("5 more not listed"),
          "twenty-five recent dumps found by the probe: the result counts all "
          "twenty-five, lists twenty and says five more are not listed  "
          "<-- pinned defect")

    skipped = decide_tcp("T-1", "Network", "t", None, 1433, None, 250, "i", "f")
    check(skipped["status"] == "Skipped",
          "no host given: the probe is skipped, because network probes are "
          "opt-in and an unsent packet measures nothing")
    check(decide_tcp("T-1", "Network", "t", "h", 1433, (True, 10, None), 250,
                     "i", "f")["status"] == "Pass", "a fast connect passes")
    check(decide_tcp("T-1", "Network", "t", "h", 1433, (True, 900, None), 250,
                     "i", "f")["status"] == "Warn", "a slow one warns")
    closed = decide_tcp("T-1", "Network", "t", "h", 1433,
                        (False, 4000, "no answer within 4000 ms"), 250, "i", "f")
    check(closed["status"] == "Fail", "a closed port fails")
    check("no answer within 4000 ms" in closed["observed"],
          "and the reason is in the report, not only in the verdict")
    check("did not answer on port 1433 within 4000 ms" in closed["result"],
          "a timeout says the host did not answer within the time")

    def tcp_result(error, elapsed=5):
        return decide_tcp("T-1", "Network", "t", "h", 1433,
                          (False, elapsed, error), 250, "i", "f")

    refusal = tcp_result("[WinError 10061] No connection could be made "
                         "because the target machine actively refused it")
    check(refusal["status"] == "Fail" and "refused" in refusal["result"]
          and "did not answer" not in refusal["result"]
          and "within 5 ms" not in refusal["result"],
          "a refused connection says refused and not 'did not answer within "
          "5 ms': a refusal and a timeout go to different teams  "
          "<-- pinned defect")
    check("refused" in tcp_result("[Errno 111] Connection refused")["result"],
          "the refusal is recognised from the Linux text too")
    check("did not answer" in tcp_result("timed out", 5000)["result"]
          and "did not answer" in tcp_result("[WinError 10060] A connection "
                                             "attempt failed")["result"],
          "a timeout is recognised from both of its texts")
    check("no route" in tcp_result("[WinError 10065] A socket operation was "
                                   "attempted to an unreachable host")["result"],
          "an unreachable host says there is no route")
    other = tcp_result("something odd", 7)
    check(other["status"] == "Fail" and "did not accept" in other["result"]
          and "did not answer" not in other["result"],
          "an unrecognised error claims neither a timeout nor a refusal")
    check(tcp_result(None)["status"] == "Fail",
          "and a failure with no error text at all still fails")
    lookup = tcp_result("[Errno 11001] getaddrinfo failed")
    check(lookup["status"] == "Info" and lookup["measured"] is False,
          "a lookup failure that surfaces as a connect error is Info and "
          "unmeasured, never a Fail on a server nobody reached  "
          "<-- pinned defect")
    fast_db = probe_sde_reach(FakeEnv(tcp_map={"db": (True, 200, None)}), {},
                              opts_with(sde_server="db"))
    slow_db = probe_sde_reach(FakeEnv(tcp_map={"db": (True, 300, None)}), {},
                              opts_with(sde_server="db"))
    check(fast_db["status"] == "Pass",
          "a database host answering in 200 ms passes")
    check(slow_db["status"] == "Warn",
          "and one answering in 300 ms warns: the database allowance is 250 "
          "ms, because a LAN SQL host answers far inside that  "
          "<-- pinned defect")
    fast_portal = probe_portal(FakeEnv(tcp_map={"p": (True, 800, None)}), {},
                               opts_with(portal="p"))
    slow_portal = probe_portal(FakeEnv(tcp_map={"p": (True, 1600, None)}), {},
                               opts_with(portal="p"))
    check(fast_portal["status"] == "Pass",
          "a portal answering in 800 ms passes, though the same 800 ms would "
          "warn against the database: the portal is allowed to be slower, and "
          "each probe carries its own allowance  <-- pinned defect")
    check(slow_portal["status"] == "Warn",
          "and 1600 ms warns: the portal allowance is 1500 ms")

    check(decide_sde_files([], 0)["status"] == "Info",
          "no connection file is not a finding")
    check(decide_sde_files([(r"C:\c.sde", "LOCAL")], 1)["status"] == "Info",
          "one local connection file is not a finding either")
    check(decide_sde_files([(r"\\s\c.sde", "NETWORK")], 0)["status"] == "Warn",
          "a connection file on a share warns")
    check(decide_sde_files([(r"C:\c.sde", "LOCAL")], 12)["status"] == "Warn",
          "and so does a search index caching a dozen copies of them")
    off_box = decide_sde_files([(r"\\s\c.sde", "NETWORK")], 0)
    check("more than needed" not in off_box["result"]
          and "1 stored off this computer" in off_box["result"],
          "one connection file on a share is not 'more than needed': the "
          "problem is where it is stored  <-- pinned defect")
    check("more than needed" in decide_sde_files([(r"C:\c.sde", "LOCAL")],
                                                 12)["result"],
          "twelve index copies are")
    check("never open or copy" in decide_sde_files([(r"C:\c.sde", "LOCAL")],
                                                   12)["fix"].lower(),
          "the fix says never to open a connection file, because they carry "
          "saved credentials and this tool only ever records their paths")

    check(decide_pro_running([])["status"] == "Pass", "Pro closed: Pass")
    check(decide_pro_running(["ArcGISPro.exe 9120"])["status"] == "Warn",
          "Pro running during the diagnostic warns, and blocks the cache fix")

    check(decide_protemp([], "T")["status"] == "Info",
          "no leftover session folder is no recovery lead")
    husk = decide_protemp([("A", "2026-01-01 00:00", 10, 0, 0)], "T")
    check(husk["status"] == "Info",
          "an empty leftover folder is a husk, not a finding")
    work = decide_protemp([("A", "2026-01-01 00:00", 10, 1, 0)], "T")
    check(work["status"] == "Warn",
          "a leftover folder holding a project file warns, because it is a "
          "recovery lead for the vanished edits and not disk churn  "
          "<-- pinned defect")
    check("MAY HOLD UNSAVED WORK" in _join(work["observed"]),
          "and the line that holds it is marked, so it is inspected first")
    check("Inspect first: A" in work["detail"],
          "the detail names the folder to open before anything is deleted")
    check(decide_protemp([("F%d" % n, "2026-01-01 00:00", 1, 0, 0)
                          for n in range(25)], "T")["status"] == "Warn",
          "twenty-five empty session folders warn on their own, as churn")
    check(decide_protemp([("F%d" % n, "2026-01-01 00:00", 1, 0, 0)
                          for n in range(24)], "T")["status"] == "Info",
          "twenty-four stay Info: none of them holds work, and a count alone "
          "below the threshold is history rather than a finding")
    many = decide_protemp([("F%d" % n, "2026-01-01 00:00", 1, 0, 0)
                           for n in range(40)], "T")
    check("10 more folder(s) not listed" in _join(many["observed"]),
          "and a long list is truncated with a count of what it left out")

    check(decide_pro_version(None, None, None, None, None)["status"] == "Info",
          "no Pro install found: undetermined, and no verdict on a version "
          "nobody read")
    check(decide_pro_version("3.4", "3.4.0", "5", "d", "e")["status"] == "Info",
          "a version is a fact, so this check never carries a verdict")

    check(decide_rendering(None, {})["status"] == "Info",
          "no settings file: the display settings are undetermined")
    check(decide_rendering("c", {})["status"] == "Info",
          "settings read, nothing alarming in them")
    check(decide_rendering("c", {"StereoscopicMode": "FULL"})["status"] == "Warn",
          "stereoscopic mode left on warns")
    check("<absent>" in "\n".join(decide_rendering("c", {})["observed"]),
          "and every setting it looked for is listed, present or not, so the "
          "report can be diffed against a workstation that is known to be fast")

    check(decide_caches("p", False, 0, 0, "n/a", None, 0)["status"] == "Info",
          "no cache folder is not a finding")
    check(decide_caches("p", True, 1024, 3, "s", 3, 0)["status"] == "Pass",
          "a small fresh cache passes")
    sparse_stale = decide_caches("p", True, 4096 * 1000, 1000, "s", 1000, 20)
    check(sparse_stale["status"] == "Pass"
          and "mostly old" not in sparse_stale["result"],
          "a thousand files with twenty stale passes, and its text never says "
          "'mostly old'  <-- pinned defect")
    big_only = decide_caches("p", True, 3 * 1024 ** 3, 10, "s", 10, 0)
    check(big_only["status"] == "Warn" and "is large" in big_only["result"]
          and "mostly old" not in big_only["result"],
          "a large cache with nothing stale names size alone")
    both_cache = decide_caches("p", True, 3 * 1024 ** 3, 10, "s", 10, 10)
    check("is large" in both_cache["result"]
          and "10 of 10" in both_cache["result"],
          "and one that is both names both triggers")
    stale_cache = decide_caches("p", True, 4096 * 14, 14, "s", 14, 14)
    check(stale_cache["status"] == "Warn",
          "fourteen orphaned cache files warn  <-- pinned defect")
    big_cache = decide_caches("p", True, CACHE_BIG_BYTES, 50, "s", 2.0, 0)
    check(big_cache["status"] == "Warn" and "is large" in big_cache["result"]
          and "mostly old" not in big_cache["result"],
          "a cache that is large but fresh warns for its size alone, and "
          "does not say its files are old")
    check(stale_cache["autofixable"] is True, "and the cache has a fix here")
    check("never deletes" in stale_cache["fix"],
          "which renames the folder aside and prints the undo, because a "
          "diagnostic that deletes is how the last copy of something goes")

    check(decide_index(0, 0, 0, "<absent>", {})["status"] == "Info",
          "an empty index is not a finding")
    check(decide_index(0, 0, 12, "s", {})["status"] == "Warn",
          "a dozen cached connections warn")
    check(decide_index(0, 0, 0, "s",
                       {"IndexNetworkConnections": "True"})["status"] == "Warn",
          "indexing network connections warns on its own, because it walks the "
          "share at every startup")

    nogpu = decide_gpu_preference("e", None)
    check(nogpu["status"] == "Warn",
          "no per-app GPU preference warns: Windows then picks, and on a "
          "hybrid machine that can mean the integrated adapter")
    check(nogpu["autofixable"] is True, "and that one has a fix here")
    check(decide_gpu_preference("e", "GpuPreference=2;")["status"] == "Pass",
          "high performance already pinned: Pass")
    check(decide_gpu_preference("e", "GpuPreference=1;")["status"] == "Warn",
          "power saving pinned warns")
    check(decide_gpu_preference("e", None, readable=False)["status"] == "Info",
          "but a registry that could not be read at all is Info: unreadable "
          "and absent are different answers, and only one of them is a "
          "finding  <-- pinned defect")

    check(decide_memory(None, None)["status"] == "Info",
          "memory that could not be read is Info: without that guard a failed "
          "read computed zero and told the operator to replace memory that was "
          "probably fine  <-- pinned defect")
    check(decide_memory(8.0, 4.0)["status"] == "Fail", "eight gigabytes fails")
    check(decide_memory(32.0, 1.0)["status"] == "Warn",
          "plenty installed but nearly none free warns")
    check(decide_memory(32.0, 12.0)["status"] == "Pass", "and a healthy box passes")
    mem = decide_memory(32.0, 12.0)
    check("Total 32.0 GB; free 12.0 GB" in _join(mem["observed"])
          and "32.0 GB of memory" in mem["result"],
          "the Found line and the Result line print memory to one decimal  "
          "<-- pinned defect")
    check(decide_memory(15.8, 8.0)["status"] == "Pass",
          "a 16 GB machine that reads 15.8 usable passes: the check failed it "
          "with 'this computer has 16 GB; at least 16 GB'  <-- pinned defect")
    check(decide_memory(15.0, 8.0)["status"] == "Pass"
          and decide_memory(14.9, 8.0)["status"] == "Fail",
          "the floor is fifteen gigabytes reported: 15.0 passes, 14.9 fails")
    low_ram = decide_memory(14.9, 8.0)
    check("14.9 GB" in low_ram["result"] and "at least 16 GB" in low_ram["result"],
          "and the failure prints one decimal, so the number and the floor "
          "cannot both read as 16  <-- pinned defect")
    check(decide_memory(32.0, 2.0)["status"] == "Pass"
          and decide_memory(32.0, 1.99)["status"] == "Warn",
          "free memory exactly at the two gigabyte floor passes, and just "
          "under it warns")
    check("1.9 GB of 32.0 GB" in decide_memory(32.0, 1.9)["result"],
          "the free-memory warning prints the total with one decimal too")

    # PF-12: commit limit, page file and low-memory events.
    gib = 1024 ** 3

    def commit_of(total, limit, peak=None):
        return {"commit_total": int(total * gib),
                "commit_limit": int(limit * gib),
                "commit_peak": int((peak or total) * gib),
                "physical_total": int(31.73 * gib)}

    check([parse_paging_files(v) for v in (
        None, [], [""], ["?:\\pagefile.sys"], ["C:\\pagefile.sys 0 0"],
        ["C:\\pagefile.sys"], ["C:\\pagefile.sys 4096 8192"],
        ["C:\\pagefile.sys 4096 8192", "D:\\pagefile.sys 0 0"],
        "C:\\pagefile.sys 4096 8192", 7)]
        == [None, "none", "none", "managed", "managed", "managed", "fixed",
            "managed", "fixed", None],
        "the page file setting is read as unknown, none, managed or fixed, "
        "and a missing value is unknown, never none  <-- pinned defect")
    managed = decide_memory(31.73, 12.0, commit_of(24.78, 44.23, 26.0),
                            "managed", 0)
    check(managed["status"] == "Pass" and managed["fix"] == ""
          and "44.2 GiB limit (56%)" in _join(managed["observed"])
          and "system-managed" in _join(managed["observed"]),
          "a system-managed page file with a commit limit of 1.39 times the "
          "memory is a Pass: a limit under 1.5 times RAM was never a fault "
          "<-- pinned defect")
    check("Total 31.7 GB" in _join(managed["observed"])
          and "peak since boot 26.0 GiB (59% of the current limit)"
          in _join(managed["observed"]),
          "and the base reading and the peak commit are still shown")
    check(decide_memory(31.73, 12.0, commit_of(95, 100), "managed",
                        0)["status"] == "Pass",
          "commit at 95% on a system-managed page file is no Warn: Windows "
          "grows the file at 90% by design")
    fixed_hot = decide_memory(31.73, 12.0, commit_of(95, 100), "fixed", 0)
    check(fixed_hot["status"] == "Warn" and "95%" in fixed_hot["result"]
          and "fixed-size" in fixed_hot["result"]
          and "UNCONFIRMED" in fixed_hot["detail"],
          "commit at 95% on a fixed-size page file warns, and the detail "
          "says the threshold is proposed")
    check(decide_memory(31.73, 12.0, commit_of(90, 100), "fixed",
                        0)["status"] == "Warn"
          and decide_memory(31.73, 12.0, commit_of(89.9, 100), "fixed",
                            0)["status"] == "Pass",
          "the 90% boundary is a Warn at 90 and a Pass just under")
    check(decide_memory(31.73, 12.0, commit_of(95, 100), None,
                        0)["status"] == "Pass",
          "a page file setting that was not read gives no ratio verdict")
    nopage = decide_memory(31.73, 12.0, commit_of(10, 31), "none", 0)
    check(nopage["status"] == "Warn" and "No page file" in nopage["result"]
          and "slightly less than" in nopage["result"]
          and "dump" in nopage["result"] and "page file" in nopage["fix"],
          "no page file warns, and says the limit is slightly under the "
          "installed memory")
    check(decide_memory(31.73, 12.0, None, None, None)["status"] == "Pass"
          and "unknown" in _join(decide_memory(
              31.73, 12.0, None, None, None)["observed"])
          and "Page file: not read" in _join(decide_memory(
              31.73, 12.0, None, None, None)["observed"]),
          "an unreadable commit figure and page file leave the base verdict "
          "and say unknown")
    check(decide_memory(31.73, 12.0, {"commit_limit": 0}, "fixed",
                        0)["status"] == "Pass",
          "a commit limit of zero is no ratio, not a division by zero")
    two_events = decide_memory(31.73, 12.0, commit_of(10, 44), "managed", 2)
    check(two_events["status"] == "Warn"
          and "2 low virtual memory event(s)" in two_events["result"]
          and "evidence of a past low-memory event" in two_events["result"],
          "two low-memory events warn, worded as a past event")
    check("Low virtual memory events (Resource-Exhaustion-Detector 2004) in "
          "the last 14 days: 2." in _join(two_events["observed"]),
          "and the count is shown")
    unread = decide_memory(31.73, 12.0, commit_of(10, 44), "managed", None)
    check(unread["status"] == "Pass" and "14 days: not read."
          in _join(unread["observed"]),
          "a count DL-13 never wrote reads not read, never zero  "
          "<-- pinned defect")
    check("14 days: 0." in _join(decide_memory(
        31.73, 12.0, commit_of(10, 44), "managed", 0)["observed"]),
        "while a count of zero reads zero")
    stays_fail = decide_memory(8.0, 4.0, commit_of(10, 44), "none", 3)
    check(stays_fail["status"] == "Fail"
          and "page file" in stays_fail["result"]
          and "at least 16 GB" in stays_fail["result"],
          "a machine that fails on memory stays Fail and also lists the "
          "pressure findings")
    low_free = decide_memory(32.0, 1.0, commit_of(10, 44), "managed", 1)
    check(low_free["status"] == "Warn" and "Only 1.0 GB" in low_free["result"]
          and "low virtual memory" in low_free["result"],
          "low free memory and a past event are both stated")
    check(decide_memory(None, None, commit_of(95, 100), "none", 5)["status"]
          == "Info", "memory that was not read stays Info whatever else was "
          "read")
    pf_env = FakeEnv(mem=(31.73, 12.0), perf=commit_of(95, 100), reg={
        MEMORY_MGMT_KEY: {"PagingFiles": ["C:\\pagefile.sys 4096 8192"]}})
    check(probe_memory(pf_env, {})["status"] == "Warn"
          and probe_memory(pf_env, {"low_vm_events": 0})["status"] == "Warn",
          "probe_memory reads the commit figures and the page file setting")
    check(probe_memory(FakeEnv(mem=(31.73, 12.0)), {})["status"] == "Pass"
          and probe_memory(FakeEnv(mem=(31.73, 12.0), reg={
              MEMORY_MGMT_KEY: {"PagingFiles": [""]}}), {})["status"]
          == "Warn",
          "no registry value is unknown and Pass, an empty one is no page "
          "file and Warn")
    check(probe_memory(FakeEnv(mem=(31.73, 12.0)), {"low_vm_events": 2}
                       )["status"] == "Warn",
          "and the DL-13 count reaches PF-12 through the facts")
    class_off = type("OffEnv", (FakeEnv,), {"windows": False})
    check(Env.perf_info(class_off()) is None,
          "off Windows no commit figure is read")

    check(decide_disk([])["status"] == "Info", "no volume read: undetermined")
    check(decide_disk([("C:\\", 500 * 1024 ** 3,
                        300 * 1024 ** 3)])["status"] == "Pass",
          "plenty of free space passes")
    check(decide_disk([("C:\\", 500 * 1024 ** 3,
                        5 * 1024 ** 3)])["status"] == "Warn",
          "five gigabytes free of five hundred warns on both triggers")
    check(decide_disk([("C:\\", 0, 0)])["status"] == "Warn",
          "a volume reporting zero size divides by nothing and still warns")
    check(decide_disk([("C:\\", 40 * 1024 ** 3,
                        10 * 1024 ** 3)])["status"] == "Warn",
          "ten gigabytes free of forty is twenty-five percent, well clear of "
          "the percentage floor, and still warns: the twenty gigabyte floor "
          "fires on its own  <-- pinned defect")
    check(decide_disk([("C:\\", 1000 * 1024 ** 3,
                        50 * 1024 ** 3)])["status"] == "Warn",
          "fifty gigabytes free of a thousand clears the twenty gigabyte "
          "floor and warns on five percent: the ten percent floor fires on "
          "its own too  <-- pinned defect")
    check(decide_disk([("C:\\", 200 * 1024 ** 3,
                        40 * 1024 ** 3)])["status"] == "Pass",
          "forty gigabytes and twenty percent clears both and passes")
    pct_only = decide_disk([("C:\\", 1000 * 1024 ** 3, 50 * 1024 ** 3)])
    check("10%" in pct_only["result"] and "20 GB" not in pct_only["result"],
          "fifty of a thousand gigabytes names the ten percent floor that "
          "fired and not the twenty gigabyte floor it cleared: the result "
          "read '50.0 GB free (at least 20 GB is recommended)'  "
          "<-- pinned defect")
    gb_only = decide_disk([("C:\\", 40 * 1024 ** 3, 10 * 1024 ** 3)])
    check("20 GB" in gb_only["result"] and "10%" not in gb_only["result"],
          "ten of forty names the twenty gigabyte floor alone")
    both_floors = decide_disk([("C:\\", 500 * 1024 ** 3, 5 * 1024 ** 3)])
    check("20 GB and 10%" in both_floors["result"],
          "and five of five hundred names both floors")

    check(decide_power_plan(None, None)["status"] == "Info",
          "an unparsable power scheme is undetermined")
    check(decide_power_plan("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
                            "Managed power scheme")["status"] == "Pass",
          "the high performance plan passes by its identifier alone, under a "
          "name that says nothing: a managed image renames the plan, so the "
          "guid is the only part that survives  <-- pinned defect")
    check(decide_power_plan("8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C",
                            "Managed power scheme")["status"] == "Pass",
          "and the same guid in upper case, because powercfg prints either")
    check(decide_power_plan("other-guid", "Ultimate Performance")["status"]
          == "Pass", "and a renamed one passes by its name")
    check(decide_power_plan("other-guid", "Balanced", 2, False, False,
                            None)["status"] == "Warn",
          "balanced on a desktop warns, because a parked processor lengthens "
          "the window in which a save can time out")
    check(decide_power_plan("other-guid", "Balanced")["status"] == "Info"
          and decide_power_plan("other-guid", "Balanced")["measured"] is False,
          "a plan name alone is not enough to warn: with no processor class "
          "read, balanced is undetermined, not a verdict in English only")
    duck_power = ("8ae61178-2c55-43f2-afb2-f83725823657",
                  "optimizerDuck PowerPlan", 1, False, False, None)
    duck = decide_power_plan(*duck_power)
    check(duck["status"] == "Pass"
          and make_check(**duck)["status"] == "Pass",
          "a tuned plan called optimizerDuck PowerPlan passes by its "
          "processor class, because its name and guid match nothing  "
          "<-- pinned defect")
    german = decide_power_plan("11111111-2222-3333-4444-555555555555",
                               u"H\u00f6chstleistung (2)", 1, False, False,
                               None)
    check(german["status"] == "Pass",
          "a duplicated, translated high performance plan passes by its "
          "processor class  <-- pinned defect")
    check(decide_power_plan("11111111-2222-3333-4444-555555555555",
                            "Ausbalanciert", 2, False, False,
                            None)["status"] == "Warn",
          "and a translated balanced plan on a desktop still warns")
    saver = decide_power_plan("g", "Energiesparmodus", 0, False, False, None)
    check(saver["status"] == "Warn" and "power saver" in saver["result"]
          and saver["impact"] and saver["fix"],
          "a power saver plan on a desktop warns, names its class and says "
          "what to do")
    modern = decide_power_plan("g", "Balanced", 2, True, True, None)
    check(modern["status"] == "Info" and modern["measured"] is True
          and "Modern Standby" in modern["result"]
          and "Power mode" in modern["fix"],
          "a Modern Standby PC on a balanced plan is Info that points at the "
          "Power mode setting, not a Warn with a plan it does not have")
    check(decide_power_plan("g", "Balanced", 2, False, True,
                            None)["status"] == "Info",
          "a laptop on a balanced plan is Info: mains and battery cannot be "
          "told apart")
    check(decide_power_plan("g", "Balanced", 2, False, False, None,
                            True)["status"] == "Info",
          "a virtual machine is Info, because the host decides the speed")
    check(decide_power_plan("g", "Balanced", 2, False, False,
                            POWER_OVERLAY_BEST.upper())["status"] == "Pass",
          "the Best performance power mode passes on any plan, in any case")
    check(decide_power_plan("g", "Balanced", 2, False, False,
                            "961cc777-2547-4f9d-8174-7d86181b8a7a"
                            )["status"] == "Warn",
          "and another power mode does not")
    for odd in (None, 7):
        unread = decide_power_plan("g", "Balanced", odd, False, False, None)
        check(unread["status"] == "Info" and unread["measured"] is False,
              "a processor class of %r is undetermined, not a verdict" % odd)
    for aoac, batteries in ((None, False), (False, None)):
        unread = decide_power_plan("g", "Balanced", 2, aoac, batteries, None)
        check(unread["status"] == "Info" and unread["measured"] is False,
              "a plan on a PC whose battery or standby model is unreadable "
              "(%r, %r) is undetermined, never a Warn for a laptop  "
              "<-- pinned defect" % (aoac, batteries))
    check(is_virtual_machine("LENOVO", "90UT000GUS") is False
          and is_virtual_machine("Alienware", "Aurora R15") is False
          and is_virtual_machine("Dell Inc.", "XPS 15 9520") is False,
          "firmware strings of real hardware are not a virtual machine")
    check(all([is_virtual_machine(m, p) for m, p in (
        ("Microsoft Corporation", "Virtual Machine"),
        ("VMware, Inc.", "VMware7,1"), ("QEMU", "Standard PC (Q35)"),
        ("Xen", "HVM domU"), ("innotek GmbH", "VirtualBox"),
        ("Google", "Google Compute Engine"), ("Amazon EC2", "m5.large"),
        ("Red Hat", "KVM"), ("Parallels Software", "Parallels"))]),
          "the firmware strings of the common hypervisors are a virtual "
          "machine")
    check(is_virtual_machine(None, "") is None
          and is_virtual_machine("", None) is None,
          "no firmware strings is unknown, not hardware")
    vm_env = FakeEnv(reg={BIOS_KEY: {"SystemManufacturer": "VMware, Inc.",
                                     "SystemProductName": "VMware7,1"}},
                     power=("g", "Balanced", 2, False, False, None))
    check(vm_env.virtual_machine() is True and FakeEnv().virtual_machine()
          is None and probe_power_plan(vm_env, {})["status"] == "Info",
          "the probe reads the firmware strings and a guest is Info")
    check(probe_power_plan(FakeEnv(power=duck_power), {})["status"] == "Pass"
          and probe_power_plan(FakeEnv(), {})["measured"] is False,
          "the probe passes the tuned plan and leaves an unreadable one "
          "undetermined")
    plan_script = [code for t, w, code in cleanup_scripts(
        {"id": "PF-15", "status": "Warn", "observed": "", "detail": ""})][0]
    check("GUID:" not in plan_script and "[regex]::Match" in plan_script
          and "if (-not $before)" in plan_script
          and plan_script.index("if (-not $before)")
          < plan_script.index("powercfg /setactive"),
          "the plan switch finds the old plan by the shape of its guid, not "
          "an English label, and changes nothing if it cannot  "
          "<-- pinned defect")

    # PF-45: Efficiency mode, battery saver and the power mode slider.
    performance = "ded574b5-45a0-4f42-8737-46345c09c238"
    battery_mode = "961cc777-2547-4f9d-8174-7d86181b8a7a"

    def eff(status=(1, 0), ac_mode=performance, dc_mode=None, off=None,
            procs=()):
        # make_check applies the same refusal a real run does
        return make_check(**decide_power_efficiency(
            status, ac_mode, dc_mode, off, list(procs)))

    quiet = eff()
    check(quiet["status"] == "Pass" and quiet["measured"] is True
          and "not running in this session" in quiet["result"]
          and "not measured" in quiet["observed"],
          "on mains with the slider at best performance and Pro closed, the "
          "system part passes and says the process state was not measured")
    check(eff(status=(1, 1))["status"] == "Warn"
          and "Battery saver" in eff(status=(1, 1))["result"],
          "Battery saver on warns")
    check(eff(status=(0, 0))["status"] == "Info",
          "running on battery is Info")
    check(eff(status=(255, 0))["status"] == "Info"
          and "cannot tell" in eff(status=(255, 0))["observed"],
          "a mains state Windows cannot tell is Info, not a guess")
    check(eff(ac_mode=battery_mode)["status"] == "Info"
          and eff(ac_mode="{961CC777-2547-4F9D-8174-7D86181B8A7A}")["status"]
          == "Info",
          "the Better Battery power mode is Info, in braces and upper case "
          "too")
    zero_mode = eff(ac_mode="00000000-0000-0000-0000-000000000000")
    check(eff(ac_mode=None)["status"] == "Pass"
          and zero_mode["status"] == "Pass"
          and "not set, so Better Performance" in zero_mode["observed"],
          "a missing or all-zero power mode is the default, not an error, "
          "and is reported as the default")
    battery_only = eff(status=(0, 0), ac_mode=battery_mode, dc_mode=None)
    check(battery_only["status"] == "Info"
          and "Better Battery" not in battery_only["result"],
          "on battery the battery value decides: an absent one is the "
          "default, so only the battery Info remains and the mains value is "
          "not read  <-- pinned defect")
    check(eff(status=(1, 0), ac_mode=performance,
              dc_mode=battery_mode)["status"] == "Pass",
          "and on mains the battery value is not read")
    unknown_source = eff(status=(255, 0), ac_mode=battery_mode)
    check("Better Battery" in unknown_source["result"]
          and "mains value was used" in unknown_source["observed"],
          "an unknown power source reads the mains value and says so")

    idle = IDLE_PRIORITY_CLASS
    check(eff(procs=[(10, idle, False)])["status"] == "Warn"
          and "Task Manager" in eff(procs=[(10, idle, False)])["fix"],
          "a Pro process at idle priority is Efficiency mode: Warn, and the "
          "fix names Task Manager  <-- pinned defect")
    check(eff(procs=[(10, 0x20, True)])["status"] == "Warn",
          "the EcoQoS bit with normal priority warns")
    check(eff(procs=[(10, 0x20, None)])["status"] == "Pass"
          and eff(procs=[(10, 0x20, False)])["status"] == "Pass",
          "a failed EcoQoS read with normal priority is Pass, not a throttle: "
          "the call is documented as unsupported")
    two = eff(procs=[(10, 0x20, False), (11, idle, False)])
    check(two["status"] == "Warn" and "PID 11" in two["result"]
          and "PID 10" not in two["result"],
          "of two Pro processes the idle one is named and the other is not")
    check(eff(procs=[(10, BELOW_NORMAL_PRIORITY_CLASS, False)])["status"]
          == "Info",
          "below-normal priority is Info: it is not Efficiency mode's "
          "signature")
    denied = eff(procs=[(10, None, None)])
    check(denied["status"] == "Info" and denied["measured"] is False
          and "state not read" in denied["observed"],
          "a Pro process that cannot be opened is Info and unmeasured, never "
          "Pass  <-- pinned defect")
    half = eff(procs=[(10, None, None), (11, 0x20, False)])
    check(half["status"] == "Info" and half["measured"] is False
          and eff(procs=[(10, None, None), (11, idle, False)])["status"]
          == "Warn",
          "one process unread beside one fine is still Info, and an unread "
          "one never hides a measured Efficiency mode")
    listing_failed = make_check(**decide_power_efficiency(
        (1, 0), performance, None, None, None))
    check(listing_failed["status"] == "Info"
          and listing_failed["measured"] is False,
          "a process list that failed is Info: Pro may be throttled")
    check(eff(off=1)["status"] == "Pass"
          and "PowerThrottlingOff = 1" in eff(off=1)["observed"],
          "PowerThrottlingOff is observed and decides nothing")
    unread_power = eff(status=None, ac_mode=None)
    check(unread_power["status"] == "Info"
          and unread_power["measured"] is False,
          "an unreadable power state is Info and unmeasured")
    check(eff(status=None, ac_mode=None,
              procs=[(10, idle, False)])["status"] == "Warn",
          "but an Efficiency mode that was measured still warns")
    check(eff(status=(0, 1), procs=[(10, idle, True)])["status"] == "Warn"
          and eff()["fix"] == "" and eff(status=(1, 1))["fix"] != "",
          "a Pass carries no fix text and a Warn does")

    # PF-46: Windows, processor and architecture.
    full_cpu = dict(logical=16, physical=8, avx=True, avx2=True,
                    native=MACHINE_AMD64)

    def plat(build=26100, kind="Client", pro="3.8.1", **cpu):
        merged = dict(full_cpu)
        merged.update(cpu)
        return make_check(**decide_platform(build, kind, pro, merged))

    good = plat()
    check(good["status"] == "Pass" and good["measured"] is True
          and "26100" in good["result"],
          "Windows 11, 8 cores and 16 threads with AVX and AVX2 on x64 passes")
    check(plat(19045)["status"] == "Warn" and "Windows 11" in
          plat(19045)["result"],
          "Windows 10 build 19045 with Pro 3.8 warns  <-- pinned defect")
    unknown_pro = plat(19045, pro=None)
    check(plat(19045, pro="3.6.2")["status"] == "Pass"
          and unknown_pro["status"] == "Pass",
          "and the same build with Pro 3.6, or an unknown Pro, has no OS "
          "verdict: the list was read for 3.8")
    check("Windows build 19045" not in unknown_pro["result"]
          and "Pro release is unknown" in unknown_pro["result"]
          and "The Windows list was not applied." in unknown_pro["observed"]
          and "Windows build 26100" in plat()["result"]
          and "The Windows list was not applied."
          not in plat()["observed"]
          and "Pro 3.8 and later" in plat(19045, pro="3.6.2")["result"],
          "a Pass that skipped the Windows list does not claim the build "
          "meets the requirements  <-- pinned defect")
    check(plat(21999)["status"] == "Warn" and plat(22000)["status"] == "Pass",
          "the client floor is build 22000")
    check(plat(17763, "Server")["status"] == "Pass"
          and plat(20348, "Server")["status"] == "Pass",
          "Server 2019 and 2022 are below 22000 and are listed: no Warn  "
          "<-- pinned defect")
    check(plat(14393, "Server")["status"] == "Warn"
          and plat(17762, "Server")["status"] == "Warn",
          "a server older than 2019 warns")
    check(plat(20348, "Server Core")["status"] == "Warn"
          and plat(20348, "Nano Server")["status"] == "Warn"
          and plat(20348, "Server Core", pro=None)["status"] == "Warn",
          "Server Core and Nano Server warn: Pro needs Desktop Experience")
    check(plat(native=MACHINE_ARM64)["status"] == "Warn"
          and "ARM64" in plat(native=MACHINE_ARM64)["result"],
          "native ARM64 warns, even when this Python runs emulated as x64")
    check(plat(logical=1, physical=1)["status"] == "Warn"
          and plat(logical=3, physical=2)["status"] == "Warn"
          and "derived from" in plat(logical=3)["result"],
          "fewer than 4 logical processors warns, and the text says the "
          "figure is derived from 2 cores with SMT")
    check(plat(logical=4, physical=2)["status"] == "Info"
          and plat(physical=3)["status"] == "Info"
          and plat(physical=4)["status"] == "Pass",
          "2 cores with 4 threads, or 3 cores, is Info; 4 cores passes")
    check(plat(avx2=False)["status"] == "Info"
          and "AVX2" in plat(avx2=False)["result"],
          "no AVX2 is Info")
    check(plat(avx=False, avx2=False)["status"] == "Warn"
          and "Hypervisors can mask AVX" in plat(avx=False)["result"],
          "no AVX warns and says a hypervisor can mask it")
    old_build = plat(10240, "Client", pro="3.6", physical=2, avx=False,
                     avx2=False)
    check(old_build["status"] == "Info" and old_build["measured"] is False
          and "AVX" in old_build["result"]
          and "2 physical core(s)" in old_build["result"],
          "before build 14393 the AVX answers are not trusted: Info, not a "
          "Warn off a constant the system does not know  <-- pinned defect")
    unread_build = make_check(**decide_platform(None, None, "3.8",
                                                dict(full_cpu)))
    check(unread_build["status"] == "Info"
          and unread_build["measured"] is False,
          "an unreadable build is Info and unmeasured")
    check(make_check(**decide_platform(None, None, "3.8",
                                       dict(full_cpu, logical=2)))["status"]
          == "Warn",
          "but a measured core count still warns without the build")
    unseen_cores = plat(physical=None)
    check(unseen_cores["status"] == "Pass"
          and "Physical cores = <not read>" in unseen_cores["observed"],
          "an unread physical core count is not guessed from the logical "
          "one, and no Info is made of it")
    nothing_read = make_check(**decide_platform(None, None, None, None))
    check(nothing_read["status"] == "Info"
          and nothing_read["measured"] is False,
          "no reads at all is Info and unmeasured")
    check(plat(logical=None)["status"] == "Info"
          and plat(native=None)["status"] == "Info"
          and plat(avx=None)["status"] == "Info",
          "an unread logical count, architecture or AVX is Info, never Pass")

    check(parse_tasklist_pids('"ArcGISPro.exe","9120","Console","1","2,100 K"\r\n'
                              '"other.exe","7","Console","1","1 K"\r\n',
                              "ArcGISPro.exe") == [9120],
          "tasklist CSV rows give the PID of the matching image only, and a "
          "comma inside a memory figure is not a column")
    check(parse_tasklist_pids("INFO: No tasks are running which match the "
                              "specified criteria.\r\n", "ArcGISPro.exe") == []
          and parse_tasklist_pids("", "ArcGISPro.exe") == []
          and parse_tasklist_pids('"ArcGISPro.exe","x"\r\n',
                                  "ArcGISPro.exe") == [],
          "a localized no-tasks message, empty output and a row with no "
          "number are no PIDs, whatever language Windows speaks")

    def core(relationship, size):
        return struct.pack("<II", relationship, size) + b"\0" * (size - 8)

    check(count_core_records(core(0, 32) + core(2, 48) + core(0, 32)) == 2,
          "core records are counted by walking each record's own Size, and a "
          "cache record between them is skipped")
    check(count_core_records(b"") is None
          and count_core_records(core(2, 48)) is None
          and count_core_records(core(0, 32)[:20]) is None
          and count_core_records(struct.pack("<II", 0, 0) + b"\0" * 8) is None
          and count_core_records(b"\0" * 4) is None,
          "an empty, core-free, truncated or zero-size buffer is unread, and "
          "a zero Size cannot loop forever")

    check(decide_roaming(None, 0, 0)["status"] == "Info",
          "an unreadable profile state is undetermined")
    check(decide_roaming(False, 100, 2)["status"] == "Pass",
          "a local profile passes")
    check(decide_roaming(True, 100, 2)["status"] == "Warn",
          "a roaming profile carrying the settings folder warns")

    # PF-26 across profile redirection and profile containers
    shell_key = (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
                 r"\User Shell Folders")
    fslogix_key = r"HKLM\SOFTWARE\FSLogix\Profiles"
    fslogix_policy = r"HKLM\SOFTWARE\Policies\FSLogix\Profiles"
    session_key = fslogix_key + r"\Sessions\S-1-5-21-1"

    def roaming_for(setup=None):
        env = fake_healthy()
        if setup:
            setup(env)
        return probe_roaming(env, {})

    def set_var(name, value):
        def setup(env):
            env._env[name] = value
        return setup

    def set_reg(key, **values):
        def setup(env):
            env._reg.setdefault(_norm(key), {}).update(values)
        return setup

    def several(*setups):
        def setup(env):
            for each in setups:
                each(env)
        return setup

    check(roaming_for()["status"] == "Pass"
          and "local disk" in roaming_for()["result"],
          "a local profile with local AppData passes")
    check(decide_roaming(False, 100, 2, ["APPDATA = \\\\fs01\\x"])["status"]
          == "Warn" and decide_roaming(None, 0, 0, ["APPDATA = \\\\fs01\\x"])
          ["status"] == "Warn",
          "a redirected folder warns even when the roaming flag is unreadable")
    redirected = roaming_for(set_var(
        "APPDATA", r"\\fs01\redir$\editor\AppData\Roaming"))
    check(redirected["status"] == "Warn"
          and "APPDATA" in redirected["result"],
          "APPDATA on a UNC path warns, where it used to pass  "
          "<-- pinned defect")
    check(roaming_for(set_var("LOCALAPPDATA", r"\\fs01\redir$\editor\Local"))
          ["status"] == "Warn",
          "LOCALAPPDATA on a UNC path warns")
    check(roaming_for(set_reg(shell_key, AppData=r"\\fs01\redir$\editor"))
          ["status"] == "Warn"
          and roaming_for(set_reg(shell_key, **{
              "Local AppData": r"\\fs01\redir$\editor\Local"}))["status"]
          == "Warn",
          "a User Shell Folders AppData or Local AppData on a UNC path warns")
    on_z = fake_healthy()
    on_z._reg[_norm(shell_key)]["AppData"] = r"Z:\editor\AppData\Roaming"
    check(probe_roaming(on_z, {})["status"] == "Pass",
          "a drive letter is local until it is known to be mapped")
    on_z._netdrives = ["Z:"]
    mapped = probe_roaming(on_z, {})
    check(mapped["status"] == "Warn"
          and "User Shell Folders AppData = Z:" in "\n".join(mapped["observed"]),
          "User Shell Folders AppData on a mapped Z: warns, which needs the "
          "network drives passed in")
    homeshare = fake_healthy()
    homeshare._env["HOMESHARE"] = r"\\fs01\home\editor"
    homeshare._reg[_norm(shell_key)]["AppData"] = r"%HOMESHARE%\AppData"
    check(probe_roaming(homeshare, {})["status"] == "Warn",
          "a User Shell Folders value is expanded before it is judged, so a "
          "%HOMESHARE% redirect is seen")
    on_z._reg[_norm(shell_key)]["AppData"] = r"%USERPROFILE%\AppData\Roaming"
    check(probe_roaming(on_z, {})["status"] == "Pass",
          "an expanded User Shell Folders value on the local disk passes")
    on_z._reg.pop(_norm(shell_key))
    check(probe_roaming(on_z, {})["status"] == "Pass",
          "an absent User Shell Folders value is the Windows default, not a "
          "finding")
    unc_config = fake_healthy()
    unc_config._reg[_norm(r"HKCU\Software\ESRI\ArcGISPro\Settings")][
        "UserConfigLocationRoaming"] = r"\\fs01\settings\user.config"
    unc_config._tree[_norm(r"\\fs01\settings")] = (
        r"\\fs01\settings", [("user.config", 900, 1, 0, False)])
    check(probe_roaming(unc_config, {})["status"] == "Warn"
          and "Pro user.config" in probe_roaming(unc_config, {})["result"],
          "a user.config on a UNC path warns")

    attached = set_reg(fslogix_key, Enabled=1)
    session_ok = set_reg(session_key, Status=0, Reason=0)
    container = roaming_for(several(attached, session_ok))
    check(container["status"] == "Info"
          and "profile container stored over SMB" in container["result"],
          "FSLogix enabled with an attached session is Info")
    check(roaming_for(several(set_reg(fslogix_policy, Enabled=1), session_ok))
          ["status"] == "Info",
          "the FSLogix policy key enables it as well")
    check(roaming_for(several(attached, set_reg(session_key, Status=0,
                                                Reason=3)))["status"] == "Pass",
          "an FSLogix session with Reason 3 (a local profile exists) is not "
          "attached, so no Info  <-- pinned defect")
    check(roaming_for(several(attached, set_reg(session_key, Status=1,
                                                Reason=0)))["status"] == "Pass",
          "an FSLogix session with a non-zero Status is not attached")
    check(roaming_for(attached)["status"] == "Pass",
          "FSLogix enabled without a session key is no Info")
    check(roaming_for(several(set_reg(fslogix_key, Enabled=0), session_ok))
          ["status"] == "Pass",
          "FSLogix disabled with a session key left behind is no Info")
    check(roaming_for(set_reg(session_key, Status=0, Reason=0))["status"]
          == "Pass",
          "a session key without FSLogix enabled is no Info")
    stale = fake_healthy()
    stale._reg[_norm(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
        r"\S-1-5-21-1")]["ProfileImagePath"] = r"C:\Users\other"
    attached(stale)
    session_ok(stale)
    check(probe_roaming(stale, {})["status"] == "Info"
          and probe_roaming(stale, {}).get("measured") is False,
          "with no profile matched, FSLogix cannot be tied to this account")

    citrix = fake_healthy()
    citrix._reg[_norm(CITRIX_UPM_KEY)] = {"PathToUserStore": "x"}
    upm = probe_roaming(citrix, {})
    check(upm["status"] == "Info" and "may be in use" in upm["result"]
          and "every write" not in upm["result"],
          "a Citrix Profile Management policy is Info, worded as may be in "
          "use")
    citrix_subkey = fake_healthy()
    citrix_subkey._subkeys[_norm(CITRIX_UPM_KEY)] = ["Child"]
    check(probe_roaming(citrix_subkey, {})["status"] == "Info",
          "a Citrix policy key holding only a subkey counts as present")
    both = fake_healthy()
    attached(both)
    session_ok(both)
    both._reg[_norm(CITRIX_UPM_KEY)] = {"PathToUserStore": "x"}
    check("FSLogix" in probe_roaming(both, {})["result"]
          and "Citrix" in probe_roaming(both, {})["result"],
          "both containers are named when both are present")
    warn_and_container = fake_healthy()
    warn_and_container._env["APPDATA"] = r"\\fs01\editor\Roaming"
    attached(warn_and_container)
    session_ok(warn_and_container)
    result = probe_roaming(warn_and_container, {})
    check(result["status"] == "Warn"
          and "FSLogix profile container attached = True"
          in "\n".join(result["observed"]),
          "a Warn beats the container Info, and still lists the container")
    check(decide_roaming(None, 0, 0, (), True, False).get("measured") is False,
          "an unreadable roaming state stays unmeasured even with a container")
    mixed = decide_roaming(True, 100, 2, ["APPDATA = \\\\fs01\\x"])
    check("roaming profile" in mixed["result"]
          and "AppData is on a network path" in mixed["result"],
          "a roaming profile and a redirected folder are both named")

    check(decide_symbology(None)["status"] == "Info",
          "the symbology check is always Info: no client setting was found "
          "that governs it, and none is invented here  <-- pinned defect")
    check(decide_symbology("True")["status"] == "Info",
          "reading the feature-caching setting does not turn it into a verdict")
    check("does NOT mean" in decide_symbology(None)["impact"].replace(
              "does not mean", "does NOT mean"),
          "and the impact line says the value was not lost, so a redraw bug is "
          "not escalated as data loss")

    # ----------------------------------------- the causes added in this release
    print("-" * 70)
    print("network power, the event timeline, SMB, share latency, Defender "
          "and the .aprx")
    check(as_list({"name": "Ethernet"}) == [{"name": "Ethernet"}],
          "one adapter arrives as a bare object, not a list of one, and is "
          "read as one adapter rather than as its field names  "
          "<-- pinned defect")
    check(as_list(None) == [] and as_list([1, 2]) == [1, 2],
          "nothing is no adapters, and a list stays a list")
    check(decide_nic(None, "module missing")["status"] == "Info",
          "an adapter list that could not be read is Info")
    check(decide_nic([], None)["status"] == "Info",
          "no adapter up leaves the power setting undetermined")
    nic_on = decide_nic([("Wi-Fi", "w", "Enabled"), ("Eth", "e", "Disabled")],
                        None)
    check(nic_on["status"] == "Warn" and nic_on["dataloss"] is True,
          "an adapter Windows may turn off warns, in the data-loss block")
    check("Wi-Fi" in nic_on["detail"] and "Eth" not in nic_on["detail"],
          "and the detail names only the adapter to change")
    check(decide_nic([("Eth", "e", "Disabled"), ("Dock", "d", None)],
                     None)["status"] == "Info",
          "one adapter that reads Disabled beside one nobody could read is "
          "Info, never Pass: a Pass off a partial reading is a verdict about "
          "a device nobody measured  <-- pinned defect")
    check(decide_nic([("Eth", "e", "Disabled"), ("Usb", "u", "Unsupported")],
                     None)["status"] == "Pass",
          "Disabled and Unsupported on every adapter passes")
    nic_default = decide_nic([("Eth", "e", "Disabled"), ("Dock", "d",
                                                          "Default")], None)
    check(nic_default["status"] == "Info" and nic_default["measured"] is False
          and "Default" in "\n".join(nic_default["observed"]),
          "an adapter whose class key holds no power-off override is the "
          "driver default, which is not a reading: Info, never Pass or Warn  "
          "<-- pinned defect")
    check(decide_nic([("Eth", "e", "Default"), ("Wi-Fi", "w", "Enabled")],
                     None)["status"] == "Warn",
          "while an adapter that reads Enabled still warns beside it")

    check(parse_events("Access is denied.") is None,
          "a reply that is not XML is an unread log, not an empty one  "
          "<-- pinned defect")
    check(parse_events(event_xml()) == [],
          "an empty root element is a log with no matching event")
    parsed = parse_events(event_xml(("Application Hang", 1002,
                                     "2026-09-02T14:31:07",
                                     ["ArcGISPro.exe"], 2)))
    check(parsed == [{"provider": "Application Hang", "id": 1002, "level": 2,
                      "when": "2026-09-02 14:31:07",
                      "data": ["ArcGISPro.exe"], "named": {}}],
          "an event is read for its provider, id, level, UTC time and data")
    named = parse_events(event_xml(("Microsoft-Windows-Resource-Exhaustion-"
                                    "Detector", 2004, "2026-09-02T14:31:07",
                                    [("Process_0_Name", "chrome.exe"),
                                     "unnamed"], 3)))[0]
    check(named["named"] == {"Process_0_Name": "chrome.exe"}
          and named["data"] == ["chrome.exe", "unnamed"],
          "a Data field with a Name is also kept by name, and the plain "
          "data list is unchanged")
    odd = ("<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/"
           "events/event'><EventData/></Event><Event xmlns='http://schemas."
           "microsoft.com/win/2004/08/events/event'><System><EventID>x"
           "</EventID></System></Event><Event xmlns='http://schemas.microsoft"
           ".com/win/2004/08/events/event'><System><EventID>41</EventID>"
           "<Level></Level></System></Event></Events>")
    check([e["id"] for e in parse_events(odd)] == [41],
          "an event with no System block or a non-numeric id is skipped, and "
          "one with no provider, level or time still reads")

    def ev(provider, eid, data=(), level=4):
        return {"provider": provider, "id": eid, "level": level, "when": "t",
                "data": list(data)}

    check(classify_event("Application", ev("Microsoft-Windows-Winlogon", 1002,
                                           ["ArcGISPro.exe"])) is None,
          "a Winlogon 1002 is not an Application Hang, even naming the same "
          "program: the id alone would report a Pro hang on a machine where "
          "Pro never hung  <-- pinned defect")
    check(classify_event("Application", ev("Application Error", 1000,
                                           ["python.exe"])) is None,
          "another program's crash is not counted")
    check("crashed" in classify_event(
              "Application", ev("Application Error", 1000,
                                [r"C:\Program Files\ArcGIS\Pro\bin"
                                 r"\ArcGISPro.exe"])),
          "a Pro crash is matched by the full path of the program too")
    check("hung" in classify_event("Application", ev("Application Hang", 1002,
                                                      ["ArcGISPro.exe"])),
          "a Pro hang is counted")
    check(classify_event("Application", ev("Application Hang", 1000,
                                           ["ArcGISPro.exe"])) is None,
          "a provider and an id that do not belong together are not counted")
    check("Kernel-Power 41" in classify_event(
              "System", ev("Microsoft-Windows-Kernel-Power", 41)),
          "a restart without a clean shutdown is counted")
    check("6008" in classify_event("System", ev("EventLog", 6008)),
          "and so is an unexpected previous shutdown")
    check(classify_event("System", ev("EventLog", 6006)) is None,
          "a clean shutdown is not")
    check("uninterpreted" in classify_event(
              "Microsoft-Windows-SMBClient/Connectivity",
              ev("Microsoft-Windows-SMBClient", 30999, level=3)),
          "an SMB connectivity warning is listed with its id uninterpreted, "
          "because no published reference gives the ids a meaning")
    check(classify_event("Microsoft-Windows-SMBClient/Connectivity",
                         ev("Microsoft-Windows-SMBClient", 30999,
                            level=4)) is None,
          "and an informational one is not listed")

    found = decide_events([("2026-09-01 10:00:00", "older"),
                           ("2026-09-02 10:00:00", "newer")], [], 3, [])
    check(found["status"] == "Warn" and found["dataloss"] is True,
          "a recorded hang or dirty shutdown warns, in the data-loss block")
    check(_join(found["observed"]).index("newer")
          < _join(found["observed"]).index("older"),
          "and the timeline is newest first")
    blind_log = decide_events([], [("Application", "Access is denied."),
                                   ("System", "x"), ("SMB", "y")], 3, [])
    check(blind_log["status"] == "Info" and "not measured"
          in _join(blind_log["observed"]),
          "every log unreadable is Info and says the timeline was not "
          "measured")
    quiet = decide_events([], [("SMB", "Access is denied.")], 3, [])
    check(quiet["status"] == "Info",
          "no event in the logs that were read is Info, never Pass: a hang "
          "the editor waits out leaves no event at all  <-- pinned defect")
    check("SMB: unreadable (Access is denied.)" in _join(quiet["observed"]),
          "and the log that could not be read is named rather than counted "
          "as quiet  <-- pinned defect")
    app_gone = decide_events([], [("Application", "Access is denied."),
                                  ("System", "x")], 3, [])
    check(app_gone["status"] == "Info" and app_gone.get("measured") is False
          and "nothing recorded" not in app_gone["result"].lower(),
          "an unreadable Application log is not measured, and the result does "
          "not say nothing was recorded  <-- pinned defect")
    long_run = decide_events([("2026-09-%02d 00:00:00" % (n % 28 + 1), "e%d" % n)
                              for n in range(45)], [], 3, ["System"])
    check("5 more event(s) not listed" in _join(long_run["observed"]),
          "a long timeline is cut at forty with a count of the rest")
    check("System: capped at 200 events" in _join(long_run["observed"]),
          "and a log that hit the event cap says so")
    garbled = FakeEnv(events={"Application": ("<Events>", None),
                              "System": (event_xml(), None)})
    garbled_record = probe_events(garbled, {})
    check("Application: unreadable (the reply was not XML)"
          in _join(garbled_record["observed"]),
          "a reply that does not parse is reported as unreadable by name")
    flood = FakeEnv(events={"System": (event_xml(*[
        ("Microsoft-Windows-Kernel-Power", 41, "2026-09-01T00:00:00", [],
         1)] * EVENT_MAX), None)})
    check("System: capped" in _join(probe_events(flood, {})["observed"]),
          "two hundred events in one log is the cap, so older ones are said "
          "to be missing rather than absent")
    check(len([q for _log, q in event_queries()
               if "timediff(@SystemTime) <= 1209600000" in q])
          == len(event_queries()),
          "every query is bounded to fourteen days, in milliseconds")
    check("@Name='Application Hang'" in event_queries()[0][1],
          "and the Application query names the providers, not only the ids")

    # DL-13 and the SMB channel that only administrators may read.
    quiet_logs = {"Application": (event_xml(), None),
                  "System": (event_xml(), None)}
    non_admin = probe_events(FakeEnv(events=quiet_logs), {})
    check(SMB_EVENT_LOG not in _join(non_admin["observed"])
          and "Access is denied" not in _join(non_admin["observed"]),
          "a run that is not elevated does not list the admin-only SMB log "
          "as unreadable  <-- pinned defect")
    check(SMB_NEEDS_ADMIN in _join(non_admin["observed"])
          and non_admin["status"] == "Info"
          and non_admin.get("measured") is not False,
          "it says that SMB events need an elevated run, and the quiet "
          "Application and System logs still decide")
    blind_non_admin = probe_events(FakeEnv(), {})
    check(blind_non_admin.get("measured") is False
          and SMB_NEEDS_ADMIN in _join(blind_non_admin["observed"]),
          "a run that is not elevated and cannot read Application or System "
          "is still not measured  <-- pinned defect")
    elevated_gap = probe_events(FakeEnv(admin=True, events=quiet_logs), {})
    check(SMB_EVENT_LOG + ": unreadable" in _join(elevated_gap["observed"])
          and SMB_NEEDS_ADMIN not in _join(elevated_gap["observed"]),
          "an elevated run that cannot read the SMB log lists it as "
          "unreadable, whatever the reason")
    elevated_smb = probe_events(FakeEnv(admin=True, events=dict(
        quiet_logs, **{SMB_EVENT_LOG: (event_xml(
            ("Microsoft-Windows-SMBClient", 30999, "2026-09-02T14:29:55",
             [r"\\files\gis"], 3)), None)})), {})
    check("SMB client connectivity event 30999"
          in _join(elevated_smb["observed"]),
          "and an elevated run still reads the SMB log")
    clm_env = FakeEnv(ps={"language_mode": ("ConstrainedLanguage", None),
                          "smb": (None, "module could not be loaded"),
                          "nic": (None, "module could not be loaded"),
                          "defender": (None, "module could not be loaded")})
    full_env = FakeEnv(ps={"language_mode": ("FullLanguage", None),
                           "smb": (None, "module could not be loaded"),
                           "nic": (None, "module could not be loaded"),
                           "defender": (None, "module could not be loaded")})
    for probe in (probe_smb, probe_nic, probe_defender):
        blocked = probe(clm_env, {})
        plain = probe(full_env, {})
        check(blocked["status"] == "Info" and blocked["measured"] is False
              and "Constrained Language Mode" in _join(blocked["observed"])
              and "module could not be loaded" in _join(blocked["observed"]),
              "%s names Constrained Language Mode in its Info when "
              "PowerShell reports it  <-- pinned defect" % blocked["cid"])
        check(plain["status"] == "Info"
              and "Constrained" not in _join(plain["observed"]),
              "and %s does not name it under FullLanguage" % plain["cid"])
    check(run(clm_env, opts_with()).get("powershell_language_mode", "")
          == "ConstrainedLanguage"
          and run(FakeEnv(), opts_with()).get("powershell_language_mode",
                                              "") is None,
          "the JSON report carries the language mode, or null when unread")
    check(SMB_NEEDS_ADMIN in _join(decide_events(
        [], [], 2, [], [SMB_NEEDS_ADMIN])["observed"])
        and decide_events([], [("Application", "x"), ("System", "y")], 2, [],
                          [SMB_NEEDS_ADMIN]).get("measured") is False,
          "the note is a line of its own and is left out of the count of "
          "logs asked")

    # DL-13: GPU resets, low virtual memory, disk errors, .NET crashes.
    xpaths = " ".join([q for _log, q in event_queries()])
    check("EventID=4101" in xpaths and "EventID=2004" in xpaths
          and "EventID=1026" in xpaths and "@Name='Display'" in xpaths
          and "@Name='.NET Runtime'" in xpaths,
          "the queries ask for Display 4101, Resource-Exhaustion-Detector "
          "2004 and .NET Runtime 1026, each with its provider")
    check("EventID=129 and (Provider[@Name='storahci']" in xpaths
          and "Provider[@Name='iaStorAVC'])" in xpaths,
          "event 129 is asked for only with a storage provider name: "
          "Hyper-V writes a 129 that is not a storage event  "
          "<-- pinned defect")
    check("starts-with" not in xpaths,
          "and no query uses starts-with, which wevtutil rejects with "
          "'This operator is unsupported' and which made the whole System "
          "log read as unreadable on a real machine  <-- pinned defect")
    check("EventID=98 and (Level=1 or Level=2 or Level=3)" in xpaths,
          "Ntfs 98 is asked for at warning level or worse only")
    check(len([1 for log, _q in event_queries() if log == "System"]) > 1
          and len([1 for log, _q in event_queries()
                   if log == "Application"]) == 2,
          "each source has its own query, so one noisy provider cannot use "
          "up the cap of another")
    pro_exe = r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe"
    dotnet_blob = ("Application: %s\r\nFramework Version: v10.0.0\r\n"
                   "Description: The process was terminated due to an "
                   "unhandled exception." % pro_exe)
    check("crashed" in classify_event("Application", ev(
        ".NET Runtime", 1026, [dotnet_blob], level=2)) and ".NET" in
        classify_event("Application", ev(".NET Runtime", 1026, [dotnet_blob])),
        "a .NET Runtime 1026 whose first line names ArcGISPro.exe is a Pro "
        "crash")
    check(classify_event("Application", ev(
        ".NET Runtime", 1026, [dotnet_blob.replace("Application: ",
                                                   "Anwendung: ")])) is not
        None, "and the label in front of the program name may be translated")
    check(classify_event("Application", ev(
        ".NET Runtime", 1026, ["Application: RemotePlay.exe\r\nFramework "
                               "Version: v4.0"])) is None,
        "a .NET 1026 for another program is not counted")
    check(classify_event("Application", ev(
        ".NET Runtime", 1026, ["Application: RemotePlay.exe\r\nStack: "
                               "ArcGISPro.exe"])) is None,
        "and only the first line of the block is searched")
    check(classify_event("Application", ev(
        "Some-Other-Provider", 1026, [dotnet_blob])) is None
        and classify_event("Application", ev(
            ".NET Runtime", 1000, [dotnet_blob])) is None,
        "a 1026 from another provider, or another .NET event, is not counted")
    check(classify_event("System", ev("Display", 4101)) is not None
          and GPU_EVENT_PREFIX in classify_event("System",
                                                  ev("Display", 4101)),
          "a display driver reset is read from Display 4101")
    check(classify_event("System", ev("Foo", 4101)) is None
          and classify_event("Application", ev("Display", 4101)) is None,
          "and only from that provider in the System log")
    low_vm = ev(LOW_VM_PROVIDER, 2004, level=3)
    low_vm["named"] = {"Process_0_Name": r"C:\Windows\System32\chrome.exe",
                       "process_1_name": "ArcGISPro.exe", "Other": "x"}
    low_vm_row = classify_event("System", low_vm)
    check(LOW_VM_EVENT_PREFIX in low_vm_row
          and "ArcGISPro.exe was one of the processes" in low_vm_row,
          "a low virtual memory event names ArcGISPro.exe when it lists it, "
          "whatever the case of the field name")
    low_vm["named"] = {"Process_0_Name": r"C:\Windows\System32\chrome.exe"}
    check(LOW_VM_EVENT_PREFIX in classify_event("System", low_vm)
          and "ArcGISPro" not in classify_event("System", low_vm),
          "and still counts when Pro is not among the processes, naming none")
    check(classify_event("System", ev(LOW_VM_PROVIDER, 2004)) is not None
          and classify_event("System", ev("Foo", 2004)) is None
          and classify_event("System", ev(LOW_VM_PROVIDER, 2003)) is None,
          "event 2004 is matched on its provider and its id")
    for disk_id in (7, 51, 153):
        check(DISK_EVENT_PREFIX in (classify_event(
            "System", ev("disk", disk_id, level=2)) or ""),
            "disk event %d is a disk error" % disk_id)
    check(classify_event("System", ev("disk", 11)) is None
          and classify_event("System", ev("Foo", 51)) is None,
          "other disk ids, and another provider's 51, are not")
    check(DISK_EVENT_PREFIX in (classify_event("System", ev(
        "Ntfs", 55, level=2)) or "")
        and DISK_EVENT_PREFIX in (classify_event("System", ev(
            "Microsoft-Windows-Ntfs", 55, level=2)) or ""),
        "Ntfs 55 is a file system error under either provider name")
    for level, counted in ((1, True), (2, True), (3, True), (4, False),
                           (0, False)):
        check((classify_event("System", ev("Ntfs", 98, level=level))
               is not None) is counted
              and (classify_event("System", ev(
                  "Microsoft-Windows-Ntfs", 98, level=level))
                   is not None) is counted,
              "Ntfs 98 at level %d is %s: the usual one is level 4, which "
              "says the volume is healthy  <-- pinned defect"
              % (level, "counted" if counted else "left out"))
    check(classify_event("System", ev("Foo", 98, level=2)) is None
          and classify_event("System", ev("Foo", 55, level=2)) is None,
          "Ntfs ids from another provider are left out")
    for provider, counted in (("storahci", True), ("stornvme", True),
                              ("storport", True), ("iaStorAVC", True),
                              ("iaStorA", True),
                              ("Microsoft-Windows-Hyper-V-Hypervisor", False),
                              ("Foo", False), ("Storage", False)):
        check((classify_event("System", ev(provider, 129, level=3))
               is not None) is counted,
              "event 129 from %s is %s  <-- pinned defect"
              % (provider, "a storage timeout" if counted else "ignored"))
    check(classify_event("System", ev("stornvme", 130, level=3)) is None,
          "a different id from a storage provider is ignored")

    # The verdicts: one case per new row type.
    def only(what):
        return decide_events([("2026-09-02 10:00:00", what)], [], 3, [])

    gpu_record = only(classify_event("System", ev("Display", 4101)))
    check(gpu_record["status"] == "Warn" and gpu_record["dataloss"] is True
          and "1 display driver reset(s)" in gpu_record["result"]
          and "graphics driver" in gpu_record["fix"],
          "a GPU reset warns, with its count and its own advice")
    check("Pro crash" not in gpu_record["result"]
          and "ended without saving" not in gpu_record["impact"],
          "and does not claim a Pro crash it did not see  <-- pinned defect")
    vm_record = only(low_vm_row)
    check(vm_record["status"] == "Warn"
          and "1 low virtual memory event(s) (past, not current)"
          in vm_record["result"] and "page file" in vm_record["fix"],
          "a low virtual memory event warns, as a past event")
    disk_record = only(classify_event("System", ev("disk", 51, level=2)))
    check(disk_record["status"] == "Warn" and disk_record["dataloss"] is True
          and "1 disk or file system error event(s)" in disk_record["result"]
          and "Back up" in disk_record["fix"]
          and "disk 51" in _join(disk_record["observed"]),
          "a disk error warns in the data-loss block, naming the event but "
          "no device, because the device is in text Windows translates")
    for what in (classify_event("System", ev("Ntfs", 55, level=2)),
                 classify_event("System", ev("storport", 129, level=3))):
        check(only(what)["status"] == "Warn",
              "%s warns" % what.split("(")[1].rstrip(")"))
    dotnet_record = only(classify_event(
        "Application", ev(".NET Runtime", 1026, [dotnet_blob])))
    check(dotnet_record["status"] == "Warn"
          and "1 Pro crash, freeze or unexpected shutdown event(s)"
          in dotnet_record["result"],
          "a .NET crash of Pro counts on the Pro crash row")
    mixed = decide_events(
        [("2026-09-02 10:00:00", classify_event("System", ev("Display", 4101))),
         ("2026-09-02 11:00:00", low_vm_row),
         ("2026-09-02 12:00:00", low_vm_row),
         ("2026-09-02 13:00:00",
          "ArcGIS Pro hung and was ended (Application Hang 1002)"),
         ("2026-09-02 14:00:00",
          "SMB client connectivity event 30999, level 3, uninterpreted")],
        [], 3, [])
    check("2 low virtual memory event(s)" in mixed["result"]
          and "1 Pro crash" in mixed["result"]
          and "1 display driver reset(s)" in mixed["result"]
          and "SMB" not in mixed["result"]
          and "page file" in mixed["fix"] and "Compare the times"
          in mixed["fix"] and "graphics driver" in mixed["fix"],
          "mixed kinds are each counted, SMB rows are not, and each kind "
          "brings its own advice")
    check(decide_events([], [("System", "Access is denied.")], 3,
                        [])["status"] == "Info",
          "an unreadable System log still leaves DL-13 Info")

    # probe_events: separate queries, and the count PF-12 reads.
    def log_env(system=(), application=(), smb=()):
        return FakeEnv(events={
            "Application": (event_xml(*application), None),
            "System": (event_xml(*system), None),
            "Microsoft-Windows-SMBClient/Connectivity":
                (event_xml(*smb), None)})

    two = (LOW_VM_PROVIDER, 2004, "2026-09-02T10:00:00", [], 3)
    facts = {}
    probe_events(log_env(system=[two, two]), facts)
    check(facts.get("low_vm_events") == 2,
          "the count of event 2004 is stored for PF-12")
    facts = {}
    probe_events(log_env(), facts)
    check(facts.get("low_vm_events") == 0,
          "and it is zero when the log was read and holds none")
    facts = {}
    probe_events(FakeEnv(events={
        "Application": (event_xml(), None),
        "Microsoft-Windows-SMBClient/Connectivity": (event_xml(), None)}),
        facts)
    check("low_vm_events" not in facts,
          "but absent when the System log was not read, so PF-12 says not "
          "read and never zero  <-- pinned defect")
    noisy = log_env(system=[("disk", 7, "2026-09-02T10:00:00", [], 3)]
                    * EVENT_MAX
                    + [("Microsoft-Windows-Kernel-Power", 41,
                        "2026-08-30T10:00:00", ["0"], 1)])
    noisy_record = probe_events(noisy, {})
    check("1 Pro crash, freeze or unexpected shutdown event(s)"
          in noisy_record["result"]
          and "200 disk or file system error event(s)"
          in noisy_record["result"]
          and "System: capped" in _join(noisy_record["observed"]),
          "two hundred disk 7 events do not hide an older Kernel-Power 41, "
          "because each source has its own cap  <-- pinned defect")
    hyperv = log_env(system=[
        ("Microsoft-Windows-Hyper-V-Hypervisor", 129, "2026-09-02T10:00:00",
         [], 4),
        ("Foo", 129, "2026-09-02T10:01:00", [], 3),
        ("Ntfs", 98, "2026-09-02T10:02:00", [], 4)],
        application=[(".NET Runtime", 1026, "2026-09-02T10:03:00",
                      ["Application: RemotePlay.exe\r\nFramework Version: "
                       "v4.0"], 2)])
    hyperv_record = probe_events(hyperv, {})
    check(hyperv_record["status"] == "Info"
          and "Nothing recorded" in hyperv_record["result"],
          "a Hyper-V 129, a 129 from Foo, a level 4 Ntfs 98 and a .NET 1026 "
          "for RemotePlay.exe leave the timeline empty")
    garbled_system = probe_events(FakeEnv(events={
        "Application": (event_xml(), None),
        "System": (None, "Access is denied."),
        "Microsoft-Windows-SMBClient/Connectivity": (event_xml(), None)}), {})
    check("System: unreadable (Access is denied.)"
          in _join(garbled_system["observed"])
          and _join(garbled_system["observed"]).count("System: unreadable")
          == 1,
          "a System log that cannot be read is named once, not once per "
          "query")
    check(decide_smb(None, "denied", 1)["status"] == "Info",
          "unreadable SMB settings are Info")
    off = {"EnableMultiChannel": False}
    check(decide_smb(off, None, 1)["status"] == "Warn",
          "multichannel off with a project on a share warns")
    check(decide_smb(off, None, 0)["status"] == "Info",
          "the same setting with every project local decides nothing")
    check(decide_smb({"EnableMultiChannel": True}, None, 2)["status"] == "Info",
          "multichannel on is recorded, not graded")
    check("SessionTimeout = <absent>" in _join(decide_smb(off, None, 0)
                                                ["observed"]),
          "a setting the answer left out prints as absent")

    check(decide_share_latency([])["status"] == "Info",
          "no project on a share: nothing to time")
    check(decide_share_latency([("s", 399, 10, None)])["status"] == "Pass",
          "399 ms passes")
    check(decide_share_latency([("s", 400, 10, None)])["status"] == "Warn",
          "400 ms warns: the boundary is inclusive  <-- pinned defect")
    check(decide_share_latency([("s", 1499, 10, None)])["status"] == "Warn",
          "1499 ms still only warns")
    check(decide_share_latency([("s", 1500, 10, None)])["status"] == "Fail",
          "1500 ms fails")
    check(decide_share_latency([("s", None, 0, "gone")])["status"] == "Info",
          "a share that could not be listed is Info, not a latency verdict")
    mixed = decide_share_latency([("a", None, 0, "gone"),
                                  ("b", 20, 5, None)])
    check(mixed["status"] == "Info" and "unreadable  a" in
          _join(mixed["observed"]) and mixed["measured"] is False,
          "one folder timed fast and one unreadable is Info, never Pass, and "
          "names the unreadable one: the folder nobody could list is the "
          "likely culprit, and DL-04 refuses the same partial reading  "
          "<-- pinned defect")
    check(make_check(**mixed)["status"] == "Info",
          "and the record constructor accepts it")
    slow_mixed = decide_share_latency([("a", None, 0, "gone"),
                                       ("b", 450, 5, None)])
    check(slow_mixed["status"] == "Warn",
          "a slow folder beside an unreadable one still warns: that part was "
          "measured")

    sentinel = {"DisableRealtimeMonitoring": False,
                "ExclusionPath": ["N/A: Must be an administrator to view "
                                  "exclusions"],
                "ExclusionProcess": ["N/A: Must be an administrator to view "
                                     "exclusions"]}
    base = [r"C:\Program Files\ArcGIS\Pro",
            r"C:\Users\ed\AppData\Local\ESRI",
            r"C:\Users\ed\AppData\Roaming\ESRI"]
    exe = r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe"
    sysenv = defender_system_env(FakeEnv(envvars={
        "SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files"}))
    hidden = decide_defender(sentinel, None, base, exe, sysenv)
    check(hidden["status"] == "Info",
          "the text an unprivileged read gets in place of the lists is "
          "recognised as hidden, and decides nothing  <-- pinned defect")
    check("NOT EXCLUDED" not in _join(hidden["observed"]),
          "and it is never compared as a path, which reported every baseline "
          "folder missing on a machine that may exclude them all  "
          "<-- pinned defect")
    check(DEFENDER_SENTINEL.search("must be an ADMINISTRATOR to view"),
          "the sentinel is matched whatever its case")
    check(decide_defender(None, "cmdlet missing", base, exe,
                          sysenv)["status"] == "Info",
          "unreadable Defender preferences are Info")
    check(decide_defender({"DisableRealtimeMonitoring": True}, None, base, exe,
                          sysenv)["status"] == "Info",
          "real-time scanning off makes exclusions decide nothing")
    check(decide_defender({"HideExclusionsFromLocalAdmins": True,
                           "ExclusionPath": []}, None, base, exe,
                          sysenv)["status"] == "Info",
          "lists hidden by policy are not read as empty  <-- pinned defect")
    appdata = decide_defender({"ExclusionPath": [r"%APPDATA%\ESRI",
                                                 r"%LOCALAPPDATA%\ESRI",
                                                 r"%ProgramFiles%\ArcGIS\Pro"],
                               "ExclusionProcess": ["ArcGISPro.exe"]},
                              None, base, exe, sysenv)
    check(appdata["status"] == "Warn"
          and "NOT EXCLUDED  path     C:\\Users\\ed\\AppData\\Roaming\\ESRI"
          in _join(appdata["observed"]),
          "an exclusion written as %APPDATA% does not cover the editor's "
          "folder: Defender expands it as LocalSystem, under the system "
          "profile  <-- pinned defect")
    check("NOT EXCLUDED  path     C:\\Program Files\\ArcGIS\\Pro"
          not in _join(appdata["observed"]),
          "while %ProgramFiles% expands to the same folder for everyone and "
          "does cover the install")
    check(defender_expand(r"%NOPE%\x", sysenv) == r"%NOPE%\x",
          "an unknown variable stays as written, so it matches nothing")
    check(defender_expand(r"%appdata%\x", sysenv)
          == r"C:\Windows\System32\config\systemprofile\AppData\Roaming\x",
          "variable names are matched whatever their case, as Windows does")
    check(_pattern_covers(r"C:\Users\*\AppData\Local\ESRI",
                          r"C:\Users\ed\AppData\Local\ESRI\Cache"),
          "an asterisk stands for one folder, and everything below the match "
          "is covered")
    check(not _pattern_covers(r"C:\Users\*\ESRI",
                              r"C:\Users\ed\AppData\Local\ESRI"),
          "but it does not stand for three folders  <-- pinned defect")
    check(_pattern_covers(r"C:\Data\Pro?", r"C:\data\Pro3"),
          "a question mark is one character, and case does not matter")
    check(not _pattern_covers(r"C:\Data\Pro\Deep", r"C:\Data\Pro"),
          "an exclusion below a folder does not cover the folder above it")
    check(_pattern_covers(r"C:\A\b.c", r"C:\A\b.c\d") and
          not _pattern_covers(r"C:\A", r"C:\A\b.exe", same_depth=True),
          "a process exclusion names one file, so a folder path in the "
          "process list covers nothing")

    def procs_of(entries):
        return decide_defender({"ExclusionPath": base,
                                "ExclusionProcess": entries}, None, base, exe,
                               sysenv)["status"]

    def path_status(entries, procs=("ArcGISPro.exe",)):
        return decide_defender({"ExclusionPath": entries,
                                "ExclusionProcess": list(procs)}, None, base,
                               exe, sysenv)

    localized = path_status(["N/V: Sie muessen Administrator sein"])
    check(localized["status"] == "Info" and localized["measured"] is False
          and "NOT EXCLUDED" not in _join(localized["observed"]),
          "a localized non-admin text in the path list is unreadable, not a "
          "folder to compare  <-- pinned defect")
    check("N/V: Sie muessen" in _join(localized["observed"]),
          "and the observed text quotes what Defender really returned")
    check(path_status(["N/V: Sie muessen Administrator sein"] + base
                      )["status"] == "Info",
          "one entry that is not a path makes the whole list unreadable")
    for readable in (r"C:\Program Files\ArcGIS", r"%ProgramFiles%\ArcGIS",
                     r"\\fs01\gis", r"*\ESRI", r"?:\ESRI",
                     r"\\?\C:\ESRI", r"c:\esri",
                     base[0] + "\\", base[0] + r"\:{ScanTrigger:OnDemand}"):
        check(DEFENDER_PATH_SHAPE.match(readable)
              and path_status([readable])["status"] == "Warn",
              "an exclusion path of the shape %s is read as a path, not as "
              "the unreadable sentinel" % readable[:3])
    check(path_status([base[0] + "\\", base[1] + "\\", base[2] + "\\"]
                      )["status"] == "Pass",
          "paths with a trailing backslash cover the baseline and pass")
    check(path_status([], ["ArcGISPro.exe"])["status"] == "Warn"
          and path_status([], ["ArcGISPro.exe"]).get("measured") is not False,
          "an empty path list is never read as unreadable, only the hide "
          "policy says that")
    check(path_status(base, ["ArcGISPro.exe", "tool.exe"])["status"] == "Pass",
          "bare names in the process list never trip the path shape test")
    check(path_status(base, ["N/A: Must be an administrator"])["status"]
          == "Info",
          "the English sentinel in the process list still counts")
    hide_users = decide_defender(
        {"HideExclusionsFromLocalUsers": True, "ExclusionPath": base,
         "ExclusionProcess": ["ArcGISPro.exe"]}, None, base, exe, sysenv)
    check("HideExclusionsFromLocalUsers = True" in _join(
              hide_users["observed"]) and hide_users["status"] == "Pass",
          "the hide-from-users policy is shown and decides nothing")
    check("HideExclusionsFromLocalUsers" not in _join(
              path_status(base)["observed"]),
          "an older platform that does not report it adds no line")

    class ScriptProbe(Env):
        script = ""

        def _powershell_json(self, script):
            self.script = script
            return {}, None

    asked = ScriptProbe()
    asked.defender_preferences()
    check("HideExclusionsFromLocalUsers = $p.HideExclusionsFromLocalUsers"
          in asked.script,
          "the Defender read asks for the hide-from-users setting")
    wow = defender_system_env(FakeEnv(envvars={
        "SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files (x86)",
        "ProgramW6432": r"C:\Program Files",
        "CommonProgramFiles": r"C:\Program Files (x86)\Common Files",
        "CommonProgramW6432": r"C:\Program Files\Common Files"}))
    check(decide_defender({"ExclusionPath": [r"%ProgramFiles%\ArcGIS\Pro",
                                             base[1], base[2]],
                           "ExclusionProcess": ["ArcGISPro.exe"]},
                          None, base, exe, wow)["status"] == "Pass",
          "under a 32-bit Python %ProgramFiles% is the 64-bit folder, as "
          "Defender expands it  <-- pinned defect")
    check(wow["COMMONPROGRAMFILES"] == r"C:\Program Files\Common Files",
          "and so is the common files folder")
    x86_only = defender_system_env(FakeEnv(envvars={
        "SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files"}))
    check(x86_only["PROGRAMFILES"] == r"C:\Program Files"
          and "COMMONPROGRAMFILES" not in x86_only,
          "with no ProgramW6432, a 64-bit run, the variables are as read")
    check(defender_system_env(FakeEnv(envvars={
        "ProgramFiles": r"C:\Program Files (x86)", "ProgramW6432": ""}
        ))["PROGRAMFILES"] == r"C:\Program Files (x86)",
          "an empty ProgramW6432 does not replace ProgramFiles")

    check(procs_of(["arcgispro.EXE"]) == "Pass",
          "a process excluded by image name covers Pro wherever it runs")
    check(procs_of([exe]) == "Pass", "and by its full path")
    check(procs_of([r"C:\Program Files\ArcGIS\Pro\bin\*"]) == "Pass",
          "and by a wildcard over its folder")
    check(procs_of([r"C:\Program Files\ArcGIS\Pro"]) == "Warn",
          "but a folder named as a process is not a process exclusion")
    check(procs_of(["ArcGISPro.exe"] + [""]) == "Pass",
          "an empty entry in a list is ignored")
    contextual = decide_defender({"ExclusionPath": [
        base[0], base[1], base[2] + r"\:{ScanTrigger:OnDemand}"],
        "ExclusionProcess": ["ArcGISPro.exe"]}, None, base, exe, sysenv)
    check(contextual["status"] == "Warn",
          "a contextual exclusion limited to on-demand scans does not count "
          "for on-access scanning")

    # ------------------------------------------------ PF-17 mode, DL-14, PF-51
    print("-" * 70)
    print("Defender running mode, Controlled Folder Access, antivirus filters")

    ok_lists = {"ExclusionPath": base, "ExclusionProcess": ["ArcGISPro.exe"]}
    windef = DEFENDER_NORMAL["Products"][0]
    contoso = {"displayName": "Contoso AV", "productState": 0x041000,
               "pathToSignedProductExe": r"C:\Program Files\Contoso\av.exe"}

    def pf17(over=None, products=(), lists=ok_lists):
        prefs = dict(DEFENDER_NORMAL, **lists)
        prefs.update(over or {})
        return decide_defender(prefs, None, base, exe, sysenv,
                               describe_products(list(products),
                                                 lambda p: True))

    def seen(record):
        return _join(record["observed"]) + "\n" + record["result"]

    normal = pf17(products=[windef])
    check(normal["status"] == "Pass"
          and "Defender running mode: Normal" in seen(normal),
          "Defender in Normal mode with the baseline excluded passes, and "
          "says the mode it read")
    check(pf17({"ExclusionPath": [], "ExclusionProcess": []})["status"]
          == "Warn", "and in Normal mode missing exclusions still warn")
    passive = pf17({"AMRunningMode": "Passive"}, [windef, contoso])
    check(passive["status"] == "Info" and passive["measured"] is True
          and "Contoso AV" in passive["result"]
          and "cannot be read" in passive["result"],
          "Defender in passive mode is Info that names the product Security "
          "Center shows as on, and says Defender's exclusions cannot be read")
    gap_lists = {"ExclusionPath": [], "ExclusionProcess": []}
    check(pf17({"AMRunningMode": "Passive"}, [contoso],
               gap_lists)["status"] == "Info"
          and "NOT EXCLUDED" not in seen(
              pf17({"AMRunningMode": "Passive"}, [contoso], gap_lists)),
          "passive mode with no exclusions at all does not warn: another "
          "product is the scanner  <-- pinned defect")
    for text in ("SxS Passive Mode", "EDR Block Mode", "passive"):
        check(pf17({"AMRunningMode": text}, [contoso],
                   gap_lists)["status"] == "Info",
              "the mode %r is read as passive, whatever its case, and "
              "suppresses the exclusion warning" % text)
    check("names no product" in pf17({"AMRunningMode": "EDR Block Mode"},
                                     [])["result"]
          and "Windows Defender" in pf17({"AMRunningMode": "Passive"},
                                         [windef])["result"],
          "a passive Defender with no other product on says so, and falls "
          "back to the product Security Center lists")
    empty = pf17({"AMRunningMode": ""}, [windef], gap_lists)
    check(empty["status"] == "Info" and empty["measured"] is False,
          "an empty running mode is Info and unmeasured, never a Warn off a "
          "scanner nobody saw running  <-- pinned defect")
    check("DisableRealtimeMonitoring" not in seen(decide_defender(
        {"AMRunningMode": "Passive", "Errors": {}}, None, base, exe, sysenv,
        [])), "a preference that was not read is not printed as a value")
    missing = pf17({"AMRunningMode": None,
                    "Errors": {"status": "CommandNotFoundException"}}, [],
                   gap_lists)
    check(missing["status"] == "Info" and missing["measured"] is False
          and "not installed" in missing["result"],
          "a Defender with no cmdlet (Server with the feature removed) is "
          "Info: not installed")
    dead = pf17({"AMRunningMode": None, "Errors": {
        "status": "HRESULT 0x800106BA,Get-MpComputerStatus"}}, [contoso],
        gap_lists)
    check(dead["status"] == "Info" and dead["measured"] is True
          and "Contoso AV" in seen(dead) and "not running" in dead["result"]
          and "DisableRealtimeMonitoring = False" in seen(dead),
          "a client whose Defender service is off, beside another product, "
          "is Info that names it, and keeps the preferences it did read")
    check(pf17({"AMRunningMode": "Not running"}, [], gap_lists)["measured"]
          is False,
          "Not running with no other product on is unmeasured")
    boom = pf17({"AMRunningMode": None, "Errors": {"status": "Boom"}}, [],
                gap_lists)
    check(boom["status"] == "Info" and boom["measured"] is False,
          "a status read that failed for any other reason is not read as "
          "'not running'")
    odd = pf17({"AMRunningMode": "Hybrid"}, [windef])
    check(odd["status"] == "Pass" and "does not recognise" in seen(odd),
          "an unrecognised mode keeps the exclusion verdict and adds an "
          "Info note, and never falls back to Warn  <-- pinned defect")
    check("not applicable" in seen(pf17(
        {"Errors": {"products": "HRESULT 0x8004100e,Get-CimInstance"}}, [])),
          "a Security Center namespace that is absent (Windows Server) is "
          "not applicable")
    check("not available" in seen(pf17({"Errors": {"products": "Boom"}}, []))
          and "no product reported" in seen(pf17({}, [])),
          "any other failure of that list is named, and an empty list says "
          "so")
    both = pf17(products=[windef, contoso])
    check(both["status"] == "Pass" and "Contoso AV" in seen(both)
          and "Windows Defender" in seen(both),
          "a third-party product beside a working Defender keeps the "
          "verdict and is named with Defender")
    prefs_fault = decide_defender(
        dict(DEFENDER_NORMAL, Errors={"prefs": "Boom"}), None, base, exe,
        sysenv, [])
    check(prefs_fault["status"] == "Info" and prefs_fault["measured"] is False
          and "Boom" in seen(prefs_fault),
          "a preferences read that threw is unmeasured and keeps the status "
          "it did read")
    legacy = decide_defender(dict(ok_lists), None, base, exe, sysenv)
    check(legacy["status"] == "Pass"
          and "running mode" not in seen(legacy),
          "a read that never asked for the running mode claims none")
    check("DisableScanningNetworkFiles = False" in seen(normal),
          "DisableScanningNetworkFiles is shown as a fact and never graded")

    def state_of(value, path=""):
        return describe_products([{"displayName": "P", "productState": value,
                                   "pathToSignedProductExe": path}],
                                 lambda p: True)[0]

    check(state_of(397568)["state"] == "on"
          and state_of(397568)["current"] is True,
          "productState 397568 (0x061100) is on and current: the middle-byte "
          "rule reads it as off  <-- pinned defect")
    check(state_of(0x061110)["current"] is False,
          "0x061110 is on with signatures out of date")
    check(state_of(0x2000)["state"] == "snoozed"
          and state_of(0x3000)["state"] == "expired"
          and state_of(0)["state"] == "off"
          and state_of("x")["state"] == "unknown"
          and state_of(True)["state"] == "unknown"
          and state_of(0x4000)["state"] == "unknown",
          "snoozed, expired and off are told apart, and a state that is "
          "not a number or not one of them is not decoded")
    check("not on (snoozed)" in seen(pf17(
        {"AMRunningMode": "Passive"}, [dict(contoso, productState=0x2000)]))
          and "state not decoded" in seen(pf17(
              {"AMRunningMode": "Passive"},
              [dict(contoso, productState="x")]))
          and "signatures out of date" in seen(pf17(
              {"AMRunningMode": "Passive"},
              [dict(contoso, productState=0x061110)])),
          "the report says snoozed, an undecoded state and old signatures "
          "in words, and does not call a snoozed product off")
    check(len(describe_products(contoso, lambda p: True)) == 1
          and describe_products(None, lambda p: True) == []
          and describe_products(["x"], lambda p: True) == []
          and state_of(1)["name"] == "P"
          and describe_products([{}], lambda p: True)[0]["name"]
          == "unnamed product",
          "a single product arrives as a bare object and is listed, and "
          "nothing, a non-object or a nameless entry does not crash")
    uri = describe_products([windef], lambda p: False)[0]
    check(uri["stale"] is False and uri["defender"] is True,
          "a windowsdefender:// path is a URI, never stale  <-- pinned defect")
    asked = []
    stale = describe_products(
        [dict(contoso, pathToSignedProductExe='"C:\\Gone\\av.exe"')],
        lambda p: asked.append(p) or False)[0]
    check(stale["stale"] is True and asked == [r"C:\Gone\av.exe"],
          "a product whose file path does not exist is stale, and the path is "
          "unquoted before it is asked")
    check(state_of(0x041000, "")["stale"] is False,
          "a product with no file path is never stale")
    stale_env = fake_healthy()
    stale_env._ps["defender"] = (dict(DEFENDER_NORMAL, Products=[dict(
        contoso, pathToSignedProductExe=r"%ProgramFiles%\Contoso\av.exe")]),
        None)
    check("program file is missing" in seen(probe_defender(stale_env, {})),
          "the probe expands variables as the user and marks a missing file "
          "stale")
    stale_env._tree[_norm(r"C:\Program Files\Contoso")] = (
        r"C:\Program Files\Contoso", [("av.exe", 10, 1, 0, False)])
    check("program file is missing" not in seen(probe_defender(stale_env, {})),
          "and a file that exists is not")
    stale_env._tree[_norm(r"C:\Program Files\Contoso\av.exe")] = (
        r"C:\Program Files\Contoso\av.exe", [])
    del stale_env._tree[_norm(r"C:\Program Files\Contoso")]
    check("program file is missing" not in seen(probe_defender(stale_env, {})),
          "a folder that exists at that path is not stale either")

    class CountingEnv(FakeEnv):
        reads = 0

        def defender_preferences(self):
            CountingEnv.reads += 1
            return FakeEnv.defender_preferences(self)

    counted = fake_healthy()
    counted.__class__ = CountingEnv
    run(counted, opts_with())
    check(CountingEnv.reads == 1,
          "one run reads Defender once, and PF-17 and DL-14 share it")
    shape, _why = Env().defender_preferences()
    check(shape is None or ("Errors" in shape and "AMRunningMode" in shape
                            and "Products" in shape),
          "the Defender read always carries its status, product and error "
          "fields, even when one part of it failed")

    # ------------------------------------------------ DL-14
    pro = r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe"
    docs_proj = r"C:\Users\editor\Documents\ArcGIS\Projects\Roads.aprx"
    defender_provider = "Microsoft-Windows-Windows Defender"

    def cfa_event(eid, process, path=docs_proj, positional=False,
                  user=r"EXAMPLE\jdoe"):
        if positional:
            data = ["Microsoft Defender Antivirus", "4.18",
                    "2026-09-02T14:20:11", user, "x", "y", path, process]
        else:
            data = [("Product Name", "Microsoft Defender Antivirus"),
                    ("User", user), ("Path", path),
                    ("Process Name", process)]
        return (defender_provider, eid, "2026-09-02T14:20:11", data, 3)

    def cfa_case(over=None, events=(), log_error=None):
        machine = fake_healthy()
        machine._ps["defender"] = (dict(DEFENDER_NORMAL, **(over or {})), None)
        machine._events = {CFA_LOG: (event_xml(*events), log_error)}
        record = probe_cfa(machine, {"recent": [(docs_proj, "t", "LOCAL")]})
        return dict(record, observed=_join(record["observed"]))

    block = {"EnableControlledFolderAccess": 1}
    check(cfa_case()["status"] == "Pass",
          "Controlled Folder Access off (mode 0) is a Pass")
    for text in ("Passive", "SxS Passive Mode"):
        idle = cfa_case(dict(block, AMRunningMode=text))
        check(idle["status"] == "Pass"
              and "not active" in idle["result"],
              "mode 1 with Defender %r is a Pass that says it is not active"
              % text)
    for over, word in (({"AMRunningMode": None, "Errors": {
            "status": "HRESULT 0x800106ba,x"}}, "not running"),
                       ({"AMRunningMode": None, "Errors": {
                           "status": "CommandNotFoundException"}},
                        "not installed"),
                       ({"RealTimeProtectionEnabled": False},
                        "Real-time protection is off"),
                       ({"RealTimeProtectionEnabled": None,
                         "DisableRealtimeMonitoring": True},
                        "Real-time protection is off")):
        idle = cfa_case(dict(block, **over))
        check(idle["status"] == "Pass" and word in idle["result"],
              "mode 1 with %s is a Pass: it enforces nothing" % word)
    hit = cfa_case(block, [cfa_event(1123, pro)])
    check(hit["status"] == "Fail" and hit["dataloss"] is True
          and "Roads.aprx" in hit["observed"] and "1 time" in hit["result"],
          "mode 1 and a 1123 for ArcGISPro.exe is a Fail that names the "
          "file it could not write  <-- pinned defect")
    check(cfa_case(block, [cfa_event(1123, r"C:\Windows\notepad.exe")])[
              "status"] != "Fail",
          "a block of an unrelated program is not Pro's data loss  "
          "<-- pinned defect")
    conda = r"C:\Users\editor\AppData\Local\ESRI\conda\envs\x\python.exe"
    check(cfa_case(block, [cfa_event(1123, conda)])["status"] == "Fail"
          and cfa_case(block, [cfa_event(1123,
                                         r"C:\Program Files\ArcGIS\Pro\bin"
                                         r"\Python\envs\arcgispro-py3"
                                         r"\python.exe")])["status"]
          == "Fail",
          "a python.exe under a conda folder or the Pro install folder "
          "counts as Pro")
    disk_only = cfa_case(block, [cfa_event(1127, pro)])
    check(disk_only["status"] == "Warn" and "might" in disk_only["result"]
          and "Blocks of Pro" not in disk_only["observed"],
          "event 1127, a disk-sector write, is not a block of a project save")
    sectors = cfa_case(dict(block, EnableControlledFolderAccess=3))
    check(sectors["status"] == "Pass" and "disk sectors only" in
          sectors["result"],
          "mode 3 can only touch boot sectors: Pass, disk sectors only  "
          "<-- pinned defect")
    check(cfa_case(dict(block, EnableControlledFolderAccess=4))["status"]
          == "Pass" and "disk sector" in cfa_case(
              dict(block, EnableControlledFolderAccess=4))["result"],
          "and so can mode 4, which records them")
    might = cfa_case(block)
    check(might["status"] == "Warn" and "might" in might["result"]
          and might["dataloss"] is True
          and "hidden" in might["observed"],
          "mode 1, no event, a project under Documents and a hidden allowed "
          "list is a Warn worded as might, and never says Pro is not allowed")
    allowed = {"ControlledFolderAccessAllowedApplications": [
        r"%ProgramFiles%\ArcGIS\Pro\bin\ArcGISPro.exe"]}
    check(cfa_case(dict(block, **allowed))["status"] == "Pass",
          "ArcGISPro.exe on the allowed list, with no block, is a Pass")
    check(cfa_case(dict(block, ControlledFolderAccessAllowedApplications=[
        "arcgispro.EXE"]))["status"] == "Pass",
          "and so is a bare program name, whatever its case")
    elsewhere = cfa_case(dict(block, ControlledFolderAccessAllowedApplications=[
        r"C:\Other\app.exe"]))
    check(elsewhere["status"] == "Warn"
          and "is not listed" in elsewhere["observed"],
          "a visible allowed list that does not name Pro warns, and says it "
          "is not listed")
    check(cfa_case(dict(block, ControlledFolderAccessAllowedApplications=[
        "N/A: Must be an administrator to view exclusions"]))["status"]
          == "Warn",
          "the hidden-list sentinel is never read as a program path")
    restart = cfa_case(dict(block, **allowed), [cfa_event(1123, pro)])
    check(restart["status"] == "Warn" and "Restart Pro" in restart["result"],
          "a block of Pro that is on the allowed list now is a Warn: restart "
          "Pro  <-- pinned defect")
    stale_block = cfa_case(dict(block, EnableControlledFolderAccess=0),
                           [cfa_event(1123, pro)])
    check(stale_block["status"] == "Pass"
          and "Earlier blocks of Pro" in stale_block["observed"]
          and "Roads.aprx" in stale_block["observed"],
          "mode 0 with an old block is a Pass that still lists the past "
          "blocks  <-- pinned defect")
    audit = cfa_case(dict(block, EnableControlledFolderAccess=2),
                     [cfa_event(1124, pro)])
    check(audit["status"] == "Info" and "would be blocked" in audit["result"]
          and audit["dataloss"] is True,
          "mode 2 with a 1124 for Pro is Info: blocked if enforced")
    check(cfa_case(dict(block, EnableControlledFolderAccess=2))["status"]
          == "Pass"
          and "Earlier blocks" in cfa_case(
              dict(block, EnableControlledFolderAccess=2),
              [cfa_event(1123, pro)])["observed"],
          "mode 2 with nothing audited passes, and still lists earlier "
          "blocks")
    unread_log = cfa_case(block, log_error="Access is denied.")
    check(unread_log["status"] == "Info" and unread_log["measured"] is False,
          "mode 1 with an unreadable log is Info and unmeasured")
    check("was not read" in cfa_case(log_error="Access is denied.")[
              "observed"],
          "mode 0 with an unreadable log still passes and says the history "
          "was not read")
    check(cfa_case(block, [cfa_event(1123, pro)], log_error=None)["status"]
          == "Fail",
          "a log that answers is read")
    for over in ({"AMRunningMode": ""}, {"AMRunningMode": "Hybrid"},
                 {"AMRunningMode": None, "Errors": {"status": "Boom"}}):
        check(cfa_case(dict(block, **over))["measured"] is False,
              "Controlled Folder Access with a running mode of %r is "
              "unmeasured" % (over["AMRunningMode"],))
    for value in (None, "x", 7, True):
        check(cfa_case({"EnableControlledFolderAccess": value})["measured"]
              is False,
              "an unreadable or unknown mode %r is unmeasured" % (value,))
    check(cfa_case({"Errors": {"prefs": "Boom"}})["measured"] is False
          and decide_cfa(None, "boom", {"error": None, "rows": []}, [], [],
                         pro, lambda t: t, "")["measured"] is False,
          "a preferences read that failed is unmeasured")
    guess = cfa_case(block, [cfa_event(1123, pro, positional=True)])
    check(guess["status"] == "Warn" and "UNCONFIRMED layout" in guess["result"]
          and "UNCONFIRMED layout" in guess["observed"],
          "a block read by position only is a Warn marked UNCONFIRMED layout "
          "and never a Fail")
    check(cfa_case(block, [cfa_event(1123, pro, positional=True),
                           cfa_event(1123, pro)])["status"] == "Fail",
          "one named block beside a positional one is still a Fail")
    secret = cfa_case(block, [cfa_event(1123, pro, path=
                                        r"C:\Users\jdoe\Documents\a.aprx",
                                        user=r"EXAMPLE\jdoe")])
    check("jdoe" not in json.dumps(secret) and "<user>" in secret["observed"],
          "the User field is never printed, and another profile's name is "
          "taken out of a path  <-- pinned defect")
    sick_doc = run(fake_sick(), opts_with(sde_server="gisdb"))
    check("jdoe" not in json.dumps(sick_doc)
          and "jdoe" not in "\n".join(render(sick_doc, verbose=True))
          and "jdoe" not in render_html(sick_doc)
          and r"C:\Users\editor\Documents" not in _join(
              by_id(sick_doc["checks"], "DL-14")["observed"])
          and "DL-14" in sick_doc["act_first"],
          "no report format carries the User value, the profile name is "
          "scrubbed from the paths, and the Fail reaches the act-first list")
    no_events = cfa_log(None, "x", [])
    check(no_events["error"] == "x" and cfa_log(
        "not xml", None, [])["error"] == "the reply was not XML",
          "a log that is not XML is an unread log")
    parsed_log = cfa_log(event_xml(
        cfa_event(1123, pro), cfa_event(1124, r"C:\Windows\notepad.exe"),
        (defender_provider, 1123, "2026-09-02T14:20:11", ["only"], 3),
        (defender_provider, 1127, "2026-09-02T14:20:11", [], 3)),
        None, [r"C:\Program Files\ArcGIS\Pro"])
    check(parsed_log["total"] == 3 and len(parsed_log["rows"]) == 1
          and parsed_log["other"] == 1 and parsed_log["unparsed"] == 1,
          "each event is Pro's, another program's or unparsed, and 1127 is "
          "not asked about")
    check(cfa_log("<Events><Event xmlns='http://schemas.microsoft.com/win/"
                  "2004/08/events/event'><EventData/></Event><Event "
                  "xmlns='http://schemas.microsoft.com/win/2004/08/events/"
                  "event'><System><EventID>x</EventID></System></Event>"
                  "</Events>", None, [])["total"] == 0,
          "an event with no System block or a non-numeric id is skipped")

    def cfa_direct(over=None, rows=(), candidates=(), defaults=(), **log_kw):
        log = {"error": None, "rows": list(rows), "other": 0, "unparsed": 0,
               "total": len(rows)}
        log.update(log_kw)
        prefs = dict(DEFENDER_NORMAL, EnableControlledFolderAccess=1)
        prefs.update(over or {})
        return decide_cfa(prefs, None, log, list(defaults), list(candidates),
                          pro, lambda t: t, "")

    check(cfa_direct(candidates=[])["measured"] is False,
          "with no project folder known there is nothing to compare, and "
          "the check says so")
    check(cfa_direct(candidates=[r"D:\GIS\Roads"],
                     defaults=[r"C:\Users\x\Documents"])["status"] == "Pass",
          "a project outside every protected folder is a Pass")
    listed = {"ControlledFolderAccessProtectedFolders": [r"D:\GIS"]}
    check(cfa_direct(listed, candidates=[r"D:\GIS\Roads"])["status"] == "Warn",
          "a folder the user added protects its subfolders too")
    check(cfa_direct(dict(listed, ControlledFolderAccessProtectedFolders=[
        "N/A: Must be an administrator to view exclusions", None]),
        candidates=[r"D:\GIS\Roads"])["status"] == "Pass",
          "a hidden protected list adds no folder")
    check("UNCONFIRMED" not in _join(cfa_direct(
        candidates=[r"D:\GIS"], unparsed=2, total=EVENT_MAX)["observed"])
          and "carried no process name" in _join(cfa_direct(
              candidates=[r"D:\GIS"], unparsed=2)["observed"])
          and "the cap" in _join(cfa_direct(
              candidates=[r"D:\GIS"], total=EVENT_MAX)["observed"]),
          "events without a process name and a log at its cap are both "
          "reported")
    check(cfa_mode("1") == 1 and cfa_mode(" 3 ") == 3
          and cfa_mode(True) is None and cfa_mode("x") is None
          and cfa_mode(None) is None,
          "the mode is read from a number or a digit string only")
    check(scrub_profile(r"C:\Users\editor\Documents\a.aprx",
                        r"C:\Users\editor") == r"%USERPROFILE%\Documents\a.aprx"
          and scrub_profile(r"C:\Users\someone\x") == r"C:\Users\<user>\x"
          and scrub_profile(r"D:\data\a", r"C:\Users\editor") == r"D:\data\a"
          and scrub_profile(r"C:\Users\editor", r"C:\Users\editor")
          == "%USERPROFILE%" and scrub_profile(None) == "",
          "a profile path loses the account name, and another path is left "
          "alone")
    check(cfa_default_folders("", None, r"C:\Users\Public")[0]
          == r"C:\Users\Public\Documents"
          and cfa_default_folders(r"C:\Users\e", None, r"C:\Users\Public")[0]
          == r"C:\Users\e\Documents"
          and cfa_default_folders(r"C:\Users\e", r"D:\Docs",
                                  r"C:\Users\Public")[0] == r"D:\Docs"
          and len(cfa_default_folders(r"C:\Users\e", r"D:\Docs",
                                      r"C:\Users\Public")) == 9,
          "the protected defaults follow a redirected Documents folder and "
          "add Public")

    # ------------------------------------------------ PF-51
    def filters(services):
        """services: {name: (Start, [Altitude value per instance])}."""
        reg, subkeys = {}, {SERVICES_KEY: sorted(services)}
        for name, (start, altitudes) in services.items():
            base_key = SERVICES_KEY + "\\" + name
            reg[base_key] = {"Start": start, "Group": "FSFilter Anti-Virus"}
            subkeys[base_key + r"\Instances"] = [
                "i%d" % n for n in range(len(altitudes))]
            for n, value in enumerate(altitudes):
                reg[base_key + r"\Instances\i%d" % n] = {"Altitude": value}
        return FakeEnv(reg=reg, subkeys=subkeys)

    def names(record):
        return _join(record["observed"])

    only = probe_minifilters(filters({"WdFilter": (0, ["328010"])}), {})
    check(only["status"] == "Pass" and "WdFilter" in names(only),
          "WdFilter alone is a Pass")
    pair = probe_minifilters(filters({"WdFilter": (0, ["328010"]),
                                      "CsAgent": (1, ["321410"])}), {})
    check(pair["status"] == "Info" and "CsAgent" in pair["result"]
          and "WdFilter" in pair["result"]
          and "registered in the antivirus altitude range" in pair["result"]
          and "UNCONFIRMED" in pair["impact"] and pair.get("measured", True),
          "WdFilter plus CsAgent is Info that names both as registered, "
          "never as scanning, and calls any slowdown UNCONFIRMED")
    quiet = probe_minifilters(filters({
        "WdFilter": (0, ["328010"]), "Backup": (0, ["409800"]),
        "Odd": (0, ["abc"]), "Gone": (4, ["321410"]),
        "Ucpd": (0, ["385250.5"])}), {})
    check(quiet["status"] == "Pass" and "Backup" not in names(quiet)
          and "Odd" not in names(quiet) and "Gone" not in names(quiet)
          and "Ucpd" not in names(quiet),
          "an altitude outside the range, one that is not a number, a "
          "service with Start 4 and 385250.5 are all ignored  "
          "<-- pinned defect")
    check(altitude_in_range("328010.5") == "328010.5"
          and altitude_in_range("320000") == "320000"
          and altitude_in_range("329999.5") == "329999.5"
          and altitude_in_range("330000") is None
          and altitude_in_range("319999.9") is None
          and altitude_in_range("385250.5") is None,
          "the range is 320000 up to 330000, and a fractional altitude is "
          "read as a decimal, not cut to an integer")
    check(altitude_in_range(328010) is None
          and altitude_in_range(b"328010") is None
          and altitude_in_range(None) is None
          and altitude_in_range("  ") is None
          and altitude_in_range("NaN") is None
          and altitude_in_range("-Infinity") is None,
          "a DWORD, bytes, nothing, blank text, NaN and infinity are "
          "ignored and do not crash  <-- pinned defect")
    two_instances = probe_minifilters(filters({
        "WdFilter": (0, ["328010", "328011"])}), {})
    check(two_instances["status"] == "Pass"
          and names(two_instances).count("WdFilter") == 1,
          "one service with two instances counts once")
    check(probe_minifilters(filters({"WdFilter": (0, ["328010"]),
                                     "Disabled": ("4", ["321410"])}),
                            {})["status"] == "Pass",
          "a Start value read as text is compared as text")
    nothing = probe_minifilters(FakeEnv(), {})
    check(nothing["status"] == "Info" and nothing["measured"] is False,
          "no Services subkeys is unmeasured, never a Pass")
    none_in_range = probe_minifilters(filters({"Tcpip": (0, ["40000"])}), {})
    check(none_in_range["status"] == "Pass"
          and "No filter driver" in none_in_range["result"],
          "services read and none in the range is a Pass")
    check(not [r for r in (only, pair, nothing) if r.get("dataloss")]
          and all([r["category"] == "Security" for r in (only, pair)]),
          "PF-51 is a performance finding in the Security group")

    check(decide_aprx("running", [])["status"] == "Info",
          "Pro running: the project file is not opened")
    check("not determined" in decide_aprx("unknown", [])["observed"],
          "and when nobody knows whether Pro runs, it is not opened either  "
          "<-- pinned defect")
    check(decide_aprx("closed", [])["status"] == "Info",
          "no recent project: nothing to read")
    share_home = scan_aprx(r"\\files\gis\Roads\Roads.aprx",
                           aprx_texts(".", ".", 0), [])
    check(share_home["home"][2] == "NETWORK",
          "a home folder stored as '.' is resolved against the project "
          "folder before it is classified, so a project on a share has its "
          "home on the share, not on no drive at all  <-- pinned defect")
    check(share_home["home"][1] == r"\\files\gis\Roads",
          "and the resolved folder is the one the project sits in")
    check(share_home["parsed"] == 2,
          "an entry that is not JSON is skipped, and the two that are count")
    absolute = scan_aprx(r"C:\P\a.aprx", aprx_texts(r"D:\Work", r"D:\Work\w.gdb",
                                                    0), [])
    check(absolute["home"][1] == r"D:\Work",
          "an absolute home folder is kept as written")
    timed = scan_aprx(r"C:\P\a.aprx", aprx_texts(".", "a.gdb", 30), [])
    check(len(timed["refresh"]) == 1 and "Hydrants" in timed["refresh"][0],
          "a layer with a thirty-second refresh is found, and the layer at "
          "zero is not")
    check(scan_aprx(r"C:\P\a.aprx", [("x.json", json.dumps(
        [{"refreshRate": True}, {"refreshRate": -1}]))], [])["refresh"] == [],
        "a flag or a negative number is not a refresh interval")
    check(scan_aprx(r"C:\P\a.aprx", [("x.json", "[]")], [])["home"] is None,
          "a document that is not an object carries no home folder")

    def project(**kw):
        base_row = {"path": r"C:\P\a.aprx", "home": (".", r"C:\P", "LOCAL"),
                    "gdb": ("a.gdb", r"C:\P\a.gdb", "LOCAL"), "refresh": [],
                    "parsed": 2, "truncated": False}
        base_row.update(kw)
        return base_row

    check(decide_aprx("closed", [project()])["status"] == "Pass",
          "a project read in full, local, with no refresh timer passes")
    check(decide_aprx("closed", [project(refresh=["m: L refreshRate = 30"])])
          ["status"] == "Warn", "a refresh timer warns")
    check(decide_aprx("closed", [project(gdb=("g", r"\\s\g", "NETWORK"))])
          ["status"] == "Warn", "a default geodatabase on a share warns")
    check("on this computer" not in decide_aprx(
        "closed", [project(gdb=("g", "D:/OneDrive/g.gdb", "ONEDRIVE"))])
          ["result"],
          "a default geodatabase in OneDrive is named as such, not as absent "
          "from this computer  <-- pinned defect")
    capped_aprx = decide_aprx("closed", [project(truncated=True)])
    check(capped_aprx["status"] == "Info",
          "a project only partly read is Info, never Pass: the timer could be "
          "in the part the cap left out  <-- pinned defect")
    check("Not read in full" in capped_aprx["detail"],
          "and the detail names it")
    check(decide_aprx("closed", [project(parsed=0)])["status"] == "Info",
          "a project file with no JSON inside, which is the older layout, is "
          "unreadable rather than clean")
    check("<absent>" in _join(decide_aprx("closed",
                                        [project(home=None)])["observed"]),
          "a project with no home folder recorded prints it as absent")
    check(decide_aprx("closed", [{"path": "x", "error": "locked"}])["status"]
          == "Info", "a project that could not be opened is Info")

    # -------------------------------------------- recent projects, all sources
    print("-" * 70)
    print("recent projects: Pro's list, the Windows shortcuts, and nothing "
          "opened that is online-only")
    single = decide_storage([(r"C:\GIS\a.aprx", "2026-01-01 00:00", "LOCAL")],
                            {"scanned": [r"C:\Docs\ArcGIS\Projects"],
                             "listed": 0, "sources": [SOURCE_FOLDER],
                             "online_only": []})
    check(single["status"] == "Info" and single["measured"] is False,
          "a folder scan that found only local projects is Info and not "
          "measured, because nothing listed where the editor works  "
          "<-- pinned defect")
    check(r"C:\Docs\ArcGIS\Projects" in single["result"]
          and "every recent project" not in single["result"].lower(),
          "and the result names the folder that was scanned and does not "
          "claim every recent project  <-- pinned defect")
    listed = decide_storage([(r"C:\GIS\a.aprx", "2026-01-01 00:00", "LOCAL")],
                            {"scanned": [r"C:\Docs\ArcGIS\Projects"],
                             "listed": 1, "sources": [SOURCE_PRO],
                             "online_only": []})
    check(listed["status"] == "Pass"
          and r"C:\Docs\ArcGIS\Projects" in listed["result"]
          and SOURCE_PRO in _join(listed["observed"]),
          "a project from Pro's own list that is local passes, and the "
          "result and the report name what was scanned and what was read")
    walked = decide_storage(
        [(r"C:\U\OneDrive\Documents\ArcGIS\Projects\a.aprx", "t", "ONEDRIVE")],
        {"scanned": [r"C:\U\OneDrive\Documents\ArcGIS\Projects"], "listed": 0,
         "sources": [SOURCE_FOLDER], "online_only": []})
    check(walked["status"] == "Fail"
          and "project(s) found under C:" in walked["result"],
          "a synced project found by the folder scan still fails, and says "
          "it was found by the scan and not by a recent list")
    marked = decide_storage(
        [(r"C:\U\OneDrive\a.aprx", "t", "ONEDRIVE")],
        {"scanned": [], "listed": 1, "sources": [SOURCE_PRO],
         "online_only": [r"c:\u\onedrive\A.APRX"]})
    check("[online-only, not opened]" in _join(marked["observed"]),
          "an online-only project is marked as not opened, matched without "
          "regard to case")

    check(parse_recent_projects("") == [] and parse_recent_projects(None) == []
          and parse_recent_projects("<not xml") == [],
          "a missing or malformed user.config has no recent list and does not "
          "raise")
    check(parse_recent_projects(USER_CONFIG_XML % ("False", "10", "OFF",
                                                   "False")) == [],
          "a user.config without the RecentProjects setting has none")
    check(parse_recent_projects(with_recent(
        USER_CONFIG_XML % ("False", "10", "OFF", "False"),
        r"C:\A\one.aprx", r"https://portal/item", r"D:\B\Two.APRX",
        "")) == [r"C:\A\one.aprx", r"D:\B\Two.APRX"],
        "Pro's recent list is read in order, the bar suffix is dropped and "
        "an entry that is not an .aprx path is skipped")
    check(parse_recent_projects(
        '<c xmlns:n="u"><setting name="RecentProjects"><value>'
        '<A xmlns="urn:x"><string xmlns="urn:x">C:\\x\\y.aprx|1</string></A>'
        '</value></setting></c>') == ["C:\\x\\y.aprx"],
        "an element in a default namespace is still read")

    folder = r"C:\Users\ed\AppData\Roaming\Microsoft\Windows\Recent"
    local_ok = r"D:\GIS Work\Roads.aprx"
    check(parse_lnk_target(make_lnk(local=local_ok)) == local_ok,
          "a shortcut with a Unicode local base path gives its target")
    check(parse_lnk_target(make_lnk(local=local_ok, wide=False)) == local_ok,
          "and so does one that carries only the ANSI copy")
    greek = "D:\\GIS\\\u03a9mega.aprx"
    check(parse_lnk_target(make_lnk(local=greek)) == greek
          and parse_lnk_target(make_lnk(local=greek, wide=False)) != greek,
          "the Unicode copy is preferred, because the ANSI copy turns a name "
          "outside the code page into a question mark  <-- pinned defect")
    check(parse_lnk_target(make_lnk(local=r"D:\GIS", suffix="Roads.aprx"))
          == r"D:\GIS\Roads.aprx",
          "a local base path and a path suffix are joined")
    check(parse_lnk_target(make_lnk(net=r"\\srv\gis", suffix=r"x\a.aprx"))
          == r"\\srv\gis\x\a.aprx"
          and parse_lnk_target(make_lnk(net=r"\\srv\gis", suffix=r"x\a.aprx",
                                        wide=False)) == r"\\srv\gis\x\a.aprx",
          "a network shortcut gives the share and the path below it, with "
          "and without the Unicode copies")
    check(parse_lnk_target(make_lnk(relative=r"..\..\..\GIS\a.aprx"), folder)
          == r"C:\Users\ed\AppData\Roaming\GIS\a.aprx"
          and parse_lnk_target(make_lnk(relative=r"..\a.aprx")) is None,
          "a shortcut with no LinkInfo falls back to its relative path "
          "against the shortcut's folder, and a path that cannot be made "
          "absolute is None")
    check(parse_lnk_target(make_lnk()) is None
          and parse_lnk_target(b"") is None and parse_lnk_target(None) is None
          and parse_lnk_target(b"MZ" * 80) is None,
          "a shortcut with no target, an empty file and a foreign file are "
          "None")
    check(parse_lnk_target(make_lnk(local=local_ok, suffix=None)) == local_ok,
          "a local shortcut with no path suffix gives the base path alone")
    check(parse_lnk_target(make_lnk(local=local_ok, name="Roads",
                                    relative=r"..\other.aprx")) == local_ok,
          "the LinkInfo path wins over the relative path, and a description "
          "string before it is skipped")
    check(parse_lnk_target(make_lnk(name="Roads", relative=r"..\x.aprx"),
                           r"C:\a\b") == r"C:\a\x.aprx",
          "and with no LinkInfo the relative path is read past that "
          "description")
    good_lnk = make_lnk(local=local_ok)
    damaged_lnks = []
    for sample_lnk in (good_lnk, make_lnk(net=r"\\s\g", suffix="a.aprx"),
                       make_lnk(local=local_ok, wide=False, name="n",
                                relative=r"..\r.aprx"),
                       make_lnk(name="n", relative=r"..\r.aprx")):
        damaged_lnks.extend([sample_lnk[:cut]
                             for cut in range(len(sample_lnk))])
        damaged_lnks.extend([sample_lnk[:at] + bad_byte + sample_lnk[at + 1:]
                             for at in range(len(sample_lnk))
                             for bad_byte in (b"\xff", b"\x00")])
    escaped = len([1 for blob in damaged_lnks
                   if isinstance(attempt(parse_lnk_target, blob), Exception)])
    check(escaped == 0,
          "a shortcut cut at every length, or damaged at every byte, is "
          "never an exception  <-- pinned defect")
    far = bytearray(make_lnk(local=local_ok, wide=False))
    struct.pack_into("<I", far, 76 + 4 + 16, 0xFFFF)
    check(attempt(parse_lnk_target, bytes(far)) is None,
          "a LinkInfo string offset that points outside the block is None")
    raises(lambda: _lnk_text(b"\0\0a\0b\0", 2, True),
           "a Unicode string with no terminator is an error the parser "
           "catches")

    home = r"C:\Users\ed"
    docs = home + r"\Documents"
    projects = docs + r"\ArcGIS\Projects"
    recent_dir = home + r"\AppData\Roaming\Microsoft\Windows\Recent"
    cfg_path = home + r"\AppData\Roaming\Esri\3.8\user.config"
    shortcuts = {
        "Delta.aprx.lnk": make_lnk(local=r"D:\Delta\Delta.aprx"),
        "Gamma.aprx.lnk": make_lnk(local=r"C:\GIS\GAMMA.APRX"),
        "Broken.aprx.lnk": make_lnk(local=r"D:\Broken.aprx")[:90],
        "Folder.aprx.lnk": make_lnk(local=r"D:\Not a project"),
        "Mapped.aprx.lnk": make_lnk(local=r"Z:\Maps\Mapped.aprx"),
        "Delta (2).aprx.lnk": make_lnk(local=r"D:\Delta\DELTA.aprx")}
    discovery = FakeEnv(
        envvars={"APPDATA": home + r"\AppData\Roaming"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
             r"Shell Folders": {"Personal": docs},
             r"HKCU\Software\ESRI\ArcGISPro\Settings":
                 {"UserConfigLocationRoaming": cfg_path}},
        netdrives=["Z:"],
        tree={ntpath.dirname(cfg_path): [("user.config", 900, 1, 0, False)],
              recent_dir: [("Delta.aprx.lnk", 1, 1, 0, False),
                           ("Gamma.aprx.lnk", 1, 2, 0, False),
                           ("Broken.aprx.lnk", 1, 3, 0, False),
                           ("Folder.aprx.lnk", 1, 4, 0, False),
                           ("Mapped.aprx.lnk", 1, 5, 0, False),
                           ("Delta (2).aprx.lnk", 1, 8, 0, False),
                           ("note.txt.lnk", 1, 0, 0, False),
                           ("Sub.aprx.lnk", 0, 0, 0, True)],
              docs: [("ArcGIS", 0, 0, 0, True)],
              docs + r"\ArcGIS": [("Projects", 0, 0, 0, True)],
              projects: [("Roads.aprx", 5, 6, 0, False),
                         ("Cloud.aprx", 5, 0.5,
                          FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, False),
                         ("readme.txt", 5, 0, 0, False)],
              r"D:\Delta": [("Delta.aprx", 5, 3, 0, False)],
              r"C:\GIS": [("Gamma.aprx", 5, 9, 0, False),
                          ("Hydr.aprx", 5, 10,
                           FILE_ATTRIBUTE_RECALL_ON_OPEN, False)]},
        text={cfg_path: with_recent(
            USER_CONFIG_XML % ("False", "10", "OFF", "False"),
            r"Z:\Share\Alpha.aprx", r"\\srv\gis\Beta.aprx",
            r"c:\gis\gamma.aprx", r"C:\GIS\Hydr.aprx",
            r"C:\Gone\Missing.aprx", r"C:\GIS\HYDR.aprx")},
        blobs=dict([(recent_dir + "\\" + name, blob)
                    for name, blob in shortcuts.items()]))
    found, found_info = recent_projects(discovery)
    found_paths = [p for p, _w, _c in found]
    folded = [p.lower() for p in found_paths]
    check(len(folded) == len(set(folded)),
          "a project named by the list and by a shortcut, in different "
          "case, appears once  <-- pinned defect")
    check(r"D:\Delta\Delta.aprx" in found_paths
          and r"Z:\Maps\Mapped.aprx" in found_paths
          and len(found_paths) == 8
          and projects + r"\Roads.aprx" in found_paths
          and r"Z:\Share\Alpha.aprx" in found_paths,
          "the list, the shortcuts and the default folder all contribute")
    check(r"D:\Broken.aprx" not in found_paths
          and r"D:\Not a project" not in found_paths
          and not [p for p in found_paths if p.endswith("lnk")],
          "a corrupt shortcut and one that points at a folder add nothing "
          "and do not stop the others  <-- pinned defect")
    by_path = collections.defaultdict(lambda: ("missing", "missing"))
    by_path.update([(p.lower(), (w, c)) for p, w, c in found])
    check(by_path[r"z:\maps\mapped.aprx"][1] == "NETWORK"
          and by_path[r"\\srv\gis\beta.aprx"][1] == "NETWORK"
          and by_path[r"d:\delta\delta.aprx"][1] == "LOCAL",
          "a mapped drive and a share are classified as the network, a "
          "local disk as local")
    check(by_path[r"d:\delta\delta.aprx"][0] == stamp(
        discovery._clock - 1 * 86400.0)
        and by_path[r"c:\gis\gamma.aprx"][0] == stamp(
            discovery._clock - 2 * 86400.0),
        "the time shown is the shortcut's, which is when it was last opened, "
        "and not the project file's")
    check(r"c:\gone\missing.aprx" not in by_path
          and found_info["missing"] == [r"C:\Gone\Missing.aprx"],
          "an entry in Pro's list whose file cannot be found is not ranked "
          "as a local project, and info names it as missing  "
          "<-- pinned defect")
    check(found_paths.index(r"D:\Delta\Delta.aprx")
          < found_paths.index(projects + r"\Roads.aprx"),
          "entries are newest first")
    check(folded.index(r"c:\gis\gamma.aprx")
          < folded.index((projects + r"\Roads.aprx").lower()),
          "a project opened two days ago ranks above one whose file changed "
          "six days ago, although its own file is nine days old, because the "
          "shortcut time wins over the file time  <-- pinned defect")
    check(len(recent_projects(discovery, limit=3)[0]) == 3,
          "the limit applies to the merged list")
    check(found_info["sources"] == [SOURCE_PRO, SOURCE_LINKS, SOURCE_FOLDER]
          and found_info["scanned"] == [projects]
          and found_info["listed"] == 6,
          "the info names every source read, the folder scanned and how "
          "many entries came from a real list")
    check(sorted(found_info["online_only"]) == sorted(
        [projects + r"\Cloud.aprx", r"C:\GIS\Hydr.aprx"]),
        "a cloud-only file is recorded as online-only, whether the folder "
        "scan or a stat of a listed path found it")

    class _SpyEnv(FakeEnv):
        stats = []

        def stat_file(self, path):
            _SpyEnv.stats.append(path)
            return FakeEnv.stat_file(self, path)

    spy = _SpyEnv(envvars=discovery._env, reg={
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
        r"Shell Folders": {"Personal": docs},
        r"HKCU\Software\ESRI\ArcGISPro\Settings":
            {"UserConfigLocationRoaming": cfg_path}},
        netdrives=["Z:"], tree=dict(discovery._tree.values()),
        text={cfg_path: discovery._text[_norm(cfg_path)]},
        blobs=dict([(recent_dir + "\\" + n, b) for n, b in shortcuts.items()]))
    recent_projects(spy)
    check(_SpyEnv.stats and not [p for p in _SpyEnv.stats
                                 if p.startswith(("Z:", "\\\\"))],
          "a path on a share or a mapped drive is never stat-ed, so a dead "
          "share cannot stall the run")

    # PF-22 must not open what OneDrive has not downloaded.
    facts = {"pro_running": False}
    storage = probe_storage(discovery, facts)
    cloud_first = [e for e in facts["recent"] if e[0] in (
        projects + r"\Cloud.aprx", r"C:\GIS\Hydr.aprx")]
    full_run = probe_aprx(discovery, dict(facts, recent=cloud_first))
    check("online-only, not opened" in _join(full_run["observed"])
          and projects + r"\Cloud.aprx" in [p for p, _w, _c in facts["recent"]]
        and projects + r"\Cloud.aprx" not in discovery.zip_reads
        and r"C:\GIS\Hydr.aprx" not in discovery.zip_reads,
        "a cloud-only project is never passed to the zip reader, so a "
        "read-only run does not download it  <-- pinned defect")
    online_facts = {"pro_running": False,
                    "recent": [(projects + r"\Cloud.aprx", "t", "ONEDRIVE")],
                    "recent_online_only": set([_norm(projects
                                                     + r"\Cloud.aprx")])}
    cloud_run = probe_aprx(discovery, online_facts)
    check("online-only, not opened" in _join(cloud_run["observed"])
          and cloud_run["status"] == "Info"
          and projects + r"\Cloud.aprx" not in discovery.zip_reads,
          "and the report records it as online-only and not opened  "
          "<-- pinned defect")
    check(storage["status"] == "Fail"
          and "Windows shortcuts" in _join(storage["observed"]),
          "DL-05 reads the shortcuts and the list, and fails the share "
          "projects they name")

    folder_only = FakeEnv(
        envvars={"APPDATA": home + r"\AppData\Roaming"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
             r"Shell Folders": {"Personal": docs}},
        tree={docs: [("ArcGIS", 0, 0, 0, True)],
              docs + r"\ArcGIS": [("Projects", 0, 0, 0, True)],
              projects: [("Roads.aprx", 5, 2, 0, False)]})
    only = probe_storage(folder_only, {})
    check(only["status"] == "Info" and only["measured"] is False
          and projects in only["result"]
          and "every recent project" not in only["result"].lower(),
          "a machine whose only project is in the default folder gets an "
          "Info that names the folder, not a Pass  <-- pinned defect")
    crowded = FakeEnv(
        envvars={"APPDATA": home + r"\AppData\Roaming"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
             r"Shell Folders": {"Personal": docs},
             r"HKCU\Software\ESRI\ArcGISPro\Settings":
                 {"UserConfigLocationRoaming": cfg_path}},
        netdrives=["Z:"],
        tree={ntpath.dirname(cfg_path): [("user.config", 900, 1, 0, False)],
              docs: [("ArcGIS", 0, 0, 0, True)],
              docs + r"\ArcGIS": [("Projects", 0, 0, 0, True)],
              projects: [("P%02d.aprx" % n, 5, n + 1, 0, False)
                         for n in range(15)]},
        text={cfg_path: with_recent(
            USER_CONFIG_XML % ("False", "10", "OFF", "False"),
            r"Z:\Share\A.aprx", r"\\srv\gis\B.aprx")})
    crowd, crowd_info = recent_projects(crowded)
    crowd_paths = [p for p, _w, _c in crowd]
    check(crowd_paths[:2] == [r"Z:\Share\A.aprx", r"\\srv\gis\B.aprx"]
          and len(crowd_paths) == 12 and crowd_info["listed"] == 2,
          "two share projects that only Pro's list names stay ahead of 15 "
          "scanned local projects and keep Pro's order, so the limit cuts "
          "the scan and not the list  <-- pinned defect")
    crowd_storage = probe_storage(crowded, {})
    check(crowd_storage["status"] == "Fail"
          and "2 of 12" in crowd_storage["result"],
          "DL-05 fails those share projects rather than reporting that "
          "nothing was listed  <-- pinned defect")
    check(probe_storage(FakeEnv(), {})["status"] == "Info",
          "a machine with no list, no shortcuts and no folder has none")
    ghosts = FakeEnv(
        envvars={"APPDATA": home + r"\AppData\Roaming"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
             r"Shell Folders": {"Personal": docs},
             r"HKCU\Software\ESRI\ArcGISPro\Settings":
                 {"UserConfigLocationRoaming": cfg_path}},
        tree={ntpath.dirname(cfg_path): [("user.config", 900, 1, 0, False)],
              r"C:\GIS": [("P%d.aprx" % n, 5, n, 0, False)
                          for n in range(4)]},
        text={cfg_path: with_recent(
            USER_CONFIG_XML % ("False", "10", "OFF", "False"),
            r"C:\GIS_Work\ihm.aprx", r"Y:\Old\share.aprx", r"C:\GIS\P0.aprx",
            r"C:\GIS\P1.aprx", r"C:\GIS\P2.aprx", r"C:\GIS\P3.aprx")},
        zips=dict([(r"C:\GIS\P%d.aprx" % n, (aprx_texts(".", "G.gdb", 0), False))
                   for n in range(4)]))
    ghost_facts = {"pro_running": False}
    ghost_storage = probe_storage(ghosts, ghost_facts)
    check([p for p, _w, _c in ghost_facts["recent"]]
          == [r"C:\GIS\P%d.aprx" % n for n in range(4)],
          "listed projects whose files are gone or whose drive is not "
          "mapped are not entries, so they cannot rank first as local  "
          "<-- pinned defect")
    probe_aprx(ghosts, ghost_facts)
    check(ghosts.zip_reads == [r"C:\GIS\P%d.aprx" % n for n in range(3)],
          "PF-22 spends its three reads on projects that exist  "
          "<-- pinned defect")
    check(ghost_storage["status"] == "Pass"
          and "could be checked" in ghost_storage["result"]
          and "2 listed project(s) could not be found" in ghost_storage[
              "result"]
          and r"C:\GIS_Work\ihm.aprx" in _join(ghost_storage["observed"])
          and r"Y:\Old\share.aprx" in _join(ghost_storage["observed"]),
          "DL-05 passes only for the projects it measured, and says which "
          "listed projects it did not check  <-- pinned defect")
    all_gone = decide_storage([], {"missing": [r"Y:\Old\share.aprx"]})
    check(all_gone["status"] == "Info" and all_gone["measured"] is False
          and r"Y:\Old\share.aprx" in _join(all_gone["observed"]),
          "when every listed project is missing the check is Info and not "
          "measured, never a Pass  <-- pinned defect")
    scan_only = decide_storage(
        [(r"C:\GIS\a.aprx", "t", "LOCAL")],
        {"scanned": [r"C:\Docs"], "listed": 0, "sources": [SOURCE_FOLDER],
         "online_only": [], "missing": [r"Y:\Old\share.aprx"]})
    check(scan_only["status"] == "Info" and scan_only["measured"] is False
          and "could not be found" in _join(scan_only["observed"]),
          "when the list named only missing projects and the scan found "
          "one, the check is Info and the report says the list entries "
          "could not be found  <-- pinned defect")
    no_appdata = FakeEnv(
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
             r"Shell Folders": {"Personal": docs}},
        tree={docs: [("ArcGIS", 0, 0, 0, True)],
              docs + r"\ArcGIS": [("Projects", 0, 0, 0, True)],
              projects: [("Roads.aprx", 5, 2, 0, False)]})
    check(shortcut_projects(no_appdata) == [],
          "no APPDATA means no shortcut folder to read")
    local_cfg = FakeEnv(
        reg={r"HKCU\Software\ESRI\ArcGISPro\Settings":
                 {"UserConfigLocationLocal": cfg_path}},
        tree={ntpath.dirname(cfg_path): [("user.config", 900, 1, 0, False)]},
        text={cfg_path: with_recent(
            USER_CONFIG_XML % ("False", "10", "OFF", "False"),
            r"D:\L\local.aprx")})
    check(pro_recent_list(local_cfg) == [r"D:\L\local.aprx"],
          "the local user.config is read when the roaming one is absent")

    # -------------------------------------------------------- the apply gate
    print("-" * 70)
    print("no fix runs off a determination that was never made")
    gated = [make_check("DL-00", "c", "t", "Pass", "measured", dataloss=True),
             make_check("PF-06", "c", "t", "Warn", "measured", fix="f",
                        autofixable=True),
             make_check("PF-11", "c", "t", "Pass", "measured", fix="f",
                        autofixable=True),
             make_check("PF-08", "c", "t", "Skipped", "measured")]
    check(apply_gate(gated, "PF-06", False)[0] is True,
          "a failing check with a fix lets that fix run")
    check(apply_gate(gated, "PF-11", False)[0] is False,
          "a healthy check does not")
    allowed, why = apply_gate(gated, "PF-08", False)
    check(allowed is False and "skipped" in why,
          "and a SKIPPED check refuses by name: its probe determined nothing, "
          "so a fix off that record acts on an answer nobody has  "
          "<-- pinned defect")
    check(apply_gate(gated, "PF-99", False)[0] is False,
          "a fix for a check that did not run is refused")
    check("did not run" in apply_gate(gated, "PF-99", False)[1],
          "and says which check is missing")
    wrong_profile = [make_check("DL-00", "c", "t", "Fail", "measured",
                                dataloss=True),
                     make_check("PF-06", "c", "t", "Warn", "measured", fix="f",
                                autofixable=True)]
    check(apply_gate(wrong_profile, "PF-06", True)[0] is False,
          "a per-user fix under the wrong profile is refused rather than "
          "reporting success and changing nothing for the editor  "
          "<-- pinned defect")
    check(apply_gate(wrong_profile, "PF-06", False)[0] is True,
          "a machine-wide fix is unaffected by which profile is running")
    for status in ("Skipped", "Info"):
        unverified = [make_check("DL-00", "c", "t", status, "measured",
                                 dataloss=True, measured=False),
                      make_check("PF-06", "c", "t", "Warn", "measured", fix="f",
                                 autofixable=True)]
        allowed, why = apply_gate(unverified, "PF-06", True)
        check(allowed is False and "DL-00" in why and status in why,
              "a per-user fix is refused when the account check is %s, "
              "because only a Pass proves this is the editor's profile  "
              "<-- pinned defect" % status)
        check(apply_gate(unverified, "PF-06", False)[0] is True,
              "while a machine-wide fix does not depend on it")
    no_session = [make_check("PF-06", "c", "t", "Warn", "measured", fix="f",
                             autofixable=True)]
    allowed, why = apply_gate(no_session, "PF-06", True)
    check(allowed is False and "did not run" in why,
          "a per-user fix is refused when the account check never ran  "
          "<-- pinned defect")
    check(apply_gate(gated, "PF-06", True)[0] is True,
          "and runs when the account check passed")

    # ------------------------------------------------------ end to end, sick
    print("-" * 70)
    print("a whole run against a stand-in workstation")
    env = fake_sick()
    opts = opts_with(sde_server="gisdb", portal="portal.example.org")
    document = run(env, opts)
    got = dict([(c["id"], c["status"]) for c in document["checks"]])
    expected_run = {
        "DL-00": "Pass", "DL-03": "Warn", "DL-05": "Fail", "DL-06": "Fail",
        "DL-07": "Warn", "DL-08": "Warn", "DL-09": "Warn", "DL-10": "Fail",
        "DL-11": "Warn", "DL-12": "Warn", "PF-04": "Info", "PF-05": "Warn",
        "PF-06": "Warn", "PF-07": "Warn", "PF-08": "Warn", "PF-11": "Warn",
        "PF-12": "Fail", "PF-13": "Warn", "PF-15": "Warn", "PF-19": "Warn",
        "PF-26": "Warn", "PF-27": "Info",
        "DL-04": "Warn", "DL-13": "Warn", "PF-02": "Info", "PF-03": "Info",
        "PF-17": "Warn", "PF-22": "Info",
        "PF-30": "Warn", "PF-31": "Warn", "PF-32": "Warn", "PF-33": "Warn",
        "DL-14": "Fail", "PF-51": "Info",
        "PF-45": "Info", "PF-46": "Info",
    }
    for cid in sorted(expected_run):
        check(got.get(cid) == expected_run[cid],
              "the sick workstation reports %s %s  [got %s]"
              % (cid, expected_run[cid], got.get(cid)))
    check(len(document["checks"]) == len(expected_run),
          "every registered check produced exactly one record")
    check(len(set([c["id"] for c in document["checks"]]))
          == len(document["checks"]), "and no id was registered twice")
    offenders = [c["id"] for c in document["checks"]
                 if c["status"] in DETERMINED and says_unmeasured(c["observed"])]
    check(offenders == [],
          "not one record in a whole run pairs a verdict with text saying it "
          "measured nothing, which is the defect this tool shipped  "
          "<-- pinned defect")
    order = [c["dataloss"] for c in document["checks"]]
    check(order == sorted(order, reverse=True),
          "the data-loss block runs and prints first, ahead of every "
          "performance finding")
    check(document["act_first"][0] == "DL-05",
          "the act-first list starts with the first data-loss finding of "
          "the run, in the order the report prints them")
    check("PF-07" in document["act_first"],
          "the leftover-session check reaches the act-first list, because a "
          "folder holding unsaved work is a recovery lead and not churn")
    check("PF-06" not in document["act_first"],
          "and the cache check does not, however stale it is")
    check(exit_code(document["checks"]) == 2, "the sick run exits 2")
    check(document["applied"] == [],
          "with --apply absent the applied collection stays empty across a "
          "whole run  <-- pinned defect")
    check(len([n for n in document["notes"] if n.startswith("would apply")]) == 1,
          "one fix would have run, and the check-only run says which")
    check([n for n in document["notes"] if n.startswith("refused [AP-01]")],
          "the cache fix is refused while Pro is running, because clearing a "
          "live cache corrupts the session  <-- pinned defect")
    check(env.written == [],
          "and nothing whatsoever was written to the stand-in machine")
    check(document["fixable"] == ["PF-06", "PF-11"],
          "the summary offers both fixes, even the one the gate then refuses, "
          "because the finding is real either way")
    check(r"C:\Users\editor\OneDrive - Example" in
          by_id(document["checks"], "DL-05")["observed"],
          "the storage finding names the folder it found the projects in")
    check("14" in by_id(document["checks"], "PF-06")["observed"],
          "and the cache finding names the file count it measured")
    leftovers = by_id(document["checks"], "PF-07")
    check("2 of 3 folder(s) still hold" in leftovers["observed"],
          "of three leftover session folders, the two holding a project file "
          "or a scratch table with rows in it are named, and the one holding "
          "a bare table header is not: an empty scratch geodatabase is a husk, "
          "not a recovery lead  <-- pinned defect")
    check("ArcGISProTemp67890" not in leftovers["detail"],
          "so the husk is not on the list of folders to open first")
    moved_temp = r"C:\Users\editor\AppData\Local\Temp"
    moved_env = FakeEnv(
        envvars={"TEMP": moved_temp},
        tree={moved_temp: [("ArcGISProTemp1.aside-20260101", 0, 20, 0, True),
                           ("ArcGISProTemp2.rebuilt-20260101", 0, 20, 0, True),
                           ("ArcGISProTemp3", 0, 20, 0, True)],
              moved_temp + r"\ArcGISProTemp1.aside-20260101":
                  [("scratch.aprx", 180000, 20, 0, False)],
              moved_temp + r"\ArcGISProTemp2.rebuilt-20260101":
                  [("scratch.aprx", 180000, 20, 0, False)],
              moved_temp + r"\ArcGISProTemp3":
                  [("scratch.aprx", 180000, 20, 0, False)]})
    moved_check = probe_protemp(moved_env, {})
    check("1 of 1 folder(s) still hold" in _join(moved_check["observed"])
          and ".aside-" not in moved_check["detail"]
          and ".rebuilt-" not in moved_check["detail"],
          "a session folder already renamed aside or rebuilt is not counted "
          "as a leftover again, so a re-run after the cleanup stops warning "
          "about folders the script moved  <-- pinned defect")
    check("readme.txt" not in by_id(document["checks"], "DL-09")["observed"],
          "a file that is not a dump is not counted as one, because a Windows "
          "name filter also matches the short alias  <-- pinned defect")
    check("1 from the last 45 days"
          in by_id(document["checks"], "DL-09")["result"],
          "of two dumps, only the recent one is counted against the incident: "
          "a dump from last year is history, not evidence about this hang")
    check(env.zip_reads == [],
          "with Pro running, not one project file was opened in a whole run  "
          "<-- pinned defect")
    check("DL-04" in document["act_first"] and "DL-13" in document["act_first"],
          "the adapter power setting and the event timeline reach the "
          "act-first list")
    timeline = _join(by_id(document["checks"], "DL-13")["observed"])
    check("Application Hang 1002" in timeline
          and "userinit" not in timeline and "python" not in timeline,
          "the timeline lists the Pro hang and leaves out the Winlogon event "
          "and the other program's crash")
    check(timeline.index("Kernel-Power 41") < timeline.index("Hang 1002"),
          "and the dirty shutdown ten minutes after the hang prints above it")

    # the settings file, found the second way
    roamed = FakeEnv(
        envvars={"APPDATA": r"C:\A"},
        tree={r"C:\A\Esri": [("ArcGISPro_StrongName_abc", 0, 0, 0, True)],
              r"C:\A\Esri\ArcGISPro_StrongName_abc": [("3.4.0.0", 0, 0, 0, True)],
              r"C:\A\Esri\ArcGISPro_StrongName_abc\3.4.0.0":
                  [("user.config", 900, 5, 0, False)],
              r"C:\A\Esri\ArcGISPro_StrongName_abc\3.3.0.0":
                  [("user.config", 900, 400, 0, False)]})
    found_config = user_config_path(roamed)
    check(found_config and found_config.endswith("user.config"),
          "with no registry pointer, the settings file is found by searching "
          "the application data folder instead")
    check("3.4.0.0" in found_config,
          "and the newest one wins, because an upgrade leaves the previous "
          "release's copy behind")
    check(user_config_path(FakeEnv(envvars={"APPDATA": r"C:\A"})) is None,
          "when there is no settings file at all, the answer is None and the "
          "checks that read it stay undetermined")
    check(user_config_path(FakeEnv(envvars={})) is None,
          "and a profile with no application data folder does not raise")

    # a Documents folder with no project folder under it
    empty_docs = FakeEnv(
        envvars={"LOCALAPPDATA": r"C:\L"},
        reg={r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
             r"\User Shell Folders": {"Personal": r"C:\Docs"}},
        tree={r"C:\Docs": []})
    check(probe_placeholders(empty_docs, {})["status"] == "Info",
          "a profile with no project folder under Documents leaves the "
          "placeholder question undetermined rather than calling it clean")

    duplicates = FakeEnv(
        envvars={"APPDATA": r"C:\A", "LOCALAPPDATA": r"C:\A"},
        tree={r"C:\A\ESRI\ArcGISPro\Favorites": [("p.sde", 900, 1, 0, False)]})
    dup_record = probe_sde_files(duplicates, {})
    check("1 connection file(s)" in _join(dup_record["observed"]),
          "one connection file reachable through two configured roots is "
          "counted once, not twice")

    blind = fake_sick()
    blind._unreadable = set([_norm(
        r"C:\Users\editor\OneDrive - Example\Documents\ArcGIS\Projects")])
    blind_record = probe_placeholders(blind, {})
    check(blind_record["status"] == "Warn"
          and "unreadable" in _join(blind_record["observed"]),
          "a project folder the walk could not open is reported as unreadable "
          "rather than as clean: a scan that returns nothing for a folder it "
          "could not read says the tree is fine when it has no idea  "
          "<-- pinned defect")
    limited, _, _ = blind.scan(r"C:\Users\editor\OneDrive - Example\Documents",
                            depth=4, limit=1)
    check(len(limited) == 1, "and the stand-in walk honours a limit too")

    other_drive = fake_healthy()
    other_drive._reg[_norm(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
        r"\User Shell Folders")] = {"Personal": r"D:\Docs"}
    for path, children in ((r"D:\Docs", [("ArcGIS", 0, 0, 0, True)]),
                           (r"D:\Docs\ArcGIS", [("Projects", 0, 0, 0, True)]),
                           (r"D:\Docs\ArcGIS\Projects",
                            [("Parcels.aprx", 1000, 1, 0, False)])):
        other_drive._tree[_norm(path)] = (path, children)
    other_drive._disks[_norm("d:\\")] = (200 * 1024 ** 3, 100 * 1024 ** 3)
    other_run = run(other_drive, opts_with())
    check("D: 100.00 GB free" in
          by_id(other_run["checks"], "PF-13")["observed"].replace("D:\\ ", "D: "),
          "the volume holding the projects is measured as well as the system "
          "volume, because that is the one the caches and the scratch fill")

    cache_drive = fake_healthy()
    cache_drive._reg[_norm(r"HKCU\Software\ESRI\ArcGISPro\Settings")][
        "Cache Path"] = r"D:\ArcGISProCache"
    cache_drive._disks[_norm("d:\\")] = (200 * 1024 ** 3, 100 * 1024 ** 3)
    cache_run = run(cache_drive, opts_with())
    check("D: 100.00 GB free" in
          by_id(cache_run["checks"], "PF-13")["observed"].replace("D:\\ ", "D: "),
          "the volume holding the Pro cache is measured too, not only the "
          "system volume  <-- pinned defect")

    check(fix_cache_aside(fake_sick(), [], {}) is None,
          "a fix whose target has gone since the check ran does nothing rather "
          "than guessing at a path  <-- pinned defect")
    check(fix_gpu_preference(fake_sick(), [], {}) is None,
          "and so does the graphics fix")
    vanished = [make_check("DL-00", "c", "t", "Pass", "measured", dataloss=True),
                make_check("DL-12", "c", "t", "Pass", "measured", dataloss=True),
                make_check("PF-06", "c", "t", "Warn", "measured", fix="f",
                           autofixable=True)]
    gone_applied, gone_notes = apply_fixes(vanished, fake_sick(), {}, True)
    check(gone_applied == [], "nothing is recorded as applied in that case")
    check([n for n in gone_notes if "the target it would change is gone" in n],
          "and the run says so instead of reporting a change it did not make")
    check([n for n in gone_notes if n.startswith("skip [AP-02]")
           and "did not run" in n],
          "a fix whose check never ran at all is refused by name")

    misprofiled = fake_sick()
    misprofiled._procs = []
    misprofiled._tree[_norm(r"C:\Users")] = (
        r"C:\Users", [("editor", 0, 0, 0, True), ("relief", 0, 0, 0, True)])
    relief = r"C:\Users\relief\AppData\Roaming\ESRI\ArcGISPro"
    misprofiled._tree[_norm(relief)] = (relief, [])
    misrun = run(misprofiled, opts_with(apply=True))
    check(by_id(misrun["checks"], "DL-00")["status"] == "Fail",
          "a second profile carrying Pro data fails the session check in a "
          "whole run, not only in the decision")
    check(misrun["applied"] == [],
          "and every per-user fix is refused under that profile, even with "
          "--apply, rather than reporting success and changing nothing for "
          "the editor  <-- pinned defect")
    check(misprofiled.written == [],
          "nothing at all was written to the wrong profile")

    # DL-00 reads the profile folder USERPROFILE names, not the user name.
    users = r"C:\Users"
    pro_dir = r"\AppData\Roaming\ESRI\ArcGISPro"

    def session_for(profile, with_data, others=(), locked=(), appdata=None,
                    userprofile=True):
        """DL-00 for user jsmith running from C:\\Users\\<profile>."""
        home = users + "\\" + profile
        names = [profile] + list(others) + list(locked)
        tree = {users: [(name, 0, 0, 0, True) for name in names]}
        if with_data:
            tree[home + pro_dir] = []
        if appdata:
            tree[appdata + r"\ESRI\ArcGISPro"] = []
        for name in others:
            tree[users + "\\" + name + pro_dir] = []
        envvars = {"APPDATA": appdata} if appdata else {}
        if userprofile:
            envvars["USERPROFILE"] = home
        stand_in = FakeEnv(envvars=envvars, tree=tree, user="jsmith",
                           unreadable=[users + "\\" + name + pro_dir
                                       for name in locked])
        return probe_session(stand_in, {})

    for folder in ("jsmith.CORP", "jsmith.000", "JSMITH"):
        own = session_for(folder, True)
        check(own["status"] == "Pass" and "ran as jsmith" in own["result"],
              "the editor's own profile folder %s is not another account "
              "when it differs from the user name  <-- pinned defect" % folder)
    check(session_for("jsmith.CORP", True, others=["helpdesk"])["status"]
          == "Info",
          "an own profile and a helpdesk profile that both carry Pro data "
          "is Info  <-- pinned defect")
    check(session_for("helpdesk", False, others=["jsmith"])["status"]
          == "Fail",
          "a running profile with no Pro data beside one that has it is the "
          "wrong account")
    check(session_for("jsmith", False)["status"] == "Pass",
          "a lone profile that has never opened Pro passes")
    hidden = session_for("jsmith", True, locked=["helpdesk"])
    check(hidden["status"] == "Info"
          and "helpdesk" in _join(hidden["observed"]),
          "another profile this account cannot open is Info, never Pass  "
          "<-- pinned defect")
    hidden_wrong = session_for("jsmith", False, others=["editor"],
                               locked=["helpdesk"])
    check(hidden_wrong["status"] == "Fail",
          "while one seen carrying the data is still Fail beside an unread one")
    system_only = session_for("jsmith", True,
                              locked=["All Users", "Default", "Default User",
                                      "Public", "DefaultUser0"])
    check(system_only["status"] == "Pass",
          "the Windows folders that are not profiles are never counted, "
          "locked or not: on a plain machine they would turn every run to "
          "Info  <-- pinned defect")
    roaming = r"\\files\roam\jsmith\AppData\Roaming"
    check(session_for("jsmith", False, appdata=roaming)["status"] == "Pass"
          and session_for("jsmith", False, others=["helpdesk"],
                          appdata=roaming)["status"] == "Info"
          and session_for("jsmith", False, others=["helpdesk"])["status"]
          == "Fail",
          "a roaming folder redirected off the profile still counts as the "
          "running profile's Pro data  <-- pinned defect")
    check(session_for("jsmith", True, userprofile=False)["status"] == "Info",
          "a run with no USERPROFILE cannot name its own profile: Info")
    check(probe_session(FakeEnv(envvars={"USERPROFILE": users + "\\jsmith"},
                                tree={}), {})["status"] == "Info",
          "and so is one whose profiles folder cannot be listed")
    sealed = FakeEnv(envvars={"USERPROFILE": users + "\\jsmith"},
                     tree={users: [("jsmith", 0, 0, 0, True)]}, user="jsmith",
                     unreadable=[users + "\\jsmith" + pro_dir])
    check(probe_session(sealed, {})["status"] == "Info",
          "a running profile that is itself unreadable is Info, not Fail or "
          "Pass")

    unchecked = fake_sick()
    unchecked._procs = []
    unchecked_run = run(unchecked, opts_with(apply=True,
                                             checks_enabled={"DL-00": False}))
    check(by_id(unchecked_run["checks"], "DL-00")["status"] == "Skipped"
          and unchecked_run["applied"] == [] and unchecked.written == [],
          "with the account check turned off, --apply changes nothing: the "
          "profile was never verified  <-- pinned defect")

    class PuzzledEnv(FakeEnv):
        def dir_state(self, path):
            raise OSError("the profile folder could not be examined")

    puzzled = fake_sick()
    puzzled._procs = []
    puzzled.__class__ = PuzzledEnv
    puzzled_run = run(puzzled, opts_with(apply=True))
    check(by_id(puzzled_run["checks"], "DL-00")["status"] == "Skipped"
          and puzzled_run["applied"] == [] and puzzled.written == [],
          "a session check that dies is Skipped, and --apply changes nothing "
          "off it  <-- pinned defect")

    class LateEnv(FakeEnv):
        """Pro is closed for the whole run, and opens just before the fix."""
        calls = 0

        def processes(self, image):
            LateEnv.calls += 1
            return [] if LateEnv.calls == 1 else [
                "ArcGISPro.exe 4321 Console 1 90,000 K"]

    late = fake_sick()
    late.__class__ = LateEnv
    late._procs = []
    late_run = run(late, opts_with(apply=True))
    check([r["id"] for r in late_run["applied"]] == ["AP-02"]
          and [n for n in late_run["notes"]
               if n.startswith("refused [AP-01]") and "ArcGIS Pro is open" in n]
          and not [w for w in late.written if w[0] == "rename"],
          "Pro opening after DL-12 ran, before the cache rename, refuses the "
          "rename and says why, and the graphics fix beside it still runs  "
          "<-- pinned defect")
    unsure_late = fake_sick()
    unsure_late._procs = None
    unsure_cache = unsure_late._env["LOCALAPPDATA"] + r"\ESRI\Local Caches"
    try:
        fix_cache_aside(unsure_late, [], {"cache_path": unsure_cache})
        unsure_refused = False
    except FixRefused:
        unsure_refused = True
    check(unsure_refused and unsure_late.written == [],
          "a process list that cannot be read right before the rename also "
          "refuses it: not knowing is not the same as Pro being closed  "
          "<-- pinned defect")

    # ---------------------------------------------------- end to end, healthy
    healthy = run(fake_healthy(), opts_with())
    healthy_status = dict([(c["id"], c["status"]) for c in healthy["checks"]])
    check(healthy["act_first"] == [],
          "a healthy workstation has nothing to act on")
    check(exit_code(healthy["checks"]) == 0, "and exits 0")
    check(healthy_status["DL-05"] == "Pass", "its projects are local")
    check(healthy_status["DL-06"] == "Pass", "its Documents are not redirected")
    check(healthy_status["DL-10"] == "Skipped",
          "with no host named, the database probe is skipped and no packet "
          "leaves the machine")
    check(healthy_status["PF-19"] == "Skipped", "and so is the portal probe")
    check(healthy["counts"]["Fail"] == 0, "nothing failed")
    check(healthy["counts"]["Warn"] == 0, "and nothing warned")
    check(healthy["fixable"] == [], "so no fix is offered")
    check(len([n for n in healthy["notes"] if n.startswith("skip [AP-02]")]) == 1,
          "the graphics fix reports itself already healthy rather than silently "
          "doing nothing")

    # ------------------------------------------------------- end to end, bare
    bare = run(fake_bare(), opts_with())
    bare_status = dict([(c["id"], c["status"]) for c in bare["checks"]])
    check(len(bare["checks"]) == len(expected_run),
          "a machine that answers nothing still produces every record")
    check(exit_code(bare["checks"]) == 1,
          "and exits 1, not 2: nothing it could still measure bears on lost "
          "edits")
    check(bare["act_first"] == [],
          "nothing is promoted to the act-first list off an unread machine  "
          "<-- pinned defect")
    check(bare_status["PF-12"] == "Info",
          "unreadable memory is Info, not a hardware verdict")
    check(bare_status["DL-06"] == "Info", "unreadable redirection is Info")
    check(bare_status["PF-15"] == "Info", "an unreadable power plan is Info")
    check(sorted([cid for cid, status in bare_status.items()
                  if status in DETERMINED]) == ["DL-12", "PF-11"],
          "exactly two checks can still answer on a machine that reads back "
          "nothing: whether Pro is open, and a graphics preference whose "
          "absence IS the finding. Every other check reports Info or Skipped "
          "rather than a verdict  <-- pinned defect")
    check(bare_status["DL-00"] == "Info",
          "the account check is Info when no profile folder can be found: "
          "it was a Pass that said no other account had Pro data, off a "
          "profiles folder nobody listed  <-- pinned defect")

    # ---------------------------------------------- a probe that dies mid-run
    class BrokenEnv(FakeEnv):
        def reg(self, path, name):
            if "NetCache" in path:
                raise OSError("the registry provider died")
            return FakeEnv.reg(self, path, name)

    broken = fake_healthy()
    broken.__class__ = BrokenEnv
    broken_run = run(broken, opts_with())
    broken_status = dict([(c["id"], c["status"]) for c in broken_run["checks"]])
    check(len(broken_run["checks"]) == len(expected_run),
          "one probe dying does not shorten the run")
    check(broken_status["DL-08"] == "Skipped",
          "the probe that died is Skipped, and it is the only one")
    check(broken_status["DL-12"] == "Pass",
          "the checks after it still ran and still reported")

    class NoProcessTable(FakeEnv):
        def processes(self, image):
            raise OSError("the process table could not be listed")

    unsure = fake_healthy()
    unsure.__class__ = NoProcessTable
    unsure_run = run(unsure, opts_with())
    check(by_id(unsure_run["checks"], "DL-12")["status"] == "Skipped"
          and by_id(unsure_run["checks"], "PF-22")["status"] == "Info"
          and unsure.zip_reads == [],
          "when the Pro check itself dies, the project file is not opened: "
          "not knowing whether Pro runs is not the same as knowing it is "
          "closed  <-- pinned defect")

    # a profile whose Documents folder lives on a file server
    unc = fake_healthy()
    unc_docs = r"\\files\home\editor\Documents"
    unc_projects = unc_docs + r"\ArcGIS\Projects"
    unc._reg[_norm(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
                   r"\User Shell Folders")] = {"Personal": unc_docs}
    for path, children in ((unc_docs, [("ArcGIS", 0, 0, 0, True)]),
                           (unc_docs + r"\ArcGIS", [("Projects", 0, 0, 0,
                                                     True)]),
                           (unc_projects, [("Parcels.aprx", 1000, 1, 0,
                                            False)])):
        unc._tree[_norm(path)] = (path, children)
    unc._listing[_norm(unc_projects)] = (650, 12, None)
    unc._zips[_norm(unc_projects + r"\Parcels.aprx")] = (
        aprx_texts(".", ".\\Parcels.gdb", 0), False)
    unc._ps["smb"] = ({"EnableMultiChannel": False}, None)
    unc_run = run(unc, opts_with())
    unc_status = dict([(c["id"], c["status"]) for c in unc_run["checks"]])
    check(unc_status["PF-03"] == "Warn"
          and "650 ms" in by_id(unc_run["checks"], "PF-03")["observed"],
          "a project folder on a share that takes 650 ms to list warns, with "
          "the number in the report")
    check(unc_status["PF-02"] == "Warn",
          "and multichannel off now matters, because a project is on a share")
    check(unc_status["PF-22"] == "Warn" and "[NETWORK]" in
          by_id(unc_run["checks"], "PF-22")["observed"],
          "its default geodatabase, stored as a relative path, is found on the "
          "share")

    # ---------------------------------------------------------- applying, for real
    print("-" * 70)
    print("--apply, against the stand-in machine")
    applying = fake_sick()
    # Close Pro, which is what the refusal above tells the operator to do.
    applying._procs = []
    applied_run = run(applying, opts_with(sde_server="gisdb", apply=True))
    ids_applied = [r["id"] for r in applied_run["applied"]]
    check(ids_applied == ["AP-01", "AP-02"],
          "with Pro closed and --apply given, both fixes run")
    check(by_id(applied_run["checks"], "PF-22")["status"] == "Warn"
          and "Hydrants refreshRate = 30" in
          by_id(applied_run["checks"], "PF-22")["observed"],
          "with Pro closed the project file is read, and the layer on a "
          "thirty-second timer is named")
    check(len(applying.zip_reads) == 1,
          "one recent project, one read")
    check(applying._reg[_norm(GPU_PREFERENCE_KEY)][
              r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe"]
          == GPU_PREFERENCE_WANTED,
          "the graphics preference is actually written")
    undo = [r["undo"] for r in applied_run["applied"] if r["id"] == "AP-02"][0]
    check(undo.startswith("reg delete"),
          "and the undo deletes it again, because there was no previous value")
    cache_record = [r for r in applied_run["applied"] if r["id"] == "AP-01"][0]
    check(".prostall-" in cache_record["result"],
          "the cache folder is renamed aside, never deleted  <-- pinned defect")
    cache_undo = cache_record["undo"]
    check("Rename-Item -LiteralPath" in cache_undo
          and not re.search(r"\bmove\b", cache_undo),
          "and the undo is a PowerShell rename, not the cmd move that nested "
          "the old folder inside the rebuilt one  <-- pinned defect")
    check(0 < cache_undo.find(".rebuilt-") < cache_undo.rfind("-NewName"),
          "and it renames the folder Pro rebuilt out of the way before it "
          "puts the old one back  <-- pinned defect")
    applied_text = "\n".join(render(applied_run))
    check("Changed by --apply:" in applied_text
          and "- [AP-02]" in applied_text,
          "the report names every change that was made")
    check("To undo: reg delete" in applied_text,
          "and prints the undo for each one beside it")
    applied_html = render_html(applied_run)
    check("Changed by --apply:" in applied_html
          and "To undo:" in applied_html and 'data-label="Copy"' in applied_html,
          "the web page lists each change with its undo and a copy button")
    check(applying.isdir(cache_record["result"].split(" -> ")[1]),
          "the renamed folder is still there afterwards, with its contents")
    check(not applying.isdir(cache_record["result"].split(" -> ")[0]),
          "and the original path is gone, which is what makes Pro rebuild it")

    previous = fake_sick()
    previous._procs = []
    previous._reg[_norm(GPU_PREFERENCE_KEY)] = {
        r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe": "GpuPreference=1;"}
    prev_run = run(previous, opts_with(apply=True))
    prev_undo = [r["undo"] for r in prev_run["applied"] if r["id"] == "AP-02"][0]
    check("GpuPreference=1;" in prev_undo,
          "when there was a previous value, the undo restores that value "
          "rather than deleting the setting  <-- pinned defect")

    class FailingEnv(FakeEnv):
        def reg_write(self, path, name, value):
            raise OSError("access denied")

    failing = fake_sick()
    failing._procs = []
    failing.__class__ = FailingEnv
    failing_run = run(failing, opts_with(apply=True))
    check([n for n in failing_run["notes"] if n.startswith("failed [AP-02]")],
          "a fix that throws is recorded as failed and does not end the run")
    check([r["id"] for r in failing_run["applied"]] == ["AP-01"],
          "and the fix beside it still applied")

    cache_from, cache_to = cache_record["result"].split(" -> ")
    clash = fake_sick()
    clash._procs = []
    clash._tree[_norm(cache_to)] = (cache_to, [])
    clash_run = run(clash, opts_with(apply=True))
    check([n for n in clash_run["notes"] if n.startswith("failed [AP-01]")
           and "already exists" in n]
          and clash.isdir(cache_from)
          and [r["id"] for r in clash_run["applied"]] == ["AP-02"],
          "a rename onto a name that exists is refused the way os.rename "
          "refuses it, so the cache folder stays where it was and the fix "
          "beside it still applies: the stand-in used to overwrite it  "
          "<-- pinned defect")
    raises(lambda: fake_healthy().rename(r"C:\nowhere", r"C:\elsewhere"),
           "and renaming a folder that is not there raises too, rather than "
           "a KeyError from the stand-in's own table  <-- pinned defect",
           kind=OSError)

    # ------------------------------------------------------------- reporting
    print("-" * 70)
    print("the report says what the run found, and nothing else")
    text = "\n".join(render(document))
    check("They can cause lost edits:" in text,
          "a run with data-loss findings lists those steps first")
    check(text.index("They can cause lost edits:")
          < text.index("Then these, which affect speed:"),
          "ahead of the speed steps")
    check("== RISKS TO SAVED EDITS" in text and "== PERFORMANCE" in text
          and "== WHAT TO DO NEXT" in text,
          "and all three sections are there")
    check(" S3 " not in text and "S1," not in text,
          "no symptom code is printed: every line reads on its own")
    first_step = [l for l in render(document) if l.startswith("   1. ")][0]
    check("[DL-05]" in first_step,
          "step 1 is the first data-loss finding")
    check("What to do: see step 1 below." in text,
          "and the finding points at its step by number")
    healthy_text = "\n".join(render(healthy))
    check("They can cause lost edits:" not in healthy_text
          and "Nothing needs fixing" in healthy_text,
          "a healthy run prints no steps, and says so")
    bare_text = "\n".join(render(dict(document, checks=always, fixable=[],
                                      notes=[], applied=[])))
    check("Nothing needs fixing" not in bare_text
          and "Almost nothing could be checked" in bare_text,
          "a run that measured almost nothing does not call the machine "
          "fine, the same rule as exit code 3  <-- pinned defect")
    check("Expected:" not in text,
          "a plain run does not print the expected text")
    check("Expected:" in "\n".join(render(document, verbose=True)),
          "and a verbose one does")
    check("Why it matters:" in text,
          "a failing check says why it matters even without verbose")
    quiet_text = "\n".join(render_check(
        make_check("Q-1", "c", "t", "Pass", "measured", impact="i", fix="f",
                   result="r")))
    check("Why it matters" not in quiet_text and "Found:" not in quiet_text
          and "r" in quiet_text.split("\n")[1],
          "a passing check prints only its result, so a clean report is short")
    bare_lines = render_check(make_check("Q-2", "c", "t", "Warn",
                                         ["measured", "", "   "]), verbose=True)
    check(len(bare_lines) == 3 and not [l for l in bare_lines if not l.strip()],
          "blank observed lines are dropped, so a multi-line reading does not "
          "print gaps down the middle of the report")
    check(not [line for line in bare_lines if "matters" in line
               or "What to do" in line or "Expected" in line],
          "and a check that carries no impact, fix or expected text prints "
          "none of those headings empty")

    temp_dir = tempfile.mkdtemp(prefix="prostall-selftest-")
    try:
        text_path, json_path, html_path = write_report(document, temp_dir)
        check(os.path.isfile(text_path) and os.path.isfile(json_path)
              and os.path.isfile(html_path),
              "--report writes a text, a JSON and an HTML report")
        handle = io.open(json_path, encoding="utf-8")
        try:
            reloaded = json.loads(handle.read())
        finally:
            handle.close()
        check(reloaded["prostall"] == 2,
              "the JSON report carries its format version, so a diff against "
              "an older report from another workstation fails loudly")
        check(reloaded["act_first"] == document["act_first"],
              "and the same act-first list the console printed")
        check(len(reloaded["checks"]) == len(expected_run),
              "with every check in it")
        check(reloaded["applied"] == [],
              "and no applied record, because nothing was applied")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    # ----------------------------------------------------------- the command line
    print("-" * 70)
    print("the command line: nothing dangerous is on by default")
    args = _parse([])
    check(args.apply is False,
          "--apply is off by default, so a plain run changes nothing  "
          "<-- pinned defect")
    check(args.sde_server is None and args.portal is None,
          "and no host is probed by default, so a plain run sends no packet  "
          "<-- pinned defect")
    check(args.report is None and args.html is None, "and writes no file")
    check(args.no_open is False, "and an HTML report opens by default")
    check(args.self_test is False, "the self-test is off by default")
    check(args.verbose is False, "and so is the long form")
    check(args.sde_port == SDE_PORT,
          "the database port defaults to SDE_PORT")
    check(args.timeout == TIMEOUT_MS, "and the probe timeout to TIMEOUT_MS")
    check(args.json is False, "the console format is the default output")
    check(_parse(["--apply"]).apply is True, "--apply is read")
    check(_parse(["--self-test"]).self_test is True, "--self-test is read")
    check(_parse(["--verbose"]).verbose is True, "--verbose is read")
    check(_parse(["--json"]).json is True, "--json is read")
    check(_parse(["--sde-server", "h"]).sde_server == "h", "--sde-server is read")
    check(_parse(["--sde-port", "1500"]).sde_port == 1500, "--sde-port is read")
    check(_parse(["--portal", "p"]).portal == "p", "--portal is read")
    check(_parse(["--timeout", "900"]).timeout == 900, "--timeout is read")
    check(_parse(["--report", "d"]).report == "d", "--report is read")
    rejects(["--sde-port", "not-a-number"], "a non-numeric port is refused")
    rejects(["--nonsense"], "an unknown flag is refused")
    rejects(["--ap"], "a unique prefix of --apply is refused, so a short flag "
            "cannot arm the fix path  <-- pinned defect")
    check(not hasattr(_parse([]), "password"),
          "there is no password option at all: nothing here signs in to "
          "anything, and a connection file is never opened")
    # Stubbed, because a self-test that called itself would never return.
    # The point of the assertion is the branch order inside main: --self-test
    # is read before anything constructs an Env or reads a flag that acts.
    real_self_test = globals()["self_test"]
    globals()["self_test"] = lambda: 4242
    try:
        check(main(["--self-test", "--apply", "--sde-server", "h",
                    "--report", "x"]) == 4242,
              "--self-test wins over every other flag, so a test run can "
              "neither apply a fix, nor probe a host, nor write a file  "
              "<-- pinned defect")
    finally:
        globals()["self_test"] = real_self_test
    def run_main(argv):
        """main with stdout and stderr captured: (code, stdout, stderr).

        Stdout is captured too, because a run that fails to write its report
        has already printed it, and that report names this machine's user and
        project paths. A self-test must not print those.
        """
        real_out, real_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        try:
            try:
                code = main(argv)
            except SystemExit as exc:
                code = exc.code
            return code, sys.stdout.getvalue(), sys.stderr.getvalue()
        finally:
            sys.stdout, sys.stderr = real_out, real_err

    def quiet_main(argv):
        code, _out, err = run_main(argv)
        return code, err

    def with_env(factory, argv):
        """run_main with the machine the tool reads swapped for a stand-in."""
        real_env = globals()["Env"]
        globals()["Env"] = factory
        try:
            return run_main(argv)
        finally:
            globals()["Env"] = real_env

    # self_test clears the run defaults, so a configuration block that names a
    # host, a report folder or the browser cannot reach the live runs.
    knobs = [name for name, _quiet in _QUIET_DEFAULTS]
    outer = dict([(name, globals()[name]) for name in knobs])
    real_body = globals()["_self_test_body"]
    defaults_dir = tempfile.mkdtemp(prefix="prostall-defaults-")
    configured = {"SDE_SERVER": "gisdb01", "PORTAL": "gis.example.org",
                  "REPORT_DIR": os.path.join(defaults_dir, "reports"),
                  "HTML_FILE": os.path.join(defaults_dir, "page.html"),
                  "OPEN_HTML": True}
    probed = []
    seen = {}

    def plain_run_under_defaults():
        env = fake_healthy()
        real_tcp = env.tcp

        def spy(host, port, timeout_ms):
            probed.append(host)
            return real_tcp(host, port, timeout_ms)

        env.tcp = spy
        FakeEnv.opened[:] = []
        seen["code"] = with_env(lambda: env, [])[0]
        seen["inside"] = dict([(n, globals()[n]) for n in knobs])
        return 4243

    try:
        globals().update(configured)
        plain_run_under_defaults()
        check(probed == ["gisdb01", "gis.example.org"]
              and os.path.isdir(configured["REPORT_DIR"])
              and os.path.isfile(configured["HTML_FILE"])
              and FakeEnv.opened != [],
              "a plain run with the defaults set does probe both hosts, write "
              "both reports and open the page, so the checks below can see "
              "what they guard against")
        shutil.rmtree(configured["REPORT_DIR"])
        os.remove(configured["HTML_FILE"])
        del probed[:]
        seen.clear()
        globals()["_self_test_body"] = plain_run_under_defaults
        check(self_test() == 4243 and seen["code"] in (0, 1, 2, 3),
              "self_test returns what its body returns")
        check(probed == [],
              "with PORTAL and SDE_SERVER set, the self-test's own run makes "
              "no tcp call  <-- pinned defect")
        check(not os.path.exists(configured["REPORT_DIR"])
              and not os.path.exists(configured["HTML_FILE"])
              and FakeEnv.opened == [],
              "and writes no report and opens no page  <-- pinned defect")
        check(seen["inside"] == {"SDE_SERVER": None, "PORTAL": None,
                                 "REPORT_DIR": None, "HTML_FILE": None,
                                 "OPEN_HTML": False},
              "because every run default is cleared while the body runs  "
              "<-- pinned defect")
        check(dict([(n, globals()[n]) for n in knobs]) == configured,
              "and put back afterwards, so the operator's values survive  "
              "<-- pinned defect")

        def body_that_dies():
            raise RuntimeError("the body failed")

        globals()["_self_test_body"] = body_that_dies
        raises(self_test, "an exception in the body still escapes",
               kind=RuntimeError)
        check(dict([(n, globals()[n]) for n in knobs]) == configured,
              "and the defaults are restored even then  <-- pinned defect")
    finally:
        globals()["_self_test_body"] = real_body
        globals().update(outer)
        shutil.rmtree(defaults_dir, ignore_errors=True)

    code, message = quiet_main(["--timeout", "0"])
    check(code == 64, "a zero timeout is a usage error")
    check("--timeout" in message,
          "and the message names the flag rather than a traceback")
    check(quiet_main(["--sde-port", "0"])[0] == 64,
          "so is an impossible port")
    check(quiet_main(["--sde-port", "70000"])[0] == 64,
          "at either end of the range")
    blocked = tempfile.mkdtemp(prefix="prostall-blocked-")
    try:
        wall = os.path.join(blocked, "wall")
        handle = io.open(wall, "w", encoding="utf-8")
        handle.write("not a directory")
        handle.close()
        code, message = quiet_main(["--report", os.path.join(wall, "out")])
        check(code == 64 and "could not write the report" in message,
              "a report directory that cannot be created is a usage error "
              "naming the reason, not a traceback over a finished diagnostic")
    finally:
        shutil.rmtree(blocked, ignore_errors=True)

    # ------------------------------------------------- the real reads, for real
    print("-" * 70)
    print("the reading layer, against a real temporary tree and a real socket")

    def captured(fn):
        """Run something that prints, and hand back (result, its output)."""
        buffer = io.StringIO()
        real = sys.stdout
        sys.stdout = buffer
        try:
            return fn(), buffer.getvalue()
        finally:
            sys.stdout = real

    live = Env()
    check(isinstance(live.now(), float), "the clock answers a number")
    check(bool(live.username()), "the running user has a name")
    check(live.elevated() in (True, False),
          "the elevation question answers yes or no, never an exception")
    check(live.getenv("PATH"), "an environment variable that exists is read")
    check(live.getenv("PROSTALL_NOTHING_SETS_THIS") is None,
          "and one that does not is None, not an empty string")
    check(live.registry_readable() is (os.name == "nt"),
          "the registry is readable exactly on Windows, and the checks that "
          "depend on it are told so rather than guessing from a None")

    root = tempfile.mkdtemp(prefix="prostall-live-")
    try:
        sub = os.path.join(root, "sub")
        deep = os.path.join(sub, "deep")
        os.makedirs(deep)
        for path, body in ((os.path.join(root, "a.txt"), "hello"),
                           (os.path.join(sub, "b.txt"), "two"),
                           (os.path.join(deep, "c.txt"), "three")):
            handle = io.open(path, "w", encoding="utf-8")
            handle.write(body)
            handle.close()

        check(live.isdir(root), "a real directory is a directory")
        check(not live.isdir(os.path.join(root, "nope")),
              "and a missing one is not")
        check(not live.isdir(""), "an empty path is not a directory")
        check(live.isfile(os.path.join(root, "a.txt")), "a real file is a file")
        check(not live.isfile(root), "a directory is not a file")
        check(live.subdirs(root) == ["sub"], "the subdirectories are listed")
        check(live.subdirs(os.path.join(root, "nope")) == [],
              "and a missing directory lists nothing rather than raising")

        shallow, bad, _ = live.scan(root, depth=1)
        check(sorted([e.name for e in shallow]) == ["a.txt", "sub"],
              "a depth of one stops at the first level, because a full walk of "
              "a synced profile can itself hydrate every file it touches")
        check(bad == [], "and nothing was unreadable")
        full, _, full_cut = live.scan(root, depth=3)
        check("c.txt" in [e.name for e in full],
              "a depth of three reaches the third level")
        check([e.size for e in full if e.name == "a.txt"] == [5],
              "and the sizes are the real ones")
        check([e.isdir for e in full if e.name == "sub"] == [True],
              "a directory is reported as one")
        bounded, _, bounded_cut = live.scan(root, depth=3, limit=2)
        check(len(bounded) == 2, "the limit stops the walk where it says it will")
        _, _, edge_cut = live.scan(root, depth=3, limit=len(full))
        check(bounded_cut is True and full_cut is False and edge_cut is False,
              "a walk the limit cut short says so, and one that ended exactly "
              "on its limit does not  <-- pinned defect")
        missing, missing_bad, _ = live.scan(os.path.join(root, "nope"))
        check(missing == [] and missing_bad == [],
              "scanning a directory that is not there is empty, not an error")

        check(live.read_text(os.path.join(root, "a.txt")) == "hello",
              "a file is read")
        check(live.read_text(os.path.join(root, "nope")) is None,
              "and a missing one reads as None rather than raising")

        live.rename(sub, sub + "-aside")
        check(live.isdir(sub + "-aside") and not live.isdir(sub),
              "renaming a folder aside moves it and leaves nothing behind, "
              "which is what the cache fix does instead of deleting")

        usage = live.disk(root)
        check(usage and usage[0] > 0 and usage[1] >= 0,
              "a real volume reports a real size and a real free space")
        check(live.disk(os.path.join(root, "nope", "nope")) is None,
              "and a volume that is not there reports nothing")
    finally:
        shutil.rmtree(root, ignore_errors=True)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        opened, elapsed, error = live.tcp("127.0.0.1", port, 2000)
        check(opened is True, "a listening port is reported open")
        check(error is None, "with no error")
        check(elapsed >= 0, "and an elapsed time in milliseconds")
    finally:
        server.close()
    shut, shut_ms, shut_error = live.tcp("127.0.0.1", port, 1000)
    check(shut is False, "a port with nothing behind it is reported closed")
    check(bool(shut_error), "and the reason is carried back, not swallowed")
    check(shut_ms <= 1100,
          "and the probe returns inside its own timeout. Not faster than it: "
          "Linux refuses a dead loopback port at once, Windows retransmits and "
          "times out, and the connect this replaced blocked for tens of "
          "seconds against a dead host  <-- pinned defect")

    check(live.reg(PRO_REG_KEY, "Version") is None
          or isinstance(live.reg(PRO_REG_KEY, "Version"), str),
          "a registry read answers a value or absence, on either platform, "
          "and never a traceback")
    check(isinstance(live.reg_subkeys(PRO_REG_KEY), list),
          "and a subkey read always answers a list")
    check(live.reg("NOTAHIVE\\x", "y") is None,
          "a path with no real hive is absence, not a crash")
    check(isinstance(live.processes("ArcGISPro.exe"), list)
          or live.processes("ArcGISPro.exe") is None,
          "the process question answers a list, or None when it could not be "
          "asked")
    total_gb, free_gb = live.memory()
    check((total_gb is None) == (free_gb is None),
          "memory answers both numbers or neither, so no check can compute a "
          "verdict from half a reading  <-- pinned defect")
    plan = live.power_plan()
    check(len(plan) == 6 and (plan[0] is None or plan[2] in (None, 0, 1, 2)),
          "and the power plan answers six parts, with a processor class of "
          "0, 1 or 2 or none whenever it found a plan")
    caps_type = power_capabilities_type()
    check(ctypes.sizeof(caps_type) == 76 and caps_type.AoAc.offset == 20
          and caps_type.SystemBatteriesPresent.offset == 30,
          "the power capabilities structure is 76 bytes, with the standby "
          "flag at byte 20 and the battery flag at byte 30")
    check(live._power_capabilities() != (None, None) if live.windows else True,
          "the power capabilities of this machine are read, which a "
          "structure of the wrong size cannot do")
    check(live.virtual_machine() in (True, False, None),
          "the virtual machine question answers yes, no or unknown")

    # The same reads with the platform switched off, so both hosts walk the
    # branch the other one takes.
    offline = Env()
    offline.windows = False
    check(offline.elevated() is False and offline.reg(PRO_REG_KEY, "x") is None
          and offline.reg_subkeys(PRO_REG_KEY) == []
          and offline.processes("ArcGISPro.exe") is None
          and offline.network_drives() == []
          and offline.memory() == (None, None)
          and offline.power_plan() == (None,) * 6
          and offline.virtual_machine() is None,
          "off Windows every Windows read answers absence, never a guess")
    check(offline.defender_preferences()[0] is None
          and offline.nic_power()[1] and offline.smb_client()[1]
          and offline.events("System", "*", 1)[1],
          "and the PowerShell and event log reads answer a reason, not an "
          "empty result")
    ghost = Env()
    ghost.windows = True
    ghost.powershell = "prostall-no-such-program"
    ghost.wevtutil = "prostall-no-such-program"
    check(ghost._powershell_json("1")[1] and ghost.events("System", "*",
                                                          1)[1],
          "a reader program that is not installed is a reason, not a "
          "traceback and not an empty answer")
    check(live.reg_subkeys(r"HKCU\Software\prostall-nothing-here") == [],
          "a registry key that is not there lists no subkeys")

    data, reason = live._powershell_json("ConvertTo-Json -InputObject @(7)")
    check((data is None) != (reason is None),
          "a PowerShell read answers data or a reason, never both and never "
          "neither")
    check(live._powershell_json("throw 'prostall'")[1],
          "a script that throws is a reason, not an empty answer")
    check(live._powershell_json("Write-Output 'not json'")[1],
          "and output that is not JSON is a reason too")
    for name in ("defender_preferences", "nic_power", "smb_client"):
        data, reason = getattr(live, name)()
        check((data is None) != (reason is None),
              "the %s read on this machine answers data or a reason" % name)
    # DL-04 through its three sources, with the provider cmdlets replaced by
    # stand-ins that fail the way a standard user's session does. This runs
    # the real script text.
    nic_stubs = (
        "$CimThrows = %s; "
        "function Get-NetAdapter { param([switch]$Physical) "
        "foreach ($n in 'A','B','C','D','E','F') { [pscustomobject]@{ "
        "Name = $n; Status = 'Up'; InterfaceDescription = 'nic ' + $n; "
        "PnPDeviceID = 'pci\\ven_' + $n.ToLower() + '&dev_1\\4&1'; "
        "InterfaceGuid = '{' + $n + '-GUID}' } } "
        "[pscustomobject]@{ Name = 'Z'; Status = 'Disconnected' } }; "
        "function Get-NetAdapterPowerManagement { param($Name, $ErrorAction) "
        "if ($Name -eq 'A') { [pscustomobject]@{ "
        "AllowComputerToTurnOffDevice = 'Disabled' } } else { "
        "throw 'A device attached to the system is not functioning' } }; "
        "function Get-CimInstance { param($Namespace, $ClassName, "
        "$ErrorAction) if ($CimThrows) { throw 'Access denied' }; "
        "[pscustomobject]@{ InstanceName = 'PCI\\VEN_B&DEV_1\\4&1_0'; "
        "Enable = $true }; [pscustomobject]@{ "
        "InstanceName = 'PCI\\VEN_F&DEV_1\\4&1_0'; Enable = $false } }; "
        "function Get-ChildItem { [CmdletBinding()] param($LiteralPath) "
        "Write-Error 'Requested registry access is not allowed'; "
        "'k0','k1','k2' | ForEach-Object { [pscustomobject]@{ PSPath = $_ } } "
        "}; "
        "function Get-ItemProperty { param($LiteralPath, $ErrorAction) "
        "switch ($LiteralPath) { "
        "'k0' { [pscustomobject]@{ NetCfgInstanceId = '{c-guid}'; "
        "PnPCapabilities = 280 } } "
        "'k1' { [pscustomobject]@{ NetCfgInstanceId = '{d-guid}'; "
        "PnPCapabilities = 256 } } "
        "default { [pscustomobject]@{ DriverDesc = 'x' } } } }; ")
    nic_states = []
    for throws in ("$false", "$true"):
        data, reason = live._powershell_json(nic_stubs % throws
                                             + NIC_POWER_SCRIPT)
        nic_states.append(None if reason else
                          dict([(r["name"], r["state"]) for r in data]))
    if live.windows:
        check(nic_states[0] == {"A": "Disabled", "B": "Enabled",
                                "C": "Disabled", "D": "Default", "E": None,
                                "F": "Disabled"},
              "each adapter is read from the first source that answers: the "
              "provider, then WMI matched by device id in any case, then the "
              "class key matched by interface guid even though one of its "
              "subkeys refuses a standard user, and a down adapter is left "
              "out  <-- pinned defect")
        check(nic_states[1] == {"A": "Disabled", "B": None, "C": "Disabled",
                                "D": "Default", "E": None, "F": None},
              "and when WMI throws, the class key still answers, and the "
              "adapters only WMI knew are unreadable, not Pass or Warn")
    else:
        check(nic_states == [None, None],
              "off Windows the DL-04 script is not run")
    check(live.events("Prostall-No-Such/Log", "*", 1)[1],
          "a log that does not exist is an error, not an empty timeline  "
          "<-- pinned defect")
    text, reason = live.events("Application", "*[System[EventID=999999]]", 1)
    check(parse_events(text) == [] if reason is None else bool(reason),
          "a query nothing matches is an empty list where the log can be "
          "read, and a reason where it cannot")

    zroot = tempfile.mkdtemp(prefix="prostall-zip-")
    try:
        import zipfile
        good_zip = os.path.join(zroot, "Roads.aprx")
        archive = zipfile.ZipFile(good_zip, "w")
        try:
            for name, body in aprx_texts(".", "Roads.gdb", 30):
                archive.writestr(name, body)
            archive.writestr("thumbnail.png", "not read")
        finally:
            archive.close()
        texts, truncated, reason = live.read_zip_json(good_zip)
        check(len(texts) == 3 and truncated is False and reason is None,
              "a real project-shaped zip yields its three JSON entries and "
              "skips the image")
        check(len(scan_aprx(good_zip, texts, [])["refresh"]) == 1,
              "and the refresh timer is found in what was read from disk")
        check(live.read_zip_json(good_zip, max_entries=1)[1] is True,
              "an entry cap that is reached says the read was capped")
        check(live.read_zip_json(good_zip, max_entry=1)[:2] == ([], True),
              "an entry over the size cap is not read, and the read says so")
        check(live.read_zip_json(good_zip, max_total=1)[1] is True,
              "and so is one that would take the total past its cap")
        not_zip = os.path.join(zroot, "old.aprx")
        handle = io.open(not_zip, "w", encoding="utf-8")
        handle.write("not a zip")
        handle.close()
        check(live.read_zip_json(not_zip)[2],
              "a project file that is not a zip is a reason, not an empty "
              "project")
        for n in range(3):
            io.open(os.path.join(zroot, "f%d.txt" % n), "w").close()
        elapsed, entries, reason = live.time_listdir(zroot)
        check(entries == 5 and elapsed >= 0 and reason is None,
              "a real folder is listed and timed")
        check(live.time_listdir(zroot, limit=2)[1] == 2,
              "and the listing stops at its limit")
        gone = live.time_listdir(os.path.join(zroot, "nope"))
        check(gone[0] is None and gone[2],
              "a folder that cannot be listed has no time, only a reason")
        check(isinstance(attempt(int, "x"), ValueError)
              and attempt(int, "7") == 7,
              "the guard around a call returns what it raised")
        deflated = os.path.join(zroot, "Deflated.aprx")
        archive = zipfile.ZipFile(deflated, "w", zipfile.ZIP_DEFLATED)
        try:
            archive.writestr("GISProject.json", json.dumps(
                {"type": "CIMGISProject", "layers": list(range(4000))}))
        finally:
            archive.close()
        check(live.read_zip_json(deflated)[2] is None
              and len(live.read_zip_json(deflated)[0]) == 1,
              "a deflated project file reads cleanly before it is damaged")
        pristine = io.open(deflated, "rb").read()
        central = pristine.index(b"PK\x01\x02")

        def damaged(name, edit):
            blob = bytearray(pristine)
            edit(blob)
            path = os.path.join(zroot, name)
            handle = io.open(path, "wb")
            handle.write(bytes(blob))
            handle.close()
            return attempt(live.read_zip_json, path)

        def flip(blob):
            blob[30 + len("GISProject.json") + 8] ^= 0xFF

        def bad_crc(blob):
            struct.pack_into("<I", blob, central + 16, 1)

        def encrypted(blob):
            blob[central + 8] |= 1

        def unknown_method(blob):
            struct.pack_into("<H", blob, central + 10, 99)

        for number, (label, edit) in enumerate((("a flipped byte in the deflate stream", flip),
                            ("a wrong checksum", bad_crc),
                            ("an encrypted member", encrypted),
                            ("a compression method zipfile cannot read",
                             unknown_method))):
            outcome = damaged("d%d.aprx" % number, edit)
            check(isinstance(outcome, tuple) and outcome[0] == []
                  and outcome[1] is False and bool(outcome[2]),
                  "%s is a reason for that project, not an exception  "
                  "<-- pinned defect" % label)
        def reason_of(outcome):
            return (outcome[2] if isinstance(outcome, tuple)
                    else "raised %s" % type(outcome).__name__)

        check(reason_of(damaged("dflip.aprx", flip)).split(":")[0]
              in ("error", "BadZipFile"),
              "and a damaged deflate stream names its error class")
        real_read = zipfile.ZipFile.read
        for failure in (EOFError("ended before the end-of-stream marker"),
                        OSError("the cloud file could not be recalled")):
            def failing_read(self, name, pwd=None, _failure=failure):
                raise _failure
            zipfile.ZipFile.read = failing_read
            try:
                outcome = attempt(live.read_zip_json, good_zip)
            finally:
                zipfile.ZipFile.read = real_read
            check(reason_of(outcome).startswith(type(failure).__name__),
                  "a read that dies with %s is a reason, not an exception  "
                  "<-- pinned defect" % type(failure).__name__)
        check(reason_of(damaged("dmeth.aprx", unknown_method)).startswith(
            "NotImplementedError"),
            "and an unknown method is a NotImplementedError, named as one")
        check(reason_of(damaged("denc.aprx", encrypted)).startswith(
            "RuntimeError"),
              "and an encrypted member is a RuntimeError, named as one")
        flipped = os.path.join(zroot, "dflip.aprx")
        mixed = attempt(probe_aprx, live, {"pro_running": False, "recent": [
            (flipped, "t", "LOCAL"), (good_zip, "t", "LOCAL")]})
        check(isinstance(mixed, dict) and mixed["status"] == "Warn"
              and "refresh" in mixed["result"]
              and flipped in _join(mixed["observed"])
              and "unreadable" in _join(mixed["observed"]),
              "one damaged project among two is reported, and the other is "
              "still read and its refresh timer found  <-- pinned defect")
        sample = os.path.join(zroot, "sample.bin")
        handle = io.open(sample, "wb")
        handle.write(b"0123456789")
        handle.close()
        check(live.read_bytes(sample, 4) == b"0123"
              and live.read_bytes(os.path.join(zroot, "nope.bin"), 4) is None,
              "a file is read up to the limit, and a missing one is None")
        seen = live.stat_file(sample)
        check(seen is not None and seen[0] > 0
              and live.stat_file(os.path.join(zroot, "nope.bin")) is None,
              "a file is stat-ed for its time and attributes, and a missing "
              "one is None")
    finally:
        shutil.rmtree(zroot, ignore_errors=True)

    # The stand-in must record an unreadable folder the way Env.scan does.
    scan_root = tempfile.mkdtemp(prefix="prostall-scan-")
    real_walk = os.walk

    def denied_walk(top, onerror=None, **kwargs):
        onerror(OSError(5, "Access is denied", top))
        return iter(())

    os.walk = denied_walk
    try:
        real_lines = live.scan(scan_root)[1]
    finally:
        os.walk = real_walk
        shutil.rmtree(scan_root, ignore_errors=True)
    fake_lines = FakeEnv(tree={scan_root: []},
                         unreadable=[scan_root]).scan(scan_root)[1]

    def error_shape(lines):
        return [re.sub(r"\[(?:Errno|WinError) \d+\]", "[E]", l) for l in lines]

    check(len(real_lines) == 1 and error_shape(real_lines)
          == error_shape(fake_lines),
          "an unreadable folder is recorded as the path, then the OSError "
          "text, by both the real scan and the stand-in's  <-- pinned defect")
    check(scan_root in fake_lines[0],
          "and the stand-in keeps the path as it was given, not lower-cased")

    # --------------------------------------------- the whole tool, on this box
    print("-" * 70)
    print("the tool end to end on the machine running this, read-only")
    def captured_probes(fn):
        """captured(fn), plus every host a tcp probe was attempted on."""
        hosts = []
        real_tcp = Env.tcp
        Env.tcp = lambda self, host, port, timeout_ms: (
            hosts.append(host), (None, 0, "not probed by the self-test"))[1]
        try:
            (result, printed) = captured(fn)
        finally:
            Env.tcp = real_tcp
        return result, printed, hosts

    code, printed, json_probes = captured_probes(lambda: main(["--json"]))
    check(json_probes == [],
          "the live run attempts no tcp probe: no host is named, so no "
          "packet is sent  <-- pinned defect")
    check(code in (0, 1, 2, 3),
          "a real run exits 0, 1, 2 or 3, whatever this machine turns out to "
          "be")
    live_document = json.loads(printed)
    check(live_document["prostall"] == 2,
          "the JSON it prints carries report version 2, the number a diff "
          "against a known-good workstation is taken at: comparing it to the "
          "constant that defines it would hold for any value")
    check(len(live_document["checks"]) == len(expected_run),
          "and one record per registered check, on a real machine too")
    check(live_document["applied"] == [],
          "a plain run applies nothing to the machine it is run on  "
          "<-- pinned defect")
    live_offenders = [c["id"] for c in live_document["checks"]
                      if c["status"] in DETERMINED
                      and says_unmeasured(c["observed"])]
    check(live_offenders == [],
          "and not one record of a real run pairs a verdict with text saying "
          "it measured nothing  <-- pinned defect")

    report_dir = tempfile.mkdtemp(prefix="prostall-live-report-")
    try:
        code, printed, report_probes = captured_probes(
            lambda: main(["--report", os.path.join(report_dir, "out"),
                          "--verbose", "--no-open"]))
        check(report_probes == [],
              "the live --report run probes no host either")
        written = sorted(os.listdir(os.path.join(report_dir, "out")))
        check(len(written) == 3,
              "--report writes exactly three files, and creates the directory")
        check("report :" in printed, "and names both of them on the console")
        json_name = [n for n in written if n.endswith(".json")][0]
        handle = io.open(os.path.join(report_dir, "out", json_name),
                         encoding="utf-8")
        report_document = json.load(handle)
        handle.close()
        has_dataloss_step = [c["id"] for c in report_document["checks"]
                             if c["status"] in ("Fail", "Warn") and c["fix"]
                             and c["dataloss"]] != []
        check(("They can cause lost edits:" in printed) is has_dataloss_step,
              "the lost-edits heading is printed exactly when a data-loss step "
              "exists, whatever this machine turns out to be  "
              "<-- pinned defect")
    finally:
        shutil.rmtree(report_dir, ignore_errors=True)

    # ---------------------------------------- what the first review round found
    print("-" * 70)
    print("a verdict needs a measurement: the first review round")
    import ctypes
    import runpy
    import subprocess
    import types

    # A usage error is 64. argparse exits 2, and 2 means lost edits.
    for argv in (["--ap"], ["--bogus"], ["--timeout", "abc"],
                 ["--sde-port", "x"]):
        code, _out, err = run_main(argv)
        check(code == 64 and "usage" in err,
              "%s is a usage error, exit 64 and never the lost-edits code 2  "
              "<-- pinned defect" % " ".join(argv))
    check(run_main(["--help"])[0] == 0, "and --help still exits 0")

    # A host name is a host name.
    check(host_problem("gisdb01") is None
          and host_problem("gis.example.org") is None
          and host_problem("::1") is None,
          "a plain name, a dotted name and an IPv6 literal are hosts")
    for bad in ("https://gis.example.org/portal", "gis.example.org/portal",
                "gis example", "user@host", "", "   "):
        check(host_problem(bad),
              "%r is not a host name  <-- pinned defect" % bad)
    code, _out, err = run_main(["--portal", "https://gis.example.org/portal"])
    check(code == 64 and "--portal" in err,
          "a URL pasted as a host is refused with exit 64, and the message "
          "names the flag, rather than probed and reported as a failure")
    check(run_main(["--sde-server", ""])[0] == 64,
          "so is an empty host name")

    # A name that never resolved says nothing about the server.
    real_getaddrinfo = socket.getaddrinfo

    def no_such_name(*args, **kwargs):
        raise socket.gaierror(11001, "getaddrinfo failed")

    socket.getaddrinfo = no_such_name
    try:
        unresolved = live.tcp("gisdb01", 1433, 1000)
    finally:
        socket.getaddrinfo = real_getaddrinfo
    check(unresolved[0] is None and "did not resolve" in unresolved[2],
          "a host name that does not resolve is open=None with the reason, "
          "not open=False  <-- pinned defect")
    check(live.tcp("a" * 70 + ".example", 1433, 1000)[0] is None,
          "and so is a name no resolver can encode")
    gone_host = decide_tcp("DL-10", "Network", "t", "gisdb01", 1433,
                           (None, 3, "the name did not resolve: x"), 250, "i",
                           "f", dataloss=True)
    check(gone_host["status"] == "Info" and gone_host["measured"] is False
          and make_check(**gone_host)["status"] == "Info",
          "an unresolved name is Info and unmeasured: DL-10 is a data-loss "
          "check, and a Fail on a typo blamed a server nobody reached  "
          "<-- pinned defect")
    check(act_first([make_check(**gone_host)]) == [],
          "so it never reaches the act-first list")
    typo = fake_healthy()
    typo._tcp["gisdb"] = (None, 5, "the name did not resolve: x")
    typo_run = run(typo, opts_with(sde_server="gisdb"))
    check(by_id(typo_run["checks"], "DL-10")["status"] == "Info"
          and "DL-10" not in typo_run["act_first"]
          and exit_code(typo_run["checks"]) == 0,
          "in a whole run the unresolved name leaves the exit code alone")

    ghost = fake_healthy()
    check(ghost.tcp("nowhere", 1433, 250)[0] is None
          and ghost.resolve("nowhere")[0] is None
          and "did not resolve" in ghost.tcp("nowhere", 1433, 250)[2],
          "the stand-in answers one unknown name the way Env does: tcp says "
          "open=None, never a closed port, and resolve agrees  "
          "<-- pinned defect")
    ghost_run = run(ghost, opts_with(sde_server="nowhere"))
    check(by_id(ghost_run["checks"], "DL-10")["status"] == "Info"
          and "DL-10" not in ghost_run["act_first"],
          "so a test that names a server it never configured gets Info "
          "and not a data-loss Fail  <-- pinned defect")
    ghost._dns["gisdb2"] = (["10.0.0.5"], 3, None)
    check(ghost.tcp("gisdb2", 1433, 250)[0] is False
          and ghost.tcp("gisdb2", 1433, 250)[1] == 250,
          "a name that does resolve, with nothing listening, is a closed "
          "port with the whole timeout spent")
    refused = decide_tcp("DL-10", "Network", "t", "h", 1433,
                         (False, 5, "refused"), 250, "i", "f")
    check(refused["status"] == "Fail",
          "while a host that resolved and refused the connection still fails")

    # Every address a name resolves to is tried, inside one deadline.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    good_port = listener.getsockname()[1]

    def two_addresses(*args, **kwargs):
        # Port 0 refuses at once on both hosts, so the shared deadline is not
        # spent on the first address.
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 ("127.0.0.1", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 ("127.0.0.1", good_port))]

    socket.getaddrinfo = two_addresses
    try:
        second = live.tcp("twoaddresses.example", good_port, 3000)
    finally:
        socket.getaddrinfo = real_getaddrinfo
        listener.close()
    check(second[0] is True,
          "a name with two addresses is tried on both: the first one "
          "refusing does not end the probe")

    def listen_on(family, address):
        """A listening socket, or None where the host cannot bind it."""
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.bind(address)
            sock.listen(1)
        except OSError:
            sock is None or sock.close()
            return None
        return sock

    check(listen_on(socket.AF_INET, ("::1", 0)) is None,
          "a listener that cannot bind answers None")
    six = listen_on(socket.AF_INET6, ("::1", 0))
    six_open = (six is not None
                and live.tcp("::1", six.getsockname()[1], 2000)[0])
    six is None or six.close()
    check(six is None or six_open is True,
          "an IPv6 literal is probed where this host has an IPv6 loopback, "
          "and the check is vacuous where it has none")

    # DL-12: a process list nobody could read is not a closed Pro.
    winenv = Env()
    winenv.windows = True
    real_check_output = subprocess.check_output

    def tasklist_says(out):
        def fake(*args, **kwargs):
            return out
        return fake

    def tasklist_fails(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "tasklist")

    tasklist_args = []

    def tasklist_logs(out):
        def fake(*args, **kwargs):
            tasklist_args.append(args[0])
            return out
        return fake

    winenv.session_id = lambda: 1
    try:
        subprocess.check_output = tasklist_logs(
            b'"ArcGISPro.exe","9120","Console","1","2,100,480 K"\r\n'
            b'"ArcGISPro.exe","7788","RDP-Tcp#3","2","1,000 K"\r\n'
            b'"other.exe","7","Console","1","10 K"\r\n')
        running = winenv.processes("ArcGISPro.exe")
        subprocess.check_output = tasklist_says(
            b"INFO: No tasks are running which match the specified "
            b"criteria.\r\n")
        none_running = winenv.processes("ArcGISPro.exe")
        subprocess.check_output = tasklist_says(
            b'INFORMATION: Es werden keine Aufgaben ausgef\xc3\xbchrt.\r\n'
            b'"ARCGISPRO.EXE","55","Konsole","1","9 K"\r\n')
        localized = winenv.processes("ArcGISPro.exe")
        subprocess.check_output = tasklist_says(
            b'"ArcGISPro.exe","7788","RDP-Tcp#3","2","1,000 K"\r\n')
        other_session_only = winenv.processes("ArcGISPro.exe")
        winenv.session_id = lambda: None
        subprocess.check_output = tasklist_says(
            b'"ArcGISPro.exe","9120","Console","1","2,100,480 K"\r\n')
        no_session = winenv.processes("ArcGISPro.exe")
        winenv.session_id = lambda: 1
        subprocess.check_output = tasklist_fails
        unreadable_list = winenv.processes("ArcGISPro.exe")
        subprocess.check_output = tasklist_says(
            b"Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  "
            b"(Balanced)\r\n")
        winenv._oem_codec = lambda: "cp850"
        plan_read = winenv._powercfg_scheme()
        subprocess.check_output = tasklist_says(
            b"Energieschema-GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  "
            b"(H\x94chstleistung (Dock))\r\n")
        plan_german = winenv._powercfg_scheme()
        subprocess.check_output = tasklist_says(
            b"381b4222-f694-41f0-9685-ff5bb260df2e\r\n")
        plan_bare = winenv._powercfg_scheme()
        subprocess.check_output = tasklist_says(b"nothing useful\r\n")
        plan_unparsed = winenv._powercfg_scheme()
        subprocess.check_output = tasklist_fails
        plan_failed = winenv._powercfg_scheme()
    finally:
        subprocess.check_output = real_check_output
        del winenv.session_id
    check(running == ["ArcGISPro.exe 9120 Console 1 2,100,480 K"],
          "a tasklist line for a running Pro in this session is read, and "
          "the other process is not")
    check(other_session_only == [],
          "a Pro running in another user's session is not this editor's Pro: "
          "on a terminal server it blocked every check and fix  "
          "<-- pinned defect")
    check(no_session is None,
          "a session number that cannot be read is an unreadable list, not "
          "every session's Pro  <-- pinned defect")
    check(localized == ["ARCGISPRO.EXE 55 Konsole 1 9 K"]
          and tasklist_args[0][-3:] == ["/FO", "CSV", "/NH"],
          "the rows are CSV and matched by column, so a localized header or "
          "a localized no-tasks message neither hides a running Pro nor "
          "invents one  <-- pinned defect")
    check(none_running == [],
          "and tasklist finding none is an empty list: Pro is closed")
    check(unreadable_list is None,
          "while tasklist failing is None, not an empty list  "
          "<-- pinned defect")
    check(plan_read == ("381b4222-f694-41f0-9685-ff5bb260df2e", "Balanced"),
          "the fallback reads the active power scheme from powercfg")
    check(plan_german == ("381b4222-f694-41f0-9685-ff5bb260df2e",
                          u"H\u00f6chstleistung (Dock)"),
          "a localized label is skipped, the accent in the name is decoded "
          "from the console code page, and a name with parentheses is kept "
          "whole  <-- pinned defect")
    check(plan_bare == ("381b4222-f694-41f0-9685-ff5bb260df2e", ""),
          "a guid with no name is a guid with an empty name")
    check(plan_unparsed == (None, None) and plan_failed == (None, None),
          "and a powercfg answer that is not a scheme, or that failed, is "
          "unread")
    check(live._oem_codec().startswith("cp") if live.windows else True,
          "the console code page is named for the codec")
    winenv._powercfg_scheme = lambda: ("g2", "n2")
    winenv._power_capabilities = lambda: (False, True)
    winenv._power_scheme = lambda: ("g", "n", 1, "o")
    check(winenv.power_plan() == ("g", "n", 1, False, True, "o"),
          "the power plan is powrprof's scheme with the capabilities added")
    winenv._power_scheme = lambda: None
    check(winenv.power_plan() == ("g2", "n2", None, False, True, None),
          "and powercfg's guid and name, with no processor class, when "
          "powrprof gives nothing")
    # The powrprof reads, against a stand-in library: the failure branches
    # cannot be made to happen on a real machine.
    import uuid

    class PowerDll(object):
        """What powrprof and kernel32 answer, one field per call."""

        def __init__(self, scheme=0, name_rc=0, ac_rc=0, ac_value=1,
                     overlay="ded574b5-45a0-4f42-8737-46345c09c238",
                     caps_rc=0, aoac=0, battery=1):
            self.guid = uuid.UUID("8ae61178-2c55-43f2-afb2-f83725823657")
            self.name = (u"optimizerDuck PowerPlan".encode("utf-16-le")
                         + b"\0\0")
            self.scheme, self.name_rc, self.ac_rc = scheme, name_rc, ac_rc
            self.ac_value, self.caps_rc = ac_value, caps_rc
            self.aoac, self.battery = aoac, battery
            self.freed = []
            if overlay is not False:
                self.PowerGetEffectiveOverlayScheme = (
                    lambda arg: self._put(arg, overlay))

        def _put(self, arg, text):
            target = getattr(arg, "_obj", None) or arg.contents
            ctypes.memmove(ctypes.addressof(target),
                           uuid.UUID(text or "0" * 32).bytes_le, 16)
            return 0

        def PowerGetActiveScheme(self, root, arg):
            if self.scheme:
                return self.scheme
            self.held = arg._obj._type_()
            arg._obj.contents = self.held
            return self._put(ctypes.pointer(self.held), str(self.guid))

        def LocalFree(self, pointer):
            self.freed.append(pointer)

        def PowerReadFriendlyName(self, root, scheme, a, b, buffer, size):
            size._obj.value = len(self.name)
            if buffer is None:
                return 234
            ctypes.memmove(buffer, self.name, len(self.name))
            return self.name_rc

        def PowerReadACValueIndex(self, root, scheme, sub, setting, value):
            value._obj.value = self.ac_value
            return self.ac_rc

        def CallNtPowerInformation(self, level, a, b, arg, size):
            arg._obj.AoAc = self.aoac
            arg._obj.SystemBatteriesPresent = self.battery
            return self.caps_rc

    real_windll = getattr(ctypes, "WinDLL", None)

    def with_dll(dll, call):
        ctypes.WinDLL = lambda name: dll
        try:
            return call()
        finally:
            if real_windll is None:
                del ctypes.WinDLL
            else:
                ctypes.WinDLL = real_windll

    raw = Env()
    dll = PowerDll()
    check(with_dll(dll, raw._power_scheme)
          == (duck_power[0], duck_power[1], 1, POWER_OVERLAY_BEST)
          and len(dll.freed) == 1,
          "the active scheme is read as guid, utf-16 name, processor class "
          "and power mode overlay, and the guid pointer is freed")
    check(with_dll(PowerDll(overlay=None), raw._power_scheme)[3] is None
          and with_dll(PowerDll(overlay=False), raw._power_scheme)[3]
          is None,
          "an all-zero overlay and a Windows without the call are both no "
          "overlay")
    check(with_dll(PowerDll(ac_rc=5), raw._power_scheme)[2] is None
          and with_dll(PowerDll(name_rc=5), raw._power_scheme)[1] is None,
          "a processor class or a name that cannot be read is None, and the "
          "rest of the scheme is still returned")
    check(with_dll(PowerDll(scheme=5), raw._power_scheme) is None
          and with_dll(None, raw._power_scheme) is None,
          "an active scheme that cannot be read, or a library that is not "
          "there, is None, not a traceback")
    check(with_dll(PowerDll(aoac=1, battery=0), raw._power_capabilities)
          == (True, False)
          and with_dll(PowerDll(aoac=0, battery=1),
                       raw._power_capabilities) == (False, True),
          "the standby model and the battery flag come from named fields")
    check(with_dll(PowerDll(caps_rc=-1073741789), raw._power_capabilities)
          == (None, None)
          and with_dll(None, raw._power_capabilities) == (None, None),
          "capabilities that cannot be read are (None, None)")
    unknown = decide_pro_running(None)
    check(unknown["status"] == "Info" and unknown["measured"] is False
          and unknown["dataloss"] is True
          and make_check(**unknown)["status"] == "Info",
          "an unreadable process list makes DL-12 Info and unmeasured  "
          "<-- pinned defect")
    unknown_pro = fake_sick()
    unknown_pro._procs = None
    unknown_run = run(unknown_pro, opts_with(apply=True))
    check(by_id(unknown_run["checks"], "DL-12")["status"] == "Info"
          and "DL-12" not in unknown_run["act_first"],
          "in a whole run the unreadable list is Info and not an act-first "
          "finding")
    check(unknown_pro.zip_reads == []
          and by_id(unknown_run["checks"], "PF-22")["status"] == "Info",
          "and no project file is opened off a Pro nobody could see  "
          "<-- pinned defect")
    check([r["id"] for r in unknown_run["applied"]] == ["AP-02"]
          and [n for n in unknown_run["notes"]
               if n.startswith("refused [AP-01]")],
          "and the cache fix is refused by name, because only a Pass from "
          "DL-12 lets it run  <-- pinned defect")
    check(unknown_pro.isdir(r"C:\Users\editor\AppData\Local\ESRI"
                            r"\Local Caches"),
          "the cache folder was not renamed")
    gated_info = [make_check("PF-08", "c", "t", "Info", "read")]
    allowed, why = apply_gate(gated_info, "PF-08", False)
    check(allowed is False and "healthy" not in why and "Info" in why,
          "a check that is Info is not called already healthy: only a Pass "
          "is  <-- pinned defect")

    # DL-13: SMB events alone are not a Pro hang.
    smb_row = ("2026-09-02 14:29:55",
               "SMB client connectivity event 30999, level 3, uninterpreted")
    pro_row = ("2026-09-02 14:31:07",
               "ArcGIS Pro hung and was ended (Application Hang 1002)")
    smb_only = decide_events([smb_row], [], 3, [])
    check(smb_only["status"] == "Info" and smb_only["dataloss"] is True
          and "Pro hangs" not in smb_only["title"]
          and act_first([make_check(**smb_only)]) == [],
          "an SMB-only timeline is Info and stays out of the act-first "
          "list: its Warn said Pro hangs on a laptop that was off the VPN  "
          "<-- pinned defect")
    check("SMB client connectivity event 30999" in _join(smb_only["observed"]),
          "and the SMB event is still listed")
    check(decide_events([smb_row, pro_row], [], 3, [])["status"] == "Warn",
          "an SMB event beside a Pro hang still warns")
    smb_env = fake_sick()
    smb_env._admin = True   # only an elevated run reads the SMB log
    smb_env._events = {
        "Application": (event_xml(), None), "System": (event_xml(), None),
        "Microsoft-Windows-SMBClient/Connectivity": (event_xml(
            ("Microsoft-Windows-SMBClient", 30999, "2026-09-02T14:29:55",
             [r"\\files\gis"], 3)), None)}
    smb_run = run(smb_env, opts_with())
    check(by_id(smb_run["checks"], "DL-13")["status"] == "Info"
          and "DL-13" not in smb_run["act_first"],
          "in a whole run an SMB-only log leaves DL-13 out of the act-first "
          "list")
    check(SMB_EVENT_PREFIX in _join(by_id(smb_run["checks"], "DL-13")
                                    ["observed"]),
          "and that run did read the SMB log, so the test is not vacuous")
    vm_env = fake_healthy()
    vm_env._events = {
        "Application": (event_xml(), None),
        "System": (event_xml((LOW_VM_PROVIDER, 2004, "2026-09-02T14:29:55",
                              [("Process_0_Name", "ArcGISPro.exe")], 3)),
                   None),
        "Microsoft-Windows-SMBClient/Connectivity": (event_xml(), None)}
    vm_env._mem = (31.73, 12.0)
    vm_run = run(vm_env, opts_with())
    check(by_id(vm_run["checks"], "DL-13")["status"] == "Warn"
          and by_id(vm_run["checks"], "PF-12")["status"] == "Warn"
          and "1 low virtual memory event(s)"
          in by_id(vm_run["checks"], "PF-12")["result"],
          "in a whole run the DL-13 count of event 2004 reaches PF-12, "
          "because DL-13 runs first")
    quiet_run = run(fake_healthy(), opts_with())
    check("not read" not in by_id(quiet_run["checks"], "PF-12")["observed"]
          .split("Low virtual memory events")[1].split("\n")[0],
          "and a quiet System log gives PF-12 a count, not a not-read")
    forty = [("2026-09-01 00:%02d:00" % n, "e%d" % n) for n in range(40)]
    check("more event(s)" not in
          _join(decide_events(forty, [], 3, [])["observed"]),
          "exactly forty events list with no remainder line")
    check("1 more event(s) not listed" in _join(decide_events(
        forty + [("2026-09-02 00:00:00", "e40")], [], 3, [])["observed"]),
        "and forty-one list forty and count one")
    smb_log = "Microsoft-Windows-SMBClient/Connectivity"
    for level, listed in ((0, False), (1, True), (2, True), (3, True),
                          (4, False), (5, False)):
        check((classify_event(smb_log, ev("Microsoft-Windows-SMBClient",
                                          30999, level=level))
               is not None) is listed,
              "an SMB event at level %d is %s" % (level, "listed" if listed
                                                  else "left out"))
    check(classify_event("System", ev("Some-Other-Provider", 41)) is None
          and classify_event("System",
                             ev("Microsoft-Windows-Kernel-Power", 42)) is None
          and classify_event("System", ev("EventLog", 41)) is None
          and classify_event("System", ev("Some-Other-Provider", 6008))
          is None,
          "a restart or shutdown event is matched on the provider as well as "
          "the id, in both directions  <-- pinned defect")

    # PF-03: a partial reading is not a Pass, and the cap is stated.
    shares = [(r"\\files\g%d\p.aprx" % n, "t", "NETWORK") for n in range(4)]
    share_env = FakeEnv(listing={r"\\files\g0": (40, 3, None),
                                 r"\\files\g1": (60, 3, None)})
    share_record = probe_share_latency(share_env, {"recent": shares})
    check(share_record["status"] == "Pass"
          and "2 more share folder(s)" in _join(share_record["observed"]),
          "four share folders, two timed: the report says two were not  "
          "<-- pinned defect")
    half_env = FakeEnv(listing={r"\\files\g0": (40, 3, None)})
    check(probe_share_latency(half_env, {"recent": shares})["status"]
          == "Info",
          "and in a probe, one folder fast and the next unreachable is Info")
    nothing_listed = decide_share_latency([("a", None, 0, "path not found")])
    check("path not found" in _join(nothing_listed["observed"])
          and "not measured" in _join(nothing_listed["observed"]),
          "a share nobody could list names the reason and says it was not "
          "measured")

    # PF-22: the cap is stated, and unreadable text names its cause.
    many = fake_healthy()
    many_recent = [(r"C:\Users\editor\Documents\ArcGIS\Projects\P%d.aprx" % n,
                    "t", "LOCAL") for n in range(8)]
    many_record = probe_aprx(many, {"pro_running": False,
                                    "recent": many_recent})
    check(len(many.zip_reads) == APRX_MAX_PROJECTS
          and "5 older recent project(s) were not read"
          in _join(many_record["observed"]),
          "eight recent projects, three read: the report says five were not  "
          "<-- pinned defect")
    check("no JSON document" in _join(decide_aprx(
        "closed", [project(parsed=0)])["observed"])
        and "locked" in _join(decide_aprx(
            "closed", [{"path": "x", "error": "locked"}])["observed"]),
        "a project with no JSON and one that could not be opened each name "
        "their own cause")
    first_doc = scan_aprx(r"C:\P\a.aprx", [
        ("a.json", json.dumps({"defaultFolder": r"C:\One"})),
        ("b.json", json.dumps({"defaultFolder": r"C:\Two"}))], [])
    check(first_doc["home"][1] == r"C:\One",
          "when two documents name a home folder, the first one wins")

    # Mapped drives were never classified: no caller supplied them.
    check(scan_aprx(r"C:\P\a.aprx", aprx_texts(".", r"Z:\g.gdb", 0), [],
                    ["Z:"])["gdb"][2] == "NETWORK"
          and scan_aprx(r"C:\P\a.aprx", aprx_texts(".", r"Z:\g.gdb", 0),
                        [])["gdb"][2] == "LOCAL",
          "a default geodatabase on a mapped drive is a share once the drive "
          "letters are supplied, and local when they are not")

    class _MappedKernel(object):
        def GetLogicalDrives(self):
            return (1 << 2) | (1 << 25)

        def GetDriveTypeW(self, root):
            return 4 if root.startswith("Z") else 3

    class _BrokenWindll(object):
        @property
        def kernel32(self):
            raise OSError("no kernel32")

        @property
        def shell32(self):
            raise OSError("no shell32")

    absent = object()

    def with_windll(fake, fn):
        """fn() with ctypes.windll replaced, then put back exactly as it was.

        ctypes has no windll off Windows, so the restore removes the name
        when there was none. Written without a branch so both hosts run the
        same lines.
        """
        saved = vars(ctypes).get("windll", absent)
        ctypes.windll = fake
        try:
            return fn()
        finally:
            vars(ctypes).pop("windll", None)
            vars(ctypes).update(
                dict([("windll", saved)][:int(saved is not absent)]))

    check(with_windll(types.SimpleNamespace(kernel32=_MappedKernel()),
                      winenv.network_drives) == ["Z:"],
          "GetDriveTypeW answering DRIVE_REMOTE (4) makes a drive letter a "
          "network drive, and a fixed drive is left out  <-- pinned defect")
    check(with_windll(_BrokenWindll(), winenv.network_drives) == [],
          "a drive query that fails is no drives")
    check(isinstance(live.network_drives(), list),
          "and the real query answers a list on either platform")
    mapped = fake_healthy()
    mapped._netdrives = ["H:"]
    shell_key = (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
                 r"\User Shell Folders")
    mapped._reg[_norm(shell_key)] = {"Personal": r"H:\Docs"}
    for path, children in ((r"H:\Docs", [("ArcGIS", 0, 0, 0, True)]),
                           (r"H:\Docs\ArcGIS", [("Projects", 0, 0, 0, True)]),
                           (r"H:\Docs\ArcGIS\Projects",
                            [("Maps.aprx", 1000, 1, 0, False)])):
        mapped._tree[_norm(path)] = (path, children)
    mapped._listing[_norm(r"H:\Docs\ArcGIS\Projects")] = (900, 4, None)
    mapped_run = run(mapped, opts_with())
    check("NETWORK" in by_id(mapped_run["checks"], "DL-05")["observed"]
          and by_id(mapped_run["checks"], "DL-05")["status"] == "Fail",
          "a project folder on a mapped drive is a share: DL-05 fails it  "
          "<-- pinned defect")
    check("900 ms" in by_id(mapped_run["checks"], "PF-03")["observed"],
          "and PF-03 times its listing")

    # DL-07: a junction is not a dehydrated file.
    check(not (0x400 & PLACEHOLDER_ATTRS)
          and FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS & PLACEHOLDER_ATTRS
          and FILE_ATTRIBUTE_RECALL_ON_OPEN & PLACEHOLDER_ATTRS,
          "the recall bits mark a placeholder and the reparse-point bit does "
          "not  <-- pinned defect")
    linked = fake_healthy()
    linked._tree[_norm(r"C:\Users\editor\Documents\ArcGIS\Projects")][1].append(
        ("Link", 0, 1, 0x400, True))
    check(probe_placeholders(linked, {})["status"] == "Pass",
          "a junction under the project tree is not counted as a placeholder")

    # DL-07: geodatabase component files, and the entry cap. The layout is
    # the one Pro makes: Projects\<Name>\<Name>.gdb\<component files>.
    projects_dir = r"C:\Users\editor\Documents\ArcGIS\Projects"

    def with_project(env, name, files):
        folder = projects_dir + "\\" + name
        gdb = folder + "\\" + name + ".gdb"
        env._tree[_norm(projects_dir)][1].append((name, 0, 1, 0, True))
        env._tree[_norm(folder)] = (folder, [(name + ".gdb", 0, 1, 0, True)])
        env._tree[_norm(gdb)] = (gdb, files)
        return env

    split = with_project(fake_healthy(), "Roads", [
        ("a00000001.gdbtable", 4096, 1, 0, False),
        ("a00000002.gdbtable", 4096, 1, FILE_ATTRIBUTE_RECALL_ON_OPEN, False)])
    split_record = probe_placeholders(split, {})
    check(split_record["status"] == "Warn"
          and "a00000002.gdbtable" in _join(split_record["observed"]),
          "an online-only component file inside a .gdb warns, though the "
          "project scan stops at the .gdb folder itself  <-- pinned defect")
    local_record = probe_placeholders(with_project(
        fake_healthy(), "Roads", [("a00000001.gdbtable", 4096, 1, 0, False)]),
        {})
    check(local_record["status"] == "Pass"
          and "4 entries" in local_record["observed"],
          "a .gdb whose files are all local passes, and its files count as "
          "inspected")
    big_record = probe_placeholders(with_project(
        fake_healthy(), "Big", [("a%08d.gdbtable" % n, 10, 1, 0, False)
                                for n in range(PLACEHOLDER_SCAN_LIMIT + 5)]),
        {})
    check(big_record["status"] == "Info" and big_record["measured"] is False
          and "limit" in _join(big_record["observed"]),
          "a project tree larger than the scan cap is Info and says it "
          "stopped, not Pass  <-- pinned defect")
    check(probe_placeholders(with_project(
        fake_healthy(), "Exact", [("a%08d.gdbtable" % n, 10, 1, 0, False)
                                  for n in range(PLACEHOLDER_SCAN_LIMIT - 3)]),
        {})["status"] == "Pass",
        "a tree that fills the cap exactly, with nothing left over, is "
        "complete and passes")
    check(decide_placeholders(["r"], 40, [], True)["status"] == "Info"
          and decide_placeholders(["r"], 40, [], True)["measured"] is False
          and decide_placeholders(["r"], 40, [], False)["status"] == "Pass",
          "the pure decision turns a truncated clean scan into Info")
    check(decide_placeholders(["r"], 40, ["x"], True)["status"] == "Warn"
          and "may exist" in _join(decide_placeholders(
              ["r"], 40, ["x"], True)["observed"]),
          "a placeholder found before the cap still warns, and the result "
          "admits the scan was cut short")
    check(decide_placeholders(["r", "s"], 40, [], True)["paths"] == ["r", "s"]
          and decide_placeholders(["r"], 40, ["x"], True)["paths"] == ["r"],
          "a truncated scan still lists the project folders it inspected")
    capped = fake_healthy()
    for name in ("A", "B", "C"):
        with_project(capped, name, [("t%d" % k, 1, 1, 0, False)
                                    for k in range(PLACEHOLDER_SCAN_LIMIT)])
    check(probe_placeholders(capped, {})["status"] == "Info",
          "several geodatabases that together overflow the shared budget "
          "are Info, with the later ones left unlisted  <-- pinned defect")
    walk = with_project(fake_healthy(), "Roads", [("t", 1, 1, 0, False)])
    all_entries, _, whole = walk.scan(projects_dir, depth=2, limit=500)
    cut_entries, _, cut = walk.scan(projects_dir, depth=2,
                                    limit=len(all_entries) - 1)
    _, _, exact_cut = walk.scan(projects_dir, depth=2, limit=len(all_entries))
    check(len(cut_entries) == len(all_entries) - 1 and cut is True
          and whole is False and exact_cut is False,
          "the stand-in scan flags a cut walk, and not one that ended on its "
          "limit with nothing left")

    # user.config: None is a file nobody read, {} is a file that was read.
    config_at = r"C:\Users\editor\user.config"
    check(read_settings(fake_healthy(), None) is None,
          "no user.config path reads as None, not as empty settings  "
          "<-- pinned defect")
    unread = fake_healthy()
    del unread._text[_norm(config_at)]
    check(read_settings(unread, config_at) is None,
          "a user.config that cannot be read is None")
    garbled_config = fake_healthy()
    garbled_config._text[_norm(config_at)] = "<configuration><oops"
    check(read_settings(garbled_config, config_at) is None,
          "and so is one that is not XML  <-- pinned defect")
    check(read_settings(fake_healthy(), config_at)["CreateProjectBackups"]
          == "False", "a good one reads as a mapping")
    for env_name, env_obj in (("unreadable", unread),
                              ("garbled", garbled_config)):
        records = run(env_obj, opts_with())["checks"]
        for cid in ("DL-03", "PF-05"):
            record = by_id(records, cid)
            check(record["status"] == "Info" and record["measured"] is False
                  and "off" not in record["result"].lower().split(),
                  "a %s user.config leaves %s undetermined instead of "
                  "reporting settings nobody saw  <-- pinned defect"
                  % (env_name, cid))
    bare = decide_backup("c", {}, "LOCAL")
    check("CreateProjectBackups = <absent>" in _join(bare["observed"])
          and "off" not in bare["result"].lower().split()
          and "not written" in bare["result"],
          "a backup key missing from a readable user.config prints <absent> "
          "and is not called off  <-- pinned defect")
    check("Project backups are off." == decide_backup(
        "c", {"CreateProjectBackups": "False"}, "LOCAL")["result"],
          "a backup setting that is explicitly False is still off")
    check(decide_backup("c", None, "ONEDRIVE")["measured"] is False
          and decide_backup("c", None, "ONEDRIVE")["status"] == "Info",
          "the backup decision takes None as unread")
    check(decide_rendering("c", None)["measured"] is False
          and decide_rendering("c", None)["status"] == "Info"
          and "look normal" not in decide_rendering("c", None)["result"],
          "the display decision takes None as unread")
    unread_index = decide_index(0, 0, 0, "s", None)
    check(unread_index["status"] == "Info"
          and unread_index.get("measured", True) is False
          and "look normal" not in unread_index["result"],
          "the index decision takes None as unread and does not say the "
          "settings look normal  <-- pinned defect")
    check(decide_index(0, 0, 12, "s", None)["status"] == "Warn",
          "but a dozen cached connections warn whether or not the settings "
          "were read")

    # DL-13: an unreadable Application log hides the Pro events.
    app_blind = decide_events([], [("Application", "Access is denied.")],
                              3, [])
    check(app_blind["status"] == "Info"
          and app_blind.get("measured", True) is False
          and "nothing recorded" not in app_blind["result"].lower()
          and "Application" in app_blind["result"],
          "an unreadable Application log is Info, unmeasured, and says which "
          "log, instead of 'nothing recorded'  <-- pinned defect")
    check(decide_events([("2026-09-02 14:29:55", "SMB client connectivity "
                          "event 30999, level 3, uninterpreted")],
                        [("Application", "x")], 3, [])
          .get("measured", True) is False,
          "SMB events with the Application log unread say nothing about "
          "Pro, so that is unmeasured too  <-- pinned defect")
    check(decide_events([("2026-09-02 14:31:07", "ArcGIS Pro hung and was "
                          "ended (Application Hang 1002)")],
                        [("Application", "x")], 3, [])["status"] == "Warn",
          "a Pro hang found in the logs that were read still warns")
    check(decide_events([("2026-09-02 14:31:07", "Windows restarted without "
                          "a clean shutdown (Kernel-Power 41)")],
                        [("Application", "x")], 3, [])["status"] == "Warn",
          "a dirty shutdown in the System log still warns when the "
          "Application log is unread")
    sys_blind = decide_events([], [("System", "Access is denied.")], 3, [])
    check(sys_blind.get("measured", True) and "nothing recorded"
          in sys_blind["result"].lower(),
          "an unreadable System log alone does not hide the Pro events")
    app_env = fake_healthy()
    app_env._events = {"Application": (None, "Access is denied."),
                       "System": (event_xml(), None),
                       "Microsoft-Windows-SMBClient/Connectivity":
                           (event_xml(), None)}
    check(by_id(run(app_env, opts_with())["checks"], "DL-13")["measured"]
          is False,
          "in a whole run the Application log failing leaves DL-13 "
          "undetermined")

    # Defender: the controls the mutation sweep found unpinned.
    no_hide = decide_defender({"HideExclusionsFromLocalAdmins": False,
                               "ExclusionPath": [], "ExclusionProcess": []},
                              None, base, exe, sysenv)
    check(no_hide["status"] == "Warn" and "hidden" not in no_hide["title"],
          "no exclusions with the hide policy off is a finding, not 'hidden "
          "by policy'  <-- pinned defect")
    shown = decide_defender({"HideExclusionsFromLocalAdmins": True,
                             "ExclusionPath": base,
                             "ExclusionProcess": ["ArcGISPro.exe"]},
                            None, base, exe, sysenv)
    check(shown["status"] == "Pass",
          "and the hide policy on with lists that came back is read normally")
    check(procs_of(["other.exe"]) == "Warn"
          and procs_of([r"D:\Other\ArcGISPro.exe"]) == "Warn",
          "another program, and Pro at another path, are not a process "
          "exclusion for this Pro  <-- pinned defect")
    crowd = decide_defender(
        {"ExclusionPath": [r"C:\Data\p%d" % n for n in range(25)],
         "ExclusionProcess": ["tool%d.exe" % n for n in range(25)]},
        None, base, exe, sysenv)
    crowd_lines = _join(crowd["observed"]).split("\n")
    check(len([l for l in crowd_lines if l.startswith("  path     ")]) == 20
          and len([l for l in crowd_lines if l.startswith("  process  ")])
          == 20,
          "a long exclusion list is cut at twenty lines, with the true count "
          "in the line above")
    check("NOT EXCLUDED  process" in _join(crowd["observed"])
          and "NOT EXCLUDED  process" not in _join(shown["observed"]),
          "the process line appears when Pro is not excluded and only then")
    check("boom" in decide_nic(None, "boom")["observed"]
          and "<unreadable>" in _join(decide_nic([("Dock", "d", None)],
                                                 None)["observed"]),
          "an adapter list that failed names the reason, and an adapter "
          "whose setting is unreadable says so")
    flagged = [decide_nic(None, "e"), decide_nic([], None),
               decide_nic([("a", "d", "Disabled")], None),
               decide_nic([("a", "d", None)], None),
               decide_events([], [("A", "x"), ("B", "y"), ("C", "z")], 3, []),
               decide_events([], [("C", "z")], 3, []),
               decide_pro_running(None)]
    check(all([r["dataloss"] is True for r in flagged]),
          "every DL-04, DL-12 and DL-13 record, Info and Pass as well as "
          "Warn, stays in the data-loss block  <-- pinned defect")

    # The console must not crash on a name the code page cannot hold.
    cp1252 = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    check(make_output_safe(cp1252) is True,
          "a stream that can be reconfigured is made safe")
    print(u"user \u0416", file=cp1252)
    cp1252.flush()
    check(cp1252.buffer.getvalue() == b"user \\u0416\n",
          "and a character outside its code page prints as an escape instead "
          "of raising UnicodeEncodeError  <-- pinned defect")

    class _NoReconfigure(object):
        def reconfigure(self, **kwargs):
            raise ValueError("cannot")

    check(make_output_safe(io.StringIO()) is False
          and make_output_safe(_NoReconfigure()) is False,
          "while a stream that cannot be reconfigured is left alone")

    # --json is one document, with or without --report.
    jr_dir = tempfile.mkdtemp(prefix="prostall-json-report-")
    try:
        code, out, err = with_env(fake_healthy, ["--json", "--report", jr_dir])
        check(json.loads(out)["prostall"] == 2,
              "--json with --report prints one JSON document on stdout  "
              "<-- pinned defect")
        check("report :" in err and "report :" not in out,
              "and the report paths go to stderr")
        check(len(os.listdir(jr_dir)) == 3, "while all three files are written")
    finally:
        shutil.rmtree(jr_dir, ignore_errors=True)

    class OffMachine(FakeEnv):
        windows = False

    code, out, err = with_env(OffMachine, ["--json"])
    check("almost every probe" in err and "almost every probe" not in out
          and json.loads(out)["prostall"] == 2,
          "off Windows the note goes to stderr and stdout stays a document")

    # The reading layer, reached with stand-ins instead of left unreached.
    fake_dll = types.SimpleNamespace(
        shell32=types.SimpleNamespace(IsUserAnAdmin=lambda: 1))
    check(with_windll(fake_dll, winenv.elevated) is True
          and with_windll(_BrokenWindll(), winenv.elevated) is False,
          "the elevation answer is read, and a failing query is not elevated")

    def fill_memory(ref):
        ref._obj.ullTotalPhys = 8 * 1024 ** 3
        ref._obj.ullAvailPhys = 2 * 1024 ** 3
        return 1

    check(with_windll(types.SimpleNamespace(kernel32=types.SimpleNamespace(
        GlobalMemoryStatusEx=fill_memory)), winenv.memory) == (8.0, 2.0),
        "memory is read in gigabytes from the two physical-memory fields")
    def fill_installed(kilobytes):
        def call(ref):
            ref._obj.value = kilobytes
            return 1 if kilobytes else 0
        return call

    def memory_dll(installed):
        return types.SimpleNamespace(kernel32=types.SimpleNamespace(
            GlobalMemoryStatusEx=fill_memory,
            GetPhysicallyInstalledSystemMemory=installed))

    check(with_windll(memory_dll(fill_installed(16 * 1024 ** 2)),
                      winenv.memory) == (16.0, 2.0),
          "memory is the installed figure when Windows reports one: sixteen "
          "gigabytes installed read as eight usable here, and the installed "
          "number wins  <-- pinned defect")
    check(with_windll(memory_dll(fill_installed(0)), winenv.memory)
          == (8.0, 2.0),
          "an installed figure of zero, which a virtual machine can report, "
          "falls back to the usable memory")

    def broken_installed(ref):
        raise OSError("no such export")

    check(with_windll(memory_dll(broken_installed), winenv.memory)
          == (8.0, 2.0),
          "and an installed-memory call that raises falls back the same way")
    check(with_windll(types.SimpleNamespace(kernel32=types.SimpleNamespace(
        GlobalMemoryStatusEx=lambda ref: 0)), winenv.memory) == (None, None)
        and with_windll(_BrokenWindll(), winenv.memory) == (None, None),
        "and a call that reports failure, or raises, is unread")

    def fill_session(pid, ref):
        ref._obj.value = 7
        return 1

    check(with_windll(types.SimpleNamespace(kernel32=types.SimpleNamespace(
        ProcessIdToSessionId=fill_session)), winenv.session_id) == 7,
        "the session number is read from the process token's session")
    check(with_windll(types.SimpleNamespace(kernel32=types.SimpleNamespace(
        ProcessIdToSessionId=lambda pid, ref: 0)), winenv.session_id) is None
        and with_windll(_BrokenWindll(), winenv.session_id) is None
        and OffMachine().session_id() is None,
        "and a call that fails, raises, or runs off Windows is unread")
    check(live.session_id() is None or live.session_id() >= 0,
          "the real session number is a number, or None where there is none")

    state_root = tempfile.mkdtemp(prefix="prostall-state-")
    try:
        state_dir = os.path.join(state_root, "d")
        state_file = os.path.join(state_root, "f.txt")
        os.makedirs(state_dir)
        handle = io.open(state_file, "w")
        handle.close()
        real_state_stat = os.stat

        def stat_locked(path, *args, **kwargs):
            if str(path).endswith("locked"):
                raise PermissionError("access denied")
            return real_state_stat(path, *args, **kwargs)

        os.stat = stat_locked
        try:
            locked_state = live.dir_state(os.path.join(state_root, "locked"))
        finally:
            os.stat = real_state_stat
        check(live.dir_state(state_dir) == "dir"
              and live.dir_state(os.path.join(state_root, "none")) == "absent"
              and live.dir_state(state_file) == "absent"
              and live.dir_state(os.path.join(state_file, "x")) == "absent",
              "a folder is a dir, and a missing path or a file is absent")
        check(locked_state == "unreadable"
              and live.dir_state("bad" + chr(0) + "path") == "unreadable",
              "a folder this account may not open is unreadable, not absent: "
              "isdir reads both as False  <-- pinned defect")
    finally:
        shutil.rmtree(state_root, ignore_errors=True)

    def with_win_dll(fake, fn):
        """fn() with ctypes.WinDLL replaced, then put back as it was."""
        saved = vars(ctypes).get("WinDLL", absent)
        ctypes.WinDLL = fake
        try:
            return fn()
        finally:
            vars(ctypes).pop("WinDLL", None)
            vars(ctypes).update(
                dict([("WinDLL", saved)][:int(saved is not absent)]))

    def fill_perf(ref, size):
        info = ref._obj
        info.CommitTotal, info.CommitLimit = 6, 10
        info.CommitPeak, info.PhysicalTotal, info.PageSize = 8, 4, 4096
        return size > 0

    def fail_perf(ref, size):
        return 0

    def load_kernel32(func):
        return lambda name: types.SimpleNamespace(K32GetPerformanceInfo=func)

    def no_library(name):
        raise OSError("no kernel32")

    check(with_win_dll(load_kernel32(fill_perf), winenv.perf_info)
          == {"commit_total": 6 * 4096, "commit_limit": 10 * 4096,
              "commit_peak": 8 * 4096, "physical_total": 4 * 4096},
          "the commit figures are read in bytes, each page count times the "
          "page size")
    check(with_win_dll(load_kernel32(fail_perf), winenv.perf_info) is None
          and with_win_dll(no_library, winenv.perf_info) is None,
          "and a call that reports failure, or a library that will not "
          "load, is unread")

    # PF-45 and PF-46 reads, reached with stand-ins.
    def fill_power(ref):
        ref._obj.ACLineStatus = 0
        ref._obj.SystemStatusFlag = 1
        return 1

    check(with_windll(types.SimpleNamespace(kernel32=types.SimpleNamespace(
        GetSystemPowerStatus=fill_power)), winenv.power_status) == (0, 1),
        "the power state is the mains status and the Battery saver flag")
    check(with_windll(types.SimpleNamespace(kernel32=types.SimpleNamespace(
        GetSystemPowerStatus=lambda ref: 0)), winenv.power_status) is None
        and with_windll(_BrokenWindll(), winenv.power_status) is None
        and offline.power_status() is None,
        "and a call that fails, raises, or runs off Windows is unread")

    sessions = {os.getpid(): 1, 100: 1, 101: 2, 102: 1, 103: 1, 105: 1}
    closed = []

    def to_session(pid, ref):
        if pid not in sessions:
            return 0
        ref._obj.value = sessions[pid]
        return 1

    def open_process(access, inherit, pid):
        return 0 if pid == 102 else 1000 + pid

    def priority_of(handle):
        if handle == 1105:
            raise OSError("the process ended")
        return 0x40 if handle == 1100 else 0x20

    def throttle_of(handle, kind, ref, size):
        if handle == 1103:
            return 0
        ref._obj.ControlMask = 1
        ref._obj.StateMask = 1 if handle == 1100 else 0
        return 1

    process_kernel = types.SimpleNamespace(
        OpenProcess=open_process, GetPriorityClass=priority_of,
        GetProcessInformation=throttle_of, ProcessIdToSessionId=to_session,
        CloseHandle=lambda handle: closed.append(handle))
    listing = (b'"ArcGISPro.exe","100","Console","1","1 K"\r\n'
               b'"ArcGISPro.exe","101","RDP-Tcp#2","2","1 K"\r\n'
               b'"ArcGISPro.exe","102","Console","1","1 K"\r\n'
               b'"ArcGISPro.exe","103","Console","1","1 K"\r\n'
               b'"ArcGISPro.exe","104","Console","1","1 K"\r\n')
    try:
        subprocess.check_output = tasklist_says(listing)
        pro_state = with_windll(types.SimpleNamespace(
            kernel32=process_kernel), lambda: winenv.process_power(
                "ArcGISPro.exe"))
        subprocess.check_output = tasklist_says(
            b"INFO: No tasks are running which match the specified "
            b"criteria.\r\n")
        no_pro = with_windll(types.SimpleNamespace(kernel32=process_kernel),
                             lambda: winenv.process_power("ArcGISPro.exe"))
        subprocess.check_output = tasklist_says(
            b'"ArcGISPro.exe","105","Console","1","1 K"\r\n')
        ended = with_windll(types.SimpleNamespace(kernel32=process_kernel),
                            lambda: winenv.process_power("ArcGISPro.exe"))
        subprocess.check_output = tasklist_fails
        no_list = with_windll(types.SimpleNamespace(kernel32=process_kernel),
                              lambda: winenv.process_power("ArcGISPro.exe"))
        subprocess.check_output = tasklist_says(listing)
        sessions.pop(os.getpid())
        no_session = with_windll(types.SimpleNamespace(
            kernel32=process_kernel), lambda: winenv.process_power(
                "ArcGISPro.exe"))
    finally:
        subprocess.check_output = real_check_output
    check(pro_state == [(100, 0x40, True), (102, None, None),
                        (103, 0x20, None), (104, None, None)],
          "each Pro process in this session is read for its priority class "
          "and EcoQoS bit; one in another session is left out; one that "
          "cannot be opened, or whose session cannot be told, is unread and "
          "not normal; a failed EcoQoS read is None  <-- pinned defect")
    check(no_pro == [] and no_list is None and no_session is None
          and offline.process_power("ArcGISPro.exe") is None,
          "no Pro is an empty list, while a failed process list, an unknown "
          "own session, or a platform without Windows is None")
    check(closed.count(1100) == 1 and closed.count(1103) == 1
          and 1000 not in closed and closed.count(1105) == 1
          and ended is None,
          "every handle that opened is closed once, even when the read "
          "raises, and a handle that never opened is not closed")

    def native_info(kind):
        def get(buf):
            ctypes.memmove(buf, struct.pack("<H", kind), 2)
        return get

    def sized(relationship_data):
        def get(kind, buf, ref):
            if buf is None:
                ref._obj.value = len(relationship_data)
                return 0
            ctypes.memmove(buf, relationship_data, len(relationship_data))
            return 1
        return get

    def fills_nothing(kind, buf, ref):
        ref._obj.value = 64
        return 0

    def wow2(native):
        def get(handle, process, machine):
            process._obj.value = 0
            machine._obj.value = native
            return 1 if native else 0
        return get

    def cpu_kernel(**over):
        parts = dict(
            GetActiveProcessorCount=lambda group: 24,
            IsProcessorFeaturePresent=lambda n: {39: 1, 40: 0}[n],
            GetLogicalProcessorInformationEx=sized(
                core(0, 32) + core(0, 32) + core(2, 32)),
            IsWow64Process2=wow2(MACHINE_ARM64),
            GetCurrentProcess=lambda: -1,
            GetNativeSystemInfo=native_info(9))
        parts.update(over)
        return types.SimpleNamespace(kernel32=types.SimpleNamespace(**parts))

    def cpu_with(**over):
        return with_windll(cpu_kernel(**over), winenv.cpu_info)

    check(cpu_with() == dict(logical=24, physical=2, avx=True, avx2=False,
                             native=MACHINE_ARM64),
          "the processor read gives logical and physical counts, the AVX and "
          "AVX2 answers, and the hardware's machine type from "
          "IsWow64Process2")
    no_wow2 = dict(IsWow64Process2=None)
    check(cpu_with(**no_wow2)["native"] == MACHINE_AMD64
          and cpu_with(IsWow64Process2=wow2(0))["native"] == MACHINE_AMD64
          and cpu_with(IsWow64Process2=wow2(0),
                       GetNativeSystemInfo=native_info(12))["native"]
          == MACHINE_ARM64
          and cpu_with(IsWow64Process2=wow2(0),
                       GetNativeSystemInfo=native_info(0))["native"] is None,
          "without IsWow64Process2, or when it fails, the architecture "
          "comes from GetNativeSystemInfo, where 12 is ARM64 and an unknown "
          "code is unread")
    check(cpu_with(GetActiveProcessorCount=lambda group: 0)["logical"]
          == os.cpu_count()
          and cpu_with(GetLogicalProcessorInformationEx=sized(b""))[
              "physical"] is None
          and cpu_with(GetLogicalProcessorInformationEx=fills_nothing)[
              "physical"] is None,
          "a failed active-processor count falls back to os.cpu_count, and a "
          "failed core count is unread, not half of the logical count")

    def raises_os(*args):
        raise OSError("no such export")

    broken_cpu = cpu_with(
        GetActiveProcessorCount=raises_os, IsProcessorFeaturePresent=raises_os,
        GetLogicalProcessorInformationEx=raises_os,
        GetNativeSystemInfo=raises_os, IsWow64Process2=None)
    check(broken_cpu == dict(logical=os.cpu_count(), physical=None, avx=None,
                             avx2=None, native=None)
          and with_windll(_BrokenWindll(), winenv.cpu_info)["avx"] is None
          and offline.cpu_info() is None,
          "every failing call leaves its own field unread and the others "
          "intact, and off Windows there is no answer")

    nt_key = {"CurrentBuild": "26100", "UBR": 9711,
              "InstallationType": "Client", "EditionID": "Professional"}
    build_env = FakeEnv(reg={WINDOWS_NT_KEY: nt_key})
    check(build_env.windows_build() == (26100, 9711, "Client", "Professional"),
          "the Windows build is read as numbers from the registry, with the "
          "installation type, and never from ProductName")
    odd_env = FakeEnv(reg={WINDOWS_NT_KEY: dict(nt_key, UBR="x")})
    check(odd_env.windows_build()[1] is None
          and FakeEnv(reg={WINDOWS_NT_KEY: dict(nt_key, CurrentBuild="x")})
          .windows_build() is None
          and FakeEnv().windows_build() is None
          and offline.windows_build() is None,
          "an unreadable UBR is None, and an unreadable build is no answer")

    # The two checks inside a whole run.
    cores = dict(logical=16, physical=8, avx=True, avx2=True,
                 native=MACHINE_AMD64)
    powered = fake_healthy()
    powered._reg[_norm(WINDOWS_NT_KEY)] = nt_key
    powered._reg[_norm(PRO_REG_KEY)] = {"RealVersion": "3.8.0"}
    powered._power_state = (1, 0)
    powered._proc_power = []
    powered._cpu = cores
    powered_run = run(powered, opts_with())
    check(by_id(powered_run["checks"], "PF-45")["status"] == "Pass"
          and by_id(powered_run["checks"], "PF-46")["status"] == "Pass",
          "a whole run on a stand-in machine with Windows 11, a good "
          "processor and nothing throttling Pro passes both checks")
    powered._reg[_norm(WINDOWS_NT_KEY)] = dict(nt_key, CurrentBuild="19045")
    powered._proc_power = [(7, IDLE_PRIORITY_CLASS, True)]
    sick_run = run(powered, opts_with())
    check(by_id(sick_run["checks"], "PF-45")["status"] == "Warn"
          and by_id(sick_run["checks"], "PF-46")["status"] == "Warn"
          and "PF-45" not in sick_run["act_first"]
          and "PF-46" not in [c["id"] for c in sick_run["checks"]
                              if c["autofixable"]],
          "Windows 10 under Pro 3.8 and Pro in Efficiency mode warn in a "
          "whole run, bear on no lost edit, and offer no fix to apply")
    check(probe_platform(powered, {"pro_release": "3.6.1"})["status"] == "Pass"
          and probe_platform(powered, {})["status"] == "Warn",
          "the release the version check published wins over the registry "
          "one, and the registry one is the fallback")

    registry_calls = []

    class _Key(object):
        def Close(self):
            registry_calls.append("close")

    def create_key(hive, sub, reserved, access):
        registry_calls.append(("create", hive, sub, access))
        return _Key()

    fake_winreg = types.ModuleType("winreg")
    fake_winreg.HKEY_CURRENT_USER = "hkcu"
    fake_winreg.HKEY_LOCAL_MACHINE = "hklm"
    fake_winreg.KEY_SET_VALUE = 2
    fake_winreg.REG_SZ = 1
    fake_winreg.CreateKeyEx = create_key
    fake_winreg.SetValueEx = lambda key, name, reserved, kind, value: \
        registry_calls.append(("set", name, kind, value))
    real_winreg = sys.modules.get("winreg", absent)
    sys.modules["winreg"] = fake_winreg
    try:
        live.reg_write(GPU_PREFERENCE_KEY, "Pro.exe", "GpuPreference=2;")
    finally:
        sys.modules.pop("winreg", None)
        sys.modules.update(
            dict([("winreg", real_winreg)][:int(real_winreg is not absent)]))
    check(registry_calls == [
        ("create", "hkcu", r"Software\Microsoft\DirectX\UserGpuPreferences", 2),
        ("set", "Pro.exe", 1, "GpuPreference=2;"), "close"],
        "the one registry write sets a string value under the current user "
        "and closes the key, proved against a stand-in registry module that "
        "never touches the real one")

    def raise_os(*args, **kwargs):
        raise OSError("boom")

    tmp = tempfile.gettempdir()
    real_isdir, real_isfile = os.path.isdir, os.path.isfile
    real_listdir, real_stat = os.listdir, os.stat
    os.path.isdir = raise_os
    try:
        dir_error = live.isdir(tmp)
    finally:
        os.path.isdir = real_isdir
    os.path.isfile = raise_os
    try:
        file_error = live.isfile(tmp)
    finally:
        os.path.isfile = real_isfile
    os.listdir = raise_os
    try:
        list_error = live.subdirs(tmp)
    finally:
        os.listdir = real_listdir
    check(dir_error is False and file_error is False and list_error == [],
          "a folder that vanishes or locks mid-read answers absence, never a "
          "traceback")
    scan_root = tempfile.mkdtemp(prefix="prostall-scan-")
    try:
        for name in ("a.txt", "b.txt"):
            handle = io.open(os.path.join(scan_root, name), "w")
            handle.close()

        def stat_denies(path, *args, **kwargs):
            if str(path).endswith("a.txt"):
                raise OSError("denied")
            return real_stat(path, *args, **kwargs)

        os.stat = stat_denies
        try:
            walked, walked_bad, _ = live.scan(scan_root)
        finally:
            os.stat = real_stat
        check([e.name for e in walked] == ["b.txt"] and len(walked_bad) == 1
              and "denied" in walked_bad[0],
              "a file whose attributes cannot be read is named as unreadable "
              "and the walk goes on")
    finally:
        shutil.rmtree(scan_root, ignore_errors=True)

    started = time.time()
    raises(lambda: winenv._run([sys.executable, "-c",
                                "import time; time.sleep(30)"], timeout=0.5),
           "a child that hangs is killed at its timeout and raises, instead "
           "of holding the run for two minutes",
           kind=subprocess.TimeoutExpired)
    check(time.time() - started < 20, "and it was killed, not waited for")
    check(winenv._run([sys.executable, "-c",
                       "import sys; sys.stderr.write('oops\\n'); sys.exit(3)"])
          == (3, "", "oops")
          and winenv._run([sys.executable, "-c", "import sys; sys.exit(4)"])[2]
          == "exit code 4",
          "a child's exit code, output and first error line are returned, "
          "and a silent failure still gets a reason")

    check(decode_output(u"caf\u00e9".encode("utf-8")) == u"caf\u00e9"
          and decode_output(b"\xef\xbb\xbf{}").lstrip(u"\ufeff") == "{}",
          "output that is valid UTF-8, with or without a BOM, is read as "
          "UTF-8")
    check(decode_output(u"\u00e9t\u00e9".encode("cp850"), "cp850")
          == u"\u00e9t\u00e9",
          "output in the console's OEM codepage is decoded with it, not "
          "turned into replacement characters  <-- pinned defect")
    check(decode_output(b"\x82", "prostall-no-such-codec") == u"\ufffd"
          and len(decode_output(b"\x82")) == 1,
          "a machine with no OEM codec gets replacement characters instead "
          "of a traceback")
    check(without_psmodulepath({"PSModulePath": "a", "Path": "b"})
          == {"Path": "b"}
          and without_psmodulepath({"PSMODULEPATH": "a", "Path": "b"})
          == {"Path": "b"}
          and without_psmodulepath({"Path": "b"}) == {"Path": "b"},
          "PSModulePath is dropped from a copy of the environment in any "
          "case, and an environment without it is unchanged  <-- pinned "
          "defect")

    captured = []

    class FakeProcess(object):
        returncode = 0

        def __init__(self, argv, **kwargs):
            captured.append((argv[0], kwargs.get("env")))

        def communicate(self, timeout=None):
            return b"{}", b""

    real_popen = subprocess.Popen
    saved_environ = dict(os.environ)
    os.environ["PSModulePath"] = "C:\\PowerShell7\\Modules"
    subprocess.Popen = FakeProcess
    try:
        spy = Env()
        spy.windows = True
        spy._powershell_json("1")
        spy.events("System", "*", 1)
    finally:
        subprocess.Popen = real_popen
        os.environ.clear()
        os.environ.update(saved_environ)
    passed_env = captured[0][1] or {}
    check(captured[0][0] == spy.powershell and passed_env
          and not [k for k in passed_env if k.upper() == "PSMODULEPATH"],
          "Windows PowerShell is started without PowerShell 7's module path "
          "and with the rest of the environment  <-- pinned defect")
    check(captured[1] == (spy.wevtutil, None),
          "and every other child keeps the environment it inherits")

    modes = []

    class ModeEnv(Env):
        windows = True

        def __init__(self, answer):
            self.answer = answer

        def _powershell_json(self, script):
            modes.append(script)
            return self.answer

    check(ModeEnv(({"LanguageMode": "ConstrainedLanguage"}, None))
          .language_mode() == "ConstrainedLanguage"
          and ModeEnv((None, "no PowerShell")).language_mode() is None
          and ModeEnv(([1], None)).language_mode() is None
          and ModeEnv(({"LanguageMode": 4}, None)).language_mode() is None,
          "the language mode is the enum string PowerShell reports, or "
          "absent when it could not be read")
    mode_env = ModeEnv(({"LanguageMode": "FullLanguage"}, None))
    del modes[:]
    mode_env.language_mode()
    mode_env.language_mode()
    check(len(modes) == 1 and "LanguageMode" in modes[0],
          "it is read once per run, by its own script")
    class ConstrainedEnv(Env):
        """Windows PowerShell that starts in Constrained Language Mode."""

        def _run(self, argv, timeout=120, env=None):
            lock = "$ExecutionContext.SessionState.LanguageMode = "                    "'ConstrainedLanguage'; "
            return Env._run(self, argv[:-1] + [lock + argv[-1]], timeout, env)

    # Real PowerShell runs on Windows only. Elsewhere the same two checks
    # assert that nothing is run and nothing is guessed, so every platform
    # counts the same assertions.
    constrained = ConstrainedEnv()
    on_windows = (os.name == "nt")
    check(constrained._powershell_json(
        "ConvertTo-Json -Compress -InputObject @{a = 1}")
          == (({"a": 1}, None) if on_windows
              else (None, "PowerShell is read on Windows only")),
          "a PowerShell that starts in Constrained Language Mode still "
          "answers: the output-encoding switch no longer ends the "
          "script  <-- pinned defect (Windows); elsewhere it is not run")
    check(constrained.language_mode()
          == ("ConstrainedLanguage" if on_windows else None)
          and isinstance(winenv.language_mode(), str) == on_windows,
          "and each PowerShell reports its own language mode, or none "
          "where PowerShell is not read")

    lines, code = summarize(3, ["it broke"])
    check(code == 1 and lines == ["4 assertions, 1 failed",
                                  "  FAILED: it broke"],
          "a failing self-test says how many failed, names each, and exits 1")
    check(summarize(2, []) == (["2 assertions, 0 failed"], 0),
          "and a clean one exits 0")
    imported = runpy.run_path(os.path.abspath(__file__),
                              run_name="prostall_imported")
    check(callable(imported["main"]),
          "importing the file defines the tool and runs nothing")

    # ------------------------------------------ boundaries and defaults, pinned
    print("-" * 70)
    print("boundaries and defaults that a mutation sweep found unpinned")
    no_apply_key = dict([(k, v) for k, v in opts_with().items()
                         if k != "apply"])
    keyless_env = fake_sick()
    keyless = run(keyless_env, no_apply_key)
    check(keyless["applied"] == [] and keyless_env.written == [],
          "options that never mention --apply apply nothing: the default is "
          "off, so a caller that forgets the key cannot arm the fixes  "
          "<-- pinned defect")
    check(fix_cache_aside(FakeEnv(), [], {"cache_path": r"C:\nowhere"})
          is None and fix_cache_aside(FakeEnv(), [], {}) is None,
          "a cache folder that is gone, or never named, is left alone  "
          "<-- pinned defect")
    applied_sick = run(fake_sick(), opts_with(apply=True))["applied"]
    check([r["result"] for r in applied_sick if r["id"] == "AP-02"][0]
          .endswith("(previous: <none>)"),
          "a graphics preference with no previous value says so in its result")
    check(decide_pro_running([])["dataloss"] is True
          and decide_pro_running(["x"])["dataloss"] is True,
          "DL-12 stays in the data-loss block when Pro is closed as well as "
          "when it runs  <-- pinned defect")
    check("only network file-share (smb) connection events"
          in smb_only["result"].lower(),
          "an SMB-only timeline says so in its result  <-- pinned defect")
    some_unreadable = decide_events([], [("C", "z")], 3, [])
    check("nothing recorded" in some_unreadable["result"].lower()
          and "nothing recorded" not in decide_events(
              [], [("A", "x"), ("B", "y"), ("C", "z")], 3,
              [])["result"].lower(),
          "one unreadable log of three is a quiet timeline and three of "
          "three is an unread one  <-- pinned defect")
    listed = [l for l in _join(decide_events(
        forty + [("2026-09-02 00:00:00", "e40")], [], 3, [])["observed"])
        .split("\n") if l.startswith("2026-09-0")]
    check(len(listed) == 40,
          "forty-one events list forty rows, not all of them  "
          "<-- pinned defect")
    check(decide_share_latency([])["status"] == "Info"
          and "No recent project lives on a share"
          in decide_share_latency([])["observed"],
          "no project on a share is Info and says why")
    check("more share folder" not in _join(decide_share_latency(
        [("a", 40, 3, None)])["observed"])
        and "older recent project" not in _join(decide_aprx(
            "closed", [project()])["observed"]),
        "a cap that omitted nothing prints no line about omissions  "
        "<-- pinned defect")
    check(FILE_ATTRIBUTE_RECALL_ON_OPEN == 0x40000
          and FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS == 0x400000,
          "the two recall attribute bits are the documented values, not "
          "whatever the constants happen to hold  <-- pinned defect")
    check(decide_tcp("T-1", "Network", "t", "h", 1, (True, 250, None), 250,
                     "i", "f")["status"] == "Pass"
          and decide_tcp("T-1", "Network", "t", "h", 1, (True, 251, None),
                         250, "i", "f")["status"] == "Warn",
          "a connect exactly at the allowance passes and one millisecond "
          "over warns")
    for flag, value, wanted in (("--timeout", "1", False),
                                ("--sde-port", "1", False),
                                ("--sde-port", "65535", False),
                                ("--sde-port", "0", True),
                                ("--sde-port", "65536", True)):
        code, _out, _err = with_env(fake_healthy, [flag, value])
        check((code == 64) is wanted,
              "%s %s is %s  <-- pinned defect"
              % (flag, value, "refused" if wanted else "accepted"))
    healthy_doc = run(fake_healthy(), opts_with())
    sick_doc = run(fake_sick(), opts_with())
    for label, doc in (("healthy", healthy_doc), ("sick", sick_doc)):
        rendered = render(doc)
        split = [n for n, l in enumerate(rendered)
                 if l.startswith("== PERFORMANCE")][0]
        placed = [(rendered.count(render_check(c)[0]),
                   [n for n, l in enumerate(rendered)
                    if l == render_check(c)[0]][0] < split, c["dataloss"])
                  for c in doc["checks"]]
        check(all([once == 1 and before is dataloss
                   for once, before, dataloss in placed]),
              "%s run: every check prints exactly once, data-loss ahead of "
              "the performance heading and performance after it  "
              "<-- pinned defect" % label)
        check(bool(doc["fixable"]) == any(["can make" in l
                                           and "changes for you" in l
                                           for l in rendered]),
              "%s run: the fix offer prints exactly when a fix exists  "
              "<-- pinned defect" % label)
    check(sick_doc["fixable"], "and the sick run does have one")
    code, out, err = with_env(fake_healthy, ["--json"])
    check("almost every probe" not in err
          and out.strip() == json.dumps(json.loads(out), indent=1,
                                        sort_keys=True),
          "on a Windows host there is no off-Windows note, and the JSON keys "
          "are sorted so two reports diff cleanly  <-- pinned defect")

    # ------------------------------------------------------- the HTML report
    print("-" * 70)
    print("the HTML report: same findings, with folders and scripts")
    sick_html = render_html(sick_doc)
    healthy_html = render_html(healthy_doc)
    check(sick_html.startswith("<!doctype html>")
          and sick_html.rstrip().endswith("</html>"),
          "the HTML report is one whole page")
    check(all([('id="%s"' % c["id"]) in sick_html for c in sick_doc["checks"]]),
          "every check has a card the steps can link to")
    check(all([('id="step-%d"' % n) in sick_html
               for n, c in next_steps(sick_doc)]),
          "and every step in the to-do list is there, numbered")
    check("<script src" not in sick_html and "<link" not in sick_html
          and "http://" not in sick_html and "https://" not in sick_html,
          "it fetches nothing, so it opens the same on a machine with no "
          "internet")
    leaky = dict(sick_doc, checks=[dict(c, result='<b onclick="x">&')
                                   for c in sick_doc["checks"]])
    check('<b onclick' not in render_html(leaky)
          and "&lt;b onclick=&quot;x&quot;&gt;&amp;" in render_html(leaky),
          "text from the machine is escaped, so a path holding < or & cannot "
          "break the page  <-- pinned defect")
    check(_ps_quote(r"C:\GIS\Bob's") == r"'C:\GIS\Bob''s'",
          "a ' in a path is doubled inside the script's quotes")
    check(_ps_quote(u"Bob\u2019s $(x)") == u"'Bob\u2019\u2019s $(x)'",
          "and so is a curly quote, which PowerShell also reads as the end of "
          "the string  <-- pinned defect")
    check('class="org"' not in sick_html,
          "with HTML_ORG_NAME empty, the page names no organisation")
    check(find_paths(r"No value named C:\Program Files\ArcGIS\Pro\bin"
                     r"\ArcGISPro.exe under HKCU\x, so")
          == [r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe"],
          "a path with spaces in it is found whole, and ends where the "
          "sentence carries on")
    check(find_paths(r"see \\gisfs01\projects\Roads.aprx.")
          == [r"\\gisfs01\projects\Roads.aprx"],
          "a share path is found, without the full stop after it")
    check(find_paths(r"C:\ 5.00 GB free of 500.00 GB") == [],
          "and a bare drive followed by a number is not taken for a folder")
    temp_check = by_id(sick_doc["checks"], "PF-07")
    check(check_paths(temp_check)[:2]
          == [r"C:\Users\editor\AppData\Local\Temp\ArcGISProTemp12345",
              r"C:\Users\editor\AppData\Local\Temp\ArcGISProTemp24680"],
          "the session folders that may hold unsaved work are listed first, "
          "by their full path")
    check(len(check_paths(by_id(sick_doc["checks"], "DL-11"))) <= 5,
          "a long list of files is shown as the folders that hold them")
    check("Copy path" in sick_html and "file:///C:/Users/editor/AppData/"
          "Local/ESRI/Local%20Caches" in sick_html,
          "each folder has a Copy button and a link that opens it")
    temp_scripts = cleanup_scripts(temp_check)
    recycle = [code for title, what, code in temp_scripts
               if "aside" in title][0]
    check("$Preview = $true" in recycle and "& $aside $_.FullName" in recycle
          and "Remove-Item" not in recycle
          and "DeleteDirectory" not in recycle
          and "SendToRecycleBin" not in recycle,
          "the folder cleanup previews by default and renames aside, because "
          "the Recycle Bin call deleted for good where the bin was off or "
          "too small  <-- pinned defect")
    check("-notmatch '\\.aside-'" in recycle,
          "and it does not pick up its own renamed folders on the next run  "
          "<-- pinned defect")
    check("'ArcGISProTemp12345', 'ArcGISProTemp24680'" in recycle
          and "*.aprx" in recycle,
          "and it keeps the folders this report says may hold unsaved work")
    every_script = [code for c in sick_doc["checks"]
                    for t, w, code in cleanup_scripts(c)]
    check(every_script and not [code for code in every_script
                                if "Remove-Item" in code or " del " in code],
          "no offered script deletes a file outright")
    check(all([code.startswith("& {") and code.rstrip().endswith("}")
               for code in every_script if "\n" in code]),
          "every multi-line script is one block, so a guard that says stop "
          "stops the whole paste, not one line of it  <-- pinned defect")
    check(all(["Get-Process ArcGISPro" in code
               for c in sick_doc["checks"] for t, w, code in cleanup_scripts(c)
               if "Rename-Item" in code]),
          "a script that moves Pro's files first checks that Pro is closed")

    def script_of(cid, title_part, observed="", detail="", paths=()):
        """The one script for a check whose title holds title_part, or None."""
        found = [code for t, w, code in cleanup_scripts(
            dict(id=cid, observed=observed, detail=detail, paths=list(paths),
                 autofixable=True))
            if title_part in t]
        return found[0] if found else None

    def in_order(code, *parts):
        """Whether every part is in code and their first places run in order.

        Unlike str.index it cannot raise, so a script that lost a line turns
        one assertion red and does not end the whole self-test.
        """
        at = [code.find(part) for part in parts]
        return -1 not in at and at == sorted(at)

    def changes_nothing(code):
        return not [verb for verb in ("Remove-", "Set-", "Rename-", "Move-",
                                      "Clear-", "New-Item", "powercfg /set",
                                      "reg add", "attrib")
                    if verb in code]

    plan = script_of("PF-15", "High performance")
    check(plan is not None
          and in_order(plan, "$before =",
                       "powercfg /setactive %s" % HIGH_PERFORMANCE_PLAN,
                       "$LASTEXITCODE", "To undo: powercfg /setactive $before"),
          "the power plan script records the active plan before it changes "
          "it, switches to the High performance GUID, checks the exit code, "
          "and prints the way back")
    # Read from the exit-code check on: the script also warns earlier, when
    # the old plan cannot be read.
    check(plan is not None and "$LASTEXITCODE" in plan
          and in_order(plan[plan.find("$LASTEXITCODE"):], "$LASTEXITCODE",
                       "Write-Warning", "return",
                       "    powercfg /getactivescheme\n"),
          "and stops with a warning, before it reports the new plan, when the "
          "plan is hidden")
    cache_stub = r"C:\Users\o'brien\ESRI\Cache"
    cache_script = script_of("PF-06", "Move the cache", paths=[cache_stub])
    check(cache_script is not None
          and "$Cache = " + _ps_quote(cache_stub) in cache_script
          and "o''brien" in cache_script,
          "the cache script aims at the folder the check named, with the "
          "apostrophe in the path doubled  <-- pinned defect")
    check(cache_script is not None
          and in_order(cache_script, "Get-Process ArcGISPro",
                       "Test-Path -LiteralPath $Cache", "& $aside $Cache")
          and "To undo" in cache_script,
          "it checks that Pro is closed and the folder exists before the "
          "rename, and prints the undo")
    check(script_of("PF-06", "Move the cache", "no folder named here") is None,
          "and a check that named no folder gets no script aimed at nothing")
    lookup = script_of("PF-32", "name lookup", "gisdb01 -> 10.1.1.5 in 90 ms")
    check(lookup is not None and "Resolve-DnsName -Name 'gisdb01'" in lookup
          and "-DnsOnly" in lookup and "Get-DnsClientServerAddress" in lookup
          and changes_nothing(lookup),
          "the lookup script times the name the check reported, with the "
          "name quoted, and only reads")
    check(script_of("PF-32", "name lookup", "gis db -> x") is None
          and script_of("PF-32", "name lookup", "a'b -> x") is None
          and script_of("PF-32", "name lookup", 'a"b -> x') is None,
          "a host name with a space or a quote gets no script at all, so "
          "text from the machine never becomes code  <-- pinned defect")
    addins = script_of("PF-33", "List the add-in")
    check(addins is not None
          and "HKCU:\\Software\\ESRI\\ArcGISPro\\Settings\\Add-In Folders"
          in addins
          and "HKLM:\\SOFTWARE\\ESRI\\ArcGISPro\\Settings\\Add-In Folders"
          in addins
          and "Test-Path -LiteralPath $path" in addins
          and changes_nothing(addins),
          "the add-in script reads both hives, tests each folder, and only "
          "reads")
    check(script_of("PF-33", "Clear the add-in cache") is not None,
          "and the same step offers the add-in cache clean-up beside it")
    crash = script_of("DL-09", "crash files")
    check(crash is not None and "ESRI\\ErrorReports" in crash
          and "CrashDumps" in crash and "*.dmp" in crash
          and in_order(crash, "No crash files found", "Compress-Archive")
          and "Move-Item" not in crash and "Remove-" not in crash,
          "the crash-file script collects dumps from both folders, stops "
          "when there are none, zips them and moves nothing")
    events = script_of("DL-13", "events")
    check(events is not None and "Get-WinEvent" in events
          and "LogName='Application'" in events
          and "LogName='System'" in events
          and "AddDays(-%d)" % EVENT_WINDOW_DAYS in events
          and "Export-Csv" in events and changes_nothing(events),
          "the events script reads the Application and System logs over the "
          "same window the check reports, writes a CSV and changes nothing")
    check("Scripts that can help" in sick_html
          and "Scripts that can help" not in healthy_html,
          "scripts are offered only for steps, so a healthy machine gets none")
    optional = optional_scripts()
    check("Optional clean-up" in healthy_html
          and "Optional clean-up" in sick_html,
          "the clean-up scripts are on every report, healthy or not: a cache "
          "can be the cause while every measurement reads OK")
    check(all([code.startswith("& {") and code.rstrip().endswith("}")
               and "Get-Process ArcGISPro" in code
               for t, w, code in optional]),
          "every clean-up script is one block that first checks Pro is "
          "closed")
    check(not [code for t, w, code in optional
               if "Remove-Item" in code or " del " in code
               or "DeleteDirectory" in code],
          "no clean-up script deletes anything: each moves folders aside and "
          "prints the undo  <-- pinned defect")
    check(all(["To undo" in code for t, w, code in optional]),
          "and every one of them prints how to put things back")
    reset = optional[-1][2]
    check("soft reset" in optional[-1][0].lower()
          and "$Preview = $true" in reset
          and reset.index("if ($Preview)") < reset.index("foreach ($f in")
          and reset.index("reg export") < reset.index("Rename-Item "
                                                       "-LiteralPath $key"),
          "the settings reset is last, only lists what it would do until "
          "told otherwise, and backs up the registry before moving it")
    everything = [code for t, w, code in optional if "all of the above" in t][0]
    check(all([part in everything for part in
               ("& $aside $cache", "ESRI\\Index", "AssemblyCache",
                "ArcToolbox\\History")])
          and "ArcGISPro.aside" not in everything,
          "the all-at-once script covers every cache folder and leaves Pro's "
          "settings alone")
    check("Turn off ODBC tracing" in sick_html
          and "Switch Pro back to its own Python environment" in sick_html
          and "Remove the Python variables" in sick_html
          and "Turn off ODBC tracing" not in healthy_html,
          "a step for a new check carries its own scripts, and only on the "
          "machine that needs them")
    switch_back = [code for c in sick_doc["checks"]
                   for t, w, code in cleanup_scripts(c)
                   if t.startswith("Switch Pro back")]
    check(len(switch_back) == 1 and "$env:ProgramW6432" in switch_back[0]
          and switch_back[0].index("$env:ProgramW6432")
          < switch_back[0].index("$env:ProgramFiles"),
          "the Pro folder a script falls back to is the 64-bit Program Files "
          "when the shell is 32-bit  <-- pinned defect")

    # ------------------------------------------ script targets come from facts
    print("-" * 70)
    print("scripts act on the folders the probes measured, not on report text")

    def retenant(env, old, new):
        """The same stand-in machine with its OneDrive folder renamed."""
        env._tree = dict([(k.replace(old.lower(), new.lower()),
                           (shown.replace(old, new), kids))
                          for k, (shown, kids) in env._tree.items()])
        env._zips = dict([(k.replace(old.lower(), new.lower()), v)
                          for k, v in env._zips.items()])
        env._env = dict([(k, v.replace(old, new)) for k, v in env._env.items()])
        for values in env._reg.values():
            for name in values:
                if isinstance(values[name], str):
                    values[name] = values[name].replace(old, new)
        return env

    tenants = [r"OneDrive - Department of Planning and Development",
               r"OneDrive - City of St. Petersburg",
               r"OneDrive - Acme, Inc",
               r"OneDrive - Parcels 2024",
               r"OneDrive - O'Brien"]
    for tenant in tenants:
        tenant_run = run(retenant(fake_sick(), "OneDrive - Example", tenant),
                         opts_with())
        pin_record = by_id(tenant_run["checks"], "DL-07")
        projects = r"C:\Users\editor\%s\Documents\ArcGIS\Projects" % tenant
        pin_scripts = [code for t, w, code in cleanup_scripts(pin_record)]
        check(pin_record["status"] == "Warn" and pin_record["paths"] == [projects]
              and check_paths(pin_record) == [projects],
              "the project folder a tenant name with a word, a stop or a "
              "comma in it is carried whole, as measured  <-- pinned defect")
        check(len(pin_scripts) == 1
              and "@(%s)" % _ps_quote(projects) in pin_scripts[0]
              and "'C:\\Users\\editor'" not in pin_scripts[0],
              "and the keep-on-this-device script names that folder and not "
              "the profile above it  <-- pinned defect")
    check("O''Brien" in cleanup_scripts(pin_record)[0][2],
          "an apostrophe in the folder name is doubled inside the script's "
          "quotes")

    deep_root = r"D:\Parcels 2024\St. Lucie\Acme, Inc\ArcGIS\Projects"
    two_roots = make_check(**decide_placeholders(
        [r"C:\Users\a\ArcGIS\Projects", deep_root], 9, ["x"]))
    check(two_roots["paths"] == [r"C:\Users\a\ArcGIS\Projects", deep_root]
          and "'%s'" % deep_root in cleanup_scripts(two_roots)[0][2]
          and r"'C:\Users\a\ArcGIS\Projects'" in cleanup_scripts(two_roots)[0][2],
          "every project folder that was inspected is pinned, not only the "
          "first  <-- pinned defect")
    check("'\\\\ArcGIS\\\\Projects(\\\\|$)'" in cleanup_scripts(two_roots)[0][2],
          "and the script itself refuses a folder that is not a project "
          "folder")
    shallow = make_check(**decide_placeholders(
        [r"C:\Users\bob", r"C:\Users\bob\OneDrive - X\Documents"], 9, ["x"]))
    check(cleanup_scripts(shallow) == [],
          "a folder shallower than ArcGIS\\Projects gets no pin script, "
          "because it would pin the profile  <-- pinned defect")
    mixed = make_check(**decide_placeholders(
        [r"C:\Users\bob", r"C:\Users\bob\ArcGIS\Projects"], 9, ["x"]))
    check(cleanup_scripts(mixed)[0][2].count("'C:\\Users\\bob'") == 0
          and "'C:\\Users\\bob\\ArcGIS\\Projects'" in cleanup_scripts(mixed)[0][2],
          "and in a mixed list only the project folder is pinned")
    unmeasured = make_check("DL-07", "Storage", "t", "Warn", "measured",
                            fix="f", detail=r"see C:\Users\bob\ArcGIS\Projects")
    check(cleanup_scripts(unmeasured) == [],
          "a record that carries no measured folder gets no script, however "
          "much its text looks like a path  <-- pinned defect")
    check([is_projects_root(p) for p in (
              r"C:\Users\a\ArcGIS\Projects", r"c:/users/a/arcgis/projects/x",
              r"\\srv\share\ArcGIS\Projects", r"C:\Users\a\ArcGIS",
              r"C:\ArcGIS\ProjectsOld", r"ArcGIS\Projects", "", None)]
          == [True, True, True, False, False, False, False, False],
          "the project-folder test needs a drive or share, and both names in "
          "order, whole")

    # PF-06, and AP-01: the folder that was measured is the folder that moves
    def cache_machine(path, children, extra=None):
        env = fake_sick()
        env._procs = []
        env._reg[_norm(r"HKCU\Software\ESRI\ArcGISPro\Settings")][
            "Cache Path"] = path
        env._tree[_norm(path)] = (path, children)
        for sub, kids in (extra or {}).items():
            env._tree[_norm(sub)] = (sub, kids)
        return env

    stale_files = [("g%d.cache" % n, 4096, 700, 0, False) for n in range(14)]
    spaced = r"D:\GIS and Mapping\ProCache"
    spaced_env = cache_machine(spaced, stale_files)
    spaced_run = run(spaced_env, opts_with(apply=True))
    spaced_check = by_id(spaced_run["checks"], "PF-06")
    spaced_script = cleanup_scripts(spaced_check)[0][2]
    check(spaced_check["paths"] == [spaced] and check_paths(spaced_check)
          == [spaced] and "$Cache = %s\n" % _ps_quote(spaced) in spaced_script,
          "a cache folder with ' and ' in its name is the script's target "
          "whole, not cut at the word  <-- pinned defect")
    check([w for w in spaced_env.written if w[0] == "rename"][0][1] == spaced
          and spaced_run["applied"][0]["result"].startswith(spaced + " -> "),
          "and --apply renames that same folder, so the script and the fix "
          "agree")
    comma = r"D:\Acme, Inc\St. Lucie\Parcels 2024\Cache"
    comma_check = by_id(run(cache_machine(comma, stale_files), opts_with())
                        ["checks"], "PF-06")
    check(comma_check["paths"] == [comma]
          and "$Cache = %s\n" % _ps_quote(comma)
          in cleanup_scripts(comma_check)[0][2],
          "so is one with a comma, a full stop and a number in it  "
          "<-- pinned defect")
    apostrophe = r"D:\O'Brien\Cache"
    apostrophe_check = by_id(run(cache_machine(apostrophe, stale_files),
                                 opts_with())["checks"], "PF-06")
    check("$Cache = 'D:\\O''Brien\\Cache'\n"
          in cleanup_scripts(apostrophe_check)[0][2],
          "and one with an apostrophe has it doubled")

    # AP-01 and the cache scripts refuse a folder that is not a cache
    check([cache_target_problem(p, [], []) is not None
           for p in ("D:", "D:\\", "d:/", "\\\\srv\\share", "\\\\srv\\share\\",
                     "")]
          == [True] * 6,
          "a drive root, a share root and no folder at all are never a "
          "cache  <-- pinned defect")
    check(cache_target_problem(r"D:\Pro\Cache", [], []) is None
          and cache_target_problem("\\\\srv\\share\\cache", [], []) is None,
          "a folder below a root is not refused for being near one")
    shell = [r"C:\Users\editor\Documents", r"C:\Users\editor"]
    check([cache_target_problem(p, shell, []) is not None for p in (
              r"C:\Users\editor\Documents", r"c:\users\EDITOR\documents",
              r"C:\Users\editor", "C:\\Users\\editor\\", r"C:\Users",
              "C:/Users/editor")]
          == [True] * 6
          and cache_target_problem(r"C:\Users\editor2\Cache", shell, []) is None
          and cache_target_problem(r"C:\Users\edit", shell, []) is None
          and cache_target_problem(r"C:\Users\editor\AppData\Local\ESRI"
                                   r"\Local Caches", shell, []) is None,
          "a shell folder, a folder that holds one, and the profile are "
          "refused, whatever the case or the slashes, and a sibling that only "
          "shares the prefix is not  <-- pinned defect")
    check([cache_target_problem(r"D:\GIS", [], [n]) is not None
           for n in ("Roads.APRX", "Parcels.gdb", "a00000001.gdbtable",
                     "Tools.atbx")] == [True] * 4
          and cache_target_problem(r"D:\GIS", [], ["g1.cache", "x.aprx.bak",
                                                   "notes.txt"]) is None,
          "a folder holding a project, a geodatabase, a table or a toolbox is "
          "refused, and the extension is matched at the end of the name "
          "only  <-- pinned defect")

    refused_cases = [
        ("D:\\GIS", stale_files + [("Roads.aprx", 9, 1, 0, False)], None),
        ("D:\\Data", stale_files, {"D:\\Data\\Parcels.gdb": [
            ("a00000001.gdbtable", 9, 1, 0, False)]}),
        ("D:\\", stale_files, None),
        (r"C:\Users\editor", stale_files, None),
        (r"C:\Users\editor\OneDrive - Example", stale_files, None),
        (r"C:\Users\editor\OneDrive - Example\Documents", stale_files, None),
    ]
    for path, kids, extra in refused_cases:
        if extra:
            kids = kids + [("Parcels.gdb", 0, 1, 0, True)]
        held = cache_machine(path, kids, extra)
        held_run = run(held, opts_with(apply=True))
        held_check = by_id(held_run["checks"], "PF-06")
        check(held_check["status"] == "Warn"
              and held_check["autofixable"] is False
              and "not safe to move aside" in held_check["observed"]
              and "will not move it" in held_check["fix"]
              and cleanup_scripts(held_check) == [],
              "a big cache folder that is really somebody's work still warns, "
              "but offers no fix and no script that renames it  "
              "<-- pinned defect")
        check([r for r in held_run["applied"] if r["id"] == "AP-01"] == []
              and [w for w in held.written if w[0] == "rename"] == []
              and "PF-06" not in held_run["fixable"]
              and [n for n in held_run["notes"] if n.startswith("skip [AP-01]")
                   and "no automatic fix" in n],
              "and --apply leaves it alone and says why  <-- pinned defect")
    late = cache_machine(r"D:\Late", stale_files)
    late_facts = {"cache_path": r"D:\Late"}
    late._tree[_norm(r"D:\Late")] = (r"D:\Late", stale_files
                                     + [("Roads.aprx", 9, 1, 0, False)])
    raises(lambda: fix_cache_aside(late, [], late_facts),
           "a folder that gained a project since the check ran is refused at "
           "the moment of the rename, not trusted from the report")
    check([w for w in late.written if w[0] == "rename"] == [],
          "and nothing was renamed  <-- pinned defect")
    check(apply_gate([make_check("PF-06", "c", "t", "Warn", "measured",
                                 fix="f")], "PF-06", False)[0] is False,
          "the apply gate refuses a check that is not marked auto-fixable")

    # the same refusal, inside the generated PowerShell
    cache_scripts = [("whole", _whole_cache_script()),
                     ("gp", _gp_cache_script()),
                     ("all", _everything_script()),
                     ("one", cleanup_scripts(spaced_check)[0][2])]
    check(all(["$cacheUnsafe" in code and "$why" in code
               and "GetFolderPath('MyDocuments')" in code
               and "GetFolderPath('Desktop')" in code
               and "$env:USERPROFILE" in code and "$env:OneDrive," in code
               for name, code in cache_scripts]),
          "every script that renames the cache folder checks for a drive "
          "root, a shell folder and the profile first")
    check(all(["|".join([s[1:] for s in WORK_SUFFIXES]) in code
               and "-Depth %d " % (CACHE_SCAN_DEPTH - 1) in code
               for name, code in cache_scripts]),
          "and for the same file types, to the same depth, as the probe")
    check(all([code.index("& $cacheUnsafe") < code.index(move)
               for name, code in cache_scripts
               for move in ("& $aside $cache", "& $aside $Cache",
                            "Move-Item -Destination", "Move-Item -LiteralPath",
                            "Rename-Item -LiteralPath $Cache")
               if move in code])
          and all(["if ($why)" in code for name, code in cache_scripts]),
          "and the check comes before the move, and stops it  "
          "<-- pinned defect")

    # ------------------------------------------- undo lines and script errors
    print("-" * 70)
    print("undo lines and script errors")
    quote_path = r"C:\Users\o'brien\Local Caches"
    quote_undo = _undo_aside_command(quote_path, quote_path + ".prostall-1")
    check("o''brien" in quote_undo
          and "o'brien" not in quote_undo.replace("''", ""),
          "a path with an apostrophe in it gives an undo line with the "
          "apostrophe doubled, so it parses  <-- pinned defect")
    check(u"bob\u2019\u2019s" in _undo_aside_command(
              u"C:\\bob\u2019s", u"C:\\bob\u2019s.prostall-1"),
          "and a curly quote is doubled too")
    check(quote_undo.count("-LiteralPath") == 4
          and 0 <= quote_undo.find("Test-Path") < quote_undo.find("Rename-Item"),
          "every path in it is literal, so [ and ] in a folder name are not "
          "wildcards, and the saved folder is checked for before anything "
          "moves  <-- pinned defect")
    check(all([("\\u%s" % n) in _QUOTE
               for n in ("2018", "2019", "201a", "201b")]),
          "the script's own quote doubler covers every quote PowerShell reads "
          "as the end of a string")
    cache_check = {"id": "PF-06", "detail": "", "autofixable": True,
                   "observed": r"C:\Users\o'brien\ESRI\Local Caches and 3 files",
                   "paths": [r"C:\Users\o'brien\ESRI\Local Caches"]}
    quoted_script = cleanup_scripts(cache_check)[0][2]
    check("$Cache = 'C:\\Users\\o''brien\\ESRI\\Local Caches'" in quoted_script
          and "& $aside $Cache" in quoted_script,
          "the cache script embeds a path with an apostrophe in it quoted, and "
          "moves it with the shared rename")
    py_vars = cleanup_scripts({"id": "PF-30", "detail": "",
                               "observed": "PYTHONPATH = C:\\x"})
    py_swap = cleanup_scripts({"id": "PF-30", "detail": "",
                               "observed": "<older release>"})
    scripts_all = (every_script + [code for t, w, code in optional]
                   + [code for t, w, code in py_vars + py_swap])
    state_cmdlets = re.compile(r"\b(Rename-Item|Move-Item|New-Item|"
                               r"Set-ItemProperty|Compress-Archive|"
                               r"Export-Csv)\b")
    unguarded = [line.strip() for code in scripts_all
                 for line in code.split("\n")
                 if "Write-Host" not in line
                 and len(state_cmdlets.findall(line))
                 > line.count("-ErrorAction Stop")]
    check(len(scripts_all) > 10 and not unguarded,
          "every step that changes something carries -ErrorAction Stop, "
          "because a failed rename or move does not stop a script on its own "
          "and the next line reported success  <-- pinned defect")
    check(all(["catch" in code for code in scripts_all
               if state_cmdlets.search(code)]),
          "and each such script catches the error and says what failed")
    check(not [code for code in scripts_all
               if "DeleteDirectory" in code or "VisualBasic" in code
               or "SendToRecycleBin" in code or "Remove-Item" in code],
          "no script anywhere deletes: not through Remove-Item, and not "
          "through the shell's Recycle Bin call  <-- pinned defect")
    old_undo_text = ("'$(Join-Path", "-NewName '$leaf'", "Move-Item -Path '$dest",
                     "'$name', '$value'", "-NewName 'ArcGISPro'")
    check(not [code for code in scripts_all for text in old_undo_text
               if text in code],
          "no script builds an undo line by pasting a value between single "
          "quotes at run time  <-- pinned defect")
    check(all(["$q = {" in code for code in scripts_all
               if "& $undoLine" in code or "$undoGp" in code
               or "SetEnvironmentVariable(" in code]),
          "every script that prints an undo defines the quote doubler first")
    check("(& $q $value)" in py_vars[0][2],
          "the Python-variable undo quotes the old value too, which can hold "
          "an apostrophe  <-- pinned defect")
    check("if ($LASTEXITCODE -ne 0)" in [c for t, w, c in py_swap
                                         if t.startswith("Switch Pro")][0],
          "the environment switch checks proswap's exit code before it says "
          "Pro will use the new one")
    gp_script = [code for t, w, code in optional if "geoprocessing cache" in t
                 and "Clear" in t][0]
    check("Moved $moved of $($files.Count)" in gp_script
          and "foreach ($f in $files)" in gp_script
          and gp_script.index("$moved++") < gp_script.index("Moved $moved of")
          and "Move-Item -Path" not in gp_script,
          "the g*.cache script moves each file on its own and reports how "
          "many actually moved, not how many it meant to  <-- pinned defect")
    check(0 < everything.find("if ($failed)") < everything.find("Write-Host "
                                                                "'Done.")
          and everything.count("$failed++") == 5,
          "the all-at-once script says Done only when every folder moved")
    check(0 < reset.find("if ($failed)") < reset.find("reg export")
          < reset.find("if ($LASTEXITCODE -ne 0")
          < reset.find("Rename-Item -LiteralPath $key")
          and "(aside|rebuilt)" in reset,
          "the settings reset stops before the registry when a folder did not "
          "move, and checks reg export worked before it renames the key  "
          "<-- pinned defect")

    # The same scripts, handed to PowerShell. Windows only: nothing here is
    # asserted on a host with no powershell.exe, and the skip is printed.
    ps_exe = shutil.which("powershell") if os.name == "nt" else None
    if not ps_exe:
        print("SKIP  the generated PowerShell is parsed and run only where "
              "powershell.exe is found")
    else:
        import subprocess
        box = tempfile.mkdtemp(prefix="prostall-ps-")
        try:
            names = []
            for n, code in enumerate(scripts_all + [cache_undo, quote_undo]):
                path = os.path.join(box, "script%03d.ps1" % n)
                with io.open(path, "w", encoding="ascii") as handle:
                    handle.write(u"%s\n" % code)
                names.append(path)
            parse = subprocess.run(
                [ps_exe, "-NoProfile", "-NonInteractive", "-Command",
                 "try { $bad = 0; foreach ($f in Get-ChildItem -LiteralPath "
                 "'%s' -Filter *.ps1) { $t = $null; $e = $null; "
                 "[void][System.Management.Automation.Language.Parser]::"
                 "ParseFile($f.FullName, [ref]$t, [ref]$e); if ($e.Count) { "
                 "$bad++; Write-Output ('BAD ' + $f.Name + ' ' + "
                 "$e[0].Message) } }; Write-Output ('PARSED ' + %d + ' BAD ' "
                 "+ $bad) } catch { Write-Output 'UNAVAILABLE' }"
                 % (box.replace("'", "''"), len(names))],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=120)
            parsed_all = "PARSED %d BAD 0" % len(names) in parse.stdout
            if "PARSED" in parse.stdout:
                check(parsed_all, "every generated script parses as "
                      "PowerShell%s" % ("" if parsed_all else ": " +
                      parse.stdout.strip().replace("\n", " | ")))
            else:
                print("SKIP  PowerShell here cannot call the parser (%s)"
                      % (parse.stdout.strip() or "no output"))
            for name in ("plain", "o'brien", u"bob\u2019s [x]"):
                cache = os.path.join(box, name, "Local Caches")
                os.makedirs(os.path.join(cache, "map"))
                with io.open(os.path.join(cache, "g0.cache"), "w") as handle:
                    handle.write(u"old")
                moved = fix_cache_aside(Env(), [], {"cache_path": cache})
                os.makedirs(os.path.join(cache, "rebuilt"))
                with io.open(os.path.join(cache, "rebuilt", "new.bin"),
                             "w") as handle:
                    handle.write(u"new")
                undo = subprocess.run(
                    [ps_exe, "-NoProfile", "-NonInteractive", "-Command",
                     moved["undo"]], stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, universal_newlines=True,
                    timeout=120)
                beside = os.listdir(os.path.join(box, name))
                kept = [d for d in beside if ".rebuilt-" in d]
                check(not undo.stderr.strip()
                      and os.path.isfile(os.path.join(cache, "g0.cache"))
                      and os.path.isdir(os.path.join(cache, "map"))
                      and not os.path.exists(os.path.join(cache, "rebuilt"))
                      and len(kept) == 1
                      and os.path.isfile(os.path.join(box, name, kept[0],
                                                      "rebuilt", "new.bin"))
                      and not [d for d in beside if ".prostall-" in d],
                      "run in PowerShell, the AP-01 undo for a cache under "
                      "'%s' puts the old folder back after Pro rebuilt it, "
                      "keeps the rebuilt one beside it, and nests nothing  "
                      "<-- pinned defect" % name.replace(u"\u2019", "'"))
                again = subprocess.run(
                    [ps_exe, "-NoProfile", "-NonInteractive", "-Command",
                     moved["undo"]], stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, universal_newlines=True,
                    timeout=120)
                check("Undo stopped" in again.stdout + again.stderr
                      and os.path.isfile(os.path.join(cache, "g0.cache")),
                      "and running the undo a second time stops with a "
                      "message and leaves the restored folder where it is")
            gp_cache = os.path.join(box, "gp", "Local Caches")
            gp_aside = gp_cache + ".gp-aside-1"
            for folder in (gp_cache, gp_aside):
                os.makedirs(folder)
            for folder, name, text in ((gp_aside, "g0.cache", u"old0"),
                                       (gp_aside, "g5.cache", u"old5"),
                                       (gp_cache, "g0.cache", u"rebuilt0"),
                                       (gp_cache, "keep.txt", u"keep")):
                with io.open(os.path.join(folder, name), "w") as handle:
                    handle.write(text)
            gp_undo = (_UNDO_GP
                       .replace("@REBUILT@", _ps_quote(gp_cache + ".gp-rebuilt-"))
                       .replace("@DEST@", _ps_quote(gp_aside))
                       .replace("@CACHE@", _ps_quote(gp_cache)))
            gp_run = subprocess.run(
                [ps_exe, "-NoProfile", "-NonInteractive", "-Command", gp_undo],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=120)
            gp_kept = [d for d in os.listdir(os.path.join(box, "gp"))
                       if ".gp-rebuilt-" in d]

            def gp_text(*parts):
                with io.open(os.path.join(*parts)) as handle:
                    return handle.read()
            check(not gp_run.stderr.strip() and len(gp_kept) == 1
                  and gp_text(gp_cache, "g0.cache") == u"old0"
                  and gp_text(gp_cache, "g5.cache") == u"old5"
                  and gp_text(gp_cache, "keep.txt") == u"keep"
                  and gp_text(box, "gp", gp_kept[0], "g0.cache") == u"rebuilt0"
                  and not os.listdir(gp_aside),
                  "run in PowerShell, the g*.cache undo moves a file Pro "
                  "rebuilt aside before it puts the old one back, so the "
                  "rebuilt one is kept and nothing is overwritten  "
                  "<-- pinned defect")
        finally:
            shutil.rmtree(box, ignore_errors=True)

    # --------------------------------- geoprocessing and database start-up
    print("-" * 70)
    print("geoprocessing and database start-up")
    check(arcpy_version(["numpy-1.24.json", "arcpy-3.4.1-py311_1.json"])
          == "3.4" and arcpy_version(["arcpy-base-3.5.0-py311.json"]) == "3.5"
          and arcpy_version(["arcpy-tools.json"]) is None,
          "an environment's release is read from its conda-meta record names, "
          "without starting its Python")
    gp = lambda **kw: make_check(**decide_geoprocessing(**dict(dict(
        pro_version="3.4", cache_path=r"C:\c", gp_files=[("g0.cache", 9, 1.0)],
        python_vars=[], active_env="arcgispro-py3", clones=[], history=None),
        **kw)))
    check(gp()["status"] == "Pass", "a clean setup passes")
    check(gp(python_vars=[("user", "PYTHONPATH", r"C:\Python27")])["status"]
          == "Warn", "a PYTHONPATH set for every program warns")
    check(gp(clones=[("old", "3.2")], active_env=r"C:\x\old")["status"]
          == "Warn",
          "Pro pointed at a clone from an older release warns")
    check(gp(clones=[("old", "3.2")])["status"] == "Pass",
          "an old clone Pro is not using is listed, not graded")
    check(gp(clones=[("old", "3.2")], active_env=None)["status"] == "Info",
          "and with the active environment unreadable it is Info, not a "
          "guess either way  <-- pinned defect")
    check(gp(clones=[("new", "3.4")], active_env="new")["status"] == "Pass",
          "a clone made under this release is fine")
    check(gp(history=("h", 100000, 10 ** 9))["status"] == "Pass",
          "a huge geoprocessing log folder is listed, not graded: the count "
          "alone does not show a slow start  <-- pinned defect")
    check(gp(pro_version=None, gp_files=None)["status"] == "Info"
          and gp(pro_version=None, gp_files=None)["measured"] is False,
          "no Pro and no cache folder is unmeasured, not a pass")
    no_release = gp(pro_version=None, clones=[("old", "3.2")],
                    active_env="old")
    check(no_release["status"] == "Info" and no_release["measured"] is False
          and "release" in no_release["result"],
          "clones with no Pro release to compare them with are Info, not a "
          "pass  <-- pinned defect")
    check(gp(pro_version=None)["status"] == "Pass",
          "no Pro release and no clones leaves nothing to compare, and "
          "passes as before")
    check(gp(pro_version=None, clones=[("old", "3.2")],
             python_vars=[("user", "PYTHONPATH", "x")])["status"] == "Warn",
          "a Python variable still warns when the release is unknown")
    var_env = fake_healthy()
    var_env._env["PYTHONPATH"] = r"C:\launcher\lib"
    check(by_id(run(var_env, opts_with())["checks"], "PF-30")["status"]
          == "Pass",
          "a Python variable set only in the launcher's process is not read "
          "as one Pro inherits: the registry is what a new Pro starts with  "
          "<-- pinned defect")
    odbc = lambda **kw: make_check(**decide_odbc(**dict(dict(
        readable=True, drivers=["SQL Server", "ODBC Driver 18 for SQL Server"],
        traces=[], sql_server_named=False), **kw)))
    check(odbc()["status"] == "Pass",
          "Windows' own \"SQL Server\" driver beside a supported one is not "
          "a second version  <-- pinned defect")
    check(odbc(drivers=["ODBC Driver 17 for SQL Server",
                        "ODBC Driver 18 for SQL Server"])["status"] == "Pass",
          "two supported drivers side by side pass")
    check(odbc(drivers=["SQL Server Native Client 11.0",
                        "ODBC Driver 18 for SQL Server"])["status"] == "Warn",
          "an older driver beside the supported one warns, as Esri advises")
    check(odbc(traces=[("user", "k")])["status"] == "Warn",
          "ODBC tracing on warns")
    check(odbc(drivers=["SQL Server"])["status"] == "Info"
          and odbc(drivers=["SQL Server"], sql_server_named=True)["status"]
          == "Warn",
          "no supported driver is Info until a SQL Server host is named")
    check(odbc(readable=False)["status"] == "Info"
          and odbc(readable=False)["measured"] is False,
          "an unreadable registry is unmeasured")
    check(make_check(**decide_dns(None, None))["status"] == "Skipped",
          "with no host named the lookup is skipped and nothing is sent")
    check(make_check(**decide_dns("db", (None, 5, "x")))["status"] == "Info",
          "a name that does not resolve is Info, as in DL-10")
    check(make_check(**decide_dns("db", (["10.0.0.1"], DNS_WARN_MS, None)))
          ["status"] == "Pass"
          and make_check(**decide_dns("db", (["10.0.0.1"], DNS_WARN_MS + 1,
                                             None)))["status"] == "Warn",
          "the lookup allowance is inclusive at its threshold")
    addins = lambda folders, path=r"C:\a": make_check(
        **decide_addins(folders, path, 2))
    check(addins([])["status"] == "Pass", "no add-in folders passes")
    check(addins([("machine", r"\\fs\addins", "NETWORK", True)])["status"]
          == "Warn" and addins([("user", r"D:\gone", "LOCAL", False)])
          ["status"] == "Warn",
          "an add-in folder on a share, or one that is gone, warns")
    check(addins([], None)["status"] == "Info"
          and addins([], None)["measured"] is False,
          "no profile is unmeasured")
    reg_env = fake_healthy()
    reg_env._reg[_norm(ADDIN_FOLDER_KEYS[1][1])] = {r"\\fs\addins": ""}
    reg_env._reg[_norm(ADDIN_FOLDER_KEYS[0][1])] = {"Folder1": r"\\fs\addins",
                                                     "Folder2": r"\\fs\more"}
    found = by_id(run(reg_env, opts_with())["checks"], "PF-33")
    check(found["observed"].count(r"\\fs\addins") == 1
          and r"\\fs\more" in found["observed"],
          "an add-in folder is read from the value name or the data, and one "
          "registered twice is listed once")
    check("Nothing needs fixing" in healthy_html,
          "a healthy run says nothing needs fixing")
    check("Almost nothing could be checked"
          in render_html(dict(document, checks=always, fixable=[], notes=[],
                              applied=[])),
          "and a run that measured nothing does not claim to be healthy")
    html_dir = tempfile.mkdtemp(prefix="prostall-html-")
    # self_test clears OPEN_HTML for the live runs. These runs go through
    # FakeEnv.open_file, which opens nothing, and they assert the shipped
    # default of opening the page.
    quiet_open = globals()["OPEN_HTML"]
    globals()["OPEN_HTML"] = True
    try:
        target = os.path.join(html_dir, "sub", "report.html")
        FakeEnv.opened[:] = []
        code, out, err = with_env(fake_healthy, ["--html", target])
        check(os.path.isfile(target) and "web page : " + target in out,
              "--html writes the page, creates its folder, and names it")
        check(FakeEnv.opened == [target] and "Opened the web page" in out,
              "and opens it in the browser")
        FakeEnv.opened[:] = []
        with_env(fake_healthy, ["--html", target, "--no-open"])
        check(FakeEnv.opened == [], "but not with --no-open")
        report_into = os.path.join(html_dir, "both")
        with_env(fake_healthy, ["--html", target, "--report", report_into])
        check(FakeEnv.opened == [target],
              "with --html and --report together only one page opens")
        FakeEnv.opened[:] = []
        with_env(fake_healthy, ["--report", report_into])
        check(len(FakeEnv.opened) == 1
              and FakeEnv.opened[0].startswith(report_into)
              and FakeEnv.opened[0].endswith(".html"),
              "--report alone opens the page it wrote")
        FakeEnv.opened[:] = []
        with_env(fake_healthy, [])
        check(FakeEnv.opened == [],
              "and a plain run, which writes nothing, opens nothing")
        quiet = Env()
        quiet.windows = False
        quiet.getenv = lambda name: None
        check("no desktop" in (quiet.open_file(target) or ""),
              "off Windows with no desktop it declines rather than start a "
              "text browser in the terminal")
        check(quiet.reg_values(r"HKCU\Environment") == {},
              "and off Windows the registry has no values to read")

        # open_file starts the viewer on each platform, with the starters
        # stubbed so that no window or process opens during the test.
        import subprocess
        starts = []
        absent = object()
        real_startfile = getattr(os, "startfile", absent)
        real_popen = subprocess.Popen
        real_platform = sys.platform
        os.startfile = lambda path: starts.append(("startfile", path))
        subprocess.Popen = lambda argv, **kw: starts.append(("popen", argv))
        try:
            opener = Env()
            opener.windows = True
            opened_ok = opener.open_file(target)
            opener.windows = False
            sys.platform = "darwin"
            mac_ok = opener.open_file(target)
            sys.platform = "linux"
            opener.getenv = lambda name: "x" if name == "DISPLAY" else None
            linux_ok = opener.open_file(target)

            def refuse(path):
                raise OSError("the viewer is missing")

            os.startfile = refuse
            opener.windows = True
            refused_why = opener.open_file(target)
        finally:
            sys.platform = real_platform
            subprocess.Popen = real_popen
            if real_startfile is absent:
                del os.startfile
            else:
                os.startfile = real_startfile
        check(opened_ok is None and starts[0] == ("startfile",
                                                  os.path.abspath(target)),
              "on Windows the page opens through the shell association")
        check(mac_ok is None and starts[1][1][0] == "open"
              and linux_ok is None and starts[2][1][0] == "xdg-open",
              "on macOS it uses open, and on Linux with a display xdg-open")
        check("viewer is missing" in (refused_why or ""),
              "a viewer that cannot start is reported, not raised")

        # resolve returns every address once, or the reason it failed.
        def repeated_address(*args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("10.0.0.1", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("10.0.0.1", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("10.0.0.2", 0))]

        def no_such_host(*args, **kwargs):
            raise socket.gaierror(11001, "getaddrinfo failed")

        real_lookup = socket.getaddrinfo
        socket.getaddrinfo = repeated_address
        try:
            found_addresses = Env().resolve("twice.example")
            socket.getaddrinfo = no_such_host
            lost_name = Env().resolve("nowhere.example")
        finally:
            socket.getaddrinfo = real_lookup
        check(found_addresses[0] == ["10.0.0.1", "10.0.0.2"]
              and found_addresses[2] is None,
              "a name that resolves lists each address once")
        check(lost_name[0] is None and "getaddrinfo failed" in lost_name[2],
              "and one that does not gives the reason and no addresses")

        bad_target = os.path.join(target, "inside", "report.html")
        code, out, err = with_env(fake_healthy, ["--html", bad_target])
        check(code == USAGE_ERROR and "could not write the HTML report" in err,
              "a page that cannot be written is exit 64 with the reason, "
              "not a traceback")

        def no_browser():
            stand_in = fake_healthy()
            stand_in.open_file = lambda path: "no browser is installed"
            return stand_in

        code, out, err = with_env(no_browser, ["--html", target])
        check("Could not open the web page automatically" in out
              and "no browser is installed" in out,
              "when the page cannot be opened the report says so and names "
              "the file to open by hand")
        code, out, err = with_env(fake_healthy, ["--json", "--html", target])
        check(json.loads(out)["prostall"] == 2 and "web page" in err,
              "with --json the page is still written and stdout stays one "
              "document")
        no_dir = os.path.join(html_dir, "not-a-folder")
        handle = io.open(no_dir, "w", encoding="utf-8")
        handle.write("a file where the page's folder should be")
        handle.close()
        code, out, err = with_env(fake_healthy,
                                  ["--html", os.path.join(no_dir, "r.html")])
        check(code == 64 and "could not write the HTML report" in err,
              "a page that cannot be written is a usage error naming the "
              "reason, after the console report was already printed")

        class NoBrowser(FakeEnv):
            def open_file(self, path):
                return "no program is registered for .html"

        stuck = fake_healthy()
        stuck.__class__ = NoBrowser
        code, out, err = with_env(lambda: stuck, ["--html", target])
        check("Could not open the web page automatically (no program is "
              "registered for .html)" in out
              and "Opened the web page" not in out and code in (0, 1, 2, 3),
              "a browser that will not open says why and points at the file, "
              "rather than claiming the page opened")
    finally:
        globals()["OPEN_HTML"] = quiet_open
        shutil.rmtree(html_dir, ignore_errors=True)

    # ------------------------------------------------- the one-click launcher
    def launcher_checks(launcher):
        """Assert on the launcher. Without the file there is nothing to
        assert: prostall.py is one file and works when copied on its own."""
        if not os.path.isfile(launcher):
            return False
        handle = open(launcher, "rb")
        try:
            batch = handle.read().decode("ascii")
        finally:
            handle.close()
        check("\n" not in batch.replace("\r\n", ""),
              "prostall.bat has Windows line endings throughout, which cmd.exe "
              "needs to find its labels  <-- pinned defect")
        check('"%SCRIPT%" --report' in batch and "--apply" not in batch,
              "the launcher writes the report and never runs --apply")
        check("pause" in batch,
              "and it waits for a key, so the window does not vanish with the "
              "result")
        return True

    launcher_dir = os.path.dirname(os.path.abspath(__file__))
    launcher_checks(os.path.join(launcher_dir, "prostall.bat"))
    check(launcher_checks(os.path.join(launcher_dir, "no-such-launcher.bat"))
          is False,
          "a missing launcher is skipped, not failed, so the script still "
          "self-tests when it is copied somewhere on its own")

    # ----------------------------------- reads and renders the main run skips
    print("-" * 70)
    print("the rest of the reading layer and the report, one branch at a time")
    off_windows = Env()
    off_windows.windows = False
    check(off_windows.reg_values(r"HKCU\Software\ESRI") == {},
          "off Windows a key has no values to list, rather than an error")

    real_startfile = getattr(os, "startfile", None)
    real_platform = sys.platform
    real_popen = subprocess.Popen
    launched = []

    def fake_popen(argv, **kwargs):
        launched.append(argv)

    def opened_with(windows, platform, display):
        opener = Env()
        opener.windows = windows
        opener.getenv = lambda name: display if name == "DISPLAY" else None
        sys.platform = platform
        del launched[:]
        try:
            return opener.open_file("page.html"), list(launched)
        finally:
            sys.platform = real_platform

    def set_startfile(func):
        """Make func os.startfile, or remove the name when func is None."""
        if func is None:
            vars(os).pop("startfile", None)
        else:
            os.startfile = func

    page = os.path.abspath("page.html")
    set_startfile(lambda path: launched.append(["startfile", path]))
    subprocess.Popen = fake_popen
    try:
        check(opened_with(True, "win32", None) == (None, [["startfile", page]]),
              "on Windows the page is handed to the shell's default program")
        check(opened_with(False, "darwin", None) == (None, [["open", page]]),
              "on a Mac it is opened with open")
        check(opened_with(False, "linux", ":0") == (None, [["xdg-open", page]]),
              "on Linux with a desktop it is opened with xdg-open")
        check(opened_with(False, "linux", None)
              == ("there is no desktop session to open it in", []),
              "and with no desktop it is not opened at all")

        def popen_fails(argv, **kwargs):
            raise OSError("xdg-open is not installed")

        subprocess.Popen = popen_fails
        check(opened_with(False, "linux", ":0")[0]
              == "xdg-open is not installed",
              "a launcher that cannot start is a reason, not a traceback")
        set_startfile(None)
        check(opened_with(True, "win32", None)[0],
              "and a Windows-only call on a platform without it is a reason "
              "too")
    finally:
        subprocess.Popen = real_popen
        set_startfile(real_startfile)

    def lookup(infos):
        def fake(*args, **kwargs):
            if isinstance(infos, Exception):
                raise infos
            return infos
        return fake

    real_lookup = socket.getaddrinfo
    try:
        socket.getaddrinfo = lookup([
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.6", 0))])
        found = live.resolve("gisdb01")
        socket.getaddrinfo = lookup(socket.gaierror(11001, "getaddrinfo "
                                                            "failed"))
        missing = live.resolve("gisdb01")
        socket.getaddrinfo = lookup(UnicodeError("label too long"))
        unencodable = live.resolve("gisdb01")
    finally:
        socket.getaddrinfo = real_lookup
    check(found[0] == ["10.0.0.5", "10.0.0.6"] and found[2] is None,
          "a name's addresses are listed once each")
    check(missing[0] is None and "getaddrinfo failed" in missing[2]
          and unencodable[0] is None and "label too long" in unencodable[2],
          "and a name that does not resolve, or cannot be encoded, is "
          "None with the reason")

    unreadable_cache = fake_healthy()
    unreadable_cache._unreadable.add(_norm(
        r"C:\Users\editor\AppData\Local\ESRI\Local Caches"))
    gp_unread = by_id(run(unreadable_cache, opts_with())["checks"], "PF-30")
    check("<could not list the geoprocessing cache files>"
          in gp_unread["observed"]
          and "no geoprocessing cache file yet" not in gp_unread["observed"],
          "a cache folder that could not be opened is reported as unread, "
          "not as holding no geoprocessing files  <-- pinned defect")
    check(FakeEnv().isfile("") is False and FakeEnv().isfile(None) is False,
          "an empty path is not a file, the way Env answers it")

    notes_doc = dict(sick_doc, notes=[
        "failed [AP-02] OSError: access denied",
        "off [AP-02] turned off in FIXES_ENABLED",
        "would apply [AP-01] Rename the cache",
        "something no fix note looks like"])
    notes_text = " ".join("\n".join(render(notes_doc)).split())
    check("tried and failed (OSError: access denied)" in notes_text
          and "turned off in FIXES_ENABLED." in notes_text
          and "would apply" not in notes_text
          and "something no fix note" not in notes_text,
          "a failed fix and a turned-off fix are listed in the report, and a "
          "note that is neither, or is not a fix note, is not")
    empty_found = dict(by_id(sick_doc["checks"], "DL-05"), observed="")
    check("Found:" not in "\n".join(render_check(empty_found, False, step=1)),
          "a flagged check that observed nothing prints no empty Found list")
    check(check_paths(dict(id="PF-07", observed="",
                           detail="ArcGISProTemp12345")) == [],
          "session folders with no root path to put them under name no path")
    check([t for t, w, c in cleanup_scripts(dict(id="PF-30", observed="",
                                                 detail=""))]
          == ["Clear the geoprocessing cache files"],
          "a geoprocessing finding with no old clone and no log build-up is "
          "offered the cache clean-up and nothing else")
    check([t for t, w, c in cleanup_scripts(dict(id="PF-31", observed="",
                                                 detail=""))]
          == ["List the SQL Server drivers"],
          "an ODBC finding with tracing off is not offered the tracing "
          "script")

    real_org = globals()["HTML_ORG_NAME"]
    globals()["HTML_ORG_NAME"] = "Acme <GIS>"
    try:
        org_html = render_html(healthy_doc)
    finally:
        globals()["HTML_ORG_NAME"] = real_org
    check('<p class="org">Acme &lt;GIS&gt;</p>' in org_html,
          "an organisation name is printed above the title, escaped")
    check(_html_paths([], _Ids()) == [],
          "a check with no folders lists none")
    bare_card = "\n".join(_html_check(
        make_check(cid="X-1", category="Test", title="t", status="Info",
                   observed="", result="", impact="", detail=""), None,
        _Ids()))
    check('id="X-1"' in bare_card and "<details" not in bare_card,
          "a card with nothing to expand has no empty details block")
    applied_html = render_html(applied_run)
    check("Changed by --apply:" in applied_html
          and "To undo: <code" in applied_html
          and "reg delete" in applied_html,
          "every change --apply made is in the HTML report, with its undo "
          "and a Copy button")

    # ------------------------------------------------------- the harness itself
    print("-" * 70)
    print("the harness records a failure as a failure")
    kept_passed, kept_failed = passed[0], list(failed)
    buffer = io.StringIO()
    real_stdout = sys.stdout
    sys.stdout = buffer
    try:
        check(False, "a false check must be recorded as a failure")
        raises(lambda: None, "a function that raises nothing must fail")
        raises(lambda: 1 / 0, "a function that raises the wrong thing must fail")
        rejects(["--self-test"], "an argument list argparse accepts must fail")
    finally:
        sys.stdout = real_stdout
    probe_passed, probe_failed = passed[0], list(failed)
    passed[0], failed[:] = kept_passed, kept_failed
    check(len(probe_failed) - len(kept_failed) == 4,
          "a false check, a missing exception, a wrong exception and an "
          "accepted argument list are four failures, so a broken tool turns "
          "this self-test red  <-- pinned defect")
    check(probe_passed == kept_passed, "not one of those four counted as a pass")
    check(buffer.getvalue().count("FAIL  ") == 4,
          "and every one of them printed a line the operator can see")

    # ----------------------------------------------- the configuration block
    print("-" * 70)
    print("the configuration block: a switch that is off says so")
    check(sorted(CHECKS_ENABLED) == sorted(check_ids()),
          "CHECKS_ENABLED lists every registered check, so none is hidden "
          "from the operator editing it")
    check(sorted(FIXES_ENABLED) == sorted(fix_ids()),
          "and FIXES_ENABLED lists every fix")
    check(config_problems(CHECKS_ENABLED, FIXES_ENABLED) == [],
          "the shipped configuration is accepted")
    check(config_problems({"PF-6": False}, {})
          and config_problems({}, {"AP-03": False})
          and config_problems({"PF-06": "no"}, {}),
          "a mistyped id or a value that is not a bool is refused, so a "
          "check the operator turned off cannot quietly keep running")
    off_env = fake_sick()
    off_run = run(off_env, opts_with(apply=True,
                                     checks_enabled={"PF-06": False},
                                     fixes_enabled={"AP-02": False}))
    off_check = by_id(off_run["checks"], "PF-06")
    check(off_check is not None and off_check["status"] == "Skipped"
          and "CHECKS_ENABLED" in off_check["observed"],
          "a check turned off is still in the report, as Skipped, rather "
          "than vanishing and reading as a pass")
    check(len(off_run["checks"]) == len(check_ids()),
          "and the report still has one record per check")
    check(off_run["applied"] == [] and off_env.written == [],
          "the fix whose check is off is refused, and the fix turned off "
          "never runs, even with --apply")
    check([n for n in off_run["notes"] if n.startswith("off [AP-02]")],
          "and the note says which fix was turned off")
    real_allow = ALLOW_APPLY
    globals()["ALLOW_APPLY"] = False
    try:
        code, _out, err = run_main(["--apply"])
        check(code == 64 and "ALLOW_APPLY" in err,
              "ALLOW_APPLY False refuses --apply before any check runs")
    finally:
        globals()["ALLOW_APPLY"] = real_allow
    real_checks = CHECKS_ENABLED
    globals()["CHECKS_ENABLED"] = {"PF-6": False}
    try:
        code, _out, err = run_main([])
        check(code == 64 and "PF-6" in err,
              "a typo in CHECKS_ENABLED stops the run with a usage error")
    finally:
        globals()["CHECKS_ENABLED"] = real_checks

    print("-" * 70)
    lines, code = summarize(passed[0], failed)
    for line in lines:
        print(line)
    return code


# =============================================================================
# COMMAND LINE
# =============================================================================

USAGE_ERROR = 64


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a bad flag, and 2 means a finding that bears on
    lost edits. A mistyped or abbreviated flag must not read as that."""

    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        sys.exit(USAGE_ERROR)


def host_problem(host):
    """Why this is not a host name, or None. A URL pasted as a host is the
    common typo, and a probe of it would blame a server nobody asked about."""
    if not host or not host.strip():
        return "it is empty"
    if re.search(r"[\s/\\?#@]", host):
        return "it holds a space, a slash or another character a host name " \
               "cannot (give the host only, with no scheme and no path)"
    return None


def make_output_safe(stream):
    """Make a stream that cannot encode a character print an escape instead.

    A redirected console on a cp1252 Windows host raised UnicodeEncodeError
    on a user name or path outside that code page, and the traceback exited 1.
    Returns False when the stream cannot be reconfigured.
    """
    try:
        stream.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError, OSError):
        return False
    return True


def _parse(argv):
    ap = _Parser(
        prog="prostall.py",
        allow_abbrev=False,
        description="Diagnose why ArcGIS Pro is slow on this workstation, and "
                    "never report a finding the machine did not produce.",
        epilog="Check by default. Without --apply nothing on the machine "
               "changes, and without --sde-server or --portal no host is "
               "contacted, apart from reading a project folder that already "
               "lives on a share. Connection files are recorded by path and "
               "never opened.")
    ap.add_argument("--self-test", dest="self_test", action="store_true",
                    help="run the offline assertions and exit")
    ap.add_argument("--verbose", action="store_true",
                    help="print the evidence, expected values and details for "
                         "every check, not only the ones that need action")
    ap.add_argument("--json", action="store_true",
                    help="print the report as JSON instead of the console form")
    ap.add_argument("--report", metavar="DIR", default=REPORT_DIR,
                    help="write the text, JSON and HTML reports into this "
                         "directory. "
                         "Without it nothing is written anywhere.")
    ap.add_argument("--html", metavar="FILE", default=HTML_FILE,
                    help="also write the report as a web page to this file, "
                         "with copyable folder paths and cleanup scripts. "
                         "--report writes one too. It opens in your "
                         "browser unless --no-open is given.")
    ap.add_argument("--no-open", dest="no_open", action="store_true",
                    help="write the HTML report but do not open it")
    ap.add_argument("--sde-server", dest="sde_server", metavar="HOST",
                    default=SDE_SERVER,
                    help="TCP-probe this enterprise geodatabase host. Connect "
                         "only, no credential. Without it the probe is skipped.")
    ap.add_argument("--sde-port", dest="sde_port", type=int, default=SDE_PORT,
                    metavar="PORT",
                    help="port for the geodatabase probe (default %d)"
                         % SDE_PORT)
    ap.add_argument("--portal", metavar="HOST", default=PORTAL,
                    help="TCP-probe this portal host on 443. Without it the "
                         "probe is skipped.")
    ap.add_argument("--timeout", type=int, default=TIMEOUT_MS, metavar="MS",
                    help="bound on each network probe in milliseconds "
                         "(default %d)" % TIMEOUT_MS)
    ap.add_argument("--apply", action="store_true",
                    help="run the gated fixes. Off by default. Each one is "
                         "refused unless its check actually failed, prints its "
                         "own undo, and never deletes anything.")
    return ap.parse_args(argv)


def main(argv=None):
    args = _parse(sys.argv[1:] if argv is None else argv)

    # The self-test wins over everything. A test run must never be able to
    # reach a real machine, whatever else is on the command line.
    if args.self_test:
        return self_test()

    for problem in config_problems(CHECKS_ENABLED, FIXES_ENABLED):
        print("error: the configuration block: %s." % problem,
              file=sys.stderr)
        return USAGE_ERROR
    if args.apply and not ALLOW_APPLY:
        print("error: --apply is turned off by ALLOW_APPLY in the "
              "configuration block, so nothing was run.", file=sys.stderr)
        return USAGE_ERROR
    if args.timeout < 1:
        print("error: --timeout must be at least 1 millisecond.",
              file=sys.stderr)
        return USAGE_ERROR
    if not 1 <= args.sde_port <= 65535:
        print("error: --sde-port must be between 1 and 65535, got %d."
              % args.sde_port, file=sys.stderr)
        return USAGE_ERROR
    for flag, host in (("--sde-server", args.sde_server),
                       ("--portal", args.portal)):
        if host is not None and host_problem(host):
            print("error: %s %r is not a host name: %s."
                  % (flag, host, host_problem(host)), file=sys.stderr)
            return USAGE_ERROR

    make_output_safe(sys.stdout)

    env = Env()
    if not env.windows:
        # stderr, not stdout: --json must emit a document and nothing else,
        # or the caller parsing it gets a note where the report should be.
        print("note: this is a Windows workstation diagnostic. On %s almost "
              "every probe reports Skipped or Info, which is what an "
              "undetermined check looks like. Use --self-test to verify the "
              "tool itself here." % sys.platform, file=sys.stderr)

    document = run(env, {"sde_server": args.sde_server,
                         "sde_port": args.sde_port,
                         "portal": args.portal,
                         "timeout": args.timeout,
                         "apply": args.apply,
                         "checks_enabled": CHECKS_ENABLED,
                         "fixes_enabled": FIXES_ENABLED})

    if args.json:
        print(json.dumps(document, indent=1, sort_keys=True))
    else:
        for line in render(document, args.verbose):
            print(line)

    # With --json, stdout is one document and nothing else.
    out = sys.stderr if args.json else sys.stdout
    if args.html:
        try:
            html_path = write_html(document, args.html)
        except (OSError, IOError) as exc:
            print("error: could not write the HTML report: %s" % exc,
                  file=sys.stderr)
            return USAGE_ERROR
        print("", file=out)
        print("  web page : %s" % html_path, file=out)

    if args.report:
        try:
            paths = write_report(document, args.report, args.verbose)
        except (OSError, IOError) as exc:
            print("error: could not write the report: %s" % exc,
                  file=sys.stderr)
            return USAGE_ERROR
        print("", file=out)
        for path in paths:
            print("  report : %s" % path, file=out)
        print("  Diff the JSON against a known-good workstation to isolate "
              "what is different about this one.", file=out)
        if not args.html:
            html_path = paths[2]

    # One page opens, even when both --html and --report wrote one.
    if (args.html or args.report) and OPEN_HTML and not args.no_open:
        why = env.open_file(html_path)
        if why:
            print("  Could not open the web page automatically (%s). Open "
                  "the file above in a browser." % why, file=out)
        else:
            print("  Opened the web page in your browser.", file=out)

    return exit_code(document["checks"])


if __name__ == "__main__":
    sys.exit(main())
