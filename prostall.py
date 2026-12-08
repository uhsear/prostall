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
    "DL-15": True,   # OneDrive conflict copies in project folders
    "DL-16": True,   # OneDrive support for this Pro version and account
    "PF-07": True,   # Leftover ArcGIS Pro session folders
    # Performance
    "PF-02": True,   # Network file-share (SMB) settings
    "PF-03": True,   # Network share speed
    "PF-04": True,   # ArcGIS Pro version
    "PF-05": True,   # Pro display settings
    "PF-06": True,   # Pro local cache
    "PF-08": True,   # Pro search index
    "PF-43": True,   # Windows Search indexing project folders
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
    "PF-56": True,   # Project and geodatabase path length
    "PF-44": True,   # Disk type under Pro's folders
    "PF-53": True,   # Temporary folder location
    "PF-58": True,   # BitLocker on Pro's drives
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
# Esri's minimum free disk for Pro, and the most its temporary visualization
# cache "can consume ... in the user-selected location" (system requirements
# page, "latest"; UNCONFIRMED for 3.8 specifically). Whether Esri's GB means
# GiB is UNCONFIRMED: GiB is this tool's convention, so 32.0 exactly passes.
MIN_FREE_DISK_GB = 32.0
MIN_FREE_DISK_PCT = 10.0
DISK_NETWORK_TIMEOUT = 5.0      # seconds; a dead share must not hang the run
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
# Windows Search (PF-43) and Pro's indexing server (PF-08). The row cap is the
# query's own: it asks for one row more than it reports, so "1000+" is known.
# Microsoft's figure is an item count for the whole index; this check counts
# only the project folders, so it never compares against it.
SEARCH_SERVICE = "WSearch"
SEARCH_KEY = r"HKLM\SYSTEM\CurrentControlSet\Services\WSearch"
SEARCH_ROW_CAP = 1000
SEARCH_MAX_ROOTS = 5
SEARCH_QUERY_SECONDS = 15
SERVICE_STOPPED = 1
SERVICE_RUNNING = 4
START_DISABLED = 4
INDEX_TASK_READY = 3
INDEX_TASK_RUNNING = 4
# LastTaskResult values that are not a failure: never run yet, running now,
# terminated by the user. Zero is success.
INDEX_TASK_NORMAL_RESULTS = (0, 0x41301, 0x41303, 0x41306)
# This tool's allowance, not an Esri figure (UNCONFIRMED): used only when
# IndexingConfig.cfg does not state a MemoryLimit.
INDEX_SERVER_BYTES = 2 * 1024 ** 3
INDEX_SHOWN_PATHS = 5

# The event timeline reads this many days back, and at most this many events
# per log. A log that hits the cap is reported as capped, not as complete.
EVENT_WINDOW_DAYS = 14
EVENT_MAX = 200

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

# OneDrive. Esri supports projects and data on OneDrive from Pro 3.8, for work
# or school accounts with protected access. Protected access is an
# administrator setting, OptInOneDrive in Pro.settingsConfig, and it is read
# from the folder AdminSettingsPath names.
ONEDRIVE_PROTECTED_FROM = (3, 8)
ONEDRIVE_ACCOUNTS_KEY = r"HKCU\Software\Microsoft\OneDrive\Accounts"
ADMIN_SETTINGS_FILE = "Pro.settingsConfig"
SETTINGS_CONFIG_NS = "{http://schemas.esri.com/ProSettings}"
SETTINGS_CONFIG_MAX_BYTES = 1024 ** 2

# Project-folder scan bounds. A project folder is small; a file geodatabase
# holds hundreds of files, so each .gdb gets its own, larger, one-level scan,
# and only the first few .gdb folders of a run are opened.
PROJECT_SCAN_LIMIT = 800
GDB_LIST_LIMIT = 2000
GDB_LIST_MAX = 25
CONFLICT_PROJECT_EXTENSIONS = (".aprx", ".atbx", ".stylx")

# Storage Sense. The policy key is the administrator's; the user key holds
# numeric value names whose meaning Microsoft does not document.
STORAGE_SENSE_POLICY_KEY = r"HKLM\Software\Policies\Microsoft\Windows\StorageSense"
STORAGE_SENSE_USER_KEY = (r"HKCU\Software\Microsoft\Windows\CurrentVersion"
                          r"\StorageSense\Parameters\StoragePolicy")
STORAGE_SENSE_MAX_DAYS = 365

# Path length. 200 is this tool's margin, not an Esri figure: Esri says only
# that an output path over 260 characters raises error 001409 and recommends
# staying under 260 even with long paths enabled. 259 is the longest file path
# (MAX_PATH counts the terminating NUL).
PATH_WARN_CHARS = 200
PATH_FILE_MAX = 259
LONG_PATHS_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem"
LONG_PATHS_POLICY_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\FileSystem"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003

# =============================================================================
# THE STATUS CONTRACT. This is the whole point of the tool.
# =============================================================================

# Five statuses, and no sixth. A check that wants to say something else is
# saying one of these badly.
STATUSES = ("Pass", "Warn", "Fail", "Info", "Skipped")
# The fix text of a Pass: a healthy result must not send the reader to change
# anything.
NO_ACTION = "No action needed."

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

# The variables that decide where Pro writes temporary files, in the order Esri
# documents: ARCTMPDIR (Pro 3.1 and later), then TMP, then TEMP.
TEMP_VARIABLES = ("ARCTMPDIR", "TMP", "TEMP")
_FULL_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_UNEXPANDED = re.compile(r"%[^%]+%")

# MSFT_PhysicalDisk integers. The enum names are text a localized Windows might
# translate, so only the numbers are read. 3 is a hard disk, 4 an SSD and 5
# storage-class memory; 0 is what a virtual disk or a RAID set reports.
MEDIA_NAMES = {0: "unspecified", 3: "HDD", 4: "SSD", 5: "SCM"}
MEDIA_HDD = 3
MEDIA_FAST = (4, 5)
BUS_NAMES = {7: "USB", 8: "RAID", 11: "SATA", 17: "NVMe"}
BUS_USB = 7
# A hard disk is graded only under these roles. A system drive or a conda
# folder on a hard disk is listed, not graded.
STORAGE_GRADED_ROLES = ("cache", "TEMP", "ARCTMPDIR", "project")

# System.Volume.BitLockerProtection, the value File Explorer shows as a
# padlock. Microsoft does not document this property. 2 reads as off on a
# volume that is not protected; 1, 3 and 5 are the community mapping for
# protection on (UNCONFIRMED). It is not the WMI ProtectionStatus scale, where
# 1 is on and 2 is unknown, and the two must never share a table.
BITLOCKER_ON = (1, 3, 5)
BITLOCKER_OFF = (2,)
# Win32_EncryptableVolume.EncryptionMethod.
ENCRYPTION_METHODS = {
    0: "not encrypted", 1: "AES 128 with diffuser",
    2: "AES 256 with diffuser", 3: "AES 128", 4: "AES 256",
    5: "hardware encryption, no software cost", 6: "XTS-AES 128",
    7: "XTS-AES 256"}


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


def clean_root(root):
    """A sync root as a bare backslash path, or "" when it cannot be trusted.

    A drive-only root such as "C:" would otherwise class the whole drive as
    synced, and a registry value that is not a string is not a path at all.
    """
    if not isinstance(root, str):
        return ""
    root = root.strip().replace("/", "\\").rstrip("\\")
    if not root or re.match(r"^[A-Za-z]:$", root):
        return ""
    return root


def is_onedrive_path(path, onedrive_roots=(), attrs=0):
    """True when this path sits inside a OneDrive-synced tree.

    attrs is the file attribute bits of the scan entry, when the caller has
    one. A Files-On-Demand placeholder bit marks a synced item whatever the
    folder is called or wherever it is mounted, so it backs up the roots.
    """
    if not path or not path.strip():
        return False
    norm = path.replace("/", "\\")
    low = norm.lower()
    for root in onedrive_roots:
        root = clean_root(root).lower()
        # The boundary matters: a bare prefix put OneDrive2 and
        # "Contoso Archive" inside the roots OneDrive and Contoso.
        if root and (low == root or low.startswith(root + "\\")):
            return True
    if _ONEDRIVE_SEGMENT.search("\\" + norm):
        return True
    return bool(attrs & PLACEHOLDER_ATTRS)


def cloud_placeholder_only(path, onedrive_roots, attrs):
    """True when only the placeholder bits, not a root, class this as synced.

    The bits are generic cloud-file bits that Dropbox, Box and iCloud set as
    well, so the report says "cloud-synced (placeholder)" for these.
    """
    return bool(attrs & PLACEHOLDER_ATTRS) and not is_onedrive_path(
        path, onedrive_roots)


def path_class(path, onedrive_roots=(), network_drives=(), attrs=0):
    """NETWORK, ONEDRIVE or LOCAL.

    Network wins over OneDrive: a redirected folder on a share pays SMB latency
    whether or not it also syncs, and the fix for the share is the one that
    matters first.
    """
    if is_network_path(path, network_drives):
        return "NETWORK"
    if is_onedrive_path(path, onedrive_roots, attrs):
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
    Malformed XML is an empty list, as in parse_user_config. Esri does not
    document the setting, so it is internal and may change, and older Pro
    releases never wrote one: absent is an empty list.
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


def parse_settings_config(text):
    """Read an administrator Pro.settingsConfig as (settings, unreadable).

    settings maps (section, name) to (text, isLocked). Only the two levels
    Esri documents are read: <ArcGISProSettings><Section><Name>. A tag outside
    the ProSettings namespace is not a setting Pro reads, so it is not listed.
    XML comments never reach the tree, which matters: Esri's sample ships
    OptInOneDrive commented out.

    ElementTree's default parser does not resolve external entities, so a
    settings file on a share cannot make this read another file. Malformed or
    empty XML returns ({}, True), and the caller says the file was unreadable
    instead of calling every setting absent. First value wins.
    """
    from xml.etree import ElementTree

    out = {}
    if not text or not text.strip():
        return out, True
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return out, True
    for section in root:
        if not section.tag.startswith(SETTINGS_CONFIG_NS):
            continue
        section_name = section.tag[len(SETTINGS_CONFIG_NS):]
        for node in section:
            if not node.tag.startswith(SETTINGS_CONFIG_NS):
                continue
            key = (section_name, node.tag[len(SETTINGS_CONFIG_NS):])
            if key not in out:
                out[key] = (node.text or "", node.get("isLocked"))
    return out, False


def path_within(path, root):
    """True when path is root or sits under it, compared the Windows way."""
    low = (path or "").replace("/", "\\").lower().rstrip("\\")
    base = (root or "").replace("/", "\\").lower().rstrip("\\")
    return bool(base) and (low == base or low.startswith(base + "\\"))


def conflict_copy(name, hosts):
    """True when a file name is a OneDrive duplicate made on one of these PCs.

    OneDrive adds -<computer name> before the extension, with an optional
    counter. The match is on the whole stem, so WS01notes.txt and Esri's own
    P_aprx.status files do not match. The exact suffix OneDrive writes for a
    long or localized name is UNCONFIRMED, which is why only the names this
    run can read are tried.
    """
    stem = ntpath.splitext(name)[0]
    for host in hosts:
        if re.search(r"-%s(-\d+)?$" % re.escape(host), stem, re.IGNORECASE):
            return True
    return False


def pro_minor(env):
    """(major, minor) of the installed Pro from the registry, or None.

    RealVersion first, then Version. Both are written by the installer and
    agree on major.minor even when a patch is installed. Interim: the
    exe-derived release (PF-04) replaces this once it lands.
    """
    for name in ("RealVersion", "Version"):
        match = re.match(r"\s*(\d+)\.(\d+)", "%s" % (env.reg(PRO_REG_KEY, name)
                                                      or ""))
        if match:
            return int(match.group(1)), int(match.group(2))
    return None


def parse_indexing_config(text):
    """Pro's IndexingConfig.cfg as a dict, or None when it is not readable XML.

    Read-only, and parsed like user.config: ElementTree resolves no external
    entity, and malformed XML is a missing answer. The <Path> entries under
    <Paths> include the words LOCAL, UNC and SDE. They are the categories Pro
    schedules by, not folders, so only a value that looks like a path is kept.
    The child element names under GlobalFolders, IndexFolders and
    ExcludedPaths are UNCONFIRMED (they are empty on the machine this was
    written against), so every leaf element under them counts as one path.
    """
    from xml.etree import ElementTree   # imported here so a run with no
                                        # indexing file never pays for it

    if not text or not text.strip():
        return None
    try:
        root = ElementTree.fromstring(text.lstrip(u"\ufeff"))
    except ElementTree.ParseError:
        return None

    def leaf(name):
        node = root.find(name)
        if node is None or node.text is None:
            return None
        return node.text.strip()

    def real_path(value):
        return bool(value) and ("\\" in value or "/" in value or ":" in value)

    def folders(container):
        node = root.find(container)
        if node is None:
            return []
        return [n.text.strip() for n in node.iter()
                if len(n) == 0 and n.text and real_path(n.text.strip())]

    paths = [n.text.strip() for n in root.findall("Paths/PathInfo/Path")
             if n.text and real_path(n.text.strip())]
    paths.extend(folders("GlobalFolders") + folders("IndexFolders"))
    memory = leaf("MemoryLimit")
    flag = (leaf("IndexingEnabled") or "").lower()
    return {"enabled": {"true": True, "false": False}.get(flag),
            "memory_mb": int(memory) if memory and memory.isdigit() else None,
            "local_containers": leaf("IndexLocalContainers"),
            "network": leaf("IndexNetworkConnections"),
            "paths": paths, "excluded": folders("ExcludedPaths")}


def scrub_profile(path):
    """A path with the account name and the file server's name taken out.

    The report is meant to be sent to someone else, and C:\\Users\\<name> and
    \\\\<host>\\share carry who the editor is and what the network is called.
    """
    path = re.sub(r"(?i)^([a-z]:\\users\\)[^\\]+", r"\1<user>", path)
    return re.sub(r"^\\\\[^\\]+", r"\\\\<host>", path)


def search_index_sql(root):
    """The Windows Search query for one folder.

    The root is a Windows path, so it can hold an apostrophe (O'Brien). It is
    doubled for SQL here. It then travels to PowerShell as base64, so there is
    no PowerShell quoting layer to get wrong. The SCOPE syntax is UNCONFIRMED:
    the Microsoft sources give the connection string and the SystemIndex table
    and no worked example of SCOPE on a drive path.
    """
    return ("SELECT TOP %d System.ItemUrl FROM SYSTEMINDEX WHERE SCOPE='file:%s'"
            % (SEARCH_ROW_CAP + 1, root.replace("'", "''")))


def search_index_script(roots):
    """PowerShell that counts the indexed items under each root, as a JSON
    list of integers in the order of roots. It reads and never writes."""
    import base64
    payload = base64.b64encode(json.dumps(
        [search_index_sql(r) for r in roots]).encode("ascii")).decode("ascii")
    return (
        "$q = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString("
        "[Convert]::FromBase64String('%s'))); "
        "$c = New-Object -ComObject ADODB.Connection; "
        "$c.CommandTimeout = %d; "
        "$c.Open(\"Provider=Search.CollatorDSO;Extended Properties="
        "'Application=Windows';\"); "
        "$n = @(); foreach ($sql in $q) { "
        "$r = New-Object -ComObject ADODB.Recordset; $r.Open($sql, $c); "
        "$k = 0; while (-not $r.EOF) { $k++; $r.MoveNext() }; $r.Close(); "
        "$n += $k }; $c.Close(); "
        "ConvertTo-Json -Compress -InputObject @($n)"
        % (payload, SEARCH_QUERY_SECONDS))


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


def decide_backup(config_path, settings, home_class, pro_version=None):
    """DL-03. The project backup interval, and what it does not protect.

    Editors read "Create backups of project" as an autosave for their edits; it
    backs up the project file and nothing else, so a stranded version state is
    stranded regardless of this setting. On a network home folder a short
    interval is also a recurring multi-second stall, which is the pause the
    editor calls "the refresh". That is inferred, not stated by Esri: the
    .backups folder sits in the project's home folder, so it lands on the
    share (UNCONFIRMED).

    A OneDrive home folder does not warn. Esri's save-a-project page says the
    backup of a OneDrive project stays on this computer and is not synced. The
    page is stamped "latest", which is 3.8, so that is assumed from Pro 3.8 and
    reported as unconfirmed for an older or unreadable version.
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
    # A short interval plus a network home folder is the combination that
    # stalls. Either one alone is a setting, not a finding.
    if str(enabled) == "True" and 0 < minutes <= 5 and home_class == "NETWORK":
        status = "Warn"
    mm = major_minor(pro_version)
    from_3_8 = bool(mm) and tuple(int(n) for n in mm.split(".")) >= (3, 8)
    if status == "Warn":
        result = ("Pro backs up the project every %d minutes to a folder "
                  "on the network share that holds the project, which causes "
                  "a short freeze each time." % minutes)
        fix = ("In Pro, open Project > Options > General > \"Create "
               "backups of project\". Set the interval to 15 minutes or "
               "more, or turn backups off while the project is on a network "
               "folder. Tell the editor this setting does not "
               "save their edits.")
    elif str(enabled) == "True":
        result = "Project backups are on, every %s minutes." % interval
        if home_class == "ONEDRIVE":
            result += (" The project is in OneDrive, and on Pro 3.8 or "
                       "later the backups stay on this computer and are "
                       "not synced." if from_3_8 else
                       " The project is in OneDrive. Whether the backups "
                       "stay on this computer is unconfirmed for this "
                       "version of Pro.")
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
        expected="Understood as a project-file backup only. When the home "
                 "folder is on a network share, the backup folder is on the "
                 "share too (inferred, UNCONFIRMED by Esri), so an interval "
                 "of five minutes or less is a recurring multi-second stall.",
        impact="This backup copies the project file only, with no spatial "
               "data edits, and none is made for a read-only project. It "
               "does not protect the edits themselves, so it will not bring "
               "back lost edits.",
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
    were not opened. "placeholders" lists the paths whose only sign of
    syncing is a cloud-file placeholder bit, which Dropbox and Box set as
    well as OneDrive.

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
    placeholders = set(ntpath.normcase(p)
                       for p in info.get("placeholders") or [])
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
        if ntpath.normcase(path) in placeholders:
            note += "  [cloud-synced (placeholder)]"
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


def storage_sense_warns(sense):
    """True when Storage Sense can make a OneDrive project file online-only.

    Needs all three: a OneDrive project on the system drive (Storage Sense
    runs on C: only), a policy that does not disable it, and a dehydration
    threshold above zero. AllowStorageSenseGlobal absent counts as not
    disabled, because Storage Sense turns itself on when disk space runs low.
    A user value never decides this: what the numeric names mean is not
    documented.
    """
    return bool(sense and sense["projects"] and sense["allow"] != 0
                and sense["days"])


def storage_sense_lines(sense):
    """Evidence lines for a OneDrive project on the system drive, or []."""
    if not sense or not sense["projects"]:
        return []
    lines = ["OneDrive project on the system drive: %s" % path
             for path in sense["projects"][:5]]
    lines.append("Storage Sense policy: AllowStorageSenseGlobal = %s; "
                 "cloud content dehydration threshold = %s"
                 % ("<not set>" if sense["allow"] is None else sense["allow"],
                    "<not set>" if sense["days"] is None
                    else "%d day(s)" % sense["days"]))
    if sense["user"]:
        lines.append("Storage Sense, this user (raw values; Microsoft does "
                     "not document most of them): %s"
                     % ", ".join(["%s=%s" % pair for pair in sense["user"]]))
    return lines


def decide_placeholders(roots, inspected, placeholders, truncated=False,
                        sense=None):
    """DL-07. Dehydrated Files-On-Demand items under the project tree.

    A geodatabase whose component files are split between cloud-only
    placeholders and local copies stalls on every recall, and OneDrive can hold
    a lock on one of them while Pro writes another.

    truncated: the scan hit its entry cap, so entries were left unchecked. A
    clean result on a partial scan is not a Pass; a placeholder that was
    found still warns, because it is real.

    sense is the Storage Sense reading, or None. When it says Storage Sense
    can dehydrate a project on the system drive, that is a finding of its own:
    the files are local today, and Storage Sense turns them online-only later,
    so a clean placeholder scan must not read as Pass.
    """
    title = "Online-only OneDrive files in project folders"
    risk = storage_sense_warns(sense)
    sense_lines = storage_sense_lines(sense)
    sense_impact = ("Storage Sense can turn files that have not been opened "
                    "for %s day(s) back into online-only placeholders%s, and "
                    "Pro then stalls on every recall."
                    % (sense["days"] if risk else 0,
                       " when it runs" if sense and sense["allow"] is None
                       else ""))
    sense_fix = ("Right-click the project folder and choose \"Always keep on "
                 "this device\": that also keeps Storage Sense from "
                 "dehydrating it. Or ask IT to set the policy value "
                 "ConfigStorageSenseCloudContentDehydrationThreshold to 0.")
    if not roots:
        if risk:
            return dict(
                cid="DL-07", category="Storage", dataloss=True, status="Warn",
                title=title,
                result="Storage Sense can turn files in a OneDrive project "
                       "online-only. No project folder was found to scan for "
                       "placeholders today.",
                observed=["No placeholder scan ran: no project folder was "
                          "found under Documents."] + sense_lines,
                expected="No dehydrated item anywhere Pro reads a project or "
                         "a geodatabase.",
                impact=sense_impact, fix=sense_fix)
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
                          "may exist." % inspected] if truncated else [])
                      + sense_lines),
            expected="No dehydrated item anywhere Pro reads a project or a "
                     "geodatabase.",
            impact="Pro freezes while each file downloads, and OneDrive can "
                   "lock a file while Pro is writing to it."
                   + (" " + sense_impact if risk else ""),
            fix="Move the projects out of OneDrive (see DL-05 and DL-06). "
                "Until then, right-click the project folder and choose "
                "\"Always keep on this device\"."
                + (" That also keeps Storage Sense from dehydrating it."
                   if risk else ""),
            paths=list(roots))
    if truncated:
        # No NOT_MEASURED phrase here: this line also backs the Storage Sense
        # Warn, which make_check would otherwise refuse.
        scanned = ("The scan stopped at its %d-entry limit under %s; none of "
                   "the entries it inspected was online-only, and the rest "
                   "were not listed." % (inspected, "; ".join(roots)))
    else:
        scanned = ("%d entries inspected under %s; no dehydrated item found."
                   % (inspected, "; ".join(roots)))
    if risk:
        # The keep-on-device script pins the folders in paths. These are the
        # projects Storage Sense can reach, not the Projects root's parent.
        folders = []
        for path in sense["projects"]:
            folder = ntpath.dirname(path.replace("/", "\\"))
            if folder and folder not in folders:
                folders.append(folder)
        return dict(
            cid="DL-07", category="Storage", dataloss=True, status="Warn",
            title=title,
            result=("None of the %d entries this scan inspected is "
                    "online-only, but Storage Sense can turn files in a "
                    "OneDrive project online-only." % inspected
                    if truncated else
                    "No online-only files today, but Storage Sense can turn "
                    "files in a OneDrive project online-only."),
            observed=sense_lines + [scanned],
            expected="No dehydrated items, and no policy that dehydrates a "
                     "project on the system drive.",
            impact=sense_impact, fix=sense_fix, paths=folders or list(roots))
    if truncated:
        return dict(
            cid="DL-07", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not finish checking: the project folders hold more "
                   "files than this scan covers, and none of the %d it "
                   "inspected was online-only." % inspected,
            observed=[scanned] + sense_lines,
            expected="Any project folder fully local, with no Files-On-Demand "
                     "placeholders.",
            fix="In File Explorer, look in the project folders for files with "
                "a cloud icon (\"available when online\").",
            paths=list(roots))
    return dict(
        cid="DL-07", category="Storage", dataloss=True, status="Pass",
        title=title,
        result="No online-only files in the project folders.",
        observed=[scanned] + sense_lines,
        expected="No dehydrated items.", paths=list(roots))


def decide_conflicts(projects, hosts, hits, inspected, truncated, unreadable,
                     minor):
    """DL-15. OneDrive conflict copies in project folders and geodatabases.

    projects: the folders scanned (each the home of a OneDrive-class project),
    or None when the project list was not available.
    hosts: this computer's names. hits: (path, inside_gdb) for each file whose
    name carries -<host>. truncated and unreadable describe the scan itself.
    minor: (major, minor) of Pro, or None.

    A copy made on another PC carries that PC's name and cannot be matched, so
    a Pass means only "none from this computer".
    """
    title = "OneDrive conflict copies in project folders"
    expected = ("No file named after a computer, beside a project or inside a "
                "geodatabase.")
    if projects is None:
        return dict(
            cid="DL-15", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: the list of recent projects was not "
                   "available.",
            observed="The project list was not available, so no folder was "
                     "scanned for conflict copies.",
            expected=expected,
            fix="See DL-05 for where the recent projects were found.")
    if not projects:
        return dict(
            cid="DL-15", category="Storage", dataloss=True, status="Skipped",
            measured=False, title=title,
            result="Not checked: no project in a OneDrive-class folder.",
            observed="No recent project is in a folder classed as OneDrive, "
                     "so nothing was scanned. A SharePoint library synced "
                     "into a folder without OneDrive in its name is not "
                     "recognised.",
            expected=expected)
    if not hosts:
        return dict(
            cid="DL-15", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: this computer's name could not be read.",
            observed="COMPUTERNAME is empty, so the -<computer name> suffix "
                     "OneDrive adds could not be looked for. prostall does "
                     "not guess a name.",
            expected=expected)
    limits = ["Computer name searched for: %s. A copy made on another PC "
              "carries that PC's name and cannot be matched." % ", ".join(hosts),
              "Esri's own status files (_aprx.status, cloudStatus) are not "
              "counted."]
    if hits:
        inside = len([1 for _path, in_gdb in hits if in_gdb])
        lines = ["%d conflict copy(ies) named after this computer:"
                 % len(hits)]
        lines.extend(["%s  [%s]" % (path, "inside a geodatabase" if in_gdb
                                    else "project file")
                      for path, in_gdb in hits[:15]])
        lines.append("%d entries scanned in %d project folder(s)."
                     % (inspected, len(projects)))
        if truncated:
            lines.append("The scan stopped at its limit, so more may exist.")
        if unreadable:
            lines.append("%d folder(s) were unreadable." % unreadable)
        if minor is None:
            scope = ("Esri's support for projects on OneDrive depends on the "
                     "Pro version.")
        elif minor < ONEDRIVE_PROTECTED_FROM:
            scope = ("Pro %d.%d does not support projects on OneDrive, so "
                     "this is an unsupported setup." % minor)
        else:
            scope = ("Pro %d.%d supports OneDrive only for work or school "
                     "accounts with protected access (see DL-16). Without it "
                     "this is a merge-conflict risk. With it conflict copies "
                     "should be rare, so a hit is more serious. Whether "
                     "protected access is on is not read here."
                     % minor)
        return dict(
            cid="DL-15", category="Storage", dataloss=True, status="Warn",
            title=title,
            result="%d OneDrive conflict copy(ies) in project folders, %d "
                   "inside a geodatabase." % (len(hits), inside),
            observed=lines, expected=expected,
            impact="A conflict copy means two versions of one file were "
                   "written, here and elsewhere. In a geodatabase one "
                   "version's edits can be lost or the geodatabase "
                   "corrupted. " + scope,
            fix="Close Pro. Compare each copy with the original (date and "
                "size) before deleting either one. If the same file keeps "
                "duplicating on this PC, Microsoft ties the computer-name "
                "suffix to stale credentials: in Credential Manager remove "
                "the MicrosoftAccount entries, then restart OneDrive. Moving "
                "the project out of OneDrive (see DL-05) ends the risk.",
            detail=limits)
    if truncated or unreadable:
        return dict(
            cid="DL-15", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="No conflict copy found, but the scan was incomplete.",
            observed=["%d entries scanned in %d project folder(s), and no "
                      "conflict copy was found." % (inspected, len(projects)),
                      "The scan did not cover everything: %s."
                      % "; ".join(
                          (["it stopped at its limit"] if truncated else [])
                          + (["%d folder(s) were unreadable" % unreadable]
                             if unreadable else []))],
            expected=expected, detail=limits)
    return dict(
        cid="DL-15", category="Storage", dataloss=True, status="Pass",
        title=title,
        result="No OneDrive conflict copy from this computer in the project "
               "folders.",
        observed=["%d entries scanned in %d project folder(s); no file "
                  "carries the suffix -%s." % (inspected, len(projects),
                                               hosts[0])],
        expected=expected, detail=limits)


def decide_onedrive_support(projects, accounts, minor, admin, wrong_account):
    """DL-16. Is a OneDrive project in a setup Esri supports for this Pro?

    projects: (path, kind) with kind Personal, Business or None (the account
    root that holds it could not be found), or None when no project list was
    available. accounts: how many OneDrive account folders were read.
    minor: (major, minor) of Pro, or None.
    admin: {"state": unset | unreadable | read, "path", "value"}, where value
    is the lowercased OptInOneDrive text or None when the element is absent.

    Protected access is an administrator setting, so an absent OptInOneDrive
    means it is off, not unknown. HKCU belongs to the user running this, so
    on the wrong account the whole answer is withheld.
    """
    title = "OneDrive support for this Pro version and account"
    expected = ("Pro 3.8 or later, a work or school account, and protected "
                "access turned on (OptInOneDrive true) on this computer.")
    if projects is None:
        return dict(
            cid="DL-16", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: no recent project was found.",
            observed="No recent project was found, so no OneDrive project "
                     "was looked for.",
            expected=expected, fix="See DL-05.")
    if wrong_account:
        return dict(
            cid="DL-16", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check: prostall ran as the wrong account (see "
                   "DL-00).",
            observed="The OneDrive account registry is per user, and this "
                     "run read another user's, so it was not measured.",
            expected=expected, fix="Run prostall again as the editor (DL-00).")
    if not projects:
        return dict(
            cid="DL-16", category="Storage", dataloss=True, status="Pass",
            title=title,
            result="No recent project is in a OneDrive folder.",
            observed="No recent project is in a folder classed as OneDrive. "
                     "Only the recent projects DL-05 found (up to 12) were "
                     "looked at.",
            expected=expected)
    findings = []
    notes = []
    lines = ["%-9s %s" % (kind or "unknown", path) for path, kind in projects]
    personal = [p for p, kind in projects if kind == "Personal"]
    business = [p for p, kind in projects if kind == "Business"]
    unknown = [p for p, kind in projects if kind is None]
    modern = minor is not None and minor >= ONEDRIVE_PROTECTED_FROM
    if minor is None:
        lines.append("Pro version: unknown")
        notes.append("the Pro version could not be read")
    else:
        lines.append("Pro version: %d.%d (registry)" % minor)
    if personal:
        findings.append("%d project(s) are under a personal OneDrive account, "
                        "which Esri does not support." % len(personal))
    if minor is not None and not modern:
        findings.append("Pro %d.%d does not support projects on OneDrive "
                        "(3.8 and later do, with protected access)." % minor)
    if admin["state"] == "unset":
        lines.append("Protected access: AdminSettingsPath is not set")
    elif admin["state"] == "unreadable":
        lines.append("Protected access: %s is unreadable" % admin["path"])
    elif admin["value"] is None:
        lines.append("Protected access: OptInOneDrive is not set in %s"
                     % admin["path"])
    else:
        lines.append("Protected access: OptInOneDrive = %s in %s"
                     % (admin["value"], admin["path"]))
    # Only a work or school account is known to need the administrator
    # setting, so a missing setting is a verdict for Business alone. An
    # explicit false is measured whatever the account.
    if modern and (business or unknown):
        if admin["state"] == "unset":
            if business:
                findings.append("Protected access is off: no administrator "
                                "settings file is set up on this computer.")
        elif admin["state"] == "unreadable":
            notes.append("the administrator settings file could not be read")
        elif admin["value"] is None:
            if business:
                findings.append("Protected access is off: Pro.settingsConfig "
                                "does not set OptInOneDrive.")
        elif admin["value"] == "false":
            findings.append("Protected access is off: OptInOneDrive is "
                            "false.")
        elif admin["value"] != "true":
            notes.append("OptInOneDrive holds %r, which is neither true nor "
                         "false" % admin["value"])
    if not accounts:
        lines.append("OneDrive accounts: none found under HKCU")
    if unknown:
        notes.append("OneDrive path but account type could not be read: %s, "
                     "so a personal account is not ruled out"
                     % ("no account folder was found in the registry"
                        if not accounts else
                        "no account folder holds %d project(s)"
                        % len(unknown)))
    detail = ("Python scripts get no protection: file types Pro protects "
              "(.aprx, .gdb, .geodatabase, .atbx, .tbx, .shp, rasters except "
              ".crf, .stylx) are not protected in Python. Protected access "
              "works only in the Microsoft commercial cloud, and every user "
              "who shares the content needs Pro 3.8 or later with protected "
              "access. Only the recent projects DL-05 found (up to 12) were "
              "looked at.")
    if findings:
        return dict(
            cid="DL-16", category="Storage", dataloss=True, status="Warn",
            title=title,
            result="A OneDrive project is not in a setup Esri supports and "
                   "protects: " + " ".join(findings),
            observed=lines, expected=expected,
            impact="Without protected access, edits from two people or two "
                   "computers can merge badly, with possible file "
                   "corruption and data loss.",
            fix="Keep projects off OneDrive (see DL-05). Or use Pro 3.8 or "
                "later with a work or school account, and ask IT to set "
                "OptInOneDrive to true in Pro.settingsConfig, in the folder "
                "AdminSettingsPath names, on every computer that shares the "
                "content.",
            detail=detail)
    if notes:
        return dict(
            cid="DL-16", category="Storage", dataloss=True, status="Info",
            measured=False, title=title,
            result="Could not check fully: %s." % "; ".join(notes),
            observed=lines + ["Not measured: %s." % "; ".join(notes)],
            expected=expected, detail=detail)
    return dict(
        cid="DL-16", category="Storage", dataloss=True, status="Pass",
        title=title,
        result="OneDrive projects are under a work or school account, and "
               "protected access is on.",
        observed=lines, expected=expected, detail=detail)


def decide_offline_files(policy_value, cim=None, error=None):
    """DL-08. The Offline Files (CSC) client-side cache.

    Deliberately not the CSC service start value. That minifilter is
    boot-started on stock Windows whether or not the cache is enabled, so
    reading it as a stand-in reported the cache ENABLED and raised a warning on
    a machine whose cache was off - and it only ever ran on the one path where
    nobody could cross-check it, on a check that bears on data loss.

    Two things state the truth. The policy value states intent. The
    Win32_OfflineFilesCache instance states the running cache: Enabled is the
    configured state, Active the running one, and Enabled without Active means
    a restart is pending. cim is that instance as {"Enabled": bool, "Active":
    bool}, or None when it could not be read, with the reason in error. Both
    unread is unknown, never a pass. Behaviour on a Server SKU without the
    feature is UNCONFIRMED, and it reads as unread.
    """
    title = "Windows Offline Files"
    measured = (isinstance(cim, dict)
                and isinstance(cim.get("Enabled"), bool)
                and isinstance(cim.get("Active"), bool))
    policy_on = policy_value is not None and bool(policy_value)
    lines = ["Offline Files policy (NetCache, Enabled): %s"
             % ("<absent>" if policy_value is None else policy_value)]
    if measured:
        lines.append("Win32_OfflineFilesCache: Enabled = %s, Active = %s"
                     % (cim["Enabled"], cim["Active"]))
    else:
        lines.append("Win32_OfflineFilesCache: not read (%s)"
                     % (error or "no instance was returned"))
    active = measured and cim["Active"]
    if policy_on or active:
        if active:
            result = ("Offline Files is running. Windows may keep its own "
                      "copies of files from network drives.")
        else:
            result = ("Offline Files is turned on. Windows may keep its own "
                      "copies of files from network drives.")
        return dict(
            cid="DL-08", category="Network", dataloss=True, status="Warn",
            title=title, result=result, observed=lines,
            expected="Disabled. A cached copy of a geodatabase component file "
                     "can be served to Pro while the share holds a newer one.",
            impact="Pro can be handed an old copy of a geodatabase file, or "
                   "have its writes held back. Both look exactly like lost "
                   "edits.",
            fix="Ask IT to turn off Offline Files for the GIS network shares "
                "(Control Panel > Sync Center > Manage offline files). It is "
                "a machine-wide setting that other work may rely on, so "
                "prostall does not change it.")
    if measured and cim["Enabled"]:
        return dict(
            cid="DL-08", category="Network", dataloss=True, status="Info",
            title=title,
            result="Offline Files is turned on but not running yet. A restart "
                   "is needed before it takes effect.",
            observed=lines,
            expected="Disabled.",
            fix="If Offline Files should be off, ask IT to turn it off before "
                "the next restart.")
    if measured or policy_value is not None:
        return dict(
            cid="DL-08", category="Network", dataloss=True, status="Pass",
            title=title,
            result="Offline Files is turned off.",
            observed=lines,
            expected="Disabled.")
    return dict(
        cid="DL-08", category="Network", dataloss=True, status="Info",
        measured=False, title=title,
        result="Could not check: no Offline Files policy is set and Windows "
               "did not report the cache state, so whether it is on is "
               "unknown.",
        observed=lines + [
            "The CSC service start value is not used as a stand-in: it is "
            "boot-started on stock Windows regardless of the cache, and "
            "inferring from it produced a false warning."],
        expected="Offline Files disabled where geodatabases are accessed.",
        fix="Open Control Panel > Sync Center > Manage offline files and "
            "see whether Offline Files is enabled.")


def decide_crash(dumps, recent, wer_lines, wer_configured, total=None,
                 helpers=()):
    """DL-09. Crash artefacts, and the honest reading of finding none.

    helpers: (prefix, count, newest_epoch, total_bytes) for dumps that other
    Esri processes wrote beside Pro's own. They are listed and never counted:
    the status comes from dumps and recent alone. That a helper dump is not a
    Pro crash is UNCONFIRMED, so the line says it is not counted rather than
    that it is harmless.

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
    extra = ["%s: %d dump%s (%s), newest %s (Esri documents ErrorReports as "
             "the dump location; helper dumps are not counted as Pro crashes)"
             % (prefix, count, "" if count == 1 else "s", format_bytes(size),
                stamp(newest)[:10])
             for prefix, count, newest, size in helpers]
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
                                                 len(dumps))]) + extra,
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
        observed=list(wer_lines) + extra,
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
                  stale_files, problem=None, default=None, newest=None,
                  location="LOCAL", configured=False):
    """PF-06. The local display and geoprocessing cache.

    Not a data-loss cause. It is the one folder that grows unattended and that
    Pro does not reliably purge, so it is the cheapest thing to fix first.
    problem is why cache_target_problem refused the folder: the check still
    reports, but it offers no fix and no script that would rename it.

    default: the default cache folder, when Cache Path points somewhere else,
    as {"path", "bytes", "files", "newest", "limited"} (newest is an epoch).
    newest is the newest file in the configured cache, or None when it holds
    none. A default holding data and older than the configured cache is a
    folder Pro abandoned. It is reported as Info on a cache that would
    otherwise pass, and only as a line on a Warn or an absent cache. A scan
    that hit its limit cannot say which file is newest, so it never reports
    the folder as abandoned.

    location is the class of the cache path: LOCAL, NETWORK or ONEDRIVE.
    configured is True when the path came from Pro's own "Cache Path" setting
    and False when it is the default. A cache on a share or in OneDrive is a
    Warn and is never offered for the rename fix, which would move it across
    the network. Esri allows a share, so that Warn is prostall's reading of
    what a cache on the network costs. The OneDrive reading is prostall's own
    too: sync and on-demand placeholders, not an Esri statement.
    """
    title = "Pro local cache"
    off_machine = location in ("NETWORK", "ONEDRIVE")
    where = "location: %s (%s)" % (location, "set in Pro" if configured
                                   else "the default")
    extra = []
    if default and default["files"]:
        extra.append("Default cache %s: %s%s in %d files; newest %s"
                     % (default["path"], "at least " if default["limited"]
                        else "", format_bytes(default["bytes"]),
                        default["files"], stamp(default["newest"])))
    if not exists:
        return dict(
            cid="PF-06", category="Cache", status="Info",
            title=title,
            result=("The cache folder set in Pro does not exist, so Pro falls "
                    "back to the default under local app data."
                    if configured else
                    "There is no local cache folder yet."),
            observed=["%s  <absent>" % path, where] + extra,
            expected="Present, modest and self-clearing.", paths=[path])
    big, stale, ratio = cache_triggers(total_bytes, files, cache_files,
                                       stale_files)
    parts = []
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
        parts.append("The local cache %s." % " and ".join(why))
    if location == "NETWORK":
        parts.append("The cache folder is on a network location, so every "
                     "cache read and write crosses the network.")
    elif location == "ONEDRIVE":
        parts.append("The cache folder is inside a OneDrive folder, which "
                     "syncs it and can turn its files into online-only "
                     "placeholders. This is prostall's own reasoning, not an "
                     "Esri statement.")
    if not parts:
        parts.append("The local cache is a normal size (%s)."
                     % format_bytes(total_bytes))
    result = " ".join(parts)
    observed = [path,
                "%s in %d files; oldest %s; %d cache file(s) older than %d days"
                % (format_bytes(total_bytes), files, oldest, stale_files,
                   CACHE_STALE_DAYS),
                "stale fraction %.0f%%; size trigger %s; staleness trigger %s"
                % (ratio * 100.0, big, stale), where]
    if problem:
        observed.append("not safe to move aside: %s" % problem)
    status = "Warn" if (big or stale or off_machine) else "Pass"
    unused = (status == "Pass" and extra and newest is not None
              and not default["limited"] and default["newest"] < newest)
    if unused:
        return dict(
            cid="PF-06", category="Cache", status="Info", title=title,
            result="%s The old default cache at %s (%s) is no longer used."
                   % (result, default["path"], format_bytes(default["bytes"])),
            observed=observed + extra, paths=[path],
            expected="One cache folder, the one Pro is set to use.",
            fix="Pro no longer writes to the old default cache. With Pro "
                "closed you can delete that folder yourself. prostall does "
                "not delete it.")
    if status != "Warn":
        fix = NO_ACTION
    elif off_machine and not problem:
        # The menu path is UNCONFIRMED in the 3.8 interface, so it is labelled.
        fix = ("In Pro's Display options (Project > Options > Display; that "
               "path is not confirmed in Pro 3.8), set the cache "
               "location to a folder on a local drive, ideally an SSD, then "
               "restart Pro. prostall does not rename a cache that sits on "
               "the network or in OneDrive, because that moves it across the "
               "network.")
    else:
        # Esri's Display options page names the option; the menu path to it
        # is UNCONFIRMED in the 3.8 interface, so the text gives no path.
        fix = (("The cache folder is set to %s, and prostall will not move it "
                "aside: %s. Point Pro's local cache at a folder of its own%s, "
                "then run prostall again. "
                % (path, problem, ", on a local drive" if off_machine else ""))
               if problem else
               "With Pro closed, run prostall with --apply to move the cache "
               "folder aside; Pro builds a fresh one on the next start. "
               "prostall renames the folder and never deletes it, and prints "
               "the command to undo. ") + (
               "To stop it growing, turn on \"Clear Cache each time the "
               "application closes\" in Pro's Display options.")
    return dict(
        cid="PF-06", category="Cache", status=status,
        title=title, result=result, paths=[path],
        observed=observed + extra,
        expected="A display and geoprocessing cache Pro is actually reusing, "
                 "not months of orphaned cache files. Pro does not reliably "
                 "purge these. A local folder, ideally on an SSD.",
        impact="A bloated cache slows Pro's start-up and map drawing over "
               "time. It does not affect saved data."
               + (" A cache on a network or synced location also pays that "
                  "location's delay on every read and write."
                  if off_machine else ""),
        fix=fix,
        autofixable=(status == "Warn" and not problem and not off_machine))


def index_config_lines(config, network_on):
    """(lines, notes) about IndexingConfig.cfg. config None means not read."""
    if config is None:
        return ["Indexing configuration file: not read"], []
    lines = ["IndexingEnabled = %s; MemoryLimit = %s; IndexLocalContainers = %s"
             % ({True: "true", False: "false", None: "<absent>"}[
                    config["enabled"]],
                "<absent>" if config["memory_mb"] is None
                else "%d MB" % config["memory_mb"],
                config["local_containers"] or "<absent>")]
    network = [p for p, cls in config["paths"] if cls == "NETWORK"]
    for path in network[:INDEX_SHOWN_PATHS]:
        lines.append("Indexed network location: %s" % scrub_profile(path))
    if len(network) > INDEX_SHOWN_PATHS:
        lines.append("... and %d more indexed network locations"
                     % (len(network) - INDEX_SHOWN_PATHS))
    notes = []
    if network and not network_on:
        notes.append("Pro indexes %d network location(s), which is slow."
                     % len(network))
    return lines, notes


def index_task_lines(tasks, enabled):
    """(lines, notes) about the scheduled task. tasks None means not read.

    The task's own name and author are never read: the name ends with the
    account (an email address on a work profile), so it is printed as a label.
    """
    label = "ArcGIS Pro Indexing (<account>)"
    if tasks is None:
        return ["Indexing task: not read"], []
    if not tasks:
        return ["Indexing task: none found"], []
    lines = []
    notes = []
    names = {1: "Disabled", 2: "Queued", 3: "Ready", 4: "Running"}
    for task in tasks[:INDEX_SHOWN_PATHS]:
        result = task.get("result")
        lines.append("Indexing task %s: %s; last result %s; last run %s"
                     % (label, names.get(task["state"], "state %s"
                                         % task["state"]),
                        "<absent>" if result is None
                        else "0x%08X" % (result & 0xFFFFFFFF),
                        task.get("last_run") or "<absent>"))
        if (task["state"] in (INDEX_TASK_READY, INDEX_TASK_RUNNING)
                and enabled is not False):
            notes.append("The scheduled indexing task is active.")
        if (result is not None
                and (result & 0xFFFFFFFF) not in INDEX_TASK_NORMAL_RESULTS):
            notes.append("The last indexing run ended with code 0x%08X."
                         % (result & 0xFFFFFFFF))
    return lines, notes


def index_server_lines(working_set, config):
    """(lines, notes) about ArcGISIndexingServer.exe. None means not read."""
    if working_set is None:
        return ["Indexing server: not read"], []
    if not working_set:
        return ["Indexing server: not running"], []
    total = sum(working_set)
    limit = INDEX_SERVER_BYTES
    if config and config["memory_mb"]:
        limit = min(limit, config["memory_mb"] * 1024 ** 2)
    line = "Indexing server working set: %s (limit %s)" % (
        format_bytes(total), format_bytes(limit))
    if total <= limit:
        return [line], []
    return [line], ["The indexing server uses %s, over its %s limit."
                    % (format_bytes(total), format_bytes(limit))]


def decide_index(res_bytes, res_files, connection_copies, status_stamp,
                 settings, extra=None):
    """PF-08. The catalog search index.

    Indexing a network connection walks the share at startup and again on every
    incremental pass, which is one of the two ways a five-minute open happens
    on a machine that is otherwise healthy.

    extra carries what the indexing server's own files and the scheduled task
    add: config (parse_indexing_config with each path classified), tasks and
    working_set. Each is None when it could not be read, which prints "not
    read" and never reads as healthy. They add notes to the result. They never
    raise the status: only the two Warn triggers below do.
    """
    extra = extra or {}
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
    config = extra.get("config")
    notes = []
    for more_lines, more_notes in (
            index_config_lines(config, network == "True"),
            index_task_lines(extra.get("tasks"),
                             None if config is None else config["enabled"]),
            index_server_lines(extra.get("working_set"), config)):
        lines.extend(more_lines)
        notes.extend(more_notes)
    status = "Info"
    if connection_copies >= INDEX_MANY_CONNECTIONS or network == "True":
        status = "Warn"
    why = []
    if network == "True":
        why.append("indexes network folders")
    if connection_copies >= INDEX_MANY_CONNECTIONS:
        why.append("holds %d cached connection files" % connection_copies)
    notes = [n for i, n in enumerate(notes) if n not in notes[:i]]
    if settings is None and status == "Info":
        return dict(
            cid="PF-08", category="ArcGISPro", status="Info", measured=False,
            title="Pro search index",
            result=" ".join(
                ["Could not check: Pro's settings file (user.config) could "
                 "not be read or parsed, so the index settings are unknown."]
                + notes),
            observed=lines,
            expected="Network-connection indexing off on a machine whose data "
                     "is on a share, and a handful of connection copies, not "
                     "dozens.",
            fix="In Pro, open Project > Options > General > Search Index to "
                "see the settings.")
    return dict(
        cid="PF-08", category="ArcGISPro", status=status,
        title="Pro search index",
        result=" ".join(
            ["Pro's search index %s, which slows start-up."
             % " and ".join(why) if why else
             "The search index settings look normal."] + notes),
        observed=lines,
        expected="Network-connection indexing off on a machine whose data is "
                 "on a share, and a handful of connection copies, not dozens.",
        impact="Indexing network folders means Pro scans the share at every "
               "start-up and again in the background.",
        fix=("In Pro, open Project > Options > General > Search Index and "
             "turn off indexing of network connections. To rebuild the index "
             "from scratch, close Pro and empty the ESRI ResourceIndex folder."
             if status == "Warn" else ""))


def decide_search_index(start, state, local_roots, network_roots, counts,
                        error, registry_ok=True, unqueried=0):
    """PF-43. Is the Windows Search indexer crawling the project folders?

    The indexer reads every file it crawls, and a file geodatabase is many
    small files. This is Windows' own index and is separate from Pro's (PF-08).
    Whether the indexer ever locks a .gdb file is UNCONFIRMED, so this check
    is Pass or Info and never Warn.

    start is the service's Start value (None: no such service), state is the
    service state number (None: unknown), counts maps a local root to the
    number of indexed items under it (None with error when the query failed).
    unqueried counts project folders beyond the cap that were left out.
    """
    title = "Windows Search indexing project folders"
    names = {0: "boot", 1: "system", 2: "automatic", 3: "manual",
             4: "disabled"}
    if start is None:
        if not registry_ok:
            return dict(
                cid="PF-43", category="System", status="Info", measured=False,
                title=title,
                result="The Windows Search service could not be read.",
                observed="The service list could not be read, so whether "
                         "Windows Search runs was not measured this run.",
                expected="The service's Start value is readable.",
                impact="Whether Windows is reading every file in the project "
                       "folders is neither confirmed nor ruled out.")
        return dict(
            cid="PF-43", category="System", status="Skipped", measured=False,
            title=title,
            result="Not checked: Windows Search is not installed here.",
            observed="There is no WSearch service. This is normal on Windows "
                     "Server without the Windows Search Service feature.",
            expected="Windows Search installed, or nothing to crawl.",
            impact="A missing service cannot slow a project folder down.")
    mode = "%s (%s)" % (start, names.get(start, "unknown"))
    base = ["WSearch Start = %s" % mode]
    if start == START_DISABLED:
        return dict(
            cid="PF-43", category="System", status="Pass", title=title,
            result="Windows Search is disabled, so it reads no project file.",
            observed=base, expected="Windows Search off, or project folders "
                                     "excluded from it.",
            impact="")
    if not local_roots and not network_roots:
        return dict(
            cid="PF-43", category="System", status="Pass", title=title,
            result="No project folder was found for Windows Search to crawl.",
            observed=base + ["No recent project folder was found."],
            expected="Project folders excluded from Windows Search.",
            impact="")
    if state not in (SERVICE_STOPPED, SERVICE_RUNNING):
        return dict(
            cid="PF-43", category="System", status="Info", measured=False,
            title=title,
            result="Whether Windows Search runs could not be determined.",
            observed=base + ["The service state could not be read, or it is "
                             "changing; the state was not measured this "
                             "run."],
            expected="A running or stopped service.",
            impact="Whether Windows is reading every file in the project "
                   "folders is neither confirmed nor ruled out.")
    lines = base + ["WSearch state = %s"
                    % ("running" if state == SERVICE_RUNNING else "stopped")]
    for root in network_roots:
        lines.append("%s  network location, not queried; Windows Search "
                     "does not index it unless Offline Files caches it "
                     "(UNCONFIRMED)" % root)
    if state == SERVICE_STOPPED:
        return dict(
            cid="PF-43", category="System", status="Pass", title=title,
            result="Windows Search is stopped, so it reads no project file "
                   "now. Its Start type is %s, so it may start later." % mode,
            observed=lines, expected="Project folders excluded from Windows "
                                     "Search.",
            impact="")
    if not local_roots:
        return dict(
            cid="PF-43", category="System", status="Pass", title=title,
            result="Only network project folders were found, and Windows "
                   "Search does not index those.",
            observed=lines, expected="Project folders excluded from Windows "
                                     "Search.",
            impact="")
    if error or counts is None or [r for r in local_roots
                                   if not isinstance(counts.get(r), int)]:
        return dict(
            cid="PF-43", category="System", status="Info", measured=False,
            title=title,
            result="What Windows Search holds could not be determined.",
            observed=lines + ["The index query was blocked or timed out, so "
                              "the items it holds were not measured this "
                              "run."],
            expected="The index query answers.",
            impact="Whether Windows is reading every file in the project "
                   "folders is neither confirmed nor ruled out.")
    indexed = []
    for root in local_roots:
        found = counts.get(root)
        shown = ("%d+" % SEARCH_ROW_CAP if found > SEARCH_ROW_CAP
                 else "%d" % found)
        lines.append("%s  %s indexed item(s)" % (root, shown))
        if found:
            indexed.append(root)
    if unqueried:
        lines.append("%d more project folder(s) were not queried" % unqueried)
    if not indexed:
        return dict(
            cid="PF-43", category="System", status="Pass", title=title,
            result="Windows Search holds no item from the project folders.",
            observed=lines, expected="Project folders excluded from Windows "
                                     "Search.",
            impact="")
    return dict(
        cid="PF-43", category="System", status="Info", title=title,
        result="Windows Search is indexing %d project folder(s)." % len(indexed),
        observed=lines + ["Microsoft says an index above 400,000 items can "
                          "slow Windows Search. This check counts only the "
                          "project folders, up to %d each." % SEARCH_ROW_CAP],
        expected="Project folders excluded from Windows Search.",
        impact="The indexer reads every file it crawls, and a file "
               "geodatabase is many small files, so it can compete with Pro "
               "for the disk while a project opens or saves (S1, S2). That "
               "it locks the files is UNCONFIRMED.",
        fix="Exclude the project folders: Settings > Privacy & security > "
            "Searching Windows > Exclude folders from enhanced search "
            "(Windows 11), or Settings > Search > Searching Windows > Add an "
            "excluded folder (Windows 10).")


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
        fix=(NO_ACTION if good else
             "Run prostall with --apply to set it, or set it yourself in "
             "Settings > System > Display > Graphics. If the machine has only "
             "one graphics card, also check the card maker's control panel."),
        autofixable=not good)


def decide_memory(total_gb, free_gb):
    """PF-12. Installed and free memory.

    Without the unread guard a failed read computed zero and rendered as
    "Fail, total 0 GB" - a hardware verdict off a value nobody read, telling
    the operator to replace memory that is probably fine.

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
    return dict(
        cid="PF-12", category="Hardware", status=status,
        title=title, result=result,
        observed="Total %.1f GB; free %.1f GB at the time of the check, which "
                 "is a live snapshot and not a specification."
                 % (total_gb, free_gb),
        expected="At least %.0f GB for enterprise editing; %.0f GB comfortable."
                 % (MIN_MEMORY_GB, MIN_MEMORY_GB * 2),
        impact="" if status == "Pass" else
               "When memory runs short Windows swaps to disk, which makes Pro "
               "slow to open and freeze while drawing.",
        fix=fix)


def _volume_label(name, roles):
    """A volume and the reasons Pro writes there, such as "C: (system, TEMP)"."""
    return "%s (%s)" % (name, ", ".join(roles)) if roles else name


def decide_disk(volumes, unread=()):
    """PF-13. Free space on every volume Pro writes to.

    volumes: (name, total_bytes, free_bytes, roles), one per volume with its
    roles merged, such as ["system", "install", "TEMP"]. unread: (name, roles)
    for a volume that could not be read. It is named and never counted as
    enough: an unread volume is not a full one, and it is not an empty one.

    The 10% floor is kept on purpose. It catches a large volume that is nearly
    full while still showing more than the minimum, and the 32 GB floor alone
    does not.

    The figure is what Windows reports to this user, so on a share it can be
    a quota and not the disk.
    """
    title = "Free disk space"
    expected = ("At least %.0f GB and %.0f%% free on every volume Pro writes "
                "to: the system drive, the install, the cache, TEMP, the "
                "conda environments and any local project. The figure is "
                "what Windows reports free for this user, so on a share it "
                "can be a quota."
                % (MIN_FREE_DISK_GB, MIN_FREE_DISK_PCT))
    if not volumes:
        return dict(
            cid="PF-13", category="Hardware", status="Info", measured=False,
            title=title,
            result="Could not check: no drive could be read.",
            observed="No volume could be read, so free space was not measured "
                     "this run." + "".join(
                         ["\n%s  not measured" % _volume_label(n, r)
                          for n, r in unread]),
            expected=expected,
            fix="Check free space in File Explorer > This PC.")
    lines = []
    low = []
    low_roles = []
    for name, total, free, roles in volumes:
        free_gb = free / float(1024 ** 3)
        total_gb = total / float(1024 ** 3)
        pct = (100.0 * free / total) if total else 0.0
        label = _volume_label(name, roles)
        lines.append("%s %.2f GB free of %.2f GB (%.1f%%)"
                     % (label, free_gb, total_gb, pct))
        why = []
        if free_gb < MIN_FREE_DISK_GB:
            why.append("under the %.0f GB minimum" % MIN_FREE_DISK_GB)
        if pct < MIN_FREE_DISK_PCT:
            why.append("under %.0f%% free" % MIN_FREE_DISK_PCT)
        if why:
            low.append("%s has %.1f GB free (%.1f%%), %s"
                       % (_volume_label(name.rstrip("\\"), roles), free_gb,
                          pct, " and ".join(why)))
            low_roles.extend(roles)
    for name, roles in unread:
        lines.append("%s  not measured: it could not be read"
                     % _volume_label(name, roles))
    if low:
        hints = []
        if "cache" in low_roles:
            hints.append("Pro's local cache (PF-06)")
        if "TEMP" in low_roles:
            hints.append("old session folders (PF-07)")
        status = "Warn"
        result = ("Low disk space: %s." % "; ".join(low))
        impact = ("A nearly full volume that Pro writes to makes it slow and "
                  "can make it freeze."
                  + (" Pro's display cache is written there."
                     if "cache" in low_roles else "")
                  + (" Geoprocessing scratch files are written there."
                     if "TEMP" in low_roles else ""))
        fix = ("Free up space on the volume named above."
               + (" Start with %s, which grow on their own."
                  % " and ".join(hints) if hints else ""))
        measured = True
    elif unread:
        status = "Info"
        measured = False
        result = ("Not every volume Pro writes to could be read: %s. The ones "
                  "that were read have enough free space."
                  % "; ".join([_volume_label(n, r) for n, r in unread]))
        impact = ""
        fix = "Check free space on the unread volume in File Explorer > This PC."
    else:
        status = "Pass"
        measured = True
        result = "Enough free disk space on every volume Pro writes to."
        impact = ""
        fix = ""
    check = dict(cid="PF-13", category="Hardware", status=status, title=title,
                 result=result, observed=lines, expected=expected,
                 impact=impact, fix=fix)
    if not measured:
        check["measured"] = False
    return check


def decide_path_length(projects, rows, long_paths, policy, unreadable,
                       truncated):
    """PF-56. Project and geodatabase paths against the Windows path limit.

    projects: the project files covered. rows: (kind, path) with kind
    project, gdb or file, each a plain path (no \\\\?\\ prefix). long_paths and
    policy are the LongPathsEnabled values, None when absent. unreadable and
    truncated describe the listings.

    LongPathsEnabled is reported and changes nothing: Esri recommends staying
    under 260 characters even with it on. The 200-character margin is this
    tool's own. Esri error 001409 is about a tool's OUTPUT path, so the
    margin leaves room for the output a tool adds under the project.
    """
    title = "Project and geodatabase path length"
    expected = ("Every project and geodatabase path %d characters or fewer, "
                "and every file path %d or fewer." % (PATH_WARN_CHARS,
                                                      PATH_FILE_MAX))
    if not projects:
        return dict(
            cid="PF-56", category="Storage", status="Info", measured=False,
            title=title,
            result="Could not check: no recent project was found.",
            observed="No recent project was found, so no path length was "
                     "measured this run.",
            expected=expected, fix="See DL-05 for where projects were looked "
                                   "for.")
    facts = ["LongPathsEnabled = %s%s"
             % ("<absent>" if long_paths is None else long_paths,
                " (absent counts as 0)" if long_paths is None else "")]
    if policy is not None:
        facts.append("LongPathsEnabled policy = %s" % policy)
    facts.append("Projects covered: %s" % "; ".join(projects[:5])
                 + (" and %d more" % (len(projects) - 5)
                    if len(projects) > 5 else ""))
    limits = {"project": PATH_WARN_CHARS, "gdb": PATH_WARN_CHARS,
              "file": PATH_FILE_MAX}
    over = sorted([(len(path), kind, path) for kind, path in rows
                   if len(path) > limits[kind]], reverse=True)
    longest = max([len(path) for _kind, path in rows] or [0])
    if over:
        lines = ["%d path(s) over the limit; longest %d characters:"
                 % (len(over), over[0][0])]
        lines.extend(["%d  %s  %s" % (n, kind, path)
                      for n, kind, path in over[:5]])
        return dict(
            cid="PF-56", category="Storage", status="Warn", title=title,
            result="%d project or geodatabase path(s) are longer than "
                   "prostall allows (%d characters, or %d for a file)."
                   % (len(over), PATH_WARN_CHARS, PATH_FILE_MAX),
            observed=lines + facts, expected=expected,
            impact="Windows stops at 260 characters unless a program opts "
                   "in to long paths. Esri error 001409 (failed to write to "
                   "the output location) comes from an output path over 260 "
                   "characters, and the longer the project folder, the less "
                   "room a tool's output has.",
            fix="Move the project and its geodatabases to a shorter folder, "
                "for example C:\\GIS\\Projects, and keep names short. Esri "
                "recommends staying under 260 characters even when long "
                "paths are enabled, so LongPathsEnabled does not remove the "
                "need. prostall will not move projects for you.")
    if unreadable or truncated:
        why = (["%d folder(s) were unreadable" % unreadable]
               if unreadable else []) + (["a listing stopped at its limit"]
                                         if truncated else [])
        return dict(
            cid="PF-56", category="Storage", status="Info", measured=False,
            title=title,
            result="No path over the limit was found, but the listing was "
                   "incomplete.",
            observed=["Longest path seen: %d characters." % longest,
                      "Not everything was covered: %s." % "; ".join(why)]
                     + facts,
            expected=expected)
    return dict(
        cid="PF-56", category="Storage", status="Pass", title=title,
        result="Project and geodatabase paths are within the length limit.",
        observed=["Longest path: %d characters, across %d project(s)."
                  % (longest, len(projects))] + facts,
        expected=expected)


def decide_power_plan(guid, name):
    """PF-15. The active power plan.

    Not a data-loss cause on its own, but a throttled processor lengthens the
    window in which a save can time out, and a timed-out save is how an edit
    ends up stranded.
    """
    title = "Power plan"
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
    high = (guid.lower() == HIGH_PERFORMANCE_PLAN
            or bool(re.search(r"high performance|ultimate", name or "",
                              re.IGNORECASE)))
    return dict(
        cid="PF-15", category="System", status="Pass" if high else "Warn",
        title=title,
        result=("The power plan is \"%s\"." % name if high else
                "The power plan is \"%s\", which can slow the processor down "
                "to save power." % (name or "unnamed")),
        observed="%s  (%s)" % (name or "<unnamed>", guid),
        expected="High performance while docked, so the processor is not "
                 "parked during a long draw or a long save.",
        impact="" if high else
               "A slowed processor makes Pro slower to open and draw, and "
               "gives a save longer to time out.",
        fix="" if high else
            "Switch to the High performance power plan in Control Panel > "
            "Power Options. If that plan is hidden by your organisation, ask "
            "IT to raise the minimum processor state instead. It is a "
            "machine-wide setting, so prostall does not change it.")


def decide_roaming(roaming_configured, esri_bytes, esri_files):
    """PF-26. A roaming profile carrying the ESRI settings folder.

    Copied down at logon and up at logoff, which adds to both the logon time
    and the first-launch delay, and is one of the quieter reasons a machine is
    slow only in the morning.
    """
    title = "Roaming profile"
    if roaming_configured is None:
        return dict(
            cid="PF-26", category="System", status="Info", measured=False,
            title=title,
            result="Could not check whether this account uses a roaming "
                   "profile.",
            observed=["The roaming profile state could not be read.",
                      "Roaming ESRI folder = %s in %d files"
                      % (format_bytes(esri_bytes), esri_files)],
            expected="The roaming ESRI folder excluded from the roaming "
                     "profile, or a local profile.",
            fix="Ask IT whether this account uses a roaming profile.")
    return dict(
        cid="PF-26", category="System",
        status="Warn" if roaming_configured else "Pass",
        title=title,
        result=("This account uses a roaming profile, and it copies Pro's "
                "settings folder (%s) at every sign-in and sign-out."
                % format_bytes(esri_bytes) if roaming_configured else
                "This account does not use a roaming profile."),
        observed=["RoamingConfigured = %s" % roaming_configured,
                  "Roaming ESRI folder = %s in %d files"
                  % (format_bytes(esri_bytes), esri_files)],
        expected="The roaming ESRI folder excluded from the roaming profile, "
                 "or a local profile.",
        impact="" if not roaming_configured else
               "Sign-in and the first Pro start of the day are slower, "
               "because the folder is copied down from the server first.",
        fix="" if not roaming_configured else
            "Ask IT to exclude the ESRI folders (in AppData\\Roaming and "
            "AppData\\Local) from the roaming profile.")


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
        fix=(NO_ACTION if status == "Pass" else
             "With Pro closed, use the scripts in the HTML report: remove the "
             "Python variable, switch Pro back to arcgispro-py3 (or re-clone "
             "it under this release), then move the geoprocessing cache files "
             "aside so Pro builds them once, cleanly. If the wait comes back "
             "at the next start, a third-party package or add-in is the usual "
             "cause: test with add-ins turned off, and see PF-33."),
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
    missing = not supported and sql_server_named
    problems = []
    if traces:
        problems.append("ODBC tracing is on (%s), so every database call is "
                        "written to a log file"
                        % ", ".join([s for s, _p in traces]))
    if supported and older:
        problems.append("an older SQL Server driver (%s) is installed beside "
                        "the supported one" % ", ".join(older))
    if missing:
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
    steps = []
    if traces:
        steps.append("Turn ODBC tracing off with the script in the HTML "
                     "report (or in ODBC Data Sources (64-bit) > Tracing > "
                     "Stop Tracing Now).")
    if supported and older:
        steps.append("Ask IT to remove an older SQL Server driver.")
    if missing:
        steps.append("Ask IT to install ODBC Driver 18 for SQL Server.")
    elif status == "Info":
        steps.append("If the geodatabase is SQL Server, ask IT to install "
                     "ODBC Driver 18 for SQL Server.")
    return dict(
        cid="PF-31", category="Geodatabase", status=status, title=title,
        result=result, observed=observed,
        expected="One supported driver (%s), no older SQL Server driver "
                 "beside it, and tracing off." % " or ".join(ODBC_SUPPORTED),
        impact="Each connection Pro reopens at start-up waits on the driver, "
               "so a slow driver setup is a slow project open.",
        fix=" ".join(steps) if steps else NO_ACTION,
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


# --------------------------------------- where Pro's files live: PF-44, 53, 58

def _short_alias(short, name):
    """True when short looks like the 8.3 alias of the longer name."""
    match = re.match(r"^([^~]{1,6})~\d+(\.[^.]*)?$", short)
    return bool(match) and name.startswith(match.group(1))


def same_folder(first, second):
    """True when two Windows folder paths name the same place, by text alone.

    Case and a trailing backslash do not matter. A segment such as LONGNA~1 is
    read as the short alias of a longer name that starts with the same letters,
    because the registry and a process often spell one profile both ways.
    ntpath.normcase does not resolve an alias, so the comparison does it. The
    digit Windows picked is not checked (UNCONFIRMED for two names that share
    a prefix).
    """
    left = ntpath.normcase(first or "").rstrip("\\").split("\\")
    right = ntpath.normcase(second or "").rstrip("\\").split("\\")
    if len(left) != len(right):
        return False
    for one, other in zip(left, right):
        if one != other and not (_short_alias(one, other)
                                 or _short_alias(other, one)):
            return False
    return True


def folder_problem(path, exists):
    """Why a configured folder cannot be used as written, or None."""
    if not path:
        return "is empty"
    if _UNEXPANDED.search(path):
        return "holds a %NAME% that Windows cannot expand"
    if not _FULL_PATH.match(path):
        return "is not a full path"
    if exists is False:
        return "does not exist"
    return None


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_physical_disks(data):
    """{"C:": [(media, bus), ...]} from the JSON the storage read printed.

    None when the answer is not a map. A letter holds a list, one entry per
    disk behind the volume. It can hold none (a Storage Spaces volume) or
    several. An entry that is not two whole numbers is dropped, because a
    guessed media type is worse than a missing one.
    """
    if not isinstance(data, dict):
        return None
    out = {}
    for letter, disks in data.items():
        out[("%s" % letter).upper()] = [
            (d["media"], d["bus"]) for d in as_list(disks)
            if isinstance(d, dict) and _is_int(d.get("media"))
            and _is_int(d.get("bus"))]
    return out


def normalize_bitlocker(data):
    """{"C:": (shell value, method)} from the JSON the BitLocker read printed.

    Both parts are a whole number or None. The method is None unless the
    session was elevated and the WMI class exists.
    """
    if not isinstance(data, dict):
        return None
    out = {}
    for letter, row in data.items():
        row = row if isinstance(row, dict) else {}
        out[("%s" % letter).upper()] = tuple(
            [row.get(k) if _is_int(row.get(k)) else None
             for k in ("shell", "method")])
    return out


def _media_text(pairs):
    return "; ".join(["%s on %s" % (MEDIA_NAMES.get(media, "unspecified"),
                                    BUS_NAMES.get(bus, "bus %d" % bus))
                      for media, bus in pairs])


def decide_media(volumes, disks, reason, network):
    """PF-44. The kind of disk under the folders Pro reads and writes.

    volumes: [(letter, [role])], one per local drive letter. disks:
    {letter: [(media, bus)]}, or None with reason when the read failed.
    network: [(role, path)] for folders on a share, which have no local disk.

    The worst disk under a drive decides. A hard disk is graded only under the
    cache, TEMP, ARCTMPDIR or an active project. A USB bus is graded under any
    role, because a USB SSD still reports a USB bus. A drive no disk could be
    matched to, or one that reports media type 0, is Info and never Pass.
    """
    title = "Disk type under Pro's folders"
    by_hand = ("Open Task Manager > Performance and look at the type shown "
               "for each disk.")
    expected = ("The display cache, the TEMP folder and the projects being "
                "edited on an internal SSD. Esri recommends 32 GB or more "
                "free on a solid-state drive.")
    remote = ["%s  %s  on the network, so no local disk applies" % (role, path)
              for role, path in network]
    if disks is None or not volumes:
        return dict(
            cid="PF-44", category="Hardware", status="Info", measured=False,
            title=title,
            result="Could not check: the disk type behind Pro's folders was "
                   "not read.",
            observed=["The disk type was not read: %s"
                      % (reason if disks is None else
                         "no local drive letter was found for Pro's folders")]
                     + remote,
            expected=expected, fix=by_hand)
    lines = []
    warn = []
    info = []
    read = 0
    for letter, roles in volumes:
        pairs = disks.get(letter) or []
        where = ", ".join(roles)
        if not pairs:
            lines.append("%s  %s  no disk reported" % (letter, where))
            info.append("%s (%s) matched no disk" % (letter, where))
            continue
        read += 1
        lines.append("%s  %s  %s" % (letter, where, _media_text(pairs)))
        graded = [r for r in roles if r in STORAGE_GRADED_ROLES]
        hdd = [p for p in pairs if p[0] == MEDIA_HDD]
        if [p for p in pairs if p[1] == BUS_USB]:
            warn.append("%s (%s) is on a USB bus" % (letter, where))
        if hdd and graded:
            warn.append("%s (%s) is on a hard disk" % (letter, ", ".join(graded)))
        elif hdd:
            info.append("%s (%s) is on a hard disk" % (letter, where))
        if [p for p in pairs
                if p[0] != MEDIA_HDD and p[0] not in MEDIA_FAST]:
            info.append("%s reports its disk type as unspecified, as a "
                        "virtual disk or a RAID set does" % letter)
    if warn:
        return dict(
            cid="PF-44", category="Hardware", status="Warn", title=title,
            result="Pro's files sit on slow storage: %s." % "; ".join(warn),
            observed=lines + remote, expected=expected,
            impact="Pro reads and writes its display cache, scratch files "
                   "and project data all the time. On a hard disk or over "
                   "USB every one of those waits longer, which shows as slow "
                   "drawing and slow geoprocessing.",
            fix="Move the display cache, the TEMP folder and the projects "
                "being edited to an internal SSD. The cache folder is set in "
                "Project > Options > Display. TEMP and ARCTMPDIR are Windows "
                "environment variables; see PF-53.")
    if info:
        return dict(
            cid="PF-44", category="Hardware", status="Info",
            measured=read > 0, title=title,
            result="Could not grade every drive: %s." % "; ".join(info),
            observed=lines + remote, expected=expected,
            impact="An unspecified disk type is normal on a virtual machine "
                   "or a RAID set, so this is a fact for the case and not a "
                   "fault.",
            fix=by_hand)
    return dict(
        cid="PF-44", category="Hardware", status="Pass", title=title,
        result="Every drive Pro uses is a solid-state disk.",
        observed=lines + remote, expected=expected)


def decide_temp(rows, default_temp, readable=True):
    """PF-53. Where TEMP, TMP and ARCTMPDIR send Pro's scratch files.

    rows: (name, source, raw, path, class, exists) for ARCTMPDIR, TMP and TEMP
    in that order. source is user, machine, process or None when the variable
    is set nowhere. exists is None when the folder was not tested: only a full
    local path is tested, because testing a share can hang. default_temp is
    the profile's own Temp folder, or None.

    Esri's order is ARCTMPDIR, then TMP, then TEMP. A bad ARCTMPDIR is a
    Warn, because Esri says Pro ignores it. A bad TMP or TEMP is only Info: a
    missing folder can be a mapped letter this session cannot see. Esri is not
    cited for any claim that a moved TEMP, or a scratch folder on a share,
    slows Pro (UNCONFIRMED), so neither is called a fault.
    """
    title = "Temporary folder location"
    expected = ("ARCTMPDIR unset, or an existing folder on a local drive, and "
                "TEMP on a local drive.")
    scope = {"user": "user setting", "machine": "system setting",
             "process": "this process only"}
    if not [r for r in rows if r[1]]:
        return dict(
            cid="PF-53", category="Cache", status="Info",
            measured=bool(readable), title=title,
            result="TEMP, TMP and ARCTMPDIR are not set, so Windows uses the "
                   "profile's own Temp folder.",
            observed="TEMP, TMP and ARCTMPDIR are set nowhere. Windows then "
                     "uses %s." % (default_temp or "the profile Temp folder"),
            expected=expected)
    lines = []
    warn = []
    info = []
    effective = None
    for name, source, raw, path, cls, exists in rows:
        if not source:
            lines.append("%s = <not set>" % name)
            continue
        problem = folder_problem(path, exists)
        lines.append("%s = %s  (%s; %s%s)"
                     % (name, raw, scope[source], cls or "no class",
                        "; " + problem if problem else ""))
        if effective is None and path:
            effective = (name, path)
        if cls in ("NETWORK", "ONEDRIVE"):
            warn.append("%s is %s" % (name, "on a network location"
                                      if cls == "NETWORK" else
                                      "inside a OneDrive folder"))
        if problem:
            (warn if name == "ARCTMPDIR" else info).append(
                "%s %s" % (name, problem))
        if name == "ARCTMPDIR" and source == "process":
            info.append("ARCTMPDIR is set in this process only, not in "
                        "Windows, so Pro started from the Start menu does "
                        "not see it")
        if (name != "ARCTMPDIR" and cls == "LOCAL" and not problem
                and default_temp and not same_folder(path, default_temp)):
            info.append("%s was moved from the profile default (%s)"
                        % (name, default_temp))
    by_name = dict([(r[0], r) for r in rows])
    tmp, temp = by_name["TMP"], by_name["TEMP"]
    if tmp[3] and temp[3] and not same_folder(tmp[3], temp[3]):
        info.append("TMP and TEMP name different folders, and Windows uses "
                    "TMP first")
    if not temp[1] and not tmp[1]:
        info.append("TEMP is not set, so Windows uses the profile default")
    lines.append("Pro uses: %s" % (
        "%s, from %s" % (effective[1], effective[0]) if effective else
        "%s, the profile default" % (default_temp or "<unknown>")))
    if warn:
        return dict(
            cid="PF-53", category="Cache", status="Warn", title=title,
            result="Pro's temporary files are not on a usable local folder: "
                   "%s." % "; ".join(warn),
            observed=lines, expected=expected,
            impact="Pro writes session and scratch files to this folder "
                   "while it works. A folder that is missing is a failed "
                   "write, and a folder on a share or in OneDrive adds that "
                   "location's delay to every write.",
            fix="Set ARCTMPDIR, TMP and TEMP to existing folders on a local "
                "drive, in Windows environment variables (Settings > System "
                "> About > Advanced system settings). Pro reads them at "
                "sign-in, so sign out and back in afterwards.")
    if info:
        return dict(
            cid="PF-53", category="Cache", status="Info", title=title,
            result="Worth knowing about Pro's temporary folders: %s."
                   % "; ".join(info),
            observed=lines, expected=expected,
            impact="Nothing here is a fault on its own. It is what to know "
                   "when someone asks where Pro's scratch files are.")
    return dict(
        cid="PF-53", category="Cache", status="Pass", title=title,
        result="Pro's temporary files go to an existing local folder.",
        observed=lines, expected=expected)


def decide_bitlocker(volumes, rows, reason):
    """PF-58. Whether BitLocker protects the drives Pro uses. Never a Warn.

    volumes: [(letter, [role])]. rows: {letter: (shell value, method)}, or
    None with reason when the read failed. The shell value is File Explorer's
    padlock; the method is known only to an elevated session.

    BitLocker is a fact for the case, not a fault, so this is Info or Pass and
    its text never suggests undoing the encryption. A value outside the known
    set is unknown, and a drive of unknown state never lets a Pass through.
    """
    title = "BitLocker on Pro's drives"
    expected = ("Nothing to change. Software encryption can cost some speed "
                "on a fast SSD. Hardware encryption costs none.")
    if rows is None or not volumes:
        return dict(
            cid="PF-58", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check: BitLocker status was not read.",
            observed="BitLocker status was not read: %s"
                     % (reason if rows is None else
                        "no local drive letter was found for Pro's folders"),
            expected=expected)
    lines = []
    on = []
    unknown = []
    hardware = False
    for letter, roles in volumes:
        shell, method = rows.get(letter, (None, None))
        if shell in BITLOCKER_ON:
            on.append(letter)
            if method is None:
                how = "method not read (it needs administrator rights)"
            elif method in ENCRYPTION_METHODS:
                how = "method: %s" % ENCRYPTION_METHODS[method]
                hardware = hardware or method == 5
            else:
                how = "method: unknown method"
            state = "protection on; %s" % how
        elif shell in BITLOCKER_OFF:
            state = "protection off"
        else:
            unknown.append(letter)
            state = "state unknown (value %s)" % (
                "<none>" if shell is None else shell)
        lines.append("%s  %s  %s" % (letter, ", ".join(roles), state))
    if not on and unknown:
        return dict(
            cid="PF-58", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check every drive: BitLocker state is unknown "
                   "for %s." % ", ".join(unknown),
            observed=lines, expected=expected,
            fix="Compare with the padlock shown on each drive in File "
                "Explorer > This PC.")
    if on:
        return dict(
            cid="PF-58", category="Security", status="Info", title=title,
            result="BitLocker protects %s.%s"
                   % (", ".join(on),
                      " One drive uses hardware encryption, which costs no "
                      "speed." if hardware else
                      " Software encryption can cost some speed on a fast "
                      "SSD; this report does not measure that."),
            observed=lines, expected=expected,
            impact="Nothing to fix. It is recorded because it is a known "
                   "difference between two workstations that otherwise look "
                   "alike.")
    return dict(
        cid="PF-58", category="Security", status="Pass", title=title,
        result="BitLocker protection is off on every drive Pro uses.",
        observed=lines, expected=expected)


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


# The timeline row text that marks an SMB client event. decide_events tells
# these rows from a Pro hang or a dirty shutdown by this prefix.
SMB_EVENT_PREFIX = "SMB client connectivity event"


def classify_event(log, event):
    """What one event means for the timeline, or None when it is not ours.

    Matched on the provider as well as the id. Event 1002 is also written by
    Winlogon, and a timeline that counted it would report a Pro hang on a
    machine where Pro never hung.
    """
    provider = event["provider"]
    eid = event["id"]
    if log == "Application":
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
        })
    return out


def decide_events(rows, unreadable, queried, capped):
    """DL-13. The wall-clock record of hangs, crashes and dirty shutdowns.

    rows: (when, what). unreadable: (log, reason). capped: logs that hit the
    event cap. No event is never Pass: a hang the editor waits out leaves no
    event at all, so an empty window is absence of evidence. The Application
    log holds the Pro crash and hang events, so an empty timeline with that log
    unread is not measured.
    """
    title = "Crashes and freezes in the Windows event log"
    lines = ["Window: the last %d days, newest first, times in UTC."
             % EVENT_WINDOW_DAYS]
    for log, reason in unreadable:
        lines.append("%s: unreadable (%s)" % (log, reason))
    for log in capped:
        lines.append("%s: capped at %d events, so older ones are not shown"
                     % (log, EVENT_MAX))
    serious = [r for r in rows if not r[1].startswith(SMB_EVENT_PREFIX)]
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
        return dict(
            cid="DL-13", category="System", dataloss=True, status="Warn",
            title=title,
            result="The event log records %d Pro crash, freeze or unexpected "
                   "shutdown event(s) in the last %d days."
                   % (len(serious), EVENT_WINDOW_DAYS),
            observed=lines,
            expected="No ArcGIS Pro crash or hang, and no unexpected shutdown, "
                     "during editing hours.",
            impact="These times show when a Pro session ended without "
                   "saving. A freeze closed from Task Manager leaves no crash "
                   "file (DL-09), but it does leave one of these events.",
            fix="Compare the times listed under DL-13 with when the editor "
                "lost work, and include them in any support case.",
            detail="Sources: Application (Application Error 1000, Application "
                   "Hang 1002, naming ArcGISPro.exe); System (Kernel-Power "
                   "41, EventLog 6008); SMB client connectivity warnings and "
                   "errors, ids printed uninterpreted.")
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


def decide_defender(prefs, error, base_paths, pro_exe, system_env):
    """PF-17. Is Defender scanning the folders Pro reads and writes most?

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
    baseline = (["path     %s" % p for p in base_paths]
                + ["process  %s" % pro_exe])
    if [p for p in paths + procs if DEFENDER_SENTINEL.search("%s" % p)]:
        return dict(
            cid="PF-17", category="Security", status="Info", measured=False,
            title=title,
            result="Could not check: Defender only shows its exclusions to "
                   "an administrator.",
            observed=lines + ["Defender put \"N/A: Must be an administrator "
                              "to view exclusions\" where each list should "
                              "be, so what is excluded could not be "
                              "determined. Baseline that would be checked:"]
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
        found.append("the default geodatabase is not on this computer")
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

LONG_PATH_PREFIX = "\\\\?\\"
LONG_UNC_PREFIX = "\\\\?\\UNC\\"


def to_long_path(path):
    """The extended-length form of an absolute Windows path.

    Windows stops at 260 characters unless the path starts with the
    extended-length prefix, and LongPathsEnabled is off on a default install,
    so a plain walk silently loses everything deeper than that. The prefix
    switches path parsing off: only backslashes and absolute paths are legal
    behind it, so the path is made absolute and normalised first. A path that
    already starts with that prefix or with the device prefix is returned as
    it is, never prefixed twice.
    """
    if path.startswith(LONG_PATH_PREFIX) or path.startswith("\\\\.\\"):
        return path
    full = ntpath.abspath(path)
    if full.startswith("\\\\"):
        return LONG_UNC_PREFIX + full[2:]
    return LONG_PATH_PREFIX + full


def from_long_path(path):
    """Undo to_long_path. The UNC form maps back to a plain UNC path."""
    if path.startswith(LONG_UNC_PREFIX):
        return "\\\\" + path[len(LONG_UNC_PREFIX):]
    if path.startswith(LONG_PATH_PREFIX):
        return path[len(LONG_PATH_PREFIX):]
    return path


def note_unreadable(record, count, grades_on_walk=True):
    """Say on a finished record that some entries were skipped.

    A size or a count taken from a walk that skipped entries is a lower
    bound, and the report has to say so instead of showing it as a total.
    A Pass that rests on that walk is not a clean result, because the skipped
    part could hold what the check looks for, so it becomes Info. A probe
    whose Pass comes from somewhere else (the registry) passes
    grades_on_walk=False and keeps it.

    The wording must stay outside NOT_MEASURED: make_check refuses a
    Pass or Warn whose Observed text says it measured nothing, and a note that
    trips that turns a real finding into Skipped.
    """
    if not count:
        return record
    text = ("%d entries were skipped because they could not be opened, so "
            "the sizes and counts are a lower bound." % count)
    observed = record.get("observed") or []
    if not isinstance(observed, (list, tuple)):
        observed = [observed]
    record["observed"] = list(observed) + [text]
    record["result"] = "%s %s" % (record.get("result", ""), text)
    if grades_on_walk and record.get("status") == "Pass":
        record["status"] = "Info"
    return record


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
        # Windows only: past 260 characters a plain path is silently skipped
        # (LongPathsEnabled is off by default). The prefix is added here and
        # stripped from every path handed back, so callers never see it.
        walk_root = to_long_path(root) if os.name == "nt" and root else root
        added = walk_root != root
        shown = from_long_path if added else (lambda p: p)

        def said(path, exc):
            # The OSError text repeats the path, so it loses the prefix too.
            if added and getattr(exc, "filename", None):
                args = [exc.errno, exc.strerror, from_long_path(exc.filename)]
                if getattr(exc, "winerror", None) is not None:
                    args.append(exc.winerror)
                exc = OSError(*args)
            return "%s: %s" % (shown(path), exc)

        if not self.isdir(walk_root):
            return entries, unreadable, False
        base = walk_root.rstrip("\\/").count(os.sep)
        for folder, dirs, names in os.walk(
                walk_root,
                onerror=lambda e: unreadable.append(
                    said(getattr(e, "filename", None) or walk_root, e))):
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
                    # os.stat follows a junction or symlink and reports the
                    # target, with no reparse bit. The link itself is read
                    # with lstat and the bit is set here, so a caller that
                    # must not follow links can tell one from a folder.
                    # Other reparse points (OneDrive placeholders) are not
                    # links and keep the attributes stat gives them.
                    link = os.lstat(path)
                    is_link = (os.path.islink(path)
                               or getattr(link, "st_reparse_tag", 0)
                               == IO_REPARSE_TAG_MOUNT_POINT)
                    st = link if is_link else os.stat(path)
                except OSError as exc:
                    unreadable.append(said(path, exc))
                    continue
                attrs = getattr(st, "st_file_attributes", 0)
                if is_link:
                    attrs |= FILE_ATTRIBUTE_REPARSE_POINT
                entries.append(Entry(shown(path), name, st.st_size,
                                     st.st_mtime, attrs, os.path.isdir(path)))
        return entries, unreadable, False

    def read_text(self, path, limit=None):
        """File contents, or None. Never called on a connection file.

        limit caps the bytes read, for a file on a share that could be
        anything. Past the cap the text is cut, and the XML parse that follows
        fails closed.
        """
        try:
            handle = open(to_long_path(path) if os.name == "nt" else path, "rb")
        except (OSError, IOError):
            return None
        try:
            return handle.read(limit).decode("utf-8", "replace")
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
        so it does not download an online-only file. A folder is None, and so
        is a path os.stat rejects (an embedded NUL raises ValueError). A dead
        share can still block the stat: callers cap how many paths they ask
        about."""
        try:
            st = os.stat(path)
        except (OSError, ValueError):
            return None
        if (st.st_mode & 0o170000) == 0o040000:
            return None
        return st.st_mtime, getattr(st, "st_file_attributes", 0)

    def hostname(self):
        """This computer's name from the network stack, or an empty string."""
        import socket
        try:
            return socket.gethostname() or ""
        except OSError:
            return ""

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

    def service_state(self, name):
        """The service's state number (1 stopped, 4 running), or None.

        None is "unknown", and it is the answer to every failure: off
        Windows, a service that is not installed, or no right to ask. It is
        read from the service control manager with the numeric state, never
        from the text of `sc query`, which is localized. Asking for the
        status of a service starts nothing.
        """
        if not self.windows:
            return None
        try:
            import ctypes

            class ServiceStatus(ctypes.Structure):
                _fields_ = [("dwServiceType", ctypes.c_ulong),
                            ("dwCurrentState", ctypes.c_ulong),
                            ("dwControlsAccepted", ctypes.c_ulong),
                            ("dwWin32ExitCode", ctypes.c_ulong),
                            ("dwServiceSpecificExitCode", ctypes.c_ulong),
                            ("dwCheckPoint", ctypes.c_ulong),
                            ("dwWaitHint", ctypes.c_ulong)]

            advapi = ctypes.windll.advapi32
            advapi.OpenSCManagerW.restype = ctypes.c_void_p
            advapi.OpenSCManagerW.argtypes = [ctypes.c_wchar_p,
                                              ctypes.c_wchar_p, ctypes.c_ulong]
            advapi.OpenServiceW.restype = ctypes.c_void_p
            advapi.OpenServiceW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p,
                                            ctypes.c_ulong]
            advapi.QueryServiceStatus.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(ServiceStatus)]
            advapi.CloseServiceHandle.argtypes = [ctypes.c_void_p]
            manager = advapi.OpenSCManagerW(None, None, 0x1)
            if not manager:
                return None
            try:
                service = advapi.OpenServiceW(manager, name, 0x4)
                if not service:
                    return None
                try:
                    status = ServiceStatus()
                    if not advapi.QueryServiceStatus(
                            service, ctypes.pointer(status)):
                        return None
                    return int(status.dwCurrentState)
                finally:
                    advapi.CloseServiceHandle(service)
            finally:
                advapi.CloseServiceHandle(manager)
        except Exception:
            return None

    def disk(self, root, timeout=None):
        """(total_bytes, free_bytes) for a volume, or None.

        With a timeout in seconds the read runs on a thread that is given up
        on: a mapped drive whose server has gone can otherwise block the whole
        run for as long as Windows takes to give up, which is not short.
        """
        def read():
            try:
                import shutil
                usage = shutil.disk_usage(root)
                return usage.total, usage.free
            except Exception:
                return None
        if timeout is None:
            return read()
        import threading
        box = []
        worker = threading.Thread(target=lambda: box.append(read()))
        worker.daemon = True
        worker.start()
        worker.join(timeout)
        return box[0] if box else None

    def power_plan(self):
        """(guid, name) of the active power scheme, or (None, None)."""
        if not self.windows:
            return None, None
        try:
            import subprocess
            out = subprocess.check_output(["powercfg", "/getactivescheme"],
                                          stderr=subprocess.STDOUT)
            text = out.decode("utf-8", "replace")
        except Exception:
            return None, None
        match = re.search(r"([0-9a-fA-F-]{36})\s*\((.+?)\)", text)
        if not match:
            return None, None
        return match.group(1), match.group(2).strip()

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

    def _run(self, argv, timeout=120):
        """(returncode, stdout text, first stderr line) of one bounded child."""
        import subprocess   # imported here so a plain non-Windows run never
                            # spawns anything
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()   # ponytail: a hung child is not reproducible offline
            proc.communicate()
            raise
        lines = [l.strip() for l in err.decode("utf-8", "replace").splitlines()
                 if l.strip()]
        return (proc.returncode, out.decode("utf-8", "replace"),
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
                 "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding "
                 "= [Text.Encoding]::UTF8; " + script])
        except Exception as exc:
            return None, "%s: %s" % (type(exc).__name__, exc)
        if code != 0:
            return None, err
        try:
            return json.loads(out.lstrip(u"\ufeff").strip()), None
        except ValueError:
            return None, "PowerShell printed something that is not JSON"

    def defender_preferences(self):
        """The Defender fields PF-17 reads, as a dict, or (None, reason)."""
        return self._powershell_json(
            "$p = Get-MpPreference; ConvertTo-Json -Compress -InputObject "
            "@{DisableRealtimeMonitoring = $p.DisableRealtimeMonitoring; "
            "HideExclusionsFromLocalAdmins = $p.HideExclusionsFromLocalAdmins; "
            "ExclusionPath = @($p.ExclusionPath); "
            "ExclusionProcess = @($p.ExclusionProcess)}")

    def nic_power(self):
        """[{name, description, state}] for each physical adapter that is up."""
        return self._powershell_json(
            "$r = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq "
            "'Up' } | ForEach-Object { $pm = Get-NetAdapterPowerManagement "
            "-Name $_.Name -ErrorAction SilentlyContinue; [pscustomobject]@{"
            "name = $_.Name; description = $_.InterfaceDescription; state = "
            "$(if ($pm) { [string]$pm.AllowComputerToTurnOffDevice } else "
            "{ $null })} }); ConvertTo-Json -Compress -InputObject $r")

    def index_task_state(self):
        """The Pro indexing task and server, or (None, reason).

        {"tasks": [{state, result, last_run}] or None,
         "working_set": [bytes] or None}. Each half is None when its own read
        failed, so a missing ScheduledTasks module does not hide the process
        list. State is the number (1 disabled, 3 ready, 4 running). The task
        name and author are not read: the name ends with the account.
        """
        return self._powershell_json(
            "$t = $null; try { $t = @(Get-ScheduledTask -TaskName "
            "'ArcGIS*Indexing*' | ForEach-Object { $i = Get-ScheduledTaskInfo "
            "-InputObject $_ -ErrorAction SilentlyContinue; "
            "[pscustomobject]@{state = [int]$_.State; result = $(if ($i) "
            "{ [int64]$i.LastTaskResult } else { $null }); last_run = "
            "$(if ($i) { $i.LastRunTime.ToString('yyyy-MM-dd HH:mm', "
            "[Globalization.CultureInfo]::InvariantCulture) } else "
            "{ $null })} }) } catch { }; $w = $null; try { $w = @(Get-Process "
            "-Name ArcGISIndexingServer -ErrorAction SilentlyContinue | "
            "ForEach-Object { [int64]$_.WorkingSet64 }) } catch { }; "
            "ConvertTo-Json -Compress -InputObject @{tasks = $t; "
            "working_set = $w}")

    def search_index_counts(self, roots):
        """({root: items}, None) or (None, reason): Windows Search items per root.

        Read-only, and the caller asks only while WSearch is running: opening
        Search.CollatorDSO can start a manual-start service, which would be a
        state change. The command timeout is per query.
        """
        data, reason = self._powershell_json(search_index_script(roots))
        if data is None:
            return None, reason
        if (not isinstance(data, list) or len(data) != len(roots)
                or not all(isinstance(n, int) for n in data)):
            return None, "the index answered something other than counts"
        return dict(zip(roots, data)), None

    def smb_client(self):
        """The SMB client settings PF-02 reads, as a dict, or (None, reason)."""
        return self._powershell_json(
            "$c = Get-SmbClientConfiguration; ConvertTo-Json -Compress "
            "-InputObject @{EnableMultiChannel = $c.EnableMultiChannel; "
            "RequireSecuritySignature = $c.RequireSecuritySignature; "
            "DirectoryCacheLifetime = $c.DirectoryCacheLifetime; "
            "FileInfoCacheLifetime = $c.FileInfoCacheLifetime; "
            "SessionTimeout = $c.SessionTimeout}")

    def offline_files(self):
        """The Offline Files cache state DL-08 reads, or (None, reason).

        A null instance (the feature is not installed) prints null, so it
        comes back as (None, None) and never as an Enabled = False answer
        invented from an empty object.
        """
        return self._powershell_json(
            "$c = Get-CimInstance Win32_OfflineFilesCache; if ($null -eq $c) "
            "{ 'null' } else { ConvertTo-Json -Compress -InputObject "
            "@{Enabled = [bool]$c.Enabled; Active = [bool]$c.Active} }")
    def _drives_json(self, script, letters):
        """_powershell_json with the drive letters in $env:PROSTALL_DRIVES.

        The letters travel in an environment variable, not in the script
        text, so no value can be read as PowerShell. Only a letter and a
        colon, such as "C:", gets through.
        """
        wanted = [l for l in letters if re.match(r"^[A-Z]:$", l)]
        previous = os.environ.get("PROSTALL_DRIVES")
        os.environ["PROSTALL_DRIVES"] = ",".join(wanted)
        try:
            return self._powershell_json(script)
        finally:
            if previous is None:
                os.environ.pop("PROSTALL_DRIVES", None)
            else:
                os.environ["PROSTALL_DRIVES"] = previous

    def physical_disks(self, letters):
        """({"C:": [(media, bus), ...]}, None) or (None, reason).

        Reads MSFT_PhysicalDisk through CIM, which answers whole numbers.
        Get-PhysicalDisk answers enum names, and casting one to int throws.
        Partitions are listed once, with no letter filter, because Get-Partition
        throws for a letter that does not exist. A letter with partitions but
        no disk that matches has an empty list, and a letter with no partition
        is absent. No administrator rights are needed.
        """
        data, error = self._drives_json(
            "$disks = @{}; "
            "foreach ($d in Get-CimInstance -Namespace "
            "root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk) { "
            "$disks[[string]$d.DeviceId] = [pscustomobject]@{ "
            "media = [int]$d.MediaType; bus = [int]$d.BusType } }; "
            "$parts = @(); try { $parts = @(Get-Partition) } catch { }; "
            "$out = @{}; "
            "foreach ($l in ($env:PROSTALL_DRIVES -split ',')) { "
            "$mine = @($parts | Where-Object { "
            "($_.DriveLetter.ToString() + ':') -eq $l }); "
            "if ($mine.Count -gt 0) { $list = @(); "
            "foreach ($p in $mine) { $k = [string]$p.DiskNumber; "
            "if ($disks.ContainsKey($k)) { $list += $disks[$k] } }; "
            "$out[$l] = $list } }; "
            "ConvertTo-Json -Compress -Depth 4 -InputObject $out", letters)
        if error is not None:
            return None, error
        disks = normalize_physical_disks(data)
        if disks is None:
            return None, "the answer was not a map of drives"
        return disks, None

    def bitlocker(self, letters):
        """({"C:": (shell value, method)}, None) or (None, reason).

        The shell value is File Explorer's padlock, read without
        administrator rights. The method comes from Win32_EncryptableVolume
        and is read only when elevated: without it the class is refused, and
        the method stays None. Get-BitLockerVolume is not used, because its
        module is missing on Home and on a Server without the feature.
        """
        method = ""
        if self.elevated():
            method = (
                "$m = @{}; try { foreach ($v in Get-CimInstance -Namespace "
                "root\\CIMV2\\Security\\MicrosoftVolumeEncryption -ClassName "
                "Win32_EncryptableVolume) { if ($v.DriveLetter -and "
                "$null -ne $v.EncryptionMethod) { "
                "$m[[string]$v.DriveLetter] = [int]$v.EncryptionMethod } } } "
                "catch { }; foreach ($k in @($out.Keys)) { "
                "if ($m.ContainsKey($k)) { $out[$k].method = $m[$k] } }; ")
        data, error = self._drives_json(
            "$shell = New-Object -ComObject Shell.Application; $out = @{}; "
            "foreach ($l in ($env:PROSTALL_DRIVES -split ',')) { "
            "$row = @{ shell = $null; method = $null }; "
            "try { $ns = $shell.NameSpace($l); if ($ns) { "
            "$v = $ns.Self.ExtendedProperty("
            "'System.Volume.BitLockerProtection'); "
            "if ($v -is [int] -or $v -is [uint32]) { $row.shell = [int]$v } } "
            "} catch { }; $out[$l] = $row }; " + method +
            "ConvertTo-Json -Compress -Depth 4 -InputObject $out", letters)
        if error is not None:
            return None, error
        rows = normalize_bitlocker(data)
        if rows is None:
            return None, "the answer was not a map of drives"
        return rows, None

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


ONEDRIVE_ACCOUNTS_KEY = r"HKCU\Software\Microsoft\OneDrive\Accounts"
SYNC_ENGINE_KEY = r"HKCU\Software\SyncEngines\Providers\OneDrive"


def onedrive_roots(env):
    """Every local folder OneDrive syncs, as clean paths without duplicates.

    The OneDrive variables name only the personal and the main business
    folder. A SharePoint library synced to a "<Site> - Documents" folder
    under the user profile is named by none of them, and its folder name is localised, so the registry
    is the language-neutral source. The scope cache is documented in a
    community thread; the Business<N> UserFolder value and the SyncEngines
    MountPoint are UNCONFIRMED, so every value is tolerated missing. HKCU is
    the interactive user's hive: an elevated run under another administrator
    reads the wrong one and finds fewer roots.
    """
    raw = [env.getenv("OneDrive"), env.getenv("OneDriveCommercial"),
           env.getenv("OneDriveConsumer")]
    for account in env.reg_subkeys(ONEDRIVE_ACCOUNTS_KEY):
        if not account.lower().startswith("business"):
            continue
        key = ONEDRIVE_ACCOUNTS_KEY + "\\" + account
        raw.append(env.reg(key, "UserFolder"))
        raw.extend(env.reg_values(key + r"\ScopeIdToMountPointPathCache")
                   .values())
    for provider in env.reg_subkeys(SYNC_ENGINE_KEY):
        raw.append(env.reg(SYNC_ENGINE_KEY + "\\" + provider, "MountPoint"))
    roots = []
    for value in raw:
        root = clean_root(expand_vars(env, value)
                          if isinstance(value, str) else None)
        if root and root.lower() not in [r.lower() for r in roots]:
            roots.append(root)
    return roots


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


# The most paths recent_projects will stat. Pro's list held 22 on the machine
# this was written on. A dead share can stall one stat for many seconds, so the
# budget bounds the worst case; paths past it are not looked at.
RECENT_STAT_BUDGET = 24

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
    which folders were scanned, which files are online-only, which are
    synced only by their placeholder bits, and which entries are missing.

    An entry that is not on a share and whose file cannot be stat-ed is
    missing: the project was deleted, or its drive letter is no longer
    mapped. Nothing was measured about it, so it is left out of the entries
    and named in info["missing"]. Otherwise it would count as a local
    project and take one of the slots PF-22 reads. Stats stop once limit
    entries are kept, and after RECENT_STAT_BUDGET stats, so a long list of
    dead paths cannot stall the run.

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
    position = {}
    for index, path in enumerate(pro_list):
        position.setdefault(ntpath.normcase(path), index)

    def rank(item):
        if item["sources"] == [SOURCE_FOLDER]:
            return (2, -(item["mtime"] or 0))
        if item["opened"]:
            return (0, -item["opened"])
        return (1, position.get(ntpath.normcase(item["path"]), len(position)))

    # Only a folder-scan entry's rank uses mtime, and it already has one, so
    # the order is known before any stat. Stats stop at the limit and at
    # RECENT_STAT_BUDGET; an entry past the budget is not looked at at all.
    missing = []
    ranked = []
    stats = 0
    for item in sorted(merged.values(), key=rank):
        if len(ranked) >= limit:
            break
        if (item["attrs"] is None
                and path_class(item["path"], onedrive, network) != "NETWORK"):
            if stats >= RECENT_STAT_BUDGET:
                continue
            stats += 1
            seen = env.stat_file(item["path"])
            if not seen:
                missing.append(item["path"])
                continue
            item["mtime"], item["attrs"] = seen
        ranked.append(item)
    entries = []
    for item in ranked:
        when = item["opened"] or item["mtime"]
        entries.append((item["path"], stamp(when) if when else "unknown",
                        path_class(item["path"], onedrive, network,
                                   item["attrs"] or 0)))
    info = {
        "scanned": scanned,
        "missing": missing,
        "listed": len([i for i in ranked
                       if i["sources"] != [SOURCE_FOLDER]]),
        "sources": [name for name in (SOURCE_PRO, SOURCE_LINKS, SOURCE_FOLDER)
                    if [i for i in ranked if name in i["sources"]]],
        "online_only": [i["path"] for i in ranked
                        if (i["attrs"] or 0) & PLACEHOLDER_ATTRS],
        "placeholders": [i["path"] for i in ranked
                         if cloud_placeholder_only(i["path"], onedrive,
                                                   i["attrs"] or 0)]}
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
    facts["wrong_account"] = bool(others)
    return decide_session(me, profile, current, others, unreadable,
                          env.elevated())


def probe_backup(env, facts):
    path = user_config_path(env)
    facts["user_config"] = path
    settings = read_settings(env, path)
    facts["settings"] = settings
    recent = facts.get("recent") or []
    home = recent[0][2] if recent else "unknown"
    return decide_backup(path, settings, home,
                         env.reg(PRO_REG_KEY, "Version"))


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


def onedrive_projects(facts):
    """The recent projects in a OneDrive-class folder, or None.

    None means DL-05 left no list at all (it did not run, or it threw), which
    is not the same as a list with no OneDrive project in it.
    """
    if "recent" not in facts:
        return None
    return [path for path, _when, cls in facts["recent"]
            if cls == "ONEDRIVE"]


def _int_value(value, low, high):
    """An int in [low, high], or None. A registry string or bytes is None."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if low <= value <= high else None


def storage_sense_facts(env, facts):
    """The Storage Sense reading DL-07 needs, or None.

    None when no OneDrive project sits on the system drive: Storage Sense runs
    on C: only, so there is nothing to say, and an empty answer on a Server
    SKU without the feature stays silent.
    """
    system = (env.getenv("SystemDrive") or "C:").rstrip("\\/").lower()
    projects = [path for path in (onedrive_projects(facts) or [])
                if ntpath.splitdrive(path.replace("/", "\\"))[0].lower()
                == system]
    if not projects:
        return None
    user = []
    for name, value in env.reg_values(STORAGE_SENSE_USER_KEY).items():
        if name.isdigit() and _int_value(value, -2 ** 31, 2 ** 32) is not None:
            user.append((int(name), name, value))
    user.sort()
    return {"projects": projects,
            "allow": _int_value(env.reg(STORAGE_SENSE_POLICY_KEY,
                                        "AllowStorageSenseGlobal"), 0, 1),
            "days": _int_value(env.reg(
                STORAGE_SENSE_POLICY_KEY,
                "ConfigStorageSenseCloudContentDehydrationThreshold"),
                0, STORAGE_SENSE_MAX_DAYS),
            "user": [(name, value) for _n, name, value in user]}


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
    return decide_placeholders(roots, inspected, found, truncated,
                               storage_sense_facts(env, facts))


def computer_names(env):
    """The names this computer goes by, COMPUTERNAME first, once each."""
    names = []
    for name in (env.getenv("COMPUTERNAME"), env.hostname()):
        name = (name or "").strip()
        if name and name.lower() not in [n.lower() for n in names]:
            names.append(name)
    return names


def probe_conflicts(env, facts):
    """DL-15. Reads names only: no file is opened, and no placeholder is
    touched, because a directory listing does not hydrate one.

    Each project folder and each folder directly under it is listed one level
    deep, and each .gdb found is listed on its own. A single deeper scan would
    spend the project budget on the hundreds of files inside every
    geodatabase and report a clean project as incomplete.
    """
    projects = onedrive_projects(facts)
    minor = pro_minor(env)
    if not projects:
        return decide_conflicts(projects, [], [], 0, False, 0, minor)
    hosts = computer_names(env)
    folders = []
    for path in projects:
        folder = ntpath.dirname(path.replace("/", "\\"))
        if folder.lower() not in [f.lower() for f in folders]:
            folders.append(folder)
    hits = []
    gdbs = []
    state = {"inspected": 0, "unreadable": 0, "truncated": False}

    def note(path, in_gdb):
        if path.lower() not in [h[0].lower() for h in hits]:
            hits.append((path, in_gdb))

    def look(folder, limit, in_gdb=False):
        """List one folder. Returns the subfolders worth listing next."""
        entries, bad, cut = env.scan(folder, depth=1, limit=limit)
        state["inspected"] += len(entries)
        state["unreadable"] += len(bad)
        state["truncated"] = state["truncated"] or cut
        subs = []
        for e in entries:
            low = e.name.lower()
            if e.isdir:
                if e.attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                    continue
                if low.endswith(".gdb"):
                    if e.path not in gdbs:
                        gdbs.append(e.path)
                else:
                    subs.append(e.path)
            elif conflict_copy(e.name, hosts) and (
                    in_gdb or low.endswith(CONFLICT_PROJECT_EXTENSIONS)):
                note(e.path, in_gdb)
        return subs

    for folder in folders:
        subs = look(folder, PROJECT_SCAN_LIMIT)
        state["truncated"] = state["truncated"] or len(subs) > GDB_LIST_MAX
        for sub in subs[:GDB_LIST_MAX]:
            look(sub, PROJECT_SCAN_LIMIT)
    state["truncated"] = state["truncated"] or len(gdbs) > GDB_LIST_MAX
    for gdb in gdbs[:GDB_LIST_MAX]:
        look(gdb, GDB_LIST_LIMIT, in_gdb=True)
    return decide_conflicts(folders, hosts, hits, state["inspected"],
                            state["truncated"], state["unreadable"], minor)


def onedrive_accounts(env):
    """[(kind, folder)] for each OneDrive account this user has signed in.

    Personal and Business<N> are the subkey names OneDrive writes; UserFolder
    is the sync root. Locale-neutral: both are registry names.
    """
    out = []
    for sub in env.reg_subkeys(ONEDRIVE_ACCOUNTS_KEY):
        low = sub.lower()
        kind = ("Personal" if low == "personal"
                else "Business" if low.startswith("business") else None)
        folder = (env.reg("%s\\%s" % (ONEDRIVE_ACCOUNTS_KEY, sub), "UserFolder")
                  if kind else None)
        if isinstance(folder, str) and folder.strip():
            out.append((kind, expand_vars(env, folder.strip())))
    return out


def read_admin_settings(env):
    """Where OptInOneDrive stands in the administrator settings file.

    AdminSettingsPath names a FOLDER, and may hold %VARIABLES% or be a share.
    A value that already ends in the file name is tried as it is. The state
    is unset (no path), unreadable (the file is missing, empty or malformed)
    or read, with value the lowercased element text or None when absent.
    """
    folder = env.reg(PRO_REG_KEY + r"\Settings", "AdminSettingsPath")
    if not isinstance(folder, str) or not folder.strip():
        return {"state": "unset", "path": "", "value": None}
    folder = expand_vars(env, folder.strip())
    path = (folder if folder.lower().endswith(ADMIN_SETTINGS_FILE.lower())
            else ntpath.join(folder, ADMIN_SETTINGS_FILE))
    settings, unreadable = parse_settings_config(
        env.read_text(path, SETTINGS_CONFIG_MAX_BYTES))
    if unreadable:
        return {"state": "unreadable", "path": path, "value": None}
    entry = settings.get(("Authentication", "OptInOneDrive"))
    return {"state": "read", "path": path,
            "value": None if entry is None else entry[0].strip().lower()}


def probe_onedrive_support(env, facts):
    projects = onedrive_projects(facts)
    if not facts.get("recent"):
        projects = None
    if projects:
        accounts = onedrive_accounts(env)
        typed = []
        for path in projects:
            roots = [(len(root), kind) for kind, root in accounts
                     if path_within(path, root)]
            typed.append((path, max(roots)[1] if roots else None))
        projects = typed
    else:
        accounts = []
    return decide_onedrive_support(projects, len(accounts), pro_minor(env),
                                   read_admin_settings(env),
                                   facts.get("wrong_account", False))


def probe_path_length(env, facts):
    """PF-56. Lengths of the project, its .gdb folders and the files directly
    inside each .gdb. Listed through the \\\\?\\ prefix, because a plain walk
    cannot see the very paths over 259 characters this check is after."""
    recent = facts.get("recent") or []
    projects = [path for path, _when, _cls in recent]
    rows = []
    homes = []
    gdbs = 0
    unreadable = 0
    truncated = False
    for path in projects:
        rows.append(("project", path))
        home = ntpath.dirname(path.replace("/", "\\"))
        if home.lower() in homes:
            continue
        homes.append(home.lower())
        entries, bad, cut = env.scan(to_long_path(home) if home else home,
                                     depth=1, limit=GDB_LIST_LIMIT)
        unreadable += len(bad)
        truncated = truncated or cut
        for e in entries:
            if not (e.isdir and e.name.lower().endswith(".gdb")):
                continue
            if e.attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            gdb = from_long_path(e.path)
            rows.append(("gdb", gdb))
            gdbs += 1
            if gdbs > GDB_LIST_MAX:
                truncated = True
                continue
            files, bad, cut = env.scan(to_long_path(gdb), depth=1,
                                       limit=GDB_LIST_LIMIT)
            unreadable += len(bad)
            truncated = truncated or cut
            rows.extend([("file", from_long_path(f.path)) for f in files])
    return decide_path_length(
        projects, rows,
        _int_value(env.reg(LONG_PATHS_KEY, "LongPathsEnabled"), 0, 1),
        _int_value(env.reg(LONG_PATHS_POLICY_KEY, "LongPathsEnabled"), 0, 1),
        unreadable, truncated)


def probe_offline_files(env, facts):
    value = env.reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetCache",
                    "Enabled")
    cim, error = env.offline_files()
    return decide_offline_files(value, cim, error)


def probe_crash(env, facts):
    local = env.getenv("LOCALAPPDATA") or ""
    now = env.now()
    found = []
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
            found.append(e)
    # A separate pass, never a primary root: Esri's helper processes (the
    # sharing server, for one) write dumps here too, and counting those as Pro
    # crashes turned a quiet machine into a Warn. Only ArcGISPro_*.dmp, or a
    # dump named for Pro alone, is Pro's own.
    groups = {}
    entries, _, _ = env.scan(ntpath.join(local, "ESRI", "ArcGISPro"), depth=1,
                             limit=500)
    for e in entries:
        if e.isdir or not e.name.lower().endswith(".dmp"):
            continue
        stem = e.name[:-4]
        if e.name.lower().startswith("arcgispro_") or stem.lower() == "arcgispro":
            found.append(e)
            continue
        prefix = stem.split("_")[0]
        count, newest, size = groups.get(prefix, (0, 0, 0))
        groups[prefix] = (count + 1, max(newest, e.mtime), size + e.size)
    helpers = sorted([(name, count, newest, size)
                      for name, (count, newest, size) in groups.items()])
    dumps = ["%s  %s  %s" % (stamp(e.mtime), format_bytes(e.size), e.path)
             for e in found]
    recent = len([e for e in found
                  if (now - e.mtime) / 86400.0 <= CRASH_RECENT_DAYS])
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
                        len(dumps), helpers)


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
    unreadable = 0
    for name in env.subdirs(temp):
        low_name = name.lower()
        if not low_name.startswith("arcgisprotemp"):
            continue
        # the PF-07 script and its undo leave these behind on purpose
        if ".aside-" in low_name or ".rebuilt-" in low_name:
            continue
        root = ntpath.join(temp, name)
        entries, bad, _ = env.scan(root, depth=4, limit=4000)
        unreadable += len(bad)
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
    return note_unreadable(decide_protemp(folders, temp or "<TEMP unset>"),
                           unreadable)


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


def cache_locations(env):
    """(the cache folder Pro uses, the default cache folder, configured).

    Reads "Cache Path", the one value Esri documents for it, and expands any
    %VAR% in it, because Esri says the path may be typed with variables. An
    unexpanded one reads as a folder that does not exist. configured is True
    when the folder came from that setting and False for the default.
    LocalCachePath and DisplayCachePath sit beside it in the registry on a
    current install, but no Esri page documents them, so they are never read.
    """
    default = ntpath.join(env.getenv("LOCALAPPDATA") or "", "ESRI",
                          "Local Caches")
    raw = env.reg(r"HKCU\Software\ESRI\ArcGISPro\Settings", "Cache Path")
    path = expand_vars(env, "%s" % raw) if raw else ""
    return path or default, default, bool(path)


def scan_cache(env, path):
    """(entries, files, total_bytes, newest, oldest, cache_files, stale,
    hit_limit, unreadable) of a cache. Only .cache files count as stale."""
    entries, unreadable, truncated = env.scan(path, depth=CACHE_SCAN_DEPTH,
                                              limit=30000)
    files = [e for e in entries if not e.isdir]
    now = env.now()
    cache_files = [e for e in files if e.name.lower().endswith(".cache")]
    stale = len([e for e in cache_files
                 if (now - e.mtime) / 86400.0 > CACHE_STALE_DAYS])
    return (entries, files, sum([e.size for e in files]),
            max([e.mtime for e in files]) if files else None,
            min([e.mtime for e in files]) if files else now,
            len(cache_files), stale, truncated or len(entries) >= 30000,
            len(unreadable))


def probe_caches(env, facts):
    path, default, configured = cache_locations(env)
    facts["cache_path"] = path
    location = path_class(path, onedrive_roots(env), env.network_drives())
    facts["cache_path_class"] = location
    other = None
    if (env.getenv("LOCALAPPDATA")
            and ntpath.normcase(ntpath.normpath(path))
            != ntpath.normcase(ntpath.normpath(default))):
        (_e, old, size, newest, _o, _c, _s, limited,
         _u) = scan_cache(env, default)
        other = {"path": default, "bytes": size, "files": len(old),
                 "newest": newest, "limited": limited}
        facts["default_cache"] = other
    if not env.isdir(path):
        return decide_caches(path, False, 0, 0, "n/a", None, 0, default=other,
                             location=location, configured=configured)
    (entries, files, total, newest, oldest, cache_files, stale,
     _limited, unreadable) = scan_cache(env, path)
    return note_unreadable(
        decide_caches(path, True, total, len(files), stamp(oldest),
                      cache_files, stale,
                      cache_problem(env, path, [x.name for x in entries]),
                      other, newest, location, configured),
        unreadable)


def temp_variables(env):
    """(name, source, raw, path) for ARCTMPDIR, TMP and TEMP.

    Read from the user and system environment in the registry, because a
    newly started Pro inherits those and not this process's variables. A user
    value replaces the system value of the same name. The process value is
    the fallback, marked "process", so a variable set only in the shell that
    started prostall is not taken for one Pro will see. source is None when
    the variable is set nowhere. path is the raw value with %VAR% expanded.
    """
    scopes = [(scope, dict([(k.upper(), v)
                            for k, v in env.reg_values(key).items()]))
              for scope, key in ENVIRONMENT_KEYS]
    rows = []
    for name in TEMP_VARIABLES:
        source, raw = None, None
        for scope, values in scopes:
            if name in values:
                source, raw = scope, "%s" % values[name]
                break
        if source is None and env.getenv(name) is not None:
            source, raw = "process", env.getenv(name)
        rows.append((name, source, raw,
                     None if raw is None else expand_vars(env, raw).strip()))
    return rows


def temp_report(env, facts):
    """temp_variables plus each folder's class and whether it exists.

    Computed once per run. Only a full local path is tested with isdir: the
    class already answers for a share or a OneDrive folder, and testing a
    disconnected share can hang.
    """
    if "temp_rows" not in facts:
        onedrive = onedrive_roots(env)
        network = env.network_drives()
        rows = []
        for name, source, raw, path in temp_variables(env):
            cls = path_class(path, onedrive, network) if path else None
            testable = (cls == "LOCAL" and _FULL_PATH.match(path)
                        and not _UNEXPANDED.search(path))
            rows.append((name, source, raw, path, cls,
                         env.isdir(path) if testable else None))
        facts["temp_rows"] = rows
    return facts["temp_rows"]


def probe_temp(env, facts):
    profile = (env.getenv("USERPROFILE") or "").rstrip("\\/")
    default = (ntpath.join(profile, "AppData", "Local", "Temp")
               if profile else None)
    return decide_temp(temp_report(env, facts), default,
                       env.registry_readable())


def storage_roles(env, facts):
    """([(letter, [role])], [(role, path)]): the drives Pro's folders sit on.

    The roles are the system drive, the Pro install folder, the display cache,
    the folders TEMP, TMP and ARCTMPDIR name, the conda root, and each recent
    project on a local drive. Folders on a share have no local disk, so they
    come back as the second list and are never asked about. A letter that
    GetDriveTypeW calls a network drive is a share too. Computed once per run
    and kept in facts, for PF-44 and PF-58.
    """
    if "storage_volumes" in facts:
        return facts["storage_volumes"]
    paths = []
    system = env.getenv("SystemDrive")
    if system:
        paths.append(("system drive", system))
    paths.append(("Pro install folder", env.reg(PRO_REG_KEY, "InstallDir")))
    paths.append(("cache", facts.get("cache_path") or cache_locations(env)[0]))
    for name, _source, _raw, path, _cls, _exists in temp_report(env, facts):
        if path:
            paths.append(("ARCTMPDIR" if name == "ARCTMPDIR" else "TEMP", path))
    paths.append(("conda environments", env.reg(PRO_REG_KEY, "PythonCondaRoot")))
    for path, _when, cls in (facts.get("recent") or []):
        if cls == "LOCAL":
            paths.append(("project", path))
    network = [d.upper() for d in env.network_drives()]
    order = []
    roles = {}
    remote = []
    for role, path in paths:
        root = path_root("%s" % path) if path else ""
        if root.startswith("\\\\") or root.upper() in network:
            remote.append((role, path))
        elif re.match(r"^[A-Za-z]:$", root):
            letter = root.upper()
            if letter not in roles:
                roles[letter] = []
                order.append(letter)
            if role not in roles[letter]:
                roles[letter].append(role)
    facts["storage_volumes"] = ([(l, roles[l]) for l in order], remote)
    return facts["storage_volumes"]


def probe_media(env, facts):
    volumes, remote = storage_roles(env, facts)
    if not volumes:
        return decide_media(volumes, {}, None, remote)
    disks, reason = env.physical_disks([letter for letter, _r in volumes])
    return decide_media(volumes, disks, reason, remote)


def probe_bitlocker(env, facts):
    volumes, _remote = storage_roles(env, facts)
    if not volumes:
        return decide_bitlocker(volumes, {}, None)
    rows, reason = env.bitlocker([letter for letter, _r in volumes])
    return decide_bitlocker(volumes, rows, reason)


def probe_index(env, facts):
    root = ntpath.join(env.getenv("LOCALAPPDATA") or "", "ESRI", "Index")
    entries, unreadable, _ = env.scan(ntpath.join(root, "ResourceIndex"),
                                      depth=4, limit=30000)
    files = [e for e in entries if not e.isdir]
    conn_entries, conn_unreadable, _ = env.scan(
        ntpath.join(root, "Connections"), depth=2, limit=2000)
    connections = len([e for e in conn_entries
                       if not e.isdir and e.name.lower().endswith(".sde")])
    status_file = ntpath.join(root, "Config", "Status.cfg")
    status_stamp = "<absent>"
    if env.isfile(status_file):
        found, _, _ = env.scan(ntpath.join(root, "Config"), depth=1, limit=200)
        for e in found:
            if e.name.lower() == "status.cfg":
                status_stamp = stamp(e.mtime)
    config = parse_indexing_config(env.read_text(
        ntpath.join(root, "Config", "IndexingConfig.cfg")))
    if config is not None:
        onedrive = onedrive_roots(env)
        network = env.network_drives()
        skip = [p.lower() for p in config["excluded"]]
        config["paths"] = [(p, path_class(p, onedrive, network))
                           for p in config["paths"] if p.lower() not in skip]
    task, _reason = env.index_task_state()
    task = task if isinstance(task, dict) else {}
    tasks = task.get("tasks")
    working_set = task.get("working_set")
    if isinstance(tasks, list):
        tasks = [t for t in tasks
                 if isinstance(t, dict) and isinstance(t.get("state"), int)]
    else:
        tasks = None
    if isinstance(working_set, list):
        working_set = [w for w in working_set if isinstance(w, int)]
    else:
        working_set = None
    return note_unreadable(
        decide_index(sum([e.size for e in files]), len(files), connections,
                     status_stamp, facts.get("settings"),
                     {"config": config, "tasks": tasks,
                      "working_set": working_set}),
        len(unreadable) + len(conn_unreadable))


def search_roots(recent):
    """(local folders, network folders, how many local ones were left out).

    The folder of each recent project, nested ones folded into the folder that
    holds them: the query matches the whole subtree, so one query covers both.
    """
    local = []
    network = []
    for path, _when, cls in recent:
        folder = ntpath.dirname(path.replace("/", "\\"))
        if len(folder) > 3:
            folder = folder.rstrip("\\")   # a share root keeps no trailing one
        target = network if cls == "NETWORK" else local
        if folder and folder.lower() not in [f.lower() for f in target]:
            target.append(folder)
    local = [f for f in local
             if not [o for o in local if o != f
                     and f.lower().startswith(o.lower().rstrip("\\") + "\\")]]
    return (local[:SEARCH_MAX_ROOTS], network[:SEARCH_MAX_ROOTS],
            max(len(local) - SEARCH_MAX_ROOTS, 0))


def probe_search_index(env, facts):
    start = env.reg(SEARCH_KEY, "Start")
    local, network, unqueried = search_roots(facts.get("recent") or [])
    state = None
    counts = None
    error = None
    # The service is asked about only once it could be running, and the index
    # only while it runs: opening the index can start a manual-start service.
    if start is not None and start != START_DISABLED and (local or network):
        state = env.service_state(SEARCH_SERVICE)
        if state == SERVICE_RUNNING and local:
            counts, error = env.search_index_counts(local)
    return decide_search_index(start, state, local, network, counts, error,
                               env.registry_readable(), unqueried)


def probe_gpu_preference(env, facts):
    exe = facts.get("pro_exe") or pro_exe_path(env)
    facts["pro_exe"] = exe
    facts["gpu_previous"] = env.reg(GPU_PREFERENCE_KEY, exe)
    return decide_gpu_preference(exe, facts["gpu_previous"],
                                env.registry_readable())


def probe_memory(env, facts):
    total, free = env.memory()
    return decide_memory(total, free)


def probe_disk(env, facts):
    # Keyed on the lower-cased root, so C:\ and c:\ are one volume and every
    # reason Pro writes there is kept on it.
    roots = collections.OrderedDict()

    def add(path, role):
        root = path_root(path)
        if root:
            entry = roots.setdefault((root + "\\").lower(), [root + "\\", []])
            if role not in entry[1]:
                entry[1].append(role)

    add(env.getenv("SystemDrive") or "C:", "system")
    exe = facts.get("pro_exe") or pro_exe_path(env)
    add(exe, "install")
    # PF-06 may be off, so the cache folder is read again here rather than
    # dropped: the volume most likely to fill is the one the user chose.
    add(facts.get("cache_path") or cache_locations(env)[0], "cache")
    add(env.getenv("TEMP"), "TEMP")
    local = env.getenv("LOCALAPPDATA") or ""
    add(ntpath.join(local, "ESRI", "conda", "envs") if local else "", "conda")
    add(ntpath.join(ntpath.dirname(ntpath.dirname(exe)), "bin", "Python",
                    "envs", "arcgispro-py3"), "conda")
    for path, _when, cls in (facts.get("recent") or []):
        if cls == "LOCAL":
            add(path, "recent projects")
    network = env.network_drives()
    volumes = []
    unread = []
    for root, roles in roots.values():
        usage = env.disk(root, DISK_NETWORK_TIMEOUT
                         if is_network_path(root, network) else None)
        if usage:
            volumes.append((root, usage[0], usage[1], roles))
        else:
            unread.append((root, roles))
    return decide_disk(volumes, unread)


def probe_power_plan(env, facts):
    guid, name = env.power_plan()
    return decide_power_plan(guid, name)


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


def probe_roaming(env, facts):
    appdata = env.getenv("APPDATA") or ""
    entries, unreadable, _ = env.scan(ntpath.join(appdata, "ESRI"), depth=4,
                                      limit=20000)
    files = [e for e in entries if not e.isdir]
    roaming = None
    profile = (env.getenv("USERPROFILE") or "").rstrip("\\/").lower()
    root = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    for sid in env.reg_subkeys(root):
        image = env.reg("%s\\%s" % (root, sid), "ProfileImagePath")
        if image and expand_vars(env, image).rstrip("\\/").lower() == profile:
            roaming = bool(env.reg("%s\\%s" % (root, sid), "CentralProfile"))
            break
    # The roaming Pass comes from the registry, not from the walk.
    return note_unreadable(
        decide_roaming(roaming, sum([e.size for e in files]), len(files)),
        len(unreadable), grades_on_walk=False)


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
    history_bad = []
    folder = ntpath.join(appdata, "ESRI", "ArcGISPro", "ArcToolbox", "History")
    if appdata and env.isdir(folder):
        entries, history_bad, _ = env.scan(folder, depth=1, limit=100000)
        files = [e for e in entries if not e.isdir]
        history = (folder, len(files), sum([e.size for e in files]))
    facts["gp_history"] = history
    return note_unreadable(
        decide_geoprocessing(env.reg(PRO_REG_KEY, "Version"), cache, gp_files,
                             python_vars, active, clones, history),
        len(history_bad))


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
        return decide_nic(None, error)
    return decide_nic([("%s" % r.get("name"), "%s" % r.get("description"),
                        r.get("state"))
                       for r in as_list(data) if isinstance(r, dict)], None)


def event_queries():
    """(log, XPath) for the timeline. Filtered by id here, by provider later."""
    since = ("TimeCreated[timediff(@SystemTime) <= %d]"
             % (EVENT_WINDOW_DAYS * 86400000))
    return [
        ("Application",
         "*[System[Provider[@Name='Application Error' or "
         "@Name='Application Hang'] and (EventID=1000 or EventID=1002) and "
         "%s]]" % since),
        ("System", "*[System[(EventID=41 or EventID=6008) and %s]]" % since),
        ("Microsoft-Windows-SMBClient/Connectivity",
         "*[System[(Level=1 or Level=2 or Level=3) and %s]]" % since),
    ]


def probe_events(env, facts):
    rows = []
    unreadable = []
    capped = []
    queries = event_queries()
    for log, query in queries:
        text, error = env.events(log, query, EVENT_MAX)
        found = None if error else parse_events(text)
        if found is None:
            unreadable.append((log, error or "the reply was not XML"))
            continue
        if len(found) >= EVENT_MAX:
            capped.append(log)
        for event in found:
            what = classify_event(log, event)
            if what:
                rows.append((event["when"], what))
    return decide_events(rows, unreadable, len(queries), capped)


def probe_smb(env, facts):
    config, error = env.smb_client()
    shares = len([1 for _p, _w, cls in (facts.get("recent") or [])
                  if cls == "NETWORK"])
    if not isinstance(config, dict):
        return decide_smb(None, error or "the answer was not a settings "
                                         "object", shares)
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
    for name, tail in LOCALSYSTEM_PROFILE_VARS.items():
        out[name] = ntpath.join(root, tail)
    return out


def probe_defender(env, facts):
    prefs, error = env.defender_preferences()
    exe = facts.get("pro_exe") or pro_exe_path(env)
    base = [ntpath.dirname(ntpath.dirname(exe))]
    for name in ("LOCALAPPDATA", "APPDATA"):
        value = env.getenv(name)
        if value:
            base.append(ntpath.join(value, "ESRI"))
    if not isinstance(prefs, dict):
        prefs = None
        error = error or "the answer was not a settings object"
    return decide_defender(prefs, error, base, exe, defender_system_env(env))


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
        ("DL-15", "Storage", "OneDrive conflict copies in project folders", True,
         lambda: probe_conflicts(env, facts)),
        ("DL-16", "Storage", "OneDrive support for this Pro version and account",
         True, lambda: probe_onedrive_support(env, facts)),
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
        ("PF-43", "System", "Windows Search indexing project folders", False,
         lambda: probe_search_index(env, facts)),
        ("PF-11", "Hardware", "Graphics card used by Pro", False,
         lambda: probe_gpu_preference(env, facts)),
        ("PF-12", "Hardware", "Memory (RAM)", False,
         lambda: probe_memory(env, facts)),
        ("PF-13", "Hardware", "Free disk space", False,
         lambda: probe_disk(env, facts)),
        ("PF-15", "System", "Power plan", False,
         lambda: probe_power_plan(env, facts)),
        ("PF-17", "Security", "Antivirus exclusions (Microsoft Defender)", False,
         lambda: probe_defender(env, facts)),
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
        ("PF-56", "Storage", "Project and geodatabase path length", False,
         lambda: probe_path_length(env, facts)),
        ("PF-44", "Hardware", "Disk type under Pro's folders", False,
         lambda: probe_media(env, facts)),
        ("PF-53", "Cache", "Temporary folder location", False,
         lambda: probe_temp(env, facts)),
        ("PF-58", "Security", "BitLocker on Pro's drives", False,
         lambda: probe_bitlocker(env, facts)),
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
    if facts.get("cache_path_class") in ("NETWORK", "ONEDRIVE"):
        return None   # a rename would move the cache across the network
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
    "    $cache = $cache.TrimEnd('\\')\n"
    # A rename or move across a share, or out of OneDrive, is not offered:
    # $cache becomes $null and each script below skips it.
    "    if ($cache -like '\\\\*' -or $cache -match '\\\\OneDrive( -|\\\\|$)' "
    "-or\n"
    "        ($cache -match '^[A-Za-z]:' -and (New-Object IO.DriveInfo "
    "($cache.Substring(0, 1))).DriveType -eq 'Network')) {\n"
    "        Write-Warning \"The cache is on the network or in OneDrive "
    "($cache), so this script leaves it alone. Set a local cache folder in "
    "Project > Options > Display.\"\n"
    "        $cache = $null\n"
    "    }\n")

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
    "    $why = if ($cache) { & $cacheUnsafe $cache }\n"
    % (CACHE_SCAN_DEPTH - 1))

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
            + "    if (-not $cache) { return }\n" + _CACHE_GUARD
            + _CACHE_REFUSED + _GP_FILES + "}")


def _whole_cache_script():
    return ("& {\n" + _PRO_CLOSED + _STAMP + _ASIDE + _CACHE_PATH
            + _CACHE_GUARD + _CACHE_REFUSED
            + "    if ($cache) { $null = & $aside $cache }\n}")


def _everything_script():
    exprs = dict(_FOLDERS)
    return ("& {\n" + _PRO_CLOSED + _STAMP + _ASIDE + _CACHE_PATH
            + _CACHE_GUARD
            + "    $failed = 0\n"
            + "    if ($why) { Write-Warning \"Not touching $cache because "
              "$why.\"; $failed++ }\n"
              "    elseif ($cache -and -not (& $aside $cache)) { $failed++ }\n"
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
                "    if (-not $pro) { $pro = Join-Path $env:ProgramFiles "
                "'ArcGIS\\Pro' }\n"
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
            "$env:LOCALAPPDATA 'ESRI\\ArcGISPro') -File -Filter "
            "'ArcGISPro_*.dmp' -ErrorAction SilentlyContinue) +\n"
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
            "    $before = (powercfg /getactivescheme) -replace "
            "'.*GUID:\\s*([0-9a-fA-F-]+).*', '$1'\n"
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
                 mem=(None, None), disks=None, power=(None, None),
                 tcp_map=None, envvars=None, text=None, user="editor",
                 admin=False, clock=1700000000.0, unreadable=(), ps=None,
                 events=None, listing=None, zips=None, netdrives=(),
                 dns=None, blobs=None, hostname="", services=None):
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
        self._hostname = hostname
        self.text_reads = []
        self._services = dict(services or {})
        self.search_queries = []
        self.zip_reads = []
        self.stat_calls = []
        self.written = []
        self.disk_timeouts = {}
        self.asked = []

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
        key = _norm(from_long_path(root))
        prefixed = root.startswith(LONG_PATH_PREFIX)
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
                # the real walk returns the prefix it was given
                entries.append(Entry(to_long_path(path) if prefixed else path,
                                     name, size,
                                     self._clock - age_days * 86400.0, attrs,
                                     is_dir))
                if is_dir and level + 1 < depth:
                    queue.append((_norm(path), level + 1))
        return entries, unreadable, False

    def read_text(self, path, limit=None):
        self.text_reads.append(path)
        return self._text.get(_norm(path))

    def read_bytes(self, path, limit):
        found = self._blobs.get(_norm(path))
        return None if found is None else found[:limit]

    def stat_file(self, path):
        parent = _norm(ntpath.dirname(path.replace("/", "\\")))
        leaf = ntpath.basename(path.replace("/", "\\")).lower()
        self.stat_calls.append(path)
        for name, _size, age_days, attrs, is_dir in self._tree.get(
                parent, ("", []))[1]:
            if name.lower() == leaf and not is_dir:
                return self._clock - age_days * 86400.0, attrs
        return None

    def hostname(self):
        return self._hostname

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

    def disk(self, root, timeout=None):
        self.disk_timeouts[_norm(root)] = timeout
        return self._disks.get(_norm(root))

    def power_plan(self):
        return self._power

    def service_state(self, name):
        return self._services.get(name)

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

    def defender_preferences(self):
        return self._answer("defender")

    def nic_power(self):
        return self._answer("nic")

    def smb_client(self):
        return self._answer("smb")

    def offline_files(self):
        return self._answer("offline_files")

    def physical_disks(self, letters):
        self.asked.append(("physical_disks", list(letters)))
        return self._answer("physical_disks")

    def bitlocker(self, letters):
        self.asked.append(("bitlocker", list(letters)))
        return self._answer("bitlocker")

    def index_task_state(self):
        return self._answer("index_task")

    def search_index_counts(self, roots):
        self.search_queries.append(list(roots))
        return self._answer("search_index")

    def events(self, log, query, count):
        return self._events.get(log, (None, "no such log on the stand-in "
                                            "machine"))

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
    """A synthetic wevtutil reply. events: (provider, id, when, data, level)."""
    body = []
    for provider, eid, when, data, level in events:
        body.append(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/"
            "event'><System><Provider Name='%s'/><EventID>%d</EventID>"
            "<Level>%d</Level><TimeCreated SystemTime='%s.1234567Z'/>"
            "<Computer>WS-EXAMPLE</Computer></System><EventData>%s"
            "</EventData></Event>"
            % (provider, eid, level, when,
               "".join(["<Data>%s</Data>" % d for d in data])))
    return "<Events>\r\n%s</Events>\r\n" % "".join(body)


QUIET_LOGS = {"Application": (event_xml(), None),
              "System": (event_xml(), None),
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
             SEARCH_KEY: {"Start": 4},
             r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps":
                 {"DumpFolder": r"C:\ProgramData\CrashDumps"},
             GPU_PREFERENCE_KEY:
                 {r"C:\Program Files\ArcGIS\Pro\bin\ArcGISPro.exe":
                      "GpuPreference=2;"},
             r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1":
                 {"ProfileImagePath": home}},
        subkeys={r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList":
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
        power=(HIGH_PERFORMANCE_PLAN, "High performance"),
        ps={"index_task": ({"tasks": [{"state": 3, "result": 0,
                                       "last_run": "2026-09-02 08:00"}],
                            "working_set": []}, None),
            "defender": ({"DisableRealtimeMonitoring": False,
                          "HideExclusionsFromLocalAdmins": False,
                          "ExclusionPath": [r"%ProgramFiles%\ArcGIS\Pro",
                                            r"C:\Users\*\AppData\Local\ESRI",
                                            home + "\\AppData\\Roaming\\ESRI\\"],
                          "ExclusionProcess": ["ArcGISPro.exe"]}, None),
            "nic": ([{"name": "Ethernet", "description": "Example 1GbE",
                      "state": "Disabled"}], None),
            "smb": ({"EnableMultiChannel": True,
                     "RequireSecuritySignature": False,
                     "DirectoryCacheLifetime": 10,
                     "FileInfoCacheLifetime": 10, "SessionTimeout": 60}, None),
            "physical_disks": ({"C:": [(4, 17)]}, None),
            "bitlocker": ({"C:": (2, None)}, None)},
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
                 "COMPUTERNAME": "WS01",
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
             r"HKCU\Environment": {"PYTHONPATH": r"C:\Python27\ArcGIS10.8\Lib",
                                  "ARCTMPDIR": r"\\files\scratch"},
             PRO_USER_KEY: {"PythonCondaEnv": conda + r"\arcgispro-py3-clone"},
             r"HKCU\Software\ODBC\ODBC.INI\ODBC": {"Trace": "1"},
             PRO_REG_KEY + r"\Settings\Add-In Folders":
                 {r"\\files\gis\addins": ""},
             r"HKLM\SOFTWARE\Policies\Microsoft\Windows\NetCache": {"Enabled": 1},
             SEARCH_KEY: {"Start": 2},
             r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1":
                 {"ProfileImagePath": "%USERPROFILE%",
                  "CentralProfile": r"\\server\profiles\editor"}},
        subkeys={r"HKCU\SOFTWARE\Microsoft\OneDrive\Accounts": ["Business1"],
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
              # the copy OneDrive made when a second PC wrote the same table
              projects + r"\Addresses.gdb":
                  [("a00000001.gdbtable", 90000, 1, 0, False),
                   ("a00000001-WS01.gdbtable", 90000, 1, 0, False)],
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
                                                         "True"),
              index + r"\Config\IndexingConfig.cfg":
                  "<IndexingConfiguration><MemoryLimit>500</MemoryLimit>"
                  "<Paths><PathInfo><Path>UNC</Path></PathInfo><PathInfo><Path>"
                  r"\\files\gis</Path></PathInfo></Paths>"
                  "</IndexingConfiguration>"},
        procs=["ArcGISPro.exe 9120 Console 1 2,100,480 K"],
        mem=(8.0, 1.0),
        services={SEARCH_SERVICE: SERVICE_RUNNING},
        disks={"c:\\": (500 * 1024 ** 3, 5 * 1024 ** 3)},
        power=("381b4222-f694-41f0-9685-ff5bb260df2e", "Balanced"),
        dns={"gisdb": (["10.20.0.15"], 900, None)},
        tcp_map={"gisdb": (False, 4000, "no answer within 4000 ms"),
                 "portal.example.org": (True, 2400, None)},
        ps={"search_index": ({projects: SEARCH_ROW_CAP + 1}, None),
            "index_task": ({"tasks": [{"state": 3, "result": 0x8004131F,
                                       "last_run": "2026-09-02 08:00"}],
                            "working_set": [900 * 1024 ** 2]}, None),
            "defender": ({"DisableRealtimeMonitoring": False,
                          "ExclusionPath": [r"%APPDATA%\ESRI",
                                            r"%ProgramFiles%\ArcGIS\Pro"],
                          "ExclusionProcess": []}, None),
            "nic": ([{"name": "Wi-Fi", "description": "Example wireless",
                      "state": "Enabled"},
                     {"name": "Dock", "description": "Example USB dock",
                      "state": None}], None),
            "smb": ({"EnableMultiChannel": False,
                     "RequireSecuritySignature": True,
                     "DirectoryCacheLifetime": 10,
                     "FileInfoCacheLifetime": 10, "SessionTimeout": 60}, None),
            "physical_disks": ({"C:": [(3, 11)]}, None),
            "bitlocker": ({"C:": (1, None)}, None)},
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
                     "2026-09-02T14:29:55", [r"\\files\gis"], 3)), None)},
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

    check(not is_onedrive_path(r"C:\Users\ed\OneDrive2\a.aprx",
                               [r"C:\Users\ed\OneDrive"]),
          "a root does not match a sibling folder that merely starts with its "
          "name: the bare prefix put OneDrive2 inside OneDrive  <-- pinned "
          "defect")
    check(not is_onedrive_path(r"C:\Users\ed\Contoso Archive\a.aprx",
                               [r"C:\Users\ed\Contoso"]),
          "the same boundary holds for a library folder  <-- pinned defect")
    check(is_onedrive_path(r"C:\Users\ed\Contoso", [r"C:\Users\ed\Contoso"])
          and is_onedrive_path(r"c:\users\ED\contoso\x\a.aprx",
                               [r"C:\Users\ed\Contoso" + "\\"]),
          "the root itself matches, case is ignored and a trailing "
          "backslash on the root is stripped")
    check(not is_onedrive_path(r"C:\GIS\a.aprx", ["C:\\", "C:", "", "\\"])
          and clean_root("C:\\") == "" and clean_root(None) == ""
          and clean_root(7) == "" and clean_root(r"C:/a/b/") == r"C:\a\b",
          "a drive-only root is ignored, because it would class the whole "
          "drive as synced, and a value that is not a path is dropped  "
          "<-- pinned defect")
    check(is_onedrive_path(r"C:\GIS\a.aprx", (), 0x400000)
          and is_onedrive_path(r"C:\GIS\a.aprx", (), 0x40000)
          and path_class(r"C:\GIS\a.aprx", (), (), 0x400000) == "ONEDRIVE",
          "a path with a recall bit is synced, whatever its folder is "
          "called, because the folder name is localised")
    check(not is_onedrive_path(r"C:\GIS\a.aprx", (), 0x80000)
          and not is_onedrive_path(r"C:\GIS\a.aprx", (), 0x100000)
          and path_class(r"C:\GIS\a.aprx", (), (), 0x80000 | 0x20) == "LOCAL",
          "the pinned and unpinned bits alone leave a path LOCAL, because "
          "attrib +p sets them on a plain local folder  <-- pinned defect")
    check(cloud_placeholder_only(r"C:\GIS\a.aprx", [r"D:\x"], 0x400000)
          and not cloud_placeholder_only(r"D:\x\a.aprx", [r"D:\x"], 0x400000)
          and not cloud_placeholder_only(r"C:\GIS\a.aprx", [], 0),
          "the placeholder label applies only when no root already matched")

    od_key = r"HKCU\Software\Microsoft\OneDrive\Accounts"
    sync_key = r"HKCU\Software\SyncEngines\Providers\OneDrive"
    shell_key = (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
                 r"\User Shell Folders")
    library = r"C:\Users\editor\Contoso\GIS Site - Documents"
    check(onedrive_roots(FakeEnv()) == [],
          "no OneDrive variable and no registry key gives no roots, without "
          "an error")
    check(onedrive_roots(FakeEnv(
              envvars={"OneDrive": r"C:\Users\editor\OneDrive\\",
                       "OneDriveCommercial": r"C:\Users\editor\OneDrive",
                       "OneDriveConsumer": ""}))
          == [r"C:\Users\editor\OneDrive"],
          "the variables still give roots, cleaned and without duplicates")
    mount_env = FakeEnv(
        subkeys={sync_key: ["abc123"]},
        reg={sync_key + r"\abc123": {"MountPoint": library}})
    check(onedrive_roots(mount_env) == [library],
          "a SyncEngines MountPoint is a root")
    check(onedrive_roots(FakeEnv(
              subkeys={od_key: ["Business1", "Personal", "Business2"]},
              reg={od_key + r"\Business1": {"UserFolder": library},
                   od_key + r"\Personal": {"UserFolder": r"C:\P"},
                   od_key + r"\Business2": {"UserFolder": 5}}))
          == [library],
          "a Business account UserFolder is a root, a Personal account is "
          "left to its variable and a non-string value is ignored")
    scope_env = FakeEnv(
        envvars={"USERPROFILE": r"C:\Users\editor"},
        subkeys={od_key: ["Business1"]},
        reg={od_key + r"\Business1\ScopeIdToMountPointPathCache": {
                 "a1": r"%USERPROFILE%\Contoso\Team Site - Dokumente",
                 "a2": "", "a3": b"\x00", "a4": "C:\\", "a5": "   ",
                 "a6": r"%USERPROFILE%\Contoso\Team Site - Dokumente"}})
    check(onedrive_roots(scope_env)
          == [r"C:\Users\editor\Contoso\Team Site - Dokumente"],
          "scope cache values are expanded, deduplicated, and the empty, "
          "binary, drive-only and blank ones are ignored")
    check(onedrive_roots(FakeEnv(
              subkeys={od_key: ["Business1"]},
              reg={od_key + r"\Business1": {"UserFolder": library}},
              envvars={"OneDriveCommercial": library.lower()}))
          == [library.lower()],
          "a root already known from a variable is not added twice, whatever "
          "its case")
    docs = library + r"\Documents"
    projects = docs + r"\ArcGIS\Projects"

    def storage_env(extra_reg, attrs=0, subkeys=None):
        reg = {shell_key: {"Personal": docs}}
        reg.update(extra_reg)
        return FakeEnv(
            reg=reg, subkeys=subkeys,
            tree={projects: [("Roads", 0, 1, 0, True)],
                  projects + r"\Roads": [("Roads.aprx", 240000, 1, attrs,
                                          False)]})
    synced = probe_storage(
        storage_env({sync_key + r"\abc123": {"MountPoint": library}},
                    subkeys={sync_key: ["abc123"]}), {})
    check(synced["status"] == "Fail"
          and any(line.startswith("ONEDRIVE") for line in synced["observed"])
          and not any("placeholder" in line for line in synced["observed"]),
          "a project under a synced SharePoint library is stored in OneDrive "
          "by the registry root, so DL-05 fails instead of passing  "
          "<-- pinned defect")
    unsynced = probe_storage(storage_env({}), {})
    check(unsynced["status"] == "Info"
          and any(line.startswith("LOCAL") for line in unsynced["observed"]),
          "the same project with no registry root and no placeholder bit "
          "is LOCAL, so the library is the only reason for the Fail; a "
          "folder-scan-only result is Info, not Pass")
    placeholder = probe_storage(storage_env({}, attrs=0x400000), {})
    check(placeholder["status"] == "Fail"
          and any("[cloud-synced (placeholder)]" in line
                  for line in placeholder["observed"]),
          "a LOCAL-looking project with a recall bit is ONEDRIVE and the "
          "line says it is cloud-synced by placeholder, not by OneDrive")
    pinned_only = probe_storage(storage_env({}, attrs=0x80000), {})
    check(pinned_only["status"] == "Info"
          and any(line.startswith("LOCAL")
                  for line in pinned_only["observed"]),
          "a project with only the pinned bit stays LOCAL")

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

    # ---------- PF-06: the default cache Pro no longer uses, and PF-13: every
    # volume Pro writes to
    local = r"C:\Users\editor\AppData\Local"
    default_cache = local + r"\ESRI\Local Caches"
    set_cache = r"HKCU\Software\ESRI\ArcGISPro\Settings"

    class Recording(FakeEnv):
        def __init__(self, *args, **kwargs):
            FakeEnv.__init__(self, *args, **kwargs)
            self.scanned = []

        def scan(self, root, depth=3, limit=5000):
            self.scanned.append(_norm(root))
            return FakeEnv.scan(self, root, depth, limit)

    def cache_env(path, configured, old_default=500, **extra):
        tree = {default_cache: [("g0.AAAA.cache", 1024 ** 2, old_default, 0,
                                 False)]}
        tree.update(configured)
        values = {"Cache Path": path} if path else {}
        return Recording(envvars=dict({"LOCALAPPDATA": local,
                                       "CACHEDRIVE": "D:"}, **extra),
                         reg={set_cache: values}, tree=tree)

    fresh = [("g0.BBBB.cache", 1024, 2, 0, False)]
    facts = {}
    unused = probe_caches(cache_env(r"D:\ArcGISProCache",
                                    {r"D:\ArcGISProCache": fresh}), facts)
    check(unused["status"] == "Info"
          and "no longer used" in unused["result"]
          and "delete that folder yourself" in unused["fix"]
          and "Clear Cache" not in unused["fix"],
          "a default cache holding data, older than the cache Pro is set to "
          "use, is Info that says it is no longer used and that you can "
          "delete it yourself, and does not offer Clear Cache, which clears "
          "only the current path  <-- pinned defect")
    check(facts["cache_path"] == r"D:\ArcGISProCache"
          and facts["default_cache"]["files"] == 1
          and facts["default_cache"]["limited"] is False
          and not unused.get("autofixable"),
          "the default cache is recorded under its own fact, the configured "
          "path stays what AP-01 acts on, and the Info offers no fix")
    check("Default cache %s: 1.00 MB in 1 files" % default_cache
          in _join(unused["observed"]),
          "and its path and size are in the evidence")
    renamed = cache_env(r"D:\ArcGISProCache", {r"D:\ArcGISProCache": fresh})
    fix_cache_aside(renamed, [], facts)
    check([w[1] for w in renamed.written] == [r"D:\ArcGISProCache"],
          "AP-01 renames the configured cache and never the old default")

    same = cache_env(default_cache.replace("\\", "/") + "/",
                     {default_cache: fresh})
    same_record = probe_caches(same, {})
    check(same.scanned == [_norm(default_cache)]
          and same_record["status"] == "Pass",
          "a Cache Path equal to the default, written with forward slashes "
          "and a trailing separator, is the same folder: scanned once, and "
          "no old-default finding  <-- pinned defect")
    unset = cache_env(None, {default_cache: fresh})
    check(probe_caches(unset, {})["status"] == "Pass"
          and unset.scanned == [_norm(default_cache)],
          "with no Cache Path the default is the cache and is scanned once")

    expanded = {}
    probe_caches(cache_env(r"%CACHEDRIVE%\ArcGISProCache",
                           {r"D:\ArcGISProCache": fresh}), expanded)
    check(expanded["cache_path"] == r"D:\ArcGISProCache",
          "a %VAR% in Cache Path is expanded before it is read, because "
          "Pro lets the user type one  <-- pinned defect")

    newer = probe_caches(cache_env(r"D:\ArcGISProCache",
                                   {r"D:\ArcGISProCache": fresh},
                                   old_default=1), {})
    check(newer["status"] == "Pass",
          "a default cache newer than the configured one is not called "
          "unused")
    stale = [("g%d.cache" % n, 4096, 700, 0, False) for n in range(14)]
    warned = probe_caches(cache_env(r"D:\ArcGISProCache",
                                    {r"D:\ArcGISProCache": stale}), {})
    check(warned["status"] == "Warn"
          and "Default cache" in _join(warned["observed"]),
          "a Warn on the configured cache stays a Warn and carries the "
          "default-cache line")
    absent = probe_caches(cache_env(r"D:\ArcGISProCache", {}), {})
    check(absent["status"] == "Info"
          and "no longer used" not in absent["result"]
          and "Default cache" in _join(absent["observed"]),
          "with the configured cache absent the sizes are recorded and the "
          "default is not called unused")
    empty_cfg = probe_caches(cache_env(r"D:\ArcGISProCache",
                                       {r"D:\ArcGISProCache": []}), {})
    check(empty_cfg["status"] == "Pass",
          "an empty configured cache has no newest file to compare, so the "
          "default is not called unused")
    huge = cache_env(r"D:\ArcGISProCache", {r"D:\ArcGISProCache": fresh})
    huge._tree[_norm(default_cache)] = (default_cache, [
        ("g%d.cache" % n, 1024, 500, 0, False) for n in range(30000)])
    huge_record = probe_caches(huge, {})
    check(huge_record["status"] == "Pass"
          and "at least" in _join(huge_record["observed"]),
          "a default cache scan that hit its limit labels its size at "
          "least, and cannot say which file is newest, so it is never "
          "called unused")

    def disk_env(cache, disks, installdir=r"C:\Program Files\ArcGIS\Pro",
                 **kwargs):
        return Recording(
            envvars=dict({"SystemDrive": "C:", "LOCALAPPDATA": local,
                          "TEMP": local + r"\Temp", "CD": "D:"}, **kwargs),
            reg={set_cache: {"Cache Path": cache} if cache else {},
                 PRO_REG_KEY: {"InstallDir": installdir}},
            disks=disks)

    gib = 1024 ** 3
    two = {"c:\\": (500 * gib, 195 * gib), "d:\\": (100 * gib, 25 * gib)}
    cache_low = probe_disk(disk_env(r"D:\ArcGISProCache", two), {})
    check(cache_low["status"] == "Warn"
          and "D: (cache) has 25.0 GB free" in cache_low["result"]
          and "C:" not in cache_low["result"],
          "25 GB free on the cache volume warns and names it, while C: has "
          "195 GB: a probe that reads only the system drive never sees it  "
          "<-- pinned defect")
    check("C:\\ (system, install, TEMP, conda) 195.00 GB free"
          in _join(cache_low["observed"])
          and len(cache_low["observed"]) == 2,
          "and the roles that share C: are one line, the system drive, the "
          "install, TEMP and the conda environments")
    check(probe_disk(disk_env(r"D:\ArcGISProCache",
                              {"c:\\": (500 * gib, 195 * gib),
                               "d:\\": (100 * gib, 32 * gib)}),
                     {})["status"] == "Pass",
          "exactly 32 GB free on the cache volume passes")
    check("D:\\ (cache)" in _join(probe_disk(
        disk_env("%CD%\\ArcGISProCache\\", two), {})["observed"]),
          "a %VAR% and a trailing separator in Cache Path still name the "
          "volume")
    check("D:\\ (cache)" in _join(probe_disk(
        disk_env(r"D:\ArcGISProCache", two), {"cache_path": ""})["observed"]),
          "with PF-06 off the cache path is read again, not dropped  "
          "<-- pinned defect")
    elsewhere = probe_disk(
        disk_env(None, {"c:\\": (500 * gib, 195 * gib),
                        "e:\\": (500 * gib, 300 * gib)},
                 installdir="E:\\Pro"), {})
    check("E:\\ (install" in _join(elsewhere["observed"]),
          "the install volume comes from the registry install folder when "
          "PF-11 has not recorded the executable")
    blind = probe_disk(disk_env(r"D:\ArcGISProCache",
                                {"c:\\": (500 * gib, 195 * gib)}), {})
    check(blind["status"] == "Info" and blind["measured"] is False
          and "D:\\ (cache)" in blind["result"],
          "a cache volume that could not be read is named and the check is "
          "not measured, never a pass  <-- pinned defect")
    share = disk_env(r"\\files\gis\cache", {"c:\\": (500 * gib, 195 * gib),
                                            "\\\\files\\gis\\":
                                            (500 * gib, 10 * gib)})
    share_record = probe_disk(share, {})
    check(share_record["status"] == "Warn"
          and "\\\\files\\gis (cache)" in share_record["result"]
          and share.disk_timeouts[_norm("\\\\files\\gis\\")]
          == DISK_NETWORK_TIMEOUT
          and share.disk_timeouts[_norm("c:\\")] is None,
          "a share cache is read with a timeout and a local volume is not")
    mapped = disk_env(r"Z:\cache", {"c:\\": (500 * gib, 195 * gib)})
    mapped._netdrives = ["Z:"]
    probe_disk(mapped, {})
    check(mapped.disk_timeouts[_norm("z:\\")] == DISK_NETWORK_TIMEOUT,
          "and so is a mapped drive")
    check(probe_disk(disk_env(r"D:\ArcGISProCache", two),
                     {"recent": [(r"E:\Work\a.aprx", 0, "LOCAL"),
                                 (r"F:\Work\b.aprx", 0, "NETWORK")]})
          ["observed"][-1].startswith("E:\\ (recent projects)  not measured"),
          "a local recent project adds its volume and a share one does not")

    off_cim = {"Enabled": False, "Active": False}
    check(decide_offline_files(None, off_cim)["status"] == "Pass",
          "no policy, and Windows reports the cache neither enabled nor "
          "active: Pass, where it used to be an unknown Info  "
          "<-- pinned defect")
    check(decide_offline_files(None, {"Enabled": True,
                                      "Active": True})["status"] == "Warn",
          "the cache running warns without any policy")
    check(decide_offline_files(0, {"Enabled": False,
                                   "Active": True})["status"] == "Warn",
          "and running warns whatever the policy says, because a restart "
          "may not have applied it yet")
    restart = decide_offline_files(None, {"Enabled": True, "Active": False})
    check(restart["status"] == "Info" and "restart" in restart["result"]
          and restart.get("measured") is not False,
          "enabled but not yet running is Info that says a restart is "
          "needed, and it is a measured answer")
    check(decide_offline_files(1, off_cim)["status"] == "Warn",
          "a policy that turns it on warns even when Windows says it is off")
    unread = decide_offline_files(None, None, "access is denied")
    check(unread["status"] == "Info" and unread["measured"] is False
          and "access is denied" in _join(unread["observed"]),
          "an unreadable cache state with no policy is not measured, and the "
          "reason is shown")
    check(decide_offline_files(None, None)["measured"] is False
          and decide_offline_files(None, {"Enabled": None,
                                          "Active": None})["measured"]
          is False,
          "a null instance, or one with no answer in it, is not measured: "
          "it is never read as Enabled = False  <-- pinned defect")
    check(decide_offline_files(0, None, "denied")["status"] == "Pass",
          "a policy that says off still passes when the state is unreadable")
    check(probe_offline_files(
        FakeEnv(ps={"offline_files": (off_cim, None)}), {})["status"]
          == "Pass"
          and probe_offline_files(
              FakeEnv(ps={"offline_files": (None, None)}),
              {})["measured"] is False,
          "the probe passes the instance on, and a null one is unmeasured")

    helper_tree = local + r"\ESRI\ArcGISPro"

    def crash_env(files, sub=None):
        tree = {helper_tree: files}
        if sub:
            tree[helper_tree + "\\Sub"] = sub
        return FakeEnv(envvars={"LOCALAPPDATA": local}, tree=tree)

    sharing = [("ArcGISSharingServer_13.5.0.57366_%d.dmp" % n, 1024 ** 2, 3,
                0, False) for n in range(8)]
    quiet = probe_crash(crash_env(sharing), {})
    check(quiet["status"] == "Info"
          and "No crash files found" in quiet["result"]
          and "ArcGISSharingServer: 8 dumps (8.00 MB), newest"
          in _join(quiet["observed"])
          and "helper dumps are not counted as Pro crashes"
          in _join(quiet["observed"]),
          "eight recent helper dumps are one line and no Warn, and the "
          "empty-primary text and the Windows Error Reporting lines stay  "
          "<-- pinned defect")
    check("Windows Error Reporting" in _join(quiet["observed"]),
          "the Windows Error Reporting lines are kept beside the helper line")
    own = probe_crash(crash_env(sharing + [("ArcGISPro_1.dmp", 2048, 2, 0,
                                            False)]), {})
    check(own["status"] == "Warn" and "Found 1 crash file(s)" in own["result"]
          and "ArcGISSharingServer: 8 dumps" in _join(own["observed"]),
          "ArcGISPro_1.dmp is Pro's own and warns, and the helper line "
          "still follows the dump list without being counted")
    bare = probe_crash(crash_env([("ArcGISPro.dmp", 2048, 2, 0, False),
                                  ("ARCGISPRO_2.DMP", 2048, 2, 0, False)]), {})
    check("Found 2 crash file(s)" in bare["result"],
          "a dump named for Pro alone counts, whatever its case")
    check("helper dumps" not in _join(probe_crash(crash_env([]), {})
                                      ["observed"]),
          "no files in the folder is no helper line")
    sloppy = probe_crash(crash_env(
        [("ArcGISSharingServer_1.dmpold", 10, 3, 0, False),
         ("Other.dmp", 10, 3, 0, False), ("a_b_c.dmp", 10, 3, 0, False),
         ("a_d.dmp", 30, 9, 0, False), ("notes.txt", 10, 3, 0, False),
         ("Sub", 0, 3, 0, True)],
        sub=[("ArcGISPro_9.dmp", 10, 1, 0, False)]), {})
    lines = [l for l in sloppy["observed"] if "dump" in l and ": " in l
             and "Windows" not in l and "LocalDumps" not in l]
    check(sloppy["status"] == "Info"
          and not [l for l in lines if "Sharing" in l]
          and any(l.startswith("Other: 1 dump (10 B)") for l in lines)
          and any(l.startswith("a: 2 dumps (40 B), newest") for l in lines),
          ".dmpold is ignored, a subfolder is not read, and the prefix is "
          "the text before the first underscore, or the whole stem")
    check(decide_crash(["a dump"], 0, [], True,
                       helpers=[("X", 1, 0, 5)])["observed"][-1].startswith(
                           "X: 1 dump (5 B), newest 1970-01-01"),
          "helper lines follow the dump list when there are Pro dumps")

    # P11: a walk that skipped entries says so instead of showing a total.
    local_root = r"C:\Users\editor\AppData\Local"
    cache_dirs = [("a", 0, 0, 0, True), ("b", 0, 0, 0, True)]
    blind_cache = probe_caches(
        FakeEnv(envvars={"LOCALAPPDATA": local_root},
                tree={cache_root: cache_dirs, cache_root + "\\a": [],
                      cache_root + "\\b": []},
                unreadable=[cache_root + "\\a", cache_root + "\\b"]), {})
    check("2 entries were skipped" in blind_cache["result"]
          and "2 entries were skipped" in _join(blind_cache["observed"]),
          "a cache walk that could not open two folders says so in both the "
          "result and the evidence  <-- pinned defect")
    check(blind_cache["status"] == "Info",
          "and its size is a lower bound, so a normal-size Pass becomes Info "
          "instead of a verdict on a folder that was not fully measured  "
          "<-- pinned defect")
    stale_blind = probe_caches(
        FakeEnv(envvars={"LOCALAPPDATA": local_root},
                tree=dict([(cache_root, [("s%d.cache" % n, 1024, 700, 0, False)
                                         for n in range(14)] + cache_dirs),
                           (cache_root + "\\a", []), (cache_root + "\\b", [])]),
                unreadable=[cache_root + "\\a"]), {})
    check(stale_blind["status"] == "Warn"
          and "1 entries were skipped" in stale_blind["result"],
          "a Warn found in what could be read stays a Warn, and still says "
          "that part of the folder was not read")
    check(probe_caches(
        FakeEnv(envvars={"LOCALAPPDATA": local_root},
                tree={cache_root: [("new.cache", 1024, 1, 0, False)]}),
        {})["status"] == "Pass",
          "a fully read, normal-size cache is still a Pass")
    plain = {"result": "r", "observed": "line", "status": "Pass"}
    check(note_unreadable(plain, 0) is plain and plain["result"] == "r",
          "no unreadable entries leaves the record untouched")
    check(note_unreadable({"result": "r", "observed": "line"}, 3)["observed"]
          == ["line", "3 entries were skipped because they could not be opened, "
                      "so the sizes and counts are a lower bound."],
          "a text observed line is kept and the note is added after it")
    check(note_unreadable({"result": "r"}, 1)["observed"][-1].startswith(
        "1 entries"), "a record with no observed lines still gets the note")
    temp_root = r"C:\Users\editor\AppData\Local\Temp"
    scratch = temp_root + "\\ArcGISProTemp1"
    blind_temp = probe_protemp(
        FakeEnv(envvars={"TEMP": temp_root},
                tree={temp_root: [("ArcGISProTemp1", 0, 0, 0, True)],
                      scratch: [("sub", 0, 0, 0, True)], scratch + "\\sub": []},
                unreadable=[scratch + "\\sub"]), {})
    check("1 entries were skipped" in blind_temp["result"],
          "a leftover session folder with an unreadable part says so, because "
          "a project file inside it could be the unsaved work  "
          "<-- pinned defect")
    index_root = local_root + "\\ESRI\\Index"
    blind_index = probe_index(
        FakeEnv(envvars={"LOCALAPPDATA": local_root},
                tree={index_root + "\\ResourceIndex": [("x", 0, 0, 0, True)],
                      index_root + "\\ResourceIndex\\x": [],
                      index_root + "\\Connections": [("y", 0, 0, 0, True)],
                      index_root + "\\Connections\\y": []},
                unreadable=[index_root + "\\ResourceIndex\\x",
                            index_root + "\\Connections\\y"]), {})
    check("2 entries were skipped" in blind_index["result"],
          "the index sizes count unreadable entries from both folders it "
          "walks")
    roaming_root = r"C:\Users\editor\AppData\Roaming\ESRI"
    blind_roaming = probe_roaming(
        FakeEnv(envvars={"APPDATA": r"C:\Users\editor\AppData\Roaming"},
                tree={roaming_root: [("x", 0, 0, 0, True)], roaming_root
                      + "\\x": []}, unreadable=[roaming_root + "\\x"]), {})
    check("1 entries were skipped" in blind_roaming["result"],
          "the roaming folder size says when part of it was not read")
    history_dir = (r"C:\Users\editor\AppData\Roaming\ESRI\ArcGISPro"
                   r"\ArcToolbox\History")
    blind_history = probe_geoprocessing(
        FakeEnv(envvars={"LOCALAPPDATA": local_root,
                         "APPDATA": r"C:\Users\editor\AppData\Roaming"},
                tree={history_dir: [("h.xml", 10, 1, 0, False)]},
                unreadable=[history_dir]), {})
    check("1 entries were skipped" in blind_history["result"],
          "the geoprocessing history count says when its folder was not read")

    # The note goes through add_check in a real run, and the probe tests above
    # never did: a note that says "could not be read" turned every one of
    # these into a Skipped check, because make_check refuses that phrase.
    def recorded(record):
        return add_check([], **record)

    check(not says_unmeasured(note_unreadable({"observed": "x"}, 1)
                              ["observed"][-1]),
          "the note about skipped entries is not worded as an unmeasured "
          "check, so it cannot trip the gate  <-- pinned defect")
    check(recorded(stale_blind)["status"] == "Warn"
          and recorded(stale_blind)["id"] == "PF-06",
          "a stale-cache Warn on a partly read folder survives add_check "
          "instead of becoming Skipped  <-- pinned defect")
    work_temp = probe_protemp(
        FakeEnv(envvars={"TEMP": temp_root},
                tree={temp_root: [("ArcGISProTemp1", 0, 0, 0, True)],
                      scratch: [("a.aprx", 10, 0, 0, False),
                                ("sub", 0, 0, 0, True)],
                      scratch + "\\sub": []},
                unreadable=[scratch + "\\sub"]), {})
    check(recorded(work_temp)["status"] == "Warn"
          and recorded(work_temp)["dataloss"] is True
          and "1 entries were skipped" in recorded(work_temp)["result"],
          "a leftover project file plus one unreadable subfolder stays a "
          "data-loss Warn, because the recovery lead must not vanish when a "
          "walk was partial  <-- pinned defect")
    net_index = probe_index(
        FakeEnv(envvars={"LOCALAPPDATA": local_root},
                tree={index_root + "\\ResourceIndex": [("x", 0, 0, 0, True)],
                      index_root + "\\ResourceIndex\\x": []},
                unreadable=[index_root + "\\ResourceIndex\\x"]),
        {"settings": {"IndexNetworkConnections": "True"}})
    check(recorded(net_index)["status"] == "Warn"
          and recorded(blind_index)["status"] == "Info",
          "the search index Warn survives add_check, and an Info stays Info")
    profile_list = (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
                    r"\ProfileList")
    home_dir = r"C:\Users\editor"
    for central, want in ((None, "Pass"), (1, "Warn")):
        roamed = probe_roaming(
            FakeEnv(envvars={"APPDATA": r"C:\Users\editor\AppData\Roaming",
                             "USERPROFILE": home_dir},
                    reg={profile_list + "\\S-1": dict(
                        [("ProfileImagePath", home_dir)]
                        + ([("CentralProfile", central)] if central else []))},
                    subkeys={profile_list: ["S-1"]},
                    tree={roaming_root: [("x", 0, 0, 0, True)],
                          roaming_root + "\\x": []},
                    unreadable=[roaming_root + "\\x"]), {})
        check(recorded(roamed)["status"] == want
              and "1 entries were skipped" in roamed["result"],
              "the roaming %s survives add_check and keeps its status when "
              "a subfolder was skipped, because the registry decides it, not "
              "the size  <-- pinned defect" % want)
    gp_probe = probe_geoprocessing(
        FakeEnv(envvars={"LOCALAPPDATA": local_root,
                         "APPDATA": r"C:\Users\editor\AppData\Roaming"},
                reg={PRO_REG_KEY: {"Version": "3.4"}},
                tree={history_dir: [("h.xml", 10, 1, 0, False)]},
                unreadable=[history_dir]), {})
    check(recorded(gp_probe)["status"] == "Info",
          "a geoprocessing Pass whose history count came from a skipped "
          "folder is Info, not a clean result  <-- pinned defect")
    gp_warn = probe_geoprocessing(
        FakeEnv(envvars={"LOCALAPPDATA": local_root,
                         "APPDATA": r"C:\Users\editor\AppData\Roaming"},
                reg={PRO_REG_KEY: {"Version": "3.4"},
                     r"HKCU\Environment": {"PYTHONHOME": r"C:\py"}},
                tree={history_dir: [("h.xml", 10, 1, 0, False)]},
                unreadable=[history_dir]), {})
    check(recorded(gp_warn)["status"] == "Warn"
          and recorded(gp_warn)["id"] == "PF-30",
          "a geoprocessing Warn found elsewhere survives add_check when the "
          "history folder was skipped  <-- pinned defect")
    check(note_unreadable({"result": "r", "status": "Pass"}, 2)["status"]
          == "Info"
          and note_unreadable({"result": "r", "status": "Warn"}, 2)["status"]
          == "Warn"
          and note_unreadable({"result": "r", "status": "Pass"}, 2,
                              grades_on_walk=False)["status"] == "Pass",
          "a Pass on a skipped walk becomes Info, a Warn stays, and a Pass "
          "that does not rest on the walk is kept")

    # P11: the extended-length path form, as strings, so it runs anywhere.
    check(to_long_path(r"C:\Users\editor\x") == "\\\\?\\C:\\Users\\editor\\x",
          "a drive path gets the extended-length prefix  <-- pinned defect")
    check(to_long_path("C:/Users/editor/x") == "\\\\?\\C:\\Users\\editor\\x",
          "forward slashes are made backslashes first, because nothing "
          "behind the prefix is normalised")
    check(to_long_path("\\\\srv\\share\\a") == "\\\\?\\UNC\\srv\\share\\a",
          "a UNC root becomes the UNC form of the prefix and not a "
          "prefixed double-backslash path  <-- pinned defect")
    for done in ("\\\\?\\C:\\x", "\\\\?\\UNC\\srv\\share\\a", "\\\\.\\C:\\x"):
        check(to_long_path(done) == done,
              "a path that already carries a prefix is not prefixed twice")
    check(from_long_path("\\\\?\\UNC\\srv\\share\\a") == "\\\\srv\\share\\a",
          "the UNC form maps back to a plain UNC path")
    check(from_long_path("\\\\?\\C:\\x") == "C:\\x",
          "the drive form loses only the prefix")
    check(from_long_path("C:\\x") == "C:\\x",
          "a path with no prefix is returned as it was")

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
                        "NETWORK")["status"] == "Warn",
          "a three-minute backup onto a share is the stall the editor "
          "calls a refresh")
    five_minutes = {"CreateProjectBackups": "True",
                    "CreateProjectBackupsIntervalMinutes": "5"}
    onedrive_38 = decide_backup("c", five_minutes, "ONEDRIVE", "3.8")
    check(onedrive_38["status"] == "Info"
          and "stay on this computer and are not synced"
          in onedrive_38["result"],
          "a five-minute backup of a OneDrive project on Pro 3.8 does not "
          "warn, because Esri says that backup stays local  "
          "<-- pinned defect")
    check(all(decide_backup("c", five_minutes, "ONEDRIVE", v)["status"]
              == "Info" and "stay on this computer and are not synced"
              in decide_backup("c", five_minutes, "ONEDRIVE", v)["result"]
              for v in ("3.8.0.4371", "3.10", "4.0")),
          "and a later release, and a full version string, count as 3.8")
    for version in ("3.6", None, "not a version"):
        onedrive_old = decide_backup("c", five_minutes, "ONEDRIVE", version)
        check(onedrive_old["status"] == "Info"
              and "unconfirmed for this version" in onedrive_old["result"]
              and "not synced" not in onedrive_old["result"],
              "OneDrive with Pro %r is Info and says the location is "
              "unconfirmed for this version, not a claim either way"
              % (version,))
    check(decide_backup("c", five_minutes, "NETWORK", "3.8")["status"]
          == "Warn"
          and decide_backup("c", five_minutes, "NETWORK", "3.6")["status"]
          == "Warn"
          and decide_backup("c", five_minutes, "NETWORK")["status"] == "Warn",
          "a share home folder still warns on every version, including an "
          "unknown one")
    check(decide_backup("c", five_minutes, "LOCAL", "3.8")["status"] == "Info"
          and decide_backup("c", five_minutes, "LOCAL")["status"] == "Info"
          and "unconfirmed" not in decide_backup("c", five_minutes, "LOCAL",
                                                 "3.8")["result"],
          "a local home folder is Info, as before, and carries no OneDrive "
          "note")
    off_in_onedrive = decide_backup("c", {"CreateProjectBackups": "False"},
                                    "ONEDRIVE", "3.8")
    check(off_in_onedrive["result"] == "Project backups are off.",
          "backups off in a OneDrive project say only that they are off")
    check("read-only" in onedrive_38["impact"]
          and "spatial data edits" in onedrive_38["impact"],
          "the impact line carries Esri's two limits: no spatial data edits, "
          "and none for a read-only project")
    check("network or" not in decide_backup("c", five_minutes,
                                            "NETWORK")["fix"]
          and "OneDrive" not in decide_backup("c", five_minutes,
                                              "NETWORK")["fix"],
          "and the fix no longer tells the editor to leave OneDrive for a "
          "backup that stays local")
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

    check(backup("True", "5", "NETWORK")["status"] == "Warn"
          and "every 5 minutes" in backup("True", "5", "NETWORK")["result"],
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

    # DL-05: Pro's own RecentProjects list, merged with the Documents scan.
    config_xml = (
        '<?xml version="1.0" encoding="utf-8"?><configuration><userSettings>'
        '<ArcGIS.Desktop.Settings>'
        '<setting name="RecentProjects" serializeAs="Xml"><value>'
        '<ArrayOfString xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        ' xmlns:xsd="http://www.w3.org/2001/XMLSchema">%s</ArrayOfString>'
        '</value></setting></ArcGIS.Desktop.Settings></userSettings>'
        '</configuration>')

    def recent_env(strings, extra=()):
        stand_in = fake_healthy()
        stand_in._text[_norm(r"C:\Users\editor\user.config")] = (
            config_xml % "".join("<string>%s</string>" % s for s in strings))
        for folder, children in extra:
            stand_in._tree[_norm(folder)] = (folder, children)
        return stand_in

    a_path = r"C:\GIS_Work\a.aprx"
    b_path = r"C:\Users\editor\OneDrive - Contoso\P\b.aprx"
    c_path = r"\\fs01\gis\c.aprx"
    roads = r"C:\Users\editor\Documents\ArcGIS\Projects\Roads.aprx"
    disk = [(r"C:\Users\editor\OneDrive - Contoso\P",
             [("b.aprx", 1000, 5, 0, False)]),
            (r"\\fs01\gis", [("c.aprx", 1000, 1, 0, False)])]
    pro_env = recent_env([a_path + "|", b_path + "|", c_path + "|"], disk)
    found, found_info = recent_projects(pro_env)
    missing = found_info["missing"]
    check([p for p, _w, _c in found] == [b_path, c_path, roads]
          and [c for _p, _w, c in found] == ["ONEDRIVE", "NETWORK", "LOCAL"],
          "Pro's list comes first and in its own order, then the Documents "
          "project it does not list, whatever the file times say  "
          "<-- pinned defect")
    check(missing == [a_path],
          "a listed project that is not a file is returned as missing, "
          "not dropped and not counted")
    facts = {}
    storage = probe_storage(pro_env, facts)
    check(facts["recent"] == found
          and a_path not in [p for p, _w, _c in facts["recent"]],
          "the probe keeps on-disk entries as three-part tuples, which the "
          "other checks unpack, and the missing ones apart from them")
    check(storage["status"] == "Fail" and "remote=2 of 3" in storage["detail"]
          and storage["result"].startswith("2 of 3 recent project(s)")
          and "file not found or drive not connected" in _join(
              storage["observed"])
          and a_path in _join(storage["observed"]),
          "DL-05 judges the share and the OneDrive project the Documents "
          "scan never saw, counts only what is on disk, and lists the "
          "missing one  <-- pinned defect")
    pro_env.zip_reads[:] = []
    probe_aprx(pro_env, {"recent": found, "pro_running": False})
    check(a_path not in pro_env.zip_reads and len(pro_env.zip_reads) == 3,
          "the project file of a missing entry is never opened")

    dup_env = recent_env([roads.upper() + "|",
                          roads.replace("\\", "/") + "|", roads + "|"])
    dup_found, dup_info = recent_projects(dup_env)
    check(len(dup_found) == 1 and dup_info["missing"] == []
          and dup_env.stat_calls == [],
          "a project listed three times, in other case and with forward "
          "slashes, and also found by the Documents scan, is counted once "
          "and not stat'ed, because the scan already measured it  "
          "<-- pinned defect")
    bare_env = recent_env([c_path], disk)
    check([p for p, _w, _c in recent_projects(bare_env)[0]][:1] == [c_path],
          "a string with no '|' is still a project")
    check(parse_recent_projects(config_xml % (
              "<string>%s|2026</string><string>%s</string>"
              "<string>C:\\notes.txt|</string><string></string>"
              % (a_path, b_path))) == [a_path, b_path],
          "the suffix after '|' is dropped, and an entry that is not an "
          ".aprx or is empty is left out")
    check(parse_recent_projects(None) == [] and parse_recent_projects("") == []
          and parse_recent_projects(USER_CONFIG_XML % ("a", "b", "c", "d"))
          == [],
          "no text, or a user.config with no RecentProjects (an older Pro), "
          "is an empty list")
    check(parse_recent_projects(config_xml % "") == []
          and parse_recent_projects(config_xml % "<string/>") == [],
          "an empty array, or a string with no text, is an empty list")
    check(parse_recent_projects('<?xml version="1.0"?><configuration>'
                                '&undefined;</configuration>') == []
          and parse_recent_projects("<configuration><setting") == [],
          "an undefined entity or truncated XML is an empty list, not a "
          "traceback  <-- pinned defect")
    twice = (config_xml % ("<string>%s|</string>" % a_path)).replace(
        "</ArcGIS.Desktop.Settings>",
        '<setting name="RecentProjects"><value><ArrayOfString><string>%s|'
        '</string></ArrayOfString></value></setting>'
        '</ArcGIS.Desktop.Settings>' % b_path)
    check(parse_recent_projects(twice) == [a_path],
          "when the setting appears twice the first one wins")
    entity_env = recent_env([a_path])
    entity_env._text[_norm(r"C:\Users\editor\user.config")] = (
        '<?xml version="1.0"?><configuration>&undefined;</configuration>')
    check(recent_projects(entity_env)[1]["missing"] == []
          and [p for p, _w, _c in recent_projects(entity_env)[0]] == [roads],
          "a user.config that does not parse leaves the Documents scan "
          "alone")
    older = fake_healthy()
    check(recent_projects(older)[0] == recent_projects(fake_healthy())[0]
          and recent_projects(older)[1]["missing"] == []
          and [p for p, _w, _c in recent_projects(older)[0]] == [roads],
          "a Pro with no RecentProjects setting behaves as before")
    no_config = fake_healthy()
    no_config._reg[_norm(r"HKCU\Software\ESRI\ArcGISPro\Settings")].pop(
        "UserConfigLocationRoaming")
    no_config._env.pop("APPDATA")
    check([p for p, _w, _c in recent_projects(no_config)[0]] == [roads],
          "with no user.config at all the Documents scan still answers")

    only_missing_env = recent_env([a_path + "|"],
                                  [(r"C:\Users\editor\Documents\ArcGIS"
                                    r"\Projects", [])])
    om_found, om_info = recent_projects(only_missing_env)
    only_missing = decide_storage(om_found, om_info)
    check(om_found == [] and om_info["missing"] == [a_path]
          and only_missing["status"] == "Info"
          and only_missing["measured"] is False
          and "file not found or drive not connected" in _join(
              only_missing["observed"])
          and "no recently opened project" not in only_missing["result"],
          "when everything Pro lists is gone the check is Info and "
          "unmeasured, and says so instead of 'none found'")
    nothing = decide_storage([], {"missing": []})
    check(nothing["status"] == "Info" and nothing["measured"] is False
          and "no recently opened project was found" in nothing["result"],
          "'none found' only when both lists are empty")
    mixed = decide_storage([(r"C:\GIS\a.aprx", "2026-01-01 00:00", "LOCAL")],
                           {"missing": [a_path]})
    check(mixed["status"] == "Pass" and "could not be found" in mixed["result"]
          and "file not found or drive not connected" in _join(
              mixed["observed"]),
          "a local project plus a missing one is a Pass that mentions the "
          "missing one")

    many = ["C:\\GIS\\p%d.aprx|" % n for n in range(15)]
    capped = recent_env(many, [("C:\\GIS", [("p%d.aprx" % n, 10, n, 0, False)
                                            for n in range(15)])])
    check(len(recent_projects(capped)[0]) == 12 and len(capped.stat_calls)
          == 12,
          "the list is cut at the limit of 12, and no path past it is "
          "stat'ed")
    ghosts = recent_env(["C:\\gone\\g%d.aprx|" % n for n in range(40)])
    ghost_missing = recent_projects(ghosts)[1]["missing"]
    check(len(ghosts.stat_calls) == RECENT_STAT_BUDGET
          and len(ghost_missing) == RECENT_STAT_BUDGET,
          "a long list of dead paths costs at most RECENT_STAT_BUDGET stats, "
          "because one dead share can stall a stat for many seconds")
    folder_env = recent_env([r"C:\GIS\sub.aprx|"],
                            [(r"C:\GIS", [("sub.aprx", 0, 1, 0, True)])])
    check(recent_projects(folder_env)[1]["missing"] == [r"C:\GIS\sub.aprx"],
          "a listed path that is a folder is not a project on disk")

    real = Env()
    here = os.path.abspath(__file__)
    check(isinstance(real.stat_file(here)[0], float)
          and real.stat_file(os.path.dirname(here)) is None
          and real.stat_file(here + ".nowhere") is None
          and real.stat_file("bad\0name") is None,
          "the real stat answers a time for a file, and None for a folder, "
          "a missing path and a path the OS refuses")

    # DL-03 reads the Pro version for itself, from the registry.
    backup_env = fake_sick()
    backup_facts = {"recent": [(b_path, "2026-01-01 00:00", "ONEDRIVE")]}
    backup_env._reg[_norm(PRO_REG_KEY)]["Version"] = "3.8"
    in_38 = probe_backup(backup_env, backup_facts)
    check(in_38["status"] == "Info"
          and "stay on this computer and are not synced" in in_38["result"],
          "probe_backup hands the registry's Pro version to the decision: "
          "3.8 and OneDrive is no warning  <-- pinned defect")
    backup_env._reg[_norm(PRO_REG_KEY)]["Version"] = "3.4"
    check("unconfirmed for this version"
          in probe_backup(backup_env, backup_facts)["result"],
          "and 3.4 is unconfirmed")
    backup_env._reg[_norm(PRO_REG_KEY)].pop("Version")
    check("unconfirmed for this version"
          in probe_backup(backup_env, backup_facts)["result"],
          "and an unreadable version is unconfirmed, not a claim")
    check(probe_backup(backup_env, {"recent": [(c_path, "x", "NETWORK")]})
          ["status"] == "Warn",
          "while a share home folder still warns")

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
    fresh_cache = decide_caches("p", True, 1024, 3, "s", 2.0, 0)
    check(fresh_cache["fix"] == NO_ACTION
          and fresh_cache["autofixable"] is False,
          "a healthy cache gets no fix advice and no apply offer: it used to "
          "say run with --apply while Pass  <-- pinned defect")
    check('"Clear Cache each time the application closes"' in stale_cache["fix"]
          and "Project > Options" not in stale_cache["fix"],
          "and a warned cache names Esri's option label, not a menu path "
          "nobody confirmed in the 3.8 interface  <-- pinned defect")
    check(make_check(**decide_caches("p", False, 0, 0, "n/a", None, 0))
          ["autofixable"] is False, "an absent cache folder offers no fix")

    check(decide_index(0, 0, 0, "<absent>", {})["status"] == "Info",
          "an empty index is not a finding")
    check(decide_index(0, 0, 12, "s", {})["status"] == "Warn",
          "a dozen cached connections warn")
    check(decide_index(0, 0, 0, "s",
                       {"IndexNetworkConnections": "True"})["status"] == "Warn",
          "indexing network connections warns on its own, because it walks the "
          "share at every startup")

    # ------------------------------------------- PF-08, the indexing server
    def idx_cfg(paths=("LOCAL", "UNC", "SDE"), enabled="true", memory="500",
                excluded=""):
        return ("<IndexingConfiguration><Version>5</Version>"
                "<IndexingEnabled>%s</IndexingEnabled>"
                "<IndexLocalContainers>true</IndexLocalContainers>"
                "<MemoryLimit>%s</MemoryLimit><GlobalFolders></GlobalFolders>"
                "<IndexFolders><Folder>%s</Folder></IndexFolders>"
                "<ExcludedPaths>%s</ExcludedPaths><Paths>%s</Paths>"
                "</IndexingConfiguration>"
                % (enabled, memory, r"D:\Extra", excluded,
                   "".join(["<PathInfo><Path>%s</Path><IndexPath>"
                            r"C:\Users\bob\AppData\Local\ESRI\Index"
                            "</IndexPath></PathInfo>" % p for p in paths])))

    parsed_cfg = parse_indexing_config(
        u"\ufeff" + idx_cfg(("LOCAL", "UNC", "SDE", r"\\fs01\gis",
                             r"C:\Program Files\ArcGIS\Pro\Gallery")))
    check(parsed_cfg["paths"] == [r"\\fs01\gis",
                                  r"C:\Program Files\ArcGIS\Pro\Gallery",
                                  r"D:\Extra"],
          "the words LOCAL, UNC and SDE in IndexingConfig.cfg are Pro's "
          "categories, not folders, so they are not read as paths  "
          "<-- pinned defect")
    check(parsed_cfg["enabled"] is True and parsed_cfg["memory_mb"] == 500
          and parsed_cfg["local_containers"] == "true",
          "the enabled flag, the memory limit and the local-containers flag "
          "are read, through a byte-order mark")
    check(parse_indexing_config(idx_cfg(enabled="false"))["enabled"] is False
          and parse_indexing_config(idx_cfg(enabled="maybe"))["enabled"]
          is None, "an enabled flag that is neither word is unknown, not off")
    check(parse_indexing_config(idx_cfg(memory="lots"))["memory_mb"] is None,
          "and a memory limit that is not a number is unknown")
    check(parse_indexing_config(idx_cfg(excluded="<Path>D:\\Skip</Path>"))[
              "excluded"] == ["D:\\Skip"],
          "excluded folders are read apart from the indexed ones")
    check(parse_indexing_config("<IndexingConfiguration/>")["paths"] == []
          and parse_indexing_config("not xml") is None
          and parse_indexing_config("") is None
          and parse_indexing_config(None) is None,
          "a file that is empty, absent or not XML is None, not a traceback")

    check(scrub_profile(r"C:\Users\John Smith\GIS") == r"C:\Users\<user>\GIS"
          and scrub_profile(r"H:\Users\bob\GIS") == r"H:\Users\<user>\GIS"
          and scrub_profile(r"\\fs01\gis\bob") == r"\\<host>\gis\bob"
          and scrub_profile(r"D:\GIS\Users\bob") == r"D:\GIS\Users\bob",
          "the account name and the file server's name are taken out of a "
          "path, and a folder that only happens to be called Users is kept  "
          "<-- pinned defect")

    def task_row(state=3, result=0, last_run="2026-12-07 08:00"):
        # carries a name and an author, as the machine's own listing would
        return {"state": state, "result": result, "last_run": last_run,
                "name": "ArcGIS Pro Indexing user@contoso.com",
                "author": "CONTOSO\\bob"}

    def idx_extra(tasks=(), working_set=(), config=None):
        parsed = parse_indexing_config(config) if config else None
        if parsed is not None:
            parsed["paths"] = [(p, path_class(p, (), ("H:",)))
                               for p in parsed["paths"]]
        return {"config": parsed, "tasks": list(tasks),
                "working_set": list(working_set)}

    def idx_rec(*args):
        return make_check(**decide_index(*args))

    def idx_text(rec):
        return rec["result"] + "\n" + rec["observed"]

    ready = idx_rec(0, 0, 0, "s", {}, idx_extra([task_row()],
                                                     config=idx_cfg()))
    check(ready["status"] == "Info"
          and "scheduled indexing task is active" in ready["result"],
          "a Ready indexing task is an Info note and never a verdict")
    check("Ready; last result 0x00000000" in ready["observed"],
          "with the state and the last result shown")
    check("scheduled indexing task is active" in idx_rec(
              0, 0, 0, "s", {}, idx_extra([task_row(state=4)],
                                          config=idx_cfg()))["result"],
          "a Running task is noted too")
    check("is active" not in idx_rec(
              0, 0, 0, "s", {}, idx_extra([task_row(state=1)],
                                          config=idx_cfg()))["result"],
          "a Disabled task adds no note")
    check("is active" not in idx_rec(
              0, 0, 0, "s", {}, idx_extra([task_row()],
                                          config=idx_cfg(enabled="false"))
              )["result"],
          "and neither does a Ready task whose indexing is switched off in "
          "the configuration, because it then indexes nothing")
    check("0x8004131F" in idx_rec(
              0, 0, 0, "s", {}, idx_extra([task_row(result=0x8004131F)],
                                          config=idx_cfg()))["result"],
          "a last result that is a failure is noted with its hex code")
    for quiet in (0, 0x41301, 0x41303, 0x41306):
        check("ended with code" not in idx_rec(
                  0, 0, 0, "s", {}, idx_extra([task_row(result=quiet)],
                                              config=idx_cfg()))["result"],
              "last result 0x%X is not a failure and is not noted" % quiet)
    check("0x00041303" in idx_rec(
              0, 0, 0, "s", {}, idx_extra([task_row(result=0x41303)],
                                          config=idx_cfg()))["observed"],
          "though it is still printed in the Found lines")
    leak = idx_rec(0, 0, 0, "s", {},
                        idx_extra([task_row(result=0x8004131F)],
                                  config=idx_cfg()))
    check("contoso" not in idx_text(leak).lower()
          and "bob" not in idx_text(leak).lower()
          and "(<account>)" in leak["observed"],
          "the task's own name and author never reach the report, only the "
          "label ArcGIS Pro Indexing (<account>)  <-- pinned defect")
    unread = idx_rec(0, 0, 0, "s", {}, {"config": None, "tasks": None,
                                             "working_set": None})
    check(unread["status"] == "Info"
          and "Indexing task: not read" in unread["observed"]
          and "Indexing server: not read" in unread["observed"]
          and "Indexing configuration file: not read" in unread["observed"]
          and "look normal" in unread["result"],
          "a task, a process list and a configuration that could not be read "
          "say \"not read\" and add nothing to the verdict")
    check("Indexing task: none found" in idx_rec(
              0, 0, 0, "s", {}, idx_extra([], config=idx_cfg()))["observed"],
          "an empty task list says none was found")

    unc_cfg = idx_cfg(("LOCAL", r"\\fs01\gis", r"H:\Users\bob\GIS",
                       r"C:\Users\bob\GIS"))
    netted = idx_rec(0, 0, 0, "s", {}, idx_extra(config=unc_cfg))
    check(netted["status"] == "Info"
          and "indexes 2 network location(s)" in netted["result"]
          and r"\\<host>\gis" in netted["observed"],
          "an indexed network path is an Info note when Pro's setting does "
          "not already warn about it")
    check("bob" not in idx_text(netted)
          and r"H:\Users\<user>\GIS" in netted["observed"],
          "and no account name or server name renders  <-- pinned defect")
    doubled = idx_rec(0, 0, 0, "s", {"IndexNetworkConnections": "True"},
                           idx_extra(config=unc_cfg))
    check(doubled["status"] == "Warn"
          and "indexes 2 network" not in doubled["result"]
          and r"\\<host>\gis" in doubled["observed"],
          "with IndexNetworkConnections already True the Warn is not "
          "repeated as a second note, and the paths join its Found lines  "
          "<-- pinned defect")
    many_unc = idx_cfg(["\\\\fs%02d\\gis" % n for n in range(7)])
    check("and 2 more indexed network locations" in idx_rec(
              0, 0, 0, "s", {}, idx_extra(config=many_unc))["observed"],
          "a long list of network paths is capped and says how many more")

    mb = 1024 ** 2
    check("over its 500.00 MB limit" in idx_rec(
              0, 0, 0, "s", {}, idx_extra(working_set=[300 * mb, 300 * mb],
                                          config=idx_cfg()))["result"],
          "an indexing server above the configured memory limit is noted")
    check("over its" not in idx_rec(
              0, 0, 0, "s", {}, idx_extra(working_set=[400 * mb],
                                          config=idx_cfg()))["result"],
          "and one below it is not")
    check("over its 2.00 GB limit" in idx_rec(
              0, 0, 0, "s", {}, idx_extra(working_set=[3 * 1024 * mb]))[
              "result"],
          "with no configured limit the proposed 2 GB applies")
    check("over its" not in idx_rec(
              0, 0, 0, "s", {}, idx_extra(working_set=[1024 * mb]))["result"],
          "and 1 GB does not")
    check("over its 2.00 GB limit" in idx_rec(
              0, 0, 0, "s", {}, idx_extra(working_set=[3 * 1024 * mb],
                                          config=idx_cfg(memory="9999")))[
              "result"],
          "a configured limit above 2 GB never loosens the 2 GB allowance")
    check("Indexing server: not running" in idx_rec(
              0, 0, 0, "s", {}, idx_extra(working_set=[]))["observed"],
          "an indexing server that is not running is reported as that, not "
          "as an error")

    # the same, through the probe, which reads the cfg file and the task
    idx_home = r"C:\Users\editor"
    idx_root = idx_home + r"\AppData\Local\ESRI\Index"
    idx_env = FakeEnv(
        envvars={"LOCALAPPDATA": idx_home + r"\AppData\Local"},
        tree={idx_root + r"\Config": [("IndexingConfig.cfg", 900, 1, 0,
                                       False)]},
        text={idx_root + r"\Config\IndexingConfig.cfg": idx_cfg(
            ("LOCAL", r"\\fs01\gis", r"\\fs01\skip", r"H:\Maps"),
            excluded="<Path>\\\\fs01\\skip</Path>")},
        netdrives=["H:"],
        ps={"index_task": ({"tasks": [task_row(result=0x8004131F)],
                            "working_set": [700 * mb]}, None)})
    probed = make_check(**probe_index(idx_env, {}))
    check(probed["status"] == "Info"
          and "0x8004131F" in probed["result"]
          and "indexes 2 network location(s)" in probed["result"]
          and r"\\<host>\skip" not in probed["observed"]
          and "over its 500.00 MB limit" in probed["result"]
          and "contoso" not in idx_text(probed).lower(),
          "the probe reads the configuration, drops an excluded path, "
          "classes a mapped drive as network, and reads the task and the "
          "indexing server's memory")
    idx_blind = FakeEnv(envvars={"LOCALAPPDATA": idx_home + r"\AppData\Local"},
                        ps={"index_task": (None, "no ScheduledTasks module")})
    blind = make_check(**probe_index(idx_blind, {}))
    check(blind["status"] == "Info"
          and "Indexing task: not read" in blind["observed"]
          and "Indexing server: not read" in blind["observed"]
          and "Indexing configuration file: not read" in blind["observed"],
          "a PowerShell read that fails is \"not read\" for the task and the "
          "process, and a missing configuration file is \"not read\" too")
    idx_half = FakeEnv(
        envvars={"LOCALAPPDATA": idx_home + r"\AppData\Local"},
        ps={"index_task": ({"tasks": None, "working_set": [1, "x"]}, None)})
    half = make_check(**probe_index(idx_half, {}))
    check("Indexing task: not read" in half["observed"]
          and "Indexing server working set" in half["observed"],
          "a task list that failed does not hide the process list")
    idx_odd = FakeEnv(
        envvars={"LOCALAPPDATA": idx_home + r"\AppData\Local"},
        ps={"index_task": ({"tasks": [{"state": "x"}, "y", task_row()],
                            "working_set": "z"}, None)})
    odd = make_check(**probe_index(idx_odd, {}))
    check("Indexing task ArcGIS Pro Indexing (<account>): Ready" in
          odd["observed"] and "Indexing server: not read" in odd["observed"],
          "rows of the wrong shape are dropped, not trusted")

    # ------------------------------------------- PF-43, Windows Search
    def pf43(**kw):
        args = dict(start=2, state=SERVICE_RUNNING, local_roots=[r"C:\GIS"],
                    network_roots=[], counts={r"C:\GIS": 0}, error=None)
        args.update(kw)
        return make_check(**decide_search_index(**args))

    check(pf43(start=None)["status"] == "Skipped"
          and pf43(start=None)["measured"] is False,
          "no WSearch service, as on a server without the feature, is "
          "Skipped and not a verdict")
    check(pf43(start=None, registry_ok=False)["status"] == "Info"
          and pf43(start=None, registry_ok=False)["measured"] is False,
          "and a service list that cannot be read is Info, not \"not "
          "installed\"")
    check(pf43(start=4, state=None)["status"] == "Pass"
          and "disabled" in pf43(start=4)["result"],
          "a disabled service is a Pass without asking for its state")
    check(pf43(local_roots=[], counts=None)["status"] == "Pass"
          and "No project folder" in pf43(local_roots=[])["result"],
          "no project folder to crawl is a Pass")
    stopped = pf43(state=SERVICE_STOPPED, counts=None)
    check(stopped["status"] == "Pass" and "may start later" in stopped["result"]
          and "2 (automatic)" in stopped["result"],
          "a stopped service that is not disabled is a Pass with the note "
          "that it may start later  <-- pinned defect")
    for weird in (None, 2, 3, 7):
        check(pf43(state=weird)["status"] == "Info"
              and pf43(state=weird)["measured"] is False,
              "a service state of %r is Info and not measured, never a "
              "Pass" % weird)
    check(pf43()["status"] == "Pass"
          and "holds no item" in pf43()["result"],
          "a running service with no item under the project folders is Pass")
    over = pf43(counts={r"C:\GIS": SEARCH_ROW_CAP + 1})
    check(over["status"] == "Info" and "1000+ indexed item(s)" in
          over["observed"] and "400,000" in over["observed"]
          and "Settings > Privacy & security" in over["fix"],
          "1001 rows is Info reading 1000+, with Microsoft's threshold and "
          "the exclusion path in Settings")
    check("C:\\GIS  1000 indexed item(s)" in pf43(
              counts={r"C:\GIS": SEARCH_ROW_CAP})["observed"],
          "and exactly 1000 rows is shown as 1000, not 1000+")
    check(pf43(counts={r"C:\GIS": 3, r"D:\X": 0},
               local_roots=[r"C:\GIS", r"D:\X"])["result"]
          == "Windows Search is indexing 1 project folder(s).",
          "only the folders with items are counted in the result")
    check(pf43(counts=None, error="timed out")["status"] == "Info"
          and pf43(counts=None, error="timed out")["measured"] is False,
          "a blocked or timed-out query is Info and not measured")
    check(pf43(counts={})["measured"] is False,
          "a count that does not cover every folder is not a measurement")
    netonly = pf43(local_roots=[], network_roots=[r"\\fs01\gis"], counts=None)
    check(netonly["status"] == "Pass" and "network location" in
          netonly["observed"] and "UNCONFIRMED" in netonly["observed"],
          "a network project folder is reported as not queried, never "
          "indexed and never a bare Pass")
    check("2 more project folder(s) were not queried" in
          pf43(unqueried=2)["observed"],
          "folders beyond the cap say how many were left out")

    # the probe: what it asks, and what it must not ask
    class Spy(FakeEnv):
        asked = []

        def service_state(self, name):
            Spy.asked.append(name)
            return FakeEnv.service_state(self, name)

    def pf43_env(start, state, recent, counts=None, cls=Spy):
        reg = {} if start is None else {SEARCH_KEY: {"Start": start}}
        spy = cls(reg=reg, services={} if state is None
                  else {SEARCH_SERVICE: state},
                  ps={} if counts is None else {"search_index": counts})
        Spy.asked = []
        facts = {"recent": recent}
        return spy, make_check(**probe_search_index(spy, facts))

    recent_rows = [(r"C:\GIS\Roads\Roads.aprx", "t", "LOCAL"),
                   (r"C:\GIS\Roads\Sub\Sub.aprx", "t", "LOCAL"),
                   (r"C:\GIS\Roads\Sub\Sub2.aprx", "t", "LOCAL"),
                   (r"D:\O'Brien\a.aprx", "t", "ONEDRIVE"),
                   (r"\\fs01\gis\n.aprx", "t", "NETWORK")]
    spy, rec = pf43_env(2, SERVICE_STOPPED, recent_rows)
    check(spy.search_queries == [] and rec["status"] == "Pass",
          "a stopped service is never sent an index query, which could start "
          "it  <-- pinned defect")
    spy, rec = pf43_env(4, SERVICE_RUNNING, recent_rows)
    check(spy.search_queries == [] and Spy.asked == []
          and rec["status"] == "Pass",
          "a disabled service is not even asked for its state")
    spy, rec = pf43_env(None, None, recent_rows)
    check(spy.search_queries == [] and Spy.asked == []
          and rec["status"] == "Skipped",
          "a missing service is not asked either")
    spy, rec = pf43_env(2, SERVICE_RUNNING, recent_rows,
                        ({r"C:\GIS\Roads": 5, r"D:\O'Brien": 0}, None))
    check(spy.search_queries == [[r"C:\GIS\Roads", r"D:\O'Brien"]]
          and rec["status"] == "Info" and "C:\\GIS\\Roads  5 indexed" in
          rec["observed"] and "\\\\fs01\\gis  network location" in
          rec["observed"],
          "a running service is asked once, for the local folders only, with "
          "a nested folder folded into its parent and the share left out")
    spy, rec = pf43_env(2, SERVICE_RUNNING, recent_rows,
                        (None, "TimeoutExpired"))
    check(spy.search_queries and rec["status"] == "Info"
          and rec["measured"] is False,
          "a query that fails is Info and not measured")
    spy, rec = pf43_env(2, SERVICE_RUNNING, [(r"\\fs01\gis\n.aprx", "t",
                                              "NETWORK")])
    check(spy.search_queries == [] and rec["status"] == "Pass",
          "with only a share to look at, no query is sent")
    spy, rec = pf43_env(2, SERVICE_RUNNING, [])
    check(Spy.asked == [] and rec["status"] == "Pass",
          "with no project folder at all, the service is not asked")
    spy, rec = pf43_env(2, None, recent_rows)
    check(spy.search_queries == [] and rec["measured"] is False,
          "a service whose state cannot be read is not queried")
    check(search_roots([]) == ([], [], 0), "no recent project, no folders")
    check(search_roots([("C:\\a.aprx", "t", "LOCAL"),
                        ("\\\\fs01\\gis\\b.aprx", "t", "NETWORK")])
          == (["C:\\"], ["\\\\fs01\\gis"], 0),
          "a project at the top of a drive keeps its drive root, and a share "
          "folder loses the trailing backslash  <-- pinned defect")
    wide = [(r"C:\P\p%d\a.aprx" % n, "t", "LOCAL")
            for n in range(SEARCH_MAX_ROOTS + 3)]
    check(search_roots(wide)[2] == 3
          and len(search_roots(wide)[0]) == SEARCH_MAX_ROOTS,
          "more folders than the cap are cut and counted")
    check(search_roots([(r"C:\P\a.aprx", "t", "LOCAL"),
                        (r"c:\p\b.aprx", "t", "LOCAL")])[0] == [r"C:\P"],
          "a folder named twice, in two cases, is one folder")

    sql = search_index_sql(r"C:\GIS\O'Brien")
    check(sql == "SELECT TOP 1001 System.ItemUrl FROM SYSTEMINDEX WHERE "
                 "SCOPE='file:C:\\GIS\\O''Brien'",
          "an apostrophe in a project folder is doubled for SQL  "
          "<-- pinned defect")
    import base64
    script = search_index_script([r"C:\GIS\O'Brien", r"D:\Maps"])
    payload = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", script)
    check(payload is not None
          and json.loads(base64.b64decode(payload.group(1)).decode("ascii"))
          == [sql, search_index_sql(r"D:\Maps")]
          and "Brien" not in script,
          "the queries reach PowerShell as base64, so the apostrophe meets "
          "no PowerShell quoting at all  <-- pinned defect")
    check("CommandTimeout = %d" % SEARCH_QUERY_SECONDS in script
          and "Search.CollatorDSO" in script,
          "the query has a timeout and the Windows Search provider")

    nogpu = decide_gpu_preference("e", None)
    check(nogpu["status"] == "Warn",
          "no per-app GPU preference warns: Windows then picks, and on a "
          "hybrid machine that can mean the integrated adapter")
    check(nogpu["autofixable"] is True, "and that one has a fix here")
    check(decide_gpu_preference("e", "GpuPreference=2;")["status"] == "Pass",
          "high performance already pinned: Pass")
    gpu_good = decide_gpu_preference("e", "GpuPreference=2;")
    check(gpu_good["fix"] == NO_ACTION and gpu_good["autofixable"] is False,
          "and it gets no fix advice and no apply offer, where it used to "
          "say run with --apply  <-- pinned defect")
    check(decide_gpu_preference("e", "GpuPreference=1;")["status"] == "Warn",
          "power saving pinned warns")
    gpu_low = decide_gpu_preference("e", "GpuPreference=1;")
    check(gpu_low["autofixable"] is True and "--apply" in gpu_low["fix"]
          and "--apply" in nogpu["fix"],
          "and both Warn cases still offer --apply")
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
    check("Total 32.0 GB; free 12.0 GB" in mem["observed"]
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

    check(decide_disk([])["status"] == "Info", "no volume read: undetermined")
    check(decide_disk([("C:\\", 500 * 1024 ** 3, 300 * 1024 ** 3,
                        ["system"])])["status"] == "Pass",
          "plenty of free space passes")
    check(decide_disk([("C:\\", 500 * 1024 ** 3, 5 * 1024 ** 3,
                        ["system"])])["status"] == "Warn",
          "five gigabytes free of five hundred warns on both triggers")
    check(decide_disk([("C:\\", 0, 0, ["system"])])["status"] == "Warn",
          "a volume reporting zero size divides by nothing and still warns")
    check(decide_disk([("C:\\", 40 * 1024 ** 3, 10 * 1024 ** 3,
                        ["system"])])["status"] == "Warn",
          "ten gigabytes free of forty is twenty-five percent, well clear of "
          "the percentage floor, and still warns: the gigabyte floor fires "
          "on its own  <-- pinned defect")
    check(decide_disk([("C:\\", 1000 * 1024 ** 3, 50 * 1024 ** 3,
                        ["system"])])["status"] == "Warn",
          "fifty gigabytes free of a thousand clears the gigabyte floor and "
          "warns on five percent: the ten percent floor fires on its own too  "
          "<-- pinned defect")
    check(decide_disk([("C:\\", 200 * 1024 ** 3, 40 * 1024 ** 3,
                        ["system"])])["status"] == "Pass",
          "forty gigabytes and twenty percent clears both and passes")
    pct_only = decide_disk([("C:\\", 1000 * 1024 ** 3, 50 * 1024 ** 3,
                             ["system"])])
    check("10%" in pct_only["result"] and "32 GB" not in pct_only["result"],
          "fifty of a thousand gigabytes names the ten percent floor that "
          "fired and not the gigabyte floor it cleared: the result "
          "read '50.0 GB free (at least 20 GB is recommended)'  "
          "<-- pinned defect")
    gb_only = decide_disk([("C:\\", 40 * 1024 ** 3, 10 * 1024 ** 3,
                            ["system"])])
    check("32 GB" in gb_only["result"] and "10%" not in gb_only["result"],
          "ten of forty names the thirty-two gigabyte floor alone")
    both_floors = decide_disk([("C:\\", 500 * 1024 ** 3, 5 * 1024 ** 3,
                                ["system"])])
    check("32 GB minimum and under 10%" in both_floors["result"],
          "and five of five hundred names both floors")

    gib = 1024 ** 3
    check(MIN_FREE_DISK_GB == 32.0,
          "the free-space floor is Esri's 32 GB minimum, not the old 20 GB  "
          "<-- pinned defect")
    low_gb = decide_disk([("C:\\", 500 * gib, 195 * gib, ["system"]),
                          ("D:\\", 100 * gib, 25 * gib, ["cache"])])
    check(low_gb["status"] == "Warn" and "D: (cache) has 25.0 GB free"
          in low_gb["result"] and "C:" not in low_gb["result"],
          "twenty-five gigabytes free on the cache volume warns and names that "
          "volume and its role, and not the system drive that is fine: a probe "
          "that reads only C: never sees it  <-- pinned defect")
    check("under the 32 GB minimum" in low_gb["result"]
          and "% free" not in low_gb["result"],
          "and it names the trigger that fired, the gigabyte floor and not "
          "the percentage, because twenty-five percent is well clear of ten")
    check(decide_disk([("C:\\", 200 * gib, 32 * gib,
                        ["system"])])["status"] == "Pass"
          and decide_disk([("C:\\", 200 * gib, 32 * gib - 1,
                            ["system"])])["status"] == "Warn",
          "exactly thirty-two gibibytes free passes and one byte less warns")
    percent = decide_disk([("C:\\", 2000 * gib, 100 * gib, ["system"])])
    check(percent["status"] == "Warn" and "under 10% free" in percent["result"]
          and "minimum" not in percent["result"],
          "a hundred gigabytes free of two thousand names the percentage and "
          "not the gigabyte floor it clears")
    merged = decide_disk([("C:\\", 500 * gib, 300 * gib,
                           ["system", "install", "TEMP", "conda"])])
    check(merged["result"].startswith("Enough free disk space on every "
                                      "volume Pro writes to")
          and merged["observed"][0].startswith(
              "C:\\ (system, install, TEMP, conda) 300.00 GB free"),
          "roles that share one volume are one line carrying all of them, and "
          "a pass says every volume Pro writes to, not every drive checked")
    fix_system = decide_disk([("C:\\", 500 * gib, 5 * gib, ["system"])])["fix"]
    check("PF-06" not in fix_system and "PF-07" not in fix_system,
          "the fix does not point at the cache when the low volume is not the "
          "cache volume  <-- pinned defect")
    low_cache = decide_disk([("D:\\", 500 * gib, 5 * gib,
                              ["cache", "TEMP"])])
    check("PF-06" in low_cache["fix"] and "PF-07" in low_cache["fix"]
          and "display cache" in low_cache["impact"]
          and "scratch" in low_cache["impact"],
          "and it does when the cache or TEMP volume is the low one")
    unread_ok = decide_disk([("C:\\", 500 * gib, 300 * gib, ["system"])],
                            [("\\\\files\\gis\\", ["cache"])])
    check(unread_ok["status"] == "Info" and unread_ok["measured"] is False
          and "\\\\files\\gis\\ (cache)" in unread_ok["result"],
          "a volume that could not be read is named and never passed: the "
          "rest being fine makes the check not measured, not OK  "
          "<-- pinned defect")
    unread_low = decide_disk([("C:\\", 500 * gib, 5 * gib, ["system"])],
                             [("E:\\", ["recent projects"])])
    check(unread_low["status"] == "Warn"
          and "E:\\ (recent projects)  not measured"
          in _join(unread_low["observed"]),
          "a low volume still warns when another could not be read, and the "
          "unread one is listed")
    only_unread = decide_disk([], [("E:\\", ["cache"])])
    check(only_unread["measured"] is False
          and "E:\\ (cache)  not measured" in only_unread["observed"],
          "with nothing readable the unread volumes are named too")
    check("for this user" in merged["expected"]
          and "quota" in merged["expected"],
          "free space is described as free for this user, and a share's figure "
          "as possibly a quota")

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
    check(decide_power_plan("other-guid", "Balanced")["status"] == "Warn",
          "balanced warns, because a parked processor lengthens the window in "
          "which a save can time out")

    check(decide_roaming(None, 0, 0)["status"] == "Info",
          "an unreadable profile state is undetermined")
    check(decide_roaming(False, 100, 2)["status"] == "Pass",
          "a local profile passes")
    check(decide_roaming(True, 100, 2)["status"] == "Warn",
          "a roaming profile carrying the settings folder warns")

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
                      "data": ["ArcGISPro.exe"]}],
          "an event is read for its provider, id, level, UTC time and data")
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
        ("EventLog", 6006, "2026-09-01T00:00:00", [], 4)] * EVENT_MAX),
        None)})
    check("System: capped" in _join(probe_events(flood, {})["observed"]),
          "two hundred events in one log is the cap, so older ones are said "
          "to be missing rather than absent")
    check(len([q for _log, q in event_queries()
               if "timediff(@SystemTime) <= 1209600000" in q]) == 3,
          "every query is bounded to fourteen days, in milliseconds")
    check("@Name='Application Hang'" in event_queries()[0][1],
          "and the Application query names the providers, not only the ids")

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

    # ---------------------------------- OneDrive conflict copies and support
    print("-" * 70)
    print("OneDrive conflict copies, OneDrive support, Storage Sense and path "
          "length")
    ox_home = r"C:\Users\editor"
    ox_proj = (ox_home + r"\OneDrive - Contoso GmbH\Dokumente\ArcGIS\Projects"
               r"\Roads")
    ox_aprx = ox_proj + r"\Roads.aprx"
    ox_facts = {"recent": [(ox_aprx, "2026-12-01 10:00", "ONEDRIVE")]}

    def ox_env(extra=(), gdb=(), host="WS01", gdb_attrs=0, unreadable=(),
               hostname="", **kw):
        tree = {ox_proj: [("Roads.aprx", 240000, 1, 0, False),
                          ("Roads.gdb", 0, 1, gdb_attrs, True)] + list(extra),
                ox_proj + r"\Roads.gdb": [("a00000001.gdbtable", 9000, 1, 0,
                                           False)] + list(gdb)}
        tree.update(kw.pop("tree", {}))
        return FakeEnv(envvars={"COMPUTERNAME": host, "SystemDrive": "C:",
                                "USERPROFILE": ox_home},
                       reg=kw.pop("reg", {PRO_REG_KEY: {"RealVersion":
                                                        "3.8.0"}}),
                       tree=tree, hostname=hostname, unreadable=unreadable,
                       **kw)

    def ox_file(name):
        return (name, 1000, 1, 0, False)

    def conflicts(env, facts=None):
        return make_check(**probe_conflicts(
            env, ox_facts if facts is None else facts))

    clean = conflicts(ox_env())
    check(clean["status"] == "Pass" and clean["dataloss"] is True,
          "a OneDrive project with no copy beside it or inside its "
          "geodatabase passes DL-15, and DL-15 bears on data loss")
    hit = conflicts(ox_env(gdb=[ox_file("a00000009-WS01.gdbtable")]))
    check(hit["status"] == "Warn" and "inside a geodatabase" in hit["observed"]
          and "a00000009-WS01.gdbtable" in hit["observed"],
          "a table file with the computer name inside a .gdb is a data-loss "
          "warning  <-- pinned defect")
    check(act_first([hit]) == [hit],
          "and it reaches the act-first list")
    for name in ("P-WS01.aprx", "P-ws01-2.aprx", "P-WS01.stylx",
                 "P-WS01.atbx"):
        got_copy = conflicts(ox_env(extra=[ox_file(name)]))
        check(got_copy["status"] == "Warn" and name in got_copy["observed"],
              "the project-level copy %s warns, case and counter included"
              % name)
    for name in ("P-WS01.txt", "P-WS02.aprx", "WS01notes.txt", "P-WS01x.aprx",
                 "Roads_aprx.status", "P-WS01.aprx.status"):
        check(conflicts(ox_env(extra=[ox_file(name)]))["status"] == "Pass",
              "%s is not a conflict copy of this computer" % name)
    check(conflicts(ox_env(gdb=[ox_file("cloudStatus"),
                                ox_file("Roads_aprx.status")]))["status"]
          == "Pass",
          "Esri's own status files inside the geodatabase do not match")
    check(conflict_copy("a-WSx01.gdbtable", ["WS.01"]) is False
          and conflict_copy("a-WS.01.gdbtable", ["WS.01"]) is True,
          "the computer name is matched literally, never as a pattern  "
          "<-- pinned defect")
    nested = ox_env(tree={
        r"C:\Users\editor\Projects": [("Roads.aprx", 1, 1, 0, False),
                                      ("Sub", 0, 1, 0, True)],
        r"C:\Users\editor\Projects\Sub": [("Roads.gdb", 0, 1, 0, True)],
        r"C:\Users\editor\Projects\Sub\Roads.gdb":
            [ox_file("a00000009-WS01.gdbtable")]})
    flat = {"recent": [(r"C:\Users\editor\Projects\Roads.aprx", "x",
                        "ONEDRIVE")]}
    check(conflicts(nested, flat)["status"] == "Warn",
          "a geodatabase two levels under a project folder is still found, "
          "because each .gdb is listed on its own  <-- pinned defect")
    linked = ox_env(gdb=[ox_file("a00000009-WS01.gdbtable")],
                    gdb_attrs=FILE_ATTRIBUTE_REPARSE_POINT)
    check(conflicts(linked)["status"] == "Pass",
          "a geodatabase that is a junction is not followed")
    unread = conflicts(ox_env(unreadable=[ox_proj + r"\Roads.gdb"]))
    check(unread["status"] == "Info" and unread["measured"] is False,
          "an unreadable geodatabase folder with no match is Info, not Pass  "
          "<-- pinned defect")
    big = conflicts(ox_env(extra=[ox_file("f%d.txt" % n)
                                  for n in range(PROJECT_SCAN_LIMIT)]))
    check(big["status"] == "Info" and "limit" in big["observed"],
          "a project folder scan that reaches its limit is Info, not Pass  "
          "<-- pinned defect")
    full = conflicts(ox_env(gdb=[ox_file("a%d.gdbtable" % n)
                                 for n in range(GDB_LIST_LIMIT)]))
    check(full["status"] == "Info",
          "and so does a geodatabase listing that reaches its limit")
    many = conflicts(ox_env(tree=dict([(ox_proj + r"\G%d.gdb" % n, [])
                                       for n in range(GDB_LIST_MAX + 1)]),
                            extra=[("G%d.gdb" % n, 0, 1, 0, True)
                                   for n in range(GDB_LIST_MAX + 1)]))
    check(many["status"] == "Info",
          "more .gdb folders than the run opens is Info, not Pass")
    check(conflicts(ox_env(host=""))["status"] == "Info"
          and conflicts(ox_env(host=""))["measured"] is False,
          "an empty COMPUTERNAME is Info: no name is guessed")
    second = conflicts(ox_env(host="WS01", hostname="NETBIOS9",
                              gdb=[ox_file("a1-NETBIOS9.gdbtable")]))
    check(second["status"] == "Warn" and "WS01, NETBIOS9" in second["detail"].replace("\n", " "),
          "a network host name that differs from COMPUTERNAME is tried too")
    same = ox_env(host="WS01", hostname="ws01")
    check(computer_names(same) == ["WS01"],
          "and the same name in another case is tried once")
    local = {"recent": [(r"C:\GIS\P\P.aprx", "x", "LOCAL")]}
    check(conflicts(ox_env(), local)["status"] == "Skipped",
          "a project outside OneDrive skips DL-15")
    check(conflicts(ox_env(), {"recent": []})["status"] == "Skipped",
          "no project at all skips DL-15 too")
    check(conflicts(ox_env(), {})["status"] == "Info",
          "a run with no project list at all is Info, not Skipped")
    for ver, word in (("3.7.1", "unsupported setup"),
                      ("3.8.0", "merge-conflict risk")):
        got_ver = conflicts(ox_env(gdb=[ox_file("a1-WS01.gdbtable")],
                                   reg={PRO_REG_KEY: {"RealVersion": ver}}))
        check(word in got_ver["impact"],
              "Pro %s: the conflict-copy text says %r" % (ver, word))
    check("not read here" in hit["impact"],
          "and it never claims protected access is on")
    check("MicrosoftAccount" in hit["fix"],
          "the fix names the credential refresh Microsoft documents")
    spied = ox_env(gdb=[ox_file("a1-WS01.gdbtable")])
    opened_before = len(FakeEnv.opened)
    conflicts(spied)
    check(spied.text_reads == [] and spied.zip_reads == []
          and len(FakeEnv.opened) == opened_before,
          "DL-15 never opens a file: no text read, no zip read, no program "
          "launched")

    # ------------------------------------------------ the settings file
    def su_xml(inner):
        return ('<?xml version="1.0" encoding="utf-8"?>'
                '<ArcGISProSettings xmlns="http://schemas.esri.com/'
                'ProSettings">%s</ArcGISProSettings>' % inner)

    def su_opt(value):
        return su_xml('<Authentication><OptInOneDrive isLocked="true">%s'
                      '</OptInOneDrive></Authentication>' % value)

    parsed, bad = parse_settings_config(su_opt("True"))
    check(parsed == {("Authentication", "OptInOneDrive"): ("True", "true")}
          and bad is False,
          "the settings file parses to (section, name) with the lock flag")
    check(parse_settings_config(su_xml(
        '<!-- <Authentication><OptInOneDrive isLocked="true">true'
        '</OptInOneDrive></Authentication> -->')) == ({}, False),
          "a commented-out OptInOneDrive is absent, as in Esri's sample")
    check(parse_settings_config("<ArcGISProSettings><Authentication>"
                                "<OptInOneDrive>true</OptInOneDrive>"
                                "</Authentication></ArcGISProSettings>")
          == ({}, False),
          "an element outside the ProSettings namespace is not a setting")
    check(parse_settings_config(su_xml(
        '<Authentication><OptInOneDrive xmlns="">true</OptInOneDrive>'
        '</Authentication>')) == ({}, False),
          "and neither is a setting that leaves the namespace inside a "
          "section that has it")
    check(parse_settings_config("<ArcGISProSettings>")[1] is True
          and parse_settings_config("")[1] is True
          and parse_settings_config(None) == ({}, True),
          "malformed or empty XML is unreadable, never an empty answer")
    first, _bad = parse_settings_config(su_xml(
        '<Authentication><OptInOneDrive>true</OptInOneDrive>'
        '<OptInOneDrive>false</OptInOneDrive></Authentication>'))
    check(first[("Authentication", "OptInOneDrive")][0] == "true",
          "the first value of a repeated setting wins")
    canary_dir = tempfile.mkdtemp()
    try:
        canary = os.path.join(canary_dir, "secret.txt")
        handle = open(canary, "w")
        handle.write("SECRET-CANARY")
        handle.close()
        hostile = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM '
                   '"file:///%s">]><ArcGISProSettings xmlns="http://schemas.'
                   'esri.com/ProSettings"><Authentication><OptInOneDrive>'
                   '&e;</OptInOneDrive></Authentication></ArcGISProSettings>'
                   % canary.replace("\\", "/"))
        check("SECRET-CANARY" not in repr(parse_settings_config(hostile)),
              "an external entity in the settings file is not resolved  "
              "<-- pinned defect")
    finally:
        shutil.rmtree(canary_dir)

    # ---------------------------------------------------- DL-16, by account
    ox_root = ox_home + r"\OneDrive - Contoso GmbH"
    admin_dir = r"\\files\proadmin"

    def support(version="3.8.0", kind="Business1", opt=None, admin=admin_dir,
                folder=ox_root, facts=None, **kw):
        reg = {PRO_REG_KEY: {"RealVersion": version}}
        text = {}
        subkeys = {}
        real = (admin or "").replace("%PROADMIN%", admin_dir)
        if kind:
            reg[ONEDRIVE_ACCOUNTS_KEY + "\\" + kind] = {"UserFolder": folder}
            subkeys[ONEDRIVE_ACCOUNTS_KEY] = [kind]
        if admin:
            reg[PRO_REG_KEY + r"\Settings"] = {"AdminSettingsPath": admin}
        if admin and opt is not None:
            named = real.lower().endswith("pro.settingsconfig")
            text[real if named else ntpath.join(real, "Pro.settingsConfig")] = opt
        env = FakeEnv(envvars={"SystemDrive": "C:", "PROADMIN": admin_dir},
                      reg=reg, subkeys=subkeys, text=text, tree={}, **kw)
        return make_check(**probe_onedrive_support(
            env, ox_facts if facts is None else facts)), env

    got16, _env = support(opt=su_opt("true"))
    check(got16["status"] == "Pass" and got16["dataloss"] is True,
          "Pro 3.8, a work account and OptInOneDrive true is a pass")
    check(support(opt=su_opt("True"))[0]["status"] == "Pass",
          "and the spelling True passes too")
    check(support(opt=su_opt("  TRUE "))[0]["status"] == "Pass",
          "as does TRUE with white space")
    off = support(opt=su_opt("false"))[0]
    check(off["status"] == "Warn" and "OptInOneDrive is false" in off["result"],
          "OptInOneDrive false is a warning")
    check(support(opt=su_xml("<Authentication/>"))[0]["status"] == "Warn",
          "an absent OptInOneDrive is a warning: protected access is an "
          "administrator setting, so absent means off  <-- pinned defect")
    check(support(opt=su_xml("<!-- <Authentication><OptInOneDrive>true"
                             "</OptInOneDrive></Authentication> -->"))[0][
              "status"] == "Warn",
          "a commented-out OptInOneDrive is a warning, not a pass")
    unset = support(admin=None)[0]
    check(unset["status"] == "Warn" and "no administrator" in unset["result"],
          "no AdminSettingsPath at all is a warning")
    old = support(version="3.7.2", opt=su_opt("true"))[0]
    check(old["status"] == "Warn" and "3.7" in old["result"],
          "Pro 3.7 with a OneDrive project is a warning whatever the "
          "settings file says")
    personal = support(kind="Personal", opt=su_opt("true"))[0]
    check(personal["status"] == "Warn" and "personal" in personal["result"],
          "a project under a personal account is a data-loss warning even "
          "on 3.8 with protected access on")
    check(personal in act_first([personal]),
          "and it reaches the act-first list")
    check("Python" in off["detail"] and "not protected" in off["detail"],
          "the detail says Python scripts are not protected")
    check("not synced" not in off["detail"] + off["impact"] + off["fix"],
          "and the unsourced claim about edits not syncing is gone")
    unreadable_file = support(opt=None)[0]
    check(unreadable_file["status"] == "Info"
          and unreadable_file["measured"] is False,
          "an AdminSettingsPath whose file is missing is Info")
    check(support(opt="<ArcGISProSettings>")[0]["status"] == "Info",
          "and so is one whose file does not parse")
    check(support(opt=su_opt("maybe"))[0]["status"] == "Info",
          "and so is an OptInOneDrive that is neither true nor false")
    named = support(admin=admin_dir + r"\Pro.settingsConfig",
                    opt=su_opt("true"))
    check(named[0]["status"] == "Pass" and named[1].text_reads
          == [admin_dir + r"\Pro.settingsConfig"],
          "a path that already ends in the file name is read as it is")
    check(support(admin=r"%PROADMIN%", opt=su_opt("true"))[0]["status"]
          == "Pass",
          "variables in AdminSettingsPath are expanded and the folder is "
          "joined to Pro.settingsConfig")
    check(support(opt=su_opt("true"))[1].text_reads
          == [admin_dir + r"\Pro.settingsConfig"],
          "AdminSettingsPath is treated as a folder  <-- pinned defect")
    noacct = support(kind=None, opt=su_opt("true"))[0]
    check(noacct["status"] == "Info" and noacct["measured"] is False
          and "account type could not be read" in noacct["result"],
          "no OneDrive account subkey with protection on is Info: account "
          "type could not be read")
    stray = support(folder=r"D:\Other", opt=su_opt("true"))[0]
    check(stray["status"] == "Info" and "unknown" in stray["observed"],
          "a OneDrive-class path under no account root is Info")
    check(support(folder=r"D:\Other", opt=su_opt("false"))[0]["status"]
          == "Warn",
          "but an explicit OptInOneDrive false is still a warning")
    check(support(folder=r"D:\Other", opt=su_xml("<Authentication/>"))[0][
              "status"] == "Info",
          "an unset OptInOneDrive is no verdict when the account type is "
          "unknown  <-- pinned defect")
    nothing = support(kind=None, admin=None)[0]
    check(nothing["status"] == "Info" and nothing["measured"] is False
          and "account type could not be read" in nothing["result"],
          "no account subkey and no AdminSettingsPath on Pro 3.8 is Info, "
          "not a protected-access warning  <-- pinned defect")
    check(support(kind=None, admin=None, version="3.7.2")[0]["status"]
          == "Warn",
          "but an unknown account on Pro 3.7 is still a warning")
    check(support(kind=None, opt=su_opt("false"))[0]["status"] == "Warn",
          "and an explicit false is a warning whatever the account")
    sibling = support(folder=ox_root[:-1], opt=su_opt("true"))[0]
    check(sibling["status"] == "Info",
          "an account root that is only a prefix of the path does not match  "
          "<-- pinned defect")
    wrong = dict(ox_facts)
    wrong["wrong_account"] = True
    check(support(opt=su_opt("false"), facts=wrong)[0]["status"] == "Info",
          "on the wrong account the whole answer is Info, because HKCU is "
          "another user's")
    check(support(facts={"recent": [(r"C:\GIS\P\P.aprx", "x", "LOCAL")]})[0][
              "status"] == "Pass",
          "no OneDrive project is a pass")
    check(support(facts={"recent": []})[0]["status"] == "Info"
          and support(facts={})[0]["status"] == "Info",
          "no project list is Info, never a pass")
    noversion = support(version=None, opt=su_opt("true"))[0]
    check(noversion["status"] == "Info",
          "an unreadable Pro version is Info when nothing else is wrong")
    check(support(version=None, kind="Personal")[0]["status"] == "Warn",
          "and a personal account is still a warning")
    mixed_facts = {"recent": [(ox_aprx, "x", "ONEDRIVE"),
                              (r"D:\Elsewhere\OneDrive - X\Q\Q.aprx", "x",
                               "ONEDRIVE")]}
    check(support(opt=su_opt("true"), facts=mixed_facts)[0]["status"] == "Info",
          "one project under the account and one under none is Info")
    check(onedrive_accounts(FakeEnv(
        subkeys={ONEDRIVE_ACCOUNTS_KEY: ["Personal", "Business2", "Other"]},
        reg={ONEDRIVE_ACCOUNTS_KEY + r"\Personal": {"UserFolder": r"C:\a"},
             ONEDRIVE_ACCOUNTS_KEY + r"\Business2": {"UserFolder": r"C:\b"},
             ONEDRIVE_ACCOUNTS_KEY + r"\Other": {"UserFolder": r"C:\c"}}))
          == [("Personal", r"C:\a"), ("Business", r"C:\b")],
          "OneDrive account folders come from Personal and Business<N> only")

    # ------------------------------------------- DL-07, Storage Sense
    ss_docs = ox_home + r"\OneDrive - Contoso GmbH\Dokumente"
    ss_projects = ss_docs + r"\ArcGIS\Projects"
    ss_user = r"HKCU\Software\Microsoft\Windows\CurrentVersion\StorageSense" \
              r"\Parameters\StoragePolicy"

    def sense(policy=None, user=None, drive="C:", scanned=True, project=None):
        reg = {r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User "
               r"Shell Folders": {"Personal": ss_docs}}
        if policy is not None:
            reg[STORAGE_SENSE_POLICY_KEY] = policy
        if user is not None:
            reg[ss_user] = user
        tree = {ss_projects: []} if scanned else {}
        env = FakeEnv(envvars={"SystemDrive": drive}, reg=reg, tree=tree)
        path = project or ss_projects + r"\Roads\Roads.aprx"
        facts = {"recent": [(path, "x", "ONEDRIVE")]}
        return make_check(**probe_placeholders(env, facts))

    both = {"AllowStorageSenseGlobal": 1,
            "ConfigStorageSenseCloudContentDehydrationThreshold": 30}
    got07 = sense(both)
    check(got07["status"] == "Warn" and "can turn" in got07["result"]
          and got07["dataloss"] is True and "30 day(s)" in got07["observed"],
          "Storage Sense allowed with a 30-day threshold and a OneDrive "
          "project on C: is a warning even with no placeholder yet  "
          "<-- pinned defect")
    check("keeps Storage Sense" in got07["fix"],
          "and the fix says the keep-on-device step also stops Storage Sense")
    check(sense(dict(both, AllowStorageSenseGlobal=0))["status"] == "Pass",
          "Storage Sense blocked by policy is not a warning")
    absent_allow = sense({"ConfigStorageSenseCloudContentDehydrationThreshold":
                          30})
    check(absent_allow["status"] == "Warn"
          and "when it runs" in absent_allow["impact"],
          "an absent Allow value counts as not blocked, and the text says "
          "when it runs")
    check(sense(dict(both, ConfigStorageSenseCloudContentDehydrationThreshold=0)
                )["status"] == "Pass",
          "a zero threshold never dehydrates")
    for odd in (400, -1, "30", True):
        check(sense(dict(both, ConfigStorageSenseCloudContentDehydrationThreshold
                         =odd))["status"] == "Pass",
              "a threshold of %r is ignored" % (odd,))
    check(sense(both, drive="D:")["status"] == "Pass",
          "with the system drive elsewhere a project on C: is not at risk")
    off_c = sense(both, project=r"D:\OneDrive - X\P\P.aprx")
    check(off_c["status"] == "Pass"
          and "Storage Sense" not in off_c["observed"],
          "a OneDrive project on D: gets no Storage Sense text at all")
    check(sense(both, drive="c:\\")["status"] == "Warn",
          "the system drive is compared without case or a trailing slash")
    facts_only = sense(user={"256": 30, "StoragePoliciesLastTrigger":
                             b"\x00\x01", "2048": 0, "4096": b"\x01\x02",
                             "CloudfilePolicyConsent": 1, "01": 1})
    check(facts_only["status"] == "Pass"
          and "01=1, 256=30, 2048=0\n" in facts_only["observed"] + "\n"
          and "4096" not in facts_only["observed"]
          and "StoragePolicies" not in facts_only["observed"]
          and "Cloudfile" not in facts_only["observed"],
          "user values alone are listed as raw facts, in numeric order, "
          "without a verdict, and a binary or named value is skipped")
    check("dehydrat" not in facts_only["observed"].split("this user")[1],
          "and no user value is labelled as the dehydration setting")
    quiet = sense()
    check(quiet["status"] == "Pass"
          and "Storage Sense" in quiet["observed"],
          "no policy and no user value on C: still shows the project that "
          "was considered")
    no_scan = sense(both, scanned=False)
    check(no_scan["status"] == "Warn" and "No placeholder scan ran"
          in no_scan["observed"],
          "with no project folder to scan, the Storage Sense warning still "
          "stands and says no scan ran")
    check(sense(scanned=False)["status"] == "Info",
          "and with no risk it stays the Info it always was")
    keep_script = [script for title, what, script in cleanup_scripts(got07)
                   if title.startswith("Keep the project folder")]
    check(len(keep_script) == 1
          and "@(%s)" % _ps_quote(ss_projects + r"\Roads") in keep_script[0],
          "the keep-on-device script for a Storage Sense warning with no "
          "placeholder targets the project folder, not the parent of the "
          "Projects root  <-- pinned defect")
    with_placeholder = make_check(**decide_placeholders(
        ["r"], 40, [r"C:\OneDrive\P\a.gdbtable"],
        sense={"projects": [r"C:\OneDrive\P\P.aprx"], "allow": 1,
               "days": 30, "user": []}))
    check(with_placeholder["status"] == "Warn"
          and "Storage Sense" in with_placeholder["observed"]
          and "dehydrating" in with_placeholder["fix"],
          "a real placeholder plus the policy risk is one warning carrying "
          "both")
    cut_risk = make_check(**decide_placeholders(
        ["r"], 40, [], True,
        sense={"projects": [r"C:\OneDrive\P\P.aprx"], "allow": 1,
               "days": 30, "user": []}))
    check(cut_risk["status"] == "Warn"
          and "today" not in cut_risk["result"]
          and "40-entry limit" in cut_risk["observed"]
          and cut_risk["paths"] == [r"C:\OneDrive\P"],
          "a scan cut at its limit with the Storage Sense risk still warns, "
          "never calls the unscanned files local, and pins the project folder")
    check(make_check(**probe_placeholders(FakeEnv(), {}))["status"] == "Info",
          "a missing project list gives DL-07 no Storage Sense text")
    check(storage_sense_warns(None) is False
          and storage_sense_lines(None) == [],
          "no Storage Sense reading means no warning and no lines")

    # --------------------------------------------------- PF-56, path length
    pl_home = r"C:\GIS\P"
    pl_aprx = pl_home + r"\P.aprx"

    def pad(base, total, ext=""):
        """base + a name so the whole path is exactly total characters."""
        name = "x" * (total - len(base) - 1 - len(ext))
        return base + "\\" + name + ext

    class SpyEnv(FakeEnv):
        roots = []

        def scan(self, root, depth=3, limit=5000):
            SpyEnv.roots.append(root)
            return FakeEnv.scan(self, root, depth, limit)

    def lengths(gdb_total=None, file_total=None, aprx=None, long_paths=None,
                policy=None, recent=True, **kw):
        tree = {pl_home: [("P.aprx", 1, 1, 0, False)]}
        gdb = None
        if gdb_total:
            gdb = pad(pl_home, gdb_total, ".gdb")
            tree[pl_home].append((ntpath.basename(gdb), 0, 1,
                                  kw.pop("gdb_attrs", 0), True))
            tree[gdb] = []
            if file_total:
                tree[gdb].append((ntpath.basename(
                    pad(gdb, file_total, ".gdbtable")), 1, 1, 0, False))
        reg = {}
        if long_paths is not None:
            reg[LONG_PATHS_KEY] = {"LongPathsEnabled": long_paths}
        if policy is not None:
            reg[LONG_PATHS_POLICY_KEY] = {"LongPathsEnabled": policy}
        env = SpyEnv(reg=reg, tree=tree, unreadable=kw.pop("unreadable", ()),
                     **kw)
        project = aprx or pl_aprx
        facts = {"recent": [(project, "x", "LOCAL")]} if recent else {}
        return make_check(**probe_path_length(env, facts))

    check(lengths(gdb_total=150, file_total=180)["status"] == "Pass",
          "paths of 150 and 180 characters pass PF-56")
    check(lengths(gdb_total=200, file_total=259)["status"] == "Pass",
          "a geodatabase path of exactly 200 and a file path of exactly 259 "
          "pass")
    check(lengths(gdb_total=201)["status"] == "Warn",
          "a .gdb path of 201 characters is a warning")
    got56 = lengths(gdb_total=200, file_total=262)
    check(got56["status"] == "Warn" and "262" in got56["observed"]
          and got56["dataloss"] is False,
          "an internal .gdbtable reaching 262 is a warning, and PF-56 is a "
          "performance check")
    check(lengths(gdb_total=200, file_total=260)["status"] == "Warn",
          "one character over 259 for a file is a warning")
    check(lengths(aprx=pad(pl_home, 201, ".aprx"))["status"] == "Warn",
          "a project path of 201 characters is a warning")
    on = lengths(gdb_total=201, long_paths=1)
    check(on["status"] == "Warn" and "LongPathsEnabled = 1" in on["observed"],
          "LongPathsEnabled 1 is reported and does not change the verdict")
    absent = lengths(gdb_total=150)
    check("<absent> (absent counts as 0)" in absent["observed"],
          "an absent LongPathsEnabled is shown as absent and counted as 0")
    check("policy = 1" in lengths(gdb_total=150, policy=1)["observed"],
          "the policy value is shown when it is set")
    check("001409" in got56["impact"] and "output path" in got56["impact"]
          and "003262" not in got56["impact"] + got56["fix"],
          "the text cites only error 001409 and none of the dropped claims")
    check(lengths(recent=False)["status"] == "Info"
          and lengths(recent=False)["measured"] is False,
          "no project is Info, never a pass")
    SpyEnv.roots = []
    lengths(gdb_total=201, file_total=262)
    check(SpyEnv.roots and all([r.startswith(LONG_PATH_PREFIX)
                                for r in SpyEnv.roots]),
          "every listing goes through the extended-length prefix, because a "
          "plain walk cannot see a path over 259  <-- pinned defect")
    check(LONG_PATH_PREFIX not in got56["observed"],
          "and the prefix never reaches the report")
    check(lengths(gdb_total=201, unreadable=[pl_home])["status"] == "Info",
          "a project folder that cannot be listed is Info, not a pass")
    check(lengths(gdb_total=150, gdb_attrs=FILE_ATTRIBUTE_REPARSE_POINT,
                  file_total=300)["status"] == "Pass",
          "a geodatabase that is a junction is not followed")
    check(to_long_path(r"C:\a\..\b") == LONG_PATH_PREFIX + r"C:\b"
          and to_long_path(r"\\srv\share\x") == LONG_UNC_PREFIX
          + r"srv\share\x"
          and to_long_path(LONG_PATH_PREFIX + r"C:\a") == LONG_PATH_PREFIX
          + r"C:\a"
          and to_long_path(r"\\.\C:\a") == r"\\.\C:\a"
          and to_long_path("C:/a/b") == LONG_PATH_PREFIX + r"C:\a\b",
          "to_long_path prefixes drive and share paths, normalises first, "
          "and leaves a prefixed path alone")
    check(from_long_path(LONG_UNC_PREFIX + r"srv\share") == r"\\srv\share"
          and from_long_path(LONG_PATH_PREFIX + r"C:\a") == r"C:\a"
          and from_long_path(r"C:\a") == r"C:\a",
          "from_long_path undoes to_long_path, including the share form")
    check(path_within(r"C:\A\b", "c:\\a\\") and path_within("c:/a", r"C:\A")
          and not path_within(r"C:\Ab", r"C:\A") and not path_within("x", ""),
          "path_within compares whole segments, without case")
    over_many = [("gdb", pad(pl_home, 201, ".gdb") + "%d" % n)
                 for n in range(8)]
    many_over = make_check(**decide_path_length([pl_aprx] * 7, over_many, 0,
                                                None, 0, False))
    check("and 2 more" in many_over["observed"]
          and many_over["observed"].count("\n") < 12,
          "more than five projects covered are summarised")
    check(make_check(**decide_path_length(
        [pl_aprx], [("file", "C:\\" + "a" * 100)], 0, None, 0, True))[
              "status"] == "Info",
          "a truncated listing with nothing over the limit is Info")
    real_hostname = Env().hostname()
    check(isinstance(real_hostname, str),
          "the real reading layer returns the host name as text")
    lp_root = tempfile.mkdtemp()
    try:
        limited = os.path.join(lp_root, "limited.txt")
        handle = open(limited, "w")
        handle.write("abcdef")
        handle.close()
        check(Env().read_text(limited, 3) == "abc"
              and Env().read_text(limited) == "abcdef",
              "the real reader honours its byte limit")
        if os.name == "nt":
            deep = lp_root
            while len(deep) < 300:
                deep = os.path.join(deep, "d" * 40)
            os.makedirs(to_long_path(deep))
            marker = open(to_long_path(os.path.join(deep, "a.gdbtable")), "w")
            marker.close()
            found, bad, _ = Env().scan(to_long_path(deep), depth=1)
            check(len(found) == 1 and bad == []
                  and len(from_long_path(found[0].path)) > 300,
                  "the real reader lists a file under a folder longer than "
                  "300 characters through the prefix  <-- pinned defect")
        else:  # pragma: no cover - POSIX hosts only, coverage runs on Windows
            check(True, "the long-path listing is Windows-only and is "
                        "skipped on this host")
    finally:
        shutil.rmtree(to_long_path(lp_root) if os.name == "nt" else lp_root)

    # A real link, not a hand-set attribute bit: os.stat follows a junction
    # and reports its target, so the bit has to come from lstat.
    class LinkedEnv(FakeEnv):
        scanned = []
        isdir = Env.isdir

        def scan(self, root, depth=3, limit=5000):
            LinkedEnv.scanned.append(from_long_path(root))
            return Env.scan(self, root, depth, limit)

    lk_root = tempfile.mkdtemp()
    lk_proj = os.path.join(lk_root, "proj")
    lk_far = os.path.join(lk_root, "far")
    lk_links = [os.path.join(lk_proj, "Link.gdb"),
                os.path.join(lk_proj, "LinkSub")]
    try:
        os.makedirs(os.path.join(lk_proj, "Real.gdb"))
        os.makedirs(lk_far)
        for name in (os.path.join(lk_proj, "P.aprx"),
                     os.path.join(lk_proj, "Real.gdb", "a1.gdbtable"),
                     os.path.join(lk_far, "x-WS01.gdbtable"),
                     os.path.join(lk_far, "P-WS01.aprx")):
            open(name, "w").close()
        made = True
        for link in lk_links:
            if os.name == "nt":
                import subprocess
                made = made and subprocess.call(
                    ["cmd", "/c", "mklink", "/J", link, lk_far],
                    stdout=open(os.devnull, "w")) == 0
            else:  # pragma: no cover - POSIX hosts only
                os.symlink(lk_far, link)
        check(made, "the test built two real links")
        listed = dict((e.name, e) for e in Env().scan(lk_proj, depth=1)[0])
        check(listed["Link.gdb"].attrs & FILE_ATTRIBUTE_REPARSE_POINT
              and listed["Link.gdb"].isdir
              and not listed["Real.gdb"].attrs & FILE_ATTRIBUTE_REPARSE_POINT,
              "the real reader marks a junction or symlink as a reparse "
              "point and an ordinary folder not  <-- pinned defect")
        lk_env = LinkedEnv(envvars={"COMPUTERNAME": "WS01"},
                           reg={PRO_REG_KEY: {"RealVersion": "3.8.0"}})
        lk_aprx = os.path.join(lk_proj, "P.aprx")
        got15 = make_check(**probe_conflicts(
            lk_env, {"recent": [(lk_aprx, "x", "ONEDRIVE")]}))
        check(got15["status"] == "Pass"
              and not [r for r in LinkedEnv.scanned if r.startswith(lk_links[0])
                       or r.startswith(lk_links[1])],
              "DL-15 does not list or follow a real junction  "
              "<-- pinned defect")
        del LinkedEnv.scanned[:]
        probe_path_length(lk_env, {"recent": [(lk_aprx, "x", "LOCAL")]})
        if os.name == "nt":
            check(from_long_path(os.path.join(lk_proj, "Real.gdb"))
                  in LinkedEnv.scanned
                  and lk_links[0] not in LinkedEnv.scanned,
                  "PF-56 lists a real geodatabase but not a junction named "
                  ".gdb  <-- pinned defect")
        else:  # pragma: no cover - POSIX hosts only
            # The probe reads Windows paths: it turns every slash into a
            # backslash, which a POSIX folder walk cannot open.
            check(True, "the PF-56 link listing is Windows-only and is "
                        "skipped on this host")
    finally:
        for link in filter(os.path.lexists, lk_links):
            (os.rmdir if os.name == "nt" else os.unlink)(link)
        shutil.rmtree(lk_root)

    # the rarer branches of the same checks
    import socket
    real_gethostname = socket.gethostname

    def no_stack():
        raise OSError("no network stack")
    socket.gethostname = no_stack
    try:
        check(Env().hostname() == "",
              "a network stack that cannot name the host gives an empty name, "
              "which DL-15 then reports as Info")
    finally:
        socket.gethostname = real_gethostname
    partial = conflicts(ox_env(
        gdb=[ox_file("a1-WS01.gdbtable")]
        + [ox_file("a%d.gdbtable" % n) for n in range(GDB_LIST_LIMIT)],
        extra=[("Sub", 0, 1, 0, True)], tree={ox_proj + r"\Sub": []},
        unreadable=[ox_proj + r"\Sub"]))
    check(partial["status"] == "Warn" and "stopped at its limit"
          in partial["observed"] and "unreadable" in partial["observed"],
          "a warning from a scan that was also incomplete says so")
    busy = conflicts(ox_env(gdb=[ox_file("a%d.gdbtable" % n)
                                 for n in range(PROJECT_SCAN_LIMIT + 100)]))
    check(busy["status"] == "Pass",
          "a geodatabase with more files than the project budget does not "
          "make a clean project read as incomplete  <-- pinned defect")
    crowded = conflicts(ox_env(
        extra=[("S%d" % n, 0, 1, 0, True) for n in range(GDB_LIST_MAX + 1)]))
    check(crowded["status"] == "Info",
          "more subfolders than the run opens is Info, not Pass")
    linked_sub = conflicts(ox_env(
        extra=[("Link", 0, 1, FILE_ATTRIBUTE_REPARSE_POINT, True)],
        tree={ox_proj + r"\Link": [ox_file("Q-WS01.aprx")]}))
    check(linked_sub["status"] == "Pass",
          "a subfolder that is a junction is not followed")
    nopro = conflicts(ox_env(gdb=[ox_file("a1-WS01.gdbtable")],
                             reg={PRO_REG_KEY: {}}))
    check(nopro["status"] == "Warn" and "depends on the Pro version"
          in nopro["impact"],
          "with the Pro version unreadable the warning claims no support "
          "level")
    sub = ox_proj + r"\Sub"
    twice = ox_env(extra=[("Sub", 0, 1, 0, True)],
                   tree={sub: [ox_file("Q.aprx"), ox_file("Q-WS01.aprx"),
                               ("S.gdb", 0, 1, 0, True)]})
    both_facts = {"recent": [(ox_aprx, "x", "ONEDRIVE"),
                             (sub + r"\Q.aprx", "x", "ONEDRIVE"),
                             (sub + r"\R.aprx", "x", "ONEDRIVE")]}
    got_twice = conflicts(twice, both_facts)
    check(got_twice["status"] == "Warn"
          and got_twice["observed"].count("Q-WS01.aprx") == 1
          and "1 conflict copy(ies)" in got_twice["observed"],
          "a copy seen from two overlapping project folders is counted once, "
          "and two projects in one folder scan it once")
    pl_tree = {pl_home: [("P.aprx", 1, 1, 0, False)]
               + [("G%d.gdb" % n, 0, 1, 0, True)
                  for n in range(GDB_LIST_MAX + 1)]}
    pl_many = make_check(**probe_path_length(
        FakeEnv(tree=pl_tree), {"recent": [(pl_aprx, "x", "LOCAL"),
                                           (pl_home + r"\Q.aprx", "x",
                                            "LOCAL")]}))
    check(pl_many["status"] == "Info" and "limit" in pl_many["observed"],
          "more .gdb folders than the run opens is Info for PF-56 as well, "
          "and two projects in one folder list it once")

    # ------------------------------------------------------ end to end, sick
    print("-" * 70)
    print("a whole run against a stand-in workstation")
    env = fake_sick()
    opts = opts_with(sde_server="gisdb", portal="portal.example.org")
    document = run(env, opts)
    got = dict([(c["id"], c["status"]) for c in document["checks"]])
    expected_run = {
        "DL-00": "Pass", "DL-03": "Info", "DL-05": "Fail", "DL-06": "Fail",
        "DL-07": "Warn", "DL-08": "Warn", "DL-09": "Warn", "DL-10": "Fail",
        "DL-11": "Warn", "DL-12": "Warn", "PF-04": "Info", "PF-05": "Warn",
        "PF-06": "Warn", "PF-07": "Warn", "PF-08": "Warn", "PF-11": "Warn",
        "PF-12": "Fail", "PF-13": "Warn", "PF-15": "Warn", "PF-19": "Warn",
        "PF-26": "Warn", "PF-27": "Info",
        "DL-04": "Warn", "DL-13": "Warn", "PF-02": "Info", "PF-03": "Info",
        "PF-17": "Warn", "PF-22": "Info",
        "PF-30": "Warn", "PF-31": "Warn", "PF-32": "Warn", "PF-33": "Warn",
        "DL-15": "Warn", "DL-16": "Warn", "PF-56": "Pass",
        "PF-44": "Warn", "PF-53": "Warn", "PF-58": "Info",
        "PF-43": "Info",
    }
    for cid in sorted(expected_run):
        check(got.get(cid) == expected_run[cid],
              "the sick workstation reports %s %s  [got %s]"
              % (cid, expected_run[cid], got.get(cid)))
    check("a00000001-WS01.gdbtable"
          in by_id(document["checks"], "DL-15")["observed"]
          and "Pro 3.4" in by_id(document["checks"], "DL-16")["result"],
          "the sick run names the conflict copy and the Pro version")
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
    check("1000+ indexed item(s)" in by_id(document["checks"],
                                           "PF-43")["observed"]
          and "Settings > " in by_id(document["checks"], "PF-43")["fix"],
          "the sick workstation's project folder is indexed by Windows "
          "Search, shown as 1000+ with the exclusion path")
    check("0x8004131F" in by_id(document["checks"], "PF-08")["result"]
          and r"Indexed network location: \\<host>\gis" in by_id(
              document["checks"], "PF-08")["observed"]
          and r"\\files" not in by_id(document["checks"],
                                      "PF-08")["observed"],
          "the sick workstation's indexing task failure and indexed share "
          "reach the report, with the file server's name left out")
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
    check("D:\\ (recent projects) 100.00 GB free" in
          by_id(other_run["checks"], "PF-13")["observed"],
          "the volume holding the projects is measured as well as the system "
          "volume, because that is the one the caches and the scratch fill")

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
    check(by_id(misrun["checks"], "DL-16")["status"] == "Info"
          and by_id(misrun["checks"], "DL-16")["measured"] is False,
          "and DL-16 withholds its answer on that run, because the OneDrive "
          "account list it would read is the other user's")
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
    check(healthy_status["DL-15"] == "Skipped"
          and healthy_status["DL-16"] == "Pass"
          and healthy_status["PF-56"] == "Pass",
          "with no OneDrive project, conflict copies are skipped, OneDrive "
          "support passes, and its short paths pass")
    check(healthy_status["PF-43"] == "Pass",
          "and its disabled Windows Search service is a Pass")
    check(healthy["counts"]["Fail"] == 0, "nothing failed")
    check(healthy["counts"]["Warn"] == 0, "and nothing warned")
    check(healthy["fixable"] == [], "so no fix is offered")
    pass_ids = [c["id"] for c in healthy["checks"] if c["status"] == "Pass"]
    check(all([c["fix"] in ("", NO_ACTION) and c["autofixable"] is False
               for c in healthy["checks"] if c["status"] == "Pass"]),
          "no Pass record carries fix advice or an apply offer, only an empty "
          "fix or \"No action needed.\"  <-- pinned defect")
    check(not [c for c in healthy["checks"]
               if c["status"] == "Pass" and "--apply" in c["fix"]],
          "and none of them mentions --apply  <-- pinned defect")
    check(all([cid in pass_ids and by_id(healthy["checks"], cid)["fix"]
               == NO_ACTION for cid in ("PF-06", "PF-11", "PF-30", "PF-31")]),
          "PF-06, PF-11, PF-30 and PF-31 are the Pass records that used to "
          "carry advice, and they say so plainly")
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
    check(bare_status["DL-15"] == "Skipped" and bare_status["DL-16"] == "Info"
          and bare_status["PF-56"] == "Info",
          "with no project list the OneDrive and path-length checks "
          "answer Skipped or Info, never a verdict")
    check(bare_status["PF-43"] == "Skipped",
          "a Windows Search service that is not there is Skipped, not a Pass")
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

        # P11: a tree deeper than 260 characters, for real. Windows only,
        # because the limit and the prefix exist only there.
        if os.name == "nt":
            long_root = tempfile.mkdtemp(prefix="prostall-long-")
            try:
                leaf = long_root
                for _ in range(5):
                    leaf = os.path.join(leaf, "d" * 60)
                os.makedirs(to_long_path(leaf))
                deep_file = os.path.join(leaf, "deep.txt")
                handle = io.open(to_long_path(deep_file), "w")
                handle.write(u"deep")
                handle.close()
                deep, deep_bad, _ = live.scan(long_root, depth=10)
                check(len(deep_file) > 300,
                      "the test tree is longer than 300 characters")
                check(len(deep) == 6 and deep_bad == [],
                      "a walk reaches every entry of a tree past 260 "
                      "characters and none is unreadable  <-- pinned defect")
                check([e.path for e in deep if e.name == "deep.txt"]
                      == [deep_file]
                      and not [e for e in deep if e.path.startswith("\\\\?\\")],
                      "and the paths it hands back carry no prefix  "
                      "<-- pinned defect")
                check(live.read_text(deep_file) == "deep",
                      "a file past 260 characters is read through the "
                      "prefix  <-- pinned defect")
                check(live.scan(to_long_path(long_root), depth=10)[0][0].path
                      .startswith("\\\\?\\"),
                      "a root that already carries the prefix keeps it in "
                      "the paths, because only an added prefix is stripped")
                check(live.scan(long_root, depth=2)[0][-1].isdir
                      and len(live.scan(long_root, depth=2)[0]) == 2,
                      "the depth bound counts from the real root, not from "
                      "the prefix")
            finally:
                shutil.rmtree(to_long_path(long_root), ignore_errors=True)
        else:
            check(True, "the long-path walk is Windows only, so it is skipped "
                        "on this system")

        live.rename(sub, sub + "-aside")
        check(live.isdir(sub + "-aside") and not live.isdir(sub),
              "renaming a folder aside moves it and leaves nothing behind, "
              "which is what the cache fix does instead of deleting")

        usage = live.disk(root)
        check(usage and usage[0] > 0 and usage[1] >= 0,
              "a real volume reports a real size and a real free space")
        check(live.disk(os.path.join(root, "nope", "nope")) is None,
              "and a volume that is not there reports nothing")
        check((live.disk(root, 5.0) or (0,))[0] == usage[0]
              and live.disk(os.path.join(root, "nope", "nope"), 5.0) is None,
              "and the same read with a timeout answers the same")
        import time as _time
        real_usage = shutil.disk_usage
        shutil.disk_usage = lambda path: _time.sleep(2)
        try:
            started = _time.time()
            hung = live.disk(root, 0.05)
            quick = _time.time() - started < 1.5
        finally:
            shutil.disk_usage = real_usage
        check(hung is None and quick,
              "a volume that never answers is given up on at the timeout and "
              "reads as nothing, so a dead share cannot hang the run  "
              "<-- pinned defect")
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
    guid, plan_name = live.power_plan()
    check((guid is None) == (plan_name is None),
          "and the power plan answers both parts or neither")

    # The same reads with the platform switched off, so both hosts walk the
    # branch the other one takes.
    offline = Env()
    offline.windows = False
    check(offline.elevated() is False and offline.reg(PRO_REG_KEY, "x") is None
          and offline.reg_subkeys(PRO_REG_KEY) == []
          and offline.processes("ArcGISPro.exe") is None
          and offline.network_drives() == []
          and offline.memory() == (None, None)
          and offline.power_plan() == (None, None),
          "off Windows every Windows read answers absence, never a guess")
    check(offline.defender_preferences()[0] is None
          and offline.nic_power()[1] and offline.smb_client()[1]
          and offline.offline_files()[1]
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
    for name in ("defender_preferences", "nic_power", "smb_client",
                 "offline_files", "index_task_state"):
        data, reason = getattr(live, name)()
        check((data is None) != (reason is None),
              "the %s read on this machine answers data or a reason" % name)
    for name in ("physical_disks", "bitlocker"):
        data, reason = getattr(live, name)(
            [(os.environ.get("SystemDrive") or "C:").upper()])
        check((data is None) != (reason is None),
              "the %s read on this machine answers data or a reason" % name)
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
        plan_read = winenv.power_plan()
        subprocess.check_output = tasklist_says(b"nothing useful\r\n")
        plan_unparsed = winenv.power_plan()
        subprocess.check_output = tasklist_fails
        plan_failed = winenv.power_plan()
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
          "the active power scheme is read from powercfg")
    check(plan_unparsed == (None, None) and plan_failed == (None, None),
          "and a powercfg answer that is not a scheme, or that failed, is "
          "unread")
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

    # the service control manager, answered by a stand-in
    def advapi_fake(state, fail=None):
        closed = []

        def open_manager(machine, database, access):
            return None if fail == "manager" else 111

        def open_service(manager, name, access):
            return None if fail == "service" or name != "WSearch" else 222

        def query(handle, pointer):
            if fail == "query":
                return 0
            pointer.contents.dwCurrentState = state
            return 1

        def close(handle):
            closed.append(handle)
            return 1

        return closed, types.SimpleNamespace(
            OpenSCManagerW=open_manager, OpenServiceW=open_service,
            QueryServiceStatus=query, CloseServiceHandle=close)

    closed, fake_scm = advapi_fake(4)
    check(with_windll(types.SimpleNamespace(advapi32=fake_scm),
                      lambda: winenv.service_state("WSearch")) == 4
          and closed == [222, 111],
          "the service state is the number the control manager gives, and "
          "both handles are closed, the service first")
    closed, fake_scm = advapi_fake(1)
    check(with_windll(types.SimpleNamespace(advapi32=fake_scm),
                      lambda: winenv.service_state("NoSuchService")) is None
          and closed == [111],
          "a service that is not installed is None, and the manager handle "
          "is still closed")
    closed, fake_scm = advapi_fake(1, fail="manager")
    check(with_windll(types.SimpleNamespace(advapi32=fake_scm),
                      lambda: winenv.service_state("WSearch")) is None
          and closed == [],
          "a control manager that will not open is None")
    closed, fake_scm = advapi_fake(1, fail="query")
    check(with_windll(types.SimpleNamespace(advapi32=fake_scm),
                      lambda: winenv.service_state("WSearch")) is None
          and closed == [222, 111],
          "a status query that fails is None, with both handles closed")
    check(with_windll(types.SimpleNamespace(),
                      lambda: winenv.service_state("WSearch")) is None,
          "and a Windows without the service API is None, not a traceback")
    check(offline.service_state("WSearch") is None
          and offline.search_index_counts([r"C:\GIS"])[0] is None
          and offline.index_task_state()[0] is None,
          "off Windows the service, the index and the task all answer "
          "unknown")
    state = live.service_state("ProstallNoSuchService")
    check(state is None, "a service that does not exist is unknown here too")
    state = live.service_state("WSearch")
    check(state is None or isinstance(state, int),
          "and the real Windows Search answers a number or unknown")

    class Scripted(Env):
        windows = True

        def __init__(self, answer):
            self.answer = answer
            self.scripts = []

        def _powershell_json(self, script):
            self.scripts.append(script)
            return self.answer

    roots_two = [r"C:\GIS", r"D:\Maps"]
    check(Scripted(([3, 0], None)).search_index_counts(roots_two)
          == ({r"C:\GIS": 3, r"D:\Maps": 0}, None),
          "the counts come back keyed by the folder they were asked about")
    check(Scripted((None, "blocked")).search_index_counts(roots_two)
          == (None, "blocked"),
          "a query PowerShell refused is its reason, not an empty count")
    for odd_answer in ([3], {"a": 1}, ["x", "y"], 5):
        check(Scripted((odd_answer, None)).search_index_counts(roots_two)[0]
              is None,
              "an answer of %r that is not one count per folder is refused"
              % (odd_answer,))
    task_script = Scripted(({"tasks": [], "working_set": []}, None))
    check(task_script.index_task_state()[0] == {"tasks": [], "working_set": []}
          and "ArcGIS*Indexing*" in task_script.scripts[0]
          and "Author" not in task_script.scripts[0]
          and "$_.Name" not in task_script.scripts[0]
          and "TaskPath" not in task_script.scripts[0]
          and "tasklist" not in task_script.scripts[0].lower(),
          "the task read matches the name by wildcard with no path, and "
          "never reads the task's name or author, which carry the account  "
          "<-- pinned defect")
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
          and "4 entries" in _join(local_record["observed"]),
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
    check(plan is not None
          and in_order(plan, "$LASTEXITCODE", "Write-Warning", "return",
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
    check(gp()["fix"] == NO_ACTION and gp()["autofixable"] is False,
          "with no fix advice, where it used to tell a healthy machine to "
          "remove a Python variable  <-- pinned defect")
    check(gp(python_vars=[("user", "PYTHONPATH", r"C:\Python27")])["status"]
          == "Warn", "a PYTHONPATH set for every program warns")
    check("scripts in the HTML report"
          in gp(python_vars=[("user", "PYTHONPATH", r"C:\Python27")])["fix"],
          "and its fix is still the cleanup steps")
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
    check(odbc()["fix"] == NO_ACTION,
          "and a pass has no fix advice, where it used to say to turn ODBC "
          "tracing off while tracing was off  <-- pinned defect")
    old_only = odbc(drivers=["SQL Server Native Client 11.0",
                             "ODBC Driver 18 for SQL Server"])
    check("tracing" not in old_only["fix"].lower()
          and "remove an older" in old_only["fix"],
          "an older driver alone is not told to turn tracing off  "
          "<-- pinned defect")
    traced = odbc(traces=[("user", "k")])
    check("tracing off" in traced["fix"]
          and "older" not in traced["fix"]
          and "install" not in traced["fix"],
          "tracing on alone says to turn it off and nothing about drivers")
    both = odbc(traces=[("user", "k")],
                drivers=["SQL Server Native Client 11.0",
                         "ODBC Driver 18 for SQL Server"])
    check("tracing off" in both["fix"] and "remove an older" in both["fix"],
          "tracing and an older driver together get both steps")
    no_driver = odbc(drivers=["SQL Server"], sql_server_named=True)
    check("install ODBC Driver 18" in no_driver["fix"]
          and "tracing" not in no_driver["fix"].lower(),
          "a named SQL Server with no supported driver is told to install "
          "one, not to turn tracing off  <-- pinned defect")
    info_driver = odbc(drivers=["SQL Server"])
    check(info_driver["status"] == "Info"
          and "If the geodatabase is SQL Server" in info_driver["fix"]
          and "tracing" not in info_driver["fix"].lower(),
          "and with no host named the Info advice is conditional on SQL "
          "Server  <-- pinned defect")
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

    # ------------------------------------------------ where Pro's files live
    print("-" * 70)
    print("where Pro's files live: disk type, temporary folders, BitLocker, "
          "cache location")
    st_home = r"C:\Users\editor"
    st_temp = st_home + r"\AppData\Local\Temp"
    st_user_env, st_machine_env = [key for _scope, key in ENVIRONMENT_KEYS]
    st_cache_key = r"HKCU\Software\ESRI\ArcGISPro\Settings"

    # PF-44: the disk type under each folder
    st_ssd, st_hdd = (4, 17), (3, 11)
    st_pair = [("C:", ["system drive"]), ("D:", ["cache"])]

    def st_media(volumes, disks, network=()):
        return make_check(**decide_media(volumes, disks, None, list(network)))

    check(st_media(st_pair, {"C:": [st_ssd], "D:": [(5, 17)]})["status"]
          == "Pass",
          "every drive on an SSD or storage-class memory passes")
    st_on_hdd = st_media(st_pair, {"C:": [st_ssd], "D:": [st_hdd]})
    check(st_on_hdd["status"] == "Warn"
          and "D: (cache) is on a hard disk" in st_on_hdd["result"],
          "a cache on a hard disk warns and names its role")
    check(st_media([("C:", ["TEMP"])], {"C:": [st_hdd]})["status"] == "Warn"
          and st_media([("C:", ["ARCTMPDIR"])],
                       {"C:": [st_hdd]})["status"] == "Warn",
          "a hard disk under TEMP or ARCTMPDIR alone warns")
    check(st_media([("C:", ["project"])], {"C:": [st_hdd]})["status"] == "Warn",
          "and so does one under a project being edited")
    st_listed = st_media([("C:", ["system drive", "Pro install folder"])],
                         {"C:": [st_hdd]})
    check(st_listed["status"] == "Info" and "hard disk" in st_listed["result"],
          "a hard disk under the system drive or the install folder alone is "
          "listed and not graded")
    st_usb = st_media([("E:", ["project"])], {"E:": [(4, 7)]})
    check(st_usb["status"] == "Warn" and "USB" in st_usb["result"],
          "a USB bus warns even when the media type says SSD, because a USB "
          "SSD still reports a USB bus  <-- pinned defect")
    check(st_media([("E:", ["system drive"])], {"E:": [(4, 7)]})["status"]
          == "Warn", "and it warns under any role, not only the graded ones")
    st_virtual = st_media(st_pair, {"C:": [st_ssd], "D:": [(0, 17)]})
    check(st_virtual["status"] == "Info" and st_virtual["measured"] is True
          and "unspecified" in st_virtual["result"],
          "media type 0, which a virtual machine reports, is Info and not a "
          "verdict")
    check(st_media(st_pair, {"C:": [st_ssd], "D:": [st_ssd, st_hdd]})["status"]
          == "Warn",
          "a volume over several disks takes its worst one, so one hard disk "
          "warns")
    st_missing = st_media(st_pair, {"C:": [st_ssd]})
    check(st_missing["status"] == "Info" and "D:" in st_missing["result"]
          and st_missing["measured"] is True,
          "a drive letter no disk was matched to is Info and never Pass  "
          "<-- pinned defect")
    check(st_media(st_pair, {"C:": [st_ssd], "D:": []})["status"] == "Info"
          and st_media(st_pair, {})["measured"] is False,
          "an empty disk list is the same, and when no drive matched anything "
          "nothing was measured")
    check(st_media([("C:", ["cache"]), ("D:", ["project"])],
                   {"C:": [st_hdd]})["status"] == "Warn",
          "a warning stands even when another drive matched no disk")
    st_blocked = make_check(**decide_media(st_pair, None,
                                           "PowerShell is blocked", []))
    check(st_blocked["status"] == "Info" and st_blocked["measured"] is False
          and "PowerShell is blocked" in st_blocked["observed"],
          "a disk read that failed is Info, not measured, and says why")
    check(st_media([], {}, [("cache", r"\\fs01\c")])["measured"] is False,
          "with no local drive there is nothing to measure")
    st_net = st_media(st_pair, {"C:": [st_ssd], "D:": [st_ssd]},
                      [("cache", r"\\fs01\cache")])
    check(st_net["status"] == "Pass" and "on the network" in st_net["observed"],
          "a folder on a share is listed as having no local disk, and does "
          "not stop the local drives from passing")
    check(normalize_physical_disks({"c:": {"media": 4, "bus": 17},
                                    "D:": [{"media": 3, "bus": 11}]})
          == {"C:": [(4, 17)], "D:": [(3, 11)]},
          "the disk read accepts one disk bare or several listed, whatever "
          "the case of the letter")
    check(normalize_physical_disks({"C:": [{"media": "SSD", "bus": 17},
                                           {"media": True, "bus": 17},
                                           {"media": 4}, "junk"]})
          == {"C:": []} and normalize_physical_disks([1]) is None,
          "an entry that is not two whole numbers is dropped, because the "
          "enum names Get-PhysicalDisk prints are not numbers  "
          "<-- pinned defect")

    st_roles_env = FakeEnv(
        envvars={"SystemDrive": "C:", "USERPROFILE": st_home,
                 "TEMP": st_temp, "LOCALAPPDATA": st_home + r"\AppData\Local"},
        reg={PRO_REG_KEY: {"InstallDir": "C:\\Program Files\\ArcGIS\\Pro\\",
                           "PythonCondaRoot": r"D:\Conda"},
             st_cache_key: {"Cache Path": r"E:\Cache"},
             st_user_env: {"ARCTMPDIR": r"Z:\Scratch", "TMP": r"F:\Temp",
                           "TEMP": r"F:\Temp"}},
        netdrives=["Z:"],
        ps={"physical_disks": (dict([(d, [st_ssd]) for d in
                                     ("C:", "E:", "F:", "D:", "G:")]), None),
            "bitlocker": (dict([(d, (2, None)) for d in
                                ("C:", "E:", "F:", "D:", "G:")]), None)})
    st_roles_facts = {"recent": [(r"G:\Work\a.aprx", "t", "LOCAL"),
                                 (r"Z:\Net\b.aprx", "t", "NETWORK"),
                                 (r"\\fs01\p\c.aprx", "t", "NETWORK")]}
    st_volumes, st_remote = storage_roles(st_roles_env, st_roles_facts)
    check([v[0] for v in st_volumes] == ["C:", "E:", "F:", "D:", "G:"]
          and st_volumes[0][1] == ["system drive", "Pro install folder"]
          and st_volumes[2][1] == ["TEMP"],
          "the drives are the system drive, the install folder, the cache, "
          "TEMP, the conda root and each local project, once each, with "
          "their roles")
    check(st_remote == [("ARCTMPDIR", r"Z:\Scratch")],
          "a scratch folder on a mapped drive is a share, and a project on "
          "one is not a local project")
    st_media_record = make_check(**probe_media(st_roles_env, st_roles_facts))
    check(st_roles_env.asked == [("physical_disks",
                                  ["C:", "E:", "F:", "D:", "G:"])]
          and st_media_record["status"] == "Pass",
          "only local letters are asked about: the mapped Z: never reaches "
          "the disk read")
    check(storage_roles(st_roles_env, st_roles_facts)
          is st_roles_facts["storage_volumes"],
          "the drive set is worked out once and kept in facts for PF-58")
    check(make_check(**probe_media(FakeEnv(envvars={"SystemDrive": "C:"}),
                                   {}))["measured"] is False,
          "a stand-in with no disk read answers not measured, never a verdict")

    # the disk and BitLocker reads: letters travel in the environment
    st_seen = []

    class SpyEnv(Env):
        windows = True
        answer = ({"C:": [{"media": 4, "bus": 17}], "D:": {"media": 3,
                                                           "bus": 11}}, None)
        admin = False

        def elevated(self):
            return self.admin

        def _powershell_json(self, script):
            st_seen.append((os.environ.get("PROSTALL_DRIVES"), script))
            return self.answer

    st_spy = SpyEnv()
    os.environ["PROSTALL_DRIVES"] = "kept"
    try:
        st_disks = st_spy.physical_disks(["C:", "d:", "Q;calc", "D:", "Q:"])
        check(st_seen[-1][0] == "C:,D:,Q:" and "Q:" not in st_seen[-1][1]
              and st_disks == ({"C:": [(4, 17)], "D:": [(3, 11)]}, None),
              "the drive letters go to PowerShell in an environment variable "
              "and not in the script text, and only a letter and a colon "
              "gets through  <-- pinned defect")
        check(os.environ.get("PROSTALL_DRIVES") == "kept",
              "and the variable that was there before is put back")
    finally:
        os.environ.pop("PROSTALL_DRIVES", None)
    st_spy.physical_disks(["C:"])
    check("PROSTALL_DRIVES" not in os.environ,
          "when there was none before, none is left behind")
    st_spy.answer = (None, "boom")
    check(st_spy.physical_disks(["C:"]) == (None, "boom")
          and st_spy.bitlocker(["C:"]) == (None, "boom"),
          "a failed read passes its reason on")
    st_spy.answer = ([1, 2], None)
    check(st_spy.physical_disks(["C:"])[0] is None
          and st_spy.bitlocker(["C:"])[0] is None,
          "and an answer that is not a map of drives is a reason, not data")
    st_spy.answer = ({"C:": {"shell": 1, "method": 6},
                      "D:": {"shell": "", "method": None}}, None)
    st_spy.bitlocker(["C:"])
    st_plain_script = st_seen[-1][1]
    st_spy.admin = True
    st_rows = st_spy.bitlocker(["C:"])
    check(st_rows == ({"C:": (1, 6), "D:": (None, None)}, None),
          "the BitLocker read keeps whole numbers and turns an empty value "
          "into unknown")
    check("MicrosoftVolumeEncryption" not in st_plain_script
          and "MicrosoftVolumeEncryption" in st_seen[-1][1]
          and "Get-BitLockerVolume" not in st_seen[-1][1],
          "the encryption method is asked for only when elevated, and not "
          "through Get-BitLockerVolume, which Home and some servers lack")
    st_off = Env()
    st_off.windows = False
    check(st_off.physical_disks(["C:"])[1] and st_off.bitlocker(["C:"])[1],
          "off Windows both reads answer a reason")
    check(normalize_bitlocker({"c:": {"shell": True, "method": "6"}})
          == {"C:": (None, None)} and normalize_bitlocker(None) is None,
          "a value that is not a whole number is unknown, and a bool is not "
          "a number")

    # PF-58: BitLocker, never a Warn
    st_bl_vols = [("C:", ["system drive"]), ("D:", ["cache"])]
    st_bl = lambda rows, vols=st_bl_vols: make_check(
        **decide_bitlocker(vols, rows, None))
    check(st_bl({"C:": (1, None), "D:": (2, None)})["status"] == "Info",
          "protection on is Info")
    check(st_bl({"C:": (2, None), "D:": (2, None)})["status"] == "Pass",
          "protection off on every drive passes")
    check(st_bl({"C:": (3, None), "D:": (5, None)})["status"] == "Info",
          "values 3 and 5 also read as protection on")
    st_unknown = st_bl({"C:": (9, None), "D:": (9, None)})
    check(st_unknown["status"] == "Info" and st_unknown["measured"] is False,
          "a value nobody can read is Info and not measured")
    check(st_bl({"C:": (2, None), "D:": (None, None)})["status"] == "Info"
          and st_bl({"C:": (2, None)})["measured"] is False,
          "an off drive beside an unknown one is not a Pass, and a drive the "
          "read left out is unknown  <-- pinned defect")
    check(st_bl({"C:": (1, None), "D:": (9, None)})["measured"] is True,
          "a drive on beside an unknown one is still a fact")
    check("XTS-AES 128" in st_bl({"C:": (1, 6), "D:": (2, None)})["observed"],
          "an elevated read shows the method")
    st_hw = st_bl({"C:": (1, 5), "D:": (2, None)})
    check("hardware encryption" in st_hw["observed"]
          and "no speed" in st_hw["result"],
          "method 5 is hardware encryption and costs no speed")
    check("unknown method" in st_bl({"C:": (1, 99), "D:": (2, None)})["observed"],
          "a method outside 0 to 7 is called unknown and does not raise")
    check("administrator" in st_bl({"C:": (1, None), "D:": (2, None)})["observed"],
          "without elevation the method is said to need it")
    st_down = make_check(**decide_bitlocker(st_bl_vols, None, "COM is blocked"))
    check(st_down["status"] == "Info" and st_down["measured"] is False
          and "COM is blocked" in st_down["observed"],
          "a read that failed is Info and not measured")
    check(make_check(**decide_bitlocker([], {}, None))["measured"] is False,
          "no local drive means nothing was read")
    st_words = " ".join([" ".join(["%s" % v for v in rec.values()]).lower()
                         for rec in [
                             decide_bitlocker(st_bl_vols, rows, why)
                             for rows, why in (
                                 ({"C:": (1, 6), "D:": (2, None)}, None),
                                 ({"C:": (1, 5), "D:": (2, None)}, None),
                                 ({"C:": (2, None), "D:": (2, None)}, None),
                                 ({"C:": (9, None), "D:": (None, None)}, None),
                                 (None, "COM is blocked"))]])
    check(not [w for w in ("turn off", "decrypt", "disable", "switch off")
               if w in st_words],
          "no BitLocker text suggests undoing the encryption")
    check(st_bl({"C:": (1, 6), "D:": (1, 7)})["status"] != "Warn"
          and "Warn" not in [decide_bitlocker(st_bl_vols, rows, None)["status"]
                             for rows in ({"C:": (9, None)}, {"C:": (1, 0)})],
          "BitLocker is never a Warn")
    st_bl_probe = make_check(**probe_bitlocker(st_roles_env, st_roles_facts))
    check(st_bl_probe["status"] == "Pass"
          and st_roles_env.asked[-1] == ("bitlocker",
                                         ["C:", "E:", "F:", "D:", "G:"]),
          "the BitLocker probe asks about the same local drives as PF-44")

    # PF-53: TEMP, TMP and ARCTMPDIR
    def st_temp_env(user=None, machine=None, envvars=None, dirs=(), net=()):
        base = {"USERPROFILE": st_home}
        base.update(envvars or {})
        return FakeEnv(envvars=base,
                       reg={st_user_env: dict(user or {}),
                            st_machine_env: dict(machine or {})},
                       tree=dict([(d, []) for d in dirs]), netdrives=net)

    def st_temp_rec(**kw):
        return make_check(**probe_temp(st_temp_env(**kw), {}))

    st_plain = {"TEMP": r"%USERPROFILE%\AppData\Local\Temp",
                "TMP": r"%USERPROFILE%\AppData\Local\Temp"}
    check(st_temp_rec(user=st_plain, dirs=[st_temp])["status"] == "Pass",
          "TEMP and TMP at the profile default, expanded from %USERPROFILE%, "
          "pass")
    st_unc = st_temp_rec(user=dict(st_plain, ARCTMPDIR=r"\\fs01\scratch"),
                         dirs=[st_temp])
    check(st_unc["status"] == "Warn" and "network" in st_unc["result"],
          "ARCTMPDIR on a share warns")
    check(st_temp_rec(user=dict(st_plain, ARCTMPDIR=r"Z:\Scratch"),
                      dirs=[st_temp], net=["Z:"])["status"] == "Warn",
          "and so does one on a mapped drive")
    st_gone = st_temp_rec(user=dict(st_plain, ARCTMPDIR=r"D:\Scratch"),
                          dirs=[st_temp])
    check(st_gone["status"] == "Warn" and "does not exist" in st_gone["result"],
          "ARCTMPDIR on a folder that does not exist warns")
    st_here = st_temp_rec(user=dict(st_plain, ARCTMPDIR=r"D:\Scratch"),
                          dirs=[st_temp, r"D:\Scratch"])
    check(st_here["status"] == "Pass"
          and "D:\\Scratch, from ARCTMPDIR" in st_here["observed"],
          "an existing local ARCTMPDIR passes, and wins over TMP and TEMP")
    st_moved = st_temp_rec(user={"TEMP": r"D:\Temp", "TMP": r"D:\Temp"},
                           dirs=[r"D:\Temp"])
    check(st_moved["status"] == "Info" and "moved" in st_moved["result"]
          and "Esri" not in st_moved["result"],
          "TEMP moved to another local drive is Info, and does not say Esri "
          "forbids it")
    st_cloud = st_temp_rec(
        user={"TEMP": st_home + r"\OneDrive\Temp",
              "TMP": st_home + r"\OneDrive\Temp"},
        envvars={"OneDrive": st_home + r"\OneDrive"},
        dirs=[st_home + r"\OneDrive\Temp"])
    check(st_cloud["status"] == "Warn" and "OneDrive" in st_cloud["result"],
          "TEMP inside OneDrive warns")
    for st_bad, st_why in (("", "is empty"), ("scratch", "not a full path"),
                           (r"%NOPE%\x", "cannot expand")):
        st_bad_rec = st_temp_rec(user=dict(st_plain, ARCTMPDIR=st_bad),
                                 dirs=[st_temp])
        check(st_bad_rec["status"] == "Warn" and st_why in st_bad_rec["result"],
              "an ARCTMPDIR that %s warns" % st_why)
    st_only = st_temp_rec(user=st_plain, envvars={"ARCTMPDIR": r"D:\Scratch"},
                          dirs=[st_temp, r"D:\Scratch"])
    check(st_only["status"] == "Info" and "this process only" in st_only["result"],
          "an ARCTMPDIR set only in this process is Info, because Pro started "
          "from the Start menu does not see it")
    st_short = r"C:\Users\LONGNA~1\AppData\Local\Temp"
    check(st_temp_rec(user={"TEMP": st_short, "TMP": st_short},
                      envvars={"USERPROFILE": r"C:\Users\longname"},
                      dirs=[st_short])["status"] == "Pass",
          "an 8.3 short name for the profile Temp folder is local and is not "
          "called a move  <-- pinned defect")
    check(same_folder(r"C:\Users\LONGNA~1\x",
                      "c:\\users\\longname\\x\\")
          and not same_folder(r"C:\Users\LONGNA~1\x", r"C:\Users\other\x")
          and not same_folder(r"C:\a", r"C:\a\b"),
          "two folders are the same by case, trailing slash and 8.3 alias, "
          "and by nothing looser")
    st_differ = st_temp_rec(user={"TEMP": st_temp, "TMP": r"D:\Temp"},
                            dirs=[st_temp, r"D:\Temp"])
    check(st_differ["status"] == "Info" and "TMP and TEMP" in st_differ["result"],
          "TMP and TEMP naming different folders is Info")
    st_lost = st_temp_rec(user=st_plain, dirs=[])
    check(st_lost["status"] == "Info" and "does not exist" in st_lost["result"],
          "a TEMP folder that is missing is Info, not a warning: the drive "
          "may be a mapped letter this session cannot see")
    st_unset = st_temp_rec()
    check(st_unset["status"] == "Info" and st_unset["measured"] is True
          and make_check(**decide_temp(
              [(n, None, None, None, None, None) for n in TEMP_VARIABLES],
              None, readable=False))["measured"] is False,
          "TEMP unset everywhere is Info, and not measured when the registry "
          "cannot be read")
    st_machine = {"TEMP": r"%SystemRoot%\TEMP", "TMP": r"%SystemRoot%\TEMP"}
    st_sys_env = {"SystemRoot": r"C:\Windows"}
    st_override = st_temp_rec(user=st_plain, machine=st_machine,
                              envvars=st_sys_env, dirs=[st_temp])
    check(st_override["status"] == "Pass"
          and "user setting" in st_override["observed"],
          "a user value replaces the system value of the same name  "
          "<-- pinned defect")
    check("system setting" in st_temp_rec(
        machine=st_machine, envvars=st_sys_env,
        dirs=[r"C:\Windows\TEMP"])["observed"],
          "and the system value is read when the user sets none")
    st_dir_calls = []

    class DirSpy(FakeEnv):
        def isdir(self, path):
            st_dir_calls.append(path)
            return FakeEnv.isdir(self, path)

    st_spy_env = DirSpy(
        envvars={"USERPROFILE": st_home},
        reg={st_user_env: dict(st_plain, ARCTMPDIR=r"\\fs01\scratch")})
    probe_temp(st_spy_env, {})
    check(r"\\fs01\scratch" not in st_dir_calls,
          "a folder on a share is never tested for existence, because that "
          "test can hang on a disconnected share")

    # PF-06: the class of the cache location
    def st_cache_env(path, present=True, reg=None, envvars=None, net=()):
        values = dict(reg or {})
        if path:
            values["Cache Path"] = path
        base = {"LOCALAPPDATA": st_home + r"\AppData\Local"}
        base.update(envvars or {})
        return FakeEnv(
            envvars=base, reg={st_cache_key: values}, netdrives=net,
            tree={path: [("g1.cache", 2048, 2, 0, False)]}
            if (path and present) else {})

    def st_cache_rec(env, facts=None):
        facts = {} if facts is None else facts
        return make_check(**probe_caches(env, facts)), facts

    st_local, st_local_facts = st_cache_rec(st_cache_env(r"D:\ArcGISProCache"))
    check(st_local["status"] == "Pass"
          and st_local_facts["cache_path_class"] == "LOCAL",
          "a cache on a local drive keeps its verdict and is classed LOCAL")
    st_share_env = st_cache_env(r"\\fs01\cache")
    st_share, st_share_facts = st_cache_rec(st_share_env)
    check(st_share["status"] == "Warn" and st_share["autofixable"] is False
          and "network" in st_share["result"],
          "a cache on a share warns and is not offered to the rename fix")
    check(fix_cache_aside(st_share_env, [], st_share_facts) is None
          and st_share_env.written == [],
          "the fix itself refuses it, so nothing is renamed across the "
          "network  <-- pinned defect")
    st_cloud_cache, _f = st_cache_rec(st_cache_env(
        st_home + r"\OneDrive\ESRI\Cache",
        envvars={"OneDrive": st_home + r"\OneDrive"}))
    check(st_cloud_cache["status"] == "Warn"
          and "not an Esri statement" in st_cloud_cache["result"],
          "a cache inside OneDrive warns, and says that reading is "
          "prostall's own")
    check(st_cache_rec(st_cache_env(r"Z:\Cache", net=["Z:"]))[0]["status"]
          == "Warn", "a cache on a mapped drive warns")
    st_absent, _f = st_cache_rec(st_cache_env(r"D:\Gone", present=False))
    check(st_absent["status"] == "Info" and "falls back" in st_absent["result"],
          "a configured cache folder that is missing is Info, and says Pro "
          "falls back to the default")
    check("falls back" not in st_cache_rec(
        st_cache_env(None, present=False))[0]["result"],
          "while a default cache that is simply not there yet says no such "
          "thing")
    st_expand_env = FakeEnv(
        envvars={"LOCALAPPDATA": st_home + r"\AppData\Local"},
        reg={st_cache_key: {"Cache Path": r"%LOCALAPPDATA%\X"}},
        tree={st_home + r"\AppData\Local\X": [("g1.cache", 2048, 2, 0, False)]})
    st_expanded, st_expand_facts = st_cache_rec(st_expand_env)
    check(st_expanded["status"] == "Pass"
          and st_expand_facts["cache_path"] == st_home + r"\AppData\Local\X",
          "a cache path typed with %LOCALAPPDATA% is expanded, not reported "
          "as a folder that is missing  <-- pinned defect")
    st_other, st_other_facts = st_cache_rec(st_cache_env(
        None, present=False, reg={"LocalCachePath": r"D:\ArcGISProCache"}))
    check(st_other_facts["cache_path"].endswith(r"ESRI\Local Caches")
          and st_other["status"] == "Info",
          "LocalCachePath on its own is ignored, because no Esri page "
          "documents it  <-- pinned defect")
    st_big = make_check(**decide_caches(
        r"D:\c", True, CACHE_BIG_BYTES + 1, 10, "s", 2.0, 0))
    check(st_big["status"] == "Warn" and "is large" in st_big["result"]
          and "mostly old" not in st_big["result"] and st_big["autofixable"],
          "a large fresh cache on a local drive warns and keeps the rename "
          "fix")
    st_only_arc = st_temp_rec(user={"ARCTMPDIR": r"D:\Scratch"},
                              dirs=[r"D:\Scratch"])
    check(st_only_arc["status"] == "Info"
          and "TEMP is not set" in st_only_arc["result"],
          "TEMP and TMP unset beside a good ARCTMPDIR is Info: Windows falls "
          "back to the profile Temp folder")
    st_stale_net = make_check(**decide_caches(
        r"\\fs01\cache", True, 4096 * 14, 14, "s", 14, 14,
        location="NETWORK", configured=True))
    check(st_stale_net["status"] == "Warn" and not st_stale_net["autofixable"]
          and "never deletes" not in st_stale_net["fix"]
          and "Project > Options > Display" in st_stale_net["fix"],
          "a stale cache on a share is told to move to a local folder, and "
          "not to run the rename")
    check(apply_gate([make_check("PF-06", "c", "t", "Warn", "measured",
                                 fix="f")], "PF-06", False)[0] is False,
          "a Warn with no automatic fix is refused by the gate, so the note "
          "does not claim the target is gone  <-- pinned defect")
    st_net_run_env = fake_sick()
    st_net_run_env._procs = []
    st_net_run_env._reg[_norm(st_cache_key)]["Cache Path"] = r"\\fs01\cache"
    st_net_run_env._tree[_norm(r"\\fs01\cache")] = (
        r"\\fs01\cache", [("g%d.cache" % n, 4096, 700, 0, False)
                          for n in range(14)])
    st_net_run = run(st_net_run_env, opts_with(apply=True))
    check(by_id(st_net_run["checks"], "PF-06")["status"] == "Warn"
          and [n for n in st_net_run["notes"]
               if n.startswith("skip [AP-01]") and "no automatic fix" in n]
          and [w for w in st_net_run_env.written if w[0] == "rename"] == [],
          "a whole --apply run leaves a cache on a share where it is: no "
          "rename is made")
    check("PF-06" not in st_net_run["fixable"],
          "and the summary does not offer the fix")
    check(not [t for t, w, code in cleanup_scripts(
        by_id(st_net_run["checks"], "PF-06")) if "cache aside" in t],
          "the step for a cache on a share offers no move-aside script")
    st_scripts = dict([(t, code) for t, w, code in optional_scripts()])
    st_cache_scripts = [code for code in st_scripts.values()
                        if "Cache Path" in code]
    check(len(st_cache_scripts) == 3
          and all(["$cache = $null" in code and "on the network or in OneDrive"
                   in code for code in st_cache_scripts]),
          "every optional script that touches the cache refuses one on a "
          "share or in OneDrive")
    check("if (-not $cache) { return }" in st_scripts[
              "Clear the geoprocessing cache files"]
          and "if ($cache) { $null = & $aside $cache }" in st_scripts[
              "Move the whole local cache aside"],
          "and each skips the cache rather than running against nothing")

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
