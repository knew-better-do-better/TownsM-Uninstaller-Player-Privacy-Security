#!/usr/bin/env python3
r"""TownsM-specific Windows uninstaller (offline, scan first).

The reviewed launcher constructs %LOCALAPPDATA%\TownsM. Other locations
are conservative search candidates, not verified installation locations.
No generic FiveM/EAC cleanup, registry modification, trace wiping,
privilege escalation, network activity or arbitrary recursive search.
"""
from __future__ import annotations
import argparse
import csv
import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable

HIDDEN = 0x2
SYSTEM = 0x4
REPARSE = 0x400
PRODUCT_DIRS = {"townsm", "townsclient", "the towns roleplay"}
STAGE = re.compile(r"^townsm\.installing-(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
SHORTCUTS = {"townsm.lnk"}
MARKERS = ("TownsM.exe", "client/towns-ac.dll", "client/towns-ac.ini")
MAX_HIDDEN_LIST = 30

@dataclass
class Candidate:
    path: str
    kind: str
    reason: str
    removable: bool
    hidden: bool = False
    hidden_folders: list[str] | None = None
    directories: int = 0
    files: int = 0
    issue: str = ""
    identity: tuple[int, int] | None = None

def attrs(st: os.stat_result) -> int:
    return getattr(st, "st_file_attributes", 0)

def reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(attrs(st) & REPARSE)

def get_lstat(p: Path):
    try:
        return p.lstat()
    except OSError:
        return None

def safe_ancestors(path: Path) -> tuple[bool, str]:
    """Never follow a symlink, junction, mount point, or other reparse ancestor."""
    if not path.is_absolute():
        return False, "Path is not absolute."
    for part in reversed((path, *path.parents)):
        try:
            s = part.lstat()
        except OSError as ex:
            return False, f"Cannot inspect {part}: {ex}"
        if reparse(s):
            return False, f"Link/junction/reparse point: {part}"
    return True, ""

def real_file(path: Path) -> bool:
    ok, _ = safe_ancestors(path)
    if not ok:
        return False
    s = get_lstat(path)
    return s is not None and stat.S_ISREG(s.st_mode)

def marker_names(path: Path) -> list[str]:
    found = [name for name in MARKERS if real_file(path / name)]
    # The generic OurLauncher name alone is not product evidence.
    if real_file(path / "OurLauncher.exe") and real_file(path / "client/legitimacy.dll"):
        found.append("OurLauncher.exe + client/legitimacy.dll")
    return found

def tree_inventory(path: Path) -> tuple[int, int, list[str], str]:
    """Read names/attributes only; do not read contents or follow reparse points."""
    dirs = files = 0
    hidden = []
    stack = [path]
    root_ok, why = safe_ancestors(path)
    if not root_ok:
        return 0, 0, [], why
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as items:
                for item in items:
                    st = item.stat(follow_symlinks=False)
                    child = Path(item.path)
                    if reparse(st):
                        return dirs, files, hidden, f"Skipped for safety: link/junction/reparse point inside folder: {child}"
                    if stat.S_ISDIR(st.st_mode):
                        dirs += 1
                        if (attrs(st) & (HIDDEN | SYSTEM) or child.name.startswith(".")) and len(hidden) < MAX_HIDDEN_LIST:
                            hidden.append(str(child.relative_to(path)))
                        stack.append(child)
                    elif stat.S_ISREG(st.st_mode):
                        files += 1
                    else:
                        return dirs, files, hidden, f"Unexpected non-regular item: {child}"
        except OSError as exc:
            return dirs, files, hidden, f"Cannot fully inspect folder: {exc}"
    return dirs, files, hidden, ""

def inspect_candidate(path: Path, known: bool, kind: str, reason: str) -> Candidate | None:
    st = get_lstat(path)
    if st is None:
        return None
    if kind == "shortcut":
        if path.name.lower() not in SHORTCUTS:
            return None
        ok, why = safe_ancestors(path)
        regular = stat.S_ISREG(st.st_mode)
        return Candidate(str(path), kind, reason, ok and regular,
                         bool(attrs(st) & (HIDDEN | SYSTEM)), [], 0, 1,
                         why if not ok else ("" if regular else "Not a regular shortcut file."),
                         (st.st_dev, st.st_ino))
    if not stat.S_ISDIR(st.st_mode) and not reparse(st):
        return None
    ok, why = safe_ancestors(path)
    if not ok:
        return Candidate(str(path), kind, reason, False, issue=why)
    markers = marker_names(path)
    if not known and not markers:
        return Candidate(str(path), kind, reason + " (name match only)", False,
                         bool(attrs(st) & (HIDDEN | SYSTEM)), issue="No Towns-specific installation marker; review manually.")
    if markers:
        reason += "; markers: " + ", ".join(markers)
    directories, files, hidden, issue = tree_inventory(path)
    return Candidate(str(path), kind, reason, not issue,
                     bool(attrs(st) & (HIDDEN | SYSTEM)), hidden, directories, files,
                     issue, (st.st_dev, st.st_ino))

def distinct_paths(paths: Iterable[Path]) -> list[Path]:
    result = []
    seen = set()
    for p in paths:
        if not p.is_absolute():
            continue
        k = os.path.normcase(str(p))
        if k not in seen:
            seen.add(k); result.append(p)
    return result

def discover(local: Path | None, roots: Iterable[Path], shortcut_roots: Iterable[Path]) -> list[Candidate]:
    found: list[Candidate] = []
    # Construct only the known top-level install root from the reviewed Main method.
    for root in distinct_paths(list(roots) + ([local] if local is not None else [])):
        ok, _ = safe_ancestors(root)
        if not ok or not root.is_dir():
            continue
        is_local = local is not None and os.path.normcase(str(root)) == os.path.normcase(str(local))
        try:
            children = list(root.iterdir())
        except OSError:
            continue
        for path in children:
            lower = path.name.lower()
            staging = bool(STAGE.fullmatch(lower))
            if lower in PRODUCT_DIRS or staging:
                # Exact confirmed installation root is sufficient even if left empty.
                known = is_local and lower == "townsm"
                # A TownsM-specific staged directory name is a candidate; require a marker
                # unless it is the exact confirmed root. No broad temp-folder deletion.
                reason = ("Confirmed launcher install path" if known else
                          "Candidate installer staging directory" if staging else
                          "Candidate TownsM directory in a common application location")
                item = inspect_candidate(path, known, "folder", reason)
                if item:
                    found.append(item)
    for root in distinct_paths(shortcut_roots):
        if not safe_ancestors(root)[0] or not root.is_dir():
            continue
        try:
            for path in root.iterdir():
                if path.name.lower() in SHORTCUTS:
                    item = inspect_candidate(path, True, "shortcut", "Exact launcher shortcut filename")
                    if item:
                        found.append(item)
        except OSError:
            continue
    found.sort(key=lambda c: (not c.removable, c.kind != "folder", c.path.casefold()))
    # Avoid overlapping removal candidates: a reviewed parent installation covers children.
    dedup = []
    seen = set()
    for item in found:
        path = Path(item.path)
        key = os.path.normcase(item.path)
        if key in seen:
            continue
        seen.add(key)
        if any(parent.kind == "folder" and parent.removable and Path(parent.path) in path.parents for parent in dedup):
            continue
        dedup.append(item)
    return dedup

def known_folder(csidl: int) -> Path | None:
    """Windows shell known folder location (supports redirected Desktop)."""
    if os.name != "nt":
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        hr = ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
        if hr == 0 and buf.value:
            return Path(buf.value)
    except (OSError, AttributeError):
        pass
    return None

def envpath(name: str) -> Path | None:
    val = os.environ.get(name)
    return Path(val) if val and Path(val).is_absolute() else None

def windows_locations(extra: list[Path]):
    local = known_folder(0x1C) or envpath("LOCALAPPDATA")
    roaming = known_folder(0x1A) or envpath("APPDATA")
    data = known_folder(0x23) or envpath("PROGRAMDATA")
    home = envpath("USERPROFILE")
    roots = [local, roaming, data, envpath("TEMP"), envpath("TMP"), envpath("ProgramFiles"), envpath("ProgramFiles(x86)")]
    if local:
        roots.extend([local / "Programs", local / "Temp"])
    roots.extend(extra)
    shortcut_roots = [known_folder(0x10), known_folder(0x19), known_folder(0x02), known_folder(0x17)]
    if home:
        shortcut_roots.append(home / "Desktop")
    public = envpath("PUBLIC")
    if public:
        shortcut_roots.append(public / "Desktop")
    if roaming:
        shortcut_roots.append(roaming / "Microsoft/Windows/Start Menu/Programs")
    if data:
        shortcut_roots.append(data / "Microsoft/Windows/Start Menu/Programs")
    return local, [p for p in roots if p], [p for p in shortcut_roots if p]

def running_townsm() -> bool | None:
    """Read-only check for TownsM.exe; never stop processes or services."""
    try:
        result = subprocess.run(["tasklist", "/FI", "IMAGENAME eq TownsM.exe", "/FO", "CSV", "/NH"],
                                capture_output=True, text=True, check=False, timeout=12)
        if result.returncode:
            return None
        return any(row and row[0].strip().lower() == "townsm.exe" for row in csv.reader(result.stdout.splitlines()))
    except (OSError, subprocess.SubprocessError):
        return None

def remove_candidate(c: Candidate) -> tuple[bool, str]:
    """Revalidate exact displayed path and identity immediately before deletion."""
    if not c.removable:
        return False, "Candidate was not eligible."
    p = Path(c.path)
    s = get_lstat(p)
    if not s:
        return True, "Already absent."
    if c.identity != (s.st_dev, s.st_ino):
        return False, "File identity changed since scan; rescan required."
    ok, why = safe_ancestors(p)
    if not ok:
        return False, why
    try:
        if c.kind == "shortcut":
            if p.name.lower() not in SHORTCUTS or not stat.S_ISREG(s.st_mode):
                return False, "Not the expected shortcut."
            p.unlink()
        else:
            if p.name.lower() not in PRODUCT_DIRS and not STAGE.fullmatch(p.name.lower()):
                return False, "Folder name does not match Towns-specific policy."
            if not stat.S_ISDIR(s.st_mode):
                return False, "Not a directory."
            # Repeat link scan after confirmation. No permission overrides or forced deletion.
            _, _, _, issue = tree_inventory(p)
            if issue:
                return False, issue
            shutil.rmtree(p)
        return True, "Removed."
    except OSError as exc:
        return False, f"Removal failed (possibly locked/permission denied): {exc}. Rescan after closing the app."

def print_results(candidates: list[Candidate]):
    if not candidates:
        print("No matching TownsM folders or shortcuts found in the scanned locations.")
        return
    for i, c in enumerate(candidates, 1):
        print(f"\n[{i}] {'ELIGIBLE' if c.removable else 'REVIEW ONLY'}  {c.path}" + ("  [hidden/system]" if c.hidden else ""))
        print("    " + c.reason)
        if c.kind == "folder" and not c.issue:
            print(f"    {c.directories:,} subfolders, {c.files:,} files")
        if c.hidden_folders:
            print("    Hidden/dot-prefixed subfolder examples (included in this install):")
            for hidden in c.hidden_folders:
                print("      " + hidden)
        if c.issue:
            print("    " + c.issue)

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interactive", action="store_true", help="Allow selective removal after preview and confirmation")
    parser.add_argument("--extra-root", action="append", type=Path, default=[], help="Also search direct child folders of this location (repeatable)")
    parser.add_argument("--report", type=Path, help="Optional local JSON inventory report, no file contents")
    args = parser.parse_args()
    if os.name != "nt":
        print("This uninstaller is intended for Windows.", file=sys.stderr)
        return 2
    print("=" * 65)
    print("TOWNSM TARGETED UNINSTALLER | OFFLINE | NO ADMIN REQUIRED")
    print("=" * 65)
    print("Scan only by default. General FiveM, EAC, Windows and unrelated apps are untouched.")
    print("If compromise is suspected, preserve evidence before uninstalling; use scan-only first.")
    local, roots, shortcuts = windows_locations([p.absolute() for p in args.extra_root])
    print("\nConfirmed installation pattern: " + (str(local / "TownsM") if local else r"%LOCALAPPDATA%\TownsM"))
    print("Searching common app folders and exact TownsM shortcuts (including hidden entries)...")
    candidates = discover(local, roots, shortcuts)
    print_results(candidates)
    if args.report:
        try:
            with args.report.open("x", encoding="utf-8") as f:
                json.dump([asdict(c) for c in candidates], f, indent=2, ensure_ascii=False)
            print(f"\nScan report written: {args.report}")
        except OSError as exc:
            print(f"Could not create report: {exc}")
    if not args.interactive or not any(c.removable for c in candidates):
        print("\nScan complete. No files removed.")
        return 0
    print("\nClose TownsM, its launcher and game before proceeding.")
    print("Uninstalling permanently removes the selected app directories and their settings.")
    print("Do not proceed if you need to preserve the files as evidence.")
    answer = input("Enter eligible item numbers separated by commas, or press Enter to exit: ").strip()
    if not answer:
        print("Cancelled. Nothing removed.")
        return 0
    try:
        selected = sorted(set(int(v.strip()) for v in answer.split(",")))
        if any(i < 1 or i > len(candidates) or not candidates[i-1].removable for i in selected):
            raise ValueError
    except ValueError:
        print("Invalid or review-only selection. Nothing removed.")
        return 2
    print("\nItems selected for permanent removal:")
    for i in selected:
        print("  " + candidates[i-1].path)
    if input("Type REMOVE TOWNSM exactly to confirm: ").strip() != "REMOVE TOWNSM":
        print("Cancelled. Nothing removed.")
        return 0
    running = running_townsm()
    if running is True:
        print("TownsM.exe is running. Close it and rescan. Nothing removed.")
        return 2
    if running is None:
        print("Could not verify process state. Close TownsM and rerun; nothing removed.")
        return 2
    success = True
    for i in selected:
        c = candidates[i-1]
        ok, msg = remove_candidate(c)
        print(f"{c.path}: {msg}")
        success = success and ok
    print("\nFinished. Run another scan to check for leftovers.")
    if not success:
        print("At least one removal was incomplete; do not force system permissions. Review reported reason.")
    return 0 if success else 1

if __name__ == "__main__":
    raise SystemExit(main())
