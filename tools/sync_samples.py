#!/usr/bin/env python3
"""Populate datasets/pe with local lab build artifacts (not committed).

The repository tracks source, telemetry and reports, not compiled binaries.
Defaults resolve the sibling repository from this script's location
(``../FootlessLoader/dist``); override with ``--loader-dist``/``--out`` when
the checkout layout differs.

The copy is staged: all artifacts are copied and hash-verified in a staging
directory first, the previous PE set is moved to a backup directory, and only
then are the verified files moved into place.  Any failure restores the
previous set (verified against the hashes captured before the move), so the
target never mixes a new PE with the old hash list.  If recovery itself cannot
be verified the backup directory is kept, its path is printed, and the script
exits with code 2 so the old set can be restored manually.

    cd FootlessLoader && ./build.sh
    cd ../FootlessDetector && python3 tools/sync_samples.py

Optional stress sample: ``FootlessLoader/InjectionLab/bin/NT230_injector.exe``.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOADER_DIST = ROOT.parent / "FootlessLoader" / "dist"
DEFAULT_INJECTION_DIST = ROOT.parent / "FootlessLoader" / "InjectionLab" / "bin"
DEFAULT_OUT = ROOT / "datasets" / "pe"

REQUIRED = (
    "footless_loader.exe",
    "footless_loader_seeded.exe",
    "footless_loader_module_api.exe",
    "footless_loader_quiet.exe",
    "footless_loader_seed_alt.exe",
    "benign_app.exe",
    "benign_checksum.exe",
    "footless_target.exe",
    "footless_marker.dll",
)
OPTIONAL = ("NT230_injector.exe",)
HASH_FILE = "SHA256.txt"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_and_verify(source: Path, target: Path) -> str:
    shutil.copy2(source, target)
    expected = digest(source)
    if digest(target) != expected:
        raise OSError("hash mismatch after copy: %s" % target)
    return expected


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loader-dist", default=str(DEFAULT_LOADER_DIST))
    parser.add_argument("--injection-dist", default=str(DEFAULT_INJECTION_DIST))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)

    loader_dist = Path(args.loader_dist)
    injection_dist = Path(args.injection_dist)
    out = Path(args.out)

    # All-or-nothing pre-check: every required artifact must exist before the
    # target directory is touched.
    missing = [
        str(loader_dist / name)
        for name in REQUIRED
        if not (loader_dist / name).is_file()
    ]
    if missing:
        print("missing required artifacts:", file=sys.stderr)
        for item in missing:
            print("  " + item, file=sys.stderr)
        print(
            "build the loader first: (cd %s && ./build.sh)" % loader_dist.parent,
            file=sys.stderr,
        )
        return 1

    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".sync-staging-", dir=str(out.parent)))
    backup: Optional[Path] = None
    commit_ok = False
    rollback_state = "not_needed"
    rollback_errors: List[str] = []
    failure = ""
    copied: List[str] = []
    hashes: Dict[str, str] = {}
    try:
        for name in REQUIRED:
            hashes[name] = _copy_and_verify(loader_dist / name, staging / name)
            copied.append(name)
        for name in OPTIONAL:
            source = injection_dist / name
            if source.is_file():
                hashes[name] = _copy_and_verify(source, staging / name)
                copied.append(name)
            else:
                print("note: optional stress sample missing: %s" % source)
        (staging / HASH_FILE).write_text(
            "\n".join(
                "%s  %s" % (hashes[name], name) for name in sorted(copied)
            )
            + "\n",
            encoding="utf-8",
        )
        for line in (staging / HASH_FILE).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest_hex, name = line.split(maxsplit=1)
            if digest(staging / name.strip()) != digest_hex:
                raise OSError("staging verification failed: %s" % name)

        # Commit: move old artifacts to a backup dir, then move the verified
        # staged files into place.  On failure restore the backup and verify
        # each restored file against the hash captured before the move; the
        # backup directory is kept when recovery cannot be verified.
        out.mkdir(parents=True, exist_ok=True)
        backup = Path(tempfile.mkdtemp(prefix=".sync-backup-", dir=str(out.parent)))
        moved_back: List[str] = []
        placed: List[str] = []
        old_hashes: Dict[str, str] = {}
        try:
            for item in sorted(out.glob("*")):
                if item.is_file() and (
                    item.suffix.lower() in (".exe", ".dll") or item.name == HASH_FILE
                ):
                    old_hashes[item.name] = digest(item)
                    os.replace(str(item), str(backup / item.name))
                    moved_back.append(item.name)
            for name in sorted(copied) + [HASH_FILE]:
                os.replace(str(staging / name), str(out / name))
                placed.append(name)
            commit_ok = True
        except (OSError, shutil.Error) as exc:
            failure = str(exc)
            errors = rollback_errors
            for name in placed:
                try:
                    (out / name).unlink(missing_ok=True)
                except OSError as unlink_error:
                    errors.append("remove %s: %s" % (name, unlink_error))
            for name in placed:
                if (out / name).exists():
                    errors.append("new file still present: %s" % name)
            for name in moved_back:
                try:
                    os.replace(str(backup / name), str(out / name))
                except OSError as restore_error:
                    errors.append("restore %s: %s" % (name, restore_error))
            for name in moved_back:
                target = out / name
                if not target.is_file():
                    errors.append("missing restored file: %s" % name)
                    continue
                try:
                    if digest(target) != old_hashes[name]:
                        errors.append("restored file differs: %s" % name)
                except OSError as verify_error:
                    errors.append("verify %s: %s" % (name, verify_error))
            rollback_state = "completed" if not errors else "incomplete"
    except (OSError, shutil.Error) as exc:
        failure = str(exc)
    finally:
        shutil.rmtree(str(staging), ignore_errors=True)
        if backup is not None:
            if commit_ok or rollback_state == "completed":
                shutil.rmtree(str(backup), ignore_errors=True)
            elif rollback_state == "not_needed":
                # Failure before the commit loop touched the old set.
                shutil.rmtree(str(backup), ignore_errors=True)
            # rollback_state == "incomplete": keep the backup directory.

    if commit_ok:
        print("copied %d samples to %s" % (len(copied), out))
        return 0
    print("sync failed: %s" % failure, file=sys.stderr)
    for item in rollback_errors:
        print("  rollback: %s" % item, file=sys.stderr)
    if rollback_state == "incomplete" and backup is not None:
        print(
            "rollback incomplete; previous dataset backup kept at: %s" % backup,
            file=sys.stderr,
        )
        remaining = sorted(item.name for item in backup.glob("*"))
        if remaining:
            print("backup files: %s" % ", ".join(remaining), file=sys.stderr)
        print(
            "restore manually from that directory into: %s" % out,
            file=sys.stderr,
        )
        return 2
    print("existing dataset left unchanged", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
