#!/usr/bin/env python3
"""Watch for evidence archives and invoke the atomic processing pipeline."""

import json
import os
import shutil
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from process_collection import process_collection
from triage_archives import find_7zip


TRIAGE_RAW = Path(os.getenv("RAW_EVIDENCE", "./triage_raw"))
OUTPUT = Path(os.getenv("PROCESSED_EVIDENCE", "./triage_processed"))
COLLECTORS = ("kape", "uac", "velociraptor")
MAX_FILES = int(os.getenv("MAX_FILES", "1000000"))
MAX_BYTES = int(os.getenv("MAX_UNPACK_BYTES", str(200 * 1024**3)))
POLL_SECONDS = max(1.0, float(os.getenv("POLL_SECONDS", "10")))
PARSER_PATH = Path(__file__).with_name("parse_artifacts.py")
REQUIREMENTS_PATH = Path(__file__).with_name("requirements.txt")


def preflight():
    """Check that the runtime and ingest directories are ready."""
    for requirement in REQUIREMENTS_PATH.read_text().splitlines():
        requirement = requirement.split("#", 1)[0].strip()
        if not requirement:
            continue
        package, _, expected = requirement.partition("==")
        try:
            installed = version(package)
        except PackageNotFoundError:
            raise RuntimeError(f"Missing Python package: {package}") from None
        if expected and installed != expected:
            raise RuntimeError(f"{package} {expected} is required; found {installed}")

    if not find_7zip() or not shutil.which("target-query"):
        raise RuntimeError("Both 7-Zip and target-query must be available on PATH")

    folders = [TRIAGE_RAW / collector for collector in COLLECTORS]
    for folder in [*folders, TRIAGE_RAW / "archive", OUTPUT]:
        folder.mkdir(parents=True, exist_ok=True)
        if not os.access(folder, os.R_OK | os.W_OK | os.X_OK):
            raise PermissionError(f"Cannot read and write {folder}; check the bind mount and UID/GID")
    return folders


def log_service_failure(log_path, source, signature, error):
    """Persist fatal attempt failures outside disposable staging directories."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_name": source.name,
        "collection": source.parent.name,
        "signature": signature,
        "error_type": type(error).__name__,
        "error": str(error),
        "traceback": traceback.format_exc(),
    }
    with log_path.open("a") as log:
        log.write(json.dumps(event) + "\n")


def load_failures(log_path):
    """Recover failed upload signatures so a restart does not retry them."""
    failures = {}
    try:
        log = log_path.open()
    except FileNotFoundError:
        return failures
    with log:
        for line in log:
            try:
                event = json.loads(line)
                key = event["collection"], event["source_name"]
                failures[key] = tuple(event["signature"])
            except (ValueError, KeyError, TypeError):
                # Older events have no signature, and an interrupted write may be incomplete.
                continue
    return failures


def archive_signature(path):
    """Identify a stable upload and distinguish replacements at the same path."""
    stat = path.stat()
    return stat.st_ino, stat.st_size, stat.st_mtime_ns


def candidate_files(root):
    """Return visible evidence files in deterministic order."""
    return [path for path in sorted(root.iterdir())
            if path.is_file() and not path.name.startswith(".") and path.name.lower() != "readme.md"]


def archive_input(source, archive_root):
    """Move a processed input, preserving any earlier file with the same name."""
    destination = archive_root / source.name
    if destination.exists() or destination.is_symlink():
        duplicate_dir = Path(tempfile.mkdtemp(prefix="duplicate-", dir=archive_root))
        destination = duplicate_dir / source.name
    return source.rename(destination)


def main():
    """Watch for stable archives and process them sequentially.

    Successful inputs are archived after atomic publication. Failed inputs stay
    in place and are skipped while their signatures match the failure log.
    """
    try:
        folders = preflight()
    except (OSError, RuntimeError) as error:
        print(f"Preflight failed: {error}", file=sys.stderr, flush=True)
        return 1
    observed = {}
    archive_root = TRIAGE_RAW / "archive"
    failure_log = OUTPUT / "_service_errors.jsonl"
    failures = load_failures(failure_log)
    print(f"Watching {TRIAGE_RAW} ({', '.join(COLLECTORS)}) every {POLL_SECONDS:g}s", flush=True)
    while True:
        sources = [source for folder in folders for source in candidate_files(folder)]
        present = set(sources)
        for source in sources:
            try:
                signature = archive_signature(source)
            except FileNotFoundError:
                continue
            if observed.get(source) != signature:
                observed[source] = signature
                continue
            key = source.parent.name, source.name
            if failures.get(key) == signature:
                continue
            try:
                process_collection(
                    source=source,
                    output=OUTPUT,
                    max_files=MAX_FILES,
                    max_bytes=MAX_BYTES,
                    parser_path=PARSER_PATH,
                    collection=source.parent.name,
                    hostname_override=os.getenv("HOSTNAME_OVERRIDE") or None,
                )
                archived = archive_input(source, archive_root)
                observed.pop(source, None)
                print(f"Processed and archived {source.name} at {archived}", flush=True)
            except Exception as error:
                failures[key] = signature
                try:
                    log_service_failure(failure_log, source, signature, error)
                except OSError as log_error:
                    print(f"Could not persist failure log: {log_error}", file=sys.stderr, flush=True)
                print(f"Failed {source}: {error}", file=sys.stderr, flush=True)
        for missing in set(observed) - present:
            observed.pop(missing, None)
        if os.getenv("RUN_ONCE") == "1":
            return 0
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Stopped", flush=True)
