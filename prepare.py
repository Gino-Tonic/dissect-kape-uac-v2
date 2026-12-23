#!/usr/bin/env python3
"""Watch for evidence archives and invoke the atomic processing pipeline."""

import json
import os
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from processing import process_collection


TRIAGE_RAW = Path(os.getenv("RAW_EVIDENCE", "./triage_raw"))
OUTPUT = Path(os.getenv("PROCESSED_EVIDENCE", "./triage_processed"))
COLLECTORS = ("kape", "uac", "velociraptor")
MAX_FILES = int(os.getenv("MAX_FILES", "1000000"))
MAX_BYTES = int(os.getenv("MAX_UNPACK_BYTES", str(200 * 1024**3)))
POLL_SECONDS = max(1.0, float(os.getenv("POLL_SECONDS", "10")))
PARSER_PATH = Path(__file__).with_name("parse.py")


def log_service_failure(source, error):
    """Persist fatal attempt failures outside disposable staging directories."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_name": source.name,
        "collection": source.parent.name,
        "error_type": type(error).__name__,
        "error": str(error),
        "traceback": traceback.format_exc(),
    }
    with (OUTPUT / "_service_errors.jsonl").open("a") as log:
        log.write(json.dumps(event) + "\n")


def archive_signature(path):
    """Return the size and modification time used to detect stable uploads."""
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns


def candidate_files(root):
    """Return visible evidence files in deterministic order."""
    return [path for path in sorted(root.iterdir())
            if path.is_file() and not path.name.startswith(".") and path.name.lower() != "readme.md"]


def main():
    """Watch for stable archives and process them sequentially.

    Successful inputs are removed after atomic publication; failures remain in
    place for retry and are recorded once per unchanged source file.
    """
    folders = [TRIAGE_RAW / collector for collector in COLLECTORS]
    for folder in folders:
        folder.mkdir(parents=True, exist_ok=True)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    observed = {}
    reported_failures = {}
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
                source.unlink()
                observed.pop(source, None)
                reported_failures.pop(source, None)
                print(f"Processed and removed {source.name}", flush=True)
            except Exception as error:
                failure = (signature, type(error).__name__, str(error))
                if reported_failures.get(source) != failure:
                    try:
                        log_service_failure(source, error)
                    except Exception as log_error:
                        print(f"Could not persist failure log: {log_error}", file=sys.stderr, flush=True)
                    reported_failures[source] = failure
                print(f"Failed {source.name}: {error}; leaving it for retry", file=sys.stderr, flush=True)
        for missing in set(observed) - present:
            observed.pop(missing, None)
            reported_failures.pop(missing, None)
        if os.getenv("RUN_ONCE") == "1":
            return 0
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Stopped", flush=True)
