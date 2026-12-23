"""Atomic orchestration for processing one evidence collection."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from triage_archives import KAPE_NAME, output_name, safe_host, unpack


def output_is_complete(dest, source, collection=None):
    """Recognize a completed run after a crash before input deletion."""
    try:
        metadata = json.loads((dest / "source.json").read_text())
        manifest = json.loads((dest / "manifest.json").read_text())
        return (
            metadata.get("source_name") == source.name
            and (collection is None or metadata.get("collection") == collection)
            and bool(manifest.get("finished_at"))
        )
    except (OSError, ValueError, AttributeError):
        return False


def collapse_collection_root(target):
    """Collapse a single enclosing collection directory when safe."""
    children = [path for path in target.iterdir() if path.name != "__MACOSX"]
    if len(children) == 1 and children[0].is_dir() and not (target / "C").exists():
        return children[0]
    return target


def run_parser(target, work_dest, collection, parser_path, environment=None):
    """Run the parser while saving and relaying a timestamped transcript."""
    env = dict(environment or os.environ, TARGET=str(target), OUTPUT=str(work_dest), COLLECTION=collection)
    logs = work_dest / "logs"
    logs.mkdir(exist_ok=True)
    transcript_path = logs / "processing.log"
    with transcript_path.open("wb") as transcript:
        parser = subprocess.Popen(
            [sys.executable, str(parser_path)], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        for line in iter(parser.stdout.readline, b""):
            timestamp = datetime.now(timezone.utc).isoformat().encode()
            rendered = b"[" + timestamp + b"] " + line
            transcript.write(rendered)
            transcript.flush()
            sys.stdout.buffer.write(rendered)
            sys.stdout.buffer.flush()
        parser.stdout.close()
        return_code = parser.wait()
    if return_code:
        tail = transcript_path.read_text(errors="replace").splitlines()[-50:]
        detail = "\n".join(tail)
        raise RuntimeError(
            f"Parser exited with status {return_code}" +
            (f"; final log lines:\n{detail}" if detail else "")
        )


def process_collection(source, output, max_files, max_bytes, parser_path,
                       *, collection, hostname_override=None, environment=None):
    """Extract, parse, and atomically publish one evidence archive."""
    output.mkdir(parents=True, exist_ok=True)
    match = KAPE_NAME.match(source.name) if collection == "kape" else None
    host = match.group(1) if match else output_name(source, source.stem)
    host = safe_host(hostname_override or host)
    final_dest = output / output_name(source, host)
    if final_dest.exists():
        if output_is_complete(final_dest, source, collection):
            print(f"Completed output already exists for {source.name}; finishing input removal", flush=True)
            return final_dest
        raise ValueError(f"Output already exists: {final_dest}; move it aside to reprocess {source.name}")

    work_dest = Path(tempfile.mkdtemp(prefix=f".{final_dest.name}.processing-", dir=output))
    with tempfile.TemporaryDirectory(prefix="dissect-evidence-") as temporary:
        try:
            target = Path(temporary) / "collection"
            target.mkdir()
            count, size = unpack(source, target, max_files, max_bytes)
            print(f"Extracted {count} files ({size} bytes) from {source.name}", flush=True)
            target = collapse_collection_root(target)
            metadata = {
                "collection": collection,
                "hostname": host,
                "source_name": source.name,
                "extracted": True,
            }
            (work_dest / "source.json").write_text(json.dumps(metadata, indent=2))
            print(f"Collection={collection} hostname={host} target={target} output={final_dest}", flush=True)
            run_parser(target, work_dest, collection, parser_path, environment)
            work_dest.rename(final_dest)
            return final_dest
        except Exception:
            shutil.rmtree(work_dest, ignore_errors=True)
            raise
