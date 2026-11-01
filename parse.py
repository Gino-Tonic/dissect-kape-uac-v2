#!/usr/bin/env python3
"""Best-effort Dissect record-function exporter. Not a completeness guarantee."""
import json
import importlib.metadata
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

TARGET = os.getenv('TARGET', '/evidence')
OUT = Path(os.getenv('OUTPUT', '/output'))
TIMEOUT = int(os.getenv('TIMEOUT_SECONDS', '1800'))
MODE = os.getenv('MODE', 'discover')
COLLECTION = os.getenv('COLLECTION', 'auto')
# Known artifact functions; optional explicit override using FUNCTIONS=foo,bar
DEFAULT = ['usnjrnl', 'mft', 'evtx', 'prefetch', 'runkeys', 'amcache',
           'shimcache', 'userassist', 'shellbags', 'lnk', 'jumplist',
           'services', 'tasks', 'scheduled_tasks', 'users', 'groups',
           'browser.history', 'browser.downloads', 'browser.cookies',
           'powershell_history', 'recyclebin', 'srum']


def utcnow():
    """Return the current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def safe_name(name):
    """Sanitize a plugin name for use as a filename."""
    return re.sub(r'[^a-zA-Z0-9_.-]+', '_', name)[:160]


def dependency_versions():
    """Capture parser versions needed to reproduce or report upstream errors."""
    versions = {}
    for distribution in ('dissect', 'dissect.target', 'dissect.ntfs', 'flow.record'):
        try:
            versions[distribution] = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            pass
    return versions


def discover():
    """Discover record-producing functions from Dissect's textual plugin listing."""
    command = ['target-query', TARGET, '-l']
    p = subprocess.run(command, capture_output=True, text=True, timeout=120)
    (OUT / 'logs' / 'discovery.stdout').write_text(p.stdout)
    (OUT / 'logs' / 'discovery.stderr').write_text(p.stderr)
    if p.stderr:
        for line in p.stderr.splitlines():
            print(f'[discovery] {line}', file=sys.stderr, flush=True)
    if p.returncode:
        raise RuntimeError(f'Discovery exited {p.returncode}; inspect logs/discovery.stderr')

    found = set()
    pattern = re.compile(r'^\s*([A-Za-z][A-Za-z0-9_.]*)\s+-\s+.*\(output:\s*records\)\s*$')
    for line in p.stdout.splitlines():
        match = pattern.match(line)
        if match:
            found.add(match.group(1))
    return sorted(found)


def run_one(name):
    """Run one Dissect function and summarize its JSONL output."""
    path = OUT / 'jsonl' / (safe_name(name) + '.jsonl')
    log = OUT / 'logs' / (safe_name(name) + '.stderr.log')
    started_at = utcnow()
    start = time.monotonic()
    command = ['target-query', TARGET, '-f', name, '-j', '--no-cache']
    status = 'ok'
    rc = None
    with path.open('wb') as output, log.open('wb') as errors:
        def relay_errors(pipe):
            """Copy parser diagnostics to both its file and Docker stderr."""
            for line in iter(pipe.readline, b''):
                errors.write(line)
                errors.flush()
                sys.stderr.buffer.write(f'[{name}] '.encode() + line)
                sys.stderr.buffer.flush()
            pipe.close()

        try:
            proc = subprocess.Popen(command, stdout=output, stderr=subprocess.PIPE)
            relay = threading.Thread(target=relay_errors, args=(proc.stderr,), daemon=True)
            relay.start()
            try:
                rc = proc.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                status = 'timeout'
                print(f'[{name}] timed out after {TIMEOUT} seconds', file=sys.stderr, flush=True)
            relay.join()
            rc = proc.returncode
            if rc and status != 'timeout':
                status = 'error'
        except OSError as e:
            status = 'error'
            print(f'[{name}] failed to start: {e}', file=sys.stderr, flush=True)
    records = descriptors = malformed = 0
    # -j produces recorddescriptor metadata in addition to record objects.
    with path.open('rb') as f:
        for line in f:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if obj.get('_type') == 'record':
                    records += 1
                elif obj.get('_type') == 'recorddescriptor':
                    descriptors += 1
                else:
                    malformed += 1
            except (ValueError, AttributeError):
                malformed += 1
    if malformed:
        status = 'invalid_output' if status == 'ok' else status
    if records and status in ('error', 'timeout'):
        status = 'partial'
    if records == 0 and status == 'ok':
        status = 'empty'
    return dict(function=name, status=status, exit_code=rc, records=records,
                descriptors=descriptors, other_or_invalid_lines=malformed,
                started_at=started_at, finished_at=utcnow(),
                duration_seconds=round(time.monotonic() - start, 2),
                output=str(path.relative_to(OUT)), stderr=str(log.relative_to(OUT)))


def main():
    """Select and run Dissect record functions for one extracted collection.

    Results, diagnostics, timings, dependency versions, and partial failures
    are written incrementally to an auditable manifest and per-plugin files.
    """
    (OUT / 'jsonl').mkdir(parents=True, exist_ok=True)
    (OUT / 'logs').mkdir(parents=True, exist_ok=True)
    manifest = {'started_at': utcnow(), 'target': TARGET, 'collection': COLLECTION,
                'mode': MODE, 'dependency_versions': dependency_versions(), 'runs': []}
    if MODE == 'discover':
        try:
            names = discover()
        except Exception as e:
            print(f'Discovery failed: {e}', file=sys.stderr)
            return 2
        if not names:
            print('No record functions extracted from discovery listing. Inspect output/logs/discovery.stdout; use MODE=curated or FUNCTIONS=...', file=sys.stderr)
            return 2
    elif MODE == 'curated':
        names = DEFAULT
    else:
        print('MODE must be discover or curated', file=sys.stderr)
        return 2
    if os.getenv('FUNCTIONS'):
        names = [x.strip() for x in os.environ['FUNCTIONS'].split(',') if x.strip()]
    # Avoid full filesystem enumeration by default; can be explicitly requested.
    skip = {'walkfs', 'walk', 'hash', 'yara', 'find', 'scrape', 'carve', 'envfile'}
    if not os.getenv('FUNCTIONS'):
        names = [x for x in names
                 if x.split('.')[-1] not in skip
                 and not x.startswith('example_')
                 and not x.startswith('example_namespace.')]
    names = sorted(set(names))
    manifest['functions'] = names
    for idx, name in enumerate(names, 1):
        print(f'[{idx}/{len(names)}] {name}', flush=True)
        result = run_one(name)
        manifest['runs'].append(result)
        manifest['updated_at'] = utcnow()
        (OUT / 'manifest.json').write_text(json.dumps(manifest, indent=2))
        print(f"  {result['status']}: {result['records']} records", flush=True)
    manifest['finished_at'] = utcnow()
    manifest['failed_functions'] = failed = sum(
        x['status'] not in ('ok', 'empty') for x in manifest['runs'])
    (OUT / 'manifest.json').write_text(json.dumps(manifest, indent=2))
    print(f'Finished: {len(names)} functions; {failed} errors; manifest at {OUT}/manifest.json')
    # Individual plugins are best-effort: their errors and stderr are already
    # retained in the manifest and logs. Do not discard every successful JSONL
    # result because one discovered plugin was incompatible with the target.
    # Operators that require all plugins to succeed can opt back into strict mode.
    return 1 if failed and os.getenv('FAIL_ON_PLUGIN_ERROR') == '1' else 0


if __name__ == '__main__':
    sys.exit(main())
