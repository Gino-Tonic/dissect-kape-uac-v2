#!/usr/bin/env python3
"""Continuously detect collection archives, safely unpack, and invoke Dissect."""
import json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, zipfile
from pathlib import Path, PurePosixPath

EVIDENCE = Path(os.getenv('RAW_EVIDENCE', '/raw_evidence'))
OUTPUT = Path(os.getenv('PROCESSED_EVIDENCE', '/processed_jsonl_evidence'))
MAX_FILES = int(os.getenv('MAX_FILES', '1000000'))
MAX_BYTES = int(os.getenv('MAX_UNPACK_BYTES', str(200 * 1024**3)))
POLL_SECONDS = max(1.0, float(os.getenv('POLL_SECONDS', '10')))
KAPE_NAME = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{6}_(.+?)_KAPE\.zip$', re.I)

def safe_host(s):
    s = re.sub(r'[^A-Za-z0-9_.-]', '_', s.strip()).strip('._-')
    if not s or s in ('.', '..'): raise ValueError('Invalid hostname')
    return s[:120]

def valid_member(name):
    p = PurePosixPath(name.replace('\\', '/'))
    if p.is_absolute() or '..' in p.parts or not p.parts or ':' in p.parts[0]:
        raise ValueError(f'Unsafe archive path: {name!r}')
    return p

def within(path, root):
    """Return whether a lexical path stays below root (neither need exist)."""
    return path.resolve(strict=False).is_relative_to(root.resolve())

def create_tar_links(links, dest):
    """Create validated TAR links after regular files have been extracted."""
    hardlinks = []
    for info, p in links:
        target = dest.joinpath(*p.parts)
        if target.exists() or target.is_symlink():
            raise ValueError(f'Duplicate TAR member: {info.name}')
        target.parent.mkdir(parents=True, exist_ok=True)

        link = PurePosixPath(info.linkname.replace('\\', '/'))
        if info.issym():
            if link.is_absolute():
                # UAC uses an enclosing root such as "[root]". Anchor absolute
                # target paths there, rather than at the container's real /.
                anchor = dest / p.parts[0] if len(p.parts) > 1 else dest
                resolved = anchor.joinpath(*link.parts[1:])
            else:
                resolved = target.parent.joinpath(*link.parts)
            if not within(resolved, dest):
                raise ValueError(f'Unsafe TAR link: {info.name!r} -> {info.linkname!r}')
            # Store a relative link so it remains confined when the temporary
            # extraction directory is moved or inspected elsewhere.
            target.symlink_to(os.path.relpath(resolved, target.parent))
        elif info.islnk():
            link_path = valid_member(info.linkname)
            resolved = dest.joinpath(*link_path.parts)
            if not within(resolved, dest):
                raise ValueError(f'Unsafe TAR link: {info.name!r} -> {info.linkname!r}')
            hardlinks.append((target, resolved, info))

    # Hard-link targets can themselves occur later in the archive. Retry until
    # all chains resolve, or reject links whose targets were never collected.
    while hardlinks:
        pending = []
        progress = False
        for target, resolved, info in hardlinks:
            if resolved.is_file() or resolved.is_symlink():
                # TAR hard links refer to archive entries, including symlink
                # entries. Do not dereference the source symlink here.
                os.link(resolved, target, follow_symlinks=False)
                progress = True
            else:
                pending.append((target, resolved, info))
        if not progress:
            info = pending[0][2]
            raise ValueError(f'Unresolved TAR hard link: {info.name!r} -> {info.linkname!r}')
        hardlinks = pending

def unpack(archive, dest):
    total = count = 0
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                p = valid_member(info.filename)
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError(f'Symlink in ZIP: {info.filename}')
                if info.is_dir(): continue
                count += 1; total += info.file_size
                if count > MAX_FILES or total > MAX_BYTES: raise ValueError('Archive extraction limits exceeded')
                target = dest.joinpath(*p.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, target.open('wb') as dst: shutil.copyfileobj(src, dst)
    elif tarfile.is_tarfile(archive):
        links = []
        with tarfile.open(archive, 'r:*') as t:
            for info in t:
                p = valid_member(info.name)
                if info.isdir(): continue
                if info.issym() or info.islnk():
                    count += 1
                    if count > MAX_FILES: raise ValueError('Archive extraction limits exceeded')
                    links.append((info, p))
                    continue
                if not info.isfile(): raise ValueError(f'Unsupported TAR member: {info.name}')
                count += 1; total += info.size
                if count > MAX_FILES or total > MAX_BYTES: raise ValueError('Archive extraction limits exceeded')
                target = dest.joinpath(*p.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with t.extractfile(info) as src, target.open('wb') as dst: shutil.copyfileobj(src, dst)
        create_tar_links(links, dest)
    else:
        raise ValueError('Not a supported ZIP/TAR archive')
    return count, total

def detect(path):
    name = path.name
    match = KAPE_NAME.match(name)
    if match: return 'kape', safe_host(match.group(1))
    if path.is_file() and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = [x.filename.lower() for x in z.infolist()[:50000]]
        if any(re.search(r'(^|/)c/(windows|users|\$extend)(/|$)', x) for x in names):
            return 'kape', safe_host(path.stem)
        if any('uac' in x or 'live_response' in x for x in names[:100]):
            return 'uac', safe_host(path.stem)
    if path.is_file() and tarfile.is_tarfile(path):
        return 'uac', safe_host(re.sub(r'(?i)(\.tar\.gz|\.tgz|\.tar\.xz|\.tar\.bz2|\.tar)$', '', name))
    if path.is_dir():
        if (path / 'C').is_dir(): return 'kape', safe_host(path.name if path != EVIDENCE else os.getenv('HOSTNAME_OVERRIDE', 'unknown-kape'))
        return 'uac', safe_host(path.name if path != EVIDENCE else os.getenv('HOSTNAME_OVERRIDE', 'unknown-uac'))
    raise ValueError(f'Cannot identify collection: {path}')

def output_name(source, host):
    """Return a stable, source-specific directory name to avoid host collisions."""
    return safe_host(source.name or host)

def output_is_complete(dest, source):
    """Recognize a completed prior run after a crash before input deletion."""
    try:
        metadata = json.loads((dest / 'source.json').read_text())
        manifest = json.loads((dest / 'manifest.json').read_text())
        return metadata.get('source_name') == source.name and bool(manifest.get('finished_at'))
    except (OSError, ValueError, AttributeError):
        return False

def process(source):
    kind, host = detect(source)
    host = safe_host(os.getenv('HOSTNAME_OVERRIDE') or host)
    final_dest = OUTPUT / output_name(source, host)
    if final_dest.exists():
        if output_is_complete(final_dest, source):
            print(f'Completed output already exists for {source.name}; finishing input removal', flush=True)
            return
        raise ValueError(f'Output already exists: {final_dest}; move it aside to reprocess {source.name}')
    work_dest = Path(tempfile.mkdtemp(prefix=f'.{final_dest.name}.processing-', dir=OUTPUT))
    with tempfile.TemporaryDirectory(prefix='dissect-evidence-') as tmp:
        try:
            target = Path(tmp) / 'collection'; target.mkdir()
            count, size = unpack(source, target)
            print(f'Extracted {count} files ({size} bytes) from {source.name}', flush=True)
            # Collapse single enclosing directory, common for exported collections.
            children = [p for p in target.iterdir() if p.name not in ('__MACOSX',)]
            if len(children) == 1 and children[0].is_dir() and not (target / 'C').exists():
                target = children[0]
            meta = {'collection': kind, 'hostname': host, 'source_name': source.name, 'extracted': True}
            (work_dest / 'source.json').write_text(json.dumps(meta, indent=2))
            env = dict(os.environ, TARGET=str(target), OUTPUT=str(work_dest), COLLECTION=kind)
            print(f'Collection={kind} hostname={host} target={target} output={final_dest}', flush=True)
            rc = subprocess.call([sys.executable, '/work/parse.py'], env=env)
            if rc:
                raise RuntimeError(f'Parser exited with status {rc}')
            work_dest.rename(final_dest)
        except Exception:
            shutil.rmtree(work_dest, ignore_errors=True)
            raise

def archive_signature(path):
    """Cheap signature used to wait until an incoming copy has stopped changing."""
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns

def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    observed = {}
    print(f'Watching {EVIDENCE} for KAPE/UAC archives every {POLL_SECONDS:g}s', flush=True)
    while True:
        present = set()
        for source in sorted(EVIDENCE.iterdir()):
            if (not source.is_file() or source.name.startswith('.')
                    or source.name.lower() == 'readme.md'):
                continue
            present.add(source)
            try:
                signature = archive_signature(source)
            except FileNotFoundError:
                continue
            if observed.get(source) != signature:
                observed[source] = signature
                continue
            try:
                # Identification is deliberately delayed until the file is stable,
                # since ZIP central directories are written at the end of a copy.
                detect(source)
                process(source)
                source.unlink()
                observed.pop(source, None)
                print(f'Processed and removed {source.name}', flush=True)
            except Exception as e:
                print(f'Failed {source.name}: {e}; leaving it for retry', file=sys.stderr, flush=True)
        for missing in set(observed) - present:
            observed.pop(missing, None)
        if os.getenv('RUN_ONCE') == '1':
            return 0
        time.sleep(POLL_SECONDS)

if __name__ == '__main__':
    try: sys.exit(main())
    except KeyboardInterrupt:
        print('Stopped', flush=True)
