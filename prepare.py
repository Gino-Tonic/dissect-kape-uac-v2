#!/usr/bin/env python3
"""Detect collection archive, safely unpack, and invoke Dissect exporter."""
import json, os, re, shutil, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path, PurePosixPath

EVIDENCE = Path('/evidence')
OUTPUT = Path('/output')
MAX_FILES = int(os.getenv('MAX_FILES', '1000000'))
MAX_BYTES = int(os.getenv('MAX_UNPACK_BYTES', str(200 * 1024**3)))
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

def choose_source():
    explicit = os.getenv('SOURCE', '').strip()
    if explicit:
        p = EVIDENCE / explicit
        if not p.resolve().is_relative_to(EVIDENCE.resolve()): raise ValueError('SOURCE must be within /evidence')
        if not p.exists(): raise FileNotFoundError(p)
        return p
    files = [p for p in EVIDENCE.iterdir() if p.is_file() and (zipfile.is_zipfile(p) or tarfile.is_tarfile(p))]
    if len(files) == 1: return files[0]
    if len(files) > 1: raise ValueError('Multiple archives found: set SOURCE=archive-name')
    return EVIDENCE

def main():
    source = choose_source()
    kind, host = detect(source)
    host = safe_host(os.getenv('HOSTNAME_OVERRIDE') or host)
    if host.startswith('unknown-'):
        raise ValueError('Cannot determine hostname for unpacked collection; set HOSTNAME_OVERRIDE')
    dest = OUTPUT / host
    if dest.exists() and (dest / 'manifest.json').exists() and os.getenv('OVERWRITE') != '1':
        raise ValueError(f'{dest} already contains a manifest; set OVERWRITE=1 to rerun')
    (dest / 'jsonl').mkdir(parents=True, exist_ok=True)
    (dest / 'logs').mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='dissect-evidence-') as tmp:
        if source.is_file():
            target = Path(tmp) / 'collection'; target.mkdir()
            count, size = unpack(source, target)
            print(f'Extracted {count} files ({size} bytes) from {source.name}', flush=True)
            # Collapse single enclosing directory, common for exported collections.
            children = [p for p in target.iterdir() if p.name not in ('__MACOSX',)]
            if len(children) == 1 and children[0].is_dir() and not (target / 'C').exists():
                target = children[0]
        else:
            target = source
        meta = {'collection': kind, 'hostname': host, 'source': str(source), 'extracted': source.is_file()}
        (dest / 'source.json').write_text(json.dumps(meta, indent=2))
        env = dict(os.environ, TARGET=str(target), OUTPUT=str(dest), COLLECTION=kind)
        print(f'Collection={kind} hostname={host} target={target} output={dest}', flush=True)
        return subprocess.call([sys.executable, '/work/parse.py'], env=env)

if __name__ == '__main__':
    try: sys.exit(main())
    except Exception as e:
        print(f'Preparation failed: {e}', file=sys.stderr)
        sys.exit(2)
