"""Archive validation, extraction, and collection identification helpers."""

import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath


KAPE_NAME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{6}_(.+?)_KAPE\.zip$", re.I)
ARCHIVE_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".tar")


def safe_host(value):
    """Sanitize a hostname or source label for use in a directory name."""
    value = re.sub(r"[^A-Za-z0-9_.-]", "_", value.strip()).strip("._-")
    if not value or value in (".", ".."):
        raise ValueError("Invalid hostname")
    return value[:120]


def valid_member(name):
    """Validate and normalize an archive member path."""
    path = PurePosixPath(name.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts or not path.parts or ":" in path.parts[0]:
        raise ValueError(f"Unsafe archive path: {name!r}")
    return path


def within(path, root):
    """Return whether a lexical path stays below root."""
    return path.resolve(strict=False).is_relative_to(root.resolve())


def create_tar_links(links, dest):
    """Create validated TAR links after regular files are extracted."""
    hardlinks = []
    for info, path in links:
        target = dest.joinpath(*path.parts)
        if target.exists() or target.is_symlink():
            raise ValueError(f"Duplicate TAR member: {info.name}")
        target.parent.mkdir(parents=True, exist_ok=True)

        link = PurePosixPath(info.linkname.replace("\\", "/"))
        if info.issym():
            if link.is_absolute():
                anchor = dest / path.parts[0] if len(path.parts) > 1 else dest
                resolved = anchor.joinpath(*link.parts[1:])
            else:
                resolved = target.parent.joinpath(*link.parts)
            if not within(resolved, dest):
                raise ValueError(f"Unsafe TAR link: {info.name!r} -> {info.linkname!r}")
            target.symlink_to(os.path.relpath(resolved, target.parent))
        elif info.islnk():
            link_path = valid_member(info.linkname)
            resolved = dest.joinpath(*link_path.parts)
            if not within(resolved, dest):
                raise ValueError(f"Unsafe TAR link: {info.name!r} -> {info.linkname!r}")
            hardlinks.append((target, resolved, info))

    while hardlinks:
        pending = []
        progress = False
        for target, resolved, info in hardlinks:
            if resolved.is_file() or resolved.is_symlink():
                os.link(resolved, target, follow_symlinks=False)
                progress = True
            else:
                pending.append((target, resolved, info))
        if not progress:
            info = pending[0][2]
            raise ValueError(f"Unresolved TAR hard link: {info.name!r} -> {info.linkname!r}")
        hardlinks = pending


def validate_zip(archive, max_files, max_bytes):
    """Validate ZIP members and return normalized files and declared size."""
    files = []
    destinations = set()
    total = 0
    with zipfile.ZipFile(archive) as zip_archive:
        for info in zip_archive.infolist():
            path = valid_member(info.filename)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"Symlink in ZIP: {info.filename}")
            if info.is_dir():
                continue
            key = tuple(path.parts)
            if key in destinations:
                raise ValueError(f"Duplicate ZIP member: {info.filename}")
            destinations.add(key)
            files.append((path, info.file_size))
            total += info.file_size
            if len(files) > max_files or total > max_bytes:
                raise ValueError("Archive extraction limits exceeded")
    return files, total


def find_7zip():
    """Return the first available 7-Zip executable."""
    return next((path for name in ("7zz", "7z", "7za", "7zr")
                 if (path := shutil.which(name))), None)


def extract_zip(archive, dest, max_files, max_bytes):
    """Validate and extract a ZIP with 7-Zip, including Deflate64 archives."""
    files, total = validate_zip(archive, max_files, max_bytes)
    seven_zip = find_7zip()
    if not seven_zip:
        raise RuntimeError("7-Zip executable not found in the container")
    command = [seven_zip, "x", "-bd", "-bb0", "-y", "-aoa", f"-o{dest}", "--", str(archive)]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip().splitlines()
        message = detail[-1] if detail else "unknown error"
        raise ValueError(f"7-Zip extraction failed ({result.returncode}): {message}")

    expected = {path for path, _ in files}
    actual = set()
    actual_total = 0
    for target in dest.rglob("*"):
        if target.is_symlink() or not (target.is_file() or target.is_dir()):
            raise ValueError(f"Invalid extracted ZIP object: {target.relative_to(dest)!s}")
        if target.is_file():
            relative = PurePosixPath(target.relative_to(dest).as_posix())
            actual.add(relative)
            actual_total += target.stat().st_size
    if actual != expected or actual_total != total:
        raise ValueError("Extracted ZIP inventory does not match validated metadata")
    return len(files), total


def extract_tar(archive, dest, max_files, max_bytes):
    """Validate and extract regular files and confined links from a TAR."""
    links = []
    destinations = set()
    total = count = 0
    with tarfile.open(archive, "r:*") as tar_archive:
        for info in tar_archive:
            path = valid_member(info.name)
            if info.isdir():
                continue
            key = tuple(path.parts)
            if key in destinations:
                raise ValueError(f"Duplicate TAR member: {info.name}")
            destinations.add(key)
            count += 1
            if count > max_files:
                raise ValueError("Archive extraction limits exceeded")
            if info.issym() or info.islnk():
                links.append((info, path))
                continue
            if not info.isfile():
                raise ValueError(f"Unsupported TAR member: {info.name}")
            total += info.size
            if total > max_bytes:
                raise ValueError("Archive extraction limits exceeded")
            target = dest.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tar_archive.extractfile(info) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
    create_tar_links(links, dest)
    return count, total


def unpack(archive, dest, max_files, max_bytes):
    """Safely extract a supported archive and return its count and size."""
    if zipfile.is_zipfile(archive):
        return extract_zip(archive, dest, max_files, max_bytes)
    if tarfile.is_tarfile(archive):
        return extract_tar(archive, dest, max_files, max_bytes)
    raise ValueError("Not a supported ZIP/TAR archive")


def detect(path, evidence_root=None, hostname_override=None):
    """Identify a collection as KAPE or UAC and derive its host label."""
    name = path.name
    match = KAPE_NAME.match(name)
    if match:
        return "kape", safe_host(match.group(1))
    if path.is_file() and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zip_archive:
            names = [entry.filename.lower() for entry in zip_archive.infolist()[:50000]]
        if any(re.search(r"(^|/)c/(windows|users|\$extend)(/|$)", entry) for entry in names):
            return "kape", safe_host(path.stem)
        if any("uac" in entry or "live_response" in entry for entry in names[:100]):
            return "uac", safe_host(path.stem)
    if path.is_file() and tarfile.is_tarfile(path):
        stem = re.sub(r"(?i)(\.tar\.gz|\.tgz|\.tar\.xz|\.tar\.bz2|\.tar)$", "", name)
        return "uac", safe_host(stem)
    if path.is_dir():
        default = "unknown-kape" if (path / "C").is_dir() else "unknown-uac"
        host = hostname_override or (default if path == evidence_root else path.name)
        return ("kape" if (path / "C").is_dir() else "uac"), safe_host(host)
    raise ValueError(f"Cannot identify collection: {path}")


def output_name(source, host):
    """Return a stable extension-free output directory name."""
    name = source.name or host
    for suffix in ARCHIVE_SUFFIXES:
        if name.lower().endswith(suffix):
            name = name[:-len(suffix)]
            break
    return safe_host(name)
