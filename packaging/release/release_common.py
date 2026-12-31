#!/usr/bin/env python3
"""Shared deterministic archive, hashing and JSON helpers for release packaging."""
from __future__ import annotations

import gzip
import hashlib
import json
import stat
import tarfile
import zipfile
from pathlib import Path

FIXED_ARCHIVE_TIME = (1980, 1, 1, 0, 0, 0)
EXCLUDED_FROM_PAYLOAD = {"manifest.json", "sbom.cdx.json", "SHA256SUMS"}
METADATA_FILES = {"manifest.json", "sbom.cdx.json", "SHA256SUMS"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")


def normalize_text_bytes(data: bytes) -> bytes:
    """Normalize CRLF/CR to LF for bundle text inputs independent of Git checkout settings."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def copy_normalized_text(source: Path, destination: Path) -> None:
    """Copy a repository text input into a bundle with LF line endings."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(normalize_text_bytes(source.read_bytes()))


def bundle_files(bundle: Path) -> list[tuple[str, Path]]:
    entries: list[tuple[str, Path]] = []
    for path in bundle.rglob("*"):
        if path.is_file():
            entries.append((path.relative_to(bundle).as_posix(), path))
    entries.sort(key=lambda item: item[0])
    return entries


def executable_relpaths(inputs: dict, platform: dict, native_names: list[str]) -> set[str]:
    """Files that need an executable mode in Unix tarballs."""
    result: set[str] = set()
    suffix = platform.get("executableSuffix", "")
    for app in inputs["applications"]:
        result.add(f"{app['id']}/{app['executable']}{suffix}")
        for name in native_names:
            result.add(f"{app['id']}/{name}")
    if platform.get("os") != "windows":
        for item in inputs.get("bundleTools", []):
            if item.get("executable"):
                result.add(item["target"])
    return result


def archive_mode(relative: str, os_name: str, executable_paths: set[str]) -> int:
    if os_name != "windows" and relative in executable_paths:
        return 0o755
    return 0o644


def write_zip(bundle: Path, bundle_name: str, zip_path: Path, modes: dict[str, int] | None = None) -> None:
    """Write a deterministic ZIP with sorted entries and fixed timestamps."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    modes = modes or {}
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        for relative, path in bundle_files(bundle):
            mode = modes.get(relative, 0o644)
            info = zipfile.ZipInfo(f"{bundle_name}/{relative}", date_time=FIXED_ARCHIVE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.create_system = 3
            archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def write_tar_gz(bundle: Path, bundle_name: str, tar_path: Path, modes: dict[str, int] | None = None) -> None:
    """Write a deterministic gzip-compressed POSIX tar with fixed ownership and timestamps."""
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    modes = modes or {}
    files = bundle_files(bundle)
    directories = sorted({
        parent.as_posix()
        for relative, _ in files
        for parent in [Path(bundle_name)] + [Path(bundle_name) / Path(*Path(relative).parts[:i]) for i in range(1, len(Path(relative).parts))]
    })
    with tar_path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for directory in directories:
                    info = tarfile.TarInfo(directory)
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.pax_headers = {}
                    archive.addfile(info)
                for relative, path in files:
                    info = tarfile.TarInfo(f"{bundle_name}/{relative}")
                    info.size = path.stat().st_size
                    info.mtime = 0
                    info.mode = modes.get(relative, 0o644)
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.pax_headers = {}
                    with path.open("rb") as stream:
                        archive.addfile(info, stream)


def write_archive(bundle: Path, bundle_name: str, archive_path: Path, archive_format: str,
                  modes: dict[str, int] | None = None) -> None:
    if archive_format == "zip":
        write_zip(bundle, bundle_name, archive_path, modes)
    elif archive_format == "tar.gz":
        write_tar_gz(bundle, bundle_name, archive_path, modes)
    else:
        raise ValueError(f"unsupported archive format: {archive_format}")


def write_sidecar(archive_path: Path) -> str:
    digest = sha256_file(archive_path)
    sidecar = archive_path.parent / (archive_path.name + ".sha256")
    sidecar.write_text(f"{digest}  {archive_path.name}\n", encoding="utf-8", newline="\n")
    return digest
