#!/usr/bin/env python3
"""Download, verify, and stage the pinned MsQuic 2.6.5 OpenSSL runtime.

The manifest in native/msquic/manifest.json is the source of truth: every
archive (or single-file release asset) and every extracted native binary has a
pinned size and SHA-256. Only explicitly named members are read from the
archive; no archive paths are extracted to disk. Source-build artifacts (Android
and iOS) have no download URL for a prebuilt binary: build them from the pinned
inputs in docs/legal/msquic-PROVENANCE.md and pass the locally built file with --archive so it is
verified before staging. --fetch-android-sources downloads and verifies the two
pinned source tarballs (MsQuic tag archive and OpenSSL commit archive) into the
cache directory for scripts/ci/build-msquic-android.sh; the iOS build script
downloads and verifies the same sources itself.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import platform
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "native" / "msquic" / "manifest.json"
DEFAULT_CACHE = ROOT / "tmp" / "native-supply-cache"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
STAGE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
CHUNK_SIZE = 1024 * 1024


class StageError(RuntimeError):
    pass


def require_sha(value: Any, where: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value.lower()):
        raise StageError(f"{where}: expected a 64-character SHA-256")
    return value.lower()


def require_size(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise StageError(f"{where}: expected a positive integer size")
    return value


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def normalize_member(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise StageError(f"cannot read manifest {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise StageError(f"invalid JSON in manifest {path}: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        raise StageError(f"{path}: unsupported manifest schema")
    for key in ("component", "version", "tlsProvider"):
        if not isinstance(manifest.get(key), str) or not manifest[key]:
            raise StageError(f"{path}: missing string field {key}")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        raise StageError(f"{path}: missing artifacts")
    for rid, artifact in artifacts.items():
        where = f"{path}: artifacts.{rid}"
        if not isinstance(artifact, dict):
            raise StageError(f"{where}: expected an object")
        if artifact.get("kind") not in ("nuget", "deb", "file", "source-build"):
            raise StageError(f"{where}.kind: expected nuget, deb, file or source-build")
        url = artifact.get("url")
        if not isinstance(url, str):
            raise StageError(f"{where}.url: expected a string")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise StageError(f"{where}.url: expected an https URL")
        require_size(artifact.get("size"), f"{where}.size")
        require_sha(artifact.get("sha256"), f"{where}.sha256")
        if not isinstance(artifact.get("license"), str) or not artifact["license"]:
            raise StageError(f"{where}.license: expected a string")
        members = artifact.get("members")
        if not isinstance(members, dict) or not members:
            raise StageError(f"{where}.members: expected a non-empty object")
        for member, expected in members.items():
            if (
                not isinstance(member, str)
                or not member
                or member.startswith("/")
                or "\\" in member
                or ".." in member.split("/")
            ):
                raise StageError(f"{where}.members: unsafe member path {member!r}")
            if not isinstance(expected, dict):
                raise StageError(f"{where}.members.{member}: expected an object")
            require_size(expected.get("size"), f"{where}.members.{member}.size")
            require_sha(expected.get("sha256"), f"{where}.members.{member}.sha256")
        if artifact["kind"] == "file":
            # A file artifact is a single verified download (for example a GitHub
            # release asset). Its only member must be the asset filename in the URL.
            if len(members) != 1:
                raise StageError(f"{where}.members: file artifact must list exactly one member")
            member_name = next(iter(members))
            asset_name = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1]
            if member_name != asset_name:
                raise StageError(
                    f"{where}.members: file artifact member {member_name!r} must match URL filename {asset_name!r}"
                )
        stage = artifact.get("stage")
        if not isinstance(stage, list) or not stage:
            raise StageError(f"{where}.stage: expected a non-empty list")
        seen: set[str] = set()
        for index, entry in enumerate(stage):
            if not isinstance(entry, dict):
                raise StageError(f"{where}.stage[{index}]: expected an object")
            name = entry.get("name")
            if not isinstance(name, str) or not STAGE_NAME.fullmatch(name) or name in (".", ".."):
                raise StageError(f"{where}.stage[{index}].name: unsafe stage name {name!r}")
            if name in seen:
                raise StageError(f"{where}.stage: duplicate stage name {name!r}")
            seen.add(name)
            if entry.get("member") not in members:
                raise StageError(f"{where}.stage[{index}].member: not present in members")
        if artifact["kind"] == "source-build":
            if len(stage) != 1 or stage[0]["name"] != stage[0]["member"]:
                raise StageError(f"{where}.stage: source-build requires one stage entry whose name equals its member")
            build = artifact.get("build")
            if not isinstance(build, dict):
                raise StageError(f"{where}.build: source-build requires a build object")
            # Android entries predate the explicit platform field; keep them as Android.
            build_platform = build.get("platform", "android")
            if build_platform == "android":
                for key in ("recipe", "ndk", "cmake", "abi"):
                    if not isinstance(build.get(key), str) or not build[key]:
                        raise StageError(f"{where}.build.{key}: expected a non-empty string")
                api_level = build.get("androidApiLevel")
                if isinstance(api_level, bool) or not isinstance(api_level, int) or api_level <= 0:
                    raise StageError(f"{where}.build.androidApiLevel: expected a positive integer")
            elif build_platform == "ios":
                for key in ("recipe", "script", "sdk", "deploymentTarget", "architecture",
                            "msquicPlatform", "opensslTarget", "linkage"):
                    if not isinstance(build.get(key), str) or not build[key]:
                        raise StageError(f"{where}.build.{key}: expected a non-empty string")
                if build["linkage"] != "static":
                    raise StageError(f"{where}.build.linkage: iOS artifacts must be static archives")
                if build["architecture"] != "arm64":
                    raise StageError(f"{where}.build.architecture: only arm64 is pinned for iOS")
            else:
                raise StageError(f"{where}.build.platform: unsupported source-build platform {build_platform!r}")
            for source_key in ("msquicTarball", "opensslTarball"):
                source = build.get(source_key)
                if not isinstance(source, dict):
                    raise StageError(f"{where}.build.{source_key}: expected an object")
                source_url = source.get("url")
                parsed_source = urllib.parse.urlparse(source_url) if isinstance(source_url, str) else None
                if parsed_source is None or parsed_source.scheme != "https" or not parsed_source.netloc:
                    raise StageError(f"{where}.build.{source_key}.url: expected an https URL")
                require_size(source.get("size"), f"{where}.build.{source_key}.size")
                require_sha(source.get("sha256"), f"{where}.build.{source_key}.sha256")
    return manifest


def detect_rid() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    prefix = {"windows": "win", "linux": "linux", "darwin": "osx"}.get(system)
    if prefix is None or arch is None:
        raise StageError(f"unsupported host {system}/{machine}; pass --rid explicitly")
    return f"{prefix}-{arch}"


def resolve_rid(manifest: dict[str, Any], requested: str) -> str:
    rid = detect_rid() if requested in ("", "auto") else requested
    if rid not in manifest["artifacts"]:
        supported = ", ".join(sorted(manifest["artifacts"]))
        gap = manifest.get("notSupplied", {}).get(rid)
        detail = f"; {gap}" if gap else ""
        raise StageError(f"no pinned MsQuic artifact for {rid} (available: {supported}){detail}")
    return rid


def iter_ar(data: bytes):
    if not data.startswith(b"!<arch>\n"):
        raise StageError("not an ar archive")
    position = 8
    while position < len(data):
        if position + 60 > len(data):
            raise StageError("truncated ar header")
        header = data[position:position + 60]
        position += 60
        name = header[:16].decode("ascii", errors="replace").strip()
        if name.endswith("/"):
            name = name[:-1]
        size_text = header[48:58].decode("ascii", errors="replace").strip()
        if not size_text.isdigit():
            raise StageError("invalid ar member size")
        size = int(size_text)
        if position + size > len(data):
            raise StageError("truncated ar member")
        body = data[position:position + size]
        position += size + (size & 1)
        yield name, body


def read_members(kind: str, archive_path: Path, member_names: list[str]) -> dict[str, bytes]:
    if kind == "nuget":
        try:
            with zipfile.ZipFile(archive_path) as archive:
                result: dict[str, bytes] = {}
                for name in member_names:
                    try:
                        result[name] = archive.read(name)
                    except KeyError as exc:
                        raise StageError(f"{archive_path}: missing member {name}") from exc
                return result
        except zipfile.BadZipFile as exc:
            raise StageError(f"{archive_path}: invalid .nupkg zip: {exc}") from exc
    if kind == "deb":
        data = archive_path.read_bytes()
        data_tar = None
        for name, body in iter_ar(data):
            if name.startswith("data.tar"):
                data_tar = body
                break
        if data_tar is None:
            raise StageError(f"{archive_path}: deb has no data.tar member")
        wanted = {normalize_member(name): name for name in member_names}
        found: dict[str, bytes] = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:*") as archive:
                for info in archive.getmembers():
                    normalized = normalize_member(info.name)
                    if normalized in wanted and info.isfile():
                        stream = archive.extractfile(info)
                        if stream is None:
                            raise StageError(f"{archive_path}: cannot read member {info.name}")
                        found[normalized] = stream.read()
        except tarfile.TarError as exc:
            raise StageError(f"{archive_path}: invalid deb data tar: {exc}") from exc
        missing = sorted(wanted.keys() - found.keys())
        if missing:
            raise StageError(f"{archive_path}: missing deb member(s): {', '.join(missing)}")
        return {original: found[normalize_member(original)] for original in member_names}
    if kind == "file":
        # The whole download is the only member; verify_archive already checked its
        # pinned size and SHA-256 before this function is called.
        data = archive_path.read_bytes()
        return {name: data for name in member_names}
    raise StageError(f"unsupported artifact kind {kind}")


def verify_archive(path: Path, artifact: dict[str, Any], label: str) -> None:
    if not path.is_file():
        raise StageError(f"{label}: file does not exist: {path}")
    actual_size = path.stat().st_size
    expected_size = artifact["size"]
    if actual_size != expected_size:
        raise StageError(f"{label}: size mismatch for {path}: got {actual_size}, expected {expected_size}")
    actual_sha = digest_file(path)
    expected_sha = artifact["sha256"].lower()
    if actual_sha != expected_sha:
        raise StageError(f"{label}: SHA-256 mismatch for {path}: got {actual_sha}, expected {expected_sha}")


def archive_name(artifact: dict[str, Any]) -> str:
    parsed = urllib.parse.urlparse(artifact["url"])
    name = Path(parsed.path).name
    if not name or name in (".", ".."):
        raise StageError(f"manifest URL has no usable archive filename: {artifact['url']}")
    return name


def download_archive(url: str, destination: Path, timeout: float) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "Lingran-native-supply/1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, temporary.open("wb") as output:
            status = getattr(response, "status", None)
            if status is not None and status != 200:
                raise StageError(f"download from {url} returned HTTP {status}")
            while chunk := response.read(CHUNK_SIZE):
                output.write(chunk)
        temporary.replace(destination)
    except StageError:
        temporary.unlink(missing_ok=True)
        raise
    except (OSError, urllib.error.URLError) as exc:
        temporary.unlink(missing_ok=True)
        raise StageError(f"failed to download {url}: {exc}") from exc


def ensure_archive(
    artifact: dict[str, Any],
    cache_dir: Path,
    offline: bool,
    archive_override: str | None,
    timeout: float,
) -> Path:
    if archive_override:
        path = Path(archive_override).expanduser().resolve()
        verify_archive(path, artifact, "supplied archive")
        return path
    path = cache_dir / archive_name(artifact)
    if path.is_file():
        try:
            verify_archive(path, artifact, "cached archive")
            return path
        except StageError as exc:
            if offline:
                raise StageError(f"offline mode: {exc}") from exc
            print(f"warning: cached archive failed verification; downloading again: {exc}", file=sys.stderr)
            path.unlink()
    if offline:
        raise StageError(f"offline mode: pinned archive is not cached at {path}")
    print(f"downloading {artifact['url']}", file=sys.stderr)
    download_archive(artifact["url"], path, timeout)
    verify_archive(path, artifact, "downloaded archive")
    return path


def fetch_android_sources(
    manifest: dict[str, Any],
    cache_dir: Path,
    offline: bool,
    timeout: float,
) -> None:
    artifacts = manifest["artifacts"]
    required = ("android-arm64", "android-x64")
    for rid in required:
        if rid not in artifacts:
            raise StageError(f"missing pinned artifact for {rid}")
        if artifacts[rid]["kind"] != "source-build":
            raise StageError(f"{rid}: expected a source-build artifact")
    reference = artifacts[required[0]]["build"]
    for rid in required[1:]:
        other = artifacts[rid]["build"]
        for key in ("msquicTarball", "opensslTarball"):
            if reference[key] != other[key]:
                raise StageError(f"{rid}: {key} pin differs from {required[0]}")
    for key in ("msquicTarball", "opensslTarball"):
        path = ensure_archive(reference[key], cache_dir, offline, None, timeout)
        print(f"{key}={path.as_posix()}")


def stage(
    manifest: dict[str, Any],
    rid: str,
    out_dir: Path,
    cache_dir: Path,
    offline: bool,
    archive_override: str | None,
    timeout: float,
) -> int:
    artifact = manifest["artifacts"][rid]
    members = artifact["members"]
    needed = sorted({entry["member"] for entry in artifact["stage"]})
    if artifact["kind"] == "source-build":
        if not archive_override:
            raise StageError(
                f"{rid}: source-build artifact {artifact['stage'][0]['name']} has no prebuilt download; "
                f"build it from the pinned sources using {artifact['build']['recipe']} and pass --archive <built file>"
            )
        built_path = Path(archive_override).expanduser().resolve()
        verify_archive(built_path, artifact, "supplied source-build artifact")
        member_bytes = {needed[0]: built_path.read_bytes()}
    else:
        archive_path = ensure_archive(artifact, cache_dir, offline, archive_override, timeout)
        member_bytes = read_members(artifact["kind"], archive_path, needed)
    verified: dict[str, bytes] = {}
    for member in needed:
        data = member_bytes[member]
        expected = members[member]
        if len(data) != expected["size"]:
            raise StageError(
                f"{rid}: member {member} size mismatch: got {len(data)}, expected {expected['size']}"
            )
        actual = digest(data)
        if actual != expected["sha256"].lower():
            raise StageError(
                f"{rid}: member {member} SHA-256 mismatch: got {actual}, expected {expected['sha256'].lower()}"
            )
        verified[member] = data
    out_dir.mkdir(parents=True, exist_ok=True)
    resolved_out = out_dir.resolve()
    staged_records = []
    for entry in artifact["stage"]:
        data = verified[entry["member"]]
        destination = out_dir / entry["name"]
        try:
            destination.resolve().relative_to(resolved_out)
        except ValueError as exc:
            raise StageError(f"{rid}: refusing to write outside {out_dir}: {destination}") from exc
        destination.write_bytes(data)
        staged_records.append(
            {
                "name": entry["name"],
                "member": entry["member"],
                "size": len(data),
                "sha256": digest(data),
            }
        )
    metadata = {
        "schema": 1,
        "component": manifest["component"],
        "version": manifest["version"],
        "tlsProvider": manifest["tlsProvider"],
        "rid": rid,
        "source": {
            "kind": artifact["kind"],
            "url": artifact["url"],
            "size": artifact["size"],
            "sha256": artifact["sha256"].lower(),
        },
        "license": artifact["license"],
        "licenseFiles": artifact.get("licenseFiles", []),
        "upstream": artifact.get("upstream", {}),
        "staged": staged_records,
    }
    if artifact["kind"] == "source-build":
        metadata["build"] = artifact["build"]
    metadata_path = out_dir / "stage-metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(f"MsQuic {manifest['version']} {manifest['tlsProvider']} runtime staged for {rid}")
    if artifact["kind"] == "source-build":
        print(f"source-build: {artifact['url']} (pinned sources; recipe={artifact['build']['recipe']})")
        print(f"artifact: sha256={artifact['sha256'].lower()}, bytes={artifact['size']} (verified locally built file)")
    else:
        print(f"source: {artifact['url']} (sha256={artifact['sha256'].lower()}, bytes={artifact['size']})")
    for record in staged_records:
        print(f"staged: {out_dir / record['name']} (sha256={record['sha256']}, bytes={record['size']})")
    print(f"metadata: {metadata_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--rid",
        default="auto",
        help="Target RID (default: auto-detect; e.g. win-x64, linux-x64)",
    )
    parser.add_argument("--out-dir", type=Path, help="Directory for staged native files and stage-metadata.json")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--offline", action="store_true", help="Use only a verified cached or supplied archive")
    parser.add_argument(
        "--archive",
        help="Use a pre-downloaded archive, or for a source-build RID the locally built file (still verified against pinned SHA-256)",
    )
    parser.add_argument("--timeout", type=float, default=120.0, help="Download timeout in seconds")
    parser.add_argument(
        "--check-manifest",
        action="store_true",
        help="Validate the manifest and print pinned artifacts without network access or writes",
    )
    parser.add_argument(
        "--fetch-android-sources",
        action="store_true",
        help="Download and verify the pinned MsQuic and OpenSSL source tarballs for the source-build Android entries",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        if args.check_manifest and args.fetch_android_sources:
            raise StageError("--check-manifest and --fetch-android-sources are mutually exclusive")
        if args.check_manifest:
            print(f"manifest ok: {manifest['component']} {manifest['version']} ({manifest['tlsProvider']})")
            for rid in sorted(manifest["artifacts"]):
                artifact = manifest["artifacts"][rid]
                names = ", ".join(entry["name"] for entry in artifact["stage"])
                print(f"  {rid}: {artifact['kind']} sha256={artifact['sha256'].lower()} -> {names}")
            for rid, reason in sorted(manifest.get("notSupplied", {}).items()):
                print(f"  not supplied: {rid}: {reason}")
            return 0
        if args.fetch_android_sources:
            fetch_android_sources(manifest, args.cache_dir, args.offline, args.timeout)
            return 0
        if args.out_dir is None:
            raise StageError("--out-dir is required unless --check-manifest is used")
        rid = resolve_rid(manifest, args.rid)
        return stage(manifest, rid, args.out_dir, args.cache_dir, args.offline, args.archive, args.timeout)
    except StageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
