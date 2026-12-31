#!/usr/bin/env python3
"""Verify all packaged v1.0.0 artifacts and emit the aggregate release manifest and checksums."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

from release_common import copy_normalized_text, load_json, sha256_file, write_json

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_VERSION = "1.0.0"


def fail(message: str) -> None:
    raise SystemExit("error: " + message)


def read_manifest_from_archive(archive_path: Path) -> dict:
    name = archive_path.name.lower()
    prefix = archive_path.name[:-len(".tar.gz")] if name.endswith(".tar.gz") else archive_path.name[:-len(".zip")]
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive_path) as archive:
            candidates = [entry for entry in archive.namelist() if entry.count("/") == 1 and entry.endswith("/manifest.json")]
            if len(candidates) != 1:
                fail(f"{archive_path.name}: expected exactly one top-level manifest.json, got {candidates}")
            return json.loads(archive.read(candidates[0]).decode("utf-8"))
    if name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as archive:
            candidates = [member for member in archive.getmembers() if member.isfile() and member.name.count("/") == 1 and member.name.endswith("/manifest.json")]
            if len(candidates) != 1:
                fail(f"{archive_path.name}: expected exactly one top-level manifest.json, got {[m.name for m in candidates]}")
            stream = archive.extractfile(candidates[0])
            if stream is None:
                fail(f"{archive_path.name}: cannot read manifest.json")
            return json.loads(stream.read().decode("utf-8"))
    fail(f"unsupported artifact extension: {archive_path.name}")


def verify_sidecar(archive_path: Path) -> str:
    import re
    sidecar = archive_path.parent / (archive_path.name + ".sha256")
    if not sidecar.is_file():
        fail(f"missing sidecar: {sidecar.name}")
    match = re.match(r"^([0-9a-f]{64})  (.+)$", sidecar.read_text(encoding="utf-8").strip())
    if not match or match.group(2) != archive_path.name:
        fail(f"malformed sidecar: {sidecar.name}")
    actual = sha256_file(archive_path)
    if match.group(1) != actual:
        fail(f"sidecar hash mismatch for {archive_path.name}")
    return actual


def expected_assets(version: str) -> list[dict]:
    return [
        {"file": f"tsubasa-sharp-{version}-win-x64.zip", "rid": "win-x64", "platform": "windows", "arch": "x64", "kind": "portable-release-archive"},
        {"file": f"tsubasa-sharp-{version}-linux-x64.tar.gz", "rid": "linux-x64", "platform": "linux", "arch": "x64", "kind": "portable-release-archive"},
        {"file": f"tsubasa-sharp-{version}-linux-arm64.tar.gz", "rid": "linux-arm64", "platform": "linux", "arch": "arm64", "kind": "portable-release-archive"},
        {"file": f"tsubasa-sharp-{version}-osx-x64.tar.gz", "rid": "osx-x64", "platform": "macos", "arch": "x64", "kind": "portable-release-archive"},
        {"file": f"tsubasa-sharp-{version}-osx-arm64.tar.gz", "rid": "osx-arm64", "platform": "macos", "arch": "arm64", "kind": "portable-release-archive"},
        {"file": f"tsubasa-sharp-{version}-android-preview.zip", "rid": "android", "platform": "android", "arch": "arm64-v8a+x86_64", "kind": "android-preview-artifact"},
        {"file": f"tsubasa-sharp-{version}-ios-simulator-unsigned.zip", "rid": "iossimulator-arm64", "platform": "ios", "arch": "arm64", "kind": "ios-simulator-unsigned-artifact"},
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", required=True, type=Path)
    parser.add_argument("--version", default=EXPECTED_VERSION)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    if args.version != EXPECTED_VERSION:
        fail(f"this index targets release {EXPECTED_VERSION}, got --version {args.version}")
    dist = args.dist.expanduser().resolve()
    if not dist.is_dir():
        fail(f"dist directory not found: {dist}")
    expected = expected_assets(args.version)
    present_archives = sorted(path.name for path in dist.iterdir() if path.is_file() and path.name.endswith((".zip", ".tar.gz")))
    expected_names = sorted(item["file"] for item in expected)
    if present_archives != expected_names:
        fail(f"artifact set mismatch: missing={sorted(set(expected_names) - set(present_archives))} extra={sorted(set(present_archives) - set(expected_names))}")
    assets = []
    for item in expected:
        archive_path = dist / item["file"]
        archive_hash = verify_sidecar(archive_path)
        manifest = read_manifest_from_archive(archive_path)
        if manifest.get("name") != "tsubasa-sharp" or manifest.get("version") != args.version:
            fail(f"{item['file']}: manifest name/version does not match {args.version}")
        if manifest.get("runtimeIdentifier") != item["rid"] or manifest.get("kind") != item["kind"]:
            fail(f"{item['file']}: manifest RID/kind mismatch")
        source = manifest.get("source", {})
        if source.get("dirty") is not False:
            fail(f"{item['file']}: manifest records a dirty source tree")
        if source.get("commit") != args.expected_commit:
            fail(f"{item['file']}: manifest commit {source.get('commit')} does not match {args.expected_commit}")
        signing = manifest.get("signing", {})
        if item["platform"] == "android":
            if signing.get("releaseSigned") is not False or signing.get("kind") != "android-debug-signature" or manifest.get("runtimeVerified") is not False:
                fail(f"{item['file']}: Android preview artifact has unexpected signing/runtime metadata")
            signing_label = "android-debug-signature (not release-signed, not Play-ready)"
            validation = "CI build, APK static checks, and pinned native-library checks; no device or emulator runtime"
        elif item["platform"] == "ios":
            if signing.get("releaseSigned") is not False or signing.get("appleProvisioned") is not False or manifest.get("runtimeVerified") is not False:
                fail(f"{item['file']}: iOS simulator artifact has unexpected signing/runtime metadata")
            signing_label = "unsigned simulator build (no Apple signing, provisioning profile or device IPA)"
            validation = "CI managed tests and unsigned simulator build/static bundle checks; no device or simulator runtime"
        else:
            if manifest.get("kind") != "portable-release-archive":
                fail(f"{item['file']}: unexpected desktop archive kind")
            signing_label = "unsigned portable archive with optional C# ServerHost service management (no code signing, notarization or signed installer)"
            validation = "platform packaging job plus packaged smoke (help, config, manifest/SBOM/archive checks, service README/help validation and local QUIC loopback); service management commands are not installed or started"
        assets.append({
            "file": item["file"],
            "sha256": archive_hash,
            "bytes": archive_path.stat().st_size,
            "kind": item["kind"],
            "runtimeIdentifier": item["rid"],
            "platform": item["platform"],
            "architecture": item["arch"],
            "signing": signing_label,
            "runtimeVerified": manifest.get("runtimeVerified", "not_applicable_for_host_cli_tests"),
            "qualification": validation,
            "sourceCommit": source["commit"],
        })
    for source_name, target_name in (("LICENSE", "LICENSE"), ("THIRD-PARTY-NOTICES.md", "THIRD-PARTY-NOTICES.md")):
        copy_normalized_text(REPO_ROOT / source_name, dist / target_name)
    release_manifest = {
        "schemaVersion": 1,
        "kind": "tsubasa-sharp-release-candidate-index",
        "name": "tsubasa-sharp",
        "version": args.version,
        "source": {"commit": args.expected_commit, "dirty": False},
        "taggedRelease": False,
        "publishedRelease": False,
        "signing": {
            "desktopPortableArchives": "none; SHA-256 checksums only; unsigned CLI/ServerHost/Desktop archives; optional C# ServerHost service management commands are documented and not installed",
            "android": "debug-signed preview APK; not release-signed or Play-ready",
            "ios": "unsigned simulator preview app; no Apple signing, provisioning or device IPA",
        },
        "licenses": ["LICENSE", "THIRD-PARTY-NOTICES.md"],
        "assets": assets,
        "qualification": {
            "desktop": "Loopback smoke verifies CLI/ServerHost basic commands and QUIC-STREAM/1 only; Desktop GUI is packaged and statically verified, not launched by smoke; no device/TUN/root privilege qualification is claimed.",
            "mobile": "Android and iOS preview artifacts are separately labeled; no device/emulator runtime, release signing, store upload or production qualification is claimed.",
        },
        "notes": [
            "This index is produced by the v1.0.0 packaging pipeline; artifact jobs must pass before this job runs.",
            "Tagging and publishing are maintainer release actions and are not performed automatically by this script.",
        ],
    }
    write_json(dist / "release-manifest.json", release_manifest)
    checksums = []
    for path in sorted(dist.iterdir(), key=lambda entry: entry.name):
        if path.is_file() and path.name != "SHA256SUMS":
            checksums.append(f"{sha256_file(path)}  {path.name}")
    (dist / "SHA256SUMS").write_bytes(("\n".join(checksums) + "\n").encode("utf-8"))
    print(f"release manifest: {dist / 'release-manifest.json'}")
    print(f"assets: {len(assets)}")
    print(f"checksums: {dist / 'SHA256SUMS'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
