#!/usr/bin/env python3
"""Package CI-built Android preview APK or unsigned iOS simulator app with checksums and SBOM."""
from __future__ import annotations

import argparse
import shutil
import stat
import sys
import zipfile
from pathlib import Path

from release_common import (
    EXCLUDED_FROM_PAYLOAD,
    METADATA_FILES,
    bundle_files,
    load_json,
    sha256_bytes,
    sha256_file,
    write_archive,
    write_json,
    write_sidecar,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_VERSION = "1.0.0"


def fail(message: str) -> None:
    raise SystemExit("error: " + message)


def git_state(repo: Path) -> tuple[str, bool]:
    import subprocess
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"], text=True, capture_output=True)
    if head.returncode != 0:
        fail("git rev-parse failed: " + head.stderr.strip())
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"], text=True, capture_output=True)
    if status.returncode != 0:
        fail("git status failed: " + status.stderr.strip())
    return head.stdout.strip(), bool(status.stdout.strip())


def copy_licenses(repo: Path, bundle: Path) -> list[str]:
    mapping = [
        ("LICENSE", "licenses/Tsubasa-Sharp-LICENSE.txt"),
        ("THIRD-PARTY-NOTICES.md", "licenses/THIRD-PARTY-NOTICES.md"),
        ("native/msquic/LICENSE.txt", "licenses/MsQuic-LICENSE.txt"),
        ("native/msquic/OPENSSL-LICENSE.txt", "licenses/OpenSSL-LICENSE.txt"),
        ("native/msquic/THIRD-PARTY-NOTICES.txt", "licenses/MsQuic-THIRD-PARTY-NOTICES.txt"),
        ("native/msquic/PROVENANCE.txt", "licenses/MsQuic-PROVENANCE.txt"),
    ]
    targets = []
    for source, target in mapping:
        destination = bundle / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / source, destination)
        targets.append(target)
    return targets


def write_mobile_sbom(bundle: Path, root_ref: str, root_properties: list[dict], components: list[dict],
                      depends_on: list[str], source_commit: str, source_dirty: bool) -> None:
    app_ref = components[0]["bom-ref"]
    dependency_entries = []
    all_refs = sorted({root_ref} | {component["bom-ref"] for component in components})
    for ref in all_refs:
        dependency_entries.append({
            "ref": ref,
            "dependsOn": sorted(depends_on) if ref == root_ref else ([] if ref != app_ref else sorted(c["bom-ref"] for c in components[1:])),
        })
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        # privacy-scan: allow-next-line domain.url reason="CycloneDX 1.5 public JSON schema identifier"
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "packaging/release/package_mobile.py", "version": "1"}]},
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "tsubasa-sharp",
                "version": EXPECTED_VERSION,
                "licenses": [{"expression": "AGPL-3.0-only"}],
                "properties": root_properties,
            },
            "properties": [
                {"name": "tsubasa:sourceCommit", "value": source_commit},
                {"name": "tsubasa:sourceDirty", "value": "true" if source_dirty else "false"},
            ],
        },
        "components": components,
        "dependencies": dependency_entries,
    }
    write_json(bundle / "sbom.cdx.json", sbom)


def android_package(repo: Path, apk_path: Path, bundle: Path, commit: str, dirty: bool) -> tuple[str, dict]:
    inputs = load_json(repo / "packaging/release/inputs.json")
    version = inputs["release"]["version"]
    if version != EXPECTED_VERSION:
        fail(f"release inputs version {version} does not match package_mobile.py expectation {EXPECTED_VERSION}")
    if not apk_path.is_file():
        fail(f"APK not found: {apk_path}")
    try:
        with zipfile.ZipFile(apk_path) as archive:
            bad = archive.testzip()
            if bad is not None:
                fail(f"APK contains a corrupt entry: {bad}")
            names = set(archive.namelist())
            native_manifest = load_json(repo / "native/msquic/manifest.json")
            native_components = []
            depends = []
            for abi, member in (("arm64-v8a", "lib/arm64-v8a/libmsquic.so"), ("x86_64", "lib/x86_64/libmsquic.so")):
                rid = "android-arm64" if abi == "arm64-v8a" else "android-x64"
                if member not in names:
                    fail(f"APK is missing pinned native entry {member}")
                data = archive.read(member)
                pin = native_manifest["artifacts"][rid]["members"]["libmsquic.so"]
                if len(data) != pin["size"] or sha256_bytes(data) != pin["sha256"].lower():
                    fail(f"APK entry {member} does not match the pinned {rid} MsQuic artifact")
                ref = f"native:msquic:{rid}:{native_manifest['version']}"
                depends.append(ref)
                native_components.append({
                    "type": "library",
                    "bom-ref": ref,
                    "name": "msquic",
                    "version": native_manifest["version"],
                    "supplier": {"name": "Microsoft Corporation"},
                    "licenses": [{"expression": "MIT AND Apache-2.0"}],
                    "hashes": [{"alg": "SHA-256", "content": pin["sha256"].lower()}],
                    "externalReferences": [{"type": "distribution", "url": native_manifest["artifacts"][rid]["url"]}],
                    "properties": [
                        {"name": "tsubasa:runtimeIdentifier", "value": rid},
                        {"name": "tsubasa:sourceKind", "value": "source-build"},
                        {"name": "tsubasa:apkEntry", "value": member},
                    ],
                })
    except zipfile.BadZipFile as exc:
        fail(f"APK is not a readable ZIP archive: {exc}")
    destination = bundle / "apk" / f"tsubasa-sharp-{version}-android-debugsigned.apk"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(apk_path, destination)
    licenses = copy_licenses(repo, bundle)
    notes = [
        "CI-built Android preview APK; debug-signed, not release-signed and not configured for Google Play distribution.",
        "No Android device or emulator runtime verification is claimed.",
        "Loads shared client-v1 configuration from app-private files/l3; missing or invalid configuration fails closed.",
    ]
    readme = (
        f"# Tsubasa-Sharp {version} Android preview artifact\n\n"
        f"Built from source commit `{commit}`.\n\n"
        "- Contains `apk/" + destination.name + "` (package `to.aloen.tsubasasharp`).\n"
        "- **Signing:** debug-signed APK, not release-signed; do not publish it on Google Play.\n"
        "- **Runtime evidence:** build, signature, 16 KB alignment, manifest and pinned native-library checks only; "
        "no device or emulator run is claimed.\n"
        "- **Configuration:** client-v1 files must be provisioned under the app-private `files/l3` directory "
        "(`client.json`, `trust-roots.pem`, optional `secrets/<name>`); missing or invalid configuration fails closed.\n"
        "- **Not included:** signing release, Play upload, provisioning UI, DNS proxy or derived native library source.\n"
        "- `licenses/`, `manifest.json`, `sbom.cdx.json` and `SHA256SUMS` describe this preview artifact.\n"
    )
    (bundle / "README.md").write_text(readme, encoding="utf-8")
    files = []
    for relative, path in bundle_files(bundle):
        if relative in METADATA_FILES:
            continue
        files.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    manifest = {
        "schemaVersion": 1,
        "kind": "android-preview-artifact",
        "name": "tsubasa-sharp",
        "version": version,
        "runtimeIdentifier": "android",
        "platform": "android",
        "architecture": "arm64-v8a+x86_64",
        "source": {"commit": commit, "dirty": dirty},
        "applicationId": "to.aloen.tsubasasharp",
        "signing": {"kind": "android-debug-signature", "releaseSigned": False, "playUploadReady": False},
        "runtimeVerified": False,
        "applications": [{"id": "android-preview", "executable": "apk/" + destination.name, "description": "Android preview APK"}],
        "native": {"msquic": {"version": "2.6.5", "tlsProvider": "OpenSSL", "abis": ["arm64-v8a", "x86_64"]}},
        "licenses": licenses,
        "qualificationNotes": notes,
        "sbom": {"file": "sbom.cdx.json", "format": "CycloneDX", "specVersion": "1.5"},
        "checksums": {"file": "SHA256SUMS", "algorithm": "SHA-256"},
        "files": files,
        "fileCount": len(files),
        "totalBytes": sum(entry["bytes"] for entry in files),
    }
    write_json(bundle / "manifest.json", manifest)
    app_component = {
        "type": "application",
        "bom-ref": "app:android-preview",
        "name": "to.aloen.tsubasasharp",
        "version": version,
        "licenses": [{"expression": "AGPL-3.0-only"}],
        "properties": [
            {"name": "tsubasa:artifact", "value": "apk/" + destination.name},
            {"name": "tsubasa:signing", "value": "android-debug-signature"},
            {"name": "tsubasa:runtimeVerified", "value": "false"},
        ],
    }
    root_properties = [
        {"name": "tsubasa:kind", "value": "android-preview-artifact"},
        {"name": "tsubasa:runtimeIdentifier", "value": "android"},
        {"name": "tsubasa:signing", "value": "android-debug-signature"},
        {"name": "tsubasa:runtimeVerified", "value": "false"},
        {"name": "tsubasa:sourceCommit", "value": commit},
        {"name": "tsubasa:sourceDirty", "value": "true" if dirty else "false"},
    ]
    write_mobile_sbom(bundle, "bundle:tsubasa-sharp@1.0.0:android-preview", root_properties,
                      [app_component] + native_components, ["app:android-preview"] + depends, commit, dirty)
    checksums = []
    for relative, path in bundle_files(bundle):
        if relative == "SHA256SUMS":
            continue
        checksums.append(f"{sha256_file(path)}  {relative}")
    (bundle / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    return "tsubasa-sharp-" + version + "-android-preview", {"runtimeIdentifier": "android", "kind": "android-preview-artifact"}


def ios_package(repo: Path, app_path: Path, bundle: Path, commit: str, dirty: bool) -> tuple[str, dict]:
    inputs = load_json(repo / "packaging/release/inputs.json")
    version = inputs["release"]["version"]
    if version != EXPECTED_VERSION:
        fail(f"release inputs version {version} does not match package_mobile.py expectation {EXPECTED_VERSION}")
    if not app_path.is_dir():
        fail(f"iOS simulator .app bundle not found: {app_path}")
    app_name = app_path.name
    if not app_name.endswith(".app"):
        fail(f"expected a *.app directory, got {app_path}")
    main_exe = app_path / app_name[:-4]
    if not main_exe.is_file():
        fail(f"simulator app executable not found: {main_exe}")
    appex = app_path / "PlugIns" / "TsubasaSharp.Mobile.iOS.Tunnel.appex"
    appex_exe = appex / "TsubasaSharp.Mobile.iOS.Tunnel"
    if not (app_path / "Info.plist").is_file() or not (appex / "Info.plist").is_file() or not appex_exe.is_file():
        fail("simulator app is missing Info.plist, embedded .appex, or its executable")
    header = main_exe.read_bytes()[:4]
    if header != b"\xcf\xfa\xed\xfe":
        fail("simulator app executable is not a 64-bit Mach-O file")
    destination_root = bundle / "app"
    destination_root.mkdir(parents=True, exist_ok=True)
    destination_app = destination_root / app_name
    shutil.copytree(app_path, destination_app, symlinks=False)
    modes: dict[str, int] = {}
    for relative_path in app_path.rglob("*"):
        if not relative_path.is_file():
            continue
        source = relative_path.relative_to(app_path)
        destination_rel = (Path("app") / app_name / source).as_posix()
        mode = relative_path.stat().st_mode
        if relative_path in (main_exe, appex_exe) or relative_path.suffix == ".dylib" or (mode & stat.S_IXUSR):
            modes[destination_rel] = 0o755
        else:
            modes[destination_rel] = 0o644
    licenses = copy_licenses(repo, bundle)
    notes = [
        "CI-built unsigned iossimulator-arm64 app bundle with embedded packet-tunnel .appex.",
        "No Apple code signing, provisioning profile, device build, IPA, App Store upload, or device/simulator runtime is claimed.",
        "Operator must provision shared client-v1 configuration in the App Group container; missing or invalid configuration fails closed.",
    ]
    readme = (
        f"# Tsubasa-Sharp {version} iOS simulator preview artifact (unsigned)\n\n"
        f"Built from source commit `{commit}`.\n\n"
        f"- Contains `app/{app_name}` and embedded `PlugIns/TsubasaSharp.Mobile.iOS.Tunnel.appex`.\n"
        "- **Signing:** unsigned/ad-hoc simulator build only; no Apple Developer signing or provisioning profile.\n"
        "- **Runtime evidence:** managed tests and static bundle/archive verification in CI only; no device or simulator launch is claimed.\n"
        "- **Configuration:** operator-provisioned App Group configuration, trust root and owner-only secret files are required; "
        "missing or invalid configuration fails closed. There is no configuration UI.\n"
        "- **Not included:** signed IPA, device archive, App Store/TestFlight delivery, provisioning profile or notarization.\n"
        "- `licenses/`, `manifest.json`, `sbom.cdx.json` and `SHA256SUMS` describe this preview artifact.\n"
    )
    (bundle / "README.md").write_text(readme, encoding="utf-8")
    files = []
    for relative, path in bundle_files(bundle):
        if relative in METADATA_FILES:
            continue
        files.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    manifest = {
        "schemaVersion": 1,
        "kind": "ios-simulator-unsigned-artifact",
        "name": "tsubasa-sharp",
        "version": version,
        "runtimeIdentifier": "iossimulator-arm64",
        "platform": "ios",
        "architecture": "arm64",
        "source": {"commit": commit, "dirty": dirty},
        "bundleIdentifier": "to.aloen.tsubasasharp",
        "signing": {"kind": "unsigned-simulator", "releaseSigned": False, "appleProvisioned": False},
        "runtimeVerified": False,
        "applications": [{"id": "ios-simulator-preview", "executable": "app/" + app_name, "description": "Unsigned iOS simulator app bundle"}],
        "native": {"msquic": {"version": "2.6.5", "tlsProvider": "OpenSSL", "runtimeIdentifier": "iossimulator-arm64", "linked": "static"}},
        "licenses": licenses,
        "qualificationNotes": notes,
        "sbom": {"file": "sbom.cdx.json", "format": "CycloneDX", "specVersion": "1.5"},
        "checksums": {"file": "SHA256SUMS", "algorithm": "SHA-256"},
        "files": files,
        "fileCount": len(files),
        "totalBytes": sum(entry["bytes"] for entry in files),
    }
    write_json(bundle / "manifest.json", manifest)
    native_manifest = load_json(repo / "native/msquic/manifest.json")
    pin = native_manifest["artifacts"]["iossimulator-arm64"]["members"]["libmsquic.a"]
    app_component = {
        "type": "application",
        "bom-ref": "app:ios-simulator-preview",
        "name": "to.aloen.tsubasasharp",
        "version": version,
        "licenses": [{"expression": "AGPL-3.0-only"}],
        "properties": [
            {"name": "tsubasa:artifact", "value": "app/" + app_name},
            {"name": "tsubasa:signing", "value": "unsigned-simulator"},
            {"name": "tsubasa:runtimeVerified", "value": "false"},
        ],
    }
    native_component = {
        "type": "library",
        "bom-ref": "native:msquic:iossimulator-arm64:2.6.5",
        "name": "msquic",
        "version": "2.6.5",
        "supplier": {"name": "Microsoft Corporation"},
        "licenses": [{"expression": "MIT AND Apache-2.0"}],
        "hashes": [{"alg": "SHA-256", "content": pin["sha256"].lower()}],
        "externalReferences": [{"type": "distribution", "url": native_manifest["artifacts"]["iossimulator-arm64"]["url"]}],
        "properties": [
            {"name": "tsubasa:runtimeIdentifier", "value": "iossimulator-arm64"},
            {"name": "tsubasa:sourceKind", "value": "source-build"},
            {"name": "tsubasa:linked", "value": "static"},
        ],
    }
    root_properties = [
        {"name": "tsubasa:kind", "value": "ios-simulator-unsigned-artifact"},
        {"name": "tsubasa:runtimeIdentifier", "value": "iossimulator-arm64"},
        {"name": "tsubasa:signing", "value": "unsigned-simulator"},
        {"name": "tsubasa:runtimeVerified", "value": "false"},
        {"name": "tsubasa:sourceCommit", "value": commit},
        {"name": "tsubasa:sourceDirty", "value": "true" if dirty else "false"},
    ]
    write_mobile_sbom(bundle, "bundle:tsubasa-sharp@1.0.0:ios-simulator-preview", root_properties,
                      [app_component, native_component], ["app:ios-simulator-preview", native_component["bom-ref"]], commit, dirty)
    modes = {path: modes.get(path, 0o644) for path in [relative for relative, _ in bundle_files(bundle)]}
    checksums = []
    for relative, path in bundle_files(bundle):
        if relative == "SHA256SUMS":
            continue
        checksums.append(f"{sha256_file(path)}  {relative}")
    (bundle / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    return "tsubasa-sharp-" + version + "-ios-simulator-unsigned", {"runtimeIdentifier": "iossimulator-arm64",
                                                                         "kind": "ios-simulator-unsigned-artifact", "modes": modes}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", required=True, choices=["android", "ios-simulator"])
    parser.add_argument("--version", default=EXPECTED_VERSION)
    parser.add_argument("--apk", type=Path)
    parser.add_argument("--app", type=Path)
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "artifacts/mobile")
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()
    if args.version != EXPECTED_VERSION:
        fail(f"this script packages release {EXPECTED_VERSION}, got --version {args.version}")
    repo = REPO_ROOT
    root_expected = load_json(repo / "packaging/release/inputs.json")["release"]["version"]
    if root_expected != EXPECTED_VERSION:
        fail("release inputs and package_mobile.py disagree on the release version")
    commit, dirty = git_state(repo)
    if dirty and not args.allow_dirty:
        fail("tracked files have uncommitted changes; commit first or pass --allow-dirty")
    output_root = args.output_dir.expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    work_root = output_root / (".work-mobile-" + args.kind)
    if work_root.exists():
        shutil.rmtree(work_root)
    work_root.mkdir()
    bundle_name_placeholder = "staging"
    bundle = work_root / bundle_name_placeholder
    bundle.mkdir()
    try:
        if args.kind == "android":
            if not args.apk:
                fail("--apk is required for --kind android")
            bundle_name, info = android_package(repo, args.apk.expanduser().resolve(), bundle, commit, dirty)
        else:
            if not args.app:
                fail("--app is required for --kind ios-simulator")
            bundle_name, info = ios_package(repo, args.app.expanduser().resolve(), bundle, commit, dirty)
        final_bundle = work_root / bundle_name
        bundle.rename(final_bundle)
        archive_path = work_root / (bundle_name + ".zip")
        write_archive(final_bundle, bundle_name, archive_path, "zip", info.get("modes"))
        archive_hash = write_sidecar(archive_path)
        destination_bundle = output_root / bundle_name
        destination_archive = output_root / archive_path.name
        destination_sidecar = output_root / (archive_path.name + ".sha256")
        for path in (destination_bundle, destination_archive, destination_sidecar):
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()
        shutil.move(str(final_bundle), str(destination_bundle))
        shutil.move(str(archive_path), str(destination_archive))
        shutil.move(str(archive_path) + ".sha256", str(destination_sidecar))
        print(f"mobile bundle: {destination_bundle}")
        print(f"archive: {destination_archive}")
        print(f"archive_sha256: {archive_hash}")
        print(f"sidecar: {destination_sidecar}")
        return 0
    finally:
        if work_root.exists():
            shutil.rmtree(work_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
