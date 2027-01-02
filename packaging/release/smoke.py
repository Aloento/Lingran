#!/usr/bin/env python3
"""Standalone verification and loopback smoke test for a packaged Lingran archive."""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import math
import os
import platform as py_platform
import plistlib
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from pathlib import Path

EXPECTED_VERSION = "1.0.0"
EXPECTED_NAME = "lingran"
EXPECTED_KIND = "portable-release-archive"
METADATA_FILES = {"manifest.json", "sbom.cdx.json", "SHA256SUMS"}
BINARY_EXPECTATIONS = {
    "win-x64": ("pe", "x64"),
    "linux-x64": ("elf", "x64"),
    "linux-arm64": ("elf", "arm64"),
    "osx-x64": ("macho", "x64"),
    "osx-arm64": ("macho", "arm64"),
}


class SmokeFailure(RuntimeError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_relative(name: str, label: str) -> str:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise SmokeFailure(f"{label}: absolute archive path: {name}")
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SmokeFailure(f"{label}: unsafe archive path: {name}")
    return normalized


def bundle_file_set(bundle: Path) -> dict[str, Path]:
    result = {}
    for path in bundle.rglob("*"):
        if path.is_file():
            result[path.relative_to(bundle).as_posix()] = path
    return result


def binary_kind(path: Path) -> tuple[str, str]:
    with path.open("rb") as stream:
        header = stream.read(64)
    if len(header) < 24:
        raise SmokeFailure(f"file too short to be an executable or native library: {path.name}")
    if header[:2] == b"MZ":
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        with path.open("rb") as stream:
            stream.seek(pe_offset)
            pe = stream.read(6)
        if len(pe) < 6 or pe[:4] != b"PE\x00\x00":
            raise SmokeFailure(f"invalid PE header: {path.name}")
        machine = struct.unpack_from("<H", pe, 4)[0]
        return ("pe", {0x8664: "x64", 0xAA64: "arm64"}.get(machine, f"0x{machine:04x}"))
    if header[:4] == b"\x7fELF":
        elf_class = header[4]
        little = header[5] == 1
        if elf_class != 2 or not little:
            raise SmokeFailure(f"expected 64-bit little-endian ELF: {path.name}")
        machine = struct.unpack_from("<H", header, 18)[0]
        return ("elf", {62: "x64", 183: "arm64"}.get(machine, f"0x{machine:04x}"))
    if header[:4] == b"\xcf\xfa\xed\xfe":
        cpu = struct.unpack_from("<I", header, 4)[0]
        return ("macho", {0x01000007: "x64", 0x0100000C: "arm64"}.get(cpu, f"0x{cpu:08x}"))
    raise SmokeFailure(f"unrecognized executable/native header: {path.name}")


def resolve_path(bundle: Path, relative: str) -> Path:
    safe_relative(relative, "manifest path")
    path = bundle / relative
    check(path.is_file(), f"manifest references missing file: {relative}")
    return path


def verify_checksums(bundle: Path, files: dict[str, Path]) -> int:
    sums_path = bundle / "SHA256SUMS"
    check(sums_path.is_file(), "SHA256SUMS is missing")
    lines = [line for line in sums_path.read_text(encoding="utf-8").splitlines() if line]
    check(bool(lines), "SHA256SUMS is empty")
    listed: set[str] = set()
    for line in lines:
        match = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        check(bool(match), f"malformed SHA256SUMS line: {line}")
        expected, relative = match.group(1), safe_relative(match.group(2), "SHA256SUMS")
        check(relative in files, f"file listed in SHA256SUMS is missing: {relative}")
        check(relative not in listed, f"duplicate SHA256SUMS entry: {relative}")
        listed.add(relative)
        actual = sha256_file(files[relative])
        check(actual == expected, f"SHA-256 mismatch for {relative}")
    expected_files = set(files) - {"SHA256SUMS"}
    check(listed == expected_files, f"SHA256SUMS coverage mismatch: missing={sorted(expected_files - listed)} extra={sorted(listed - expected_files)}")
    return len(lines)


def verify_archive(bundle: Path, archive_path: Path, files: dict[str, Path], manifest: dict,
                   executable_paths: set[str]) -> None:
    check(archive_path.is_file(), f"archive not found: {archive_path}")
    sidecar = archive_path.parent / (archive_path.name + ".sha256")
    check(sidecar.is_file(), f"archive sidecar not found: {sidecar}")
    sidecar_match = re.match(r"^([0-9a-f]{64})  (.+)$", sidecar.read_text(encoding="utf-8").strip())
    check(bool(sidecar_match), "malformed archive .sha256 sidecar")
    check(sidecar_match.group(2) == archive_path.name, "archive sidecar names a different file")
    actual_archive_hash = sha256_file(archive_path)
    check(sidecar_match.group(1) == actual_archive_hash, "archive SHA-256 does not match sidecar")
    prefix = bundle.name + "/"
    seen: dict[str, int | None] = {}
    name_lower = archive_path.name.lower()
    if name_lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                full = safe_relative(info.filename, "archive")
                check(full.startswith(prefix), f"archive member is outside {prefix}: {full}")
                relative = full[len(prefix):]
                check(relative not in seen, f"duplicate archive member: {relative}")
                seen[relative] = None
                check(archive.read(info) == files[relative].read_bytes() if relative in files else False,
                      f"archive member differs from built bundle: {relative}")
    elif name_lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as archive:
            for member in archive.getmembers():
                if member.isdir():
                    check(safe_relative(member.name.rstrip("/"), "archive").startswith(bundle.name),
                          f"archive directory is outside {bundle.name}: {member.name}")
                    continue
                check(member.isfile(), f"archive contains a non-regular entry: {member.name}")
                full = safe_relative(member.name, "archive")
                check(full.startswith(prefix), f"archive member is outside {prefix}: {full}")
                relative = full[len(prefix):]
                check(relative not in seen, f"duplicate archive member: {relative}")
                seen[relative] = member.mode
                stream = archive.extractfile(member)
                check(stream is not None, f"cannot read archive member: {relative}")
                check(relative in files and stream.read() == files[relative].read_bytes(),
                      f"archive member differs from built bundle: {relative}")
                if manifest["platform"] != "windows":
                    executable = bool(member.mode & 0o111)
                    if relative in executable_paths:
                        check(executable, f"archive member lost executable permission: {relative}")
                    else:
                        check(not executable, f"unexpected executable permission in archive: {relative}")
    else:
        raise SmokeFailure(f"unsupported archive format: {archive_path.name}")
    check(set(seen) == set(files), f"archive contents mismatch: missing={sorted(set(files) - set(seen))} extra={sorted(set(seen) - set(files))}")
    print(f"SMOKE PASS: archive hash, sidecar and {len(seen)} member contents verified")


def manifest_executable_paths(manifest: dict, apps: list[dict], delivered_paths: set[str]) -> set[str]:
    return {app["executable"] for app in apps} | delivered_paths


def verify_manifest(bundle: Path, files: dict[str, Path], manifest: dict, args) -> None:
    check(manifest.get("schemaVersion") == 1, "unsupported manifest schemaVersion")
    check(manifest.get("kind") == EXPECTED_KIND, f"unexpected manifest kind: {manifest.get('kind')}")
    check(manifest.get("name") == EXPECTED_NAME, f"unexpected manifest name: {manifest.get('name')}")
    check(manifest.get("version") == EXPECTED_VERSION, f"unexpected manifest version: {manifest.get('version')}")
    rid = manifest.get("runtimeIdentifier")
    check(rid in BINARY_EXPECTATIONS, f"unsupported runtimeIdentifier in manifest: {rid}")
    source = manifest.get("source", {})
    check(bool(re.fullmatch(r"[0-9a-f]{40}", str(source.get("commit", "")))), "manifest source commit is not a full git SHA")
    if source.get("dirty") and not args.allow_dirty:
        raise SmokeFailure("manifest records a dirty source tree")
    if args.expected_commit:
        check(source.get("commit") == args.expected_commit,
              f"manifest commit {source.get('commit')} does not match expected {args.expected_commit}")
    payload_files = {relative: path for relative, path in files.items() if relative not in METADATA_FILES}
    records = manifest.get("files", [])
    record_paths = [record.get("path") for record in records]
    check(record_paths == sorted(record_paths), "manifest files list is not sorted")
    check(len(record_paths) == len(set(record_paths)), "manifest files list contains duplicates")
    check(set(record_paths) == set(payload_files),
          f"manifest payload mismatch: missing={sorted(set(payload_files) - set(record_paths))} extra={sorted(set(record_paths) - set(payload_files))}")
    for record in records:
        path = payload_files[record["path"]]
        check(record["bytes"] == path.stat().st_size, f"manifest byte count mismatch: {record['path']}")
        check(record["sha256"] == sha256_file(path), f"manifest hash mismatch: {record['path']}")
    check(manifest.get("fileCount") == len(records), "manifest fileCount is inconsistent")
    check(manifest.get("totalBytes") == sum(record["bytes"] for record in records), "manifest totalBytes is inconsistent")

    expected_kind, expected_arch = BINARY_EXPECTATIONS[rid]
    apps = manifest.get("applications", [])
    check([app.get("id") for app in apps] == ["cli", "server", "desktop"], "manifest must describe cli, server and desktop in order")
    for app in apps:
        for key in ("executable", "depsFile", "runtimeConfigFile"):
            path = resolve_path(bundle, app[key])
            check(path.stat().st_size > 0, f"empty packaged file: {app[key]}")
            if key == "executable":
                check(binary_kind(path) == (expected_kind, expected_arch),
                      f"{app[key]} does not match target {rid} binary format/architecture")

    native = manifest.get("native", {})
    msquic = native.get("msquic", {})
    check(msquic.get("version") == "2.6.5", "manifest does not pin MsQuic 2.6.5")
    check(msquic.get("tlsProvider") == "OpenSSL", "manifest does not pin the MsQuic OpenSSL provider")
    msquic_files = msquic.get("files", [])
    check(bool(msquic_files), "manifest has no MsQuic native files")
    native_names = [entry["name"] for entry in msquic_files]
    expected_delivered = {f"{app['id']}/{name}" for app in apps for name in native_names}
    check(set(msquic.get("deliveredPaths", [])) == expected_delivered, "manifest MsQuic deliveredPaths is incomplete")
    for entry in msquic_files:
        check(isinstance(entry.get("bytes"), int) and re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))),
              f"malformed MsQuic pin for {entry.get('name')}")
    primary = next(entry for entry in msquic_files if entry["name"] == msquic.get("file"))
    check(msquic.get("sha256") == primary["sha256"] and msquic.get("bytes") == primary["bytes"],
          "manifest MsQuic primary pin is inconsistent")
    for relative in sorted(expected_delivered):
        path = resolve_path(bundle, relative)
        check(binary_kind(path) == (expected_kind, expected_arch),
              f"MsQuic native file does not match target {rid}: {relative}")
        entry = next(item for item in msquic_files if relative.endswith("/" + item["name"]))
        check(path.stat().st_size == entry["bytes"] and sha256_file(path) == entry["sha256"],
              f"MsQuic native pin mismatch: {relative}")
    executable_paths = manifest_executable_paths(manifest, apps, expected_delivered)
    if rid.startswith("win-"):
        wintun = native.get("wintun", {})
        check(wintun.get("version") == "0.14.1", "Windows manifest does not pin Wintun 0.14.1")
        expected_wintun = {f"{app['id']}/wintun.dll" for app in apps}
        check(set(wintun.get("deliveredPaths", [])) == expected_wintun, "manifest Wintun deliveredPaths is incomplete")
        for relative in sorted(expected_wintun):
            path = resolve_path(bundle, relative)
            check(path.stat().st_size == wintun["bytes"] and sha256_file(path) == wintun["sha256"],
                  f"Wintun pin mismatch: {relative}")
            check(binary_kind(path) == ("pe", "x64"), f"Wintun DLL is not PE x64: {relative}")
        executable_paths |= expected_wintun
        windivert = native.get("windivert", {})
        check(windivert.get("version") == "2.2.2", "Windows manifest does not pin WinDivert 2.2.2")
        check("LGPL-3.0-only" in str(windivert.get("license", "")), "manifest WinDivert license assertion is missing")
        windivert_files = windivert.get("files", [])
        check({entry.get("name") for entry in windivert_files} == {"WinDivert.dll", "WinDivert64.sys"},
              "manifest WinDivert file set is incomplete")
        expected_windivert = {f"{app['id']}/{entry['name']}" for app in apps for entry in windivert_files}
        check(set(windivert.get("deliveredPaths", [])) == expected_windivert,
              "manifest WinDivert deliveredPaths is incomplete")
        windivert_by_name = {entry["name"]: entry for entry in windivert_files}
        for relative in sorted(expected_windivert):
            path = resolve_path(bundle, relative)
            entry = windivert_by_name[relative.rsplit("/", 1)[-1]]
            check(path.stat().st_size == entry["bytes"] and sha256_file(path) == entry["sha256"],
                  f"WinDivert pin mismatch: {relative}")
            check(binary_kind(path) == ("pe", "x64"), f"WinDivert binary is not PE x64: {relative}")
        executable_paths |= expected_windivert
    else:
        check("wintun" not in native, "non-Windows manifest should not declare a Windows-only Wintun asset")
        check("windivert" not in native, "non-Windows manifest should not declare a Windows-only WinDivert asset")

    licenses = manifest.get("licenses", [])
    check(len(licenses) >= 5, "manifest has too few license files")
    for relative in licenses:
        path = resolve_path(bundle, relative)
        check(path.stat().st_size > 0, f"empty license file: {relative}")
    required_licenses = {"licenses/Lingran-LICENSE.txt", "licenses/THIRD-PARTY-NOTICES.md",
                         "licenses/MsQuic-LICENSE.txt", "licenses/OpenSSL-LICENSE.txt"}
    check(required_licenses <= set(licenses), "bundle is missing required license notices")
    if rid.startswith("win-"):
        windivert_licenses = {"licenses/WinDivert-LICENSE.txt", "licenses/WinDivert-NOTICE.txt",
                              "licenses/WinDivert-PROVENANCE.txt", "licenses/WinDivert-SHA256SUMS"}
        check(windivert_licenses <= set(licenses), "bundle is missing required WinDivert license or provenance files")
        license_text = resolve_path(bundle, "licenses/WinDivert-LICENSE.txt").read_text(encoding="utf-8")
        check("GNU LESSER GENERAL PUBLIC LICENSE" in license_text and "GNU GENERAL PUBLIC LICENSE" in license_text,
              "WinDivert license text is incomplete")
        notice_text = resolve_path(bundle, "licenses/WinDivert-NOTICE.txt").read_text(encoding="utf-8")
        check("LGPL-3.0-only" in notice_text and "source" in notice_text.lower(),
              "WinDivert notice is missing the selected license or source offer")
    check("licenses/NuGet/INDEX.md" in licenses, "bundle is missing the NuGet license index")
    nuget_license_files = [relative for relative in licenses if relative.startswith("licenses/NuGet/")]
    check(len(nuget_license_files) > 1, "bundle has no collected NuGet license texts")
    manifest_packages = manifest.get("nugetPackages", [])
    check(isinstance(manifest_packages, list) and len(manifest_packages) >= 1, "manifest has no NuGet license records")
    for package in manifest_packages:
        package_files = package.get("licenseFiles", [])
        check(bool(package_files), f"manifest NuGet record {package.get('id')} has no license files")
        for relative in package_files + [package.get("notice", "")]:
            check(relative in licenses, f"manifest NuGet record {package.get('id')} references an unbundled file: {relative}")
        check(package.get("license") and package.get("license") != "NOASSERTION",
              f"manifest NuGet record {package.get('id')} lacks a license assertion")

    templates = manifest.get("configTemplates", [])
    check(templates == ["config/server.example.json", "config/client.example.json"], "unexpected config template list")
    server_template = json.loads(resolve_path(bundle, templates[0]).read_text(encoding="utf-8"))
    client_template = json.loads(resolve_path(bundle, templates[1]).read_text(encoding="utf-8"))
    check(server_template.get("version") == 1 and server_template.get("domains") and server_template.get("listeners"),
          "server config template is missing required top-level fields")
    platform_name = manifest.get("platform")
    expected_root = "C:/ProgramData/Lingran" if platform_name == "windows" else "/etc/lingran"
    certificate = server_template.get("certificate", {})
    check(certificate.get("kind") == "manualPem", "server template must use manualPem")
    check(certificate.get("certificate", {}).get("path") == expected_root + "/pki/server.pem"
          and certificate.get("privateKey", {}).get("path") == expected_root + "/pki/server-key.pem",
          "server config template must use the platform absolute certificate and key paths")
    quic_stream = server_template.get("quicStream", {})
    check(quic_stream.get("tokenStoreDirectory") == expected_root + "/tokens" and quic_stream.get("allow"),
          "server config template is missing its absolute token store or allowlist")
    server_raw = quic_stream.get("fastTcpRaw", {})
    check(quic_stream.get("profile") == "streamCoreV1" and quic_stream.get("tcpFallback") is True
          and server_raw.get("port") == 8444 and server_raw.get("protocolProfile") == "lossyWan"
          and server_raw.get("admissionKeyEnv") == "LINGRAN_FASTTCP_ADMISSION_KEY",
          "server config template is missing the default three-tier lossyWan raw FastTCP settings")
    check(client_template.get("version") == 1 and client_template.get("nodes") and client_template.get("pools"),
          "client config template is missing nodes or pools")
    client_quic = client_template.get("quicStream", {})
    client_raw = client_quic.get("fastTcpRaw", {})
    check(client_quic.get("profile") == "streamCoreV1" and client_quic.get("tcpFallback") is True
          and client_quic.get("fastTcpFallback") is True and client_raw.get("serverPort") == 8444
          and client_raw.get("protocolProfile") == "lossyWan"
          and client_raw.get("admissionKeyEnv") == "LINGRAN_FASTTCP_ADMISSION_KEY",
          "client config template is missing the default three-tier lossyWan raw FastTCP settings")
    credential = client_template["nodes"][0].get("credential", {})
    check(credential.get("kind") == "environment" and credential.get("name") == "LINGRAN_EDGE_A_TOKEN",
          "client template must reference an environment credential")
    check(client_template.get("localProxy", {}).get("bind") == "127.0.0.1", "client template proxy must bind loopback")
    check((bundle / "README.md").is_file() and (bundle / "smoke.py").is_file(), "bundle is missing README.md or smoke.py")
    readme_text = resolve_path(bundle, "README.md").read_text(encoding="utf-8")
    if platform_name == "windows":
        check("sudo" not in readme_text.lower(), "Windows bundle README must not contain Unix-only sudo guidance")
    else:
        check("sudo " in readme_text, "Unix bundle README is missing privileged server command guidance")

    service_assets = manifest.get("serviceAssets", [])
    check(isinstance(service_assets, list) and service_assets, "manifest has no service helper assets")
    check(service_assets == sorted(service_assets), "manifest serviceAssets list is not sorted")
    for relative in service_assets:
        path = resolve_path(bundle, relative)
        check(path.stat().st_size > 0, f"empty service helper asset: {relative}")
    check("service/README.md" in service_assets, "manifest service assets must include service/README.md")
    check(set(service_assets) == {"service/README.md"},
          f"unexpected service helper set for {rid}: {sorted(service_assets)}")
    service_readme = resolve_path(bundle, "service/README.md").read_text(encoding="utf-8")
    for needle in ("service install", "service uninstall", "service status", "systemctl", "launchctl", "sc.exe"):
        check(needle in service_readme, f"service README is missing C# service-management documentation: {needle}")
    check("pwsh" not in service_readme.lower() and ".ps1" not in service_readme.lower()
          and ".sh" not in service_readme.lower(),
          "service README must describe the C# ServerHost service command, not shell or PowerShell helpers")

    sbom = json.loads((bundle / "sbom.cdx.json").read_text(encoding="utf-8"))
    check(sbom.get("bomFormat") == "CycloneDX" and sbom.get("specVersion") == "1.5", "SBOM is not CycloneDX 1.5")
    root = sbom.get("metadata", {}).get("component", {})
    root_ref = root.get("bom-ref")
    check(isinstance(root_ref, str) and root.get("version") == EXPECTED_VERSION, "SBOM root component is malformed")
    components = {component.get("bom-ref"): component for component in sbom.get("components", [])}
    check(len(components) == len(sbom.get("components", [])) and len(components) >= 15, "SBOM components are incomplete or duplicated")
    check("NOASSERTION" not in (bundle / "sbom.cdx.json").read_text(encoding="utf-8"),
          "SBOM contains an unresolved NOASSERTION license")
    for ref, component in components.items():
        assertions = component.get("licenses") or []
        check(bool(assertions), f"SBOM component lacks a license assertion: {ref}")
        for assertion in assertions:
            check(isinstance(assertion, dict) and (assertion.get("expression") or assertion.get("license", {}).get("name")),
                  f"SBOM component has a malformed license assertion: {ref}")
        if ref.startswith("pkg:nuget/"):
            component_properties = {item.get("name"): item.get("value") for item in component.get("properties", [])}
            bundled = [item for item in str(component_properties.get("lingran:licenseFiles", "")).split(",") if item]
            check(bool(bundled), f"SBOM NuGet component has no bundled license files: {ref}")
            for relative in bundled:
                check(relative in licenses, f"SBOM NuGet license file is not in the manifest license list: {relative}")
                check(resolve_path(bundle, relative).is_file(), f"SBOM NuGet license file is missing: {relative}")
            notice = component_properties.get("lingran:licenseNotice")
            check(isinstance(notice, str) and notice in licenses and resolve_path(bundle, notice).is_file(),
                  f"SBOM NuGet component has no bundled NOTICE.txt: {ref}")
            if component_properties.get("lingran:licenseFile"):
                check(any(item.get("license", {}).get("name") for item in assertions),
                      f"file-licensed NuGet component is not represented as a named license file: {ref}")
    for app in apps:
        ref = f"app:{app['id']}"
        check(ref in components and components[ref].get("type") == "application", f"SBOM lacks application component {ref}")
        check(components[ref].get("version") == EXPECTED_VERSION, f"SBOM application version mismatch for {ref}")
    native_refs = [ref for ref in components if ref.startswith("native:msquic:")]
    check(len(native_refs) == 1 and components[native_refs[0]].get("version") == "2.6.5", "SBOM lacks pinned MsQuic component")
    expected_native_refs = set(native_refs)
    if rid.startswith("win-"):
        wintun_refs = [ref for ref in components if ref.startswith("native:wintun:")]
        check(len(wintun_refs) == 1 and components[wintun_refs[0]].get("version") == "0.14.1", "SBOM lacks pinned Wintun component")
        expected_native_refs.update(wintun_refs)
        windivert_refs = [ref for ref in components if ref.startswith("native:windivert:")]
        check(len(windivert_refs) == 1 and components[windivert_refs[0]].get("version") == "2.2.2",
              "SBOM lacks pinned WinDivert component")
        check("LGPL-3.0-only" in json.dumps(components[windivert_refs[0]].get("licenses", [])),
              "SBOM WinDivert component lacks the selected license assertion")
        expected_native_refs.update(windivert_refs)
    dependency_entries = {entry.get("ref"): entry for entry in sbom.get("dependencies", [])}
    check(set(dependency_entries) == set(components) | {root_ref}, "SBOM dependency graph does not cover every component")
    root_dependencies = set(dependency_entries[root_ref].get("dependsOn", []))
    check({f"app:{app['id']}" for app in apps} | expected_native_refs <= root_dependencies,
          "SBOM root does not depend on all apps and native components")
    for entry in dependency_entries.values():
        for target in entry.get("dependsOn", []):
            check(target in components or target == root_ref, f"SBOM dependency points at unknown ref: {target}")
    properties = {item.get("name"): item.get("value") for item in root.get("properties", [])}
    check(properties.get("lingran:sourceCommit") == source.get("commit"), "SBOM source commit does not match manifest")
    return executable_paths


def run_captured(command: list[str], cwd: Path, env: dict[str, str] | None = None,
                 timeout: int = 60) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(command, cwd=str(cwd), env=merged_env, text=True, errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def start_process(command: list[str], cwd: Path, env: dict[str, str] | None,
                  out_path: Path, err_path: Path) -> subprocess.Popen:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    stdout_file = out_path.open("w", encoding="utf-8", errors="replace")
    stderr_file = err_path.open("w", encoding="utf-8", errors="replace")
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return subprocess.Popen(command, cwd=str(cwd), env=merged_env, stdout=stdout_file,
                                stderr=stderr_file, creationflags=creationflags)
    finally:
        stdout_file.close()
        stderr_file.close()


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def wait_for_output(process: subprocess.Popen, stdout_path: Path, stderr_path: Path,
                    needles: list[str], label: str, timeout: float = 30.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = read_text(stdout_path)
        if all(needle in text for needle in needles):
            return text
        if process.poll() is not None:
            text = read_text(stdout_path)
            if all(needle in text for needle in needles):
                return text
            raise SmokeFailure(f"{label} exited with code {process.returncode} before output {needles!r}. stderr: {read_text(stderr_path)} stdout: {text}")
        time.sleep(0.1)
    raise SmokeFailure(f"timed out waiting for {label} output {needles!r}. stderr: {read_text(stderr_path)} stdout: {read_text(stdout_path)}")


def stop_process(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=5)
    except Exception:
        try:
            process.kill()
            process.wait(timeout=5)
        except Exception:
            pass


def non_loopback_ipv4() -> str:
    candidates: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        candidates.append(sock.getsockname()[0])
    except OSError:
        pass
    finally:
        sock.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(info[4][0])
    except OSError:
        pass
    for candidate in candidates:
        if candidate and not candidate.startswith("127.") and not candidate.startswith("169.254.") and candidate != "0.0.0.0":
            return candidate
    raise SmokeFailure("the loopback flow test needs one active non-loopback IPv4 interface; rerun with --skip-loopback if unavailable")


def reserve_free_port() -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    return port


def parse_streamcore_port(server_text: str) -> int:
    """Return the StreamCoreV1 UDP/T1 port from ServerHost startup output.

    The primary source is the `streamcore:` line; a `tcp-fallback:` line (same bind
    port, emitted when T1 fallback is enabled) is accepted as a fallback so future
    same-port carrier tiers keep this smoke valid.
    """
    match = (re.search(r"(?m)^streamcore:.*\bport=(\d+)\b", server_text)
             or re.search(r"(?m)^tcp-fallback:.*\bport=(\d+)\b", server_text))
    check(bool(match), "could not parse the ServerHost StreamCoreV1 port")
    port = int(match.group(1))
    check(port > 0, "ServerHost StreamCoreV1 port is not positive")
    return port


def read_exact(stream: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = stream.recv(count - len(chunks))
        if not chunk:
            raise SmokeFailure("unexpected EOF while reading from loopback SOCKS5 listener")
        chunks.extend(chunk)
    return bytes(chunks)


def send_socks_echo(proxy_port: int, target_ip: str, target_port: int, payload: bytes) -> None:
    client = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    try:
        client.settimeout(20)
        client.sendall(bytes([5, 1, 0]))
        greeting = read_exact(client, 2)
        check(greeting[0] == 5 and greeting[1] == 0, f"SOCKS5 greeting rejected (method={greeting[1]})")
        request = bytes([5, 1, 0, 1]) + socket.inet_aton(target_ip) + struct.pack(">H", target_port)
        client.sendall(request)
        reply = read_exact(client, 10)
        check(reply[0] == 5 and reply[1] == 0, f"SOCKS5 CONNECT rejected (reply={reply[1]})")
        client.sendall(payload)
        echoed = read_exact(client, len(payload))
        check(hashlib.sha256(payload).digest() == hashlib.sha256(echoed).digest(), "echo payload hash mismatch through the StreamCoreV1 loopback path")
        client.shutdown(socket.SHUT_WR)
        trailing = bytearray()
        while True:
            chunk = client.recv(256)
            if not chunk:
                break
            trailing.extend(chunk)
        check(not trailing, f"unexpected trailing bytes after echo: {len(trailing)}")
    finally:
        client.close()


# Minimal DER/X.509 helpers used only to create a throwaway synthetic CA and leaf for smoke.
def der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_length(len(content)) + content


def der_sequence(*items: bytes) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return der_tlv(0x31, b"".join(items))


def der_integer(value: int) -> bytes:
    if value == 0:
        return der_tlv(0x02, b"\x00")
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return der_tlv(0x02, body)


def der_oid(oid_text: str) -> bytes:
    arcs = [int(part) for part in oid_text.split(".")]
    values = [40 * arcs[0] + arcs[1]] + arcs[2:]
    body = bytearray()
    for value in values:
        encoded = [value & 0x7F]
        value >>= 7
        while value:
            encoded.append(0x80 | (value & 0x7F))
            value >>= 7
        body.extend(reversed(encoded))
    return der_tlv(0x06, bytes(body))


def der_null() -> bytes:
    return b"\x05\x00"


def der_boolean(value: bool) -> bytes:
    return der_tlv(0x01, b"\xff" if value else b"\x00")


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(0x04, data)


def der_bit_string(data: bytes, unused: int = 0) -> bytes:
    return der_tlv(0x03, bytes([unused]) + data)


def der_utf8(value: str) -> bytes:
    return der_tlv(0x0C, value.encode("utf-8"))


def der_utc_time(value: datetime.datetime) -> bytes:
    return der_tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def der_explicit(number: int, content: bytes) -> bytes:
    return der_tlv(0xA0 | number, content)


def is_probable_prime(value: int, rounds: int = 20) -> bool:
    if value < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small_primes:
        if value == prime:
            return True
        if value % prime == 0:
            return False
    exponent = value - 1
    shifts = 0
    while exponent % 2 == 0:
        exponent //= 2
        shifts += 1
    for _ in range(rounds):
        base = secrets.randbelow(value - 3) + 2
        witness = pow(base, exponent, value)
        if witness in (1, value - 1):
            continue
        for _ in range(shifts - 1):
            witness = pow(witness, 2, value)
            if witness == value - 1:
                break
        else:
            return False
    return True


def generate_rsa(bits: int = 2048) -> tuple[int, int, int, int, int]:
    exponent = 65537
    half = bits // 2
    while True:
        p = secrets.randbits(half) | (1 << (half - 1)) | 1
        if (p - 1) % exponent != 0 and is_probable_prime(p):
            break
    while True:
        q = secrets.randbits(half) | (1 << (half - 1)) | 1
        if q != p and (q - 1) % exponent != 0 and is_probable_prime(q):
            break
    modulus = p * q
    if modulus.bit_length() != bits:
        return generate_rsa(bits)
    private_exponent = pow(exponent, -1, math.lcm(p - 1, q - 1))
    return modulus, exponent, private_exponent, p, q


def pkcs1_sha256_sign(message: bytes, modulus: int, private_exponent: int) -> bytes:
    digest = hashlib.sha256(message).digest()
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    width = (modulus.bit_length() + 7) // 8
    padding_length = width - len(digest_info) - 3
    if padding_length < 8:
        raise SmokeFailure("RSA modulus too small for smoke signature")
    encoded = b"\x00\x01" + (b"\xff" * padding_length) + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), private_exponent, modulus)
    return signature.to_bytes(width, "big")


def pem_wrap(label: str, der: bytes) -> str:
    encoded = base64.b64encode(der).decode("ascii")
    lines = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def extension(oid: str, critical: bool, value: bytes) -> bytes:
    parts = [der_oid(oid)]
    if critical:
        parts.append(der_boolean(True))
    parts.append(der_octet_string(value))
    return der_sequence(*parts)


def make_name(common_name: str) -> bytes:
    # privacy-scan: allow-next-line ip.public reason="X.509 commonName OID, not an IP address"
    return der_sequence(der_set(der_sequence(der_oid("2.5.4.3"), der_utf8(common_name))))


def create_synthetic_pki(directory: Path, server_name: str = "localhost") -> None:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    serial = secrets.randbits(127) or 1
    root_modulus, exponent, root_private, _, _ = generate_rsa()
    leaf_modulus, _, leaf_private, leaf_p, leaf_q = generate_rsa()
    sha256_rsa = der_sequence(der_oid("1.2.840.113549.1.1.11"), der_null())
    rsa_encryption = der_sequence(der_oid("1.2.840.113549.1.1.1"), der_null())
    root_public = der_sequence(der_integer(root_modulus), der_integer(exponent))
    leaf_public = der_sequence(der_integer(leaf_modulus), der_integer(exponent))
    root_spki = der_sequence(rsa_encryption, der_bit_string(root_public))
    leaf_spki = der_sequence(rsa_encryption, der_bit_string(leaf_public))
    root_key_id = hashlib.sha1(root_public).digest()
    leaf_key_id = hashlib.sha1(leaf_public).digest()
    root_name = make_name("lingran-smoke-synthetic-root")
    leaf_name = make_name(server_name)
    root_extensions = [
        # privacy-scan: allow-next-line ip.public reason="X.509 basicConstraints OID, not an IP address"
        extension("2.5.29.19", True, der_sequence(der_boolean(True), der_integer(0))),
        # privacy-scan: allow-next-line ip.public reason="X.509 keyUsage OID, not an IP address"
        extension("2.5.29.15", True, der_bit_string(b"\x06", 1)),
        # privacy-scan: allow-next-line ip.public reason="X.509 subjectKeyIdentifier OID, not an IP address"
        extension("2.5.29.14", False, der_octet_string(root_key_id)),
    ]
    leaf_extensions = [
        # privacy-scan: allow-next-line ip.public reason="X.509 basicConstraints OID, not an IP address"
        extension("2.5.29.19", True, der_sequence()),
        # privacy-scan: allow-next-line ip.public reason="X.509 keyUsage OID, not an IP address"
        extension("2.5.29.15", True, der_bit_string(b"\xa0", 5)),
        # privacy-scan: allow-next-line ip.public reason="X.509 extendedKeyUsage OID, not an IP address"
        extension("2.5.29.37", False, der_sequence(der_oid("1.3.6.1.5.5.7.3.1"))),
        # privacy-scan: allow-next-line ip.public reason="X.509 subjectAltName OID, not an IP address"
        extension("2.5.29.17", False, der_sequence(der_tlv(0x82, server_name.encode("ascii")),
                                                  der_tlv(0x87, socket.inet_aton("127.0.0.1")))),
        # privacy-scan: allow-next-line ip.public reason="X.509 subjectKeyIdentifier OID, not an IP address"
        extension("2.5.29.14", False, der_octet_string(leaf_key_id)),
        # privacy-scan: allow-next-line ip.public reason="X.509 authorityKeyIdentifier OID, not an IP address"
        extension("2.5.29.35", False, der_sequence(der_tlv(0x80, root_key_id))),
    ]

    def make_certificate(cert_serial: int, issuer: bytes, subject: bytes, spki: bytes,
                         not_before: datetime.datetime, not_after: datetime.datetime,
                         extensions: list[bytes], signer_modulus: int, signer_private: int) -> bytes:
        validity = der_sequence(der_utc_time(not_before), der_utc_time(not_after))
        cert_tbs = der_sequence(
            der_explicit(0, der_integer(2)), der_integer(cert_serial), sha256_rsa, issuer, validity,
            subject, spki, der_explicit(3, der_sequence(*extensions)),
        )
        signature = pkcs1_sha256_sign(cert_tbs, signer_modulus, signer_private)
        return der_sequence(cert_tbs, sha256_rsa, der_bit_string(signature))

    root_der = make_certificate(serial, root_name, root_name, root_spki,
                                now - datetime.timedelta(days=1), now + datetime.timedelta(days=30),
                                root_extensions, root_modulus, root_private)
    leaf_serial = secrets.randbits(127) or 2
    leaf_der = make_certificate(leaf_serial, root_name, leaf_name, leaf_spki,
                                now - datetime.timedelta(hours=1), now + datetime.timedelta(days=20),
                                leaf_extensions, root_modulus, root_private)
    rsa_private = der_sequence(
        der_integer(0), der_integer(leaf_modulus), der_integer(exponent), der_integer(leaf_private),
        der_integer(leaf_p), der_integer(leaf_q), der_integer(leaf_private % (leaf_p - 1)),
        der_integer(leaf_private % (leaf_q - 1)), der_integer(pow(leaf_q, -1, leaf_p)),
    )
    pkcs8 = der_sequence(der_integer(0), rsa_encryption, der_octet_string(rsa_private))
    root_pem = pem_wrap("CERTIFICATE", root_der)
    leaf_pem = pem_wrap("CERTIFICATE", leaf_der)
    (directory / "trust.pem").write_text(root_pem, encoding="utf-8", newline="\n")
    (directory / "server-cert.pem").write_text(leaf_pem + root_pem, encoding="utf-8", newline="\n")
    key_path = directory / "server-key.pem"
    key_path.write_text(pem_wrap("PRIVATE KEY", pkcs8), encoding="utf-8", newline="\n")
    if os.name == "nt":
        for protected in (directory / "server-cert.pem", key_path):
            restrict_windows_acl(protected)
    else:
        os.chmod(directory / "server-cert.pem", 0o600)
        os.chmod(key_path, 0o600)


_WINDOWS_ACL_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$path = $env:LINGRAN_SMOKE_ACL_PATH
if ([string]::IsNullOrEmpty($path)) { throw 'LINGRAN_SMOKE_ACL_PATH is not set' }
$current = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
$admins = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
$allowed = @($current, $system, $admins)
$info = New-Object System.IO.FileInfo $path
$acl = $info.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
$acl.SetAccessRuleProtection($true, $false)
foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) { [void]$acl.RemoveAccessRuleSpecific($rule) }
foreach ($identity in $allowed) {
  $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)
  $acl.AddAccessRule($rule)
}
$info.SetAccessControl($acl)
$finalInfo = New-Object System.IO.FileInfo $path
$final = $finalInfo.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
$rules = @($final.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object {
  [pscustomobject]@{ sid = $_.IdentityReference.Value; type = [string]$_.AccessControlType; inherited = [bool]$_.IsInherited }
})
[pscustomobject]@{ current = $current.Value; protected = [bool]$final.AreAccessRulesProtected; rules = $rules } | ConvertTo-Json -Depth 4 -Compress
'''


def restrict_windows_acl(path: Path) -> dict:
    """Replace a synthetic-PKI file DACL with exactly the current token user, SYSTEM and Administrators."""
    shell = shutil.which("powershell.exe") or shutil.which("powershell")
    check(shell is not None, "Windows PowerShell is required to restrict the synthetic PKI file ACLs")
    environment = os.environ.copy()
    environment["LINGRAN_SMOKE_ACL_PATH"] = str(path.resolve())
    completed = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _WINDOWS_ACL_SCRIPT],
        env=environment, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        raise SmokeFailure(f"ACL update failed for {path.name}: {completed.stdout.strip()} {completed.stderr.strip()}")
    output = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if not output:
        raise SmokeFailure(f"ACL update for {path.name} produced no readback")
    try:
        data = json.loads(output[-1])
    except json.JSONDecodeError as exc:
        raise SmokeFailure(f"ACL readback for {path.name} is not valid JSON: {exc}") from exc
    rules = data.get("rules") or []
    if isinstance(rules, dict):
        rules = [rules]
    current = data.get("current")
    expected = {current, "S-1-5-18", "S-1-5-32-544"}
    actual = {rule.get("sid") for rule in rules}
    check(data.get("protected") is True, f"ACL inheritance is not disabled for synthetic PKI file {path.name}")
    check(len(rules) == 3 and actual == expected and all(rule.get("type") == "Allow" and not rule.get("inherited") for rule in rules),
          f"ACL readback for synthetic PKI file {path.name} is not limited to the current token SID, SYSTEM and Administrators")
    return data


def validate_server_example(bundle: Path, manifest: dict, server: Path, temp_root: Path) -> None:
    """Run real ServerHost preflight on the packaged server example with its deployment root relocated to a temp directory."""
    template_path = resolve_path(bundle, "config/server.example.json")
    template = json.loads(template_path.read_text(encoding="utf-8"))
    platform_name = manifest.get("platform")
    expected_root = "C:/ProgramData/Lingran" if platform_name == "windows" else "/etc/lingran"
    check(template["certificate"]["certificate"]["path"] == expected_root + "/pki/server.pem",
          "server example certificate path is not the platform absolute path")
    check(template["certificate"]["privateKey"]["path"] == expected_root + "/pki/server-key.pem",
          "server example private-key path is not the platform absolute path")
    check(template["quicStream"]["tokenStoreDirectory"] == expected_root + "/tokens",
          "server example token store is not the platform absolute path")
    root = temp_root / "server-example"
    pki_dir = root / "pki"
    pki_dir.mkdir(parents=True, exist_ok=True)
    create_synthetic_pki(pki_dir, "edge.example.com")
    generated_cert = pki_dir / "server-cert.pem"
    target_cert = pki_dir / "server.pem"
    generated_cert.replace(target_cert)
    token_store = root / "tokens"
    issued = run_captured([str(server), "token", "issue", "--store", str(token_store),
                           "--label", "quickstart", "--lifetime-days", "1"], root)
    check(issued.returncode == 0,
          f"ServerHost token issue for the server example failed ({issued.returncode}): {issued.stderr}")
    rendered = json.loads(json.dumps(template))
    rendered["certificate"]["certificate"]["path"] = str(target_cert.resolve())
    rendered["certificate"]["privateKey"]["path"] = str((pki_dir / "server-key.pem").resolve())
    rendered["quicStream"]["tokenStoreDirectory"] = str(token_store.resolve())
    config_path = root / "server.json"
    config_path.write_text(json.dumps(rendered, indent=2) + "\n", encoding="utf-8")
    checked = run_captured([str(server), "check-config", "--config", str(config_path),
                            "--allow-external-certificate-files"], root)
    check(checked.returncode == 0 and "check-config: accepted" in checked.stdout
          and "carrier: StreamCoreV1" in checked.stdout,
          f"packaged ServerHost rejected the rendered config/server.example.json ({checked.returncode}): {checked.stderr} {checked.stdout}")
    print("SMOKE PASS: packaged ServerHost check-config accepts the rendered server.example.json template")

def run_loopback(bundle: Path, manifest: dict, cli: Path, server: Path, temp_root: Path) -> None:
    target_ip = non_loopback_ipv4()
    echo_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    echo_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo_listener.bind(("0.0.0.0", 0))
    echo_listener.listen(1)
    echo_port = echo_listener.getsockname()[1]
    echo_errors: list[str] = []
    echo_connected = threading.Event()

    def echo_server() -> None:
        try:
            echo_listener.settimeout(30)
            connection, _ = echo_listener.accept()
            echo_connected.set()
            with connection:
                while True:
                    chunk = connection.recv(8192)
                    if not chunk:
                        break
                    connection.sendall(chunk)
        except Exception as exc:
            echo_errors.append(str(exc))
        finally:
            echo_listener.close()

    echo_thread = threading.Thread(target=echo_server, daemon=True)
    echo_thread.start()
    create_synthetic_pki(temp_root, "localhost")
    token_store = temp_root / "token-store"
    issued = run_captured([str(server), "token", "issue", "--store", str(token_store),
                           "--label", "smoke", "--lifetime-days", "1"], temp_root)
    check(issued.returncode == 0, f"ServerHost token issue failed ({issued.returncode}): {issued.stderr}")
    token_match = re.search(r"(?m)^token: (\S+)\s*$", issued.stdout)
    check(bool(token_match), "ServerHost token issue did not print a token")
    issued_token = token_match.group(1)
    check(len(issued_token) >= 43, "issued token is unexpectedly short")

    target_cidr = target_ip + "/32"
    server_config = {
        "version": 1,
        "domains": ["localhost"],
        "listeners": [{"id": "primary", "bind": "127.0.0.1", "port": 18443}],
        "certificate": {
            "kind": "manualPem",
            "certificate": {"path": str(temp_root / "server-cert.pem")},
            "privateKey": {"path": str(temp_root / "server-key.pem")},
        },
        "cover": {"mode": "welcome", "welcome": {"brandName": "Lingran Smoke"}},
        "quicStream": {
            "profile": "streamCoreV1",
            "bind": "127.0.0.1",
            "port": 4443,
            "tokenStoreDirectory": str(token_store),
            "allow": [{"cidr": target_cidr, "ports": [echo_port]}],
        },
    }
    server_config_path = temp_root / "server.json"
    server_config_path.write_text(json.dumps(server_config, indent=2) + "\n", encoding="utf-8")
    proxy_port = reserve_free_port()
    client_config = {
        "version": 1,
        "localProxy": {"bind": "127.0.0.1", "port": proxy_port},
        "nodes": [{
            "id": "edge-a", "name": "Edge A",
            "endpoint": "",
            "serverName": "localhost",
            "credential": {"kind": "environment", "name": "LINGRAN_SMOKE_TOKEN"},
        }],
        "pools": [{"id": "primary", "members": ["edge-a"], "selector": "failover"}],
        "policy": {
            "defaultPool": "primary",
            "rulesVersion": 1,
            "rules": [{
                "id": "smoke-explicit-route",
                "match": {"destinationCidr": [target_cidr], "destinationPorts": [echo_port], "transport": "tcp"},
                "action": "route", "pool": "primary",
            }],
        },
        "quicStream": {
            "profile": "streamCoreV1",
        },
    }
    client_config_path = temp_root / "client.json"
    client_config_path.write_text(json.dumps(client_config, indent=2) + "\n", encoding="utf-8")

    server_process = None
    client_process = None
    server_out = temp_root / "server.out.txt"
    server_err = temp_root / "server.err.txt"
    client_out = temp_root / "client.out.txt"
    client_err = temp_root / "client.err.txt"
    try:
        server_process = start_process([str(server), "serve", "--config", str(server_config_path),
                                        "--allow-external-certificate-files", "--ephemeral-ports-for-testing"],
                                       temp_root, None, server_out, server_err)
        server_text = wait_for_output(server_process, server_out, server_err,
                                      ["serve: listening", "carrier: StreamCoreV1", "streamcore:"],
                                      "ServerHost serve", 30)
        check("carrier: StreamCoreV1" in server_text, "ServerHost did not report the StreamCoreV1 carrier")
        check("profile: streamCoreV1" in server_text, "ServerHost did not report profile: streamCoreV1")
        check("alpn=h3" in server_text, "ServerHost did not report the h3 ALPN")
        check("tls=TLS 1.3" in server_text, "ServerHost did not report TLS 1.3 for StreamCoreV1")
        quic_port = parse_streamcore_port(server_text)
        client_config["nodes"][0]["endpoint"] = f"https://127.0.0.1:{quic_port}/"
        client_config_path.write_text(json.dumps(client_config, indent=2) + "\n", encoding="utf-8")
        client_process = start_process([str(cli), "run", "--config", str(client_config_path),
                                        "--trust-root", str(temp_root / "trust.pem")], temp_root,
                                       {"LINGRAN_SMOKE_TOKEN": issued_token}, client_out, client_err)
        wait_for_output(client_process, client_out, client_err,
                        [f"run: listening on 127.0.0.1:{proxy_port}"], "lingran run", 30)
        payload = bytes(((index * 31) + 7) % 251 for index in range(8193))
        deadline = time.monotonic() + 25
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            if client_process.poll() is not None:
                raise SmokeFailure(f"lingran run exited before the flow ({client_process.returncode}). stderr: {read_text(client_err)} stdout: {read_text(client_out)}")
            if server_process.poll() is not None:
                raise SmokeFailure(f"ServerHost exited before the flow ({server_process.returncode}). stderr: {read_text(server_err)} stdout: {read_text(server_out)}")
            try:
                send_socks_echo(proxy_port, target_ip, echo_port, payload)
                break
            except (OSError, SmokeFailure) as exc:
                last_error = exc
                if isinstance(exc, SmokeFailure) and "payload hash mismatch" in str(exc):
                    raise
                time.sleep(0.15)
        else:
            raise SmokeFailure(f"SOCKS/QUIC flow did not complete: {last_error}")
        client_text = wait_for_output(client_process, client_out, client_err,
                                      ["run: listening on 127.0.0.1:", "carrier: StreamCoreV1",
                                       "exit: edge-a state=Connected carrier=StreamCoreV1"],
                                      "lingran run exit state", 10)
        check("carrier: StreamCoreV1" in client_text, "client did not report the StreamCoreV1 carrier")
        check(client_process.poll() is None, "client exited after the flow")
        check(server_process.poll() is None, "ServerHost exited after the flow")
        echo_thread.join(timeout=10)
        check(echo_connected.is_set(), "echo helper did not accept the proxied connection")
        check(not echo_errors, f"echo helper failed: {echo_errors}")
        client_stdout = read_text(client_out)
        client_stderr = read_text(client_err)
        server_stdout = read_text(server_out)
        server_stderr = read_text(server_err)
        all_output = client_stdout + client_stderr + server_stdout + server_stderr
        check(issued_token not in all_output, "issued token leaked into client/server output")
        check(not client_stderr.strip(), f"unexpected client stderr: {client_stderr}")
        unexpected_server = [line for line in server_stderr.splitlines() if line.strip() and
                             "certificate chain is not trusted by the operating system" not in line]
        check(not unexpected_server, f"unexpected server stderr: {server_stderr}")
        print("SMOKE PASS: packaged CLI loopback SOCKS5 -> StreamCoreV1 -> ServerHost -> TCP echo (8193 bytes, exact echo, clean close)")
        print("SMOKE PASS: token not present in client/server output")
    finally:
        stop_process(client_process)
        stop_process(server_process)
        echo_thread.join(timeout=2)
        try:
            echo_listener.close()
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--archive", type=Path, help="optional archive to verify against the bundle and its .sha256 sidecar")
    parser.add_argument("--skip-run", action="store_true", help="static archive/format validation only (for cross-built bundles)")
    parser.add_argument("--skip-loopback", action="store_true", help="skip the local StreamCoreV1 loopback flow")
    parser.add_argument("--allow-dirty", action="store_true", help="accept a local build whose manifest records dirty=true")
    parser.add_argument("--expected-commit", help="require this full git commit in the manifest")
    parser.add_argument("--keep-temp", action="store_true", help="retain the temporary smoke directory for debugging")
    args = parser.parse_args()
    bundle = args.bundle.expanduser().resolve()
    if args.archive:
        args.archive = args.archive.expanduser().resolve()
    try:
        check(bundle.is_dir(), f"bundle directory not found: {bundle}")
        manifest_path = bundle / "manifest.json"
        check(manifest_path.is_file(), f"manifest.json not found in {bundle}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = bundle_file_set(bundle)
        checksum_count = verify_checksums(bundle, files)
        print(f"SMOKE PASS: SHA256SUMS verified ({checksum_count} entries, {len(files)} files)")
        executable_paths = verify_manifest(bundle, files, manifest, args)
        print("SMOKE PASS: manifest, native pins, licenses, SBOM and config templates verified")
        if args.archive:
            verify_archive(bundle, args.archive, files, manifest, executable_paths)
        rid = manifest["runtimeIdentifier"]
        if args.skip_run:
            print("SMOKE PASS: static validation complete (--skip-run; packaged binaries were not executed)")
            return 0
        host_os = {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(py_platform.system().lower())
        machine = py_platform.machine().lower()
        host_arch = {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
        expected = BINARY_EXPECTATIONS[rid]
        host_expected = {"windows": "pe", "linux": "elf", "macos": "macho"}.get(host_os)
        check(host_os == manifest["platform"] and host_arch == manifest["architecture"],
              f"bundle targets {manifest['platform']}/{manifest['architecture']}, host is {host_os}/{host_arch}; use --skip-run for static validation")
        apps = {app["id"]: bundle / app["executable"] for app in manifest["applications"]}
        cli = apps["cli"]
        server = apps["server"]
        cli_help = run_captured([str(cli), "help"], bundle)
        check(cli_help.returncode == 0 and "Lingran v1 client CLI" in cli_help.stdout and "lingran run --config" in cli_help.stdout,
              f"CLI help failed ({cli_help.returncode}): {cli_help.stderr}")
        server_help = run_captured([str(server), "--help"], bundle)
        check(server_help.returncode == 0 and "Lingran.ServerHost serve --config" in server_help.stdout and "StreamCoreV1" in server_help.stdout,
              f"ServerHost --help failed ({server_help.returncode}): {server_help.stderr}")
        service_help = run_captured([str(server), "service", "--help"], bundle)
        check(service_help.returncode == 0 and "service install" in service_help.stdout
              and "service uninstall" in service_help.stdout and "service status" in service_help.stdout,
              f"ServerHost service --help failed ({service_help.returncode}): {service_help.stderr}")
        template_check = run_captured([str(cli), "check-config", "--config", str(bundle / "config/client.example.json")], bundle)
        check(template_check.returncode == 0 and "check-config: accepted" in template_check.stdout and "carrier: StreamCoreV1" in template_check.stdout,
              f"packaged CLI rejected config/client.example.json ({template_check.returncode}): {template_check.stderr} {template_check.stdout}")
        print("SMOKE PASS: packaged CLI help, ServerHost --help/service --help and client config template check-config")
        temp_root = Path(tempfile.mkdtemp(prefix="lingran-smoke-"))
        try:
            validate_server_example(bundle, manifest, server, temp_root)
            if args.skip_loopback:
                print("SMOKE PASS: loopback flow skipped by --skip-loopback; static, help and config checks ran")
                return 0
            run_loopback(bundle, manifest, cli, server, temp_root)
        finally:
            if args.keep_temp:
                print(f"SMOKE NOTE: retained temporary directory: {temp_root}")
            else:
                shutil.rmtree(temp_root, ignore_errors=True)
        print(f"SMOKE PASS: bundle verified: {bundle}")
        return 0
    except SmokeFailure as exc:
        print(f"SMOKE FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
