#!/usr/bin/env python3
"""Assemble the deterministic manifest, CycloneDX SBOM, SHA256SUMS and ZIP for a staged bundle."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree

EXCLUDED_FROM_PAYLOAD = {"manifest.json", "sbom.cdx.json", "SHA256SUMS"}
METADATA_FILES = {"manifest.json", "sbom.cdx.json", "SHA256SUMS"}
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
FIXED_ZIP_MODE = 0o100644 << 16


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
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")


def bundle_files(bundle: Path) -> list[tuple[str, Path]]:
    entries: list[tuple[str, Path]] = []
    for path in bundle.rglob("*"):
        if path.is_file():
            relative = path.relative_to(bundle).as_posix()
            entries.append((relative, path))
    entries.sort(key=lambda item: item[0])
    return entries


def package_metadata(package_id: str, version: str, packages_root: Path) -> dict:
    directory = packages_root / package_id.lower() / version
    if not directory.is_dir():
        return {}
    nuspec = next(iter(sorted(directory.glob("*.nuspec"))), None)
    if nuspec is None:
        return {}
    try:
        root = ElementTree.parse(nuspec).getroot()
    except ElementTree.ParseError:
        return {}
    namespace = root.tag.split("}")[0].strip("{") if "}" in root.tag else ""
    prefix = f"{{{namespace}}}" if namespace else ""

    def element(tag: str):
        return root.find(f".//{prefix}{tag}")

    metadata = {"license_expression": None, "license_file": None, "authors": None, "project_url": None}
    license_element = element("license")
    if license_element is not None and license_element.text:
        text = license_element.text.strip()
        if license_element.attrib.get("type") == "file":
            metadata["license_file"] = text
        else:
            metadata["license_expression"] = text
    authors_element = element("authors")
    if authors_element is not None and authors_element.text:
        metadata["authors"] = authors_element.text.strip()
    project_element = element("projectUrl")
    if project_element is not None and project_element.text:
        metadata["project_url"] = project_element.text.strip()
    return metadata


def split_library_key(key: str) -> tuple[str, str]:
    name, separator, version = key.rpartition("/")
    if not separator:
        raise ValueError(f"invalid deps library key: {key}")
    return name, version


def build_manifest(bundle: Path, inputs: dict, source_commit: str, source_dirty: bool,
                   sdk_version: str, file_records: list[dict]) -> dict:
    release = inputs["release"]
    native = inputs["native"]
    apps = []
    for app in inputs["applications"]:
        apps.append({
            "id": app["id"],
            "project": app["project"],
            "executable": f"{app['id']}/{app['executable']}",
            "depsFile": f"{app['id']}/{app['depsFile']}",
            "description": app["description"],
        })

    def native_entry(pin: dict, delivered: list[str], extra: dict | None = None) -> dict:
        entry = {
            "version": pin["version"],
            "sha256": pin["sha256"].lower(),
            "bytes": pin["bytes"],
            "peMachine": pin["peMachine"],
            "license": pin["license"],
            "committed": pin["committed"],
            "deliveredPaths": delivered,
            "licenseFiles": list(pin["licenseFiles"]),
        }
        if "tlsProvider" in pin:
            entry["tlsProvider"] = pin["tlsProvider"]
        if "fileVersion" in pin:
            entry["fileVersion"] = pin["fileVersion"]
        if "productVersion" in pin:
            entry["productVersion"] = pin["productVersion"]
        if "nuget" in pin:
            entry["nuget"] = dict(pin["nuget"])
        if "sourceUrl" in pin:
            entry["sourceUrl"] = pin["sourceUrl"]
            entry["archiveSha256"] = pin["archiveSha256"].lower()
        if "wiredIntoHosts" in pin:
            entry["wiredIntoHosts"] = pin["wiredIntoHosts"]
        if extra:
            entry.update(extra)
        return entry

    msquic_paths = [f"{app['id']}/{native['msquic']['file']}" for app in inputs["applications"]]
    wintun_paths = [f"{app['id']}/{native['wintun']['file']}" for app in inputs["applications"]]
    payload_bytes = sum(entry["bytes"] for entry in file_records)
    manifest = {
        "schemaVersion": 1,
        "kind": release["kind"],
        "name": release["name"],
        "version": release["version"],
        "runtimeIdentifier": release["runtimeIdentifier"],
        "configuration": release["configuration"],
        "selfContained": release["selfContained"],
        "source": {"commit": source_commit, "dirty": source_dirty},
        "toolchain": {
            "dotnetSdk": sdk_version,
            "publishReadyToRun": False,
            "debugSymbols": False,
            "errorOnDuplicatePublishOutputFiles": False,
            "note": "ErrorOnDuplicatePublishOutputFiles=false resolves the SDK RID/non-RID RuleSets.Tool output collision; product sources are unchanged.",
        },
        "applications": apps,
        "native": {
            "msquic": native_entry(native["msquic"], msquic_paths),
            "wintun": native_entry(native["wintun"], wintun_paths, {}),
        },
        "licenses": [entry["target"] for entry in inputs["bundleLicenses"]],
        "sbom": {"file": "sbom.cdx.json", "format": "CycloneDX", "specVersion": "1.5"},
        "checksums": {"file": "SHA256SUMS", "algorithm": "SHA-256"},
        "files": file_records,
        "fileCount": len(file_records),
        "totalBytes": payload_bytes,
    }
    manifest["native"]["wintun"]["repositoryPath"] = native["wintun"]["repositoryPath"]
    return manifest


def build_sbom(inputs: dict, bundle: Path, source_commit: str, source_dirty: bool,
               sdk_version: str) -> dict:
    release = inputs["release"]
    native = inputs["native"]
    packages_root = Path(os.environ.get("NUGET_PACKAGES", str(Path.home() / ".nuget" / "packages")))
    root_ref = f"bundle:{release['name']}@{release['version']}:{release['runtimeIdentifier']}"

    components: dict[str, dict] = {}
    depends: dict[str, set[str]] = {root_ref: set()}
    present: dict[str, set[str]] = {}
    app_refs: list[str] = []

    def add_dependency(ref: str, dependencies: list[str]) -> None:
        depends.setdefault(ref, set()).update(dependencies)

    for app in inputs["applications"]:
        app_id = app["id"]
        app_ref = f"app:{app_id}"
        app_refs.append(app_ref)
        deps_path = bundle / app_id / app["depsFile"]
        if not deps_path.is_file():
            raise FileNotFoundError(f"missing deps file for application {app_id}: {deps_path}")
        deps = load_json(deps_path)
        runtime_target = deps["runtimeTarget"]["name"]
        targets = deps.get("targets", {})
        target = targets.get(runtime_target)
        if target is None:
            target = next(iter(targets.values()), {})
        libraries = deps.get("libraries", {})
        executable_stem = Path(app["executable"]).stem

        existing_project_keys = [
            key for key, value in libraries.items()
            if value.get("type") == "project" and split_library_key(key)[0] == executable_stem
        ]
        if not existing_project_keys:
            existing_project_keys = [
                key for key, value in libraries.items() if value.get("type") == "project"
            ]
        if len(existing_project_keys) != 1:
            raise ValueError(f"cannot identify the application entry in {deps_path}")
        app_key = existing_project_keys[0]

        key_to_ref: dict[str, str] = {}
        for key in target:
            if key == app_key:
                ref = app_ref
            elif key not in libraries:
                continue
            else:
                name, version = split_library_key(key)
                library = libraries[key]
                library_type = library.get("type", "package")
                if library_type == "project":
                    ref = f"pkg:generic/{quote(name, safe='')}@{version}"
                    component = {
                        "type": "library",
                        "bom-ref": ref,
                        "name": name,
                        "version": version,
                        "purl": f"pkg:generic/{quote(name, safe='')}@{version}",
                        "licenses": [{"expression": "AGPL-3.0-only"}],
                        "properties": [],
                    }
                elif library_type == "runtimepack":
                    package_name = name[len("runtimepack."):] if name.startswith("runtimepack.") else name
                    ref = f"pkg:nuget/{quote(package_name, safe='')}@{version}"
                    metadata = package_metadata(package_name, version, packages_root)
                    component = {
                        "type": "framework",
                        "bom-ref": ref,
                        "name": package_name,
                        "version": version,
                        "purl": f"pkg:nuget/{quote(package_name, safe='')}@{version}",
                        "licenses": [{"expression": metadata.get("license_expression") or "NOASSERTION"}],
                        "properties": [],
                    }
                    if metadata.get("authors"):
                        component["supplier"] = {"name": metadata["authors"]}
                    if metadata.get("project_url"):
                        component["externalReferences"] = [{"type": "website", "url": metadata["project_url"]}]
                else:
                    ref = f"pkg:nuget/{quote(name, safe='')}@{version}"
                    metadata = package_metadata(name, version, packages_root)
                    component = {
                        "type": "library",
                        "bom-ref": ref,
                        "name": name,
                        "version": version,
                        "purl": f"pkg:nuget/{quote(name, safe='')}@{version}",
                        "licenses": [{"expression": metadata.get("license_expression") or "NOASSERTION"}],
                        "properties": [],
                    }
                    if metadata.get("authors"):
                        component["supplier"] = {"name": metadata["authors"]}
                    if metadata.get("project_url"):
                        component["externalReferences"] = [{"type": "website", "url": metadata["project_url"]}]
                    if library.get("sha512"):
                        component["properties"].append({"name": "tsubasa:nugetSha512", "value": library["sha512"]})
                components.setdefault(ref, component)
            key_to_ref[key] = ref
            present.setdefault(ref, set()).add(app_id)

        # application component
        app_library = libraries[app_key]
        app_version = split_library_key(app_key)[1]
        components[app_ref] = {
            "type": "application",
            "bom-ref": app_ref,
            "name": executable_stem,
            "version": app_version,
            "licenses": [{"expression": "AGPL-3.0-only"}],
            "properties": [
                {"name": "tsubasa:executable", "value": f"{app_id}/{app['executable']}"},
                {"name": "tsubasa:depsFile", "value": f"{app_id}/{app['depsFile']}"},
                {"name": "tsubasa:runtimeIdentifier", "value": release["runtimeIdentifier"]},
            ],
        }
        if app_library.get("type") != "project":
            raise ValueError(f"unexpected application library type for {app_key}")
        present.setdefault(app_ref, set()).add(app_id)

        for key, entry in target.items():
            if key not in key_to_ref:
                continue
            ref = key_to_ref[key]
            direct = []
            for dep_name, dep_version in (entry.get("dependencies") or {}).items():
                dep_key = f"{dep_name}/{dep_version}"
                if dep_key in key_to_ref:
                    direct.append(key_to_ref[dep_key])
            add_dependency(ref, direct)

    # Native components
    msquic_ref = f"native:msquic:win-x64:{native['msquic']['version']}"
    wintun_ref = f"native:wintun:win-x64:{native['wintun']['version']}"
    msquic_pin = native["msquic"]
    wintun_pin = native["wintun"]
    components[msquic_ref] = {
        "type": "library",
        "bom-ref": msquic_ref,
        "name": "msquic",
        "version": msquic_pin["version"],
        "supplier": {"name": "Microsoft Corporation"},
        "licenses": [{"expression": msquic_pin["license"]}],
        "hashes": [{"alg": "SHA-256", "content": msquic_pin["sha256"].lower()}],
        "externalReferences": [
            {"type": "website", "url": msquic_pin["nuget"]["url"]},
            {"type": "vcs", "url": msquic_pin["nuget"]["sourceRepository"]},
            {"type": "distribution", "url": "https://api.nuget.org/v3-flatcontainer/microsoft.native.quic.msquic.openssl/2.6.5/microsoft.native.quic.msquic.openssl.2.6.5.nupkg"},
        ],
        "properties": [
            {"name": "tsubasa:tlsProvider", "value": msquic_pin["tlsProvider"]},
            {"name": "tsubasa:fileVersion", "value": msquic_pin["fileVersion"]},
            {"name": "tsubasa:productVersion", "value": msquic_pin["productVersion"]},
            {"name": "tsubasa:nugetId", "value": msquic_pin["nuget"]["id"]},
            {"name": "tsubasa:nugetVersion", "value": msquic_pin["nuget"]["version"]},
            {"name": "tsubasa:nugetPackageSha256", "value": msquic_pin["nuget"]["packageSha256"].lower()},
            {"name": "tsubasa:sourceCommit", "value": msquic_pin["nuget"]["sourceCommit"]},
            {"name": "tsubasa:committedToRepository", "value": "false"},
            {"name": "tsubasa:deliveredPaths", "value": ",".join(f"{app['id']}/{msquic_pin['file']}" for app in inputs['applications'])},
        ],
    }
    components[wintun_ref] = {
        "type": "library",
        "bom-ref": wintun_ref,
        "name": "wintun",
        "version": wintun_pin["version"],
        "supplier": {"name": "WireGuard LLC"},
        "licenses": [{"name": wintun_pin["license"]}],
        "hashes": [{"alg": "SHA-256", "content": wintun_pin["sha256"].lower()}],
        "externalReferences": [
            {"type": "distribution", "url": wintun_pin["sourceUrl"]},
            {"type": "website", "url": "https://www.wintun.net/"},
        ],
        "properties": [
            {"name": "tsubasa:committedToRepository", "value": "true"},
            {"name": "tsubasa:wiredIntoHosts", "value": "false" if not wintun_pin.get("wiredIntoHosts") else "true"},
            {"name": "tsubasa:deliveredPaths", "value": ",".join(f"{app['id']}/{wintun_pin['file']}" for app in inputs['applications'])},
            {"name": "tsubasa:note", "value": "Bundled for the Windows TUN libraries; no current CLI/ServerHost path loads wintun.dll."},
        ],
    }

    # Presence properties for managed components
    for ref, component in components.items():
        if ref in (root_ref, msquic_ref, wintun_ref) or component["type"] == "application":
            continue
        component["properties"].append({"name": "tsubasa:presentIn", "value": ",".join(sorted(present.get(ref, set())))})
        component["scope"] = "required"

    add_dependency(root_ref, app_refs + [msquic_ref, wintun_ref])
    for ref in components:
        depends.setdefault(ref, set())
    for ref in (msquic_ref, wintun_ref):
        depends[ref] = set()

    root_component = {
        "type": "application",
        "bom-ref": root_ref,
        "name": release["name"],
        "version": release["version"],
        "description": "Reproducible Windows x64 reference deliverable (self-contained CLI and ServerHost)",
        "licenses": [{"expression": "AGPL-3.0-only"}],
        "properties": [
            {"name": "tsubasa:kind", "value": release["kind"]},
            {"name": "tsubasa:runtimeIdentifier", "value": release["runtimeIdentifier"]},
            {"name": "tsubasa:selfContained", "value": "true" if release["selfContained"] else "false"},
            {"name": "tsubasa:sourceCommit", "value": source_commit},
            {"name": "tsubasa:sourceDirty", "value": "true" if source_dirty else "false"},
            {"name": "tsubasa:dotnetSdk", "value": sdk_version},
        ],
    }
    dependency_entries = []
    for ref in sorted(depends):
        dependency_entries.append({"ref": ref, "dependsOn": sorted(depends[ref])})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        # privacy-scan: allow-next-line domain.url reason="CycloneDX 1.5 public JSON schema identifier"
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "packaging/windows-x64/assemble.py",
                        "version": "1",
                    }
                ]
            },
            "component": root_component,
            "properties": [
                {"name": "tsubasa:sourceCommit", "value": source_commit},
                {"name": "tsubasa:sourceDirty", "value": "true" if source_dirty else "false"},
                {"name": "tsubasa:dotnetSdk", "value": sdk_version},
            ],
        },
        "components": [components[ref] for ref in sorted(components)],
        "dependencies": dependency_entries,
    }


def write_zip(bundle: Path, bundle_name: str, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        for relative, path in bundle_files(bundle):
            info = zipfile.ZipInfo(f"{bundle_name}/{relative}", date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = FIXED_ZIP_MODE
            info.create_system = 3
            archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--output-zip", required=True, type=Path)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-dirty", action="store_true")
    parser.add_argument("--sdk-version", required=True)
    arguments = parser.parse_args()

    bundle = arguments.bundle.resolve()
    inputs = load_json(arguments.inputs)
    if not bundle.is_dir():
        raise SystemExit(f"bundle directory does not exist: {bundle}")

    # Remove stale metadata from a previous assembly attempt inside this staged copy.
    for name in METADATA_FILES | {"README.md", "smoke.ps1"}:
        path = bundle / name
        if path.exists() and name not in {"README.md", "smoke.ps1"}:
            path.unlink()

    payload: list[dict] = []
    for relative, path in bundle_files(bundle):
        if relative in EXCLUDED_FROM_PAYLOAD:
            continue
        payload.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})

    manifest = build_manifest(
        bundle, inputs, arguments.source_commit, arguments.source_dirty, arguments.sdk_version, payload
    )
    write_json(bundle / "manifest.json", manifest)

    sbom = build_sbom(inputs, bundle, arguments.source_commit, arguments.source_dirty, arguments.sdk_version)
    write_json(bundle / "sbom.cdx.json", sbom)

    checksum_lines = []
    for relative, path in bundle_files(bundle):
        if relative == "SHA256SUMS":
            continue
        checksum_lines.append(f"{sha256_file(path)}  {relative}")
    (bundle / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    bundle_name = bundle.name
    zip_path = arguments.output_zip.resolve()
    write_zip(bundle, bundle_name, zip_path)
    zip_hash = sha256_file(zip_path)
    (zip_path.parent / (zip_path.name + ".sha256")).write_text(f"{zip_hash}  {zip_path.name}\n", encoding="utf-8")

    print(f"manifest: {bundle / 'manifest.json'}")
    print(f"sbom: {bundle / 'sbom.cdx.json'}")
    print(f"checksums: {bundle / 'SHA256SUMS'}")
    print(f"payload_files: {len(payload)}")
    print(f"payload_bytes: {sum(entry['bytes'] for entry in payload)}")
    print(f"bundle_sha256sums_files: {len(checksum_lines)}")
    print(f"zip: {zip_path}")
    print(f"zip_bytes: {zip_path.stat().st_size}")
    print(f"zip_sha256: {zip_hash}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
