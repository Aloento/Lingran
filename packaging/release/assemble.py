#!/usr/bin/env python3
"""Assemble deterministic manifest, CycloneDX SBOM, SHA256SUMS and archive for a staged bundle."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree

from release_common import (
    EXCLUDED_FROM_PAYLOAD,
    METADATA_FILES,
    archive_mode,
    bundle_files,
    executable_relpaths,
    load_json,
    sha256_bytes,
    sha256_file,
    write_archive,
    write_json,
    write_sidecar,
)


def app_entry(inputs: dict, platform: dict, app: dict) -> dict:
    app_dir = app["id"]
    return {
        "id": app_dir,
        "project": app["project"],
        "executable": f"{app_dir}/{app['executable']}{platform.get('executableSuffix', '')}",
        "depsFile": f"{app_dir}/{app['depsFile']}",
        "runtimeConfigFile": f"{app_dir}/{app['runtimeConfigFile']}",
        "description": app["description"],
    }


def build_manifest(inputs: dict, rid: str, platform: dict, native_stage: dict,
                   source_commit: str, source_dirty: bool, sdk_version: str,
                   file_records: list[dict]) -> dict:
    release = inputs["release"]
    apps = [app_entry(inputs, platform, app) for app in inputs["applications"]]
    staged = sorted(native_stage["staged"], key=lambda entry: entry["name"])
    delivered_msquic = [
        f"{app['id']}/{entry['name']}" for app in inputs["applications"] for entry in staged
    ]
    primary = next((entry for entry in staged if entry["name"] == ("msquic.dll" if platform["os"] == "windows" else "libmsquic.dylib")), staged[0])
    native = {
        "msquic": {
            "version": inputs["nativePins"]["msquic"]["version"],
            "tlsProvider": inputs["nativePins"]["msquic"]["tlsProvider"],
            "sourceKind": native_stage.get("source", {}).get("kind"),
            "source": native_stage.get("source", {}),
            "upstream": native_stage.get("upstream", {}),
            "license": native_stage.get("license"),
            "licenseFiles": list(native_stage.get("licenseFiles", [])),
            "file": primary["name"],
            "bytes": primary["size"],
            "sha256": primary["sha256"].lower(),
            "files": [
                {"name": entry["name"], "bytes": entry["size"], "sha256": entry["sha256"].lower()}
                for entry in staged
            ],
            "deliveredPaths": delivered_msquic,
        }
    }
    if platform.get("wintun"):
        pin = inputs["nativePins"]["wintun"]
        native["wintun"] = {
            "version": pin["version"],
            "file": pin["file"],
            "bytes": pin["bytes"],
            "sha256": pin["sha256"].lower(),
            "peMachine": pin["peMachine"],
            "license": pin["license"],
            "licenseFiles": list(pin["licenseFiles"]),
            "sourceUrl": pin["sourceUrl"],
            "archiveSha256": pin["archiveSha256"].lower(),
            "committed": pin["committed"],
            "wiredIntoHosts": pin["wiredIntoHosts"],
            "deliveredPaths": [f"{app['id']}/{pin['file']}" for app in apps],
        }
    license_targets = [entry["target"] for entry in inputs["bundleLicenses"]
                       if not entry.get("platforms") or rid in entry["platforms"]]
    config_targets = [entry["target"] for entry in inputs["configTemplates"]]
    tool_targets = [entry["target"] for entry in inputs["bundleTools"]
                    if not entry.get("platforms") or rid in entry["platforms"]]
    payload_bytes = sum(entry["bytes"] for entry in file_records)
    for key in ("fileVersion", "productVersion"):
        if key in inputs["nativePins"]["msquic"]:
            native["msquic"][key] = inputs["nativePins"]["msquic"][key]
    return {
        "schemaVersion": 1,
        "kind": release["kind"],
        "name": release["name"],
        "version": release["version"],
        "runtimeIdentifier": rid,
        "platform": platform["os"],
        "architecture": platform["arch"],
        "configuration": release["configuration"],
        "selfContained": release["selfContained"],
        "source": {"commit": source_commit, "dirty": source_dirty},
        "toolchain": {
            "dotnetSdk": sdk_version,
            "publishReadyToRun": False,
            "debugSymbols": False,
            "errorOnDuplicatePublishOutputFiles": False,
            "archiveFormat": platform["format"],
            "note": "Self-contained Release publish; ErrorOnDuplicatePublishOutputFiles=false resolves the SDK RID/non-RID RuleSets.Tool output collision; product sources are unchanged.",
        },
        "applications": apps,
        "native": native,
        "licenses": license_targets,
        "configTemplates": config_targets,
        "tools": tool_targets,
        "sbom": {"file": "sbom.cdx.json", "format": "CycloneDX", "specVersion": "1.5"},
        "checksums": {"file": "SHA256SUMS", "algorithm": "SHA-256"},
        "files": file_records,
        "fileCount": len(file_records),
        "totalBytes": payload_bytes,
    }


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


def license_entry(value: str) -> dict:
    if "(" not in value and ";" not in value:
        return {"expression": value}
    return {"name": value}


def build_sbom(inputs: dict, platform: dict, rid: str, native_stage: dict, bundle: Path,
               source_commit: str, source_dirty: bool, sdk_version: str) -> dict:
    release = inputs["release"]
    packages_root = Path(os.environ.get("NUGET_PACKAGES", str(Path.home() / ".nuget" / "packages")))
    root_ref = f"bundle:{release['name']}@{release['version']}:{rid}"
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
        executable_stem = app["executable"]
        existing_project_keys = [
            key for key, value in libraries.items()
            if value.get("type") == "project" and split_library_key(key)[0] == executable_stem
        ]
        if not existing_project_keys:
            existing_project_keys = [key for key, value in libraries.items() if value.get("type") == "project"]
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

        app_library = libraries[app_key]
        app_version = split_library_key(app_key)[1]
        components[app_ref] = {
            "type": "application",
            "bom-ref": app_ref,
            "name": executable_stem,
            "version": app_version,
            "licenses": [{"expression": "AGPL-3.0-only"}],
            "properties": [
                {"name": "tsubasa:executable", "value": f"{app_id}/{app['executable']}{platform.get('executableSuffix', '')}"},
                {"name": "tsubasa:depsFile", "value": f"{app_id}/{app['depsFile']}"},
                {"name": "tsubasa:runtimeIdentifier", "value": rid},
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

    staged = sorted(native_stage["staged"], key=lambda entry: entry["name"])
    msquic_ref = f"native:msquic:{rid}:{inputs['nativePins']['msquic']['version']}"
    delivered_msquic = [f"{app['id']}/{entry['name']}" for app in inputs["applications"] for entry in staged]
    source = native_stage.get("source", {})
    unique_hashes = sorted({entry["sha256"].lower() for entry in staged})
    components[msquic_ref] = {
        "type": "library",
        "bom-ref": msquic_ref,
        "name": "msquic",
        "version": inputs["nativePins"]["msquic"]["version"],
        "supplier": {"name": "Microsoft Corporation"},
        "licenses": [license_entry(native_stage.get("license") or "NOASSERTION")],
        "hashes": [{"alg": "SHA-256", "content": digest} for digest in unique_hashes],
        "externalReferences": [
            {"type": "distribution", "url": source.get("url", "")},
        ],
        "properties": [
            {"name": "tsubasa:tlsProvider", "value": inputs["nativePins"]["msquic"]["tlsProvider"]},
            {"name": "tsubasa:runtimeIdentifier", "value": rid},
            {"name": "tsubasa:sourceKind", "value": source.get("kind", "unknown")},
            {"name": "tsubasa:sourceSha256", "value": str(source.get("sha256", "")).lower()},
            {"name": "tsubasa:deliveredPaths", "value": ",".join(delivered_msquic)},
            {"name": "tsubasa:committedToRepository", "value": "false"},
        ],
    }
    native_refs = [msquic_ref]
    if platform.get("wintun"):
        pin = inputs["nativePins"]["wintun"]
        wintun_ref = f"native:wintun:{rid}:{pin['version']}"
        native_refs.append(wintun_ref)
        components[wintun_ref] = {
            "type": "library",
            "bom-ref": wintun_ref,
            "name": "wintun",
            "version": pin["version"],
            "supplier": {"name": "WireGuard LLC"},
            "licenses": [license_entry(pin["license"])],
            "hashes": [{"alg": "SHA-256", "content": pin["sha256"].lower()}],
            "externalReferences": [
                {"type": "distribution", "url": pin["sourceUrl"]},
                {"type": "website", "url": "https://www.wintun.net/"},
            ],
            "properties": [
                {"name": "tsubasa:committedToRepository", "value": "true"},
                {"name": "tsubasa:wiredIntoHosts", "value": "true" if pin.get("wiredIntoHosts") else "false"},
                {"name": "tsubasa:deliveredPaths", "value": ",".join(f"{app['id']}/{pin['file']}" for app in inputs["applications"])},
                {"name": "tsubasa:note", "value": "Bundled with Windows packages for explicit Windows TUN opt-in; the packaging smoke does not exercise TUN."},
            ],
        }

    for ref, component in components.items():
        if ref == root_ref or component["type"] == "application" or ref in native_refs:
            continue
        component["properties"].append({"name": "tsubasa:presentIn", "value": ",".join(sorted(present.get(ref, set())))})
        component["scope"] = "required"

    add_dependency(root_ref, app_refs + native_refs)
    for ref in components:
        depends.setdefault(ref, set())
    for ref in native_refs:
        depends[ref] = set()

    root_component = {
        "type": "application",
        "bom-ref": root_ref,
        "name": release["name"],
        "version": release["version"],
        "description": f"{release['description']} ({rid})",
        "licenses": [{"expression": "AGPL-3.0-only"}],
        "properties": [
            {"name": "tsubasa:kind", "value": release["kind"]},
            {"name": "tsubasa:runtimeIdentifier", "value": rid},
            {"name": "tsubasa:selfContained", "value": "true" if release["selfContained"] else "false"},
            {"name": "tsubasa:sourceCommit", "value": source_commit},
            {"name": "tsubasa:sourceDirty", "value": "true" if source_dirty else "false"},
            {"name": "tsubasa:dotnetSdk", "value": sdk_version},
        ],
    }
    dependency_entries = [{"ref": ref, "dependsOn": sorted(depends[ref])} for ref in sorted(depends)]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        # privacy-scan: allow-next-line domain.url reason="CycloneDX 1.5 public JSON schema identifier"
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "packaging/release/assemble.py", "version": "1"}]},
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--native-metadata", required=True, type=Path)
    parser.add_argument("--rid", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-dirty", action="store_true")
    parser.add_argument("--sdk-version", required=True)
    parser.add_argument("--output-archive", required=True, type=Path)
    arguments = parser.parse_args()

    bundle = arguments.bundle.resolve()
    inputs = load_json(arguments.inputs)
    native_stage = load_json(arguments.native_metadata)
    if arguments.rid not in inputs["platforms"]:
        raise SystemExit(f"unknown runtime identifier: {arguments.rid}")
    platform = inputs["platforms"][arguments.rid]
    if not bundle.is_dir():
        raise SystemExit(f"bundle directory does not exist: {bundle}")
    for name in METADATA_FILES:
        path = bundle / name
        if path.exists():
            path.unlink()

    payload: list[dict] = []
    for relative, path in bundle_files(bundle):
        if relative in EXCLUDED_FROM_PAYLOAD:
            continue
        payload.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    manifest = build_manifest(inputs, arguments.rid, platform, native_stage, arguments.source_commit,
                              arguments.source_dirty, arguments.sdk_version, payload)
    write_json(bundle / "manifest.json", manifest)
    sbom = build_sbom(inputs, platform, arguments.rid, native_stage, bundle, arguments.source_commit,
                      arguments.source_dirty, arguments.sdk_version)
    write_json(bundle / "sbom.cdx.json", sbom)
    checksum_lines = []
    for relative, path in bundle_files(bundle):
        if relative == "SHA256SUMS":
            continue
        checksum_lines.append(f"{sha256_file(path)}  {relative}")
    (bundle / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    bundle_name = bundle.name
    archive_path = arguments.output_archive.resolve()
    native_names = [entry["name"] for entry in native_stage["staged"]]
    executable_paths = executable_relpaths(inputs, platform, native_names)
    modes = {relative: archive_mode(relative, platform["os"], executable_paths)
             for relative, _ in bundle_files(bundle)} if platform["os"] != "windows" else {}
    write_archive(bundle, bundle_name, archive_path, platform["format"], modes)
    archive_hash = write_sidecar(archive_path)
    print(f"manifest: {bundle / 'manifest.json'}")
    print(f"sbom: {bundle / 'sbom.cdx.json'}")
    print(f"checksums: {bundle / 'SHA256SUMS'}")
    print(f"payload_files: {len(payload)}")
    print(f"payload_bytes: {sum(entry['bytes'] for entry in payload)}")
    print(f"archive: {archive_path}")
    print(f"archive_bytes: {archive_path.stat().st_size}")
    print(f"archive_sha256: {archive_hash}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
