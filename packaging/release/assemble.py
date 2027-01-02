#!/usr/bin/env python3
"""Assemble deterministic manifest, CycloneDX SBOM, SHA256SUMS and archive for a staged bundle."""
from __future__ import annotations

import argparse
import os
import re
import shutil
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
    normalize_text_bytes,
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
                   file_records: list[dict], nuget_license_files: list[str] | None = None,
                   nuget_packages: list[dict] | None = None) -> dict:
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
    if platform.get("windivert"):
        pin = inputs["nativePins"]["windivert"]
        native["windivert"] = {
            "version": pin["version"],
            "release": pin.get("release", ""),
            "license": pin["license"],
            "selectedLicense": pin.get("selectedLicense", ""),
            "licenseFiles": list(pin.get("licenseFiles", [])),
            "sourceUrl": pin["sourceUrl"],
            "upstream": pin.get("upstream", ""),
            "archiveSha256": pin["archiveSha256"].lower(),
            "archiveBytes": pin.get("archiveBytes"),
            "committed": pin["committed"],
            "files": [
                {
                    "name": entry["name"],
                    "bytes": entry["bytes"],
                    "sha256": entry["sha256"].lower(),
                    "peMachine": entry.get("peMachine"),
                    "authenticode": entry.get("authenticode"),
                }
                for entry in pin["files"]
            ],
            "deliveredPaths": [
                f"{app['id']}/{entry['name']}"
                for app in apps
                for entry in pin["files"]
            ],
        }
    license_targets = [entry["target"] for entry in inputs["bundleLicenses"]
                       if not entry.get("platforms") or rid in entry["platforms"]]
    license_targets += sorted(set(nuget_license_files or []))
    config_targets = [entry["target"] for entry in inputs["configTemplates"]]
    tool_targets = [entry["target"] for entry in inputs["bundleTools"]
                    if not entry.get("platforms") or rid in entry["platforms"]]
    service_targets = sorted(target for target in tool_targets if target.startswith("service/"))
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
        "nugetPackages": nuget_packages or [],
        "configTemplates": config_targets,
        "tools": tool_targets,
        "serviceAssets": service_targets,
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

    def field(tag: str) -> str | None:
        node = element(tag)
        return node.text.strip() if node is not None and node.text and node.text.strip() else None

    metadata = {
        "id": package_id,
        "version": version,
        "license_expression": None,
        "license_file": None,
        "license_url": field("licenseUrl"),
        "authors": field("authors"),
        "owners": field("owners"),
        "copyright": field("copyright"),
        "project_url": field("projectUrl"),
        "repository": None,
    }
    license_element = element("license")
    if license_element is not None and license_element.text:
        license_text = license_element.text.strip()
        if license_element.attrib.get("type") == "file":
            metadata["license_file"] = license_text
        else:
            metadata["license_expression"] = license_text
    repository_element = element("repository")
    if repository_element is not None:
        metadata["repository"] = {key: repository_element.attrib[key] for key in ("type", "url", "commit") if repository_element.attrib.get(key)}
    return metadata


def split_library_key(key: str) -> tuple[str, str]:
    name, separator, version = key.rpartition("/")
    if not separator:
        raise ValueError(f"invalid deps library key: {key}")
    return name, version


SPDX_ROOT = Path(__file__).resolve().parent / "spdx"
LICENSE_FILE_PATTERN = re.compile(
    r"^(?:LICEN[CS]E|COPYING|NOTICE|NOTICES|THIRD[-_ ]?PARTY(?:[-_ ]?NOTICES?)?|COPYRIGHT)(?:\.(?:txt|md|rst|html?|rtf))?$",
    re.IGNORECASE,
)


def iter_bundled_packages(inputs: dict, bundle: Path) -> dict[tuple[str, str], dict]:
    """Return every non-project NuGet package (including runtime packs) referenced by the apps."""
    packages: dict[tuple[str, str], dict] = {}
    for app in inputs["applications"]:
        deps_path = bundle / app["id"] / app["depsFile"]
        if not deps_path.is_file():
            raise FileNotFoundError(f"missing deps file for application {app['id']}: {deps_path}")
        deps = load_json(deps_path)
        for key, library in sorted(deps.get("libraries", {}).items()):
            library_type = library.get("type", "package")
            if library_type == "project":
                continue
            name, version = split_library_key(key)
            if library_type == "runtimepack" and name.startswith("runtimepack."):
                name = name[len("runtimepack."):]
            entry = packages.setdefault((name, version), {"name": name, "version": version, "types": set(), "apps": set()})
            entry["types"].add(library_type)
            entry["apps"].add(app["id"])
    return packages


def license_identifiers(expression: str) -> list[str]:
    return [token for token in re.split(r"\s+(?:AND|OR|WITH)\s+|[()]", expression) if token]


def collect_nuget_licenses(bundle: Path, inputs: dict) -> dict[tuple[str, str], dict]:
    """Collect per-package licence/notice texts from restored NuGet packages into the bundle."""
    packages_root = Path(os.environ.get("NUGET_PACKAGES", str(Path.home() / ".nuget" / "packages")))
    packages = iter_bundled_packages(inputs, bundle)
    nuget_root = bundle / "licenses" / "NuGet"
    if nuget_root.exists():
        shutil.rmtree(nuget_root)
    nuget_root.mkdir(parents=True)
    catalog: dict[tuple[str, str], dict] = {}
    index_rows: list[str] = []
    for (package_id, version), info in sorted(packages.items(), key=lambda item: (item[0][0].lower(), item[0][1])):
        metadata = package_metadata(package_id, version, packages_root)
        if not metadata:
            raise ValueError(f"NuGet package metadata not found in {packages_root} for {package_id} {version}; restore packages before assembling")
        source_dir = packages_root / package_id.lower() / version
        directory_name = package_id.lower()
        if directory_name in ("", ".", "..") or any(separator in directory_name for separator in ("/", "\\")):
            raise ValueError(f"unsafe NuGet package id: {package_id}")
        if version in ("", ".", "..") or any(separator in version for separator in ("/", "\\")):
            raise ValueError(f"unsafe NuGet package version for {package_id}: {version}")
        package_dir = nuget_root / directory_name / version
        package_dir.mkdir(parents=True)
        sources: list[tuple[Path, str]] = []
        seen: set[str] = set()

        def add_source(source: Path, relative: str) -> None:
            if relative.lower() in seen:
                return
            seen.add(relative.lower())
            sources.append((source, relative))

        if metadata.get("license_file"):
            relative = metadata["license_file"].replace("\\", "/")
            rel_path = Path(relative)
            if rel_path.is_absolute() or any(part in ("", ".", "..") for part in rel_path.parts):
                raise ValueError(f"unsafe license file path for {package_id} {version}: {relative}")
            source = source_dir.joinpath(*rel_path.parts)
            if not source.is_file():
                raise ValueError(f"declared license file is missing for {package_id} {version}: {relative}")
            add_source(source, rel_path.as_posix())
        for child in sorted(source_dir.iterdir(), key=lambda path: path.name):
            if child.is_file() and LICENSE_FILE_PATTERN.match(child.name):
                add_source(child, child.name)
        copied_files: list[str] = []
        for source, relative in sources:
            destination = package_dir / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
            copied_files.append(destination.relative_to(bundle).as_posix())
        expression = metadata.get("license_expression")
        if expression:
            identifiers = license_identifiers(expression)
            if not identifiers:
                raise ValueError(f"empty license expression for {package_id} {version}")
            for identifier in identifiers:
                canonical = SPDX_ROOT / f"{identifier}.txt"
                if not canonical.is_file():
                    raise ValueError(f"missing vendored SPDX license text for {identifier} required by {package_id} {version} ({SPDX_ROOT})")
                destination = package_dir / f"SPDX-{identifier}.txt"
                destination.write_bytes(normalize_text_bytes(canonical.read_bytes()))
                copied_files.append(destination.relative_to(bundle).as_posix())
        elif not metadata.get("license_file"):
            raise ValueError(f"NuGet package {package_id} {version} declares neither a license expression nor a license file")
        if not copied_files:
            raise ValueError(f"no license text collected for NuGet package {package_id} {version}")
        declared = f"SPDX expression: {expression}" if expression else f"License file: {metadata['license_file']}"
        notice_lines = [
            "Lingran portable release - third-party NuGet package notice",
            "",
            f"Package: {package_id}",
            f"Version: {version}",
            f"Authors: {metadata.get('authors') or 'not declared in package metadata'}",
            f"Copyright: {metadata.get('copyright') or 'not declared in package metadata'}",
            f"License: {declared}",
            f"Project URL: {metadata.get('project_url') or 'not declared in package metadata'}",
            f"Upstream license URL: {metadata.get('license_url') or 'not declared in package metadata'}",
            f"Present in applications: {', '.join(sorted(info['apps']))}",
            "",
            "Bundled license and notice texts (paths relative to this directory):",
        ]
        for collected in sorted(path.relative_to(package_dir).as_posix() for path in package_dir.rglob("*") if path.is_file()):
            notice_lines.append(f"- {collected}")
        notice_lines += [
            "",
            "Package metadata is transcribed from the restored .nuspec; original package license/notice files are copied verbatim.",
            "Canonical SPDX texts are bundled from packaging/release/spdx and normalized to LF.",
            "",
        ]
        notice_path = package_dir / "NOTICE.txt"
        notice_path.write_bytes("\n".join(notice_lines).encode("utf-8"))
        notice_relative = notice_path.relative_to(bundle).as_posix()
        catalog[(directory_name, version)] = {
            "id": package_id,
            "version": version,
            "license": expression if expression else f"file:{metadata['license_file']}",
            "license_expression": expression,
            "license_file": metadata.get("license_file"),
            "license_files": copied_files,
            "notice": notice_relative,
            "metadata": metadata,
            "apps": sorted(info["apps"]),
        }
        label = f"`{expression}`" if expression else f"file: `{metadata['license_file']}`"
        index_rows.append(f"| `{package_id}` | `{version}` | {label} | [NOTICE.txt]({directory_name}/{version}/NOTICE.txt) |")
    index_lines = [
        "# Bundled NuGet third-party license texts",
        "",
        "Generated by `packaging/release/assemble.py` for every NuGet package (including runtime packs) shipped in this archive's apps.",
        "Each `<package-id>/<version>/` directory contains the package's own license/notice files when shipped, canonical SPDX texts for its declared expression, and a generated `NOTICE.txt` with nuspec metadata.",
        "File-based package licenses are copied from the restored package and represented in `sbom.cdx.json` as a named license file rather than an SPDX expression.",
        "Canonical SPDX texts were obtained from https://github.com/spdx/license-list-data on 2026-12-31 (`MIT.txt` and `LGPL-2.1-only.txt`, normalized to LF line endings) and are redistributed under the SPDX license-list-data project terms.",
        "This index summarizes package metadata and bundled texts; the applicable license texts control.",
        "",
        "| Package | Version | Declared license | Notice |",
        "| --- | --- | --- | --- |",
    ]
    index_lines.extend(index_rows)
    (nuget_root / "INDEX.md").write_bytes(("\n".join(index_lines) + "\n").encode("utf-8"))
    return catalog


def license_entry(value: str) -> dict:
    if "(" not in value and ";" not in value:
        return {"expression": value}
    return {"license": {"name": value}}


def sbom_package_licenses(entry: dict) -> list[dict]:
    metadata = entry["metadata"]
    expression = metadata.get("license_expression")
    if expression:
        return [license_entry(expression)]
    license_file = metadata.get("license_file")
    if license_file:
        return [{"license": {"name": f"Package license file: {license_file}"}}]
    raise ValueError(f"NuGet package {entry['id']} {entry['version']} has no license assertion")


def build_sbom(inputs: dict, platform: dict, rid: str, native_stage: dict, bundle: Path,
               source_commit: str, source_dirty: bool, sdk_version: str,
               license_catalog: dict[tuple[str, str], dict]) -> dict:
    release = inputs["release"]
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
                    license_info = license_catalog.get((package_name.lower(), version))
                    if license_info is None:
                        raise ValueError(f"no collected license files for NuGet package {package_name} {version}")
                    metadata = license_info["metadata"]
                    component = {
                        "type": "framework",
                        "bom-ref": ref,
                        "name": package_name,
                        "version": version,
                        "purl": f"pkg:nuget/{quote(package_name, safe='')}@{version}",
                        "licenses": sbom_package_licenses(license_info),
                        "properties": [
                            {"name": "lingran:licenseFiles", "value": ",".join(license_info["license_files"])},
                            {"name": "lingran:licenseNotice", "value": license_info["notice"]},
                        ],
                    }
                    if metadata.get("license_file"):
                        component["properties"].append({"name": "lingran:licenseFile", "value": metadata["license_file"]})
                    if metadata.get("authors"):
                        component["supplier"] = {"name": metadata["authors"]}
                    if metadata.get("project_url"):
                        component["externalReferences"] = [{"type": "website", "url": metadata["project_url"]}]
                else:
                    ref = f"pkg:nuget/{quote(name, safe='')}@{version}"
                    license_info = license_catalog.get((name.lower(), version))
                    if license_info is None:
                        raise ValueError(f"no collected license files for NuGet package {name} {version}")
                    metadata = license_info["metadata"]
                    component = {
                        "type": "library",
                        "bom-ref": ref,
                        "name": name,
                        "version": version,
                        "purl": f"pkg:nuget/{quote(name, safe='')}@{version}",
                        "licenses": sbom_package_licenses(license_info),
                        "properties": [
                            {"name": "lingran:licenseFiles", "value": ",".join(license_info["license_files"])},
                            {"name": "lingran:licenseNotice", "value": license_info["notice"]},
                        ],
                    }
                    if metadata.get("license_file"):
                        component["properties"].append({"name": "lingran:licenseFile", "value": metadata["license_file"]})
                    if metadata.get("authors"):
                        component["supplier"] = {"name": metadata["authors"]}
                    if metadata.get("project_url"):
                        component["externalReferences"] = [{"type": "website", "url": metadata["project_url"]}]
                    if library.get("sha512"):
                        component["properties"].append({"name": "lingran:nugetSha512", "value": library["sha512"]})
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
                {"name": "lingran:executable", "value": f"{app_id}/{app['executable']}{platform.get('executableSuffix', '')}"},
                {"name": "lingran:depsFile", "value": f"{app_id}/{app['depsFile']}"},
                {"name": "lingran:runtimeIdentifier", "value": rid},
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
            {"name": "lingran:tlsProvider", "value": inputs["nativePins"]["msquic"]["tlsProvider"]},
            {"name": "lingran:runtimeIdentifier", "value": rid},
            {"name": "lingran:sourceKind", "value": source.get("kind", "unknown")},
            {"name": "lingran:sourceSha256", "value": str(source.get("sha256", "")).lower()},
            {"name": "lingran:deliveredPaths", "value": ",".join(delivered_msquic)},
            {"name": "lingran:committedToRepository", "value": "false"},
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
                {"name": "lingran:committedToRepository", "value": "true"},
                {"name": "lingran:wiredIntoHosts", "value": "true" if pin.get("wiredIntoHosts") else "false"},
                {"name": "lingran:deliveredPaths", "value": ",".join(f"{app['id']}/{pin['file']}" for app in inputs["applications"])},
                {"name": "lingran:note", "value": "Bundled with Windows packages for explicit Windows TUN opt-in; the packaging smoke does not exercise TUN."},
            ],
        }
    if platform.get("windivert"):
        pin = inputs["nativePins"]["windivert"]
        windivert_ref = f"native:windivert:{rid}:{pin['version']}"
        native_refs.append(windivert_ref)
        components[windivert_ref] = {
            "type": "library",
            "bom-ref": windivert_ref,
            "name": "WinDivert",
            "version": pin["version"],
            "supplier": {"name": "WinDivert authors"},
            "licenses": [license_entry(pin["license"])],
            "hashes": [{"alg": "SHA-256", "content": entry["sha256"].lower()} for entry in pin["files"]],
            "externalReferences": [
                {"type": "distribution", "url": pin["sourceUrl"]},
                {"type": "website", "url": pin.get("upstream", "")},
            ],
            "properties": [
                {"name": "lingran:selectedLicense", "value": pin.get("selectedLicense", "")},
                {"name": "lingran:committedToRepository", "value": "true" if pin.get("committed") else "false"},
                {"name": "lingran:deliveredPaths", "value": ",".join(
                    f"{app['id']}/{entry['name']}" for app in inputs["applications"] for entry in pin["files"]
                )},
                {"name": "lingran:note", "value": "Bundled unmodified with Windows packages for explicit raw FastTCP and Windows L3 gateway opt-ins; the packaging smoke does not load the driver."},
            ],
        }

    for ref, component in components.items():
        if ref == root_ref or component["type"] == "application" or ref in native_refs:
            continue
        component["properties"].append({"name": "lingran:presentIn", "value": ",".join(sorted(present.get(ref, set())))})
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
            {"name": "lingran:kind", "value": release["kind"]},
            {"name": "lingran:runtimeIdentifier", "value": rid},
            {"name": "lingran:selfContained", "value": "true" if release["selfContained"] else "false"},
            {"name": "lingran:sourceCommit", "value": source_commit},
            {"name": "lingran:sourceDirty", "value": "true" if source_dirty else "false"},
            {"name": "lingran:dotnetSdk", "value": sdk_version},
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
                {"name": "lingran:sourceCommit", "value": source_commit},
                {"name": "lingran:sourceDirty", "value": "true" if source_dirty else "false"},
                {"name": "lingran:dotnetSdk", "value": sdk_version},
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

    if platform.get("windivert"):
        pin = inputs["nativePins"]["windivert"]
        for app in inputs["applications"]:
            for entry in pin["files"]:
                relative = f"{app['id']}/{entry['name']}"
                path = bundle / relative
                if not path.is_file():
                    raise FileNotFoundError(f"Windows bundle is missing WinDivert file: {relative}")
                if path.stat().st_size != entry["bytes"] or sha256_file(path) != entry["sha256"].lower():
                    raise ValueError(f"Windows bundle WinDivert pin mismatch: {relative}")

    license_catalog = collect_nuget_licenses(bundle, inputs)
    nuget_root = bundle / "licenses" / "NuGet"
    nuget_license_files = sorted(path.relative_to(bundle).as_posix() for path in nuget_root.rglob("*") if path.is_file())
    nuget_packages = [
        {
            "id": entry["id"],
            "version": entry["version"],
            "license": entry["license"],
            "licenseFiles": entry["license_files"],
            "notice": entry["notice"],
            "applications": entry["apps"],
        }
        for _, entry in sorted(license_catalog.items())
    ]
    payload: list[dict] = []
    for relative, path in bundle_files(bundle):
        if relative in EXCLUDED_FROM_PAYLOAD:
            continue
        payload.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    manifest = build_manifest(inputs, arguments.rid, platform, native_stage, arguments.source_commit,
                              arguments.source_dirty, arguments.sdk_version, payload,
                              nuget_license_files=nuget_license_files, nuget_packages=nuget_packages)
    write_json(bundle / "manifest.json", manifest)
    sbom = build_sbom(inputs, platform, arguments.rid, native_stage, bundle, arguments.source_commit,
                      arguments.source_dirty, arguments.sdk_version, license_catalog)
    write_json(bundle / "sbom.cdx.json", sbom)
    checksum_lines = []
    for relative, path in bundle_files(bundle):
        if relative == "SHA256SUMS":
            continue
        checksum_lines.append(f"{sha256_file(path)}  {relative}")
    (bundle / "SHA256SUMS").write_bytes(("\n".join(checksum_lines) + "\n").encode("utf-8"))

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
