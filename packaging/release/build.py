#!/usr/bin/env python3
"""Build a deterministic portable Lingran release archive for one runtime identifier."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from release_common import copy_normalized_text, load_json, normalize_text_bytes, sha256_file, write_json

REPO_ROOT = Path(__file__).resolve().parents[2]


def fail(message: str) -> None:
    raise SystemExit("error: " + message)


def run(command: list[str], *, cwd: Path | None = None, capture: bool = True) -> subprocess.CompletedProcess:
    print("+ " + " ".join(str(part) for part in command), flush=True)
    completed = subprocess.run(
        [str(part) for part in command],
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    if capture:
        if completed.stdout:
            print(completed.stdout, end="" if completed.stdout.endswith("\n") else "\n")
        if completed.stderr:
            print(completed.stderr, end="" if completed.stderr.endswith("\n") else "\n", file=sys.stderr)
    return completed


def run_checked(command: list[str], *, cwd: Path | None = None, label: str = "command", capture: bool = True) -> subprocess.CompletedProcess:
    completed = run(command, cwd=cwd, capture=capture)
    if completed.returncode != 0:
        fail(f"{label} failed with exit code {completed.returncode}")
    return completed


def resolve_executable(explicit: str | None, names: list[str], fallbacks: list[Path], label: str) -> str:
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_file():
            return str(path.resolve())
        fail(f"{label} executable not found: {explicit}")
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for fallback in fallbacks:
        if fallback.is_file():
            return str(fallback.resolve())
    fail(f"{label} executable not found. Pass --dotnet <path> or add it to PATH.")


def git_state(repo: Path) -> tuple[str, bool]:
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"], text=True, capture_output=True)
    if head.returncode != 0:
        fail("git rev-parse failed: " + head.stderr.strip())
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"], text=True, capture_output=True)
    if status.returncode != 0:
        fail("git status failed: " + status.stderr.strip())
    return head.stdout.strip(), bool(status.stdout.strip())


def check_version(repo: Path, inputs: dict) -> None:
    props = (repo / "Directory.Build.props").read_text(encoding="utf-8")
    match = re.search(r"<Version>([^<]+)</Version>", props)
    expected = inputs["release"]["version"]
    if not match or match.group(1) != expected:
        fail(f"inputs release.version {expected!r} does not match Directory.Build.props <Version>")
    for relative in ("src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj",
                     "src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj"):
        mobile = (repo / relative).read_text(encoding="utf-8")
        display = re.search(r"<ApplicationDisplayVersion>([^<]+)</ApplicationDisplayVersion>", mobile)
        if not display or display.group(1) != expected:
            fail(f"{relative} ApplicationDisplayVersion does not match {expected}")


def verify_file(path: Path, expected_bytes: int, expected_sha256: str, label: str) -> None:
    if not path.is_file():
        fail(f"{label} not found: {path}")
    actual_bytes = path.stat().st_size
    if actual_bytes != expected_bytes:
        fail(f"{label} size mismatch: expected {expected_bytes}, got {actual_bytes}")
    actual_sha = sha256_file(path)
    if actual_sha != expected_sha256.lower():
        fail(f"{label} SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual_sha}")


def load_and_verify_native(native_dir: Path, repo: Path, rid: str, inputs: dict,
                           work_root: Path | None = None) -> tuple[dict, Path]:
    manifest = load_json(repo / "native/msquic/manifest.json")
    artifact = manifest["artifacts"][rid]
    metadata_path = native_dir / "stage-metadata.json"
    if metadata_path.is_file():
        metadata = load_json(metadata_path)
        if metadata.get("rid") != rid:
            fail(f"staged native metadata RID {metadata.get('rid')!r} does not match {rid}")
        if metadata.get("version") != inputs["nativePins"]["msquic"]["version"]:
            fail("staged native metadata version does not match release inputs")
    else:
        staged_records = []
        for entry in artifact["stage"]:
            member = artifact["members"][entry["member"]]
            staged_records.append({
                "name": entry["name"],
                "member": entry["member"],
                "size": member["size"],
                "sha256": member["sha256"].lower(),
            })
        metadata = {
            "schema": 1,
            "component": manifest["component"],
            "version": manifest["version"],
            "tlsProvider": manifest["tlsProvider"],
            "rid": rid,
            "source": {"kind": artifact["kind"], "url": artifact.get("url", ""), "size": artifact["size"],
                       "sha256": artifact["sha256"].lower()},
            "license": artifact.get("license", "NOASSERTION"),
            "licenseFiles": artifact.get("licenseFiles", []),
            "upstream": artifact.get("upstream", {}),
            "staged": staged_records,
        }
        if work_root is not None:
            metadata_path = work_root / f"native-{rid}-stage-metadata.json"
            write_json(metadata_path, metadata)
    expected_by_name = {entry["name"]: entry for entry in artifact["stage"]}
    records = metadata.get("staged") or []
    actual_names = {record.get("name") for record in records}
    if actual_names != set(expected_by_name):
        fail(f"staged native file set {sorted(actual_names)} does not match pinned stage set {sorted(expected_by_name)}")
    for record in records:
        entry = expected_by_name[record["name"]]
        member = artifact["members"][entry["member"]]
        path = native_dir / record["name"]
        verify_file(path, member["size"], member["sha256"], f"staged {rid}/{record['name']}")
        if record.get("size") != member["size"] or record.get("sha256", "").lower() != member["sha256"].lower():
            fail(f"stage metadata disagrees with pinned manifest for {record['name']}")
    if metadata.get("source", {}).get("sha256", "").lower() != artifact["sha256"].lower():
        fail("stage metadata source SHA-256 disagrees with pinned manifest")
    return metadata, metadata_path


def prepare_native(native_dir_arg: str | None, work_root: Path, repo: Path, rid: str, inputs: dict,
                   offline: bool, archive: str | None) -> tuple[dict, Path]:
    if native_dir_arg and (offline or archive):
        fail("--native-dir cannot be combined with --offline or --archive")
    if native_dir_arg:
        directory = Path(native_dir_arg).expanduser().resolve()
        if not directory.is_dir():
            fail(f"native directory not found: {directory}")
        return load_and_verify_native(directory, repo, rid, inputs, work_root)
    stage_dir = work_root / "native"
    command = [
        sys.executable, str(repo / "scripts/ci/stage-msquic.py"),
        "--rid", rid, "--out-dir", str(stage_dir),
        "--cache-dir", str(repo / "tmp/native-supply-cache"),
    ]
    if offline:
        command.append("--offline")
    if archive:
        command.extend(["--archive", str(Path(archive).expanduser().resolve())])
    run_checked(command, cwd=repo, label=f"staging MsQuic for {rid}")
    return load_and_verify_native(stage_dir, repo, rid, inputs, work_root)


def owned_remove(path: Path, output_root: Path) -> None:
    if not path.exists():
        return
    root = output_root.resolve()
    full = path.resolve()
    try:
        full.relative_to(root)
    except ValueError:
        fail(f"refusing to remove path outside output root: {full}")
    if full == root:
        fail(f"refusing to remove output root: {full}")
    if full.is_dir():
        shutil.rmtree(full)
    else:
        full.unlink()


def server_root_for(platform: dict) -> str:
    """Absolute deployment root baked into the packaged server example and README commands."""
    return "C:/ProgramData/Lingran" if platform["os"] == "windows" else "/etc/lingran"


def render_server_example_template(repo: Path, relative_source: str, platform: dict) -> str:
    source = repo / relative_source
    if not source.is_file():
        fail(f"missing server config template: {source}")
    text = source.read_text(encoding="utf-8")
    text = text.replace("@SERVER_ROOT@", server_root_for(platform))
    if "@SERVER_ROOT@" in text or "{{" in text or "}}" in text:
        fail(f"unresolved placeholder in server config template: {relative_source}")
    return text


def render_bundle_readme(repo: Path, inputs: dict, rid: str, platform: dict, commit: str) -> str:
    template_path = repo / inputs["bundleReadme"]["template"]
    text = template_path.read_text(encoding="utf-8")
    suffix = platform["executableSuffix"]
    server_root = server_root_for(platform)
    pki_dir = f"{server_root}/pki"
    token_store = f"{server_root}/tokens"
    server_config = f"{server_root}/server.json"
    ca_file = f"{pki_dir}/ca.pem"
    apps = {app["id"]: app for app in inputs["applications"]}
    is_win = platform["os"] == "windows"
    def path_for(app_id: str) -> str:
        name = apps[app_id]["executable"] + suffix
        return f"{app_id}\\{name}" if is_win else f"./{app_id}/{name}"
    cli = path_for("cli")
    server = path_for("server")
    desktop = path_for("desktop")
    license_join = "`licenses/`"
    if platform["os"] == "linux":
        platform_notes = (
            "Linux runtime note: install the system libraries required by the pinned MsQuic package "
            "(`libssl3t64` and `libnuma1` on Ubuntu 24.04). Run "
            f"`chmod 600 {pki_dir}/server.pem {pki_dir}/server-key.pem`. Optional ServerHost systemd service "
            f"management is built into the C# ServerHost command: `sudo {server} service install --config {server_config} --name lingran-server --dry-run` "
            "previews the unit; omit `--dry-run` to install it (see `service/README.md`). "
            "The archive does not install or start a service itself."
        )
    elif platform["os"] == "macos":
        platform_notes = (
            "macOS runtime note: this archive carries the pinned self-built MsQuic 2.6.5 dylibs "
            f"(macOS 13 deployment target). Run `chmod 600 {pki_dir}/server.pem {pki_dir}/server-key.pem`. The "
            "GUI is unsigned and not notarized; no app bundle or installer is provided. Optional "
            "ServerHost launchd service management is built into the C# ServerHost command: "
            f"`sudo {server} service install --config {server_config} --name lingran-server --dry-run` previews the plist; "
            "omit `--dry-run` to install it (see `service/README.md`). "
            "The archive does not install or start a service itself."
        )
    else:
        platform_notes = (
            "Windows runtime note: `wintun.dll` (Wintun 0.14.1) and `WinDivert.dll` with `WinDivert64.sys` "
            "(WinDivert 2.2.2) are staged beside each app for the explicit Windows TUN, raw FastTCP and Windows L3 "
            "gateway opt-ins, but ordinary proxy use and this smoke do not load them. Installing or starting either "
            "kernel driver requires an elevated (Administrator) terminal. WinDivert is distributed unmodified under "
            "LGPL-3.0-only (selected from LGPL-3.0-only OR GPL-2.0-only); see `licenses/WinDivert-LICENSE.txt`, "
            "`licenses/WinDivert-NOTICE.txt` and `licenses/WinDivert-PROVENANCE.txt`. Windows SmartScreen may warn "
            "because the archive is unsigned. Optional ServerHost Windows service management is built into "
            f"the C# ServerHost command: `{server} service install --config {server_config} --name lingran-server --dry-run` "
            "previews the registration; omit `--dry-run` to install it (see `service/README.md`). "
            "The archive does not install or start a service itself."
        )
    extra_tool = (
        "- `smoke.ps1` - optional Windows PowerShell wrapper for the same bundle verification.\n"
        if is_win else ""
    )
    # The Unix template stores configuration/PKI/tokens under root-owned /etc/lingran and
    # listens on privileged ports 443/8443. Keep server commands explicitly privileged and the
    # client commands unprivileged.
    server_prefix = "" if is_win else "sudo "
    unix_sudo_note = (
        ""
        if is_win
        else (
            " On Unix the template's deployment root is root-owned and ports 443/8443 are privileged, "
            "so the server commands below run with `sudo`; the client commands remain unprivileged."
        )
    )
    unix_server_sudo_note = "" if is_win else "; use `sudo` for server-side commands on Unix"
    replacements = {
        "{{VERSION}}": inputs["release"]["version"],
        "{{RID}}": rid,
        "{{COMMIT}}": commit,
        "{{CLI_FILE}}": apps["cli"]["executable"] + suffix,
        "{{SERVER_FILE}}": apps["server"]["executable"] + suffix,
        "{{DESKTOP_FILE}}": apps["desktop"]["executable"] + suffix,
        "{{CLI_HELP}}": f"{cli} help",
        "{{SERVER_HELP}}": f"{server} --help",
        "{{DESKTOP_LAUNCH}}": desktop,
        "{{SERVER_ROOT}}": server_root,
        "{{PKI_DIR}}": pki_dir,
        "{{TOKEN_STORE}}": token_store,
        "{{SERVER_CONFIG}}": server_config,
        "{{CA_FILE}}": ca_file,
        "{{TOKEN_ISSUE}}": f'{server_prefix}{server} token issue --store "{token_store}" --label quickstart',
        "{{SERVER_CHECK}}": f'{server_prefix}{server} check-config --config "{server_config}" --allow-external-certificate-files',
        "{{SERVER_SERVE}}": f'{server_prefix}{server} serve --config "{server_config}" --allow-external-certificate-files',
        "{{UNIX_SUDO_NOTE}}": unix_sudo_note,
        "{{UNIX_SERVER_SUDO_NOTE}}": unix_server_sudo_note,
        "{{CLIENT_CHECK}}": f"{cli} check-config --config client.json",
        "{{CLIENT_RUN}}": f'{cli} run --config client.json --trust-root "{ca_file}"',
        "{{PLATFORM_NOTES}}": platform_notes,
        "{{EXTRA_TOOL}}": extra_tool,
    }
    for needle, value in replacements.items():
        text = text.replace(needle, value)
    if "{{" in text or "}}" in text:
        fail("unresolved placeholder in bundle README template")
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rid", required=True, choices=["win-x64", "linux-x64", "linux-arm64", "osx-x64", "osx-arm64"])
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "artifacts/release")
    parser.add_argument("--inputs", type=Path, default=REPO_ROOT / "packaging/release/inputs.json")
    parser.add_argument("--native-dir", help="pre-staged MsQuic directory (stage-metadata.json or pinned files)")
    parser.add_argument("--offline", action="store_true", help="stage MsQuic only from the cache")
    parser.add_argument("--archive", help="pre-downloaded MsQuic archive or locally built source-build file")
    parser.add_argument("--allow-dirty", action="store_true", help="local non-redistributable test build")
    parser.add_argument("--keep-work", action="store_true")
    parser.add_argument("--dotnet")
    args = parser.parse_args()

    repo = REPO_ROOT
    inputs = load_json(args.inputs.resolve())
    release = inputs["release"]
    if args.rid not in inputs["platforms"]:
        fail(f"RID {args.rid} is not declared in inputs")
    platform = inputs["platforms"][args.rid]
    check_version(repo, inputs)

    dotnet = resolve_executable(args.dotnet, ["dotnet"], [Path.home() / ".dotnet" / ("dotnet.exe" if os.name == "nt" else "dotnet")], "DotNet")
    version = run_checked([dotnet, "--version"], label="dotnet --version")
    sdk_version = version.stdout.strip() if version.stdout else ""
    if sdk_version != release["dotnetSdk"]:
        fail(f"dotnet SDK mismatch: expected {release['dotnetSdk']}, got {sdk_version!r}; select the pinned SDK with --dotnet")
    if sys.version_info < (3, 10):
        fail("Python 3.10 or newer is required")

    commit, dirty = git_state(repo)
    if dirty and not args.allow_dirty:
        fail("tracked files have uncommitted changes; commit first so the manifest records a clean source commit, or pass --allow-dirty for a local non-redistributable build")

    output_root = args.output_dir.expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    bundle_name = f"{release['name']}-{release['version']}-{args.rid}"
    work_root = output_root / f".work-{args.rid}"
    staged_bundle = work_root / bundle_name
    work_archive = work_root / f"{bundle_name}.{platform['format']}"
    owned_remove(work_root, output_root)
    work_root.mkdir(parents=True)
    staged_bundle.mkdir()

    succeeded = False
    try:
        native_stage, native_metadata_file = prepare_native(
            args.native_dir, work_root, repo, args.rid, inputs, args.offline, args.archive
        )
        native_source_dir = (Path(args.native_dir).expanduser().resolve() if args.native_dir
                             else work_root / "native")
        print(f"==> Native inputs verified for {args.rid}: " + ", ".join(entry["name"] for entry in native_stage["staged"]))

        wintun_path = None
        if platform.get("wintun"):
            pin = inputs["nativePins"]["wintun"]
            wintun_path = repo / pin["repositoryPath"]
            verify_file(wintun_path, pin["bytes"], pin["sha256"], f"Wintun {pin['version']} win-x64 DLL")

        windivert_files: list[tuple[Path, int, str]] = []
        if platform.get("windivert"):
            pin = inputs["nativePins"]["windivert"]
            for entry in pin["files"]:
                source = repo / pin["repositoryDirectory"] / entry["name"]
                verify_file(source, entry["bytes"], entry["sha256"], f"WinDivert {pin['version']} {entry['name']}")
                windivert_files.append((source, entry["bytes"], entry["sha256"]))

        suffix = platform["executableSuffix"]
        for app in inputs["applications"]:
            app_id = app["id"]
            project = repo / app["project"]
            if not project.is_file():
                fail(f"project not found for {app_id}: {project}")
            app_out = staged_bundle / app_id
            app_out.mkdir()
            artifacts_path = work_root / f"artifacts-{app_id}"
            artifacts_path.mkdir()
            publish_command = [
                dotnet, "publish", str(project),
                "-c", release["configuration"],
                "-r", args.rid,
                "--self-contained", "true" if release["selfContained"] else "false",
                "--artifacts-path", str(artifacts_path),
                "--disable-build-servers", "--nologo",
                "-p:PublishReadyToRun=false",
                "-p:DebugType=None",
                "-p:DebugSymbols=false",
                "-p:ErrorOnDuplicatePublishOutputFiles=false",
                "-o", str(app_out),
            ]
            print(f"==> Publishing {app_id} ({release['configuration']}, {args.rid}, self-contained)")
            run_checked(publish_command, cwd=repo, label=f"dotnet publish {app_id}", capture=False)
            executable_name = app["executable"] + suffix
            executable_path = app_out / executable_name
            if not executable_path.is_file():
                fail(f"publish did not produce {executable_path}")
            for required_key in ("depsFile", "runtimeConfigFile"):
                if not (app_out / app[required_key]).is_file():
                    fail(f"publish did not produce {app[required_key]} for {app_id}")
            for required_managed in app.get("requiredManagedFiles", []):
                if not (app_out / required_managed).is_file():
                    fail(f"{app_id} publish must carry {required_managed}")
            for pruned_name in ("Lingran.RuleSets.Tool" + suffix, "Lingran.RuleSets.Tool.exe",
                                "Lingran.RuleSets.Tool.deps.json",
                                "Lingran.RuleSets.Tool.runtimeconfig.json"):
                pruned_path = app_out / pruned_name
                if pruned_path.is_file():
                    pruned_path.unlink()
            for child in app_out.iterdir():
                if not child.is_file():
                    continue
                lower = child.name.lower()
                if lower.endswith(".pdb") or lower == "msquic.dll" or lower.startswith("libmsquic"):
                    child.unlink()
            for entry in native_stage["staged"]:
                destination = app_out / entry["name"]
                shutil.copyfile(native_source_dir / entry["name"], destination)
                verify_file(destination, entry["size"], entry["sha256"], f"staged {app_id}/{entry['name']}")
                if platform["os"] != "windows":
                    os.chmod(destination, 0o755)
            if wintun_path is not None:
                pin = inputs["nativePins"]["wintun"]
                destination = app_out / pin["file"]
                shutil.copyfile(wintun_path, destination)
                verify_file(destination, pin["bytes"], pin["sha256"], f"staged {app_id}/{pin['file']}")
            if windivert_files:
                for source, expected_bytes, expected_sha256 in windivert_files:
                    destination = app_out / source.name
                    shutil.copyfile(source, destination)
                    verify_file(destination, expected_bytes, expected_sha256, f"staged {app_id}/{source.name}")
            if platform["os"] != "windows":
                os.chmod(executable_path, 0o755)
            print(f"    {app_id}: {len(list(app_out.iterdir()))} files staged")

        def copy_input(relative_source: str, relative_target: str) -> None:
            source = repo / relative_source
            if not source.is_file():
                fail(f"missing bundle input: {source}")
            destination = staged_bundle / relative_target
            copy_normalized_text(source, destination)

        for item in inputs["bundleLicenses"]:
            if item.get("platforms") and args.rid not in item["platforms"]:
                continue
            copy_input(item["source"], item["target"])
        for item in inputs["configTemplates"]:
            if item["source"].endswith("templates/server.example.json"):
                rendered_template = render_server_example_template(repo, item["source"], platform)
                destination = staged_bundle / item["target"]
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(normalize_text_bytes(rendered_template.encode("utf-8")))
            else:
                copy_input(item["source"], item["target"])
        for item in inputs["bundleTools"]:
            if item.get("platforms") and args.rid not in item["platforms"]:
                continue
            copy_input(item["source"], item["target"])
        readme = render_bundle_readme(repo, inputs, args.rid, platform, commit)
        (staged_bundle / inputs["bundleReadme"]["target"]).write_bytes(readme.encode("utf-8"))

        print("==> Assembling manifest, SBOM, SHA256SUMS and deterministic archive")
        assemble_command = [
            sys.executable, str(repo / "packaging/release/assemble.py"),
            "--bundle", str(staged_bundle),
            "--inputs", str(args.inputs.resolve()),
            "--native-metadata", str(native_metadata_file),
            "--rid", args.rid,
            "--source-commit", commit,
            "--sdk-version", sdk_version,
            "--output-archive", str(work_archive),
        ]
        if dirty:
            assemble_command.append("--source-dirty")
        run_checked(assemble_command, cwd=repo, label="assemble.py", capture=False)

        final_bundle = output_root / bundle_name
        final_archive = output_root / work_archive.name
        final_sidecar = output_root / (work_archive.name + ".sha256")
        backup_root = work_root / "previous"
        backup_root.mkdir()
        moved_old: list[tuple[Path, Path]] = []
        for source_path, backup_name in ((final_bundle, bundle_name), (final_archive, final_archive.name),
                                         (final_sidecar, final_sidecar.name)):
            if source_path.exists():
                backup_path = backup_root / backup_name
                shutil.move(str(source_path), str(backup_path))
                moved_old.append((source_path, backup_path))
        installed: list[Path] = []
        try:
            shutil.move(str(staged_bundle), str(final_bundle))
            installed.append(final_bundle)
            shutil.move(str(work_archive), str(final_archive))
            installed.append(final_archive)
            shutil.move(str(work_archive) + ".sha256", str(final_sidecar))
            installed.append(final_sidecar)
        except Exception:
            for path in installed:
                if path.is_dir():
                    shutil.rmtree(path)
                elif path.exists():
                    path.unlink()
            for original, backup in moved_old:
                shutil.move(str(backup), str(original))
            raise
        succeeded = True
    finally:
        if succeeded and not args.keep_work:
            owned_remove(work_root, output_root)
        elif not succeeded and work_root.exists():
            print(f"warning: build failed; retained staging directory for inspection: {work_root}", file=sys.stderr)

    print("")
    print(f"Portable release archive built for {args.rid}:")
    print(f"  source_commit: {(commit)} (dirty={str(dirty).lower()})")
    print(f"  bundle_dir:    {final_bundle}")
    print(f"  archive:       {final_archive}")
    print(f"  archive_sha256: {sha256_file(final_archive)}")
    print(f"  sidecar:       {final_sidecar}")
    print(f"  manifest:      {final_bundle / 'manifest.json'}")
    print(f"  sbom:          {final_bundle / 'sbom.cdx.json'}")
    print(f"  smoke:         python {final_bundle / 'smoke.py'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
