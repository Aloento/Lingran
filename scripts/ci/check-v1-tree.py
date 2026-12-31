#!/usr/bin/env python3
"""Guard the Phase 0 solution boundary: valid projects, no removed legacy graph."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IGNORED_DIRS = {".git", "tmp", "bin", "obj", "node_modules"}

# Project names removed by the v1 cleanup. A later TS1 module must choose a new
# name and update this guard deliberately rather than restoring an old project.
REMOVED_PROJECTS = ("Protocol", "Carrier", "DatagramCarrier", "Transport", "Client.Transport",
    "Streams", "UpstreamStreams", "Obfs", "Look", "FakeTcp", "Client.Relay",
    "RelayPaths", "RelayRuntime", "Benchmarks", "L3Vpn", "Mesh", "Share",
    # Retired in v1: TS1/Session runtime and HTTP-lane carriers.
    "TS1", "Session", "HttpLane", "HttpLane.Hosting", "HttpLane.Bond",
    "ClientHost.Http2", "Exit.Hosting", "MsQuic.Hosting.Tests",
    # Retired in v1: unwired gateway, kernel-gateway, relay and firewall fragments.
    "Gateway", "KernelGateway", "Relay", "Firewall",
    # Retired dead islands: old local proxy, share/mesh identity, self-update rollout and QR.
    "Socks5", "Identity", "Rollout", "Qr")

# The Go HTTP/3 sidecar/client-helper stack and its managed adapters were
# removed under the single-language rule. Their module names stay retired.
REMOVED_H3_PROJECTS = ("H3Bridge", "H3Client", "ClientHost.H3", "ServerHost.H3Probe")
REMOVED_PROJECTS = REMOVED_PROJECTS + REMOVED_H3_PROJECTS

# These modules were removed entirely after the provenance audit, not merely
# excluded from the solution: their old wire/profile designs must not be
# migrated or revived by copying source from this tree.
REMOVED_DIRECTORIES = (
    "src/TsubasaSharp.L3Vpn", "tests/TsubasaSharp.L3Vpn.Tests",
    "src/TsubasaSharp.Mesh", "tests/TsubasaSharp.Mesh.Tests",
    "src/TsubasaSharp.Share", "tests/TsubasaSharp.Share.Tests",
    # Legacy application, adapter and release-facing projects were removed
    # with the old protocol; v1 replacements must use new project names and
    # the new module boundaries rather than restoring these trees.
    "src/TsubasaSharp.App.Avalonia",
    # The removed legacy CLI path is now occupied by the independent
    # TsubasaSharp.Cli project, so it is validated as a live solution member.
    "src/TsubasaSharp.Client.Core", "src/TsubasaSharp.Presentation",
    "src/TsubasaSharp.SelfUpdate", "src/TsubasaSharp.SystemProxy",
    "src/TsubasaSharp.Telemetry", "src/TsubasaSharp.Tun.Runtime",
    "src/TsubasaSharp.TunnelHost", "src/TsubasaSharp.Update",
    "tests/TsubasaSharp.Android.Rules.Tests", "tests/TsubasaSharp.App.iOS.Tests",
    "tests/TsubasaSharp.Client.Core.Tests", "tests/TsubasaSharp.Presentation.Tests",
    "tests/TsubasaSharp.SelfUpdate.Tests", "tests/TsubasaSharp.SystemProxy.Tests",
    "tests/TsubasaSharp.Telemetry.Tests", "tests/TsubasaSharp.Tun.Runtime.Tests",
    "tests/TsubasaSharp.TunnelHost.Tests", "tests/TsubasaSharp.Update.Tests",
    # Go sidecar/helper product trees and H3-only managed adapters removed
    # under the single-language rule; do not restore these module trees.
    "src/TsubasaSharp.Edge.H3", "src/TsubasaSharp.H3Client." "Helper",
    "src/TsubasaSharp.H3Bridge", "src/TsubasaSharp.H3Client",
    "src/TsubasaSharp.ClientHost.H3",
    "tests/TsubasaSharp.H3Client.Tests", "tests/TsubasaSharp.H3Bridge.Tests",
    "tests/TsubasaSharp.H3Bridge.IntegrationHost",
    "tests/TsubasaSharp.ServerHost.H3Probe",
    # Retired thin-only cleanup in v1 (TS1/Session runtime, HTTP-lane stack,
    # old direct-TS1 MsQuic hosts and their test projects).
    "src/TsubasaSharp.TS1", "tests/TsubasaSharp.TS1.Tests",
    "src/TsubasaSharp.Session", "tests/TsubasaSharp.Session.Tests",
    "src/TsubasaSharp.HttpLane", "tests/TsubasaSharp.HttpLane.Tests",
    "src/TsubasaSharp.HttpLane.Hosting", "tests/TsubasaSharp.HttpLane.Hosting.Tests",
    "src/TsubasaSharp.HttpLane.Bond", "tests/TsubasaSharp.HttpLane.Bond.Tests",
    "src/TsubasaSharp.ClientHost.Http2", "tests/TsubasaSharp.ClientHost.Http2.Tests",
    "src/TsubasaSharp.Exit.Hosting", "tests/TsubasaSharp.MsQuic.Hosting.Tests",
    "src/TsubasaSharp.Gateway", "tests/TsubasaSharp.Gateway.Tests",
    "src/TsubasaSharp.KernelGateway", "tests/TsubasaSharp.KernelGateway.Tests",
    "src/TsubasaSharp.Relay", "tests/TsubasaSharp.Relay.Tests",
    "src/TsubasaSharp.Firewall", "tests/TsubasaSharp.Firewall.Tests",
    # Retired dead islands: old local proxy, share/mesh identity, self-update rollout,
    # share QR renderer, and the removed node share/subscription locales.
    "src/TsubasaSharp.Socks5", "tests/TsubasaSharp.Socks5.Tests",
    "src/TsubasaSharp.Identity", "tests/TsubasaSharp.Identity.Tests",
    "src/TsubasaSharp.Rollout", "tests/TsubasaSharp.Rollout.Tests",
    "src/TsubasaSharp.Qr", "tests/TsubasaSharp.Qr.Tests",
    "src/TsubasaSharp.Nodes/Share", "src/TsubasaSharp.Nodes/Subscriptions",
)


def fail(message: str) -> int:
    print("v1 tree check failed: " + message)
    return 1


def iter_files(root: Path, suffix: str):
    # Worktrees used during development live under the ignored tmp/ directory;
    # the guard is for tracked project trees, not those nested checkouts.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_DIRS]
        for filename in filenames:
            if filename.endswith(suffix):
                yield Path(dirpath) / filename


def main() -> int:
    slnx = ROOT / "TsubasaSharp.slnx"
    slnf = ROOT / "TsubasaSharp.Core.slnf"
    mobile_slnx = ROOT / "TsubasaSharp.Mobile.slnx"
    solution_projects = [node.attrib["Path"] for node in ET.parse(slnx).getroot().findall("Project")]
    filter_projects = json.loads(slnf.read_text(encoding="utf-8"))["solution"]["projects"]
    if len(solution_projects) != len(set(solution_projects)):
        return fail("duplicate project in TsubasaSharp.slnx")
    if set(solution_projects) != set(filter_projects):
        return fail("TsubasaSharp.Core.slnf must contain exactly the current TsubasaSharp.slnx projects")
    if not solution_projects:
        return fail("solution has no projects")
    # The Android/iOS clients target workloads that desktop CI runners do not install,
    # so they live in a separate solution. Every tracked project must belong to exactly
    # one of the two solutions.
    mobile_projects = [node.attrib["Path"] for node in ET.parse(mobile_slnx).getroot().findall("Project")]
    if len(mobile_projects) != len(set(mobile_projects)):
        return fail("duplicate project in TsubasaSharp.Mobile.slnx")
    if set(mobile_projects) & set(solution_projects):
        return fail("a project is listed in both TsubasaSharp.slnx and TsubasaSharp.Mobile.slnx")
    solution_projects = solution_projects + mobile_projects
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*.csproj"],
                             capture_output=True, text=True, check=True).stdout.splitlines()
    if {path.replace("\\", "/") for path in tracked} != set(solution_projects):
        return fail("tracked csproj files must equal the TsubasaSharp.slnx plus TsubasaSharp.Mobile.slnx projects")
    for relative in REMOVED_DIRECTORIES:
        legacy_dir = ROOT / relative
        if next(iter_files(legacy_dir, ".cs"), None) or next(iter_files(legacy_dir, ".csproj"), None):
            return fail(f"removed legacy module is present: {relative}")
    for project in iter_files(ROOT, ".csproj"):
        text = project.read_text(encoding="utf-8", errors="replace")
        for name in REMOVED_PROJECTS:
            if f"TsubasaSharp.{name}" in text:
                return fail(f"removed legacy project reference in {project.relative_to(ROOT)}: TsubasaSharp.{name}")
    for relative in solution_projects:
        path = ROOT / relative
        if not path.is_file():
            return fail(f"missing project: {relative}")
        for name in REMOVED_PROJECTS:
            if f"TsubasaSharp.{name}" in path.read_text(encoding="utf-8"):
                return fail(f"removed legacy project reference in {relative}: TsubasaSharp.{name}")
        project_dir = path.parent
        for source in list(iter_files(project_dir, ".cs")) + list(iter_files(project_dir, ".csproj")):
            text = source.read_text(encoding="utf-8", errors="replace")
            for name in REMOVED_PROJECTS:
                if f"TsubasaSharp.{name}" in text:
                    return fail(f"removed legacy reference in {source.relative_to(ROOT)}: TsubasaSharp.{name}")
        root = ET.parse(path).getroot()
        for reference in root.iter("ProjectReference"):
            include = reference.attrib.get("Include", "").replace("\\", "/")
            target = (project_dir / include).resolve()
            if not target.is_file():
                return fail(f"broken project reference in {relative}: {include}")
    print(f"v1 tree check ok: {len(solution_projects)} projects, no removed legacy project references")
    return 0


if __name__ == "__main__":
    sys.exit(main())
