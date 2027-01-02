#!/usr/bin/env python3
"""Validate solution project lists and guard retired project trees."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IGNORED_DIRS = {".git", "tmp", "bin", "obj", "node_modules"}

# Project names that must not be restored.
REMOVED_PROJECTS = (
    "Protocol", "Carrier", "DatagramCarrier", "Transport", "Client.Transport",
    "Streams", "UpstreamStreams", "Obfs", "Look", "Client.Relay",
    "RelayPaths", "RelayRuntime", "Benchmarks", "L3Vpn", "Mesh", "Share",
    "TS1", "Session", "HttpLane", "HttpLane.Hosting", "HttpLane.Bond",
    "ClientHost.Http2", "Exit.Hosting", "MsQuic.Hosting.Tests",
    "Gateway", "KernelGateway", "Relay", "Firewall",
    "Socks5", "Identity", "Rollout", "Qr",
    "H3Bridge", "H3Client", "ClientHost.H3", "ServerHost.H3Probe",
    "QuicStreams", "QuicLook", "L3.Quic", "L3.Hosts", "L3.Tests",
)

REMOVED_DIRECTORIES = (
    "src/Lingran.L3Vpn", "tests/Lingran.L3Vpn.Tests",
    "src/Lingran.Mesh", "tests/Lingran.Mesh.Tests",
    "src/Lingran.Share", "tests/Lingran.Share.Tests",
    "src/Lingran.App.Avalonia",
    "src/Lingran.Client.Core", "src/Lingran.Presentation",
    "src/Lingran.SelfUpdate", "src/Lingran.SystemProxy",
    "src/Lingran.Telemetry", "src/Lingran.Tun.Runtime",
    "src/Lingran.TunnelHost", "src/Lingran.Update",
    "tests/Lingran.Android.Rules.Tests", "tests/Lingran.App.iOS.Tests",
    "tests/Lingran.Client.Core.Tests", "tests/Lingran.Presentation.Tests",
    "tests/Lingran.SelfUpdate.Tests", "tests/Lingran.SystemProxy.Tests",
    "tests/Lingran.Telemetry.Tests", "tests/Lingran.Tun.Runtime.Tests",
    "tests/Lingran.TunnelHost.Tests", "tests/Lingran.Update.Tests",
    "src/Lingran.Edge.H3", "src/Lingran.H3Client.Helper",
    "src/Lingran.H3Bridge", "src/Lingran.H3Client",
    "src/Lingran.ClientHost.H3",
    "tests/Lingran.H3Client.Tests", "tests/Lingran.H3Bridge.Tests",
    "tests/Lingran.H3Bridge.IntegrationHost",
    "tests/Lingran.ServerHost.H3Probe",
    "src/Lingran.TS1", "tests/Lingran.TS1.Tests",
    "src/Lingran.Session", "tests/Lingran.Session.Tests",
    "src/Lingran.HttpLane", "tests/Lingran.HttpLane.Tests",
    "src/Lingran.HttpLane.Hosting", "tests/Lingran.HttpLane.Hosting.Tests",
    "src/Lingran.HttpLane.Bond", "tests/Lingran.HttpLane.Bond.Tests",
    "src/Lingran.ClientHost.Http2", "tests/Lingran.ClientHost.Http2.Tests",
    "src/Lingran.Exit.Hosting", "tests/Lingran.MsQuic.Hosting.Tests",
    "src/Lingran.Gateway", "tests/Lingran.Gateway.Tests",
    "src/Lingran.KernelGateway", "tests/Lingran.KernelGateway.Tests",
    "src/Lingran.Relay", "tests/Lingran.Relay.Tests",
    "src/Lingran.Firewall", "tests/Lingran.Firewall.Tests",
    "src/Lingran.Socks5", "tests/Lingran.Socks5.Tests",
    "src/Lingran.Identity", "tests/Lingran.Identity.Tests",
    "src/Lingran.Rollout", "tests/Lingran.Rollout.Tests",
    "src/Lingran.Qr", "tests/Lingran.Qr.Tests",
    "src/Lingran.Nodes/Share", "src/Lingran.Nodes/Subscriptions",
    "src/Lingran.NetemBench", "src/Lingran.UdpIoBench",
    "src/Lingran.QuicLook.Probe",
    "tests/Lingran.FairBench", "tests/Lingran.FairBench.Tests",
    "tests/Lingran.FastTcp.Experiment", "tests/Lingran.StreamCore.Bench",
    "tests/Lingran.QuicFec.Tests", "tests/Lingran.UdpCarrier.Tests",
    "src/Lingran.QuicStreams", "tests/Lingran.QuicStreams.Tests",
    "src/Lingran.QuicLook", "tests/Lingran.QuicLook.Tests",
    "src/Lingran.L3.Quic", "tests/Lingran.L3.Quic.Tests",
    "src/Lingran.L3.Hosts", "tests/Lingran.L3.Hosts.Tests",
    "tests/Lingran.L3.Tests",
)


def fail(message: str) -> int:
    print("tree check failed: " + message)
    return 1


def iter_files(root: Path, suffix: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_DIRS]
        for filename in filenames:
            if filename.endswith(suffix):
                yield Path(dirpath) / filename


def main() -> int:
    if (ROOT / "eng").exists():
        return fail("removed eng directory is present")
    slnx = ROOT / "Lingran.slnx"
    slnf = ROOT / "Lingran.Core.slnf"
    mobile_slnx = ROOT / "Lingran.Mobile.slnx"
    solution_projects = [node.attrib["Path"] for node in ET.parse(slnx).getroot().findall("Project")]
    filter_projects = json.loads(slnf.read_text(encoding="utf-8"))["solution"]["projects"]
    if len(solution_projects) != len(set(solution_projects)):
        return fail("duplicate project in Lingran.slnx")
    if set(solution_projects) != set(filter_projects):
        return fail("Lingran.Core.slnf must contain exactly the Lingran.slnx projects")
    if not solution_projects:
        return fail("solution has no projects")
    mobile_projects = [node.attrib["Path"] for node in ET.parse(mobile_slnx).getroot().findall("Project")]
    if len(mobile_projects) != len(set(mobile_projects)):
        return fail("duplicate project in Lingran.Mobile.slnx")
    if set(mobile_projects) & set(solution_projects):
        return fail("a project is listed in both Lingran.slnx and Lingran.Mobile.slnx")
    solution_projects = solution_projects + mobile_projects
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*.csproj"],
                             capture_output=True, text=True, check=True).stdout.splitlines()
    if {path.replace("\\", "/") for path in tracked} != set(solution_projects):
        return fail("tracked csproj files must equal the Lingran.slnx plus Lingran.Mobile.slnx projects")
    for relative in REMOVED_DIRECTORIES:
        legacy_dir = ROOT / relative
        if next(iter_files(legacy_dir, ".cs"), None) or next(iter_files(legacy_dir, ".csproj"), None):
            return fail(f"removed module is present: {relative}")
    for project in iter_files(ROOT, ".csproj"):
        text = project.read_text(encoding="utf-8", errors="replace")
        for name in REMOVED_PROJECTS:
            if f"Lingran.{name}" in text:
                return fail(f"removed project reference in {project.relative_to(ROOT)}: Lingran.{name}")
    for relative in solution_projects:
        path = ROOT / relative
        if not path.is_file():
            return fail(f"missing project: {relative}")
        for name in REMOVED_PROJECTS:
            if f"Lingran.{name}" in path.read_text(encoding="utf-8"):
                return fail(f"removed project reference in {relative}: Lingran.{name}")
        project_dir = path.parent
        for source in list(iter_files(project_dir, ".cs")) + list(iter_files(project_dir, ".csproj")):
            text = source.read_text(encoding="utf-8", errors="replace")
            for name in REMOVED_PROJECTS:
                if f"Lingran.{name}" in text:
                    return fail(f"removed project reference in {source.relative_to(ROOT)}: Lingran.{name}")
        root = ET.parse(path).getroot()
        for reference in root.iter("ProjectReference"):
            include = reference.attrib.get("Include", "").replace("\\", "/")
            target = (project_dir / include).resolve()
            if not target.is_file():
                return fail(f"broken project reference in {relative}: {include}")
    print(f"tree check ok: {len(solution_projects)} projects, no removed project references")
    return 0


if __name__ == "__main__":
    sys.exit(main())
