#!/usr/bin/env python3
"""Unit tests for the release packaging helpers and generated metadata."""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

PACKAGING_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGING_DIR.parents[1]
sys.path.insert(0, str(PACKAGING_DIR))

import assemble  # noqa: E402
import build  # noqa: E402
import release_common  # noqa: E402
import smoke  # noqa: E402


def write(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)


class ArchiveTests(unittest.TestCase):
    def test_zip_is_deterministic_and_sorted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "sample-bundle"
            write(bundle / "z.txt", "last\n")
            write(bundle / "a" / "first.bin", b"\x00\x01\x02")
            first, second = root / "one.zip", root / "two.zip"
            release_common.write_zip(bundle, bundle.name, first, {"z.txt": 0o755})
            release_common.write_zip(bundle, bundle.name, second, {"z.txt": 0o755})
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with zipfile.ZipFile(first) as archive:
                infos = archive.infolist()
                names = [info.filename for info in infos]
                self.assertEqual(names, ["sample-bundle/a/first.bin", "sample-bundle/z.txt"])
                self.assertTrue(all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in infos))
                self.assertEqual(infos[1].external_attr >> 16, 0o100755)

    def test_tar_gz_is_deterministic_with_unix_modes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "sample-bundle"
            write(bundle / "cli" / "tool", b"#!/bin/sh\necho ok\n")
            write(bundle / "README.md", "hello\n")
            first, second = root / "one.tar.gz", root / "two.tar.gz"
            modes = {"cli/tool": 0o755}
            release_common.write_tar_gz(bundle, bundle.name, first, modes)
            release_common.write_tar_gz(bundle, bundle.name, second, modes)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first, "r:gz") as archive:
                members = {member.name: member for member in archive.getmembers()}
                tool = members["sample-bundle/cli/tool"]
                readme = members["sample-bundle/README.md"]
                self.assertEqual(tool.mode, 0o755)
                self.assertEqual(readme.mode, 0o644)
                self.assertEqual(tool.mtime, 0)
                self.assertEqual(tool.uid, 0)
                self.assertEqual(tool.gid, 0)
                self.assertEqual(tool.uname, "")
                self.assertEqual(tool.gname, "")

    def test_archive_verification_requires_application_executable_modes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle"
            write(bundle / "README.md", "hello\n")
            write(bundle / "cli" / "lingran", "#!/bin/sh\n")
            files = {"README.md": bundle / "README.md", "cli/lingran": bundle / "cli" / "lingran"}
            manifest = {"platform": "linux"}
            executable_paths = smoke.manifest_executable_paths(manifest, [{"executable": "cli/lingran"}], set())
            self.assertEqual(executable_paths, {"cli/lingran"})
            windows_paths = smoke.manifest_executable_paths({"platform": "windows"}, [{"executable": "cli/lingran.exe"}], set())
            self.assertEqual(windows_paths, {"cli/lingran.exe"})
            archive = root / "bundle.tar.gz"
            for mode, should_pass in ((0o644, False), (0o755, True)):
                release_common.write_tar_gz(bundle, bundle.name, archive, {"cli/lingran": mode})
                write(root / (archive.name + ".sha256"),
                      hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
                if should_pass:
                    smoke.verify_archive(bundle, archive, files, manifest, executable_paths)
                else:
                    with self.assertRaises(smoke.SmokeFailure):
                        smoke.verify_archive(bundle, archive, files, manifest, executable_paths)

class InputsTests(unittest.TestCase):
    def test_release_inputs_are_consistent_with_repositories(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        release = inputs["release"]
        self.assertEqual(release["version"], "1.0.0")
        props = (REPO_ROOT / "Directory.Build.props").read_text(encoding="utf-8")
        self.assertIn("<Version>1.0.0</Version>", props)
        self.assertEqual(set(inputs["platforms"]), {"win-x64", "linux-x64", "linux-arm64", "osx-x64", "osx-arm64"})
        self.assertEqual([app["id"] for app in inputs["applications"]], ["cli", "server", "desktop"])
        for app in inputs["applications"]:
            self.assertTrue((REPO_ROOT / app["project"]).is_file(), app["project"])
        for item in inputs["bundleLicenses"] + inputs["configTemplates"] + inputs["bundleTools"]:
            self.assertTrue((REPO_ROOT / item["source"]).is_file(), item["source"])
        self.assertTrue((REPO_ROOT / inputs["bundleReadme"]["template"]).is_file())
        for item in inputs["configTemplates"]:
            json.loads((REPO_ROOT / item["source"]).read_text(encoding="utf-8"))
        for name in ("MIT.txt", "LGPL-2.1-only.txt"):
            canonical = PACKAGING_DIR / "spdx" / name
            self.assertTrue(canonical.is_file(), canonical)
            self.assertNotIn(b"\r", canonical.read_bytes())
        attributes = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
        self.assertIn("packaging/release/** text eol=lf", attributes)

    def test_lf_normalization_is_checkout_independent(self) -> None:
        self.assertEqual(release_common.normalize_text_bytes(b"a\r\nb\rc\n"), b"a\nb\nc\n")
        self.assertEqual(release_common.normalize_text_bytes(b"already\nlf\n"), b"already\nlf\n")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "template.json"
            source.write_bytes(b"{\r\n  \"version\": 1\r\n}\r\n")
            destination = root / "bundle" / "config" / "template.json"
            release_common.copy_normalized_text(source, destination)
            self.assertEqual(destination.read_bytes(), b"{\n  \"version\": 1\n}\n")
            metadata = root / "metadata.json"
            release_common.write_json(metadata, {"b": 1, "a": 2})
            self.assertNotIn(b"\r", metadata.read_bytes())

    def test_native_license_entry_is_always_valid_cyclonedx(self) -> None:
        self.assertEqual(assemble.license_entry("MIT AND Apache-2.0"), {"expression": "MIT AND Apache-2.0"})
        complex_value = "MIT (Ubuntu 24.04 package; links system libssl3t64 and libnuma1)"
        self.assertEqual(assemble.license_entry(complex_value), {"license": {"name": complex_value}})

    def test_windows_windivert_supply_is_vendored_with_license_and_provenance(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        self.assertTrue(inputs["platforms"]["win-x64"].get("windivert"))
        self.assertFalse(inputs["platforms"]["linux-x64"].get("windivert"))
        pin = inputs["nativePins"]["windivert"]
        self.assertEqual(pin["version"], "2.2.2")
        self.assertEqual(pin["selectedLicense"], "LGPL-3.0-only")
        self.assertEqual(pin["archiveSha256"], "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15")
        self.assertTrue(pin["committed"])
        directory = REPO_ROOT / pin["repositoryDirectory"]
        for entry in pin["files"]:
            path = directory / entry["name"]
            self.assertTrue(path.is_file(), entry["name"])
            self.assertEqual(path.stat().st_size, entry["bytes"], entry["name"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry["sha256"], entry["name"])
        for relative in pin["licenseFiles"]:
            self.assertTrue((REPO_ROOT / relative).is_file(), relative)
        targets = {item["target"] for item in inputs["bundleLicenses"]
                   if "win-x64" in item.get("platforms", [])}
        for target in ("licenses/WinDivert-LICENSE.txt", "licenses/WinDivert-NOTICE.txt",
                       "licenses/WinDivert-PROVENANCE.txt", "licenses/WinDivert-SHA256SUMS"):
            self.assertIn(target, targets)
        license_text = (directory / "LICENSE.txt").read_text(encoding="utf-8")
        self.assertIn("GNU LESSER GENERAL PUBLIC LICENSE", license_text)
        self.assertIn("GNU GENERAL PUBLIC LICENSE", license_text)
        notice_text = (directory / "NOTICE.txt").read_text(encoding="utf-8")
        self.assertIn("LGPL-3.0-only", notice_text)
        self.assertIn("Corresponding source", notice_text)

    def test_binary_header_detection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pe = root / "pe.bin"
            header = bytearray(128)
            header[0:2] = b"MZ"
            header[0x3C:0x40] = (64).to_bytes(4, "little")
            header[64:68] = b"PE\x00\x00"
            header[68:70] = (0x8664).to_bytes(2, "little")
            pe.write_bytes(header)
            self.assertEqual(smoke.binary_kind(pe), ("pe", "x64"))
            elf = root / "elf.bin"
            data = bytearray(64)
            data[0:4] = b"\x7fELF"
            data[4] = 2
            data[5] = 1
            data[18:20] = (183).to_bytes(2, "little")
            elf.write_bytes(data)
            self.assertEqual(smoke.binary_kind(elf), ("elf", "arm64"))
            macho = root / "macho.bin"
            data = bytearray(64)
            data[0:4] = b"\xcf\xfa\xed\xfe"
            data[4:8] = (0x0100000C).to_bytes(4, "little")
            macho.write_bytes(data)
            self.assertEqual(smoke.binary_kind(macho), ("macho", "arm64"))
            broken = root / "broken.bin"
            broken.write_bytes(b"not an executable" * 4)
            with self.assertRaises(smoke.SmokeFailure):
                smoke.binary_kind(broken)




class ConvergedCarrierPackagingTests(unittest.TestCase):
    REMOVED_QUICSTREAM_FIELDS = ("congestionControl", "streamReceiveWindowBytes", "streamReceiveBufferBytes",
                                 "connectionFlowControlWindowBytes", "bbrInflightGain", "enableDatagrams",
                                 "udpFec", "fec", "udpExit")

    def test_packaged_config_templates_use_only_current_quicstream_fields(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        for item in inputs["configTemplates"]:
            text = (REPO_ROOT / item["source"]).read_text(encoding="utf-8")
            document = json.loads(text)
            for field in self.REMOVED_QUICSTREAM_FIELDS:
                self.assertNotIn(field, text, f"{item['source']} still carries removed field {field}")
            quic = document.get("quicStream")
            if quic is not None:
                self.assertIn(quic.get("profile", "streamCoreV1"), ("streamCoreV1", "tlsTcpV1", "http3Exit"), item["source"])
                self.assertNotIn(quic.get("profile"), ("legacyV0", "thinQuic", "luc", "quicFec", "quicUdpFec"), item["source"])

    def test_smoke_and_release_index_use_current_carrier_names(self) -> None:
        for relative in ("packaging/release/smoke.py", "packaging/release/release_index.py",
                         "packaging/release/bundle-readme.template", "packaging/release/templates/server.example.json"):
            text = (REPO_ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn("QUIC-STREAM/1", text, relative)
            for field in self.REMOVED_QUICSTREAM_FIELDS:
                self.assertNotIn(field, text, f"{relative} still references removed field {field}")
        self.assertIn("StreamCoreV1", (REPO_ROOT / "packaging/release/smoke.py").read_text(encoding="utf-8"))
        self.assertIn("StreamCoreV1", (REPO_ROOT / "packaging/release/release_index.py").read_text(encoding="utf-8"))
        bundle_readme = (REPO_ROOT / "packaging/release/bundle-readme.template").read_text(encoding="utf-8")
        self.assertIn("StreamCore", bundle_readme)
        self.assertNotIn("StreamCoreV1", bundle_readme)

    def test_templates_enable_three_tier_lossywan_with_matching_raw_ports_and_key_environment(self) -> None:
        client = json.loads((REPO_ROOT / "packaging/release/templates/client.example.json").read_text(encoding="utf-8"))
        server = json.loads((REPO_ROOT / "packaging/release/templates/server.example.json").read_text(encoding="utf-8"))
        client_quic = client["quicStream"]
        server_quic = server["quicStream"]
        client_raw = client_quic["fastTcpRaw"]
        server_raw = server_quic["fastTcpRaw"]
        self.assertIs(client_quic["fastTcpFallback"], True)
        self.assertTrue(client_quic["tcpFallback"])
        self.assertEqual(client_raw["serverPort"], server_raw["port"])
        self.assertEqual(client_raw["serverPort"], server_quic["port"] + 1)
        for raw in (client_raw, server_raw):
            self.assertEqual(raw["protocolProfile"], "lossyWan")
            self.assertEqual(raw["admissionKeyEnv"], "LINGRAN_FASTTCP_ADMISSION_KEY")
            self.assertNotIn("winDivertDllPath", raw)
            self.assertNotIn("linuxTunInterface", raw)

    def test_streamcore_port_parser_reads_current_serverhost_lines(self) -> None:
        startup = ("serve: listening\n"
                   "carrier: StreamCoreV1\n"
                   "profile: streamCoreV1\n"
                   "streamcore: address=127.0.0.1 port=41234 alpn=h3 tls=TLS 1.3 tlsBackend=auto\n"
                   "tcp-fallback: carrier=T1/TLS-TCP address=127.0.0.1 port=41234 alpn=h2 tls=TLS 1.3 udpExit=none\n")
        self.assertEqual(smoke.parse_streamcore_port(startup), 41234)
        fallback_only = "tcp-fallback: carrier=T1/TLS-TCP address=127.0.0.1 port=42000 alpn=h2\n"
        self.assertEqual(smoke.parse_streamcore_port(fallback_only), 42000)
        with self.assertRaises(smoke.SmokeFailure):
            smoke.parse_streamcore_port("serve: listening\ncarrier: StreamCoreV1\n")

    def test_windows_smoke_wrapper_delegates_to_single_python_implementation(self) -> None:
        wrapper = (REPO_ROOT / "packaging/windows-x64/smoke.ps1").read_text(encoding="utf-8")
        self.assertIn("smoke.py", wrapper)
        self.assertIn("--skip-loopback", wrapper)
        self.assertIn("$LASTEXITCODE", wrapper)
        self.assertNotIn("QUIC-STREAM/1", wrapper)
        self.assertNotIn("Invoke-Captured", wrapper)

    def test_windows_bundle_readme_documents_bundled_windivert(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        platform = inputs["platforms"]["win-x64"]
        readme = build.render_bundle_readme(REPO_ROOT, inputs, "win-x64", platform, "e" * 40)
        self.assertIn("WinDivert 2.2.2", readme)
        self.assertIn("WinDivert64.sys", readme)
        self.assertIn("LGPL-3.0-only", readme)
        self.assertIn("licenses/WinDivert-LICENSE.txt", readme)


class ServerExampleTemplateTests(unittest.TestCase):
    def test_server_example_renders_absolute_paths_per_platform(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        for rid, platform in inputs["platforms"].items():
            text = build.render_server_example_template(REPO_ROOT, "packaging/release/templates/server.example.json", platform)
            self.assertNotIn("@SERVER_ROOT@", text)
            data = json.loads(text)
            root = "C:/ProgramData/Lingran" if platform["os"] == "windows" else "/etc/lingran"
            certificate = data["certificate"]["certificate"]["path"]
            private_key = data["certificate"]["privateKey"]["path"]
            store = data["quicStream"]["tokenStoreDirectory"]
            self.assertEqual(certificate, root + "/pki/server.pem", rid)
            self.assertEqual(private_key, root + "/pki/server-key.pem", rid)
            self.assertEqual(store, root + "/tokens", rid)
            path_type = PureWindowsPath if platform["os"] == "windows" else PurePosixPath
            for value in (certificate, private_key, store):
                self.assertTrue(path_type(value).is_absolute(), value)

    def test_bundle_readme_server_commands_use_rendered_absolute_paths(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        for rid, platform in inputs["platforms"].items():
            readme = build.render_bundle_readme(REPO_ROOT, inputs, rid, platform, "e" * 40)
            self.assertNotIn("{{", readme, rid)
            root = "C:/ProgramData/Lingran" if platform["os"] == "windows" else "/etc/lingran"
            prefix = "" if platform["os"] == "windows" else "sudo "
            server_executable = ("server\\Lingran.ServerHost.exe" if platform["os"] == "windows"
                                 else "./server/Lingran.ServerHost")
            self.assertIn(f'{prefix}{server_executable} token issue --store "{root}/tokens" --label quickstart', readme, rid)
            self.assertIn(f'{prefix}{server_executable} check-config --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
            self.assertIn(f'{prefix}{server_executable} serve --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
            self.assertIn(f'--trust-root "{root}/pki/ca.pem"', readme, rid)
            self.assertNotIn("--store example-tokens", readme, rid)
            self.assertNotIn("--config server.json", readme, rid)
            self.assertNotIn("--trust-root pki/", readme, rid)
            if platform["os"] == "windows":
                # Windows archives must not leak Unix-only privilege guidance, including
                # backticked `sudo` prose in the explanation around the command block.
                self.assertNotIn("sudo", readme.lower(), rid)
            else:
                self.assertIn(f"chmod 600 {root}/pki/server.pem {root}/pki/server-key.pem", readme, rid)
                self.assertIn(f'sudo ./server/Lingran.ServerHost token issue --store "{root}/tokens" --label quickstart', readme, rid)
                self.assertIn(f'sudo ./server/Lingran.ServerHost check-config --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
                self.assertIn(f'sudo ./server/Lingran.ServerHost serve --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
                self.assertNotIn('sudo ./cli/', readme, rid)
                self.assertIn("the server commands below run with `sudo`; the client commands remain unprivileged", readme, rid)
                self.assertIn("use `sudo` for server-side commands on Unix", readme, rid)

class ServicePackagingTests(unittest.TestCase):
    def test_inputs_declare_readme_only_service_assets(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        services = [item for item in inputs["bundleTools"] if item["target"].startswith("service/")]
        self.assertEqual([item["target"] for item in services], ["service/README.md"])
        readme = services[0]
        self.assertEqual(readme["source"], "packaging/release/service/service-readme.template")
        self.assertNotIn("platforms", readme)
        self.assertFalse(readme.get("executable", False))
        self.assertEqual(sorted(path.name for path in (PACKAGING_DIR / "service").iterdir()), ["service-readme.template"])
        text = (PACKAGING_DIR / "service" / "service-readme.template").read_text(encoding="utf-8")
        for needle in ("service install", "service uninstall", "service status", "systemctl", "launchctl",
                       "sc.exe", "C#", "fail-closed"):
            self.assertIn(needle, text)
        for forbidden in ("pwsh", ".ps1", ".sh"):
            self.assertNotIn(forbidden, text.lower())

    def test_manifest_service_assets_and_unix_executable_modes(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        expected = ["service/README.md"]
        for rid, platform in inputs["platforms"].items():
            native_name = ("msquic.dll" if platform["os"] == "windows"
                           else "libmsquic.dylib" if platform["os"] == "macos" else "libmsquic.so")
            native_stage = {"staged": [{"name": native_name, "size": 1, "sha256": "a" * 64}],
                            "source": {}, "license": "MIT"}
            manifest = assemble.build_manifest(inputs, rid, platform, native_stage, "c" * 40, False, "11.0.101", [])
            self.assertEqual(manifest["serviceAssets"], expected, rid)
            modes = release_common.executable_relpaths(inputs, platform, [native_name])
            self.assertFalse(any(path.startswith("service/") for path in modes), rid)
            if platform["os"] != "windows":
                self.assertEqual(release_common.archive_mode("service/README.md", platform["os"], modes), 0o644)

    def test_windows_bundle_readme_never_contains_sudo(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        platform = inputs["platforms"]["win-x64"]
        readme = build.render_bundle_readme(REPO_ROOT, inputs, "win-x64", platform, "e" * 40)
        self.assertNotIn("sudo", readme.lower())
        self.assertNotIn("On Unix the template's deployment root", readme)
        for forbidden in ("lingran-server-service.sh", "install-server-service.ps1",
                          "uninstall-server-service.ps1", "systemd unit template", "launchd plist template"):
            self.assertNotIn(forbidden, readme)
        for needle in ("server\\Lingran.ServerHost.exe service install --config C:/ProgramData/Lingran/server.json --name lingran-server --dry-run",
                       "C# ServerHost command", "service/README.md"):
            self.assertIn(needle, readme)


class AssembleTests(unittest.TestCase):
    def test_assemble_creates_manifest_sbom_checksums_and_archive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
            inputs["applications"] = [app for app in inputs["applications"] if app["id"] == "cli"]
            inputs["bundleTools"] = []
            inputs["bundleLicenses"] = [item for item in inputs["bundleLicenses"] if not item.get("platforms")][:1]
            inputs["configTemplates"] = []
            inputs_path = root / "inputs.json"
            inputs_path.write_text(json.dumps(inputs), encoding="utf-8")
            bundle = root / "lingran-1.0.0-win-x64"
            cli = bundle / "cli"
            write(cli / "lingran.exe", b"MZ" + b"\x00" * 200)
            write(cli / "msquic.dll", b"MZ" + b"\x00" * 200)
            write(cli / "wintun.dll", b"MZ" + b"\x00" * 200)
            write(cli / "WinDivert.dll", b"MZ" + b"\x01" * 100)
            write(cli / "WinDivert64.sys", b"MZ" + b"\x02" * 100)
            nuget_root = root / "nuget"
            write(nuget_root / "example.pkg" / "2.3.4" / "example.pkg.nuspec",
                  '<package><metadata><id>Example.Pkg</id><version>2.3.4</version>'
                  '<authors>Example Authors</authors><license type="expression">MIT</license>'
                  '<projectUrl>https://example.invalid/pkg</projectUrl>'
                  '<copyright>Copyright Example</copyright></metadata></package>')
            write(nuget_root / "example.filepkg" / "1.2.3" / "example.filepkg.nuspec",
                  '<package><metadata><id>Example.FilePkg</id><version>1.2.3</version>'
                  '<authors>Example File Authors</authors><license type="file">LICENSE</license>'
                  '<projectUrl>https://example.invalid/filepkg</projectUrl></metadata></package>')
            write(nuget_root / "example.filepkg" / "1.2.3" / "LICENSE", "Example file license text\n")
            app_name = inputs["applications"][0]["executable"]
            deps = {
                "runtimeTarget": {"name": ".NETCoreApp,Version=v11.0/win-x64"},
                "targets": {".NETCoreApp,Version=v11.0/win-x64": {
                    f"{app_name}/1.0.0": {"dependencies": {"Example.Pkg/2.3.4": "2.3.4", "Example.FilePkg/1.2.3": "1.2.3"}},
                    "Example.Pkg/2.3.4": {},
                    "Example.FilePkg/1.2.3": {},
                }},
                "libraries": {
                    f"{app_name}/1.0.0": {"type": "project"},
                    "Example.Pkg/2.3.4": {"type": "package", "sha512": "synthetic"},
                    "Example.FilePkg/1.2.3": {"type": "package", "sha512": "synthetic-file"},
                },
            }
            write(cli / "lingran.deps.json", json.dumps(deps))
            write(cli / "lingran.runtimeconfig.json", "{}")
            write(bundle / "README.md", "test bundle\n")
            msquic = cli / "msquic.dll"
            wintun = cli / "wintun.dll"
            native_hash = hashlib.sha256(msquic.read_bytes()).hexdigest()
            wintun_hash = hashlib.sha256(wintun.read_bytes()).hexdigest()
            inputs["nativePins"]["wintun"]["sha256"] = wintun_hash
            inputs["nativePins"]["wintun"]["bytes"] = wintun.stat().st_size
            for entry, filename in zip(inputs["nativePins"]["windivert"]["files"],
                                       ("WinDivert.dll", "WinDivert64.sys")):
                path = cli / filename
                entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                entry["bytes"] = path.stat().st_size
            inputs_path.write_text(json.dumps(inputs), encoding="utf-8")
            native_metadata = {
                "version": "2.6.5", "tlsProvider": "OpenSSL", "rid": "win-x64",
                "source": {"kind": "nuget", "url": "https://example.invalid/msquic.nupkg", "size": 1, "sha256": "1" * 64},
                "license": "MIT AND Apache-2.0", "licenseFiles": ["LICENSE.txt"], "upstream": {},
                "staged": [{"name": "msquic.dll", "member": "msquic.dll", "size": msquic.stat().st_size, "sha256": native_hash}],
            }
            metadata_path = root / "native.json"
            metadata_path.write_text(json.dumps(native_metadata), encoding="utf-8")
            archive_path = root / "bundle.zip"
            completed = subprocess.run([
                sys.executable, str(PACKAGING_DIR / "assemble.py"),
                "--bundle", str(bundle), "--inputs", str(inputs_path), "--native-metadata", str(metadata_path),
                "--rid", "win-x64", "--source-commit", "a" * 40, "--sdk-version", "11.0.101",
                "--output-archive", str(archive_path),
            ], text=True, capture_output=True, env={**os.environ, "NUGET_PACKAGES": str(nuget_root)})
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["version"], "1.0.0")
            self.assertEqual(manifest["runtimeIdentifier"], "win-x64")
            self.assertEqual(manifest["applications"][0]["id"], "cli")
            self.assertEqual(manifest["native"]["msquic"]["sha256"], native_hash)
            windivert = manifest["native"]["windivert"]
            self.assertEqual(windivert["version"], "2.2.2")
            self.assertEqual(set(windivert["deliveredPaths"]),
                             {"cli/WinDivert.dll", "cli/WinDivert64.sys"})
            sbom = json.loads((bundle / "sbom.cdx.json").read_text(encoding="utf-8"))
            refs = {component["bom-ref"] for component in sbom["components"]}
            self.assertIn("app:cli", refs)
            self.assertIn("pkg:nuget/Example.Pkg@2.3.4", refs)
            self.assertIn("pkg:nuget/Example.FilePkg@1.2.3", refs)
            self.assertTrue(any(ref.startswith("native:msquic:win-x64:") for ref in refs))
            self.assertIn("native:windivert:win-x64:2.2.2", refs)
            self.assertIn("native:wintun:win-x64:0.14.1", refs)
            self.assertNotIn("NOASSERTION", (bundle / "sbom.cdx.json").read_text(encoding="utf-8"))
            by_ref = {component["bom-ref"]: component for component in sbom["components"]}
            self.assertIn("LGPL-3.0-only",
                          json.dumps(by_ref["native:windivert:win-x64:2.2.2"]["licenses"]))
            self.assertEqual(by_ref["pkg:nuget/Example.Pkg@2.3.4"]["licenses"], [{"expression": "MIT"}])
            self.assertEqual(by_ref["pkg:nuget/Example.FilePkg@1.2.3"]["licenses"],
                             [{"license": {"name": "Package license file: LICENSE"}}])
            expression_dir = bundle / "licenses" / "NuGet" / "example.pkg" / "2.3.4"
            file_dir = bundle / "licenses" / "NuGet" / "example.filepkg" / "1.2.3"
            self.assertTrue((expression_dir / "SPDX-MIT.txt").is_file())
            self.assertTrue((expression_dir / "NOTICE.txt").is_file())
            self.assertEqual((file_dir / "LICENSE").read_text(encoding="utf-8"), "Example file license text\n")
            self.assertTrue((file_dir / "NOTICE.txt").is_file())
            self.assertTrue((bundle / "licenses" / "NuGet" / "INDEX.md").is_file())
            self.assertEqual(len(manifest["nugetPackages"]), 2)
            self.assertIn("licenses/NuGet/INDEX.md", manifest["licenses"])
            self.assertIn("licenses/NuGet/example.pkg/2.3.4/SPDX-MIT.txt", manifest["licenses"])
            self.assertIn("licenses/NuGet/example.filepkg/1.2.3/LICENSE", manifest["licenses"])
            checksum_lines = (bundle / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            listed = {line.split("  ", 1)[1] for line in checksum_lines}
            self.assertIn("manifest.json", listed)
            self.assertIn("sbom.cdx.json", listed)
            self.assertNotIn("SHA256SUMS", listed)
            self.assertTrue(archive_path.is_file())
            sidecar = Path(str(archive_path) + ".sha256").read_text(encoding="utf-8").split()
            self.assertEqual(sidecar, [release_common.sha256_file(archive_path), archive_path.name])


@unittest.skipUnless(os.name == "nt", "Windows ACL helper regression")
class WindowsAclTests(unittest.TestCase):
    def test_acl_helper_removes_unexpected_allow_ace_and_verifies_readback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server-cert.pem"
            write(path, "synthetic cert\n")
            completed = subprocess.run([
                "icacls", str(path), "/inheritance:r", "/grant:r", "*S-1-1-0:F", "*S-1-5-18:F",
                "*S-1-5-32-544:F", "/Q",
            ], text=True, capture_output=True)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            result = smoke.restrict_windows_acl(path)
            rules = result["rules"]
            self.assertTrue(result["protected"])
            self.assertEqual(len(rules), 3)
            self.assertEqual({rule["sid"] for rule in rules},
                             {result["current"], "S-1-5-18", "S-1-5-32-544"})
            self.assertTrue(all(rule["type"] == "Allow" and not rule["inherited"] for rule in rules))


class MobileAndIndexTests(unittest.TestCase):
    def test_ios_simulator_package_marks_unsigned_unverified(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / "Lingran.Mobile.iOS.app"
            macho = b"\xcf\xfa\xed\xfe" + b"\x00" * 60
            write(app / "Lingran.Mobile.iOS", macho)
            write(app / "Info.plist", "plist\n")
            appex = app / "PlugIns" / "Lingran.Mobile.iOS.Tunnel.appex"
            write(appex / "Lingran.Mobile.iOS.Tunnel", macho)
            write(appex / "Info.plist", "plist\n")
            output = root / "out"
            completed = subprocess.run([
                sys.executable, str(PACKAGING_DIR / "package_mobile.py"),
                "--kind", "ios-simulator", "--app", str(app), "--output-dir", str(output), "--allow-dirty",
            ], text=True, capture_output=True)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            bundle_name = "lingran-1.0.0-ios-simulator-unsigned"
            manifest = json.loads((output / bundle_name / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["kind"], "ios-simulator-unsigned-artifact")
            self.assertFalse(manifest["runtimeVerified"])
            self.assertFalse(manifest["signing"]["releaseSigned"])
            self.assertFalse(manifest["signing"]["appleProvisioned"])
            self.assertTrue((output / (bundle_name + ".zip")).is_file())
            self.assertTrue((output / (bundle_name + ".zip.sha256")).is_file())
            sbom = json.loads((output / bundle_name / "sbom.cdx.json").read_text(encoding="utf-8"))
            self.assertEqual(sbom["metadata"]["component"]["version"], "1.0.0")
            with zipfile.ZipFile(output / (bundle_name + ".zip")) as archive:
                infos = {info.filename: info for info in archive.infolist()}
                exe_info = infos[f"{bundle_name}/app/{app.name}/Lingran.Mobile.iOS"]
                self.assertEqual(exe_info.external_attr >> 16, 0o100755)

    def test_release_index_verifies_all_expected_assets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dist = Path(directory)
            inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
            commit = "b" * 40
            expected = [
                ("win-x64", "win-x64", "portable-release-archive", "windows", "x64", "zip"),
                ("linux-x64", "linux-x64", "portable-release-archive", "linux", "x64", "tar.gz"),
                ("linux-arm64", "linux-arm64", "portable-release-archive", "linux", "arm64", "tar.gz"),
                ("osx-x64", "osx-x64", "portable-release-archive", "macos", "x64", "tar.gz"),
                ("osx-arm64", "osx-arm64", "portable-release-archive", "macos", "arm64", "tar.gz"),
                ("android-preview", "android", "android-preview-artifact", "android", "arm64-v8a+x86_64", "zip"),
                ("ios-simulator-unsigned", "iossimulator-arm64", "ios-simulator-unsigned-artifact", "ios", "arm64", "zip"),
            ]
            for suffix, rid, kind, platform_name, arch, archive_format in expected:
                bundle_name = f"lingran-1.0.0-{suffix}"
                manifest = {
                    "schemaVersion": 1, "kind": kind, "name": "lingran", "version": "1.0.0",
                    "runtimeIdentifier": rid, "platform": platform_name, "architecture": arch,
                    "source": {"commit": commit, "dirty": False},
                }
                if platform_name == "android":
                    manifest["signing"] = {"kind": "android-debug-signature", "releaseSigned": False, "playUploadReady": False}
                    manifest["runtimeVerified"] = False
                elif platform_name == "ios":
                    manifest["signing"] = {"kind": "unsigned-simulator", "releaseSigned": False, "appleProvisioned": False}
                    manifest["runtimeVerified"] = False
                staging = dist / (".stage-" + suffix)
                write(staging / bundle_name / "manifest.json", json.dumps(manifest))
                archive_path = dist / f"{bundle_name}.{archive_format}"
                release_common.write_archive(staging / bundle_name, bundle_name, archive_path, archive_format)
                release_common.write_sidecar(archive_path)
                import shutil
                shutil.rmtree(staging)
            completed = subprocess.run([
                sys.executable, str(PACKAGING_DIR / "release_index.py"),
                "--dist", str(dist), "--expected-commit", commit,
            ], text=True, capture_output=True)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            index = json.loads((dist / "release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(index["version"], "1.0.0")
            self.assertFalse(index["taggedRelease"])
            self.assertEqual(len(index["assets"]), 7)
            android_asset = next(asset for asset in index["assets"] if asset["platform"] == "android")
            self.assertIn("not release-signed", android_asset["signing"])
            ios_asset = next(asset for asset in index["assets"] if asset["platform"] == "ios")
            self.assertIn("unsigned simulator", ios_asset["signing"])
            self.assertTrue((dist / "SHA256SUMS").is_file())
            self.assertTrue((dist / "LICENSE").is_file())
            self.assertTrue((dist / "THIRD-PARTY-NOTICES.md").is_file())


if __name__ == "__main__":
    unittest.main()
