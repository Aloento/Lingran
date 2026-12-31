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

    def test_archive_verification_requires_unix_service_helper_executable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle"
            write(bundle / "README.md", "hello\n")
            write(bundle / "service" / "tsubasa-server-service.sh", "#!/bin/sh\n")
            files = {"README.md": bundle / "README.md",
                     "service/tsubasa-server-service.sh": bundle / "service" / "tsubasa-server-service.sh"}
            manifest = {"platform": "linux"}
            executable_paths = smoke.manifest_executable_paths(manifest, [{"executable": "cli/tsubasa"}], set())
            self.assertIn("service/tsubasa-server-service.sh", executable_paths)
            windows_paths = smoke.manifest_executable_paths({"platform": "windows"}, [{"executable": "cli/tsubasa.exe"}], set())
            self.assertNotIn("service/tsubasa-server-service.sh", windows_paths)
            archive = root / "bundle.tar.gz"
            for mode, should_pass in ((0o644, False), (0o755, True)):
                release_common.write_tar_gz(bundle, bundle.name, archive, {"service/tsubasa-server-service.sh": mode})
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




def build_service_fixture(root: Path) -> Path:
    bundle = root / "tsubasa-sharp-1.0.0 test"
    (bundle / "service").mkdir(parents=True)
    (bundle / "server").mkdir()
    (bundle / "config").mkdir()
    (bundle / "server" / "TsubasaSharp.ServerHost").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (bundle / "server" / "TsubasaSharp.ServerHost.exe").write_text("fake", encoding="utf-8")
    (bundle / "config" / "server.json").write_text("{}\n", encoding="utf-8")
    for name in ("tsubasa-server-service.sh", "tsubasa-sharp-server-systemd.tmpl",
                 "tsubasa-sharp-server-launchd.tmpl", "install-server-service.ps1",
                 "uninstall-server-service.ps1", "README.md"):
        shutil.copyfile(PACKAGING_DIR / "service" / name, bundle / "service" / name)
    return bundle


class ServerExampleTemplateTests(unittest.TestCase):
    def test_server_example_renders_absolute_paths_per_platform(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        for rid, platform in inputs["platforms"].items():
            text = build.render_server_example_template(REPO_ROOT, "packaging/release/templates/server.example.json", platform)
            self.assertNotIn("@SERVER_ROOT@", text)
            data = json.loads(text)
            root = "C:/ProgramData/TsubasaSharp" if platform["os"] == "windows" else "/etc/tsubasa-sharp"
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
            root = "C:/ProgramData/TsubasaSharp" if platform["os"] == "windows" else "/etc/tsubasa-sharp"
            prefix = "" if platform["os"] == "windows" else "sudo "
            server_executable = ("server\\TsubasaSharp.ServerHost.exe" if platform["os"] == "windows"
                                 else "./server/TsubasaSharp.ServerHost")
            self.assertIn(f'{prefix}{server_executable} token issue --store "{root}/tokens" --label quickstart', readme, rid)
            self.assertIn(f'{prefix}{server_executable} check-config --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
            self.assertIn(f'{prefix}{server_executable} serve --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
            self.assertIn(f'--trust-root "{root}/pki/ca.pem"', readme, rid)
            self.assertNotIn("--store example-tokens", readme, rid)
            self.assertNotIn("--config server.json", readme, rid)
            self.assertNotIn("--trust-root pki/", readme, rid)
            if platform["os"] == "windows":
                self.assertNotIn("sudo ", readme, rid)
            else:
                self.assertIn(f"chmod 600 {root}/pki/server.pem {root}/pki/server-key.pem", readme, rid)
                self.assertIn(f'sudo ./server/TsubasaSharp.ServerHost token issue --store "{root}/tokens" --label quickstart', readme, rid)
                self.assertIn(f'sudo ./server/TsubasaSharp.ServerHost check-config --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
                self.assertIn(f'sudo ./server/TsubasaSharp.ServerHost serve --config "{root}/server.json" --allow-external-certificate-files', readme, rid)
                self.assertNotIn('sudo ./cli/', readme, rid)

class ServicePackagingTests(unittest.TestCase):
    def test_inputs_declare_platform_service_assets(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        by_target = {item["target"]: item for item in inputs["bundleTools"]}
        self.assertEqual(by_target["service/tsubasa-server-service.sh"]["platforms"],
                         ["linux-x64", "linux-arm64", "osx-x64", "osx-arm64"])
        self.assertTrue(by_target["service/tsubasa-server-service.sh"].get("executable"))
        self.assertEqual(by_target["service/tsubasa-sharp-server-systemd.tmpl"]["platforms"], ["linux-x64", "linux-arm64"])
        self.assertEqual(by_target["service/tsubasa-sharp-server-launchd.tmpl"]["platforms"], ["osx-x64", "osx-arm64"])
        self.assertEqual(by_target["service/install-server-service.ps1"]["platforms"], ["win-x64"])
        self.assertEqual(by_target["service/uninstall-server-service.ps1"]["platforms"], ["win-x64"])
        self.assertNotIn("platforms", by_target["service/README.md"])
        for target, item in by_target.items():
            if target.startswith("service/"):
                self.assertTrue((REPO_ROOT / item["source"]).is_file(), item["source"])

    def test_manifest_service_assets_and_unix_executable_modes(self) -> None:
        inputs = json.loads((PACKAGING_DIR / "inputs.json").read_text(encoding="utf-8"))
        linux_assets = ["service/README.md", "service/tsubasa-server-service.sh", "service/tsubasa-sharp-server-systemd.tmpl"]
        macos_assets = ["service/README.md", "service/tsubasa-server-service.sh", "service/tsubasa-sharp-server-launchd.tmpl"]
        expected = {
            "linux-x64": linux_assets, "linux-arm64": linux_assets,
            "osx-x64": macos_assets, "osx-arm64": macos_assets,
            "win-x64": ["service/README.md", "service/install-server-service.ps1", "service/uninstall-server-service.ps1"],
        }
        for rid, platform in inputs["platforms"].items():
            native_name = ("msquic.dll" if platform["os"] == "windows"
                           else "libmsquic.dylib" if platform["os"] == "macos" else "libmsquic.so")
            native_stage = {"staged": [{"name": native_name, "size": 1, "sha256": "a" * 64}],
                            "source": {}, "license": "MIT"}
            manifest = assemble.build_manifest(inputs, rid, platform, native_stage, "c" * 40, False, "11.0.101", [])
            self.assertEqual(manifest["serviceAssets"], expected[rid], rid)
            modes = release_common.executable_relpaths(inputs, platform, [native_name])
            if platform["os"] == "windows":
                self.assertNotIn("service/tsubasa-server-service.sh", modes)
            else:
                self.assertIn("service/tsubasa-server-service.sh", modes)
                self.assertEqual(release_common.archive_mode("service/tsubasa-server-service.sh", platform["os"], modes), 0o755)

    @unittest.skipUnless(shutil.which("sh"), "POSIX sh is required for service helper rendering")
    def test_unix_service_helper_renders_valid_systemd_and_launchd_definitions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = build_service_fixture(root)
            helper_relative = bundle.name + "/service/tsubasa-server-service.sh"
            config_relative = bundle.name + "/config/server.json"
            syntax = subprocess.run(["sh", "-n", str(bundle / "service" / "tsubasa-server-service.sh")],
                                    text=True, capture_output=True)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)

            def run_helper(arguments: str) -> subprocess.CompletedProcess:
                command = f'sh "{helper_relative}" {arguments}'
                return subprocess.run(["sh", "-c", command], cwd=root, text=True, capture_output=True)

            linux = run_helper(f'install --platform linux --config "$(pwd)/{config_relative}" --dry-run')
            self.assertEqual(linux.returncode, 0, linux.stderr)
            for needle in ("[Unit]\n", "[Service]\n", "[Install]\n", "User=root\n", "Group=root\n",
                           "KillSignal=SIGINT\n", "Restart=on-failure\n", "NoNewPrivileges=true\n",
                           "WantedBy=multi-user.target\n"):
                self.assertIn(needle, linux.stdout)
            exec_line = next(line for line in linux.stdout.splitlines() if line.startswith("ExecStart="))
            self.assertIn(bundle.name + '/server/TsubasaSharp.ServerHost" serve --config "', exec_line)
            self.assertTrue(exec_line.endswith(bundle.name + '/config/server.json" --allow-external-certificate-files'))
            for placeholder in ("@SERVICE_NAME@", "@SERVICE_USER@", "@SERVICE_GROUP@", "@WORKING_DIR@", "@SERVER_BIN@", "@CONFIG_FILE@"):
                self.assertNotIn(placeholder, linux.stdout)
            macos = run_helper(f'install --platform macos --config "$(pwd)/{config_relative}" --dry-run')
            self.assertEqual(macos.returncode, 0, macos.stderr)
            plist = plistlib.loads(macos.stdout.encode("utf-8"))
            self.assertEqual(plist["Label"], "tsubasa-sharp-server")
            self.assertEqual(plist["UserName"], "root")
            self.assertTrue(plist["RunAtLoad"])
            self.assertEqual(plist["KeepAlive"], {"SuccessfulExit": False})
            self.assertEqual(plist["ProgramArguments"][1:3], ["serve", "--config"])
            self.assertTrue(plist["ProgramArguments"][0].endswith(bundle.name + "/server/TsubasaSharp.ServerHost"))
            self.assertTrue(plist["ProgramArguments"][3].endswith(bundle.name + "/config/server.json"))
            self.assertEqual(plist["ProgramArguments"][4], "--allow-external-certificate-files")
            self.assertTrue(plist["WorkingDirectory"].endswith(bundle.name))
            self.assertEqual(plist["StandardOutPath"], "/var/log/tsubasa-sharp-server.out.log")
            self.assertEqual(plist["StandardErrorPath"], "/var/log/tsubasa-sharp-server.err.log")
            for placeholder in ("@LABEL@", "@SERVICE_USER@", "@WORKING_DIR@", "@SERVER_BIN@", "@CONFIG_FILE@", "@LOG_OUT@", "@LOG_ERR@"):
                self.assertNotIn(placeholder, macos.stdout)
            custom = run_helper(f'install --platform linux --config "$(pwd)/{config_relative}" --dry-run --name custom-server --user tsubasa --group tsubasa')
            self.assertEqual(custom.returncode, 0, custom.stderr)
            self.assertIn("Description=Tsubasa-Sharp ServerHost (custom-server)\n", custom.stdout)
            self.assertIn("User=tsubasa\nGroup=tsubasa\n", custom.stdout)
            custom_mac = run_helper(f'install --platform macos --config "$(pwd)/{config_relative}" --dry-run --user tsubasa')
            self.assertEqual(custom_mac.returncode, 0, custom_mac.stderr)
            self.assertEqual(plistlib.loads(custom_mac.stdout.encode("utf-8"))["UserName"], "tsubasa")
            invalid_name = run_helper(f'install --platform linux --config "$(pwd)/{config_relative}" --dry-run --name "bad name"')
            self.assertNotEqual(invalid_name.returncode, 0)
            self.assertIn("invalid service name", invalid_name.stderr)
            missing_config = run_helper(f'install --platform linux --config "$(pwd)/{bundle.name}/config/missing.json" --dry-run')
            self.assertNotEqual(missing_config.returncode, 0)
            self.assertIn("configuration file not found", missing_config.stderr)
            no_config = run_helper('install --platform linux --dry-run')
            self.assertNotEqual(no_config.returncode, 0)
            self.assertIn("requires --config", no_config.stderr)
            relative_config = run_helper('install --platform linux --config relative.json --dry-run')
            self.assertNotEqual(relative_config.returncode, 0)
            self.assertIn("must be an absolute path", relative_config.stderr)
            group_on_macos = run_helper(f'install --platform macos --config "$(pwd)/{config_relative}" --dry-run --group tsubasa')
            self.assertNotEqual(group_on_macos.returncode, 0)
            dry_run_uninstall = run_helper('uninstall --platform linux --dry-run')
            self.assertNotEqual(dry_run_uninstall.returncode, 0)
            uid = subprocess.run(["sh", "-c", "id -u"], text=True, capture_output=True)
            if uid.returncode == 0 and uid.stdout.strip() != "0":
                real_install = run_helper(f'install --platform linux --config "$(pwd)/{config_relative}"')
                self.assertNotEqual(real_install.returncode, 0)
                self.assertIn("requires root", real_install.stderr)

    @unittest.skipUnless(os.name == "nt" and shutil.which("pwsh"), "Windows PowerShell 7 is required")
    def test_windows_service_scripts_preview_with_whatif_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = build_service_fixture(root)
            install = str(bundle / "service" / "install-server-service.ps1")
            uninstall = str(bundle / "service" / "uninstall-server-service.ps1")
            config = str(bundle / "config" / "server.json")
            service_name = "tsubasa-sharp-whatif-test"
            preview = subprocess.run(["pwsh", "-NoProfile", "-File", install, "-ConfigPath", config,
                                      "-BundleDirectory", str(bundle), "-ServiceName", service_name,
                                      "-AllowExternalCertificateFiles", "-WhatIf"], text=True, capture_output=True)
            self.assertEqual(preview.returncode, 0, preview.stdout + preview.stderr)
            self.assertIn("What if:", preview.stdout)
            self.assertIn("--windows-service " + service_name, preview.stdout)
            self.assertIn("--windows-service-log", preview.stdout)
            self.assertIn("--allow-external-certificate-files", preview.stdout)
            self.assertIn(str(bundle / "server" / "TsubasaSharp.ServerHost.exe"), preview.stdout)
            missing = subprocess.run(["pwsh", "-NoProfile", "-File", install, "-ConfigPath", str(root / "missing.json"),
                                      "-BundleDirectory", str(bundle), "-ServiceName", service_name, "-WhatIf"],
                                     text=True, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertNotIn("What if:", missing.stdout)
            bad_name = subprocess.run(["pwsh", "-NoProfile", "-File", install, "-ConfigPath", config,
                                       "-BundleDirectory", str(bundle), "-ServiceName", "bad name", "-WhatIf"],
                                      text=True, capture_output=True)
            self.assertNotEqual(bad_name.returncode, 0)
            remove_preview = subprocess.run(["pwsh", "-NoProfile", "-File", uninstall,
                                             "-ServiceName", "tsubasa-sharp-not-installed-test", "-WhatIf"],
                                            text=True, capture_output=True)
            self.assertEqual(remove_preview.returncode, 0, remove_preview.stdout + remove_preview.stderr)
            self.assertIn("is not installed", remove_preview.stdout)
            admin = subprocess.run(["pwsh", "-NoProfile", "-Command",
                                    "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
                                    ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"],
                                   text=True, capture_output=True)
            if admin.stdout.strip().lower() == "false":
                refused = subprocess.run(["pwsh", "-NoProfile", "-File", install, "-ConfigPath", config,
                                          "-BundleDirectory", str(bundle), "-ServiceName", service_name],
                                         text=True, capture_output=True)
                self.assertNotEqual(refused.returncode, 0)
                lookup = subprocess.run(["pwsh", "-NoProfile", "-Command",
                                         f"if (Get-Service -Name '{service_name}' -ErrorAction SilentlyContinue) {{ exit 1 }}"],
                                        text=True, capture_output=True)
                self.assertEqual(lookup.returncode, 0)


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
            bundle = root / "tsubasa-sharp-1.0.0-win-x64"
            cli = bundle / "cli"
            write(cli / "tsubasa.exe", b"MZ" + b"\x00" * 200)
            write(cli / "msquic.dll", b"MZ" + b"\x00" * 200)
            write(cli / "wintun.dll", b"MZ" + b"\x00" * 200)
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
            write(cli / "tsubasa.deps.json", json.dumps(deps))
            write(cli / "tsubasa.runtimeconfig.json", "{}")
            write(bundle / "README.md", "test bundle\n")
            msquic = cli / "msquic.dll"
            wintun = cli / "wintun.dll"
            native_hash = hashlib.sha256(msquic.read_bytes()).hexdigest()
            wintun_hash = hashlib.sha256(wintun.read_bytes()).hexdigest()
            inputs["nativePins"]["wintun"]["sha256"] = wintun_hash
            inputs["nativePins"]["wintun"]["bytes"] = wintun.stat().st_size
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
            sbom = json.loads((bundle / "sbom.cdx.json").read_text(encoding="utf-8"))
            refs = {component["bom-ref"] for component in sbom["components"]}
            self.assertIn("app:cli", refs)
            self.assertIn("pkg:nuget/Example.Pkg@2.3.4", refs)
            self.assertIn("pkg:nuget/Example.FilePkg@1.2.3", refs)
            self.assertTrue(any(ref.startswith("native:msquic:win-x64:") for ref in refs))
            self.assertNotIn("NOASSERTION", (bundle / "sbom.cdx.json").read_text(encoding="utf-8"))
            by_ref = {component["bom-ref"]: component for component in sbom["components"]}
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
            app = root / "TsubasaSharp.Mobile.iOS.app"
            macho = b"\xcf\xfa\xed\xfe" + b"\x00" * 60
            write(app / "TsubasaSharp.Mobile.iOS", macho)
            write(app / "Info.plist", "plist\n")
            appex = app / "PlugIns" / "TsubasaSharp.Mobile.iOS.Tunnel.appex"
            write(appex / "TsubasaSharp.Mobile.iOS.Tunnel", macho)
            write(appex / "Info.plist", "plist\n")
            output = root / "out"
            completed = subprocess.run([
                sys.executable, str(PACKAGING_DIR / "package_mobile.py"),
                "--kind", "ios-simulator", "--app", str(app), "--output-dir", str(output), "--allow-dirty",
            ], text=True, capture_output=True)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            bundle_name = "tsubasa-sharp-1.0.0-ios-simulator-unsigned"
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
                exe_info = infos[f"{bundle_name}/app/{app.name}/TsubasaSharp.Mobile.iOS"]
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
                bundle_name = f"tsubasa-sharp-1.0.0-{suffix}"
                manifest = {
                    "schemaVersion": 1, "kind": kind, "name": "tsubasa-sharp", "version": "1.0.0",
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
