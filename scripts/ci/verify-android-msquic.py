#!/usr/bin/env python3
"""Statically verify staged Android libmsquic.so artifacts against the pinned manifest.

Checks each staged ABI for: manifest size/SHA-256, absence of forbidden host build paths,
ELF64 DYN machine type, SONAME, only libdl/libm/libc DT_NEEDED, >=16 KB LOAD alignment,
and only the two MsQuic exports. This does not load the library on a device or emulator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "native" / "msquic" / "manifest.json"
DEFAULT_STAGED = Path("tmp/native-staged/android")
ABIS = {
    "arm64-v8a": {"rid": "android-arm64", "machine": "AArch64"},
    "x86_64": {"rid": "android-x64", "machine": "Advanced Micro Devices X86-64"},
}
ALLOWED_NEEDED = {"libdl.so", "libm.so", "libc.so"}
EXPECTED_EXPORTS = {"MsQuicClose", "MsQuicOpenVersion"}
MIN_LOAD_ALIGN = 16384


class VerifyError(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def host_tag() -> str:
    system = platform.system()
    tag = {"Linux": "linux-x86_64", "Windows": "windows-x86_64", "Darwin": "darwin-x86_64"}.get(system)
    if tag is None:
        raise VerifyError(f"unsupported host {system}/{platform.machine()}")
    return tag


def find_ndk(sdk_root: str | None, explicit: str | None, revision: str) -> Path:
    if explicit:
        ndk = Path(explicit)
    else:
        root = sdk_root or (os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME"))
        if not root:
            raise VerifyError("Android NDK not specified; pass --ndk-dir or set ANDROID_SDK_ROOT")
        ndk = Path(root) / "ndk" / revision
    if not ndk.is_dir():
        raise VerifyError(f"Android NDK directory not found: {ndk}")
    return ndk


def tool(ndk: Path, name: str) -> str:
    bin_dir = ndk / "toolchains" / "llvm" / "prebuilt" / host_tag() / "bin"
    for candidate in (bin_dir / name, bin_dir / (name + ".exe")):
        if candidate.is_file():
            return str(candidate)
    raise VerifyError(f"NDK tool {name} not found in {bin_dir}")


def run_tool(argv: list[str], label: str) -> str:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise VerifyError(f"{label}: cannot execute {argv[0]}: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise VerifyError(f"{label}: {Path(argv[0]).name} exited {result.returncode}: {detail}")
    return result.stdout


def verify_abi(
    staged_dir: Path,
    abi: str,
    spec: dict[str, str],
    artifact: dict[str, Any],
    ndk: Path,
    forbid: list[str],
) -> None:
    rid = spec["rid"]
    if artifact.get("kind") != "source-build":
        raise VerifyError(f"{rid}: manifest entry is not kind source-build")
    lib = staged_dir / abi / "libmsquic.so"
    if not lib.is_file():
        raise VerifyError(f"{rid}: staged library missing: {lib}")
    data = lib.read_bytes()
    expected_size = artifact["size"]
    expected_sha = artifact["sha256"].lower()
    if len(data) != expected_size:
        raise VerifyError(f"{rid}: size mismatch: got {len(data)}, expected {expected_size}")
    actual_sha = sha256_bytes(data)
    if actual_sha != expected_sha:
        raise VerifyError(f"{rid}: SHA-256 mismatch: got {actual_sha}, expected {expected_sha}")

    metadata_path = staged_dir / abi / "stage-metadata.json"
    if not metadata_path.is_file():
        raise VerifyError(f"{rid}: missing {metadata_path}")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VerifyError(f"{rid}: cannot read {metadata_path}: {exc}") from exc
    staged = metadata.get("staged") if isinstance(metadata, dict) else None
    if not isinstance(staged, list) or len(staged) != 1 or staged[0].get("sha256") != expected_sha:
        raise VerifyError(f"{rid}: stage-metadata.json does not record the pinned libmsquic.so hash")

    lowered = data.lower()
    for path_text in forbid:
        if not path_text:
            continue
        for variant in {path_text, path_text.replace("/", "\\"), path_text.replace("\\", "/")}:
            if len(variant) > 3 and variant.lower().encode("utf-8") in lowered:
                raise VerifyError(f"{rid}: library embeds forbidden host build path {variant!r}")

    readelf_out = run_tool([tool(ndk, "llvm-readelf"), "-h", "-d", "-l", "-W", str(lib)], rid)
    headers = {m.group(1): m.group(2).strip() for m in re.finditer(r"^\s*(Class|Type|Machine):\s+(.+)$", readelf_out, re.MULTILINE)}
    if headers.get("Class") != "ELF64":
        raise VerifyError(f"{rid}: expected ELF64, got {headers.get('Class')!r}")
    if not headers.get("Type", "").startswith("DYN"):
        raise VerifyError(f"{rid}: expected DYN shared object, got {headers.get('Type')!r}")
    if headers.get("Machine") != spec["machine"]:
        raise VerifyError(f"{rid}: machine mismatch: got {headers.get('Machine')!r}, expected {spec['machine']!r}")

    needed = set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", readelf_out))
    if needed != ALLOWED_NEEDED:
        raise VerifyError(f"{rid}: DT_NEEDED mismatch: got {sorted(needed)}, expected {sorted(ALLOWED_NEEDED)}")
    sonames = re.findall(r"\(SONAME\).*?\[([^\]]+)\]", readelf_out)
    if sonames != ["libmsquic.so"]:
        raise VerifyError(f"{rid}: SONAME mismatch: got {sonames}, expected ['libmsquic.so']")

    load_aligns: list[int] = []
    for line in readelf_out.splitlines():
        tokens = line.split()
        if len(tokens) >= 8 and tokens[0] == "LOAD":
            try:
                load_aligns.append(int(tokens[-1], 16))
            except ValueError as exc:
                raise VerifyError(f"{rid}: cannot parse LOAD alignment from {line.strip()!r}") from exc
    if not load_aligns:
        raise VerifyError(f"{rid}: no LOAD program headers found")
    if any(align < MIN_LOAD_ALIGN or align & (align - 1) for align in load_aligns):
        raise VerifyError(f"{rid}: LOAD alignment must be a power of two >= {MIN_LOAD_ALIGN}: {[hex(a) for a in load_aligns]}")

    nm_out = run_tool([tool(ndk, "llvm-nm"), "-D", "--defined-only", str(lib)], rid)
    exports = set()
    for line in nm_out.splitlines():
        tokens = line.split()
        if len(tokens) >= 3:
            exports.add(tokens[-1].split("@", 1)[0])
    if exports != EXPECTED_EXPORTS:
        raise VerifyError(f"{rid}: exported symbols mismatch: got {sorted(exports)}, expected {sorted(EXPECTED_EXPORTS)}")
    leaked = sorted(symbol for symbol in exports if symbol.startswith(("EVP_", "OPENSSL_", "OSSL_")))
    if leaked:
        raise VerifyError(f"{rid}: TLS symbols unexpectedly exported: {leaked}")

    print(
        f"verified {rid} ({abi}): bytes={len(data)} sha256={actual_sha} "
        f"needed={','.join(sorted(needed))} load_align={','.join(hex(a) for a in load_aligns)} "
        f"exports={','.join(sorted(exports))}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--staged-dir", type=Path, default=DEFAULT_STAGED)
    parser.add_argument("--ndk-dir", help="Android NDK 27.2.12479018 directory (default: from ANDROID_SDK_ROOT)")
    parser.add_argument("--sdk-root", help="Android SDK root when --ndk-dir is omitted")
    parser.add_argument("--forbid", action="append", default=[], help="Host path string that must not appear in the libraries")
    args = parser.parse_args(argv)
    try:
        try:
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VerifyError(f"cannot read manifest {args.manifest}: {exc}") from exc
        artifacts = manifest.get("artifacts", {}) if isinstance(manifest, dict) else {}
        for abi, spec in ABIS.items():
            artifact = artifacts.get(spec["rid"])
            if not isinstance(artifact, dict):
                raise VerifyError(f"manifest is missing {spec['rid']}")
        revision = artifacts["android-arm64"].get("build", {}).get("ndk", "27.2.12479018")
        ndk = find_ndk(args.sdk_root, args.ndk_dir, revision)
        for abi, spec in ABIS.items():
            verify_abi(args.staged_dir, abi, spec, artifacts[spec["rid"]], ndk, args.forbid)
    except VerifyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
