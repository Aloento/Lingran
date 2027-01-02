#!/usr/bin/env bash
# Build and stage the pinned MsQuic 2.6.5 (OpenSSL) Android runtime for arm64-v8a and x86_64.
#
# Inputs come from the source-build entries in native/msquic/manifest.json and are downloaded
# and SHA-256 verified by scripts/ci/stage-msquic.py --fetch-android-sources. NDK 27.2.12479018
# and SDK CMake 3.31.6 must be installed under the provisioned Android SDK. The build is path-
# normalized: OpenSSL uses a fixed synthetic /lingran/openssl prefix (no host install path
# is embedded) and MsQuic compiles with -ffile-prefix-map so __FILE__ strings are host-independent.
# Outputs are verified against the manifest by stage-msquic.py --archive and statically checked
# by verify-android-msquic.py before being picked up by Lingran.Mobile.Android.csproj.
#
# Usage: ANDROID_SDK_ROOT=/path/to/android-sdk bash scripts/ci/build-msquic-android.sh
# Optional env: ANDROID_NDK_ROOT, ANDROID_CMAKE_BIN_DIR, ANDROID_MSQUIC_JOBS,
#   ANDROID_MSQUIC_WORK_DIR, ANDROID_MSQUIC_OUT_DIR, ANDROID_MSQUIC_CACHE_DIR,
#   ANDROID_MSQUIC_OFFLINE=1, PYTHON, PERL.
#
# On Windows run from Git for Windows Bash (with Git's Perl and PERL5LIB pure-Perl modules
# as described in docs/legal/msquic-PROVENANCE.md). CI runs this on Linux.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="${ANDROID_MSQUIC_WORK_DIR:-$REPO_ROOT/tmp/android-native}"
OUT_DIR="${ANDROID_MSQUIC_OUT_DIR:-$REPO_ROOT/tmp/native-staged/android}"
CACHE_DIR="${ANDROID_MSQUIC_CACHE_DIR:-$REPO_ROOT/tmp/native-supply-cache}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
NDK_REVISION="27.2.12479018"
CMAKE_VERSION="3.31.6"
OPENSSL_COMMIT="453eaaa9e6bb1304730abacfbb73d51868cb6ab9"
MSQUIC_TAG="v2.6.5"

fail() { echo "error: $*" >&2; exit 1; }

to_native() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
to_msys() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\n' "$1"; fi
}

case "$(uname -s)" in
  Linux*) HOST_TAG="linux-x86_64" ;;
  MINGW*|MSYS*|CYGWIN*) HOST_TAG="windows-x86_64" ;;
  Darwin*) HOST_TAG="darwin-x86_64" ;;
  *) fail "unsupported build host $(uname -s)" ;;
esac

[ -n "$SDK_ROOT" ] || fail "ANDROID_SDK_ROOT or ANDROID_HOME must point at the provisioned Android SDK"
NDK_DIR_INPUT="${ANDROID_NDK_ROOT:-$SDK_ROOT/ndk/$NDK_REVISION}"
NDK_NATIVE="$(to_native "$NDK_DIR_INPUT")"
SDK_NATIVE="$(to_native "$SDK_ROOT")"
[ -f "$NDK_NATIVE/source.properties" ] || fail "Android NDK not found at $NDK_NATIVE"
grep -Eq "^Pkg\.Revision[[:space:]]*=[[:space:]]*$NDK_REVISION[[:space:]]*$" "$NDK_NATIVE/source.properties" \
  || fail "Android NDK revision is not the pinned $NDK_REVISION (expected $NDK_NATIVE/source.properties Pkg.Revision=$NDK_REVISION)"

CMAKE_BIN_DIR="${ANDROID_CMAKE_BIN_DIR:-$SDK_ROOT/cmake/$CMAKE_VERSION/bin}"
CMAKE_BIN_DIR_NATIVE="$(to_native "$CMAKE_BIN_DIR")"
CMAKE="$CMAKE_BIN_DIR_NATIVE/cmake"
[ -x "$CMAKE" ] || CMAKE="$CMAKE_BIN_DIR_NATIVE/cmake.exe"
[ -x "$CMAKE" ] || fail "SDK CMake $CMAKE_VERSION not found in $CMAKE_BIN_DIR_NATIVE"
CMAKE_ACTUAL="$("$CMAKE" --version | head -n 1)"
case "$CMAKE_ACTUAL" in
  *"version $CMAKE_VERSION"*) ;;
  *) fail "SDK CMake version mismatch: $CMAKE_ACTUAL (expected $CMAKE_VERSION)" ;;
esac
NINJA="$CMAKE_BIN_DIR_NATIVE/ninja"
[ -x "$NINJA" ] || NINJA="$CMAKE_BIN_DIR_NATIVE/ninja.exe"
[ -x "$NINJA" ] || fail "SDK ninja not found in $CMAKE_BIN_DIR_NATIVE"

NDK_BIN_POSIX="$(to_msys "$NDK_NATIVE")/toolchains/llvm/prebuilt/$HOST_TAG/bin"
NDK_PREBUILT_POSIX="$(to_msys "$NDK_NATIVE")/prebuilt/$HOST_TAG/bin"
LLVM_STRIP="$NDK_BIN_POSIX/llvm-strip"
MAKE_BIN="$NDK_PREBUILT_POSIX/make"
[ -x "$LLVM_STRIP" ] || fail "NDK llvm-strip not found at $LLVM_STRIP"
[ -x "$MAKE_BIN" ] || fail "NDK GNU make not found at $MAKE_BIN"

PYTHON_BIN="${PYTHON:-}"
if [ -z "$PYTHON_BIN" ]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys' >/dev/null 2>&1; then
      PYTHON_BIN="$candidate"
      break
    fi
  done
fi
[ -n "$PYTHON_BIN" ] || fail "Python 3 is required"
"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)' || fail "Python 3 is required"

if [ -n "${PERL:-}" ]; then
  PERL_BIN="$PERL"
elif [ -x /usr/bin/perl ]; then
  PERL_BIN=/usr/bin/perl
else
  PERL_BIN="$(command -v perl || true)"
fi
[ -n "$PERL_BIN" ] && [ -x "$PERL_BIN" ] || fail "Perl is required to run OpenSSL Configure"

JOBS="${ANDROID_MSQUIC_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"

mkdir -p "$WORK_DIR/src" "$WORK_DIR/build" "$OUT_DIR"
WORK_ABS="$(cd "$WORK_DIR" && pwd)"
WORK_NATIVE="$(to_native "$WORK_ABS")"
case "$WORK_NATIVE" in *" "*) fail "build workspace path must not contain spaces: $WORK_NATIVE" ;; esac
OUT_ABS="$(cd "$OUT_DIR" && pwd)"
mkdir -p "$CACHE_DIR"
CACHE_ABS="$(cd "$CACHE_DIR" && pwd)"

export PATH="$NDK_BIN_POSIX:$NDK_PREBUILT_POSIX:$PATH"
export ANDROID_NDK_ROOT="$(to_msys "$NDK_NATIVE")"
# Fix OpenSSL's mkbuildinf.pl timestamp (it honors SOURCE_DATE_EPOCH) so repeated builds
# from the same sources and toolchain produce byte-identical libmsquic.so files.
export SOURCE_DATE_EPOCH=1735689600
if [ "$HOST_TAG" = "windows-x86_64" ] && [ -d "$WORK_ABS/perl5lib" ] && [ -z "${PERL5LIB:-}" ]; then
  # Git for Windows Perl resolves a relative PERL5LIB from build/openssl-<abi>; see docs/legal/msquic-PROVENANCE.md.
  export PERL5LIB=../../perl5lib
fi

echo "== pinned sources =="
fetch_args=(--fetch-android-sources --cache-dir "$(to_native "$CACHE_ABS")")
if [ "${ANDROID_MSQUIC_OFFLINE:-0}" = "1" ]; then fetch_args+=(--offline); fi
FETCH_OUTPUT="$("$PYTHON_BIN" "$REPO_ROOT/scripts/ci/stage-msquic.py" "${fetch_args[@]}")"
MSQUIC_TAR=""
OPENSSL_TAR=""
while IFS='=' read -r key value; do
  case "$key" in
    msquicTarball) MSQUIC_TAR="$value" ;;
    opensslTarball) OPENSSL_TAR="$value" ;;
  esac
done <<< "$FETCH_OUTPUT"
[ -n "$MSQUIC_TAR" ] && [ -n "$OPENSSL_TAR" ] || fail "stage-msquic.py did not report both pinned source tarballs"
echo "MsQuic $MSQUIC_TAG sources: $MSQUIC_TAR"
echo "OpenSSL $OPENSSL_COMMIT sources: $OPENSSL_TAR"

MSQUIC_SRC="$WORK_ABS/src/msquic-2.6.5"
OPENSSL_SRC="$WORK_ABS/src/openssl-$OPENSSL_COMMIT"
rm -rf "$MSQUIC_SRC" "$OPENSSL_SRC"
tar -xzf "$(to_msys "$MSQUIC_TAR")" -C "$WORK_ABS/src"
tar -xzf "$(to_msys "$OPENSSL_TAR")" -C "$WORK_ABS/src"
[ -d "$MSQUIC_SRC" ] || fail "MsQuic source archive did not extract to $MSQUIC_SRC"
[ -d "$OPENSSL_SRC" ] || fail "OpenSSL source archive did not extract to $OPENSSL_SRC"
MSQUIC_SRC_NATIVE="$(to_native "$MSQUIC_SRC")"
OPENSSL_SRC_NATIVE="$(to_native "$OPENSSL_SRC")"
BUILT_SPECS=()

for spec in "arm64-v8a:arm64:android-arm64" "x86_64:x86_64:android-x64"; do
  IFS=':' read -r abi suffix rid <<< "$spec"
  if [ "$abi" = "arm64-v8a" ]; then
    openssl_target=android-arm64
  else
    openssl_target=android-x86_64
  fi

  OPENSSL_BUILD="$WORK_ABS/build/openssl-$suffix"
  MSQUIC_BUILD="$WORK_ABS/build/msquic-$suffix"
  OPENSSL_BUILD_NATIVE="$(to_native "$OPENSSL_BUILD")"
  MSQUIC_BUILD_NATIVE="$(to_native "$MSQUIC_BUILD")"
  rm -rf "$OPENSSL_BUILD" "$MSQUIC_BUILD"
  mkdir -p "$OPENSSL_BUILD" "$MSQUIC_BUILD"

  echo "== OpenSSL $openssl_target (API 26, -fPIC, no-shared, fixed synthetic prefix) =="
  (
    cd "$OPENSSL_BUILD"
    if [ "$HOST_TAG" = "windows-x86_64" ]; then
      # Git Bash's MSYS runtime otherwise rewrites POSIX-looking macro literals passed to
      # native clang.exe (for example OPENSSLDIR="/lingran/openssl/ssl") into host paths.
      export MSYS2_ARG_CONV_EXCL='*'
    fi
    "$PERL_BIN" "$OPENSSL_SRC_NATIVE/Configure" "$openssl_target" \
      -D__ANDROID_API__=26 -fPIC \
      no-shared no-tests no-apps no-docs no-zlib \
      --prefix=/lingran/openssl --openssldir=/lingran/openssl/ssl
    if [ "$HOST_TAG" != "windows-x86_64" ]; then
      # OpenSSL's Configure probes the compiler and appends these clang flags on
      # Unix. On Git Bash the probe cannot open /dev/null in native clang.exe
      # (MSYS2_ARG_CONV_EXCL keeps it literal), so the Windows build omits them.
      # Normalize both hosts to the same flags before make generates buildinfo.h
      # and compiles; otherwise the embedded compiler flags differ by host.
      "$PYTHON_BIN" - "$OPENSSL_BUILD/Makefile" <<'PY'
import re
import sys
from pathlib import Path
path = Path(sys.argv[1])
out = []
changed = False
removed = False
for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
    if line.startswith("CNF_CFLAGS="):
        changed = True
        for flag in ("-Wa,--noexecstack", "-Qunused-arguments"):
            if flag in line:
                removed = True
                line = re.sub(r"\s+" + re.escape(flag) + r"(?=\s|$)", "", line)
    out.append(line)
if not changed:
    raise SystemExit("OpenSSL Makefile has no CNF_CFLAGS line")
path.write_text("".join(out), encoding="utf-8")
print(f"normalized OpenSSL CNF_CFLAGS (removed probe flags: {removed})")
PY
      # buildinf.h bakes LIB_CFLAGS/CNF_CFLAGS into OpenSSL_info(); regenerate it.
      rm -f "$OPENSSL_BUILD/crypto/buildinf.h"
    fi
    "$MAKE_BIN" -j"$JOBS" build_libs
  )
  [ -f "$OPENSSL_BUILD/libcrypto.a" ] && [ -f "$OPENSSL_BUILD/libssl.a" ] \
    || fail "OpenSSL static archives were not produced for $abi"

  # The out-of-tree build only writes generated headers into build/include; merge them over
  # the source header tree so MsQuic sees the same complete set as an installed prefix.
  OPENSSL_INCLUDE="$WORK_ABS/build/openssl-include-$suffix"
  rm -rf "$OPENSSL_INCLUDE"
  mkdir -p "$OPENSSL_INCLUDE"
  cp -R "$OPENSSL_SRC/include/." "$OPENSSL_INCLUDE/"
  cp -R "$OPENSSL_BUILD/include/." "$OPENSSL_INCLUDE/"
  OPENSSL_INCLUDE_NATIVE="$(to_native "$OPENSSL_INCLUDE")"

  echo "== MsQuic $MSQUIC_TAG $abi (Release, external OpenSSL, 16 KB pages) =="
  GLOB_DEFINES="-Dglob(...)=1 -Dglobfree(...)=((void)0)"
  if [ "$HOST_TAG" != "windows-x86_64" ]; then
    # Ninja runs compile commands through /bin/sh on Unix. Parentheses in the macro
    # definitions are shell syntax there, so quote each flag for the shell. cmd.exe on
    # Windows does not strip single quotes, so it keeps the unquoted form.
    GLOB_DEFINES="'-Dglob(...)=1' '-Dglobfree(...)=((void)0)'"
  fi
  "$CMAKE" -G Ninja \
    -S "$MSQUIC_SRC_NATIVE" \
    -B "$MSQUIC_BUILD_NATIVE" \
    -DCMAKE_MAKE_PROGRAM="$(to_native "$NINJA")" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK_NATIVE/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" \
    -DANDROID_PLATFORM=android-26 \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH \
    -DCMAKE_FIND_LIBRARY_SUFFIXES=.a \
    "-DCMAKE_C_FLAGS=$GLOB_DEFINES -ffile-prefix-map=$MSQUIC_SRC_NATIVE=/src/msquic-2.6.5" \
    -DQUIC_TLS_LIB=openssl \
    -DQUIC_USE_EXTERNAL_OPENSSL=ON \
    -DQUIC_BUILD_SHARED=ON \
    -DQUIC_BUILD_TOOLS=OFF \
    -DQUIC_BUILD_TEST=OFF \
    -DQUIC_BUILD_PERF=OFF \
    -DQUIC_ENABLE_LOGGING=OFF \
    -DQUIC_EMBED_GIT_HASH=OFF \
    -DQUIC_OPENSSL_INCLUDE_DIR="$OPENSSL_INCLUDE_NATIVE" \
    -DQUIC_OPENSSL_LIB_DIR="$OPENSSL_BUILD_NATIVE" \
    "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384 -Wl,--build-id=none"
  "$NINJA" -C "$MSQUIC_BUILD_NATIVE"

  BUILT_SO="$MSQUIC_BUILD/bin/Release/libmsquic.so"
  [ -f "$BUILT_SO" ] || fail "MsQuic shared library was not produced for $abi"
  UNSTRIPPED_BYTES="$(wc -c < "$BUILT_SO" | tr -d '[:space:]')"
  UNSTRIPPED_SHA="$(sha256sum "$BUILT_SO" | awk '{print $1}')"
  echo "unstripped $abi: bytes=$UNSTRIPPED_BYTES sha256=$UNSTRIPPED_SHA"
  # --remove-section=.comment keeps the file independent of which clang driver
  # host built it (the Linux and Windows NDK drivers emit different .comment
  # identification strings); compiler build metadata is recorded in docs/legal/msquic-PROVENANCE.md.
  "$LLVM_STRIP" --strip-unneeded --remove-section=.comment "$BUILT_SO"
  STRIPPED_BYTES="$(wc -c < "$BUILT_SO" | tr -d '[:space:]')"
  STRIPPED_SHA="$(sha256sum "$BUILT_SO" | awk '{print $1}')"
  echo "stripped $abi: bytes=$STRIPPED_BYTES sha256=$STRIPPED_SHA"

  BUILT_SPECS+=("$rid:$abi:$BUILT_SO")
done

echo "== verify against pinned manifest and stage =="
for built in "${BUILT_SPECS[@]}"; do
  IFS=':' read -r rid abi built_so <<< "$built"
  "$PYTHON_BIN" "$REPO_ROOT/scripts/ci/stage-msquic.py" \
    --rid "$rid" \
    --archive "$(to_native "$built_so")" \
    --out-dir "$(to_native "$OUT_ABS/$abi")"
done

echo "== static verification =="
"$PYTHON_BIN" "$REPO_ROOT/scripts/ci/verify-android-msquic.py" \
  --staged-dir "$(to_native "$OUT_ABS")" \
  --ndk-dir "$NDK_NATIVE" \
  --forbid "$WORK_NATIVE" \
  --forbid "$SDK_NATIVE"
echo "Android MsQuic 2.6.5 OpenSSL runtimes built, staged and verified under $OUT_ABS"
