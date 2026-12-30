#!/usr/bin/env bash
# Build pinned MsQuic 2.6.5 (OpenSSL) static archives for iOS arm64 device and
# arm64 simulator from source. No binaries are committed to the repository.
#
# MsQuic is built as a monolithic libmsquic.a (MsQuic core/platform plus the
# static OpenSSL libssl/libcrypto archives merged by libtool) because iOS apps
# and Network Extension binaries cannot ship a non-system dylib. OpenSSL uses
# the iOS xcrun targets; MsQuic uses its upstream cmake/toolchains/ios.cmake.
# Deployment target is iOS 15.0, matching SupportedOSPlatformVersion in both
# TsubasaSharp.Mobile.iOS.csproj and TsubasaSharp.Mobile.iOS.Tunnel.csproj.
#
# Outputs:
#   $IOS_MSQUIC_OUT_DIR/ios-arm64/libmsquic.a
#   $IOS_MSQUIC_OUT_DIR/iossimulator-arm64/libmsquic.a
#
# The static archive is referenced by the extension project with
# -p:MsQuicIosLibrary=<path>; CI builds it and passes that path to dotnet build.
# Review/provenance only accepts the pinned source inputs below and checks
# each produced archive has arm64 Mach-O objects and MsQuic/OpenSSL exports.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="${IOS_MSQUIC_WORK_DIR:-$REPO_ROOT/tmp/ios-native}"
OUT_DIR="${IOS_MSQUIC_OUT_DIR:-$REPO_ROOT/tmp/native-staged/ios}"
CACHE_DIR="${IOS_MSQUIC_CACHE_DIR:-$REPO_ROOT/tmp/native-supply-cache}"
MSQUIC_ARCHIVE_URL="https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz"
MSQUIC_ARCHIVE_SHA256="9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3"
MSQUIC_COMMIT="a184457bfdc955bf06591583e8b95e0c84267bcb"
OPENSSL_ARCHIVE_URL="https://github.com/openssl/openssl/archive/453eaaa9e6bb1304730abacfbb73d51868cb6ab9.tar.gz"
OPENSSL_ARCHIVE_SHA256="f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0"
OPENSSL_COMMIT="453eaaa9e6bb1304730abacfbb73d51868cb6ab9"
DEPLOYMENT_TARGET="15.0"
JOBS="${IOS_MSQUIC_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"
# Fix OpenSSL buildinfo timestamps (honors SOURCE_DATE_EPOCH); byte-for-byte archive
# reproducibility across runners is checked and recorded with the manifest pins.
export SOURCE_DATE_EPOCH=1735689600
# Ask Apple ar/ranlib/libtool to omit timestamps in their intermediate archives.
export ZERO_AR_DATE=1

fail() { echo "error: $*" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || fail "iOS MsQuic archives can only be built on macOS with Xcode"
command -v xcrun >/dev/null 2>&1 || fail "xcrun is required"
xcrun --sdk iphoneos --show-sdk-path >/dev/null || fail "iphoneos SDK not available"
xcrun --sdk iphonesimulator --show-sdk-path >/dev/null || fail "iphonesimulator SDK not available"
command -v cmake >/dev/null 2>&1 || fail "cmake is required (GitHub macos runners provide it)"
command -v perl >/dev/null 2>&1 || fail "perl is required by OpenSSL Configure"

WORK_DIR="$(mkdir -p "$WORK_DIR" && cd "$WORK_DIR" && pwd)"
OUT_DIR="$(mkdir -p "$OUT_DIR" && cd "$OUT_DIR" && pwd)"
CACHE_DIR="$(mkdir -p "$CACHE_DIR" && cd "$CACHE_DIR" && pwd)"
mkdir -p "$WORK_DIR/src" "$WORK_DIR/build"

fetch_verified() {
  local url="$1" expected="$2" dest="$3"
  if [ ! -f "$dest" ]; then
    echo "downloading $url"
    curl -fsSL --retry 3 --retry-delay 5 -o "$dest.tmp" "$url"
    mv "$dest.tmp" "$dest"
  fi
  echo "$expected  $dest" | shasum -a 256 -c - >/dev/null || fail "SHA-256 mismatch for $dest"
}

MSQUIC_TAR="$CACHE_DIR/msquic-v2.6.5.tar.gz"
OPENSSL_TAR="$CACHE_DIR/openssl-$OPENSSL_COMMIT.tar.gz"
fetch_verified "$MSQUIC_ARCHIVE_URL" "$MSQUIC_ARCHIVE_SHA256" "$MSQUIC_TAR"
fetch_verified "$OPENSSL_ARCHIVE_URL" "$OPENSSL_ARCHIVE_SHA256" "$OPENSSL_TAR"
echo "MsQuic v2.6.5 commit=$MSQUIC_COMMIT"
echo "OpenSSL commit=$OPENSSL_COMMIT"

MSQUIC_SRC="$WORK_DIR/src/msquic-2.6.5"
OPENSSL_SRC="$WORK_DIR/src/openssl-$OPENSSL_COMMIT"
rm -rf "$MSQUIC_SRC" "$OPENSSL_SRC"
tar -xzf "$MSQUIC_TAR" -C "$WORK_DIR/src"
tar -xzf "$OPENSSL_TAR" -C "$WORK_DIR/src"
[ -f "$MSQUIC_SRC/CMakeLists.txt" ] || fail "MsQuic source did not extract as expected"
[ -f "$OPENSSL_SRC/Configure" ] || fail "OpenSSL source did not extract as expected"

build_one() {
  local rid="$1" platform="$2" openssl_target="$3" min_flag="$4"
  local openssl_build="$WORK_DIR/build/openssl-$rid"
  local openssl_include="$WORK_DIR/build/openssl-include-$rid"
  local msquic_build="$WORK_DIR/build/msquic-$rid"
  rm -rf "$openssl_build" "$openssl_include" "$msquic_build"
  mkdir -p "$openssl_build" "$msquic_build" "$(dirname "$OUT_DIR/$rid/libmsquic.a")"

  echo "== OpenSSL $rid ($openssl_target, no-shared, iOS $DEPLOYMENT_TARGET) =="
  (
    cd "$openssl_build"
    perl "$OPENSSL_SRC/Configure" "$openssl_target" \
      no-shared no-tests no-apps no-docs no-zlib \
      "--prefix=/tsubasasharp/ios-$rid" "--openssldir=/tsubasasharp/ios-$rid/ssl" \
      "$min_flag"
    make -j"$JOBS" build_libs
  )
  [ -f "$openssl_build/libcrypto.a" ] && [ -f "$openssl_build/libssl.a" ] \
    || fail "OpenSSL static archives were not produced for $rid"
  mkdir -p "$openssl_include"
  cp -R "$OPENSSL_SRC/include/." "$openssl_include/"
  cp -R "$openssl_build/include/." "$openssl_include/"

  echo "== MsQuic v2.6.5 $rid (static, external OpenSSL, iOS $DEPLOYMENT_TARGET) =="
  cmake -G "Unix Makefiles" \
    -S "$MSQUIC_SRC" \
    -B "$msquic_build" \
    -DCMAKE_TOOLCHAIN_FILE="$MSQUIC_SRC/cmake/toolchains/ios.cmake" \
    -DPLATFORM="$platform" \
    -DDEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" \
    -DENABLE_ARC=0 \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH \
    -DCMAKE_FIND_LIBRARY_SUFFIXES=.a \
    "-DCMAKE_C_FLAGS=-ffile-prefix-map=$MSQUIC_SRC=/src/msquic-2.6.5 -ffile-prefix-map=$OPENSSL_SRC=/src/openssl" \
    -DQUIC_TLS_LIB=openssl \
    -DQUIC_USE_EXTERNAL_OPENSSL=ON \
    -DQUIC_BUILD_SHARED=OFF \
    -DQUIC_BUILD_TOOLS=OFF \
    -DQUIC_BUILD_TEST=OFF \
    -DQUIC_BUILD_PERF=OFF \
    -DQUIC_ENABLE_LOGGING=OFF \
    -DQUIC_EMBED_GIT_HASH=OFF \
    -DQUIC_OPENSSL_INCLUDE_DIR="$openssl_include" \
    -DQUIC_OPENSSL_LIB_DIR="$openssl_build"
  cmake --build "$msquic_build" --target msquic_lib --parallel "$JOBS"

  local built="$msquic_build/bin/Release/libmsquic.a"
  [ -f "$built" ] || fail "MsQuic static archive was not produced for $rid ($built)"
  # libtool records build-time mtimes and builder uid/gid in each BSD ar header,
  # which made otherwise identical archives hash differently per CI run. Normalize
  # only those header fields; member contents and the sorted __.SYMDEF are untouched.
  python3 - "$built" <<'PY'
import os, sys
path = sys.argv[1]
data = bytearray(open(path, "rb").read())
if data[:8] != b"!<arch>\n":
    raise SystemExit(f"{path}: not an ar archive")
position = 8
members = 0
while position < len(data):
    if position + 60 > len(data):
        raise SystemExit(f"{path}: truncated archive header at {position}")
    header = data[position:position + 60]
    if header[58:60] != b"`\n":
        raise SystemExit(f"{path}: unexpected archive header magic at {position}")
    size_text = bytes(header[48:58]).decode("ascii").strip()
    if not size_text.isdigit():
        raise SystemExit(f"{path}: invalid archive member size at {position}")
    size = int(size_text)
    body = position + 60
    if body + size > len(data):
        raise SystemExit(f"{path}: truncated archive member at {position}")
    data[position + 16:position + 28] = b"0".ljust(12)
    data[position + 28:position + 34] = b"0".ljust(6)
    data[position + 34:position + 40] = b"0".ljust(6)
    position = body + size + (size & 1)
    members += 1
if position != len(data) or members == 0:
    raise SystemExit(f"{path}: inconsistent archive length")
with open(path, "wb") as handle:
    handle.write(data)
print(f"normalized {members} archive member headers for {os.path.basename(path)}")
PY
  # Verify the Mach-O slice and required statically linked exports before staging.
  local actual_archs
  actual_archs="$(lipo -archs "$built")"
  [ "$actual_archs" = "arm64" ] || fail "$rid architecture mismatch: got '$actual_archs', expected arm64"
  local symbols
  symbols="$(nm -gU "$built")" || fail "nm could not inspect $built"
  # Search a here-string, not a pipeline to grep -q: pipefail + early grep exit would
  # report a false failure with SIGPIPE from the writer.
  grep -q " _MsQuicOpenVersion$" <<< "$symbols" || fail "$rid archive does not export MsQuicOpenVersion"
  grep -q " _MsQuicClose$" <<< "$symbols" || fail "$rid archive does not export MsQuicClose"
  grep -q " _SSL_CTX_new$" <<< "$symbols" || fail "$rid archive does not contain static OpenSSL symbols"
  mkdir -p "$OUT_DIR/$rid"
  cp "$built" "$OUT_DIR/$rid/libmsquic.a"
  chmod 0644 "$OUT_DIR/$rid/libmsquic.a"
  echo "built $rid: $(wc -c < "$OUT_DIR/$rid/libmsquic.a" | tr -d '[:space:]') bytes"
  echo "sha256 $(rid): $(shasum -a 256 "$OUT_DIR/$rid/libmsquic.a" | awk '{print $1}')"
}

# Platform names are the upstream cmake/toolchains/ios.cmake PLATFORM values.
build_one "ios-arm64" "OS64" "ios64-xcrun" "-miphoneos-version-min=$DEPLOYMENT_TARGET"
build_one "iossimulator-arm64" "SIMULATORARM64" "iossimulator-arm64-xcrun" "-mios-simulator-version-min=$DEPLOYMENT_TARGET"

echo "== staged iOS MsQuic archives =="
for rid in ios-arm64 iossimulator-arm64; do
  file "$OUT_DIR/$rid/libmsquic.a"
  lipo -info "$OUT_DIR/$rid/libmsquic.a"
  shasum -a 256 "$OUT_DIR/$rid/libmsquic.a"
  stat -f '%z bytes' "$OUT_DIR/$rid/libmsquic.a"
done
