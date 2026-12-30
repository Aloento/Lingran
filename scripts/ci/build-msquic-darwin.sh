#!/usr/bin/env bash
# Build the pinned MsQuic 2.6.5 OpenSSL runtime for one macOS architecture.
#
# Both source archives are pinned by SHA-256: Microsoft MsQuic v2.6.5 and the
# OpenSSL commit recorded as submodules/openssl at that tag. The MsQuic build
# links the bundled OpenSSL static archives into libmsquic so the resulting
# dylib has no Homebrew or other non-system dylib dependencies.
#
# Usage: build-msquic-darwin.sh <arm64|x64> <output-dylib>
set -euo pipefail

ARCH="${1:?usage: build-msquic-darwin.sh <arm64|x64> <output-dylib>}"
OUT="${2:?usage: build-msquic-darwin.sh <arm64|x64> <output-dylib>}"

case "$ARCH" in
  arm64) EXPECTED_ARCH="arm64" ;;
  x64) EXPECTED_ARCH="x86_64" ;;
  *) echo "unsupported macOS architecture: $ARCH" >&2; exit 2 ;;
esac

MSQUIC_ARCHIVE_URL="https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz"
MSQUIC_ARCHIVE_SHA256="9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3"
MSQUIC_COMMIT="a184457bfdc955bf06591583e8b95e0c84267bcb"
OPENSSL_ARCHIVE_URL="https://github.com/openssl/openssl/archive/453eaaa9e6bb1304730abacfbb73d51868cb6ab9.tar.gz"
OPENSSL_ARCHIVE_SHA256="f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0"
OPENSSL_COMMIT="453eaaa9e6bb1304730abacfbb73d51868cb6ab9"

if ! command -v pwsh >/dev/null 2>&1; then
  echo "pwsh 7 is required to run MsQuic scripts/build.ps1" >&2
  exit 1
fi

WORK="${RUNNER_TEMP:-/tmp}/msquic-darwin-${ARCH}"
rm -rf "$WORK"
mkdir -p "$WORK/src" "$WORK/out"

echo "== pinned sources =="
echo "MsQuic v2.6.5 commit=${MSQUIC_COMMIT}"
echo "OpenSSL commit=${OPENSSL_COMMIT}"

curl -fsSL --retry 3 --retry-delay 5 -o "$WORK/msquic.tar.gz" "$MSQUIC_ARCHIVE_URL"
echo "${MSQUIC_ARCHIVE_SHA256}  ${WORK}/msquic.tar.gz" | shasum -a 256 -c -
curl -fsSL --retry 3 --retry-delay 5 -o "$WORK/openssl.tar.gz" "$OPENSSL_ARCHIVE_URL"
echo "${OPENSSL_ARCHIVE_SHA256}  ${WORK}/openssl.tar.gz" | shasum -a 256 -c -

tar -xzf "$WORK/msquic.tar.gz" -C "$WORK/src"
tar -xzf "$WORK/openssl.tar.gz" -C "$WORK/src"
MSQUIC_DIR="$(find "$WORK/src" -maxdepth 1 -type d -name 'msquic-2.6.5' -print -quit)"
OPENSSL_DIR="$(find "$WORK/src" -maxdepth 1 -type d -name "openssl-${OPENSSL_COMMIT}" -print -quit)"
if [ -z "$MSQUIC_DIR" ] || [ -z "$OPENSSL_DIR" ]; then
  echo "source archive layout did not match the pinned roots" >&2
  exit 1
fi

# GitHub tag/commit archives leave submodules empty; supply the pinned OpenSSL tree.
rm -rf "$MSQUIC_DIR/submodules/openssl"
mkdir -p "$MSQUIC_DIR/submodules/openssl"
cp -R "$OPENSSL_DIR/." "$MSQUIC_DIR/submodules/openssl/"

echo "== configure and build MsQuic (macos/${ARCH}, openssl, Release) =="
pwsh "$MSQUIC_DIR/scripts/build.ps1" \
  -Platform macos -Arch "$ARCH" -Tls openssl -Config Release \
  -DisableLogs -DisableTools -DisableTest -DisablePerf

ART_DIR="$MSQUIC_DIR/artifacts/bin/macos/${ARCH}_Release_openssl"
echo "== artifacts in $ART_DIR =="
ls -la "$ART_DIR"

SRC_DYLIB="$ART_DIR/libmsquic.2.6.5.dylib"
if [ ! -f "$SRC_DYLIB" ]; then
  # Fall back to the real file if the versioned name differs but only one Mach-O is present.
  SRC_DYLIB="$(find "$ART_DIR" -maxdepth 1 -type f -name 'libmsquic*.dylib' -print -quit)"
fi
if [ -z "$SRC_DYLIB" ] || [ ! -f "$SRC_DYLIB" ]; then
  echo "libmsquic dylib was not produced" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"
cp "$SRC_DYLIB" "$OUT"
chmod 0644 "$OUT"

echo "== verify $OUT =="
ACTUAL_ARCHS="$(lipo -archs "$OUT")"
if [ "$ACTUAL_ARCHS" != "$EXPECTED_ARCH" ]; then
  echo "architecture mismatch: got '$ACTUAL_ARCHS', expected '$EXPECTED_ARCH'" >&2
  exit 1
fi
file "$OUT"
otool -D "$OUT" | tee "${OUT}.otool-D.txt"
otool -L "$OUT" | tee "${OUT}.otool-L.txt"

# Only system libraries may be linked. OpenSSL is linked statically by MsQuic's bundled build.
# otool -L repeats the dylib's own LC_ID_DYLIB install name as the first dependency; ignore only that.
SELF_ID="$(otool -D "$OUT" | tail -n +2 | head -n 1)"
UNEXPECTED="$(otool -L "$OUT" | tail -n +2 | awk '{print $1}' | awk -v self="$SELF_ID" '$0 != self' | grep -Ev '^(/usr/lib/|/System/Library/)' || true)"
if [ -n "$UNEXPECTED" ]; then
  echo "unexpected non-system dylib dependencies:" >&2
  echo "$UNEXPECTED" >&2
  exit 1
fi
if ! nm -gU "$OUT" | grep -q ' _MsQuicOpenVersion$'; then
  echo "MsQuicOpenVersion export is missing" >&2
  exit 1
fi
if ! nm -gU "$OUT" | grep -q ' _MsQuicClose$'; then
  echo "MsQuicClose export is missing" >&2
  exit 1
fi

echo "== built artifact =="
shasum -a 256 "$OUT"
stat -f '%z bytes' "$OUT"
