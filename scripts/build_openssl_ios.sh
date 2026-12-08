#!/usr/bin/env bash
set -euo pipefail

# Build reproducible static OpenSSL 3.6.2 (`libssl.a` + `libcrypto.a`, with QUIC enabled)
# for iOS device (`iphoneos`, arm64) and iOS Simulator (`iphonesimulator`, arm64).
# Installs into `${SIDRA_HOME:-$HOME/.sidra}/deps/openssl-ios/{iphoneos,iphonesimulator}`.

OPENSSL_VER="${OPENSSL_VER:-3.6.2}"
OPENSSL_SHA256="${OPENSSL_SHA256:-}"
MIN_IOS="${MIN_IOS:-16.0}"
SIDRA_HOME="${SIDRA_HOME:-$HOME/.sidra}"
PREFIX_ROOT="${OPENSSL_IOS_ROOT:-$SIDRA_HOME/deps/openssl-ios}"
WORK_DIR="${OPENSSL_IOS_WORK:-$PREFIX_ROOT/.work-$OPENSSL_VER}"
TARBALL="$PREFIX_ROOT/.openssl-$OPENSSL_VER.tar.gz"
JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || echo 8)}"

if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
    export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
fi

mkdir -p "$PREFIX_ROOT"

if [ ! -f "$TARBALL" ]; then
    echo "==> Downloading OpenSSL ${OPENSSL_VER} (~52 MB)..."
    curl -fL --retry 3 -o "$TARBALL.tmp" \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
    mv "$TARBALL.tmp" "$TARBALL"
fi

if [ -n "$OPENSSL_SHA256" ]; then
    GOT_SHA="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
    if [ "$GOT_SHA" != "$OPENSSL_SHA256" ]; then
        echo "ERROR: OpenSSL tarball sha256 mismatch: got $GOT_SHA expected $OPENSSL_SHA256" >&2
        exit 1
    fi
fi

build_slice() {
    local sdk="$1"
    local cfg_target="$2"
    local min_flag="$3"
    local out_dir="$PREFIX_ROOT/$sdk"

    if [ -f "$out_dir/lib/libssl.a" ] && [ -f "$out_dir/lib/libcrypto.a" ] && [ -f "$out_dir/include/openssl/quic.h" ]; then
        echo "==> [$sdk] Already installed at $out_dir (skipping; delete to rebuild)"
        return 0
    fi

    local sdk_path
    sdk_path="$(xcrun --sdk "$sdk" --show-sdk-path)"
    local build_dir="$WORK_DIR/$sdk"
    rm -rf "$build_dir" "$out_dir"
    mkdir -p "$build_dir"
    tar -xzf "$TARBALL" -C "$build_dir" --strip-components=1

    echo "==> [$sdk] Configuring OpenSSL ${OPENSSL_VER} (min iOS ${MIN_IOS})..."
    (
        cd "$build_dir"
        ./Configure "$cfg_target" \
            --prefix="$out_dir" \
            --openssldir="$out_dir/ssl" \
            no-shared \
            no-apps \
            no-docs \
            no-tests \
            no-ui-console \
            no-dso \
            no-engine \
            no-legacy \
            no-comp \
            "$min_flag"
        make -j"$JOBS" build_libs
        make install_dev
    )

    if ! (nm -g "$out_dir/lib/libssl.a" 2>/dev/null || true) | grep -F "T _OSSL_QUIC_server_method" >/dev/null; then
        echo "ERROR: [$sdk] libssl.a is missing T _OSSL_QUIC_server_method" >&2
        exit 1
    fi
    echo "==> [$sdk] Verified static OpenSSL ${OPENSSL_VER} (QUIC enabled) at $out_dir"
}

build_slice "iphoneos" "ios64-xcrun" "-miphoneos-version-min=${MIN_IOS}"
build_slice "iphonesimulator" "iossimulator-arm64-xcrun" "-mios-simulator-version-min=${MIN_IOS}"

rm -rf "$WORK_DIR"
echo "Done: OpenSSL ${OPENSSL_VER} iOS static libraries installed in $PREFIX_ROOT"
