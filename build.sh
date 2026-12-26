#!/bin/bash
set -e

# Usage: ./build.sh [debug|release] [target]
#   target: aarch64 (alias for gnu), aarch64-gnu, aarch64-musl, or a Rust target triple
MODE="release"
TARGET=""

for arg in "$@"; do
    case "$arg" in
        debug|release)
            MODE="$arg"
            ;;
        aarch64|aarch64-gnu|aarch64-unknown-linux-gnu)
            TARGET="aarch64-unknown-linux-gnu"
            ;;
        aarch64-musl|aarch64-unknown-linux-musl)
            TARGET="aarch64-unknown-linux-musl"
            ;;
        *)
            echo "Usage: $0 [debug|release] [aarch64|aarch64-musl|<target-triple>]"
            exit 1
            ;;
    esac
done

# Default to release mode
if [ "$MODE" = "debug" ]; then
    TRUNK_FLAGS=""
    CARGO_FLAGS=""
    BUILD_DIR="debug"
else
    TRUNK_FLAGS="--release"
    CARGO_FLAGS="--release"
    BUILD_DIR="release"
fi

CARGO_TARGET_FLAGS=""
OUT_DIR="target/$BUILD_DIR"
if [ -n "$TARGET" ]; then
    if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx "$TARGET"; then
        echo "Rust target $TARGET is not installed. Run: rustup target add $TARGET"
        exit 1
    fi
    CARGO_TARGET_FLAGS="--target $TARGET"
    OUT_DIR="target/$TARGET/$BUILD_DIR"
    echo "=== Building MoleTLS ($MODE, $TARGET) ==="
else
    echo "=== Building MoleTLS ($MODE) ==="
fi

# Check if frontend source changed
FRONTEND_CHANGED=false
NEW_HASH=$(find frontend/ -type f -exec cat {} + | md5sum | awk '{print $1}')
if [ ! -f target/.frontend_hash ]; then
    FRONTEND_CHANGED=true
else
    OLD_HASH=$(cat target/.frontend_hash)
    if [ "$OLD_HASH" != "$NEW_HASH" ]; then
        FRONTEND_CHANGED=true
    fi
fi

# Build frontend only if source changed
if [ "$FRONTEND_CHANGED" = true ]; then
    # Build frontend -> target/frontend/ (configured in Trunk.toml)
    echo "[1/2] Building frontend..."
    pushd frontend
    trunk build $TRUNK_FLAGS
    popd
    echo "$NEW_HASH" > target/.frontend_hash
else
    echo "[1/2] Frontend unchanged, skipping..."
fi

# Build backend -> target/$BUILD_DIR/ (or target/$TARGET/$BUILD_DIR/)
echo "[2/2] Building backend..."
cargo build $CARGO_FLAGS $CARGO_TARGET_FLAGS

echo "=== Done ==="
echo "Run: ./$OUT_DIR/mole-tls"
echo "Open: http://localhost:7999/"
