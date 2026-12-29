#!/bin/sh
# Build or test this checkout. Keep artifacts beside it so they cannot enter
# the source tree used by the next psidk build.
set -eu
cd "$(dirname "$0")"
app=${SIGNING_RELEASE:-"$(pwd).app"}
target=${SIGNING_TARGET:-"$(pwd).target"}
case "${1:-build}" in
    build) exec psidk build . --release --out "$app" ;;
    test) exec psidk test . ;;
    daemon) exec cargo build --release --locked --target-dir "$target" --manifest-path offchain/daemon/Cargo.toml ;;
    daemon-test) exec cargo test --locked --target-dir "$target" --manifest-path offchain/daemon/Cargo.toml ;;
    native-test)
        # Native stress tests use the package loader and psitest from a
        # configured Psibase checkout. No running node is needed.
        : "${PSIBASE_SRC:?Set PSIBASE_SRC to a configured Psibase checkout}"
        if [ -n "${PSIBASE_BUILD:-}" ]; then
            PATH="$PSIBASE_BUILD/rust/release:$PSIBASE_BUILD:$PATH"
            if [ -z "${CARGO_PSIBASE_PSITEST:-}" ] && ! command -v psitest >/dev/null 2>&1 && [ -x "$PSIBASE_BUILD/rust/rust-node-target/release/psitest-rs" ]; then
                CARGO_PSIBASE_PSITEST=$PSIBASE_BUILD/rust/rust-node-target/release/psitest-rs
                PSIBASE_DATADIR=${PSIBASE_DATADIR:-$PSIBASE_BUILD/share/psibase}
                export CARGO_PSIBASE_PSITEST PSIBASE_DATADIR
            fi
        fi
        export CARGO_TARGET_DIR="$target"
        node tools/configure.mts
        cargo test -p signing-core
        exec cargo psibase test -p signing
        ;;
    *) echo "Usage: ./build.sh [build|test|daemon|daemon-test|native-test]" >&2; exit 2 ;;
esac
