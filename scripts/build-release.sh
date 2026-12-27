#!/usr/bin/env bash
# Build the static x86_64 musl release binary and dist/SHA256SUMS
# (README "Reproducible builds"). Same commit + same toolchain + same C
# compiler = same bytes, whatever directory this runs in.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd -P)
target=x86_64-unknown-linux-musl
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
cargo_home=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/target}
mkdir -p "$CARGO_TARGET_DIR"
tdir=$(cd "$CARGO_TARGET_DIR" && pwd -P)

# ring's C/assembly: the host C compiler builds it for musl as well
export CC_x86_64_unknown_linux_musl=${CC_x86_64_unknown_linux_musl:-gcc}
export AR_x86_64_unknown_linux_musl=${AR_x86_64_unknown_linux_musl:-ar}
# keep build paths out of the binary (the most specific prefix last: it wins)
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$root=/build -ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$tdir=/target"
# std's sources: back to rustc's own virtual path (a toolchain with the
# rust-src component would otherwise embed its local, home-directory path)
sysroot=$(rustc --print sysroot)
commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
export RUSTFLAGS="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$tdir=/target --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1)}
export CARGO_INCREMENTAL=0

cargo build --release --locked --target "$target"

mkdir -p dist
name=firstlight-$version-x86_64-linux-musl
cp "$tdir/$target/release/firstlight" "dist/$name"
(cd dist && sha256sum "$name" > SHA256SUMS)
echo "built dist/$name"
command -v file >/dev/null && file "dist/$name"
cat dist/SHA256SUMS
