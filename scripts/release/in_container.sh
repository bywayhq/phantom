#!/usr/bin/env bash
# Run a Node or CLI artifact command inside the Linux image that fixes its ABI:
# manylinux_2_28 for glibc targets, Alpine for musl targets. The command is a
# Bash command line; NODE22, NODE24 and the pinned Rust toolchain are set.
#
# Usage: scripts/release/in_container.sh <rust-target> '<command line>'
#
# Run from the repository root on a Linux host of the target's architecture.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <rust-target> '<command line>'" >&2
  exit 64
fi
target=$1
command_line=$2

# Image indexes and downloads are pinned by digest. Alpine packages are not:
# Alpine removes superseded versions from its repositories.
node22_alpine=node:22.23.3-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402
node24_alpine=node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
manylinux_x86_64=quay.io/pypa/manylinux_2_28_x86_64@sha256:1e7b8460ad8fb3fb0fbe1cd818845159ac896b4fd17452d56e892c291f3b97a8
manylinux_aarch64=quay.io/pypa/manylinux_2_28_aarch64@sha256:457de0f08c04a2e0ad0949feb63463c9793f112da2c169fdb8d224c9b5ea7627

case $target in
  x86_64-unknown-linux-gnu)
    image=$manylinux_x86_64 node_arch=x64
    rustup_sha=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c
    node22_sha=df450af89261115ef9f9e3830c3eeb2cc9213b63c720b1af623cb5dcbe2e02de
    node24_sha=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
    ;;
  aarch64-unknown-linux-gnu)
    image=$manylinux_aarch64 node_arch=arm64
    rustup_sha=e3853c5a252fca15252d07cb23a1bdd9377a8c6f3efa01531109281ae47f841c
    node22_sha=a44aeb94849a299b22df10b9e622ec2f605c2183501bc40590705131de7c740f
    node24_sha=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31
    ;;
  x86_64-unknown-linux-musl)
    image=$node24_alpine
    rustup_sha=e6599a1c7be58a2d8eaca66a80e0dc006d87bbcf780a58b7343d6e14c1605cb2
    ;;
  aarch64-unknown-linux-musl)
    image=$node24_alpine
    rustup_sha=a97c8f56d7462908695348dd8c71ea6740c138ce303715793a690503a94fc9a9
    ;;
  *)
    echo "$0: no Linux image for $target" >&2
    exit 64
    ;;
esac

root=$(pwd)
mounts=(-v "$root:/io")
if [[ $target == *-musl ]]; then
  # The second supported Node.js line comes from its own official image.
  node22_directory=$(mktemp -d)
  container=$(docker create "$node22_alpine")
  docker cp "$container:/usr/local/." "$node22_directory"
  docker rm "$container" >/dev/null
  mounts+=(-v "$node22_directory:/opt/node22:ro")
fi

docker run --rm -i "${mounts[@]}" -w /io \
  -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" -e CARGO_INCREMENTAL=0 \
  -e PHANTOM_BUILD_IMAGE="$image" -e TARGET="$target" \
  -e RUSTUP_SHA="$rustup_sha" -e NODE_ARCH="${node_arch:-}" \
  -e NODE22_SHA="${node22_sha:-}" -e NODE24_SHA="${node24_sha:-}" \
  -e COMMAND_LINE="$command_line" \
  --entrypoint sh "$image" -s <<'CONTAINER'
set -eu
if [ "${TARGET##*-}" = musl ]; then
  apk add --no-cache bash binutils build-base clang-dev cmake curl git linux-headers openssl perl py3-pip python3
  export NODE22=/opt/node22/bin/node NODE24=/usr/local/bin/node
  python=python3
  # Rust links musl statically by default. Node.js cannot load such an addon,
  # and a static build script cannot load libclang for bindgen.
  printf '#!/bin/sh\nexec "$@" -C target-feature=-crt-static\n' >/usr/local/bin/rustc-shared-musl
  chmod +x /usr/local/bin/rustc-shared-musl
  export RUSTC_WRAPPER=/usr/local/bin/rustc-shared-musl
else
  dnf install --assumeyes --disablerepo='*' --enablerepo=baseos,appstream,extras,powertools \
    clang-libs-21.1.8-1.module_el8.10.0+4172+b6b13d75
  export BINDGEN_EXTRA_CLANG_ARGS='-resource-dir=/usr/lib/clang/21'
  export PATH=/opt/python/cp312-cp312/bin:$PATH
  python=python
  for line in 22.23.3:"$NODE22_SHA" 24.24.0:"$NODE24_SHA"; do
    version=${line%:*}
    major=${version%%.*}
    curl --proto '=https' --tlsv1.2 -fsSLo /tmp/node.tar.xz \
      "https://nodejs.org/dist/v$version/node-v$version-linux-$NODE_ARCH.tar.xz"
    echo "${line#*:}  /tmp/node.tar.xz" | sha256sum -c -
    mkdir "/opt/node$major"
    tar -xJf /tmp/node.tar.xz -C "/opt/node$major" --strip-components=1
  done
  export NODE22=/opt/node22/bin/node NODE24=/opt/node24/bin/node
fi
"$python" -m venv /tmp/phantom-h3-peer
/tmp/phantom-h3-peer/bin/python -m pip install --disable-pip-version-check aioquic==1.10.0
export PHANTOM_H3_PEER_PYTHON=/tmp/phantom-h3-peer/bin/python
toolchain=$(sed -n 's/^channel = "\([0-9.]*\)"$/\1/p' rust-toolchain.toml)
curl --proto '=https' --tlsv1.2 -fsSLo /tmp/rustup-init \
  "https://static.rust-lang.org/rustup/archive/1.28.2/$TARGET/rustup-init"
echo "$RUSTUP_SHA  /tmp/rustup-init" | sha256sum -c -
chmod +x /tmp/rustup-init
/tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "$toolchain"
export PATH="$HOME/.cargo/bin:$PATH" RUSTUP_TOOLCHAIN="$toolchain"
git config --global --add safe.directory /io
bash -euo pipefail -c "$COMMAND_LINE"
CONTAINER
