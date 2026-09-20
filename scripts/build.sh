#!/bin/bash -e

PACKAGE_SRC_NAME="optee-spacemit"
PLATFORM="k3"
CLEAN_CMD="make PLATFORM=$PLATFORM clean"
BUILD_CMD="make PLATFORM=$PLATFORM -j\${JOBS:-\$(nproc)}"
# Produces three binary packages, all defined in debian/control:
#   optee-spacemit      - optee.itb only
#   optee-spacemit-dev  - export-ta_rv64 development kit
#   optee-spacemit-tas  - TAs installed to /lib/optee_armtz
BUILD_DEB_CMD='GIT_VERSION=$(git rev-parse --short HEAD 2>/dev/null); VERSION=$(if [ -n "$GIT_VERSION" ]; then echo "0~g$GIT_VERSION"; else echo "0~$(date +%Y%m%d%H%M%S)"; fi); rm -rf debian/changelog; dch --create --package '"$PACKAGE_SRC_NAME"' -v ${VERSION} --distribution resolute-porting --force-distribution "Bianbu Test"; DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -us -uc -b -a riscv64 -j${JOBS:-$(nproc)}'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# Mount the parent, not the source tree: dpkg-buildpackage writes the .deb to
# the source tree's parent directory, which must stay writable inside the
# container when running as the host user.
SOURCE_PARENT_DIR="$(cd "$SOURCE_DIR/.." && pwd)"
CONTAINER_BASE="/workspace/$(basename "$SOURCE_DIR")"
DOCKER_REPO="${DOCKER_REPO:-harbor.spacemit.com/bianbu}"
IMAGE_NAME="${IMAGE_NAME:-k3-bsp-builder:latest}"
CROSS_COMPILE="${CROSS_COMPILE:-riscv64-unknown-linux-gnu-}"
TOOLCHAIN_PATH="${TOOLCHAIN_PATH:-/opt/spacemit-toolchain-linux-glibc-x86_64-v1.2.2/bin}"

# Print the signature the packed image ended up with: the deb rules sign the
# FIT, so the mkimage listing is what proves it left here signed.
SIGN_REPORT='
status=$?
if [ -n "${KEY_DIR:-}" ]; then
    ITB="out/riscv-plat-'"$PLATFORM"'/core/optee.itb"
    echo "[sign] ===== mkimage -l $ITB (signature evidence) ====="
    mkimage -l "$ITB" 2>/dev/null || true
fi
exit $status
'
BUILD_DEB_CMD="${BUILD_DEB_CMD}${SIGN_REPORT}"

# KEY_DIR carries the signing keys into the deb build (same contract as
# opensbi's build.sh): a directory under the source parent is already visible
# at its /workspace path, anything else is bind-mounted read-only at the same
# absolute path.
KEY_DIR_ENV=()
if [ -n "${KEY_DIR:-}" ]; then
    KEY_DIR_ABS="$(cd "$KEY_DIR" 2>/dev/null && pwd || echo "$KEY_DIR")"
    case "$KEY_DIR_ABS" in
        "$SOURCE_PARENT_DIR"/*)
            CONTAINER_KEY_DIR="/workspace/${KEY_DIR_ABS#$SOURCE_PARENT_DIR/}" ;;
        *)
            CONTAINER_KEY_DIR="$KEY_DIR_ABS"
            KEY_DIR_ENV=(-v "$KEY_DIR_ABS:$KEY_DIR_ABS:ro") ;;
    esac
    KEY_DIR_ENV+=(-e "KEY_DIR=$CONTAINER_KEY_DIR")
fi

CLEAN=false
BUILD_DEB=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--clean) CLEAN=true; shift ;;
        -d|--deb) BUILD_DEB=true; shift ;;
        -j|--jobs) JOBS="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: build.sh [OPTIONS]"
            echo "  -c, --clean    Clean before build"
            echo "  -d, --deb      Build DEB packages"
            echo "  -j, --jobs NUM Parallel jobs"
            echo ""
            echo "KEY_DIR=DIR signs the packaged optee.itb with the keys in DIR;"
            echo "when unset the deb carries the unsigned FIT."
            exit 0
            ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

# Map host user into the container so build artifacts are not root-owned.
create_user_files() {
    local current_user current_group
    current_user="$(whoami):x:$(id -u):$(id -g):$(whoami),,,:/home/$(whoami):/bin/bash"
    current_group="$(id -gn):x:$(id -g):"

    if [ ! -f "$SOURCE_DIR/.passwd" ] || \
       [ ! -f "$SOURCE_DIR/.group" ] || \
       [ "$current_user" != "$(grep "^$(whoami):" "$SOURCE_DIR/.passwd" 2>/dev/null)" ] || \
       [ "$current_group" != "$(grep "^$(id -gn):" "$SOURCE_DIR/.group" 2>/dev/null)" ]; then
        cp /etc/passwd "$SOURCE_DIR/.passwd.tmp"
        cp /etc/group "$SOURCE_DIR/.group.tmp"

        if ! grep -q "^$(whoami):" "$SOURCE_DIR/.passwd.tmp"; then
            echo "$current_user" >> "$SOURCE_DIR/.passwd.tmp"
        fi
        if ! grep -q "^$(id -gn):" "$SOURCE_DIR/.group.tmp"; then
            echo "$current_group" >> "$SOURCE_DIR/.group.tmp"
        fi

        mv "$SOURCE_DIR/.passwd.tmp" "$SOURCE_DIR/.passwd"
        mv "$SOURCE_DIR/.group.tmp" "$SOURCE_DIR/.group"
    fi
}

create_user_files

run_docker() {
    local cmd="$1"
    docker run --rm \
        -v "$SOURCE_PARENT_DIR:/workspace" \
        -w "$CONTAINER_BASE" \
        -v "$SOURCE_DIR/.passwd:/etc/passwd:ro" \
        -v "$SOURCE_DIR/.group:/etc/group:ro" \
        -u "$(id -u):$(id -g)" \
        "${KEY_DIR_ENV[@]}" \
        -e ARCH=riscv \
        -e PLATFORM="$PLATFORM" \
        -e CROSS_COMPILE="$CROSS_COMPILE" \
        -e CROSS_COMPILE64="$CROSS_COMPILE" \
        -e CROSS_COMPILE_core="$CROSS_COMPILE" \
        -e CROSS_COMPILE_ta_rv64="$CROSS_COMPILE" \
        -e CFG_RV64_core=y \
        -e PATH="$TOOLCHAIN_PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        -e DEBEMAIL="$(id -un)@$(hostname)" \
        -e DEBFULLNAME="$(id -un)" \
        "$DOCKER_REPO/$IMAGE_NAME" \
        /bin/bash -c "$cmd"
}

if [ "$CLEAN" = true ]; then
    echo "Cleaning..."
    run_docker "$CLEAN_CMD"
fi

if [ "$BUILD_DEB" = true ]; then
    echo "Building DEB packages..."
    run_docker "$BUILD_DEB_CMD"
else
    echo "Building..."
    run_docker "$BUILD_CMD"
fi

echo "Build completed successfully!"
