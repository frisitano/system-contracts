#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/../.."
version=v0.3.3
geas=${GEAS:-"$PWD/build/geas-$version/geas"}
if [ -z "${GEAS:-}" ] && [ ! -x "$geas" ]; then
    mkdir -p "$(dirname "$geas")"
    GOBIN="$(dirname "$geas")" go install "github.com/fjl/geas/cmd/geas@$version"
fi

actual_version=$("$geas" -h 2>&1 | sed -n '1s/^Version: //p')
if [ "$actual_version" != "$version" ]; then
    echo "Expected geas $version, got $actual_version" >&2
    exit 1
fi

source=evm/pq_registry/asm
fixtures=tests/fixtures/bytecode
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
assemble() {
    "$geas" -f -col 24 -check "$source/$1.eas"
    if ! diagnostics=$("$geas" -a -no-nl -o "$tmp/$2.hex" "$source/$1.eas" 2>&1); then
        printf '%s\n' "$diagnostics" >&2
        return 1
    fi
    if [ -n "$diagnostics" ]; then
        printf '%s\n' "$diagnostics" >&2
        return 1
    fi
}

assemble main pq_registry
assemble ctor pq_registry_initcode

case "${1:-check}" in
    build)
        cp "$tmp/pq_registry.hex" "$tmp/pq_registry_initcode.hex" "$fixtures/"
        ;;
    check)
        cmp "$tmp/pq_registry.hex" "$fixtures/pq_registry.hex"
        cmp "$tmp/pq_registry_initcode.hex" "$fixtures/pq_registry_initcode.hex"
        ;;
    *)
        echo "Usage: $0 [build|check]" >&2
        exit 2
        ;;
esac
