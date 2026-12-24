#!/usr/bin/env bash
# Cargo passes the real compiler as the first argument.
set -eu
case " $* " in
    *" --crate-name benchmark_client "*|*" --crate-name benchmark_transport "*) client=rust ;;
    *" --crate-name phantom_go "*) client=go ;;
    *" --crate-name phantom_node "*) client=node ;;
    *" --crate-name _native "*) client=python ;;
    *) exec "$@" ;;
esac
order="${PHANTOM_LAYOUT_DIR:?set PHANTOM_LAYOUT_DIR to the absolute layout directory}/$client.order"
if [[ ! -s "$order" ]]; then
    echo "Missing symbol order: $order" >&2
    exit 1
fi
case "${PHANTOM_PACK_RELOCATIONS:-0}" in
    0) ;;
    1) set -- "$@" -C link-arg=-Wl,-z,pack-relative-relocs ;;
    *) echo "PHANTOM_PACK_RELOCATIONS must be 0 or 1" >&2; exit 1 ;;
esac
# The two Rust benchmarks share a list and link different subsets of it.
exec "$@" -C "link-arg=-Wl,--symbol-ordering-file=$order" -C link-arg=-Wl,--no-warn-symbol-ordering
