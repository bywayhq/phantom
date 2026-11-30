"""Compare a fingerprint snapshot with a browser's retained fixtures.

For each layer the tool reads the newest retained fixture of the browser
recorded on the snapshot's operating system, and prints `compared <path>`,
then one `differs ...` line per difference. A layer the snapshot lacks, or
a retained fixture that is missing, is a difference too. The exit status is
1 when any difference was printed.

Compared, after normalizing GREASE, key shares, ECH payloads, and QUIC
connection IDs and reserved versions:

- TCP ClientHello: legacy version, cipher suites, extension order, and each
  extension body;
- HTTP/2: the frames before the first HEADERS, and the first navigation's
  field order, HEADERS flags, and priority;
- QUIC ClientHello: the same as TCP, transport parameters included;
- HTTP/3 SETTINGS;
- client hints.

Chromium permutes its TLS extensions and QUIC transport parameters per
connection, so for Chromium browsers a list that differs only in order is
not a difference. Firefox shuffles its QUIC ClientHello extensions per
connection but keeps `quic_transport_parameters`, `encrypted_client_hello`,
and, when resuming, `pre_shared_key` last in that order, so for Firefox only
the extensions before that tail may differ in order; its TCP extensions and
its transport parameters keep one order. Firefox also draws its ECH GREASE
AEAD per connection, so that AEAD is not compared.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .browser_launch import CHROMIUM_BROWSERS, FIREFOX_BROWSERS
from .http3_wire import (
    INITIAL_SOURCE_CONNECTION_ID,
    VERSION_INFORMATION,
    is_h3_grease,
    is_quic_grease,
    parse_parameters,
    parse_settings,
)
from .quic_resumption import (
    ECH,
    KEY_SHARE,
    PRE_SHARED_KEY,
    QUIC_TRANSPORT_PARAMETERS,
    RESERVED_VERSION_SENTINEL,
    is_reserved_version,
    is_tls_grease,
    parse_client_hello,
)
from .snapshot import hello_message

PADDING = 0x0015
TRUST_ANCHORS = 0xCA34
# Bodies that are length-prefixed lists of u16 code points after `n` bytes.
U16_LISTS = {0x000A: 2, 0x000D: 2, 0x002B: 1}
# Input guardrails matching the recorders, not measured browser maxima.
MAX_TLS_RECORDS = 16_384
MAX_HTTP2_FRAMES = 16_384
MAX_HINTS = 1_024
MAX_REQUESTS = 16_384


class FixtureLayer(NamedTuple):
    area: str
    names: tuple[str, ...]


FIXTURE_LAYERS = {
    "tls": FixtureLayer("tls", ("client-hello.txt",)),
    "h2": FixtureLayer("http2", ("client-startup.txt",)),
    "h2_navigation": FixtureLayer("websocket", ("accept.txt",)),
    "quic_client_hello": FixtureLayer(
        "http3", ("quic-client-hello.txt", "quic-client-hello-1.txt")
    ),
    "h3": FixtureLayer("http3", ("client-startup.txt",)),
    "hints": FixtureLayer("client-hints", ("navigation.txt",)),
}
REQUEST_LAYERS = {
    "http1_requests": "http/1.1",
    "http2_requests": "h2",
    "http3_requests": "h3",
}
LAYERS = (*FIXTURE_LAYERS, *REQUEST_LAYERS)


@dataclass(frozen=True)
class Variation:
    """What a browser's ClientHello changes on every connection."""

    # The extension order, except for `fixed_tail`.
    extension_order: bool = False
    # Extensions that stay last, in this order, when they are present.
    fixed_tail: tuple[int, ...] = ()
    # The order of the QUIC transport parameters and the trust anchor list.
    body_order: bool = False
    # The AEADs that an outer ECH cipher suite is drawn from. The snapshot
    # server publishes no ECH config, so every outer ECH extension is GREASE.
    ech_aeads: tuple[int, ...] = ()


CHROMIUM_VARIATION = Variation(extension_order=True, body_order=True)
# Firefox draws its ECH GREASE AEAD from AES-128-GCM and ChaCha20-Poly1305.
FIREFOX_TCP_VARIATION = Variation(ech_aeads=(0x0001, 0x0003))
# Over QUIC it also shuffles its extensions, but every retained Firefox 157
# QUIC ClientHello ends with these, and a resumed one with `pre_shared_key`.
FIREFOX_QUIC_VARIATION = Variation(
    extension_order=True,
    fixed_tail=(QUIC_TRANSPORT_PARAMETERS, ECH, PRE_SHARED_KEY),
    ech_aeads=FIREFOX_TCP_VARIATION.ech_aeads,
)


def fields(text: str, prefix: str = "") -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        key, separator, value = line.rstrip("\r").partition("=")
        if separator and key.startswith(prefix):
            values[key[len(prefix) :]] = value
    return values


def code(value: int) -> str:
    return "GREASE" if is_tls_grease(value) else f"0x{value:04x}"


def transport_parameters(body: bytes, permuted: bool) -> str:
    items = []
    for parameter in parse_parameters(body):
        value = parameter.value
        if is_quic_grease(parameter.identifier):
            items.append("GREASE")
            continue
        if parameter.identifier == INITIAL_SOURCE_CONNECTION_ID:
            value = f"<{len(value)} bytes>".encode()
        elif parameter.identifier == VERSION_INFORMATION:
            if len(value) % 4:
                raise ValueError("version_information is not a sequence of u32 values")
            # The chosen version, then the available ones; Chromium puts its
            # reserved version at a random position among them.
            versions = [
                RESERVED_VERSION_SENTINEL
                if is_reserved_version(value[i : i + 4])
                else value[i : i + 4]
                for i in range(0, len(value), 4)
            ]
            value = b"".join(versions[:1] + sorted(versions[1:]))
        items.append(f"{parameter.identifier}:{value.hex()}")
    return ",".join(sorted(items) if permuted else items)


def extension_vector(kind: int, body: bytes, width: int) -> bytes:
    """Read one extension's exact length-prefixed vector."""
    if len(body) < width or int.from_bytes(body[:width], "big") != len(body) - width:
        raise ValueError(f"extension 0x{kind:04x} has an invalid vector length")
    return body[width:]


def extension_body(kind: int, body: bytes, variation: Variation) -> str:
    """One extension body with its per-connection randomness replaced."""
    if kind in U16_LISTS:
        values_body = extension_vector(kind, body, U16_LISTS[kind])
        if not values_body or len(values_body) % 2:
            raise ValueError(f"extension 0x{kind:04x} needs a nonempty u16 vector")
        values = [
            int.from_bytes(values_body[i : i + 2], "big")
            for i in range(0, len(values_body), 2)
        ]
        return ",".join(code(value) for value in values)
    if kind == KEY_SHARE:
        entries = extension_vector(kind, body, 2)
        shares, offset = [], 0
        while offset < len(entries):
            if offset + 4 > len(entries):
                raise ValueError("key_share has a truncated entry")
            length = int.from_bytes(entries[offset + 2 : offset + 4], "big")
            if not length or offset + 4 + length > len(entries):
                raise ValueError("key_share has an invalid key exchange length")
            shares.append(
                f"{code(int.from_bytes(entries[offset : offset + 2], 'big'))}/{length}"
            )
            offset += 4 + length
        return ",".join(shares)
    if kind == ECH:
        if not body:
            raise ValueError("encrypted_client_hello has no type")
        if body[0] != 0:
            return body.hex()
        if len(body) < 10:
            raise ValueError("encrypted_client_hello has a truncated outer body")
        enc_length = int.from_bytes(body[6:8], "big")
        payload_offset = 8 + enc_length
        if payload_offset + 2 > len(body):
            raise ValueError(
                "encrypted_client_hello has a truncated enc or payload length"
            )
        payload_length = int.from_bytes(
            body[payload_offset : payload_offset + 2], "big"
        )
        if payload_offset + 2 + payload_length != len(body):
            raise ValueError("encrypted_client_hello has an invalid payload length")
        # Outer ECH: type, cipher suite, and enc length. The config ID, enc,
        # and payload are random, and Chromium's GREASE payload length varies
        # per connection (144 to 240 bytes in the Windows captures).
        suite = body[1:5].hex()
        if int.from_bytes(body[3:5], "big") in variation.ech_aeads:
            suite = f"{body[1:3].hex()}<aead>"
        return f"outer,suite:{suite},enc:{enc_length}"
    if kind == PADDING:
        return f"<{len(body)} bytes>"
    if kind == QUIC_TRANSPORT_PARAMETERS:
        return transport_parameters(body, variation.body_order)
    if kind == TRUST_ANCHORS:
        entries = extension_vector(kind, body, 2)
        items, offset = [], 0
        while offset < len(entries):
            length = entries[offset]
            if not length or offset + 1 + length > len(entries):
                raise ValueError("trust_anchors has an invalid ID length")
            items.append(entries[offset : offset + 1 + length].hex())
            offset += 1 + length
        if variation.body_order:
            return ",".join(sorted(items))
    return body.hex()


def split_tail(types: list[str], tail: set[str]) -> tuple[list[str], list[str]]:
    """`types` split before its longest suffix made of `tail` extensions."""
    start = len(types)
    while start > 0 and types[start - 1] in tail:
        start -= 1
    return types[:start], types[start:]


def same_order(new: list[str], old: list[str], variation: Variation) -> bool:
    """Whether two extension type lists match under the browser's shuffle."""
    if new == old:
        return True
    if not variation.extension_order:
        return False
    tail = {code(kind) for kind in variation.fixed_tail}
    new_head, new_tail = split_tail(new, tail)
    old_head, old_tail = split_tail(old, tail)
    return new_tail == old_tail and sorted(new_head) == sorted(old_head)


def compare_hello(
    label: str, new: bytes, old: bytes, variation: Variation
) -> list[str]:
    """Differences between two ClientHello handshake messages."""
    differences = []
    new_shape, old_shape = parse_client_hello(new), parse_client_hello(old)
    if new[4:6] != old[4:6]:
        differences.append(
            f"{label}.legacy_version: retained {old[4:6].hex()}, snapshot {new[4:6].hex()}"
        )
    new_suites = [code(v) for v in new_shape.cipher_suites]
    old_suites = [code(v) for v in old_shape.cipher_suites]
    if new_suites != old_suites:
        differences.append(
            f"{label}.cipher_suites: retained {old_suites}, snapshot {new_suites}"
        )
    new_types = [code(v) for v in new_shape.extension_types]
    old_types = [code(v) for v in old_shape.extension_types]
    if not same_order(new_types, old_types, variation):
        differences.append(
            f"{label}.extension_types: retained {old_types}, snapshot {new_types}"
        )
    bodies = []
    for shape in (new_shape, old_shape):
        normalized = {}
        for kind, body in shape.extensions:
            if kind in normalized:
                raise ValueError(f"duplicate ClientHello extension 0x{kind:04x}")
            normalized[kind] = (
                None
                if is_tls_grease(kind) or kind == PRE_SHARED_KEY
                else extension_body(kind, body, variation)
            )
        bodies.append(normalized)
    new_bodies, old_bodies = bodies
    for kind, new_body in new_bodies.items():
        if new_body is None or kind not in old_bodies:
            continue
        old_body = old_bodies[kind]
        if new_body != old_body:
            differences.append(
                f"{label}.extension 0x{kind:04x}: retained {old_body}, snapshot {new_body}"
            )
    return differences


def settings(payload_hex: str) -> list[str]:
    """SETTINGS in wire order; a GREASE setting's id, value, and widths vary."""
    return [
        "GREASE"
        if is_h3_grease(identifier)
        else f"{identifier}:{value}/{id_width},{value_width}"
        for identifier, id_width, value, value_width in parse_settings(
            bytes.fromhex(payload_hex)
        )
    ]


def declared_count(values: dict[str, str], key: str, maximum: int) -> int:
    """Check a recorded count before it controls iteration or allocation."""
    value = values[key]
    if not value.isascii() or not value.isdecimal() or len(value) > len(str(maximum)):
        raise ValueError(f"{key} must be an integer in 0..{maximum}")
    count = int(value)
    if count > maximum:
        raise ValueError(f"{key} exceeds the comparison limit of {maximum}")
    return count


def tls_message(values: dict[str, str]) -> bytes:
    count = declared_count(values, "record_count", MAX_TLS_RECORDS)
    return hello_message(
        [bytes.fromhex(values[f"record_{i}_hex"]) for i in range(count)]
    )


def navigation(values: dict[str, str], key: str, header: str) -> tuple[str, str, str]:
    """Field order, HEADERS flags, and priority of one recorded HEADERS block."""
    flags = header.split("flags:", 1)[1].split(",", 1)[0]
    return values[f"{key}_field_order"], flags, header.split("priority:", 1)[1]


def newest(
    root: Path, area: str, browser: str, names: tuple[str, ...], system: str
) -> Path | None:
    """The newest retained `name` for `browser` recorded on `system`."""
    candidates = []
    for index, name in enumerate(names):
        for path in (root / area / browser).glob(f"*/*/{name}"):
            if (
                fields(path.read_text(encoding="utf-8")).get("operating_system")
                == system
            ):
                version = tuple(
                    int(p) if p.isdigit() else -1
                    for p in path.parent.parent.name.split(".")
                )
                candidates.append((version, -index, path))
    return max(candidates)[2] if candidates else None


def variation_for(browser: str, *, quic: bool) -> Variation:
    if browser in (*CHROMIUM_BROWSERS, "opera-android"):
        return CHROMIUM_VARIATION
    if browser in FIREFOX_BROWSERS:
        return FIREFOX_QUIC_VARIATION if quic else FIREFOX_TCP_VARIATION
    return Variation()


def section(values: dict[str, str], prefix: str) -> dict[str, str]:
    return {
        key[len(prefix) :]: value
        for key, value in values.items()
        if key.startswith(prefix)
    }


def first_h2_navigation(values: dict[str, str]) -> str | None:
    return next(
        (
            key
            for key, value in values.items()
            if key.startswith("request_")
            and key.count("_") == 1
            and value.startswith("protocol:h2,")
            and ",kind:start," in value
        ),
        None,
    )


def ordered_requests(values: dict[str, str], protocol: str) -> dict[str, list[str]]:
    requests: dict[str, list[str]] = {}
    for index in range(declared_count(values, "request_count", MAX_REQUESTS)):
        key = f"request_{index}"
        metadata = dict(item.split(":", 1) for item in values[key].split(","))
        if metadata["protocol"] != protocol:
            continue
        orders = requests.setdefault(metadata["kind"], [])
        order = values[f"{key}_field_order"]
        if not order:
            raise ValueError(f"{key}_field_order is empty")
        if order not in orders:
            orders.append(order)
    return requests


def read_layer(values: dict[str, str], layer: str, *, fixture: bool = False):
    """Read one comparable layer. Return None when a snapshot lacks the layer."""
    if layer == "tls":
        data = values if fixture else section(values, "tls.")
        return tls_message(data) if fixture or "format" in data else None
    if layer == "quic_client_hello":
        data = values if fixture else section(values, "quic_client_hello.")
        return (
            bytes.fromhex(data["handshake_hex"])
            if fixture or "handshake_hex" in data
            else None
        )
    if layer == "h2":
        data = values if fixture else section(values, "h2.")
        if not fixture and "frame_count" not in data:
            return None
        count = declared_count(data, "frame_count", MAX_HTTP2_FRAMES)
        result = {
            key: data.get(key)
            for key in ("frame_count", "initial_settings", "connection_window_update")
        }
        for index in range(count):
            key = f"frame_{index}_hex"
            frame = data[key]
            bytes.fromhex(frame)
            result[key] = frame
        return result
    if layer == "h2_navigation":
        if fixture:
            connection = min(
                int(key.split("_")[3])
                for key in values
                if key.startswith("run_0_connection_") and key.endswith("_headers_0")
            )
            key = f"run_0_connection_{connection}_headers_0"
            return navigation(values, key, values[key])
        key = first_h2_navigation(values)
        return (
            navigation(values, key, values[f"{key}_headers"])
            if key is not None
            else None
        )
    if layer == "h3":
        key = "settings_payload_normalized_hex"
        if not fixture:
            key = f"h3.{key}"
        return settings(values[key]) if fixture or key in values else None
    if layer == "hints":
        if not fixture and "hint_count" not in values:
            return None
        return [
            values[f"hint_{i}"]
            for i in range(declared_count(values, "hint_count", MAX_HINTS))
        ]
    if layer in REQUEST_LAYERS:
        if "request_count" not in values:
            return None
        return ordered_requests(values, REQUEST_LAYERS[layer]) or None
    raise ValueError(f"unknown comparison layer {layer}")


def layer_differences(layer: str, new, old, browser: str) -> list[str]:
    """Compare two observations of one layer with browser-specific normalization."""
    if layer in ("tls", "quic_client_hello"):
        quic = layer == "quic_client_hello"
        return compare_hello(
            "quic_tls" if quic else "tls", new, old, variation_for(browser, quic=quic)
        )
    if layer == "h2":
        return [
            f"h2.{name}: retained {old.get(name)}, snapshot {new.get(name)}"
            for name in dict.fromkeys((*new, *old))
            if new.get(name) != old.get(name)
        ]
    if layer == "h2_navigation":
        return [
            f"h2_navigation.{part}: retained {old_value}, snapshot {new_value}"
            for part, new_value, old_value in zip(
                ("field_order", "flags", "priority"), new, old, strict=True
            )
            if new_value != old_value
        ]
    if layer in REQUEST_LAYERS:
        return [
            f"{kind}: retained {old.get(kind)}, snapshot {new.get(kind)}"
            for kind in sorted(new.keys() | old.keys())
            if new.get(kind) != old.get(kind)
        ]
    name = {"h3": "h3.settings", "hints": "client_hints"}[layer]
    return [f"{name}: retained {old}, snapshot {new}"] if new != old else []


def compare(text: str, root: Path, browser: str) -> list[str]:
    """Compare supported layers, reporting malformed input as a difference."""
    try:
        return _compare(text, root, browser)
    except (ValueError, KeyError, IndexError) as error:
        return [f"differs input: {type(error).__name__}: {error}"]


def _compare(text: str, root: Path, browser: str) -> list[str]:
    snapshot = fields(text)
    system = snapshot.get("operating_system", "")
    report: list[str] = []
    for layer, (area, names) in FIXTURE_LAYERS.items():
        path = newest(root, area, browser, names, system)
        if path is None:
            report.append(
                f"differs {layer}: no retained {area}/{browser}/*/*/{names[0]} for {system!r}"
            )
            continue
        new = read_layer(snapshot, layer)
        if new is None:
            error = snapshot.get(f"{layer}_error", "not recorded")
            report.append(f"differs {layer}: missing from the snapshot ({error})")
            continue
        report.append(f"compared {path.relative_to(root).as_posix()}")
        old = read_layer(fields(path.read_text(encoding="utf-8")), layer, fixture=True)
        report.extend(
            f"differs {line}" for line in layer_differences(layer, new, old, browser)
        )
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--browser", required=True, help="fixture directory name")
    parser.add_argument("--fixtures", type=Path, default=Path("fixtures"))
    args = parser.parse_args(argv)
    report = compare(
        args.snapshot.read_text(encoding="utf-8"), args.fixtures, args.browser
    )
    print("\n".join(report))
    return 1 if any(line.startswith("differs ") for line in report) else 0


if __name__ == "__main__":
    sys.exit(main())
