"""QUIC first-flight and control-stream checks of a candidate's snapshot."""


def connections(values):
    """The indices of a snapshot's QUIC connections."""
    return range(int(values.get("quic_connection_count", "0")))


def first_datagrams(values, browser):
    """Size and connection ID lengths of each connection's first datagram."""
    shapes = set()
    for index in connections(values):
        line = values.get(f"quic_connection_{index}_initial_datagram_0")
        if line is None:
            continue
        record = dict(item.split(":", 1) for item in line.split(","))
        destination = record["destination_cid_length"]
        if browser == "firefox":
            # neqo draws a Destination Connection ID of 8 to 20 bytes.
            destination = "8..20" if 8 <= int(destination) <= 20 else destination
        shapes.add((record["size"], destination, record["source_cid_length"]))
    return shapes


def initial_layouts(values):
    """Whether each connection's first flight sends the ClientHello in order.

    `sequential` means CRYPTO frames in stream order with no PING. Anything
    else is `split`, as QUICHE's chaos protection makes it.
    """
    layouts = set()
    for index in connections(values):
        frames = []
        number = 0
        while line := values.get(f"quic_connection_{index}_initial_frames_{number}"):
            frames.extend(line.split(","))
            number += 1
        if not frames:
            continue
        offset = 0
        layout = "split" if "ping" in frames else "sequential"
        for frame in frames:
            if not frame.startswith("crypto:"):
                continue
            start, length = map(int, frame.split(":")[1:])
            # A retransmitted flight starts again at zero.
            if start not in (offset, 0):
                layout = "split"
            offset = start + length
        layouts.add(layout)
    return layouts


def control_openings(values):
    """The first three frames of each control stream, without random content."""
    openings = set()
    for index in connections(values):
        opening = []
        for number in range(3):
            line = values.get(f"quic_connection_{index}_control_frame_{number}")
            if line is None:
                break
            record = dict(item.split(":", 1) for item in line.split(","))
            kind = int(record["type"], 16)
            if kind >= 0x21 and (kind - 0x21) % 0x1F == 0:
                opening.append("reserved")
            elif kind == 0x4:
                # The `h3` layer compares the settings themselves.
                opening.append("settings")
            else:
                opening.append(f"{record['type']}:{record['payload_hex']}")
        if opening:
            openings.add(tuple(opening))
    return openings


def wire_checks(candidate, samples, browser):
    """Compare the QUIC first flight and the control stream.

    Returns the differences that fail verification, the known gaps that do
    not, and the checks no retained sample records.
    """
    differences, gaps, unchecked = {}, {}, []
    # Chrome's captures support the CRYPTO layout of the Chromium recipes,
    # which scramble their Initials. Firefox's has no recipe.
    layout_report = gaps if browser == "firefox" else differences
    for name, observe, report in (
        ("quic_first_datagram", lambda v: first_datagrams(v, browser), differences),
        ("quic_initial_layout", initial_layouts, layout_report),
        ("h3_control_frames", control_openings, differences),
    ):
        expected = set().union(*(observe(sample.values) for sample in samples))
        if not expected:
            unchecked.append(name)
            continue
        actual = observe(candidate)
        report[name] = (
            []
            if actual and actual <= expected
            else [{"expected": sorted(expected), "actual": sorted(actual)}]
        )
    return differences, gaps, unchecked
