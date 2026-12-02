"""Fuzz an outstation session end to end, from received octets to the octets it sends.

``Session.receive`` is what an outstation calls with the octets a connection
delivered. Everything from the network is untrusted, and a malformed frame,
segment, fragment or object is refused the way the standard says, never by an
exception. So no exception is caught here: any exception is a finding.

Each input builds a fresh Subset Level 4 outstation, with inputs, counters
that freeze, double-bit inputs, outputs, device attributes, a cold restart
handler and unsolicited responses enabled, so that every function the session
answers has something behind it. The clock is fake and moves one second for
each record, so select, confirmation and unsolicited timers expire. Records past
``MAX_RECORDS`` are ignored, which bounds the time one input takes.

The first octet of the input picks the mode:

- Bit 0 clear: the rest is raw octets, received in one read. This reaches the
  link layer's checks and its resynchronization.
- Bit 0 set: the rest is records (see ``inputs.records``), each one transport
  segment. Each segment is sent in a valid link frame from the master to the
  outstation, so the fuzzer reaches the transport and application layers
  without having to find a CRC. Bit 1 set first resets the link and sends each
  frame as confirmed user data, with the frame count bit alternating.

Everything the session sends must be well-formed: whole link frames, carrying
transport series that reassemble, holding fragments that parse as responses.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import itertools
import logging
import sys

import atheris
from inputs import records

with atheris.instrument_imports(include=["py1815"]):
    from py1815 import application, link, transport
    from py1815.attributes import DeviceInformation
    from py1815.profile.binding import Binding, Reading
    from py1815.profile.model import Kind, Point, PointMap
    from py1815.profile.outstation import DerOutstation
    from py1815.session import Session

OUTSTATION = 1024
MASTER = 1
MAX_RESPONSE = 2048
MAX_RECORDS = 32
#: 2026-01-01T00:00:00Z, in milliseconds since the Unix epoch.
EPOCH_MS = 1_767_225_600_000


class _Device:
    """The fake clock and the input values behind the outstation."""

    def __init__(self) -> None:
        self.seconds = 0.0
        self.step = 0

    def clock(self) -> float:
        """Return the monotonic time in seconds."""
        return self.seconds

    def clock_ms(self) -> int:
        """Return the wall-clock time in milliseconds since the Unix epoch."""
        return EPOCH_MS + int(self.seconds * 1000)

    def advance(self) -> None:
        """Move the clock one second on, and every input to its next value."""
        self.seconds += 1.0
        self.step += 1

    def binary(self, index: int) -> Reading:
        """Return the reading of binary input ``index``."""
        return Reading(bool((self.step + index) % 2))

    def double_bit(self, index: int) -> Reading:
        """Return the reading of double-bit input ``index``."""
        return Reading((self.step + index) % 4)

    def analog(self, index: int) -> Reading:
        """Return the reading of analog input ``index``."""
        return Reading(float((self.step * 37 + index) % 1000))

    def counter(self, index: int) -> Reading:
        """Return the reading of counter ``index``."""
        return Reading(self.step * 3 + index)


def _point_map() -> PointMap:
    points = [
        *(Point(Kind.BI, index, f"BI{index}", event_class=1) for index in range(3)),
        *(Point(Kind.DBI, index, f"DBI{index}", event_class=1) for index in range(2)),
        *(Point(Kind.AI, index, f"AI{index}", event_class=2) for index in range(3)),
        *(
            Point(Kind.CTR, index, f"CTR{index}", event_class=3, frozen=True, frozen_event_class=3)
            for index in range(2)
        ),
        *(Point(Kind.BO, index, f"BO{index}") for index in range(2)),
        *(Point(Kind.AO, index, f"AO{index}") for index in range(2)),
    ]
    return PointMap({point.address: point for point in points})


def _outstation(device: _Device) -> tuple[DerOutstation, Session]:
    binding = Binding()
    for index in range(3):
        binding.read(Kind.BI, index, lambda index=index: device.binary(index))
        binding.read(Kind.AI, index, lambda index=index: device.analog(index), deadband=1.0)
    for index in range(2):
        binding.read(Kind.DBI, index, lambda index=index: device.double_bit(index))
        binding.read(Kind.CTR, index, lambda index=index: device.counter(index))
        binding.output(Kind.BO, index, initial=False)
        binding.output(Kind.AO, index, initial=0.0)
    outstation = DerOutstation(
        _point_map(),
        binding,
        strict=False,
        level=4,
        clock_ms=device.clock_ms,
        # A stated version, so building an outstation does not read package metadata.
        information=DeviceInformation(software_version="fuzz"),
    )
    session = outstation.session(
        outstation_address=OUTSTATION,
        master_address=MASTER,
        max_response=MAX_RESPONSE,
        clock=device.clock,
        restart_handler=lambda: 1000,
        broadcast_controls=True,
        unsolicited=True,
    )
    outstation.poll()
    return outstation, session


def _check_sent(octets: bytes, reassembler: transport.Reassembler) -> None:
    """Fail unless ``octets`` are whole frames whose responses reassemble and parse."""
    frames = link.FrameReader().feed(octets)
    framed = sum(link.frame_size(len(frame.payload)) for frame in frames)
    if framed != len(octets):
        raise AssertionError(f"sent {len(octets)} octets, of which {framed} are frames")
    for frame in frames:
        if frame.from_master or (frame.destination, frame.source) != (MASTER, OUTSTATION):
            raise AssertionError(f"sent a frame with the wrong direction or addresses: {frame}")
        if not frame.payload:
            continue
        fragment = reassembler.add(frame.payload)
        if fragment is not None:
            if len(fragment) > MAX_RESPONSE:
                raise AssertionError(f"sent a {len(fragment)}-octet fragment")
            application.parse_response(fragment)


def _frames(segments: list[bytes], *, confirmed: bool) -> list[bytes]:
    """Return each segment in a link frame from the master to the outstation."""
    frames = []
    if confirmed:
        control = link.control_byte(
            from_master=True, primary=True, function=link.PrimaryFunction.RESET_LINK_STATES
        )
        frames.append(link.build(control, OUTSTATION, MASTER))
    for count, segment in enumerate(segments):
        function = (
            link.PrimaryFunction.CONFIRMED_USER_DATA
            if confirmed
            else link.PrimaryFunction.UNCONFIRMED_USER_DATA
        )
        # After a link reset the first counted frame carries FCB set.
        control = link.control_byte(
            from_master=True,
            primary=True,
            function=function,
            fcb=confirmed and count % 2 == 0,
            fcv=confirmed,
        )
        frames.append(link.build(control, OUTSTATION, MASTER, segment[: transport.MAX_SEGMENT]))
    return frames


def fuzz_one_input(data: bytes) -> None:
    """Send ``data`` to a fresh outstation session and check everything it sends back."""
    if not data:
        return
    device = _Device()
    outstation, session = _outstation(device)
    reassembler = transport.Reassembler(max_fragment=MAX_RESPONSE)

    mode, rest = data[0], data[1:]
    framed = bool(mode & 1)
    segments = list(itertools.islice(records(rest), MAX_RECORDS))
    received = _frames(segments, confirmed=bool(mode & 2)) if framed else [rest]

    for octets in received:
        _check_sent(session.receive(octets), reassembler)
        device.advance()
        outstation.poll()
        _check_sent(session.initiate(), reassembler)


def main() -> None:
    """Run the fuzzer with the command-line options libFuzzer takes."""
    # The session logs each request it refuses. Writing those lines would take
    # most of the time of each run.
    logging.disable(logging.CRITICAL)
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
