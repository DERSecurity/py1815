"""Fuzz the data link layer: frame parsing and the stream reader.

The input is octets as they arrive on a connection. ``link.parse`` reads them as
one frame and may refuse them only with ``LinkFrameError``. ``FrameReader``
reads them as a stream and refuses nothing: it drops what does not verify and
resynchronizes.

Two properties are checked beyond "no other exception":

- A frame that parses is rebuilt octet for octet by ``link.build``. Every octet
  of a frame is covered by a CRC, so a parsed frame has exactly one encoding.
- The reader returns the same frames whether the octets arrive in one read or
  in two. TCP may split a stream anywhere.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports(include=["py1815"]):
    from py1815 import link


def fuzz_one_input(data: bytes) -> None:
    """Parse ``data`` as one frame and as a stream, and check both agree with the builder."""
    try:
        frame = link.parse(data)
    except link.LinkFrameError:
        pass
    else:
        rebuilt = link.build(frame.control, frame.destination, frame.source, frame.payload)
        if rebuilt != data:
            raise AssertionError(f"parsed {data.hex()} and rebuilt {rebuilt.hex()}")

    whole = link.FrameReader().feed(data)

    # The first octet picks where the second read begins.
    split = data[0] % (len(data) + 1) if data else 0
    reader = link.FrameReader()
    pieces = reader.feed(data[:split]) + reader.feed(data[split:])
    if pieces != whole:
        raise AssertionError(f"split at {split}, {data.hex()} gave {pieces} and not {whole}")


def main() -> None:
    """Run the fuzzer with the command-line options libFuzzer takes."""
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
