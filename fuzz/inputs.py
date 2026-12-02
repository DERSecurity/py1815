"""Shared input helpers for the fuzz targets.

A target that needs several pieces of data from one fuzz input reads them as
records: a length octet, then that many octets. An input that ends inside a
record gives a shorter last record. This keeps every input valid, so the fuzzer
spends its time inside the library rather than on inputs the harness discards.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

from collections.abc import Iterator


def records(data: bytes) -> Iterator[bytes]:
    """Yield each length-prefixed record in ``data``, in order."""
    offset = 0
    while offset < len(data):
        length = data[offset]
        offset += 1
        yield data[offset : offset + length]
        offset += length


def encode_records(items: list[bytes]) -> bytes:
    """Return ``items`` as length-prefixed records, the inverse of :func:`records`."""
    out = bytearray()
    for item in items:
        if len(item) > 0xFF:
            raise ValueError(f"a record holds at most 255 octets, and this one has {len(item)}")
        out.append(len(item))
        out += item
    return bytes(out)
