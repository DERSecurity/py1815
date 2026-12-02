"""Fuzz application-layer parsing: requests, object headers, objects and responses.

The input is one application fragment. It is read with every parser that takes
a fragment or the object data after its header:

- As a request, the way an outstation reads one, with ``parse_request``. A
  request that parses is walked further: its body as a list of object headers,
  as index-prefixed control objects, as a write carrying data after each header,
  and as a write of device attributes. These refuse a malformed fragment with
  ``RequestError``, and the attribute walk also with ``UnknownVariation`` and
  ``BadParameter``, as their docstrings state.
- As a response, the way a master reads one, with ``parse_response``, which
  refuses with ``ResponseError``. The object data of every fragment is then
  decoded with ``decode_objects``, which refuses nothing: it stops at the first
  object it cannot read and says why.

A control object that ``control.object_size`` gave a width for must decode.
``control.decode_control`` raises ``ControlError`` only when the two disagree,
so that exception is not caught here.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import contextlib
import sys

import atheris

with atheris.instrument_imports(include=["py1815"]):
    from py1815 import application, attributes, control, decode
    from py1815.application import RequestError


def _data_size(group: int, variation: int) -> int | None:
    """Return an object width for any group and variation, or None for some.

    Stands in for the widths a caller of ``parse_data_blocks`` supplies: one to
    eight octets, or None for a group and variation the caller does not know.
    Every real width is at least one octet.
    """
    size = (group * 7 + variation) % 9
    return size or None


def _walk_request(request: application.Request) -> None:
    with contextlib.suppress(RequestError):
        application.parse_header_list(request.body)

    try:
        blocks = application.parse_object_blocks(request, control.object_size)
    except RequestError:
        pass
    else:
        for block in blocks:
            for _index, octets in block.items:
                control.decode_control(block.header.group, block.header.variation, octets)

    with contextlib.suppress(RequestError):
        application.parse_data_blocks(request, _data_size)

    if request.headers:
        refusals = (RequestError, attributes.UnknownVariation, attributes.BadParameter)
        with contextlib.suppress(*refusals):
            attributes.parse_writes(request.headers[0], request.body)


def fuzz_one_input(data: bytes) -> None:
    """Read ``data`` as a request fragment and as a response fragment."""
    try:
        request = application.parse_request(data)
    except RequestError:
        pass
    else:
        _walk_request(request)

    try:
        response = application.parse_response(data)
    except application.ResponseError:
        pass
    else:
        decode.decode_objects(response.body)

    decode.decode_objects(data)


def main() -> None:
    """Run the fuzzer with the command-line options libFuzzer takes."""
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
