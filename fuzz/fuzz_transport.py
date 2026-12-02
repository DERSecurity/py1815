"""Fuzz transport segment reassembly.

The input is a series of segments, each a length-prefixed record (see
``inputs.records``), handed to one ``Reassembler`` in order. A segment that
breaks a rule of the transport function may be refused only with
``TransportError``.

A fragment the reassembler returns must hold at least one octet and must not
exceed the reassembler's ceiling. The ceiling is small here so that the fuzzer
reaches it often.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import sys

import atheris
from inputs import records

with atheris.instrument_imports(include=["py1815"]):
    from py1815 import transport

#: Reassembly ceiling for the fuzzed reassembler, in octets. Four segments of
#: the largest payload reach it.
MAX_FRAGMENT = 4 * transport.MAX_PAYLOAD - 1


def fuzz_one_input(data: bytes) -> None:
    """Hand each record of ``data`` to one reassembler and check what it returns."""
    reassembler = transport.Reassembler(max_fragment=MAX_FRAGMENT)
    for tpdu in records(data):
        try:
            fragment = reassembler.add(tpdu)
        except transport.TransportError:
            if reassembler.in_progress:
                raise AssertionError("a refused segment left a series in progress") from None
            continue
        if fragment is not None and not 0 < len(fragment) <= MAX_FRAGMENT:
            raise AssertionError(f"returned a fragment of {len(fragment)} octets")


def main() -> None:
    """Run the fuzzer with the command-line options libFuzzer takes."""
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
