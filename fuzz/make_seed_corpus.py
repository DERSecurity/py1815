"""Write a seed corpus for each fuzz target, as the zip files ClusterFuzzLite looks for.

The seeds are the application fragments of the traffic test vectors
(``tests/traffic_vectors.json``), requests and responses, put in the form each
target reads: link frames, transport segments as records, fragments, and
session inputs. Each corpus is written to ``<directory>/<target>_seed_corpus.zip``.

Usage: ``python fuzz/make_seed_corpus.py <directory>``

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

from inputs import encode_records

from py1815 import link, transport  # pylint: disable=wrong-import-order

VECTORS = Path(__file__).resolve().parent.parent / "tests" / "traffic_vectors.json"
OUTSTATION = 1024
MASTER = 1


def _fragments() -> tuple[list[bytes], list[bytes]]:
    """Return the request fragments and the response fragments of the traffic vectors."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    requests: list[bytes] = []
    responses: list[bytes] = []
    for vector in vectors.values():
        apdu = bytes.fromhex(vector["apdu"])
        if vector["body"]["direction"] == "request":
            requests.append(apdu)
        else:
            responses.append(apdu)
    return requests, responses


def _framed(segment: bytes, *, from_master: bool) -> bytes:
    control = link.control_byte(
        from_master=from_master, primary=True, function=link.PrimaryFunction.UNCONFIRMED_USER_DATA
    )
    if from_master:
        return link.build(control, OUTSTATION, MASTER, segment)
    return link.build(control, MASTER, OUTSTATION, segment)


def _seeds() -> dict[str, list[bytes]]:
    requests, responses = _fragments()
    fragments = requests + responses
    request_segments = [transport.segment(fragment) for fragment in requests]
    # Every request in one input, as a master sends them in turn: one series each,
    # with the transport sequence carried on from the series before.
    conversation: list[bytes] = []
    for fragment in requests:
        conversation += transport.segment(fragment, first_sequence=len(conversation))

    return {
        "fuzz_link": [
            _framed(segment, from_master=True)
            for segments in request_segments
            for segment in segments
        ]
        + [
            _framed(segment, from_master=False)
            for fragment in responses
            for segment in transport.segment(fragment)
        ],
        "fuzz_transport": [encode_records(transport.segment(fragment)) for fragment in fragments],
        "fuzz_application": fragments,
        "fuzz_session": [
            *(b"\x01" + encode_records(segments) for segments in request_segments),
            *(b"\x03" + encode_records(segments) for segments in request_segments),
            b"\x01" + encode_records(conversation),
            b"\x03" + encode_records(conversation),
            b"\x00" + b"".join(_framed(segment, from_master=True) for segment in conversation),
        ],
    }


def main() -> None:
    """Write the seed corpora to the directory named on the command line."""
    if len(sys.argv) != 2:
        sys.exit("usage: make_seed_corpus.py <directory>")
    directory = Path(sys.argv[1])
    directory.mkdir(parents=True, exist_ok=True)
    for target, seeds in _seeds().items():
        with zipfile.ZipFile(directory / f"{target}_seed_corpus.zip", "w") as archive:
            for number, seed in enumerate(seeds):
                archive.writestr(f"seed-{number:03d}", seed)
        print(f"{target}: {len(seeds)} seeds")


if __name__ == "__main__":
    main()
