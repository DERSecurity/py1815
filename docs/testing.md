# Testing

Three rules, all learned the hard way.

## Wire behavior is pinned to literal octets

A test that builds a frame with this library and parses it back agrees with
itself even when both halves are wrong. Swapped addresses, inverted endianness,
wrong length semantics, a misplaced block checksum: a round trip is happy with
all of them.

So the framing suite carries a published frame this implementation reproduces
octet for octet, a hand-derived populated frame, and the CRC catalog check
value, which is the one assertion an implementation that is self-consistently
wrong cannot satisfy.

The transport and application layers assign FIR and FIN to opposite bits, which
is exactly the kind of detail a self-agreeing test will never catch, so both are
pinned to literal octets.

## Interoperability is tested against other implementations

A peer written from the same reading of the specification shares its
misreadings. So continuous integration reads this outstation with
implementations that have no relationship to it, chosen so that no two of them
are the same codebase wearing different clothes.

| Peer | What it answers |
|---|---|
| [opendnp3](https://github.com/dnp3/opendnp3), a C++ master, through its [Python bindings](https://pypi.org/project/dnp3-python/) | are the values right |
| [`dnp3`](https://github.com/stepfunc/dnp3) by Step Function I/O, a Rust master by different authors | are the values *and the quality octet* right, and does a refused control arrive as a refusal |
| Wireshark's dissector | is what went on the wire well-formed DNP3, and does every checksum verify |
| Suricata's parser | the same question, from a second independent parser |

The masters answer "does it say the right thing". The dissectors answer "is what
it emitted really DNP3". Those are different questions and neither subsumes the
other.

### The master is tested the same way

The master is also tested against outstations this project did not write. Its
tests against this library's own outstation cannot show that it reads the
standard correctly, because the two share their protocol code and would agree
with each other through any mistake they share.

| Outstation | Built on |
|---|---|
| `interop/opendnp3_outstation.py` | [opendnp3](https://github.com/dnp3/opendnp3), C++, through its [Python bindings](https://pypi.org/project/dnp3-python/) |
| `interop/rust-outstation` | [`dnp3`](https://github.com/stepfunc/dnp3) by Step Function I/O, Rust |

Both serve the same fixed points and print every control and time write they
receive. `interop/master_check.py` connects this library's master to each one
and checks two things:

- What the master decodes matches the points served: values, quality flags,
  a response that spans several fragments, events, and unsolicited responses.
- What the outstation printed matches what the master sent: each control with
  its index, operation and value in every variation, and the time write. This
  comes from the outstation's log, so it does not depend on this library's own
  decoding.

It also runs the master's automatic tasks against both: the startup sequence,
clearing the restart indication, writing the time, enabling unsolicited
reporting, and polling when events are indicated.

Two things are checked against the Rust outstation only, because opendnp3 and
its Python bindings do not offer them.

- **Counter freezes.** Both outstations serve frozen counters, and the master
  reads them back from both. The Rust outstation carries out each freeze, with
  and without clearing and with and without a response, and prints it. The
  frozen counters and the cleared counters are read back, and the printed
  lines are checked. opendnp3 answers a freeze as a function it does not
  support and gives its application no hook for one. Against it, started with
  `--no-freeze`, the checks are that the master reports each refusal, that no
  counter changed, and that the stack's own log names each freeze sent with no
  response.
- **TLS.** The job runs the same checks a second time over TLS, against a
  second Rust outstation process. `interop/make_certificates.sh` makes an
  authority and a certificate each for the outstation and the master when the
  job runs. Nothing it writes is in the repository. The outstation accepts
  only a master whose certificate the authority signed and that carries the
  name it was told, and the master checks the outstation's certificate against
  the name it is given. The run ends by connecting with no certificate, which
  the outstation must refuse. That shows the checks before it passed because
  the master's certificate was accepted. The Python bindings to opendnp3 list
  a TLS server but cannot call it, so there is no TLS run against opendnp3.

The first run found a real fault. The master read named points with the
index-list qualifiers (0x17 and 0x28), which a Subset Level 2 outstation is not
required to accept, and opendnp3 rejected them. The master now reads named
points as start-stop ranges from an outstation set to Level 3 or 4, and reads the
whole group from one set to Level 2, which is the only form Level 2 requires (D82).

### The function code sweep

A separate driver walks the function code space over a real connection and
checks each reply against a declared expectation: the link-layer functions, the
reads, the controls this outstation refuses, every function it does not
implement, and the ones that must draw no reply at all.

It also records the exchange, so covering more function codes is the same act as
capturing more of the wire format for the dissectors to read.

That sweep is what found the outstation answering four of the five function
codes the standard says must draw no response, which is the first thing the
interoperability work turned up in the library rather than in the harness.

### Secure Authentication is tested against opendnp3's master

Secure Authentication is checked against the Secure Authentication master of
opendnp3 2.1.0-RC5, the last release that carries it, built from source in
Docker. `interop/opendnp3-sav5/check.py` runs that master and this outstation in
two labeled containers on a private network, and checks that:

- the master changes the session keys, then a direct operate and a select and
  operate are each challenged, answered and carried out;
- the master changes the session keys again when its interval ends, and a control
  after the change succeeds;
- the security statistics the master reads as group 121 equal the outstation's
  own counts;
- a master holding the wrong update key fails every key change, and its control
  is never carried out;
- a challenge reply replayed by a proxy in the middle, under a new challenge, is
  refused and counted as an authentication failure.

```bash
docker build -t py1815-sav5/opendnp3-master:2.1.0-rc5 interop/opendnp3-sav5
python interop/opendnp3-sav5/check.py
```

It is not part of continuous integration: the build takes several minutes and the
image is large. Run it after any change to `secure_auth`, `keywrap` or the way
the session hands fragments to them.

opendnp3's master never sends an Aggressive Mode request, and no other
independent master that does was available, so Aggressive Mode is checked only
by the unit suite. The master is given the outstation's address as a number,
because this release of opendnp3 connects a host name to port 20000 whatever port
it is told.

### What the peers cannot check

The Python bindings to opendnp3 store point values as bare scalars and discard
the quality octet, so the job driving that master checks values and not flags. The fixture serves one
point offline specifically to exercise quality, and that point reads back as a
number like any other there.

Closing that gap needed a peer that exposes quality rather than a change to the
harness, which is what Step Function I/O's `dnp3` is for. Quality is also pinned
at the object level by the unit suite.

### Who the peers are, and on what terms

The masters are other people's work, and this page leans on them, so they are
credited here and not only in the directory that runs them.

**[dnp3c](https://github.com/stepfunc/dnp3c)**, the conformance test harness, is also
published by [Step Function I/O](https://stepfunc.io). It is licensed under the
[GNU General Public License v3.0 only](https://github.com/stepfunc/dnp3c/blob/main/LICENSE),
which is better read than summarized. The plugin that drives it is a separate program in
`interop/dnp3c/` that links the tool's library and is used only in this repository's
tests. Nothing of the tool or the plugin is linked into, distributed with, or depended on
by this library, and neither the wheel nor the source distribution carries any of it.

**[`dnp3`](https://github.com/stepfunc/dnp3)** is published by [Step Function I/O](https://stepfunc.io).
It is used under their public [license](https://github.com/stepfunc/dnp3/blob/1.7.0/LICENSE.txt), which is not an open-source
license and is better read than summarized. Step Function I/O has said that
reading this outstation with the crate in this repository's public continuous
integration is in line with that license ([#48](https://github.com/DERSecurity/py1815/issues/48)). That is a statement
about this repository. Anyone running the job from a fork, or using the crate
for anything else, should read the license for their own use; commercial
licensing is at <https://stepfunc.io/contact>. Nothing the crate provides is linked into,
distributed with, or depended on by this library. The crate is held at 1.7.x: release
1.8.0 changed the license to forbid using the crate to test another DNP3 implementation.

**[opendnp3](https://github.com/dnp3/opendnp3)** is under the Apache License 2.0 and is driven through
the [`dnp3-python`](https://pypi.org/project/dnp3-python/) bindings. Its upstream is archived, which rules
it out as a dependency and not as a witness: a frame it parses is a frame that
was correct when it was maintained, and the wire format has not moved. This
library also took two things from it directly. The ten-second default for how
long a select stays armed is opendnp3's. So is the name `TOO_MANY_OPS` for
control status 8: other spellings circulate, and the one that interoperates is
the one opendnp3 publishes. The Secure Authentication check builds opendnp3
2.1.0-RC5 from its source, under the same license, and uses it only as a peer.

## Silence is tested as an input

An outstation that relays commands has no opinion about what a device should
do when its master stops talking: the last value written stays in force until a
master writes another. That is easy to break without noticing, since the code
that would break it is a timer nobody is watching.

`tests/test_master_silence.py` commands an output and then lets time pass with
no request, through each thing that happens while a master is away: the
session's clock moving on, the caller's own loop still polling for events and
freezing counters, a select left to expire, and the listener closing a
connection it has heard nothing on. Afterwards the binding has been called
exactly once. Any timer added to the library has to leave those passing.

## The standard is checked mechanically, not remembered

The function codes, indication bits and qualifier codes here were transcribed
from IEEE Std 1815-2012 by hand. Nothing checked that the transcription was
complete, and it was not: function code 31, `ACTIVATE_CONFIG`, was missing.

The sweep above could not have found that. Its cases are written out one per
function code, and nobody writes a case for a code they do not know exists. A
gap in a hand-written list of checks is invisible to the checks in the list.

So the tables are checked against the standard's own tables instead.
`conformance/ieee-1815-2012.json` holds the code assignments, names and field
widths read out of the document, and the suite diffs this package against them:

| Checked | Against |
|---|---|
| Every assigned function code is named, none invented, names agree | Table 4-2 |
| The codes that draw no response are exactly the five marked so | Table 4-2 |
| Every unimplemented request code is refused rather than dropped | Table 4-2 |
| Indication bits carry the mask for the position they are given | Table 4-3 |
| Index prefix widths | Table 4-4 |
| Range field widths, from both sides | Table 4-5 |
| Every accepted qualifier is one the standard permits | Table 4-6 |
| The object catalog has every group and variation, with its name, type and size | Annex A |
| The sweep has a case for every assigned request code | Table 4-2 |

The last row is the one that closes the hole `ACTIVATE_CONFIG` fell through: the
sweep no longer has to notice its own gaps.

Two of these are worth separating from the rest, because they fail on wire
behavior rather than on a name. The no-response codes are checked behaviorally,
one case per code, by sending each one and asserting silence. The range field
widths are checked from both sides, because a parser that reads too few octets
does not raise; it leaves the remainder to be misread as the next object header.

The object catalog (`py1815.catalog`) names every group and variation Annex A
defines. The suite checks the group constants, the variation enums, the master's
object layouts and the event and control sizes against it
(`tests/test_catalog.py`), so a number or a width that disagrees with the
standard fails there. `python -m py1815.object_coverage` lists, for each
variation, whether the outstation serves it, accepts it in a request and whether
the master reads it; see [Object catalog](reference/catalog.md).

Where this package departs from a table on purpose (seven names the standard
abbreviates, two indication-bit names, and the two reserved bits that are always
zero) the departure is listed beside the test with its reason. Anything not on
that list fails, which is the only property here that matters.

The standard is a paid document and is not in the repository, so regenerating
the tables is a step someone takes deliberately, with their own copy:

```bash
pip install pypdf                 # and pdftotext from poppler-utils, for Annex A
python scripts/extract_conformance.py --pdf "IEEE 1815-2012.pdf" --check
```

`conformance/README.md` covers what that file holds and what it deliberately
does not. The way the script reads Annex A is tested without the standard
(`tests/test_extract_conformance.py`): synthetic text laid out as `pdftotext`
prints Annex A checks how a size is read from a formal structure, that each named
erratum corrects its object, and that an erratum is refused once the text no
longer needs it.

## The certification procedures are carried out section by section

The DNP Users Group's *DNP3 IED Certification Procedure* (version 3.1) is what a test
house follows to certify a Subset Level 2 outstation. The files `tests/test_ied_*.py`
carry it out: a test master built in `tests/ied_harness.py` sends each request as
octets, over the link layer and in one file over a real TCP listener, and the
assertions are the pass criteria of the section. A test is named for the section it
performs, so `test_8_2_1_2_4_...` is section 8.2.1.2.4.

The harness shares nothing with the library above the frame and object encoders, and
it parses responses itself, for the reason the first section of this page gives: a
master built from the session's own decoder would agree with the session's mistakes.

`tests/test_ied_coverage.py` is the catalog. Every section of the procedures appears
there once, either with the tests that carry it out or with the reason it does not
apply (the outstation never requests link confirmation, offers no UDP, has no
serial port, and so on). Two checks hold the catalog and the tests
together: a section listed as tested must have a test, and a test may not claim a
section the catalog has not accounted for. Adding a feature that makes a section
applicable means moving its entry and writing its test in the same change.

The procedures are the Users Group's and are not in the repository. The tests refer to
them by section number and describe what they check in their own words.

This is the project's own assessment. It is not a certification, and the device
profile the outstation generates does not claim one.

### A harness this project did not write carries them out too

The tests above are this project reading the procedures and then checking its own
reading. [dnp3c](https://github.com/stepfunc/dnp3c), a conformance test harness published
by [Step Function I/O](https://stepfunc.io), is other people's reading of the same
procedures. The `dnp3c-conformance` job of the `interop` workflow runs every procedure of
revision 3.1 rev 1 it has against a Level 2 configuration of this outstation, served over
TCP by `interop/conformance_outstation.py`, and every procedure that runs passes.

A certification procedure has steps a master cannot perform over DNP3: cycle power to the
device, change an input, check that an output operated. dnp3c asks a person to do those,
or a plugin. The plugin in `interop/dnp3c/` does them through a control channel the device
serves beside its outstation, and checks each response against what the device itself
holds: the values behind its inputs, the events it buffered and their times, and the
writes that reached its outputs. Nothing is answered from what dnp3c parsed alone, and no
step waits for a person.

[Conformance run with dnp3c](conformance.md) says how every procedure ends: which pass,
which are skipped and for what, and how each difference an earlier run found was settled.
The tool's report is kept in `compliance/`. That page is written from
`interop/dnp3c/expected.json`, and the job compares every run with that record. A
procedure that starts to fail, starts to pass, stops running or passes with a new warning
fails the job until the record and the page are brought up to date. `tests/test_conformance_fixture.py` tests the
control channel against the outstation it drives, and `tests/test_conformance_record.py`
tests the comparison and holds the page to the record. Neither needs Java.

The `interop` gate waits for the job, so a change that makes a procedure end otherwise than
on record does not merge until the record says why. The full run takes about fifteen minutes,
most of it timeouts the procedures call for, so it runs only for a change that reaches the outstation: the library outside `py1815.master`, `interop/conformance_outstation.py`, `interop/dnp3c/`, `.github/workflows/interop.yml` or `pyproject.toml`. For any other change it passes in seconds without running.

Setting the run up showed that a device needs four decisions the library leaves to
whoever builds on it: whether a control sent to a broadcast address is carried out,
whether a cold restart request is, when to ask for the time again, and when to stop
trusting a time a master wrote.
`interop/conformance_outstation.py` says how each is decided and why.

## Bulletins and application notes are checked one document at a time

The standard has been corrected and clarified since it was published, in the DNP Users
Group's technical bulletins and application notes: a replacement for the transport
reception table, rules for the special addresses, which error indication answers which
fault, how events stamped by an unset clock are reported, a checklist for validating
what arrives. `tests/test_technical_bulletins.py` holds one group of tests per
document, each test named for it (`test_tb2013_003_...`), and
`tests/test_bulletin_coverage.py` lists every bulletin and note as tested, or as asking
nothing of this outstation and why. Several are carried out by the certification
procedures and the catalog points there.

One check needs a file the repository does not hold. The Users Group publishes the
subset definitions as a workbook: for every object, which requests an outstation of
each level must accept. `tests/test_subset_tables.py` reads it, sends every request
marked for Level 2, and requires that none is refused as unsupported. It skips unless
the workbook is named:

```bash
PY1815_SUBSET_TABLES="Request-Response Subset Tables.xlsx" pytest tests/test_subset_tables.py
```

## The DER profile's test procedure runs against the simulated DER

EPRI's *Test Procedure for Validating DNP Application Note AN2018-001 in Distributed
Energy Resources* (report 3002016144) tests an outstation the way a controlling station
uses the profile: read a function's points, write its settings and read them back,
enable and disable it, and edit curves through the window all curves share.
`tests/test_epri_der_procedures.py` carries it out, with each test named for the
procedure's identifier (`test_mon_001_...` is MON-001) and the twenty-one mode
procedures as one parametrized test.

The procedures carry no point list of their own. Which input reads an output back,
which points make up a function and which input says it is supported are read from the
tables the outstation was built from, and a point counts as supported if the outstation
serves it. Each procedure therefore runs twice: against synthetic tables that give the
simulated DER's points invented pairings, which is what CI has, and against the IEEE
1815.2 tables on a machine that holds them, where it tests the published pairings.

For a function the simulated DER implements, the procedure is carried out in full,
including that its inputs are sent without the ONLINE flag while it is disabled. For
one it does not, the procedure checks that the function says so, cannot be enabled, and
serves none of its points.

The checks that have the master break a protocol rule are tested the same two ways in
`tests/test_master_evaluate_deviations.py`: each passes against the simulated DER, in
process and over a socket, and each fails against an outstation made to answer a frame or
a segment it has to discard, to stop answering after a damaged frame, or to clear events
it was not sent the right confirmation for.

The same procedures are what `py1815-master evaluate` runs against any outstation
([Evaluating an outstation](master-evaluate.md)). `tests/test_master_evaluate.py`
runs them over a socket against the simulated DER and requires the report to say
what this suite says: every procedure passes and the same functions are supported.
It then makes the simulated DER misbehave in one way at a time and requires the
check for that to fail.

`tests/test_epri_coverage.py` lists every procedure in the report as tested or not
applicable, and records where the suite departs from the report. The report predates
IEEE 1815.2; where they differ (the status for a write to a locked curve, which input a
command is read back at) the suite follows the standard.

## The DER profile is tested against tables invented for the purpose

The IEEE 1815.2 point tables may not be redistributed, so the repository has none and CI
has none. The profile machinery is therefore tested against synthetic tables of the same
shape, built in `tests/profile_fixtures.py`: a small one with every kind of point and one
repeating block, and one generated from the simulated DER's own binding so the simulation,
the builder, the session, the listener and the probe run together over TCP.

Tests that need the real tables are marked to skip when
`conformance/ieee-1815-2-2025.json` is absent, which is its state in CI and on a fresh
checkout. They run on any machine that has regenerated it (see
[`conformance/README.md`](https://github.com/DERSecurity/py1815/blob/main/conformance/README.md)),
and they are the ones that check the profile itself: that every mandatory point is served,
that only the implemented functions report as supported, and that the advertised block
starts agree with where the blocks resolve. A change to `py1815.profile` should be run
there before it is merged.

## The TLS policy's handshakes run where the platform has them

`tests/test_tlspolicy.py` checks the TLS policy's rules, what it sets on a
context, and that the key algorithm it reads from a certificate is the one the
`cryptography` package reads, for an EC key and each ML-DSA parameter set.
Those tests run everywhere. Setting TLS 1.3 suites, groups and signature
schemes needs Python 3.15, and ML-KEM and ML-DSA need OpenSSL 3.5, so the
tests that do it, and the handshakes in `tests/test_master_tls.py` between a
post-quantum master and a post-quantum listener over the loopback interface,
skip elsewhere and say why. Run them on a machine that has both, such as the
`python:3.15` Docker image, when the policy changes.

## The suite also runs where an integer is 32 bits

The library is meant to run on small ARM controllers, and some of those are
32-bit. A `struct` format that used a native size, an integer assumed to be 64
bits wide, or a time that stops fitting in 2038 would pass on every 64-bit
machine and fail there. So the `test-arm32` job runs the whole unit suite on
Python 3.12 for `linux/arm/v7`, emulated with QEMU, and begins by checking that
the interpreter it was handed really is 32-bit, so that it cannot pass by
running somewhere else.

It runs the tests and nothing more. Ruff, mypy and the changelog check read the
source and answer the same on any machine, so they stay in the `test` job, and
this one installs the package, `pytest`, `pytest-asyncio` and `jsonschema`, which
the traffic tests need. Emulation makes it
the slowest job in the workflow, at several minutes, which is why it runs one
Python version: the question it asks is about the platform.

When it was first run the whole suite passed, and nothing in the library had to
change. The wire encoders name little-endian and an explicit width in every
`struct` format, and a DNP3 time is a Python integer of milliseconds that never
passes through a C `time_t`. The job is there so that stays true.

The same job then runs `scripts/measure_event_memory.py`, which puts the memory
a full event buffer costs on that platform in the log; see
[Memory on a small controller](der.md#memory-on-a-small-controller). A second
job, `image-arm`, builds the Docker image for `linux/arm64` and `linux/arm/v7`
and starts the command in each.

## The master, its API and the console

The master is tested the way the outstation is, and from the same argument.

- **From octets.** The decoder that reads a response's objects is tested from
  octets written out by hand, and the requests the master builds are pinned to
  theirs. It is not tested by encoding with this library and decoding again,
  which would agree with itself through any mistake the two shared.
- **The association against frames**, with no socket and an injected clock:
  sequence numbers, a response of several fragments, confirmations, silence,
  unsolicited responses, and who is speaking.
- **Against this library's outstation**, in one process and over a real
  socket. These show the two halves agree and that the master's bookkeeping is
  right. They are not evidence that either reads the standard correctly,
  since both stand on the same layers.
- **The API against its description.** `tests/test_master_openapi.py` fails
  when an operation exists that the OpenAPI document does not describe, when
  the document committed is not the one the description builds, and when what
  the service answers to each documented example does not fit what the
  document says it answers.
- **The console in a browser.** `tests/test_master_console.py` starts a
  simulated DER, the service and a headless browser, and checks the page: that
  it shows what the service reports, that its controls do what they say, that
  its tables hold still while values change, that a name is shown as text and
  never run, and that it asks the outside world for nothing. The files beside
  it do the same for one tab or one card each, and
  `tests/test_master_console_document.py` also checks, under the browser's
  print rules, that printing a Device Profile document prints the document
  alone. A machine with no
  Chrome, Chromium or Edge skips these, and says so. CI has one, and there a
  skip is a failure. Point `PY1815_BROWSER` at a browser to name one.

## Traffic records are held to test vectors and to the schema

The bodies `py1815.traffic` builds are defined by the DNP3 traffic schema
(D103), so they are checked two ways. `tests/traffic_vectors.json` pairs
application fragments, in hex, with the body the schema's authors wrote for
each from the IEEE 1815 object layouts: reads, direct operate and
select-then-operate of a CROB and an analog output block with their echoes, a
pattern control with its echo, writes of the internal indications, a deadband
and the time, unsolicited responses and their confirmations, and rejected
fragments.
`tests/test_traffic.py` reads each fragment and compares the body to the
vector as JSON text, so the key order counts. Then every body the tests
build is validated against the copy of the schema in the package: the
vectors, a response of each object variation the module reads, the traffic
of a session put through polls, events, controls, freezes and an unsolicited
response, and a master's exchange over the loopback interface. The schema
checks need `jsonschema`, from the dev extra. Without it the file fails to
import with a message that names the extra, so a stale environment cannot
skip the checks and still report a green run. The rest
of the file pins each way an object is read, and each reason a fragment is
rejected, to literal octets.

## The parsers are fuzzed

The tests above use inputs someone wrote. The code that reads octets from the
network is also run against inputs a fuzzer makes: the targets in `fuzz/` use
[Atheris](https://github.com/google/atheris), a coverage-guided fuzzer for
Python built on libFuzzer.

| Target | What it reads |
|---|---|
| `fuzz_link` | Octets as one link frame (`link.parse`) and as a stream (`link.FrameReader`) |
| `fuzz_transport` | A series of transport segments, into one reassembler |
| `fuzz_application` | One application fragment: as a request, with each walk of the objects after its header, and as a response, with the master's object decoder |
| `fuzz_session` | Octets sent to a Subset Level 4 outstation session, either raw or as transport segments in valid link frames |

Each target catches only the exceptions its parser raises for malformed input,
such as `LinkFrameError`, `TransportError` and `RequestError`. Any other
exception is a finding, and so are a hang and memory that keeps growing. The
session target catches nothing: a session refuses malformed input the way the
standard says, never by raising. The targets also check properties a fuzzer can
test:

- A link frame that parses is rebuilt octet for octet by the frame builder.
- The stream reader returns the same frames whether the octets arrive in one
  read or two.
- A segment the reassembler refuses leaves no series in progress, and a
  fragment it returns is within its limit.
- Everything the session sends is whole link frames whose segments reassemble
  into fragments that parse as responses.

The `fuzz` workflow builds the targets with
[ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) from
`.clusterfuzzlite/` and runs them for ten minutes in all. It runs on each push
to `main` that changes the library or the fuzz build, and on demand. The corpus
is kept as a workflow artifact, so each run continues from the last. A crash
fails the run and uploads the input that caused it. The seed corpus is made from
the fragments in `tests/traffic_vectors.json` by `fuzz/make_seed_corpus.py`.

The workflow does not fuzz on pull requests. A pull request that changes
`fuzz/`, `.clusterfuzzlite/`, `requirements/build.txt` or the workflow runs its
`build` job, which compiles
the targets without running them, so a broken build fails the pull request
instead of `main`. The build image in `.clusterfuzzlite/Dockerfile` is pinned by
digest, so every build uses the same base image, and Dependabot opens a pull
request when the image's `latest` tag moves.

## Running them

```bash
pytest                      # the unit suite, no network
ruff check src tests interop scripts tools fuzz
ruff format --check src tests interop scripts tools fuzz
mypy src
```

The `test` job also measures branch coverage of the library on Python 3.12 and
prints it in its log. The same measurement locally:

```bash
pytest -q --cov=py1815 --cov-branch --cov-report=term
```

The interoperability jobs need peers that are not installed by the dev extras,
so they run in continuous integration rather than locally. See
`.github/workflows/interop.yml`.

The conformance run needs Java 17 or newer and Maven. With those it runs locally in
several minutes;
[`interop/dnp3c/README.md`](https://github.com/DERSecurity/py1815/blob/main/interop/dnp3c/README.md)
has the commands.

The 32-bit run needs Docker with QEMU's ARM emulation registered. With that in
place it is the command the `test-arm32` job runs, in the image pinned in
`.github/docker/test-arm32/Dockerfile`:

```bash
image=$(sed -n 's/^FROM //p' .github/docker/test-arm32/Dockerfile)
docker run --rm --platform linux/arm/v7 -v "$PWD":/src:ro -w /src "$image" \
  sh -ec 'pip install -q --require-hashes -r requirements/test.txt
    pip install -q --no-deps --no-build-isolation -e .
    pytest -q -x -p no:cacheprovider'
```

A fuzz target runs in Docker, because Atheris does not support Windows. This
runs `fuzz_link` for a minute from its seed corpus; name another target in
`target`:

```bash
docker run --rm -v "$PWD":/src:ro -w /tmp python:3.12-slim sh -ec '
  target=fuzz_link
  pip install -q atheris /src
  python /src/fuzz/make_seed_corpus.py seeds
  python -m zipfile -e "seeds/${target}_seed_corpus.zip" corpus
  python "/src/fuzz/$target.py" -max_total_time=60 corpus'
```

A crash prints the exception and its traceback, and libFuzzer writes the input
to a file named `crash-` and a hash, in the working directory. To keep that file,
mount a directory of your own and run from it in place of `/tmp`. Pass the file
to the target in place of `corpus` to run that input again.
