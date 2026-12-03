# Contributing

Contributions are welcome -- bug reports, interop findings from real masters,
and documentation.

[AGENTS.md](AGENTS.md) has the rules a change is held to, for people and for coding
agents alike: what decides correctness, what may not be committed, and which
documentation and generated files move with the code. This page covers setup, the
interoperability jobs and how changes land.

## Before you write code

**For a bug**, open an issue with enough to reproduce it: the master
implementation you were talking to, the function code and objects involved, and
the frame bytes if you have them. An outstation is judged by what it puts on the
wire, so a capture or a hex dump is worth more than a description.

**For a feature or a behavior change**, open an issue first. This is a protocol
implementation, so the useful question is rarely "should we do this" but "what
does the standard require" -- and that is cheaper to settle before the code than
after.

**For a point map**, the IEEE 1815.2 DER profile's tables cannot ship here: they
assign specific indices to specific measurements and are distributed to DNP
Users Group members rather than published, so a library carrying them could not
be shared. A map for your own device belongs in your project.

That prohibition is narrower than "no maps ever". The roadmap plans a map-format
loader and a published table for the predecessor DER profile, and whether the
AN2018-001-derived map ships with the first release is an open question in
[DESIGN.md](docs/DESIGN.md) -- it carries an attribution obligation that needs
confirming before publication. Neither the loader nor the format exists yet; the
only interface today is the caller-supplied `ReadProvider`. Open an issue before
building against either.

## Development setup

```bash
git clone https://github.com/DERSecurity/py1815
cd py1815
uv sync --extra dev                                 # installs the versions uv.lock pins
source .venv/bin/activate                           # Windows: .venv\Scripts\activate
```

`uv.lock` pins the development tools CI tests with. It is not part of the
package, which has no runtime dependencies. After changing a dependency in
`pyproject.toml`, run `uv lock` and commit both files together; CI fails with
`--locked` when they disagree. Dependabot proposes the lock updates for new
upstream releases every week.

The CI jobs that run without uv install their tools with pip from
`requirements/`, with `--require-hashes`: the sdist and release checks, the
32-bit ARM run, the interop peers, the Docker image's build stage and the fuzz
build. Each `.txt` there is compiled from the `.in` beside it, and its header
gives the command. To change one, edit the `.in` and run that command from
`requirements/`; for example:

```bash
cd requirements
uv pip compile test.in --universal --generate-hashes --python-version 3.11 -o test.txt
```

Those jobs install py1815 itself with `--no-deps` and build it without build
isolation, so the build backend is the hash-checked `hatchling` from
`requirements/`. The package has no runtime dependencies, so `--no-deps` leaves
nothing out. Dependabot keeps `requirements/`, the GitHub Actions (pinned to
commit hashes) and the Docker base images (pinned by digest) current.

There are no runtime dependencies, and that is deliberate -- an outstation that
drags a dependency tree onto an embedded target is harder to justify than one
that does not. The development extra is `pytest` and its plugins, `ruff`,
`mypy`, and the packages some tests need (`jsonschema`, `xmlschema` and
`cryptography`), and it pulls the documentation toolchain with them so `mkdocs`
works without a second install. The traffic tests fail without `jsonschema`;
reinstall the extra if they report it missing.

Then:

```bash
pytest -q
ruff check src tests interop scripts tools fuzz
ruff format --check src tests interop scripts tools fuzz
mypy src
python scripts/build_changelog.py --check
```

CI runs all five on Python 3.11, 3.12 and 3.13.

It also runs the unit suite once more on 32-bit ARM (`linux/arm/v7`, Python
3.12, emulated), because the library is meant for small controllers and every
other job runs where an integer is 64 bits. That job, `test-arm32`, takes
several minutes and runs only `pytest`. A change to an encoder, a `struct`
format or anything that handles time should expect to be checked there.
`image-arm` builds the Docker image for 64-bit and 32-bit ARM beside the
`image` job's build for the runner. [Testing](docs/testing.md) has the detail.

The `fuzz` workflow runs the fuzz targets in `fuzz/` for ten minutes on each push
to `main` that changes the library. It does not fuzz on pull requests; a pull
request that changes `fuzz/`, `.clusterfuzzlite/` or the workflow runs its `build`
job, which compiles the targets without running them. A target runs locally in
Docker; [Testing](docs/testing.md#the-parsers-are-fuzzed) says how.

The documentation site builds from `docs/`, and its build is a check on every
pull request:

```bash
mkdocs serve                 # http://127.0.0.1:8000
mkdocs build --strict        # what CI runs; warnings are errors
```

## The interop jobs

The unit suite is this library marking its own homework: a test that encodes
with this library and decodes with it agrees with itself through any mistake
both halves share. The `interop` workflow is the part that does not, and it
gates every pull request.

Four implementations across three jobs, chosen so no two are the same codebase
in different clothes: [opendnp3](https://github.com/dnp3/opendnp3), a C++ master, through its Python
bindings; the [`dnp3`](https://github.com/stepfunc/dnp3) crate by Step Function I/O, a Rust master by
different authors; and Wireshark and Suricata reading a capture of the whole
function code sweep. The masters answer "does it say the right thing"; the
dissectors answer "is what it put on the wire really DNP3".

A change to framing, to object encoding, or to the function codes the outstation
answers should expect to be caught here rather than by the unit tests. Run it
locally before pushing if you can -- `interop/` holds the outstation fixture and
each peer's driver.

One more job in that workflow, `dnp3c-conformance`, runs the outstation certification
procedures of revision 3.1 rev 1 at Subset Level 2 with
[dnp3c](https://github.com/stepfunc/dnp3c), the conformance test harness from Step
Function I/O. Every procedure it runs passes. The `interop` gate waits for it, so a pull
request does not merge while it fails. The full run takes about fifteen minutes, most of it
timeouts the procedures call for, so it runs only for a change that reaches the outstation: the library outside `py1815.master`, `interop/conformance_outstation.py`, `interop/dnp3c/`, `.github/workflows/interop.yml` or `pyproject.toml`. For any other change it passes in seconds without running. What it guards is the record in
`interop/dnp3c/expected.json`. A change to the outstation that makes a procedure end
differently fails the job's comparison step, and the change then updates the record,
[docs/conformance.md](docs/conformance.md) and the report in `compliance/` with the
reason.
`interop/dnp3c/README.md` says how to run it, which needs Java and Maven.

## What a good change looks like

**Tests that could fail.** A test that passes against the broken code tests
nothing. The check that catches this: revert your fix, confirm the test fails,
restore it. Assertions shaped like the fixture rather than the behavior are the
usual way this goes wrong.

**Bytes, not round trips.** Protocol tests compare against literal octets --
`bytes.fromhex` and an explicit expected value. A test that encodes and then
decodes with the same library proves only that the two halves agree, which they
will even when both are wrong.

**Comments that say why.** What the code does is visible; why it does that
rather than the obvious thing is not. Where the standard forced your hand, cite
the clause -- a reference to IEEE 1815 tells the next reader far more than a
restatement of the line below it.

**Type annotations on public API.** `mypy` runs against `src/`. Tests are
exempt.

## How changes land

Every change to `main` arrives through a pull request, including the
maintainers' own. Direct pushes, force pushes and branch deletion are blocked by
branch protection, with no bypass.

A pull request merges when the three test jobs and the `interop` gate are green
and it carries an approving review. The ARM jobs run on every pull request and
are not among the checks a merge waits for, so read them before merging. Branches do not have to be up to date with
`main` first: merging one pull request does not send the others back for a
rebase, because the peer jobs run against the merge result anyway.

## The changelog

A changelog entry is a file in `changelog.d/`, not an edit to `CHANGELOG.md`.
Name it `<pull-request>.<category>.md` and write the entry body into it.
`changelog.d/README.md` has the rules and the reason, which is that two pull
requests editing the same `[Unreleased]` heading conflict on every pair.

```bash
python scripts/build_changelog.py --check     # what CI runs
python scripts/build_changelog.py --preview   # render as it will appear
```

## Releases

A release is a pull request and then a tag.

The pull request folds the pending fragments in with
`python scripts/build_changelog.py --release X.Y.Z`, bumps `version` in
`pyproject.toml`, and deletes the fragments it consumed in that same commit, so
the entries and the record of them cannot drift apart.

A release that changes what the project promises about stability, such as a
new major version, updates the stability statements in that same commit:
`README.md`, which is also the description on PyPI, `docs/index.md`,
`docs/outstation.md` and `SECURITY.md`. A published version cannot be
corrected, so these have to be right before the tag.

Once the release pull request merges, push the tag:

```bash
git tag -a vX.Y.Z -m "py1815 X.Y.Z" && git push origin vX.Y.Z
```

That runs `release.yml`, which builds the sdist and wheel, checks them, publishes
to PyPI through trusted publishing, and mirrors the artifacts on a GitHub
release. The tag has to match the version `pyproject.toml` declares or the first
job refuses it, so a tag cannot publish something the repository does not claim
to be.

Nothing publishes without a tag, and **a version on PyPI can be yanked but never
replaced** -- so the tag is the step worth being deliberate about, not the
merge.

### Tests in the sdist

The sdist ships the test suite, and `tools/check_dist.py` runs it from an
extracted sdist on every pull request and again before a release. A test whose
subject is not in the sdist takes one of three paths:

- Ship the subject when it produces something the sdist already carries, as
  `scripts/extract_conformance.py` produces `conformance/`. Name it in the
  sdist `include` list in `pyproject.toml` and in `ALLOWED_FILES` in
  `tools/check_dist.py`.
- Otherwise exclude the test, in the sdist `exclude` list in `pyproject.toml`.
- When the test shares a module with tests that must ship, skip it with a
  `skipif` that states the reason.

## Conventions

- Line length 100, enforced by `ruff`.
- American English in code, comments, and documentation.
- Commit messages: a short imperative subject, then prose explaining why the
  change is right. No trailers.

## Reporting a security issue

Please do not open a public issue for a vulnerability. See
[SECURITY.md](SECURITY.md).
