"""Check this library's Secure Authentication against opendnp3's SAv5 master.

Run by hand, not by the test suite: it needs Docker. It serves an outstation
with Secure Authentication in one container, from this checkout, and runs the
master built from ``Dockerfile`` in this directory in another, on a network of
their own. It checks five things:

1. With the right update key, the master changes the session keys, and a
   direct operate and a select-before-operate are each challenged, answered
   and carried out.
2. The master changes the session keys a second time when its interval
   ends, and a control after that change succeeds. The master reads group
   121 and the key change counters it decodes match the outstation's.
3. With the wrong update key, the key change fails and the control is
   refused: nothing is operated.
4. A challenge reply replayed by a man in the middle, under a new challenge,
   is refused and nothing is operated.
5. The counters agree with what happened: session key changes, failed key
   changes, successful authentications and authentication failures.

opendnp3 2.1.0-RC5 is the last opendnp3 release with its SAv5 module. Its
master never sends Aggressive Mode, so this check cannot exercise it; the unit
tests do, against a master built by hand.

Usage::

    docker build -t py1815-sav5/opendnp3-master:2.1.0-rc5 interop/opendnp3-sav5
    python interop/opendnp3-sav5/check.py

The containers, and the network, are named and labeled ``project=py1815-sav5-interop``
and removed at the end.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import re
import secrets
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from py1815 import link
from py1815.application import ObjectHeader
from py1815.control import CommandStatus
from py1815.events import EventBuffers
from py1815.secure_auth import (
    SecureAuthConfig,
    SecureAuthentication,
    SecureAuthUser,
    SecurityEvent,
    Statistic,
)
from py1815.server import OutstationServer
from py1815.session import Control, Session
from py1815.transport import Reassembler, segment

IMAGE = "py1815-sav5/opendnp3-master:2.1.0-rc5"
PYTHON_IMAGE = "python:3.13-slim"
MASTER = "py1815-sav5-master"
OUTSTATION = "py1815-sav5-outstation"
NETWORK = "py1815-sav5-net"
LABEL = "project=py1815-sav5-interop"
PORT = 20000
PROXY_PORT = 20001
ROOT = Path(__file__).resolve().parents[2]


class Reader:
    def read(self, headers: Sequence[ObjectHeader]) -> bytes:
        return b""


class Outputs:
    def __init__(self) -> None:
        self.operated: list[int] = []

    def select(self, controls: Sequence[Control]) -> Sequence[CommandStatus]:
        return [CommandStatus.SUCCESS] * len(controls)

    def operate(self, controls: Sequence[Control]) -> Sequence[CommandStatus]:
        self.operated += [control.index for control in controls]
        return [CommandStatus.SUCCESS] * len(controls)


class Outstation:
    """An outstation with Secure Authentication, serving on a port."""

    def __init__(self, port: int, update_key: bytes) -> None:
        self.events: list[SecurityEvent] = []
        self.auth = SecureAuthentication(
            SecureAuthConfig(users=(SecureAuthUser(1, update_key),)),
            observer=self.events.append,
        )
        self.outputs = Outputs()
        self.session = Session(
            Reader(),
            control_provider=self.outputs,
            events=EventBuffers(),
            secure_authentication=self.auth,
        )
        self.server = OutstationServer(self.session, bind=f"0.0.0.0:{port}")

    def stat(self, statistic: Statistic) -> int:
        return self.auth.statistics()[statistic]


class ReplayProxy:
    """Forward a master to the outstation, and replay its first challenge reply once armed.

    A man in the middle: it records the first Authentication Reply (g120v2)
    the master sends, and when armed, replaces the master's next reply with
    that recording, renumbered to the current application sequence so that it
    reaches the authentication layer rather than being dropped as stale.
    """

    def __init__(self, listen: int, target: int) -> None:
        self.listen = listen
        self.target = target
        self.recorded: bytes | None = None
        self.armed = False
        self.replayed = 0

    async def start(self) -> asyncio.AbstractServer:
        return await asyncio.start_server(self._handle, "0.0.0.0", self.listen)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.target)

        async def down() -> None:
            while data := await up_reader.read(4096):
                writer.write(data)
                await writer.drain()

        task = asyncio.create_task(down())
        frames = link.FrameReader()
        reassembler = Reassembler(max_fragment=4096)
        try:
            while data := await reader.read(4096):
                for frame in frames.feed(data):
                    out = link.build(frame.control, frame.destination, frame.source, frame.payload)
                    if frame.payload:
                        fragment = reassembler.add(frame.payload)
                        if (
                            fragment is not None
                            and fragment[1] == 0x20
                            and fragment[2:4] == b"\x78\x02"
                        ):
                            if self.recorded is None:
                                self.recorded = fragment
                            elif self.armed:
                                self.armed = False
                                self.replayed += 1
                                fragment = bytes([fragment[0]]) + self.recorded[1:]
                                out = b"".join(
                                    link.build(frame.control, frame.destination, frame.source, tpdu)
                                    for tpdu in segment(fragment)
                                )
                    up_writer.write(out)
                    await up_writer.drain()
        finally:
            task.cancel()
            up_writer.close()
            writer.close()


class Container:
    """A named, labeled container driven over standard input, its output kept by line."""

    def __init__(self, args: list[str]) -> None:
        self.args = args
        self.lines: list[str] = []

    @property
    def name(self) -> str:
        return self.args[self.args.index("--name") + 1]

    async def _remove(self) -> None:
        """Remove the container by name, and wait until it is gone."""
        remove = await asyncio.create_subprocess_exec(
            "docker", "rm", "-f", self.name,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )  # fmt: skip
        await remove.wait()

    async def __aenter__(self) -> Container:
        # A container of the same name left by an earlier run would make this
        # one fail to start.
        await self._remove()
        self.process = await asyncio.create_subprocess_exec(
            *self.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        self.reader = asyncio.create_task(self._read())
        await self.until(lambda line: line == "READY", 120)
        return self

    async def __aexit__(self, *_: object) -> None:
        with contextlib.suppress(Exception):
            assert self.process.stdin is not None
            self.process.stdin.write(b"quit\n")
            await self.process.stdin.drain()
        try:
            await asyncio.wait_for(self.process.wait(), 15)
        except TimeoutError:
            self.process.kill()
        self.reader.cancel()
        # Ending the docker client does not always end the container, and the
        # next scenario starts one of the same name.
        await self._remove()

    async def _read(self) -> None:
        assert self.process.stdout is not None
        while line := await self.process.stdout.readline():
            text = line.decode("utf-8", "replace").rstrip()
            self.lines.append(text)
            logging.debug("%s: %s", self.name, text)

    async def until(self, predicate: Callable[[str], bool], timeout: float, start: int = 0) -> str:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        seen = start
        while loop.time() < deadline:
            for line in self.lines[seen:]:
                seen += 1
                if predicate(line):
                    return line
            if self.process.returncode is not None:
                break
            await asyncio.sleep(0.1)
        tail = " | ".join(self.lines[-5:])
        raise TimeoutError(f"{self.name} did not print what was expected; it last said: {tail}")

    async def command(self, text: str, timeout: float = 30) -> str:
        mark = len(self.lines)
        assert self.process.stdin is not None
        self.process.stdin.write(text.encode("utf-8") + b"\n")
        await self.process.stdin.drain()
        verb = text.split()[0]
        return await self.until(lambda line: line.startswith(f"RESULT {verb}"), timeout, mark)

    def statistics(self) -> dict[int, int]:
        """The security statistics the master last decoded, by index."""
        found: dict[int, int] = {}
        for line in self.lines:
            match = re.match(r"SecurityStat: \[(\d+)\] : \S+ : (\d+) :", line)
            if match:
                found[int(match.group(1))] = int(match.group(2))
        return found

    async def query(self, what: str) -> dict:  # type: ignore[type-arg]
        line = await self.command(what)
        return json.loads(line.split(" ", 2)[2])  # type: ignore[no-any-return]


def master(update_key: bytes, key_change_seconds: int, port: int = PORT) -> Container:
    """Start the master against the running outstation container, on the given port.

    The address is given as a number: opendnp3 2.1.0-RC5 connects a resolved
    host name to port 20000 whatever port it is given.
    """
    address = subprocess.run(
        ["docker", "inspect", "--format",
         "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", OUTSTATION],
        check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout.strip()  # fmt: skip
    return Container(
        ["docker", "run", "--rm", "-i", "--name", MASTER, "--label", LABEL, "--network", NETWORK,
         IMAGE, address, str(port), update_key.hex(), str(key_change_seconds)]
    )  # fmt: skip


def outstation(update_key: bytes) -> Container:
    return Container(
        ["docker", "run", "--rm", "-i", "--name", OUTSTATION, "--label", LABEL,
         "--network", NETWORK, "-v", f"{ROOT}:/src:ro", "-e", "PYTHONPATH=/src/src",
         PYTHON_IMAGE, "python", "-I", "-c",
         "import runpy, sys; sys.path.insert(0, '/src/src'); "
         "sys.argv = ['check.py', 'serve', '--key', sys.argv[1]]; "
         "runpy.run_path('/src/interop/opendnp3-sav5/check.py', run_name='__main__')",
         update_key.hex()]
    )  # fmt: skip


class Check:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def expect(self, condition: bool, what: str) -> None:
        print(("PASS " if condition else "FAIL ") + what, flush=True)
        if not condition:
            self.failures.append(what)


async def scenario_authenticated(check: Check) -> None:
    key = secrets.token_bytes(32)
    async with outstation(key) as served, master(key, 20) as client:
        await client.until(lambda line: "TASK" in line and "SUCCESS" in line, 30)
        result = await client.command("crob 3")
        check.expect("SUCCESS 3:SUCCESS:SUCCESS" in result, f"direct operate succeeds: {result}")
        result = await client.command("sbo 4")
        check.expect("SUCCESS 4:SUCCESS:SUCCESS" in result, f"select and operate succeed: {result}")
        state = await served.query("state")
        check.expect(state["operated"] == [3, 4], f"operated {state['operated']}")
        changes = state["statistics"][Statistic.SESSION_KEY_CHANGES]
        await client.command("wait 25", timeout=40)
        state = await served.query("state")
        check.expect(
            state["statistics"][Statistic.SESSION_KEY_CHANGES] > changes,
            "the master changed the session keys again when its interval ended",
        )
        result = await client.command("crob 5")
        check.expect(
            "SUCCESS 5:SUCCESS:SUCCESS" in result, f"control after the key change: {result}"
        )
        await client.command("stats")
        decoded = client.statistics()
        own = (await served.query("state"))["statistics"]
        check.expect(len(decoded) == 18, f"the master decoded {len(decoded)} statistics")
        for statistic in (
            Statistic.SESSION_KEY_CHANGES,
            Statistic.FAILED_SESSION_KEY_CHANGES,
            Statistic.SUCCESSFUL_AUTHENTICATIONS,
            Statistic.AUTHENTICATION_FAILURES,
        ):
            check.expect(
                decoded.get(statistic) == own[statistic],
                f"{statistic.name}: master read {decoded.get(statistic)}, "
                f"outstation holds {own[statistic]}",
            )
        check.expect(own[Statistic.SESSION_KEY_CHANGES] >= 2, "at least two key changes")
        check.expect(own[Statistic.SUCCESSFUL_AUTHENTICATIONS] >= 3, "authentications counted")
        check.expect(own[Statistic.AUTHENTICATION_FAILURES] == 0, "no authentication failures")


async def scenario_wrong_key(check: Check) -> None:
    async with (
        outstation(secrets.token_bytes(32)) as served,
        master(secrets.token_bytes(32), 600) as client,
    ):
        await asyncio.sleep(8)
        result = await client.command("crob 6")
        check.expect("SUCCESS 6:SUCCESS" not in result, f"wrong key: control refused: {result}")
        state = await served.query("state")
        check.expect(state["operated"] == [], "wrong key: nothing operated")
        failed = state["statistics"][Statistic.FAILED_SESSION_KEY_CHANGES]
        check.expect(failed >= 1, f"wrong key: failed key changes counted ({failed})")
        check.expect(
            state["statistics"][Statistic.SESSION_KEY_CHANGES] == 0, "wrong key: no key change"
        )


async def scenario_replay(check: Check) -> None:
    key = secrets.token_bytes(32)
    async with outstation(key) as served, master(key, 600, PROXY_PORT) as client:
        await client.until(lambda line: "TASK" in line and "SUCCESS" in line, 30)
        result = await client.command("crob 7")
        check.expect("SUCCESS 7:SUCCESS" in result, f"replay: first control succeeds: {result}")
        state = await served.query("state")
        check.expect(state["recorded"], "replay: a challenge reply was recorded")
        failures = state["statistics"][Statistic.AUTHENTICATION_FAILURES]
        await served.command("arm")
        result = await client.command("crob 8")
        state = await served.query("state")
        check.expect(state["replayed"] == 1, "replay: the recorded reply was replayed")
        check.expect("SUCCESS 8:SUCCESS" not in result, f"replay: control refused: {result}")
        check.expect(8 not in state["operated"], "replay: nothing operated")
        check.expect(
            state["statistics"][Statistic.AUTHENTICATION_FAILURES] == failures + 1,
            "replay: counted as an authentication failure",
        )


async def serve(update_key: bytes) -> None:
    """Serve the outstation and the replay proxy, and answer commands on standard input."""
    served = Outstation(PORT, update_key)
    await served.server.start()
    proxy = ReplayProxy(PROXY_PORT, PORT)
    server = await proxy.start()
    print("READY", flush=True)
    loop = asyncio.get_running_loop()
    while line := await loop.run_in_executor(None, sys.stdin.readline):
        command = line.strip()
        if command == "quit":
            break
        if command == "arm":
            proxy.armed = True
            print("RESULT arm done", flush=True)
        elif command == "state":
            state = {
                "operated": served.outputs.operated,
                "statistics": served.auth.statistics(),
                "recorded": proxy.recorded is not None,
                "replayed": proxy.replayed,
                "events": [f"{e.kind.name} {e.user} {e.detail}" for e in served.events],
            }
            print("RESULT state " + json.dumps(state), flush=True)
    server.close()
    await served.server.stop()


async def run() -> int:
    check = Check()
    create = await asyncio.create_subprocess_exec(
        "docker", "network", "create", "--label", LABEL, NETWORK,
        stdout=asyncio.subprocess.DEVNULL,
    )  # fmt: skip
    await create.wait()
    try:
        await scenario_authenticated(check)
        await scenario_wrong_key(check)
        await scenario_replay(check)
    finally:
        remove = await asyncio.create_subprocess_exec(
            "docker", "network", "rm", NETWORK, stdout=asyncio.subprocess.DEVNULL
        )
        await remove.wait()
    print(f"{len(check.failures)} failed", flush=True)
    return 1 if check.failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="mode")
    serving = sub.add_parser("serve", help="the outstation side, run inside its container")
    serving.add_argument("--key", required=True, help="the update key, in hexadecimal")
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if options.verbose else logging.WARNING)
    if options.mode == "serve":
        asyncio.run(serve(bytes.fromhex(options.key)))
        return 0
    return asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
