"""Checks of an outstation: what one is, how it is run, and what it reports.

A check is a short named procedure with a verdict. It is written once, as a
plan that yields one request at a time, so the same check runs against an
outstation on a socket and against a session in the same process. A check
fails by raising :class:`Failed` with what the outstation did, and is not
applicable when the outstation does not serve what it needs.

:class:`Bench` is what a check works with: the profile's point map, the
points the outstation serves, and the requests a check is made of. Each
request that is not answered fails the check. Nothing here knows any
particular check; the catalog is :mod:`py1815.master.checks`.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import inspect
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TypeVar

from py1815.control import CommandStatus
from py1815.master import controls
from py1815.master.association import Exchange
from py1815.master.controls import Command, Mode, Operated
from py1815.master.profile import (
    POINT_TYPES,
    Comparison,
    CurveWritten,
    DerProfile,
    Plan,
    Reading,
    Readings,
    address,
    carry_out,
    compare_plan,
    label,
    read_plan,
    survey_plan,
    write_curve_plan,
)
from py1815.objects import AnalogQuality
from py1815.profile.model import Address, Kind, Point
from py1815.subset import SubsetLevel

T = TypeVar("T")

#: Seconds a check waits for the outstation to reach a state it was commanded to.
DEFAULT_SETTLE = 5.0

#: Seconds between reads while a check waits.
POLL_SECONDS = 0.5

#: Well-formed reads a check sends after a damaged frame before it gives up on
#: an answer. A frame that was cut short can take the start of the next frame
#: with it, so the first read after one may go unanswered too.
RECOVERY_READS = 3

#: The flag bits of a binary point. The top bit is its state.
_BINARY_FLAGS = 0x7F

#: The kinds of point a check reads to see whether the outstation answers,
#: most preferred first. An input is preferred to an output's status.
_PROBE_ORDER = (Kind.AI, Kind.BI, Kind.DBI, Kind.CTR, Kind.AO, Kind.BO)


class Verdict(Enum):
    """How a check ended."""

    #: The outstation did everything the check requires.
    PASSED = "passed"
    #: The outstation did something the check does not allow.
    FAILED = "failed"
    #: The outstation does not serve what the check needs.
    NOT_APPLICABLE = "not_applicable"
    #: The check was not carried out.
    NOT_RUN = "not_run"


class Failed(Exception):
    """The outstation did something a check does not allow. The message says what."""


class Unanswered(Failed):
    """The outstation did not answer a request. Waiting and reading again will not help."""


class NotApplicable(Exception):
    """The outstation does not serve what a check needs. The message says what."""


class NoAnswer(RuntimeError):
    """The outstation answered nothing at all, so no check could be run."""


@dataclass(frozen=True)
class Pause:
    """A step of a plan that waits and sends nothing."""

    seconds: float

    def __call__(self, target: Any) -> None:
        """Do nothing: a driver that knows no waits carries on at once."""


@dataclass(frozen=True)
class Check:
    """One named procedure."""

    #: A short identifier, as in ``MON-001``.
    id: str
    title: str
    #: Whether the check writes to the outstation.
    commands: bool
    procedure: Callable[[Bench], Plan[None]]
    #: The set the check belongs to.
    group: str = "der"
    #: Whether the check has the master break a protocol rule on purpose.
    deviates: bool = False
    #: The lowest subset level the outstation has to be set to for the check
    #: to apply. A check above the outstation's level is not applicable.
    level: SubsetLevel = SubsetLevel.LEVEL_2


@dataclass(frozen=True)
class Result:
    """How one check ended."""

    id: str
    title: str
    verdict: Verdict
    #: Why the check failed, was not applicable or was not run. Empty when it passed.
    detail: str = ""
    #: What the check saw that a reader of the report should know.
    notes: tuple[str, ...] = ()
    #: Requests the check sent.
    requests: int = 0
    seconds: float = 0.0
    #: The ids of the first and last frame of the check in the master's
    #: trace, which counts DNP3 frames from 1. None when the check sent
    #: nothing or the master keeps no trace.
    frames: tuple[int, int] | None = None
    #: The numbers of the first and last packet of the check in the capture
    #: file, counted from 1 as Wireshark counts them. A capture also holds
    #: each connection's handshake, so these are not the frame ids. None when
    #: no capture is written or the check sent nothing.
    packets: tuple[int, int] | None = None

    def describe(self) -> dict[str, Any]:
        """Return the result as a JSON-compatible dict."""
        return {
            "id": self.id,
            "title": self.title,
            "verdict": self.verdict.value,
            "detail": self.detail,
            "notes": list(self.notes),
            "requests": self.requests,
            "seconds": round(self.seconds, 3),
            "frames": None if self.frames is None else list(self.frames),
            "packets": None if self.packets is None else list(self.packets),
        }


def name(point: Point) -> str:
    """Return a point's address and name, as in ``AO87 (Charging limit)``."""
    return f"{address(point)} ({label(point)})"


def _flags(reading: Reading) -> int | None:
    """Return a reading's quality flags without a binary point's state bit."""
    if reading.flags is None:
        return None
    if reading.point.kind in (Kind.BI, Kind.BO):
        return reading.flags & _BINARY_FLAGS
    return reading.flags


class Bench:
    """What a check works with.

    Every method that sends a request is a plan: call it with ``yield from``.
    A request the outstation does not answer raises :class:`Unanswered`.
    """

    def __init__(
        self,
        profile: DerProfile,
        *,
        settle: float = DEFAULT_SETTLE,
        curves: int | None = None,
        device_profile: str | None = None,
        capture: Any = None,
    ) -> None:
        """
        Args:
            profile: The point map the outstation is checked against.
            settle: Seconds to wait for the outstation to reach a state it
                was commanded to.
            curves: How many curves the outstation stores, or None to find out
                by selecting each in turn.
            device_profile: The text of the outstation's Device Profile
                document, or None when there is none.
            capture: The :class:`~py1815.master.capture.Capture` the run's
                frames are written to, or None. Each result then gives the
                numbers of its packets in it.
        """
        self.capture = capture
        self.profile = profile
        self.map = profile.map
        self.settle = settle
        self.curves = curves
        self.device_profile = device_profile
        #: The points the outstation reported when the run began.
        self.served: frozenset[Address] = frozenset()
        #: The subset level the master is set to for the outstation. Read from
        #: the master when a run begins.
        self.level = SubsetLevel.LEVEL_2
        #: A title for the check being run that says more than the catalog's.
        self.title: str | None = None
        self.requests = 0
        self._notes: list[str] = []
        self._afterwards: list[tuple[str, Callable[[], Plan[Any]]]] = []
        #: The master's deviations as the check found them, once it has changed any.
        self._deviations: dict[str, bool] | None = None
        #: Whether the check began with every deviation turned off.
        self._isolated = False

    # ------------------------------------------------------------ a check's own

    def begin(self) -> None:
        """Forget what the last check noted, counted and left to be put back."""
        self.title = None
        self.requests = 0
        self._notes = []
        self._afterwards = []
        self._deviations = None
        self._isolated = False

    def note(self, text: str) -> None:
        """Record something the report should say about this check."""
        if text not in self._notes:
            self._notes.append(text)

    @property
    def notes(self) -> tuple[str, ...]:
        return tuple(self._notes)

    @staticmethod
    def require(holds: object, otherwise: str) -> None:
        """Fail the check with ``otherwise`` unless ``holds``."""
        if not holds:
            raise Failed(otherwise)

    def afterwards(self, what: str, plan: Callable[[], Plan[Any]]) -> None:
        """Have ``plan`` carried out when the check ends, however it ends.

        A check uses this to put back what it changed. The plans are carried
        out last one first.
        """
        self._afterwards.append((what, plan))

    def put_back(self) -> Plan[None]:
        """Carry out what the check left to be done afterwards."""
        while self._afterwards:
            what, plan = self._afterwards.pop()
            try:
                yield from plan()
            except Failed as failure:
                self.note(f"{what} could not be put back: {failure}")

    # ---------------------------------------------------------------- serving

    def supported(self, kind: Kind, index: int) -> bool:
        """Return whether the outstation serves a point."""
        return (kind, index) in self.served

    def supported_in(self, kind: Kind, indices: Sequence[int]) -> list[Point]:
        """Return the points of one kind the outstation serves among ``indices``."""
        return [self.map.point(kind, i) for i in indices if self.supported(kind, i)]

    def readback(self, output: Point) -> Point | None:
        """Return the input that reads an output back, or None when none is served."""
        mirror = self.profile.mirror(output)
        if mirror is None or mirror.address not in self.served:
            return None
        return mirror

    # ---------------------------------------------------------------- reading

    def _made(self, exchanges: Sequence[Exchange], what: str) -> None:
        self.requests += len(exchanges)
        for exchange in exchanges:
            if not exchange.fragments:
                raise Unanswered(f"the outstation did not answer {what}")
            # A response that stops before its final fragment is not judged on
            # the part that arrived.
            if not exchange.complete:
                raise Unanswered(
                    f"the outstation began its response to {what} and did not finish it"
                )

    def read(self, points: Sequence[Point]) -> Plan[Readings]:
        """Read points in one request."""
        readings: Readings = yield from read_plan(points)
        listed = ", ".join(address(point) for point in points[:4])
        more = f" and {len(points) - 4} more" if len(points) > 4 else ""
        self._made(readings.exchanges, f"a read of {listed}{more}")
        return readings

    def _reported(self, reading: Reading) -> Reading:
        self.require(reading.reported, f"{name(reading.point)} could not be read")
        return reading

    def _online(self, reading: Reading) -> Reading:
        self._reported(reading)
        flags = _flags(reading)
        self.require(
            flags is None or flags == AnalogQuality.ONLINE,
            f"{name(reading.point)} is reported with flags 0x{flags or 0:02X}, "
            "and not as ONLINE alone",
        )
        return reading

    def obtain(self, point: Point) -> Plan[Reading]:
        """Read one point and require the outstation to report it."""
        readings = yield from self.read([point])
        return self._reported(readings.readings[0])

    def online(self, point: Point) -> Plan[Reading]:
        """Read a point and require it to be ONLINE with no other quality flag.

        A variation that carries no flags says the same thing.
        """
        readings = yield from self.read([point])
        return self._online(readings.readings[0])

    def offline(self, point: Point) -> Plan[Reading]:
        """Read a point and require it to carry a value and no quality flag at all."""
        reading = yield from self.obtain(point)
        flags = _flags(reading)
        said = "no flags, which says ONLINE" if flags is None else f"flags 0x{flags:02X}"
        self.require(flags == 0, f"{name(point)} is reported with {said}, and not as offline")
        return reading

    def state(self, point: Point) -> Plan[bool]:
        """Return a binary point's state, which is required to be ONLINE."""
        reading = yield from self.online(point)
        return bool(reading.raw)

    def states(self, points: Sequence[Point]) -> Plan[dict[int, bool]]:
        """Return binary points' states by index, read together and each required to be ONLINE.

        One request, so states that must agree are compared as the outstation
        reported them at one moment. When the outstation refuses it whole and
        the points are read again range by range (D93), that no longer holds,
        and the report says so (D127).
        """
        readings = yield from self.read(points)
        if len(readings.exchanges) > 1:
            self.note("the states were read in more than one request, so not at one moment")
        return {
            reading.point.index: bool(self._online(reading).raw) for reading in readings.readings
        }

    def value(self, point: Point) -> Plan[float]:
        """Return an analog point's value in engineering units, required to be ONLINE."""
        reading = yield from self.online(point)
        return self._engineering(reading)

    def raw(self, point: Point) -> Plan[float]:
        """Return an analog point's value in engineering units, whatever its flags say."""
        reading = yield from self.obtain(point)
        return self._engineering(reading)

    @staticmethod
    def _engineering(reading: Reading) -> float:
        value = reading.value
        if value is None or isinstance(value, bool):
            raise Failed(f"{name(reading.point)} did not report a number")
        return float(value)

    # ---------------------------------------------------------------- writing

    def _operate(self, commands: Sequence[Command], mode: Mode, what: str) -> Plan[CommandStatus]:
        operated: Operated = yield carry_out(controls.Plan(commands, mode))
        self._made(operated.exchanges, what)
        answered = operated.statuses[0]
        if answered.status is None:
            raise Failed(f"the response to {what} did not carry the control back")
        if answered.status is CommandStatus.SUCCESS and not answered.echoed:
            raise Failed(f"the response to {what} carried back a different control")
        return answered.status

    def set(self, output: Point | int, raw: int) -> Plan[CommandStatus]:
        """Direct operate one analog output with a transmitted value. Return the status."""
        index = output if isinstance(output, int) else output.index
        status = yield from self._operate(
            [controls.analog(index, raw)], Mode.DIRECT, f"a write of {raw} to AO{index}"
        )
        return status

    def latch(self, output: Point | int, on: bool) -> Plan[CommandStatus]:
        """Select and then operate a latch of one binary output. Return the status.

        The status is the select's when the outstation refused the select.
        """
        index = output if isinstance(output, int) else output.index
        status = yield from self._operate(
            [controls.binary(index, on)],
            Mode.SELECT,
            f"a latch {'on' if on else 'off'} of BO{index}",
        )
        return status

    def accepted(self, status: CommandStatus, what: str) -> None:
        """Fail the check unless the outstation accepted a control."""
        self.require(
            status is CommandStatus.SUCCESS, f"{what} was refused with status {status.name}"
        )

    def refused(self, status: CommandStatus, what: str, usual: CommandStatus) -> None:
        """Fail the check if the outstation accepted a control it is to refuse.

        A refusal with a status other than ``usual`` is noted and not failed:
        which status refuses a control is the outstation's to choose.
        """
        self.require(status is not CommandStatus.SUCCESS, f"{what} was accepted")
        if status is not usual:
            self.note(f"{what} was refused with {status.name}, where {usual.name} is usual")

    def write_curve(
        self,
        number: int,
        *,
        type: int,  # pylint: disable=redefined-builtin
        x_units: int,
        y_units: int,
        points: Sequence[Sequence[int]],
    ) -> Plan[CurveWritten]:
        """Write a curve in the profile's three steps and read it back."""
        written: CurveWritten = yield from write_curve_plan(
            self.profile, number, type=type, x_units=x_units, y_units=y_units, points=points
        )
        what = f"the write of curve {number}"
        for step in written.steps:
            self._made(step.exchanges, what)
        for read in written.readback.reads:
            self._made(read.exchanges, f"the read of curve {number}")
        return written

    def compare(self, document: str) -> Plan[Comparison]:
        """Compare what the outstation serves with a Device Profile document."""
        comparison: Comparison = yield from compare_plan(document)
        self._made(comparison.exchanges, "the reads of the points its Device Profile declares")
        return comparison

    # -------------------------------------------------------------- deviating

    def deviate(self, *names: str) -> Plan[None]:
        """Have the master break the named protocol rules until the check ends.

        The master's deviations are put back as the check found them when the
        check ends, or sooner by :meth:`conform`.
        """

        def turn_on(target: Any) -> bool:
            deviations = getattr(target, "deviations", None)
            if deviations is None:
                return False
            if self._deviations is None:
                self._deviations = deviations.describe()
            for each in names:
                deviations.set(each, True)
            return True

        if not (yield turn_on):
            raise NotApplicable("the master in use cannot break a protocol rule")

    def conform(self) -> Plan[None]:
        """Turn off every deviation the check turned on."""
        yield self._conform

    def _conform(self, target: Any) -> None:
        deviations = getattr(target, "deviations", None)
        if deviations is None or self._deviations is None:
            return
        deviations.clear()
        if not self._isolated:
            for each, state in self._deviations.items():
                deviations.set(each, state)

    def isolate(self, target: Any) -> Any:
        """Begin a check that deviates: hold the master, with every deviation off.

        A deviation someone left on would damage the well-formed requests the
        check compares against, so each is turned off until the check ends.
        A master that sends on its own is held as well, so that no automatic
        task, repeated scan or other caller sends a request while one of the
        check's deviations is on, or between two of its steps. Returns what
        the master's own hold returns, to be awaited where it is awaitable.
        """

        def conform() -> None:
            deviations = getattr(target, "deviations", None)
            if deviations is not None and self._deviations is None:
                self._deviations = deviations.describe()
                self._isolated = True
                deviations.clear()

        reserve = getattr(target, "_reserve", None)
        if reserve is None:
            conform()
            return None

        async def held() -> None:
            # The deviations are turned off once the master is held, so that a
            # request another task has under way is finished as it was begun.
            await reserve()
            conform()

        return held()

    def restore(self, target: Any) -> None:
        """Put a master back as the check found it. Sends nothing.

        The deviations are set as they were before the check, and a master
        the check held is let go.
        """
        release = getattr(target, "_release", None)
        if release is not None:
            release()
        if self._deviations is None:
            return
        before, self._deviations, self._isolated = self._deviations, None, False
        target.deviations.clear()
        for each, state in before.items():
            target.deviations.set(each, state)

    def probe(self) -> Plan[bool]:
        """Send one small read, and return whether the outstation answered it."""
        if not self.served:
            raise NotApplicable("the outstation serves no point to read")
        kind, index = min(self.served, key=lambda each: (_PROBE_ORDER.index(each[0]), each[1]))
        readings: Readings = yield from read_plan([self.map.point(kind, index)])
        self.requests += len(readings.exchanges)
        return any(exchange.fragments for exchange in readings.exchanges)

    def unanswered(self, what: str) -> Plan[None]:
        """Send one small read, and fail the check if the outstation answers it."""
        answered = yield from self.probe()
        self.require(not answered, f"the outstation answered {what}")

    def answers(self, after: str, *, reads: int = RECOVERY_READS) -> Plan[None]:
        """Send small reads until one is answered, and fail the check if none of ``reads`` is."""
        for sent in range(1, reads + 1):
            if (yield from self.probe()):
                if sent > 1:
                    self.note(f"read {sent} after {after} was the first to be answered")
                return
        said = "a well-formed read" if reads == 1 else f"any of {reads} well-formed reads"
        raise Failed(f"the outstation did not answer {said} sent after {after}")

    def ask(self, send: Callable[[Any], Any], what: str) -> Plan[Exchange]:
        """Send the request ``send`` makes of the master, and require an answer.

        ``send`` is called with the master and returns the exchange, or an
        awaitable of it, as every operation of the master does.
        """
        exchange: Exchange = yield send
        self._made([exchange], what)
        return exchange

    def events(self) -> Plan[Exchange]:
        """Read the events of every class, and return the exchange."""
        exchange: Exchange = yield lambda target: target.scan("events")
        self._made([exchange], "a read of its events")
        return exchange

    def confirming(self) -> Plan[bool]:
        """Return whether the master sends a confirmation when a response asks for one."""
        confirming: bool = yield lambda target: bool(target.association.confirming)
        return confirming

    # ---------------------------------------------------------------- waiting

    def pause(self, seconds: float) -> Plan[None]:
        """Wait, sending nothing."""
        yield Pause(seconds)

    def eventually(self, attempt: Callable[[], Plan[T]]) -> Plan[T]:
        """Carry out ``attempt`` until it does not fail, for up to the settling time.

        For what an outstation takes time to do: a read that finds it not yet
        done is made again every half second. The last failure stands. A
        request that is not answered is not made again.
        """
        waited = 0.0
        while True:
            try:
                return (yield from attempt())
            except Unanswered:
                raise
            except Failed:
                if waited >= self.settle:
                    raise
            step = min(POLL_SECONDS, self.settle - waited)
            yield from self.pause(step)
            waited += step

    def becomes(self, point: Point, state: bool, said: str) -> Plan[None]:
        """Wait until a binary point reports ``state`` ONLINE, or fail with ``said``."""

        def attempt() -> Plan[None]:
            now = yield from self.state(point)
            self.require(now is state, f"{said}: {name(point)} did not become {state}")

        yield from self.eventually(attempt)


# ---------------------------------------------------------------- the run


#: What a carrier raises when its connection is gone.
_LOST = (OSError,)


def _last_frame(target: Any) -> int | None:
    trace = getattr(target, "trace", None)
    return None if trace is None else int(trace.last_id)


def _last_packet(bench: Bench) -> tuple[int, int] | None:
    """Return the capture's generation and packet count, or None when there is no capture."""
    if bench.capture is None:
        return None
    return int(bench.capture.generation), int(bench.capture.packets)


def _span(first: int | None, last: int | None) -> tuple[int, int] | None:
    """Return the numbers after ``first`` up to ``last``, or None when there are none."""
    if first is None or last is None or last <= first:
        return None
    return first + 1, last


def _packet_span(
    first: tuple[int, int] | None, last: tuple[int, int] | None
) -> tuple[int, int] | None:
    """Return the packet numbers of a check, or None when they would not be reliable.

    A packet number is the position of a packet in the capture file, which is
    what Wireshark shows. A rotation restarts that numbering in a new file, so
    a count that is cumulative across files no longer names a packet in any one
    of them. The numbers are reported only when no rotation happened before or
    during the check, which is always so for the evaluation's own capture; an
    embedder who passed a capture that rotates gets None rather than a number
    that points at the wrong packet.
    """
    if first is None or last is None:
        return None
    (first_gen, first_count), (last_gen, last_count) = first, last
    if first_gen != 0 or last_gen != 0:
        return None
    return _span(first_count, last_count)


@dataclass
class _Run:
    """The state of a run that outlives one check."""

    #: Why the rest of the checks cannot be run, once that is so.
    lost: str | None = None
    results: list[Result] = field(default_factory=list)


def run_plan(
    bench: Bench,
    checks: Sequence[Check],
    *,
    commanding: bool,
    deviating: bool = False,
    on_result: Callable[[Result], None] | None = None,
) -> Plan[tuple[Result, ...]]:
    """Carry out checks in order, and return how each ended.

    The run begins by reading which points the outstation serves, with every
    deviation of the master off. A check
    that writes is not run unless ``commanding`` is set, and a check that has
    the master break a protocol rule is not run unless ``deviating`` is set.
    When the connection is lost the check under way fails and the rest are
    not run. ``on_result`` is called with each result as its check ends.

    Raises :class:`NoAnswer` when the outstation does not answer the first read.
    """
    wanted = [(POINT_TYPES[point.kind], point.index) for point in bench.map.points.values()]
    # What the outstation serves is read with every deviation off: a
    # deviation someone left on would make a served point look absent.
    yield bench.isolate
    lost: OSError | None = None
    survey = None
    try:
        survey = yield from survey_plan(wanted)
    except _LOST as error:
        lost = error
    yield bench.restore
    if survey is None:
        raise NoAnswer(f"the connection was lost: {lost}") from lost
    if not survey.exchanges[0].fragments:
        raise NoAnswer("the outstation did not answer a class 0 read")
    if any(not exchange.fragments for exchange in survey.exchanges):
        # A point missing because a read went unanswered would be taken as
        # a point the outstation does not serve.
        raise NoAnswer("the outstation did not answer every read of the points it serves")
    bench.level = yield lambda target: getattr(target, "level", SubsetLevel.LEVEL_2)
    kinds = {point_type: kind for kind, point_type in POINT_TYPES.items()}
    bench.served = frozenset(
        (kinds[point_type], index) for point_type, index in survey.served if point_type in kinds
    )

    run = _Run()
    for check in checks:
        if run.lost is not None:
            result = Result(check.id, check.title, Verdict.NOT_RUN, run.lost)
        elif check.commands and not commanding:
            result = Result(
                check.id,
                check.title,
                Verdict.NOT_RUN,
                "it writes to the outstation, and the run was not allowed to",
            )
        elif check.deviates and not deviating:
            result = Result(
                check.id,
                check.title,
                Verdict.NOT_RUN,
                "it breaks a protocol rule on purpose, and the run was not allowed to",
            )
        elif check.level > bench.level:
            result = Result(
                check.id,
                check.title,
                Verdict.NOT_APPLICABLE,
                f"it needs a Level {int(check.level)} outstation, and this one is set to "
                f"Level {int(bench.level)}",
            )
        else:
            result = yield from _one(bench, check, run)
        run.results.append(result)
        if on_result is not None:
            on_result(result)
    return tuple(run.results)


def _one(bench: Bench, check: Check, run: _Run) -> Plan[Result]:
    bench.begin()
    if check.deviates:
        # Before the check's frames are counted from here: a request another
        # task had under way is finished while this one waits for the hold,
        # and its frames are not the check's.
        yield bench.isolate
    first: int | None = yield _last_frame
    first_packet: tuple[int, int] | None = _last_packet(bench)
    started = time.monotonic()
    verdict, detail = Verdict.PASSED, ""
    try:
        yield from check.procedure(bench)
    except NotApplicable as reason:
        verdict, detail = Verdict.NOT_APPLICABLE, str(reason)
    except Failed as failure:
        verdict, detail = Verdict.FAILED, str(failure)
    except _LOST as error:
        verdict, detail = Verdict.FAILED, f"the connection was lost: {error}"
        run.lost = "the connection was lost during an earlier check"
    # A deviation left on would bend every request that follows, the ones that
    # put things back included. Turning one off and letting the master go send
    # nothing, so both are done whether or not the connection is still there.
    yield bench.restore
    if run.lost is None:
        try:
            yield from bench.put_back()
        except _LOST as error:
            said = f"the connection was lost before everything was put back: {error}"
            if verdict is Verdict.FAILED:
                # Keep why the check failed, and say this as well.
                bench.note(said)
            else:
                verdict, detail = Verdict.FAILED, said
            run.lost = "the connection was lost during an earlier check"
    last: int | None = yield _last_frame
    return Result(
        id=check.id,
        title=bench.title or check.title,
        verdict=verdict,
        detail=detail,
        notes=bench.notes,
        requests=bench.requests,
        seconds=time.monotonic() - started,
        frames=_span(first, last),
        packets=_packet_span(first_packet, _last_packet(bench)),
    )


def drive(target: Any, plan: Plan[T], pause: Callable[[float], None]) -> T:
    """Carry out a plan on a master whose requests return at once, as a Loopback's do.

    ``pause`` is called with the seconds of each wait in the plan.
    """
    try:
        step = next(plan)
        while True:
            try:
                answer: Any = None
                if isinstance(step, Pause):
                    pause(step.seconds)
                else:
                    answer = step(target)
            except _LOST as error:
                step = plan.throw(error)
            else:
                step = plan.send(answer)
    except StopIteration as done:
        return done.value  # type: ignore[no-any-return]


async def drive_async(target: Any, plan: Plan[T], pause: Callable[[float], Awaitable[None]]) -> T:
    """Carry out a plan on a master whose requests are awaited, as an Outstation's are.

    ``pause`` is awaited with the seconds of each wait in the plan.
    """
    try:
        step = next(plan)
        while True:
            try:
                answer: Any = None
                if isinstance(step, Pause):
                    await pause(step.seconds)
                else:
                    answer = step(target)
                    if inspect.isawaitable(answer):
                        answer = await answer
            except _LOST as error:
                step = plan.throw(error)
            else:
                step = plan.send(answer)
    except StopIteration as done:
        return done.value  # type: ignore[no-any-return]


__all__ = [
    "DEFAULT_SETTLE",
    "RECOVERY_READS",
    "Bench",
    "Check",
    "Failed",
    "NoAnswer",
    "NotApplicable",
    "Pause",
    "Result",
    "Unanswered",
    "Verdict",
    "drive",
    "drive_async",
    "name",
    "run_plan",
]
