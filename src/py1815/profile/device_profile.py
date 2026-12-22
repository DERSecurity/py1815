"""Write the DNP3 Device Profile document for an outstation built here.

IEEE Std 1815 has every device publish a Device Profile: a statement of what it
implements and how it is configured, in an XML form the DNP Users Group
maintains a schema for. This module writes that document, for schema version
2.12.00, from a built :class:`~py1815.profile.outstation.DerOutstation` and the
:class:`~py1815.session.Session` serving it.

**Everything in it is read from the objects it describes.** The point lists
come from what the outstation serves, the limits and options from the
session's own configuration, and the implementation table from the same facts
the session answers by. Nothing is restated by hand, because a profile that
can drift from its device is the usual kind, and the reason people distrust
them.

**What it does not claim.** A profile has places for figures only a
measurement can supply (clock drift, response time, timestamp error) and for a
conformance test result. None has been measured or run for this library, so
those elements are left out, which the schema permits. An absent element says
"not stated"; a guessed one would say something false.

The schema and its rendering stylesheet are the DNP Users Group's and are not
carried here. The document names them, as the standard has an instance do, and
validates against a copy the caller holds.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import datetime
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Literal, get_args
from xml.etree import ElementTree

from py1815 import link
from py1815.attributes import SESSION_VARIATIONS, DeviceAttributes, Variation, software_version
from py1815.attributes import describe as describe_attribute
from py1815.control import CommandStatus
from py1815.profile.model import Kind, Point
from py1815.profile.outstation import DerOutstation
from py1815.session import Session, SessionFacts
from py1815.subset import SubsetLevel

#: The schema edition this module writes, and the names its files ship under.
SCHEMA_VERSION = "2.12.00"
NAMESPACE = "http://www.dnp.org/DNP3/DeviceProfile"
SCHEMA_FILE = "DNP3DeviceProfile021200.xsd"
STYLESHEET_FILE = "DNP3DeviceProfile021200.xslt"

_XSI = "http://www.w3.org/2001/XMLSchema-instance"

#: Qualifier codes, as the decimal numbers the schema writes them in.
_RANGE = [0x00, 0x01]
_ALL = [0x06]
_COUNT = [0x07, 0x08]
_INDEXED = [0x17, 0x28]

READ, WRITE, SELECT, OPERATE, DIRECT, DIRECT_NR = 1, 2, 3, 4, 5, 6
FREEZE, FREEZE_NR, FREEZE_CLEAR, FREEZE_CLEAR_NR = 7, 8, 9, 10
ENABLE_UNSOLICITED, DISABLE_UNSOLICITED, ASSIGN_CLASS = 20, 21, 22
RECORD_CURRENT_TIME = 24
RESPONSE = 129
UNSOLICITED_RESPONSE = 130

#: The groups an ASSIGN_CLASS request may name, as the implementation table words them.
_ASSIGNABLE_NAMES = {
    1: "Binary Input",
    3: "Double-bit Binary Input",
    10: "Binary Output",
    12: "Binary Output Command",
    20: "Counter",
    21: "Frozen Counter",
    30: "Analog Input",
    40: "Analog Output Status",
    41: "Analog Output",
}

#: The schema spells variation numbers out.
_NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 7: "seven", 9: "nine"}
_CLASS_WORDS = {0: "none", 1: "one", 2: "two", 3: "three", None: "none"}

#: What a Level 4 outstation lists beyond the rows below it, by group and variation:
#: the floating-point static and event variations, the time-stamped 16-bit frozen
#: counters, which are read and answered in 32 bits (D113), and the deadbands (D114).
_LEVEL_4_STATIC = {
    30: {5: "Analog Input - single-precision floating point with flag"},
    40: {3: "Analog Output Status - single-precision floating point with flag"},
}
_LEVEL_4_EVENTS = {
    32: {
        5: "Analog Input Event - single-precision floating point without time",
        7: "Analog Input Event - single-precision floating point with time",
    }
}
_LEVEL_4_WIDENED = {
    21: {6: "Frozen Counter - 16-bit with flag and time"},
    23: {6: "Frozen Counter Event - 16-bit with flag and time"},
}
_DEADBANDS = {
    1: "Analog Input Reporting Deadband - 16-bit",
    2: "Analog Input Reporting Deadband - 32-bit",
    3: "Analog Input Reporting Deadband - single-precision floating point",
}

#: The analog output event variations an outstation reports, by variation.
_ANALOG_OUTPUT_EVENT_NAMES = {
    1: "Analog Output Event - 32-bit without time",
    2: "Analog Output Event - 16-bit without time",
    3: "Analog Output Event - 32-bit with time",
    4: "Analog Output Event - 16-bit with time",
    5: "Analog Output Event - single-precision floating point without time",
    7: "Analog Output Event - single-precision floating point with time",
}

#: A nested description of child elements: a bare name is an empty element, a
#: pair is a name with either text or children of its own.
Items = Sequence[Any]

#: The schema's choices for a listener that admits connections only from
#: configured addresses. Each is an empty element, so none names an address.
AddressFilter = Literal[
    "basedOnIPAddress",
    "basedOnListOfIPAddresses",
    "basedOnWildcardIPAddress",
    "basedOnListOfWildcardIPAddresses",
]
ADDRESS_FILTERS: tuple[AddressFilter, ...] = get_args(AddressFilter)

#: The output types a master sends commands to.
_OUTPUT_KINDS = frozenset({Kind.BO, Kind.AO})


@dataclass(frozen=True)
class Identity:
    """Who made the device and what it is called: the facts no object holds."""

    vendor: str = "Not stated"
    device: str = "py1815 DER outstation"
    hardware_version: str = "Not applicable (software)"
    software_version: str = ""
    document_version: int = 1
    author: str = "py1815"
    #: Where the outstation listens, when that is known.
    host: str | None = None
    port: int | None = None
    #: The schema's name for the rule by which something in front of the
    #: listener admits connections only from configured addresses. The
    #: listener here has no such filter, so only the caller that adds one can
    #: say so, and which of the schema's choices fits it.
    address_filter: AddressFilter | None = None
    #: Whether the listener serves TLS. The TLS listener here admits only a
    #: master whose certificate is on its allow-list, and the session it serves
    #: cannot tell which listener is in front of it, so the caller says so.
    tls: bool = False

    def __post_init__(self) -> None:
        if self.address_filter is not None and self.address_filter not in ADDRESS_FILTERS:
            raise ValueError(
                f"address_filter {self.address_filter!r} is not one of {', '.join(ADDRESS_FILTERS)}"
            )

    def software(self) -> str:
        """The stated software version, or this library's own."""
        return software_version(self.software_version)


@dataclass(frozen=True)
class Row:
    """One line of the implementation table."""

    group: int
    variation: int
    description: str
    #: The request function code and the qualifiers accepted with it.
    request: tuple[int, tuple[int, ...]] | None = None
    #: The response function code and the qualifiers it may be sent with.
    response: tuple[int, tuple[int, ...]] | None = None


@dataclass(frozen=True)
class Implementation:
    """What an outstation answers: object rows, and function codes that carry none."""

    rows: tuple[Row, ...]
    function_codes: tuple[int, ...] = field(default=())


def _assign_class_rows(outstation: DerOutstation) -> list[Row]:
    """Return the rows of an ASSIGN_CLASS request: the class headers and the groups they move."""
    # A class header with variation 1 turns events off. The groups named
    # after it are the points whose events move (IEEE 1815-2012 Table 4-12).
    rows = [
        Row(
            60,
            variation,
            f"Class Objects - class {variation - 1} data",
            request=(ASSIGN_CLASS, tuple(_ALL)),
        )
        for variation in (1, 2, 3, 4)
    ]
    select = tuple(_ALL + _RANGE + _INDEXED)
    for group in outstation.assignable_groups():
        name = _ASSIGNABLE_NAMES[group]
        rows.append(Row(group, 0, f"{name} - any variation", request=(ASSIGN_CLASS, select)))
    return rows


def _value_change_reporting(
    outstation: DerOutstation, counters: list[Point]
) -> tuple[str, list[Any]]:
    """Return whether counters report value changes: none, all, or the ones the list names."""
    if not outstation.at_least(SubsetLevel.LEVEL_3):
        return _both("reportValueChangeCounterEvents", ["no"])
    reporting = [outstation.counter_deadband(point.index) is not None for point in counters]
    current = "yes" if all(reporting) else "basedOnPointIndex" if any(reporting) else "no"
    return _setting("reportValueChangeCounterEvents", ["no", "yes", "basedOnPointIndex"], [current])


def _served(outstation: DerOutstation) -> dict[Kind, list[Point]]:
    return {kind: outstation.served(kind) for kind in Kind}


def _added(
    outstation: DerOutstation, table: dict[int, dict[int, str]], group: int
) -> dict[int, str]:
    """Return the variations a group gains at Level 4, and none below it."""
    return table.get(group, {}) if outstation.at_least(SubsetLevel.LEVEL_4) else {}


def _attribute_rows(store: DeviceAttributes) -> list[Row]:
    """Return the rows for group 0: each attribute read, and each writable one written."""
    writable = {*store.writable, Variation.MAXIMUM_TRANSMIT_FRAGMENT_SIZE}
    rows: list[Row] = []
    for variation in sorted({*store.snapshot(), *SESSION_VARIATIONS}):
        description = f"Device attribute - {describe_attribute(variation).lower()}"
        rows.append(
            Row(0, variation, description, request=(READ, tuple(_RANGE)), response=(RESPONSE, (0,)))
        )
        if variation in writable:
            rows.append(Row(0, variation, description, request=(WRITE, tuple(_RANGE))))
    rows.append(
        Row(
            0,
            Variation.ALL_ATTRIBUTES,
            "Device attribute - non-specific all attributes request",
            request=(READ, tuple(_RANGE + _ALL)),
        )
    )
    rows.append(
        Row(
            0,
            Variation.LIST_OF_VARIATIONS,
            "Device attribute - list of attribute variations",
            request=(READ, tuple(_RANGE + _ALL)),
            response=(RESPONSE, (0x17,)),
        )
    )
    return rows


def implementation(
    outstation: DerOutstation,
    facts: SessionFacts,
    *,
    controlled: Collection[Kind] = _OUTPUT_KINDS,
) -> Implementation:
    """The implementation table for an outstation as it is configured.

    Built from what is served and what the session was given, so a monitor
    with no outputs lists no controls and an outstation with no counters
    lists no freezes. The tests hold every row to the session's behavior.
    The commands of an output type outside ``controlled`` are not listed.
    """
    served = _served(outstation)
    if outstation.read_only:
        # A control is answered, with a refusal, and is not something a master
        # may usefully send: it is left off the list of what is supported.
        facts = replace(facts, controls=False)
    rows: list[Row] = []
    if facts.attributes and outstation.attributes is not None:
        rows += _attribute_rows(outstation.attributes)

    def static(group: int, default: str, variations: dict[int, str]) -> None:
        # A read by index is answered by index, and every other read by range.
        select = tuple(_RANGE + _ALL + _INDEXED)
        variations = variations | _added(outstation, _LEVEL_4_STATIC, group)
        rows.append(Row(group, 0, f"{default} - any variation", request=(READ, select)))
        for variation, description in variations.items():
            rows.append(
                Row(
                    group,
                    variation,
                    description,
                    request=(READ, select),
                    response=(RESPONSE, tuple(_RANGE + _INDEXED)),
                )
            )

    def widened(group: int, variations: dict[int, str]) -> None:
        # Read and answered in a 32-bit variation with flags, so the row lists
        # the request and no response of its own. Frozen counter events are read
        # by class or count, and everything else by range, all or index.
        select = tuple(_RANGE + _ALL + _INDEXED)
        variations = variations | _added(outstation, _LEVEL_4_WIDENED, group)
        if group == 23:
            if not facts.events:
                return
            select = tuple(_ALL + _COUNT)
        for variation, description in variations.items():
            rows.append(Row(group, variation, description, request=(READ, select)))

    def events(
        group: int, name: str, variations: dict[int, str], *, generated: bool = True
    ) -> None:
        if not facts.events:
            return
        if group == 23 and outstation.level2:
            # Read, and answered with nothing: a Level 2 outstation buffers none.
            variations = {}
        select = tuple(_ALL + _COUNT)
        variations = variations | _added(outstation, _LEVEL_4_EVENTS, group)
        rows.append(Row(group, 0, f"{name} - any variation", request=(READ, select)))
        for variation, description in variations.items():
            # A group that is read and never generated lists no response.
            response = (RESPONSE, tuple(_INDEXED)) if generated else None
            rows.append(
                Row(group, variation, description, request=(READ, select), response=response)
            )

    def controls(group: int, variations: dict[int, str]) -> None:
        for variation, description in variations.items():
            for function in (SELECT, OPERATE, DIRECT):
                rows.append(
                    Row(
                        group,
                        variation,
                        description,
                        request=(function, tuple(_INDEXED)),
                        response=(RESPONSE, tuple(_INDEXED)),
                    )
                )
            rows.append(Row(group, variation, description, request=(DIRECT_NR, tuple(_INDEXED))))

    if served[Kind.BI]:
        static(1, "Binary Input", {2: "Binary Input - with flags"})
        if outstation.at_least(SubsetLevel.LEVEL_3):
            # Read in the packed variation and answered with flags.
            widened(1, {1: "Binary Input - packed format"})
        events(
            2,
            "Binary Input Event",
            {
                1: "Binary Input Event - without time",
                2: "Binary Input Event - with absolute time",
                3: "Binary Input Event - with relative time",
            },
        )
    if served[Kind.DBI]:
        # The packed variation has a range form only, and the variation with
        # flags is also read and answered by index.
        rows.append(
            Row(
                3,
                0,
                "Double-bit Binary Input - any variation",
                request=(READ, tuple(_RANGE + _ALL + _INDEXED)),
            )
        )
        rows.append(
            Row(
                3,
                1,
                "Double-bit Binary Input - packed format",
                request=(READ, tuple(_RANGE + _ALL)),
                response=(RESPONSE, tuple(_RANGE)),
            )
        )
        rows.append(
            Row(
                3,
                2,
                "Double-bit Binary Input - with flags",
                request=(READ, tuple(_RANGE + _ALL + _INDEXED)),
                response=(RESPONSE, tuple(_RANGE + _INDEXED)),
            )
        )
        if facts.double_bit_events:
            events(
                4,
                "Double-bit Binary Input Event",
                {
                    1: "Double-bit Binary Input Event - without time",
                    2: "Double-bit Binary Input Event - with absolute time",
                    3: "Double-bit Binary Input Event - with relative time",
                },
            )
    if served[Kind.BO]:
        static(10, "Binary Output", {2: "Binary Output - output status with flags"})
        if 11 in facts.output_events:
            events(
                11,
                "Binary Output Event",
                {
                    1: "Binary Output Event - status without time",
                    2: "Binary Output Event - status with time",
                },
            )
        # Each output event group is read by name only where the session serves
        # it, independently of the others.
        if 13 in facts.output_events:
            events(
                13,
                "Binary Output Command Event",
                {
                    1: "Binary Output Command Event - command status without time",
                    2: "Binary Output Command Event - command status with time",
                },
                generated=False,
            )
        if facts.controls and Kind.BO in controlled:
            controls(12, {1: "Binary Output Command - control relay output block"})
    if served[Kind.CTR]:
        static(20, "Counter", {1: "Counter - 32-bit with flag"})
        widened(
            20,
            {
                2: "Counter - 16-bit with flag",
                5: "Counter - 32-bit without flag",
                6: "Counter - 16-bit without flag",
            },
        )
        if facts.freezes:
            for function in (FREEZE, FREEZE_NR, FREEZE_CLEAR, FREEZE_CLEAR_NR):
                rows.append(
                    Row(20, 0, "Counter - any variation", request=(function, tuple(_RANGE + _ALL)))
                )
        if any(point.frozen for point in served[Kind.CTR]):
            # Only counters that freeze have frozen counters, and a read of group 21
            # from a device with none is refused (D100).
            static(
                21,
                "Frozen Counter",
                {
                    1: "Frozen Counter - 32-bit with flag",
                    5: "Frozen Counter - 32-bit with flag and time",
                    9: "Frozen Counter - 32-bit without flag",
                },
            )
            widened(
                21,
                {
                    2: "Frozen Counter - 16-bit with flag",
                    10: "Frozen Counter - 16-bit without flag",
                },
            )
        if facts.events and outstation.at_least(SubsetLevel.LEVEL_3):
            # A flag change raises a counter event (D124). Variation 2 is read
            # and answered in variation 1.
            events(22, "Counter Event", {1: "Counter Event - 32-bit with flag"})
            rows.append(
                Row(22, 2, "Counter Event - 16-bit with flag", request=(READ, tuple(_ALL + _COUNT)))
            )
        elif facts.events:
            for variation, description in (
                (0, "Counter Event - any variation"),
                (1, "Counter Event - 32-bit with flag"),
                (2, "Counter Event - 16-bit with flag"),
            ):
                # Read, and answered with nothing: none are ever buffered.
                rows.append(Row(22, variation, description, request=(READ, tuple(_ALL + _COUNT))))
        events(
            23,
            "Frozen Counter Event",
            {
                1: "Frozen Counter Event - 32-bit with flag",
                5: "Frozen Counter Event - 32-bit with flag and time",
            },
        )
        widened(
            23,
            (
                {2: "Frozen Counter Event - 16-bit with flag"}
                if facts.frozen_counter_event_16_bit
                else {}
            ),
        )
    if served[Kind.AI]:
        static(
            30,
            "Analog Input",
            {
                1: "Analog Input - 32-bit with flag",
                2: "Analog Input - 16-bit with flag",
                3: "Analog Input - 32-bit without flag",
                4: "Analog Input - 16-bit without flag",
            },
        )
        events(
            32,
            "Analog Input Event",
            {
                1: "Analog Input Event - 32-bit without time",
                2: "Analog Input Event - 16-bit without time",
                3: "Analog Input Event - 32-bit with time",
                4: "Analog Input Event - 16-bit with time",
            },
        )
        if outstation.at_least(SubsetLevel.LEVEL_4):
            # Read like any static object, and written by range or by index.
            static(34, "Analog Input Reporting Deadband", _DEADBANDS)
            rows += [
                Row(34, variation, text, request=(WRITE, tuple(_RANGE + _INDEXED)))
                for variation, text in _DEADBANDS.items()
            ]
    if served[Kind.AO]:
        static(
            40,
            "Analog Output Status",
            {
                1: "Analog Output Status - 32-bit with flag",
                2: "Analog Output Status - 16-bit with flag",
            },
        )
        if 42 in facts.output_events:
            events(42, "Analog Output Event", _ANALOG_OUTPUT_EVENT_NAMES)
        if 43 in facts.output_events:
            events(
                43,
                "Analog Output Command Event",
                {
                    variation: description.replace("Event", "Command Event", 1)
                    for variation, description in _ANALOG_OUTPUT_EVENT_NAMES.items()
                },
                generated=False,
            )
        if facts.controls and Kind.AO in controlled:
            controls(
                41,
                {
                    1: "Analog Output - 32-bit",
                    2: "Analog Output - 16-bit",
                    3: "Analog Output - single-precision floating point",
                    4: "Analog Output - double-precision floating point",
                },
            )
    if facts.time_read:
        rows.append(
            Row(
                50,
                1,
                "Time and Date - absolute time",
                request=(READ, (0x07,)),
                response=(RESPONSE, (0x07,)),
            )
        )
    if facts.time_write:
        rows.append(Row(50, 1, "Time and Date - absolute time", request=(WRITE, (0x07,))))
        rows.append(
            Row(
                50,
                3,
                "Time and Date - absolute time at last recorded time",
                request=(WRITE, (0x07,)),
            )
        )
    if facts.events and (served[Kind.BI] or served[Kind.DBI]):
        # What a binary event with relative time counts from, and whether the
        # clock that gave it had been set.
        rows.append(
            Row(
                51,
                1,
                "Time and Date CTO - absolute time, synchronized",
                response=(RESPONSE, (0x07,)),
            )
        )
        rows.append(
            Row(
                51,
                2,
                "Time and Date CTO - absolute time, unsynchronized",
                response=(RESPONSE, (0x07,)),
            )
        )
    rows.append(Row(52, 2, "Time Delay - fine", response=(RESPONSE, (0x07,))))
    rows.append(Row(60, 1, "Class Objects - class 0 data", request=(READ, tuple(_ALL))))
    if facts.events:
        for variation in (2, 3, 4):
            rows.append(
                Row(
                    60,
                    variation,
                    f"Class Objects - class {variation - 1} data",
                    request=(READ, tuple(_ALL + _COUNT)),
                )
            )
    if facts.unsolicited and facts.events:
        # What an unsolicited response carries: events, in the variations a
        # class poll is answered in, since it is built the same way. Binary
        # events stamped before the clock was set travel with relative time
        # behind a common time, as they do when polled.
        unsolicited = (UNSOLICITED_RESPONSE, tuple(_INDEXED))
        if served[Kind.BI]:
            rows.append(Row(2, 2, "Binary Input Event - with absolute time", response=unsolicited))
            rows.append(Row(2, 3, "Binary Input Event - with relative time", response=unsolicited))
        if served[Kind.BI] or served[Kind.DBI]:
            # Both kinds of binary event travel with relative time behind a
            # common time (D118).
            for variation, clock in ((1, "synchronized"), (2, "unsynchronized")):
                rows.append(
                    Row(
                        51,
                        variation,
                        f"Time and Date CTO - absolute time, {clock}",
                        response=(UNSOLICITED_RESPONSE, (0x07,)),
                    )
                )
        if served[Kind.DBI]:
            rows += [
                Row(
                    4,
                    variation,
                    f"Double-bit Binary Input Event - with {when} time",
                    response=unsolicited,
                )
                for variation, when in ((2, "absolute"), (3, "relative"))
            ]
        if served[Kind.CTR] and outstation.at_least(SubsetLevel.LEVEL_3):
            rows.append(Row(22, 1, "Counter Event - 32-bit with flag", response=unsolicited))
        if served[Kind.CTR] and not outstation.level2:
            rows.append(
                Row(
                    23,
                    facts.frozen_counter_event_variation,
                    "Frozen Counter Event - 32-bit with flag"
                    + (" and time" if facts.frozen_counter_event_variation == 5 else ""),
                    response=unsolicited,
                )
            )
        if 11 in facts.output_events:
            rows.append(Row(11, 2, "Binary Output Event - status with time", response=unsolicited))
        if 42 in facts.output_events:
            rows.append(Row(42, 3, _ANALOG_OUTPUT_EVENT_NAMES[3], response=unsolicited))
        if served[Kind.AI]:
            rows.append(
                Row(
                    32,
                    facts.analog_event_variation,
                    "Analog Input Event - as configured",
                    response=unsolicited,
                )
            )
    if facts.unsolicited:
        # Enabled and disabled by class. Listed only for a session that has
        # unsolicited responses on: with them off the enable request is
        # refused and nothing is sent.
        for variation in (2, 3, 4):
            for function in (ENABLE_UNSOLICITED, DISABLE_UNSOLICITED):
                rows.append(
                    Row(
                        60,
                        variation,
                        f"Class Objects - class {variation - 1} data",
                        request=(function, tuple(_ALL)),
                    )
                )
    if facts.indications_read:
        rows.append(
            Row(
                80,
                1,
                "Internal Indications - packed format",
                request=(READ, tuple(_RANGE)),
                response=(RESPONSE, (0x00,)),
            )
        )
    if facts.assign_class:
        rows += _assign_class_rows(outstation)
    rows.append(Row(80, 1, "Internal Indications - packed format", request=(WRITE, tuple(_RANGE))))
    # Function codes that carry no object: confirm, delay measurement, and the
    # two that depend on how the session was built. Enable and disable
    # unsolicited are not among them: a session that sends unsolicited
    # responses takes them by class, above, and one that sends none refuses
    # both (D21).
    codes = [0, 23]
    if facts.cold_restart:
        codes.append(13)
    if facts.time_write:
        codes.append(RECORD_CURRENT_TIME)
    # What configuration has turned off is not something the device answers.
    off = facts.disabled_functions
    return Implementation(
        rows=tuple(r for r in rows if r.request is None or r.request[0] not in off),
        function_codes=tuple(sorted(code for code in codes if code not in off)),
    )


def _tag(name: str) -> str:
    return f"{{{NAMESPACE}}}{name}"


def _add(parent: ElementTree.Element, items: Items) -> None:
    for item in items:
        if item is None:
            continue
        if isinstance(item, str):
            ElementTree.SubElement(parent, _tag(item))
            continue
        name, content = item
        child = ElementTree.SubElement(parent, _tag(name))
        if isinstance(content, (list, tuple)):
            _add(child, content)
        else:
            child.text = _text(content)


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _setting(
    name: str, capabilities: Items | None = None, current: Items | None = None
) -> tuple[str, list[Any]]:
    """One profile parameter: what the device can do, and how it is set now."""
    children: list[Any] = []
    if capabilities is not None:
        children.append(("capabilities", list(capabilities)))
    if current is not None:
        children.append(("currentValue", list(current)))
    return (name, children)


def _both(name: str, items: Items) -> tuple[str, list[Any]]:
    """A parameter whose capability and current value are the same thing."""
    return _setting(name, items, items)


def _value(name: str, value: Any) -> tuple[str, list[Any]]:
    return _setting(name, current=[("value", value)])


def _device(
    identity: Identity, facts: SessionFacts, controlled: Collection[Kind], level: int
) -> Items:
    additions = [
        # Claimed only where the implementation table lists the commands.
        *(
            ["Analog output commands in 32-bit (g41v1) and floating point (g41v3, g41v4)"]
            if Kind.AO in controlled
            else []
        ),
        "Frozen counters with time (g21v5) and frozen counter events (g23v5)",
        "Immediate freeze and freeze-and-clear, with and without acknowledgment",
        "Event objects read by group as well as by class",
        "Responses of several fragments, each confirmed",
    ]
    if facts.unsolicited:
        # Optional at this level, and listed only where it is switched on.
        additions.append("Unsolicited responses, enabled and disabled by class")
    return [
        _both("deviceFunction", ["outstation"]),
        _value("vendorName", identity.vendor),
        _value("deviceName", identity.device),
        _value("hardwareVersion", identity.hardware_version),
        _value("softwareVersion", identity.software()),
        _value("documentVersionNumber", identity.document_version),
        _both("dnpLevelSupported", [("outStation", [f"level{level}"])]),
        # No function block beyond the level is implemented; the element is
        # one the schema requires, so it is present and empty.
        _both("supportedFunctionBlocks", []),
        _both(
            "notableAdditions",
            [("notableAddition", text) for text in additions],
        ),
        _both(
            "configurationMethods",
            [("other", [("explanation", "Set in software when the outstation is constructed")])],
        ),
        _both("connectionsSupported", ["network"]),
    ]


def _network(identity: Identity, facts: SessionFacts) -> Items:
    return [
        _value("portName", "TCP listener"),
        _both("typeOfEndPoint", ["tcpListening"]),
        (
            _setting("ipAddress", current=[("address", identity.host)])
            if identity.host is not None
            else None
        ),
        _connection_establishment(identity),
        _setting(
            "tcpListenPort",
            [("range", [("minimum", 1), ("maximum", 65535)])],
            [("value", identity.port)] if identity.port is not None else None,
        ),
        _both("tcpKeepAliveTimer", ["timerDisabled"]),
        _both("multipleMasterConnections", ["notSupported"]),
        _both(
            "timeSynchronization",
            ["dnpLANProcedure", "dnpWriteTimeProcedure"] if facts.time_write else ["notSupported"],
        ),
    ]


#: The rule a TLS listener built here applies. It names no address: the
#: document is passed on, and the addresses are the site's.
_TLS_RULE = "Over TLS, a client certificate on an explicit allow-list is required"


def _connection_establishment(identity: Identity) -> tuple[str, list[Any]]:
    tls = ("other", [("explanation", _TLS_RULE)])
    filters: list[Any] = [identity.address_filter] if identity.address_filter is not None else []
    offered: list[Any] = ["allowsAll", *filters, tls]
    if not identity.tls:
        current: list[Any] = filters or ["allowsAll"]
    elif not filters:
        current = [tls]
    else:
        # currentValue is an xs:choice and holds one element, so one rule states both.
        rule = f"{_TLS_RULE}, and the {identity.address_filter} address filter applies"
        both = ("other", [("explanation", rule)])
        offered.append(both)
        current = [both]
    return _setting("tcpConnectionEstablishment", offered, current)


def _link(facts: SessionFacts) -> Items:
    return [
        _setting(
            "dataLinkAddress",
            [("range", [("minimum", 0), ("maximum", 65519)])],
            [("value", facts.outstation_address)],
        ),
        # Either is offered; which is in force is the session's. A session
        # built for one master validates every frame against it, and one
        # built for any master validates none.
        _setting(
            "sourceAddressValidation",
            ["never", "alwaysSingleAddress"],
            ["never" if facts.master_address is None else "alwaysSingleAddress"],
        ),
        _setting(
            "expectedSourceAddress",
            ["anyDataLinkAddress", ("range", [("minimum", 0), ("maximum", 65519)])],
            ["anyDataLinkAddress"]
            if facts.master_address is None
            else [("value", facts.master_address)],
        ),
        _both("selfAddressSupport", ["no"]),
        _both("sendsConfirmedUserDataFrames", ["never"]),
        _both("linkLayerConfirmTimeout", ["none"]),
        _both("maxDataLinkRetries", ["none"]),
        _setting(
            "maxTransmittedFrameSize", [("fixed", link.MAX_FRAME)], [("value", link.MAX_FRAME)]
        ),
        _setting("maxReceivedFrameSize", [("fixed", link.MAX_FRAME)], [("value", link.MAX_FRAME)]),
    ]


def _application(
    facts: SessionFacts, controlled: Collection[Kind], statuses: Sequence[int]
) -> Items:
    configurable = [("configurableOther", [("description", "Set when the session is constructed")])]
    whole = [
        (
            "variable",
            [("explanation", "As many as fit a request whose echo also fits a response fragment")],
        )
    ]
    return [
        _setting("maxTransmittedFragmentSize", configurable, [("value", facts.max_response)]),
        _setting("maxReceivedFragmentSize", configurable, [("value", facts.max_request)]),
        _both("fragmentTimeout", ["none"]),
        _both("maxObjectsInCROBControlRequest", whole) if Kind.BO in controlled else None,
        _both("maxObjectsInAnalogOutputControlRequest", whole) if Kind.AO in controlled else None,
        _both(
            "supportsMixedObjectGroupsInControlRequest",
            ["yes" if facts.controls else "notApplicable"],
        ),
        (
            _setting("controlStatusCodesSupported", [f"code{code}" for code in statuses])
            if facts.controls
            else None
        ),
    ]


def _outstation(facts: SessionFacts, level: SubsetLevel) -> Items:
    capacity = facts.event_capacity
    return [
        (
            _setting(
                "applicationLayerConfirmTimeout",
                [("configurableOther", [("description", "Any period, set in software")])],
                [("value", round(facts.confirm_timeout * 1000))],
            )
            if facts.confirm_timeout is not None
            else _both("applicationLayerConfirmTimeout", ["none"])
        ),
        _both("timeSyncRequired", ["never"]),
        _both("deviceTroubleBit", ["neverUsed"]),
        _both("fileHandleTimeout", ["notApplicable"]),
        _both("eventBufferOverflowBehavior", ["discardOldest"]) if facts.events else None,
        (
            _setting(
                "eventBufferOrganization",
                [
                    (
                        "perClass",
                        [
                            (
                                name,
                                [
                                    (
                                        "configurableOther",
                                        [("description", "Any size of one or more")],
                                    )
                                ],
                            )
                            for name in ("class1", "class2", "class3")
                        ],
                    )
                ],
                [
                    (
                        "perClass",
                        [
                            ("class1Value", capacity),
                            ("class2Value", capacity),
                            ("class3Value", capacity),
                        ],
                    )
                ],
            )
            if capacity is not None
            else None
        ),
        _both("sendsMultiFragmentResponses", ["yes"]),
        _setting(
            "requestsLastFragmentConfirmation",
            [
                (
                    "sometimes",
                    [
                        (
                            "explanation",
                            "When the final fragment carries events, or ends a response of "
                            "more than one fragment",
                        )
                    ],
                )
            ],
        ),
        # A deadband a master writes lasts until the outstation restarts. The
        # element is stated where a master can write deadbands, so that an empty
        # list is read as "none" and not as "not stated".
        _setting("settingsPreservedThroughDeviceRestart", [], [])
        if level >= SubsetLevel.LEVEL_4
        else None,
        _both("configurationSignatureSupported", ["notSupported"]),
        _both(
            "requestsApplicationConfirmation",
            [("eventResponses", ["yes"]), ("nonFinalFragments", ["yes"])],
        ),
        _both("supportsDNP3ClockManagement", ["no"]),
    ]


def _unsolicited(facts: SessionFacts) -> Items:
    """Whether the outstation reports unasked, and how it is set to.

    Supported, and configurable, is true of every session: the capability is
    the library's. Whether it is on is this session's. The settings that only
    mean something when it is on are stated only then: where the responses
    go, how long one waits to be confirmed, and how often it is sent again.
    """
    supports = _setting(
        "supportsUnsolicitedReporting",
        [("supported", ["yes"]), "configurable"],
        ["on" if facts.unsolicited else "off"],
    )
    if not facts.unsolicited:
        return [supports]
    configurable = [("configurableOther", [("description", "Set when the session is constructed")])]
    retries = facts.unsolicited_retries
    if retries is None:
        current: Items = ["infinite"]
    elif retries == 0:
        current = ["none"]
    else:
        current = [("value", retries)]
    return [
        supports,
        _setting(
            "masterDataLinkAddress",
            [("range", [("minimum", 0), ("maximum", 65519)])],
            [("value", facts.master_address)],
        ),
        _setting(
            "unsolicitedResponseConfirmationTimeout",
            configurable,
            [("value", round(facts.unsolicited_confirm_timeout * 1000))],
        ),
        # A number of retries or none at all is the caller's to choose, and
        # no limit is one of the choices, as the standard requires it to be.
        _setting("maxUnsolicitedRetries", [*configurable, "infinite"], current),
    ]


def _performance(facts: SessionFacts) -> Items:
    return [
        _setting(
            "outstationSetsIIN14",
            ["never", "atStartup"],
            ["atStartup"] if facts.asks_for_time else ["never"],
        )
    ]


def _variation(number: int) -> list[str]:
    return [_NUMBER_WORDS[number]]


def _class_0(points: Sequence[Point]) -> list[str]:
    """How a group answers class 0: always, never, or differently per point."""
    included = {point.in_class_0 for point in points}
    if included == {True}:
        return ["always"]
    if included == {False}:
        return ["never"]
    return ["basedOnPointIndex"]


def _output_class_0(outstation: DerOutstation, points: Sequence[Point]) -> list[str]:
    """How an output group answers class 0: the outputs that have a class are in it."""
    reporting = {outstation.in_class_0(point.kind, point.index) for point in points}
    if reporting == {True}:
        return ["always"]
    if reporting == {False}:
        return ["never"]
    return ["basedOnPointIndex"]


def _select_timeout(facts: SessionFacts) -> tuple[str, list[Any]]:
    return _setting(
        "maxTimeBetweenSelectAndOperate",
        [("configurableOther", [("description", "Any number of seconds, set in software")])],
        [("value", round(facts.select_timeout))],
    )


def _database(
    served: dict[Kind, list[Point]], facts: SessionFacts, outstation: DerOutstation
) -> Items:
    groups: list[Any] = []
    level2 = outstation.level2
    frozen = outstation.default_variation(21)
    reports = {Kind.BO: 11 in facts.output_events, Kind.AO: 42 in facts.output_events}

    def output_class_0(kind: Kind) -> list[str]:
        # Class 0 membership is the outstation's, whichever event groups a read
        # may name (D115).
        return _output_class_0(outstation, served[kind])

    if served[Kind.BI]:
        groups.append(
            (
                "binaryInputGroup",
                [
                    (
                        "configuration",
                        [
                            _both("defaultStaticVariation", _variation(2)),
                            _both(
                                "defaultEventVariation", _variation(facts.binary_event_variation)
                            ),
                            _both("eventReportingMode", ["allEvents"]),
                            _both("class0ResponseMode", _class_0(served[Kind.BI])),
                        ],
                    )
                ],
            )
        )
    if served[Kind.DBI]:
        groups.append(
            (
                "doubleBitInputGroup",
                [
                    (
                        "configuration",
                        [
                            _both("defaultStaticVariation", _variation(2)),
                            _both(
                                "defaultEventVariation", _variation(facts.binary_event_variation)
                            ),
                            _both("eventReportingMode", ["allEvents"]),
                            _both("class0ResponseMode", _class_0(served[Kind.DBI])),
                        ],
                    )
                ],
            )
        )
    if served[Kind.BO]:
        ignored = "Pulse times are accepted and ignored: every output behaves as latched"
        groups.append(
            (
                "binaryOutputGroup",
                [
                    (
                        "configuration",
                        [
                            _setting(
                                "minimumPulseTime",
                                [("note", ignored), ("fixed", 0)],
                                [("fixed", 0)],
                            ),
                            _setting(
                                "maximumPulseTime",
                                [("note", ignored), ("fixed", 65535)],
                                [("fixed", 65535)],
                            ),
                            _both("class0ResponseMode", output_class_0(Kind.BO)),
                            _both("outputCommandEventObjects", ["never"]),
                            _both("defaultStaticVariation", _variation(2)),
                            *(
                                [
                                    _both("defaultEventVariation", _variation(2)),
                                    _both("changeEventReportingMode", ["allEvents"]),
                                ]
                                if reports[Kind.BO]
                                else []
                            ),
                            _select_timeout(facts),
                        ],
                    )
                ],
            )
        )
    if served[Kind.CTR]:
        # A flag change raises a counter event from Level 3, and a value change
        # does only for a counter whose event policy turns it on (D124).
        value_events = _value_change_reporting(outstation, served[Kind.CTR])
        counter_events = (
            [
                _both("defaultCounterEventVariation", _variation(1)),
                _both("counterEventReportingMode", ["allEvents"]),
            ]
            if outstation.at_least(SubsetLevel.LEVEL_3)
            else []
        )
        groups.append(
            (
                "counterGroup",
                [
                    (
                        "configuration",
                        [
                            _both("defaultCounterStaticVariation", _variation(1)),
                            *counter_events[:1],
                            _both("counterClass0ResponseMode", ["always"]),
                            *counter_events[1:],
                            _both("defaultFrozenCounterStaticVariation", _variation(frozen)),
                            *(
                                []
                                if level2
                                else [
                                    _both(
                                        "defaultFrozenCounterEventVariation",
                                        _variation(facts.frozen_counter_event_variation),
                                    )
                                ]
                            ),
                            _both("frozenCounterClass0ResponseMode", ["always"]),
                            *(
                                []
                                if level2
                                else [_both("frozenCounterEventReportingMode", ["allEvents"])]
                            ),
                            _both("counterRollOver", ["thirtyTwoBits"]),
                            _setting(
                                "countersFrozen",
                                [
                                    "masterRequest" if facts.freezes else None,
                                    "localFreezeWithoutTimeOfDay",
                                ],
                                ["localFreezeWithoutTimeOfDay"],
                            ),
                            value_events,
                        ],
                    )
                ],
            )
        )
    if served[Kind.AI]:
        groups.append(
            (
                "analogInputGroup",
                [
                    (
                        "configuration",
                        [
                            _both("defaultStaticVariation", _variation(1)),
                            _both(
                                "defaultEventVariation", _variation(facts.analog_event_variation)
                            ),
                            _both(
                                "analogEventReportingMode",
                                [
                                    "mostRecentEventTimeValue"
                                    if facts.analog_latest_only
                                    else "allEvents"
                                ],
                            ),
                            _both("analogInputClass0ResponseMode", _class_0(served[Kind.AI])),
                            _setting(
                                "analogDeadbandAssignments",
                                (["configurableViaDNP3"] if outstation.at_least(4) else [])
                                + ["configurableViaOtherMeans"],
                                (
                                    ["configurableViaDNP3"]
                                    if outstation.at_least(4)
                                    else ["configurableViaOtherMeans"]
                                ),
                            ),
                            _both("analogDeadbandAlgorithm", ["simple"]),
                        ],
                    )
                ],
            )
        )
    if served[Kind.AO]:
        groups.append(
            (
                "analogOutputGroup",
                [
                    (
                        "configuration",
                        [
                            _both(
                                "defaultStaticVariation",
                                _variation(outstation.default_variation(40)),
                            ),
                            _both("class0ResponseMode", output_class_0(Kind.AO)),
                            _both("outputCommandEventObjects", ["never"]),
                            *(
                                [
                                    _both("defaultChangeEventVariation", _variation(3)),
                                    _both("changeEventReportingMode", ["allEvents"]),
                                ]
                                if reports[Kind.AO]
                                else []
                            ),
                            _select_timeout(facts),
                        ],
                    )
                ],
            )
        )
    return groups


def _table(table: Implementation) -> Items:
    entries: list[Any] = []
    for row in table.rows:
        entry: list[Any] = [
            ("objectGroup", row.group),
            ("variation", row.variation),
            ("description", row.description),
        ]
        for name, part in (("request", row.request), ("response", row.response)):
            if part is not None:
                function, qualifiers = part
                entry.append(
                    (
                        name,
                        [("functionCode", function)] + [("qualifierCode", q) for q in qualifiers],
                    )
                )
        entries.append(("supportedVariation", entry))
    for function in table.function_codes:
        entries.append(("supportedFunctionCode", [("request", [("functionCode", function)])]))
    return [("table", entries)]


def _names(point: Point) -> list[Any]:
    """A point's name, and its description where the name is only the start of one.

    The tables give some points a sentence or three. The profile has a short
    name and a description, so the first sentence is the name and the whole
    text the description.
    """
    text = " ".join(point.name.split())
    head = text.split(". ", maxsplit=1)[0].rstrip(".")
    items: list[Any] = [("index", point.index), ("name", head)]
    if head != text.rstrip("."):
        items.append(("description", text))
    return items


def _states(point: Point) -> list[Any]:
    if point.states is None:
        return []
    return [("nameState0", point.states[0]), ("nameState1", point.states[1])]


def _included(point: Point) -> str:
    return "always" if point.in_class_0 else "never"


def _scaling(point: Point) -> list[Any]:
    items: list[Any] = []
    if point.offset:
        items.append(("scaleOffset", point.offset))
    if point.multiplier is not None:
        items.append(("scaleFactor", point.multiplier))
    if point.units and point.units.lower() not in ("none", "n/a"):
        items.append(("units", point.units))
    return items


def _points(
    served: dict[Kind, list[Point]],
    facts: SessionFacts,
    outstation: DerOutstation,
    controllable: Callable[[Point], bool] | None = None,
) -> Items:
    definition = ("configuration", [("pointListDefinition", ["fixed"])])
    lists: list[Any] = []

    def section(name: str, element: str, kind: Kind, describe: Any) -> None:
        if served[kind]:
            points = [(element, describe(point)) for point in served[kind]]
            lists.append((name, [definition, ("dataPoints", points)]))

    def event_class(point: Point) -> str:
        # The class in force, which an event policy may have set, and not
        # the tables' default for the point.
        return _CLASS_WORDS[outstation.event_class(point.kind, point.index)]

    def output_class_0(point: Point) -> str:
        # An output is in class 0 where it has a class, class 0 included (D115).
        return "always" if outstation.in_class_0(point.kind, point.index) else "never"

    def accepts_control(point: Point) -> bool:
        return facts.controls and (controllable is None or controllable(point))

    def binary_input(point: Point) -> list[Any]:
        return [
            *_names(point),
            ("changeEventClass", event_class(point)),
            ("includedInClass0Response", _included(point)),
            *_states(point),
        ]

    def double_bit_input(point: Point) -> list[Any]:
        return [
            *_names(point),
            ("changeEventClass", event_class(point)),
            ("includedInClass0Response", _included(point)),
        ]

    def binary_output(point: Point) -> list[Any]:
        operations = (
            [
                "supportSelectOperate",
                "supportDirectOperate",
                "supportDirectOperateNoAck",
                "supportPulseOn",
                "supportPulseOff",
                "supportLatchOn",
                "supportLatchOff",
                "supportTrip",
                "supportClose",
            ]
            if accepts_control(point)
            else []
        )
        return [
            *_names(point),
            ("changeEventClass", event_class(point)),
            ("commandEventClass", "none"),
            ("includedInClass0Response", output_class_0(point)),
            ("supportedControlOperations", operations),
            *_states(point),
        ]

    def counter(point: Point) -> list[Any]:
        items: list[Any] = [
            *_names(point),
            ("countersIncludedInClass0", _included(point)),
            (
                "counterEventClass",
                event_class(point) if outstation.at_least(SubsetLevel.LEVEL_3) else "none",
            ),
            ("frozenCounterExists", point.frozen),
        ]
        if point.frozen:
            items += [
                ("frozenCountersIncludedInClass0", _included(point)),
                ("frozenCounterEventClass", event_class(point)),
            ]
        if outstation.at_least(SubsetLevel.LEVEL_3):
            reports = outstation.counter_deadband(point.index) is not None
            items.append(("reportCounterValueChangeEvents", ["yes" if reports else "no"]))
        return items

    def analog_input(point: Point) -> list[Any]:
        items: list[Any] = [
            *_names(point),
            ("changeEventClass", event_class(point)),
            ("includedInClass0Response", _included(point)),
        ]
        if point.minimum is not None and point.maximum is not None:
            items += [
                ("minIntegerTransmittedValue", int(point.minimum)),
                ("maxIntegerTransmittedValue", int(point.maximum)),
            ]
        items += _scaling(point)
        if outstation.event_class(point.kind, point.index):
            # The deadband in force, in transmitted units like the range
            # above. A point that reports no events has none to state.
            items.append(("dnpData", [("deadband", outstation.deadband(point.index))]))
        return items

    def analog_output(point: Point) -> list[Any]:
        operations = (
            ["supportSelectOperate", "supportDirectOperate", "supportDirectOperateNoAck"]
            if accepts_control(point)
            else []
        )
        items: list[Any] = [
            *_names(point),
            ("changeEventClass", event_class(point)),
            ("commandEventClass", "none"),
            ("includedInClass0Response", output_class_0(point)),
            ("supportedControlOperations", operations),
        ]
        if point.minimum is not None:
            items.append(("minTransmittedValue", point.minimum))
        if point.maximum is not None:
            items.append(("maxTransmittedValue", point.maximum))
        return items + _scaling(point)

    section("binaryInputPoints", "binaryInput", Kind.BI, binary_input)
    section("doubleBitInputPoints", "doubleBitInput", Kind.DBI, double_bit_input)
    section("binaryOutputPoints", "binaryOutput", Kind.BO, binary_output)
    section("counterPoints", "counter", Kind.CTR, counter)
    section("analogInputPoints", "analogInput", Kind.AI, analog_input)
    section("analogOutputPoints", "analogOutput", Kind.AO, analog_output)
    return lists


#: The command statuses an outstation built here can answer with on its own
#: account: the session's select checks and its refusal of a request that carries a
#: status of its own, and the builder's refusals. A binding
#: may return any other status the standard defines, and that is the binding's
#: to state.
_OWN_STATUSES = (
    CommandStatus.TIMEOUT,
    CommandStatus.NO_SELECT,
    CommandStatus.FORMAT_ERROR,
    CommandStatus.NOT_SUPPORTED,
    CommandStatus.OUT_OF_RANGE,
)


def _controlled(
    facts: SessionFacts,
    served: dict[Kind, list[Point]],
    controllable: Callable[[Point], bool] | None,
) -> frozenset[Kind]:
    """The output types whose commands the document offers."""
    if not facts.controls:
        return frozenset()
    if controllable is None:
        return frozenset(kind for kind in _OUTPUT_KINDS if served[kind])
    return frozenset(
        kind for kind in _OUTPUT_KINDS if any(controllable(point) for point in served[kind])
    )


def build(
    outstation: DerOutstation,
    session: Session,
    identity: Identity | None = None,
    *,
    statuses: Sequence[CommandStatus] = (),
    controllable: Callable[[Point], bool] | None = None,
    today: datetime.date | None = None,
) -> ElementTree.Element:
    """The Device Profile document for an outstation and the session serving it.

    Args:
        outstation: What is served: the points, each one's scaling, and the
            event class and deadband in force for it.
        session: How it is served: addresses, fragment sizes, timeouts, and
            which of time, freezes, controls and events it was given.
        identity: The vendor, device and version strings, and where it listens.
        statuses: Command statuses the caller's bindings can return, beyond the
            ones the session and builder answer with themselves.
        controllable: Which served outputs accept a control, for a caller whose
            bindings refuse some of them. An output it rejects lists no control
            operations, and when it rejects every one the document offers no
            control at all, as for a read-only outstation. None means every
            output accepts the controls its type does. A type whose every
            output it rejects lists none of its commands.
        today: The date written into the revision history.
    """
    identity = identity or Identity()
    facts = session.facts
    if outstation.read_only:
        # The document describes what a master may ask of this outstation, and
        # a read-only one offers no control, though it answers one out loud.
        facts = replace(facts, controls=False)
    served = _served(outstation)
    controlled = _controlled(facts, served, controllable)
    if not controlled:
        facts = replace(facts, controls=False)
    codes = sorted({int(status) for status in (*_OWN_STATUSES, *statuses)} - {0})

    ElementTree.register_namespace("", NAMESPACE)
    ElementTree.register_namespace("xsi", _XSI)
    root = ElementTree.Element(
        _tag("DNP3DeviceProfileDocument"),
        {
            "schemaVersion": SCHEMA_VERSION,
            f"{{{_XSI}}}schemaLocation": f"{NAMESPACE} {SCHEMA_FILE}",
        },
    )
    header = ElementTree.SubElement(root, _tag("documentHeader"))
    _add(
        header,
        [
            ("documentName", f"{identity.device} Device Profile"),
            (
                "documentDescription",
                "Capabilities and current configuration, generated from the running outstation",
            ),
            ("documentType", "Both"),
        ],
    )
    revision = ElementTree.SubElement(
        header, _tag("revisionHistory"), {"version": str(identity.document_version)}
    )
    _add(
        revision,
        [
            ("date", (today or datetime.date.today()).isoformat()),
            ("author", identity.author),
            ("reason", "Generated"),
        ],
    )

    device = ElementTree.SubElement(root, _tag("referenceDevice"))
    _add(
        device,
        [
            (
                "configuration",
                [
                    ("deviceConfig", _device(identity, facts, controlled, int(outstation.level))),
                    ("networkConfig", _network(identity, facts)),
                    ("linkConfig", _link(facts)),
                    ("applConfig", _application(facts, controlled, codes)),
                    ("outstationConfig", _outstation(facts, outstation.level)),
                    ("unsolicitedConfig", _unsolicited(facts)),
                    ("outstationPerformance", _performance(facts)),
                ],
            ),
            ("database", _database(served, facts, outstation)),
            (
                "implementationTable",
                _table(implementation(outstation, facts, controlled=controlled)),
            ),
            ("dataPointsList", _points(served, facts, outstation, controllable)),
        ],
    )
    return root


def render(root: ElementTree.Element) -> str:
    """The document as text, with the declaration and stylesheet reference.

    The stylesheet instruction is what lets a browser, or any XSLT processor,
    show the profile in the Users Group's own layout when the stylesheet sits
    beside the file.
    """
    ElementTree.indent(root, space="  ")
    body = ElementTree.tostring(root, encoding="unicode")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<?xml-stylesheet type="text/xsl" href="{STYLESHEET_FILE}"?>\n'
        f"{body}\n"
    )
