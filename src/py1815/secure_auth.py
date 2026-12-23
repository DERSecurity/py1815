"""DNP3 Secure Authentication version 5 for an outstation (IEEE 1815-2012 clause 7).

The outstation side of SAv5: the challenger state machine of Table 7-8, the
responder procedure of 7.5.3, Aggressive Mode, session key status and session
key change under a pre-shared update key (7.5.5.2 to 7.5.5.4), the security
statistics of Table 7-6 with their event thresholds (7.6.1.4.2), and the
corrections of TB2016-002 section 3.1.

What it does not do: change update keys or user status remotely (g120v8 and
g120v10 to g120v15, 7.5.5.5 and 7.5.5.6). The standard permits a device that
does not (7.6.1.4.9); the update keys are pre-shared, and a request to change
one is answered with an error (D130). Without an authority there are no roles
to enforce (7.5.5.7), so every configured user may perform every critical
function. It does not send Aggressive Mode responses or ask for an Aggressive
Mode confirmation, which are the outstation's options.

This module does no I/O. It takes request fragments and returns what to send
and what the session should act on, with time from an injected clock. The
session owns the octets on the wire (D129).

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import hmac
import logging
import secrets
import struct
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum

from py1815.application import (
    IIN,
    AppControl,
    FunctionCode,
    build_response,
)
from py1815.keywrap import KeyWrapError, unwrap
from py1815.objects import encode_time
from py1815.observers import ObserverGuard

logger = logging.getLogger(__name__)

#: Object group 120, authentication; 121, security statistics; 122, their events.
GROUP_AUTHENTICATION = 120
GROUP_SECURITY_STATISTIC = 121
GROUP_SECURITY_STATISTIC_EVENT = 122

#: The qualifiers group 120 travels with: a one-octet count (A.45.3.2.3,
#: A.45.4.2.3) and a one-octet count of objects each prefixed with a two-octet
#: size (A.45.1.2.3 and the notes of the other variable-length variations).
_QUALIFIER_COUNT = 0x07
_QUALIFIER_SIZED = 0x5B

#: The reserved user numbers (A.45.1.2.2, Table 7-11).
USER_UNKNOWN = 0
USER_DEFAULT = 1

#: Challenge data limits, in octets (A.45.1.2.2 as amended by TB2016-002 3.1.1.4).
MIN_CHALLENGE_DATA = 4
MAX_CHALLENGE_DATA = 64

#: The fewest octets a session key or an update key has (7.6.1.3.1, 7.6.1.3.2).
MIN_KEY_SIZE = 16
#: The most octets a session key has here; the key length field of g120v6
#: names the length of each of the two (A.45.6.2.2).
MAX_KEY_SIZE = 64


class MacAlgorithm(IntEnum):
    """MAC algorithm codes (A.45.1.2.2). The ones this outstation can use."""

    HMAC_SHA1_10 = 2
    HMAC_SHA256_8 = 3
    HMAC_SHA256_16 = 4
    HMAC_SHA1_8 = 5


#: Hash and truncated length of each algorithm (7.6.1.1.1, 7.6.1.1.2).
_MAC: dict[MacAlgorithm, tuple[str, int]] = {
    MacAlgorithm.HMAC_SHA1_10: ("sha1", 10),
    MacAlgorithm.HMAC_SHA256_8: ("sha256", 8),
    MacAlgorithm.HMAC_SHA256_16: ("sha256", 16),
    MacAlgorithm.HMAC_SHA1_8: ("sha1", 8),
}


class KeyWrapAlgorithm(IntEnum):
    """Key wrap algorithm codes (A.45.5.2.2)."""

    AES_128 = 1
    AES_256 = 2


class KeyStatus(IntEnum):
    """Session key status codes (A.45.5.2.2)."""

    OK = 1
    NOT_INIT = 2
    COMM_FAIL = 3
    AUTH_FAIL = 4


class ErrorCode(IntEnum):
    """Authentication error codes (A.45.7.2.2) this outstation sends."""

    AUTHENTICATION_FAILED = 1
    AGGRESSIVE_MODE_NOT_SUPPORTED = 4
    MAC_NOT_SUPPORTED = 5
    UPDATE_KEY_METHOD_NOT_PERMITTED = 8
    UNKNOWN_USER = 11


class Statistic(IntEnum):
    """Security statistic indexes (Table 7-6)."""

    UNEXPECTED_MESSAGES = 0
    AUTHORIZATION_FAILURES = 1
    AUTHENTICATION_FAILURES = 2
    REPLY_TIMEOUTS = 3
    REKEYS_DUE_TO_AUTH_FAILURE = 4
    TOTAL_MESSAGES_SENT = 5
    TOTAL_MESSAGES_RECEIVED = 6
    CRITICAL_MESSAGES_SENT = 7
    CRITICAL_MESSAGES_RECEIVED = 8
    DISCARDED_MESSAGES = 9
    ERROR_MESSAGES_SENT = 10
    ERROR_MESSAGES_RECEIVED = 11
    SUCCESSFUL_AUTHENTICATIONS = 12
    SESSION_KEY_CHANGES = 13
    FAILED_SESSION_KEY_CHANGES = 14
    UPDATE_KEY_CHANGES = 15
    FAILED_UPDATE_KEY_CHANGES = 16
    REKEYS_DUE_TO_RESTARTS = 17


#: The default event threshold of each statistic (Table 7-6).
DEFAULT_THRESHOLDS: Mapping[Statistic, int] = {
    Statistic.UNEXPECTED_MESSAGES: 3,
    Statistic.AUTHORIZATION_FAILURES: 5,
    Statistic.AUTHENTICATION_FAILURES: 5,
    Statistic.REPLY_TIMEOUTS: 3,
    Statistic.REKEYS_DUE_TO_AUTH_FAILURE: 3,
    Statistic.TOTAL_MESSAGES_SENT: 100,
    Statistic.TOTAL_MESSAGES_RECEIVED: 100,
    Statistic.CRITICAL_MESSAGES_SENT: 100,
    Statistic.CRITICAL_MESSAGES_RECEIVED: 100,
    Statistic.DISCARDED_MESSAGES: 10,
    Statistic.ERROR_MESSAGES_SENT: 2,
    Statistic.ERROR_MESSAGES_RECEIVED: 10,
    Statistic.SUCCESSFUL_AUTHENTICATIONS: 100,
    Statistic.SESSION_KEY_CHANGES: 10,
    Statistic.FAILED_SESSION_KEY_CHANGES: 5,
    Statistic.UPDATE_KEY_CHANGES: 1,
    Statistic.FAILED_UPDATE_KEY_CHANGES: 1,
    Statistic.REKEYS_DUE_TO_RESTARTS: 3,
}

#: The request function codes Table 7-7 marks MANDATORY critical.
MANDATORY_CRITICAL_FUNCTIONS = frozenset(
    {
        FunctionCode.WRITE,
        FunctionCode.SELECT,
        FunctionCode.OPERATE,
        FunctionCode.DIRECT_OPERATE,
        FunctionCode.DIRECT_OPERATE_NR,
        FunctionCode.COLD_RESTART,
        FunctionCode.WARM_RESTART,
        FunctionCode.INITIALIZE_APPLICATION,
        FunctionCode.START_APPLICATION,
        FunctionCode.STOP_APPLICATION,
        FunctionCode.SAVE_CONFIGURATION,
        FunctionCode.ENABLE_UNSOLICITED,
        FunctionCode.DISABLE_UNSOLICITED,
        FunctionCode.RECORD_CURRENT_TIME,
        FunctionCode.OPEN_FILE,
        FunctionCode.CLOSE_FILE,
        FunctionCode.DELETE_FILE,
        FunctionCode.GET_FILE_INFO,
        FunctionCode.AUTHENTICATE_FILE,
        FunctionCode.ABORT_FILE,
        FunctionCode.ACTIVATE_CONFIG,
    }
)

#: Request functions Table 7-7 marks optional, which a configuration may add.
#: CONFIRM is left out: an outstation that treats a confirm as critical puts its
#: challenge in the response being confirmed (7.5.2.3.2 e), which this one does
#: not do, and a separate challenge collides with that response (Figure 7-25).
OPTIONAL_CRITICAL_FUNCTIONS = frozenset(
    {
        FunctionCode.READ,
        FunctionCode.IMMED_FREEZE,
        FunctionCode.IMMED_FREEZE_NR,
        FunctionCode.FREEZE_CLEAR,
        FunctionCode.FREEZE_CLEAR_NR,
        FunctionCode.FREEZE_AT_TIME,
        FunctionCode.FREEZE_AT_TIME_NR,
        FunctionCode.INITIALIZE_DATA,
        FunctionCode.ASSIGN_CLASS,
        FunctionCode.DELAY_MEASURE,
    }
)

#: Defaults of the configurable values of 7.6.1.4. The expected session key
#: change interval and count are twice the master's defaults of 15 minutes and
#: 1000 messages, as 7.6.1.4.5 recommends.
DEFAULT_REPLY_TIMEOUT = 2.0
DEFAULT_KEY_CHANGE_INTERVAL = 1800.0
DEFAULT_KEY_CHANGE_COUNT = 2000
DEFAULT_MAX_KEY_STATUS_REQUESTS = 5
#: Within the 4 to 64 octets of TB2016-002 3.1.1.4, and no longer than masters
#: that bound the length at 16 accept (D131).
DEFAULT_CHALLENGE_DATA = 16


@dataclass(frozen=True)
class SecureAuthUser:
    """One user of the outstation: its number and its pre-shared update key."""

    number: int
    #: 16 octets for AES-128 key wrap, 32 for AES-256 (7.6.1.2.1, 7.6.2.2.1).
    update_key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not USER_DEFAULT <= self.number <= 0xFFFF:
            raise ValueError(f"user number is {self.number}; a user is 1 to 65535")
        if len(self.update_key) not in (16, 32):
            raise ValueError(
                f"the update key of user {self.number} is {len(self.update_key)} octets; "
                "it is 16 (AES-128 key wrap) or 32 (AES-256 key wrap)"
            )

    @property
    def key_wrap(self) -> KeyWrapAlgorithm:
        """Return the key wrap algorithm the update key's length selects."""
        return KeyWrapAlgorithm.AES_128 if len(self.update_key) == 16 else KeyWrapAlgorithm.AES_256


@dataclass(frozen=True)
class SecureAuthConfig:  # pylint: disable=too-many-instance-attributes
    """The settings of 7.6.1.4 for one association."""

    users: tuple[SecureAuthUser, ...]
    #: Whether a master may authenticate a request in Aggressive Mode (7.6.1.4.7).
    aggressive_mode: bool = True
    #: The MAC algorithm named in challenges and session key status. HMAC-SHA-256
    #: truncated to 16 octets is the default (7.6.1.1.2).
    mac_algorithm: MacAlgorithm = MacAlgorithm.HMAC_SHA256_16
    #: Seconds a challenge waits for its reply (7.6.1.4.1).
    reply_timeout: float = DEFAULT_REPLY_TIMEOUT
    #: Seconds and authenticated messages after which session keys that were
    #: not changed are invalidated (7.6.1.4.5). None disables the interval.
    key_change_interval: float | None = DEFAULT_KEY_CHANGE_INTERVAL
    key_change_count: int = DEFAULT_KEY_CHANGE_COUNT
    #: Key status requests per user within the interval before a human is
    #: alerted (7.6.1.4.6).
    max_key_status_requests: int = DEFAULT_MAX_KEY_STATUS_REQUESTS
    #: Octets of pseudo-random challenge data in a challenge and a key status.
    challenge_data: int = DEFAULT_CHALLENGE_DATA
    #: Optional request functions (Table 7-7) also treated as critical.
    extra_critical: frozenset[int] = frozenset()
    #: Event threshold of each statistic; missing ones take Table 7-6's default.
    thresholds: Mapping[Statistic, int] = field(default_factory=dict)
    #: The association ID carried by error objects (A.45.7.2.2).
    association_id: int = 0

    def __post_init__(self) -> None:
        if not self.users:
            raise ValueError("secure authentication needs at least one user")
        numbers = [user.number for user in self.users]
        if len(set(numbers)) != len(numbers):
            raise ValueError("secure authentication users have distinct numbers")
        if not 0.1 <= self.reply_timeout <= 120.0:
            raise ValueError(
                f"reply_timeout is {self.reply_timeout}; it is 0.1 to 120 seconds (7.6.1.4.1)"
            )
        if self.key_change_interval is not None and not (
            0 < self.key_change_interval <= 7 * 24 * 3600
        ):
            raise ValueError(
                f"key_change_interval is {self.key_change_interval}; it is up to one week "
                "(7.6.1.4.3), or None to use the count alone"
            )
        if not 1 <= self.key_change_count <= 0x7FFFFFFF:
            raise ValueError(
                f"key_change_count is {self.key_change_count}; it is at least 1 (7.6.1.4.4)"
            )
        if not 2 <= self.max_key_status_requests <= 255:
            raise ValueError(
                f"max_key_status_requests is {self.max_key_status_requests}; it is 2 to 255 "
                "(7.6.1.4.6)"
            )
        if not MIN_CHALLENGE_DATA <= self.challenge_data <= MAX_CHALLENGE_DATA:
            raise ValueError(
                f"challenge_data is {self.challenge_data}; it is {MIN_CHALLENGE_DATA} to "
                f"{MAX_CHALLENGE_DATA} octets (TB2016-002 3.1.1.4)"
            )
        stray = set(self.extra_critical) - {int(f) for f in OPTIONAL_CRITICAL_FUNCTIONS}
        if stray:
            raise ValueError(
                f"extra_critical names function 0x{min(stray):02X}; only the optional "
                "functions of Table 7-7 can be added"
            )
        for statistic, threshold in self.thresholds.items():
            if not 1 <= threshold <= 0xFFFF:
                raise ValueError(
                    f"the threshold of statistic {int(statistic)} is {threshold}; "
                    "it is 1 to 65535 (7.6.1.4.2)"
                )
        if not 0 <= self.association_id <= 0xFFFF:
            raise ValueError(f"association_id is {self.association_id}; it is 0 to 65535")

    @property
    def critical_functions(self) -> frozenset[int]:
        """Return the request functions challenged: Table 7-7's mandatory ones and any added."""
        return frozenset(int(f) for f in MANDATORY_CRITICAL_FUNCTIONS) | frozenset(
            self.extra_critical
        )


class SecurityEventKind(IntEnum):
    """What a :class:`SecurityEvent` reports."""

    UNEXPECTED_MESSAGE = 1
    AUTHENTICATION_FAILED = 2
    REPLY_TIMEOUT = 3
    ERROR_RECEIVED = 4
    SESSION_KEYS_CHANGED = 5
    SESSION_KEY_CHANGE_FAILED = 6
    SESSION_KEYS_EXPIRED = 7
    KEY_STATUS_REQUESTS_EXCEEDED = 8
    AUTHENTICATION_FAILURES_EXCEEDED = 9
    REKEYS_EXCEEDED = 10
    COMMUNICATIONS_FAILED = 11
    UPDATE_KEY_CHANGE_REFUSED = 12
    AGGRESSIVE_MODE_REFUSED = 13


@dataclass(frozen=True)
class SecurityEvent:
    """One event the standard has an outstation log or bring to a human (7.5.2.2, 7.6.1.4.6)."""

    kind: SecurityEventKind
    #: The user the event concerns, or 0 when none is known.
    user: int
    detail: str


@dataclass(frozen=True)
class Outcome:
    """What the session does with one received fragment.

    Exactly one of the two applies. ``dispatch`` is a request the session
    carries out as if it had just arrived: the original fragment, a critical
    fragment whose challenge was answered, or an Aggressive Mode request with
    its authentication objects removed. Otherwise ``response`` is the whole
    answer, which may be empty.
    """

    response: bytes = b""
    dispatch: bytes | None = None


@dataclass
class _UserState:  # pylint: disable=too-many-instance-attributes
    user: SecureAuthUser
    status: KeyStatus = KeyStatus.NOT_INIT
    control_key: bytes | None = None
    monitoring_key: bytes | None = None
    #: The monitoring key last considered valid and the key change fragment it
    #: arrived in, for the MAC of a key status (A.45.5.2.2).
    last_monitoring_key: bytes | None = None
    last_key_change: bytes | None = None
    #: The key status object last sent for this user, without its MAC.
    last_status: bytes | None = None
    changed_at: float = 0.0
    authenticated: int = 0
    #: Whether a challenge has been answered since the keys changed, which
    #: Aggressive Mode needs (7.5.2.3.4, 7.5.3.3).
    replied: bool = False
    status_requests: deque[float] = field(default_factory=lambda: deque(maxlen=256))
    status_alerted: bool = False


@dataclass
class _Pending:
    fragment: bytes
    challenge: bytes
    sequence: int
    at: float


#: Statistics with a moving maximum the state machine acts on (Table 7-15).
_MOVING = (
    Statistic.AUTHENTICATION_FAILURES,
    Statistic.REPLY_TIMEOUTS,
    Statistic.REKEYS_DUE_TO_AUTH_FAILURE,
    Statistic.ERROR_MESSAGES_SENT,
    Statistic.REKEYS_DUE_TO_RESTARTS,
)


class SecureAuthentication:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """The SAv5 state of one outstation association."""

    def __init__(
        self,
        config: SecureAuthConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], int] = lambda: int(time.time() * 1000),
        random: Callable[[int], bytes] = secrets.token_bytes,
        observer: Callable[[SecurityEvent], None] | None = None,
    ) -> None:
        """
        Args:
            config: The users, their update keys and the settings of 7.6.1.4.
            clock: Monotonic seconds, for the reply timeout and the key change interval.
            wall_clock: Milliseconds since the epoch, for the time in an error object.
            random: Source of challenge data. The operating system's generator by default.
            observer: Called with each :class:`SecurityEvent`, beside the log line.
        """
        self.config = config
        self._clock = clock
        self._wall_clock = wall_clock
        self._random = random
        self.observer = observer
        self._guard = ObserverGuard("security event observer")
        #: Called with (index, value) when a statistic reaches its event threshold.
        self.statistic_event: Callable[[int, int], None] | None = None
        self._thresholds = {s: config.thresholds.get(s, DEFAULT_THRESHOLDS[s]) for s in Statistic}
        self._hash, self._mac_length = _MAC[config.mac_algorithm]
        self._stats = dict.fromkeys(Statistic, 0)
        self._reported = dict.fromkeys(Statistic, 0)
        self._max = {s: self._thresholds[s] for s in _MOVING}
        self.restart()

    # ------------------------------------------------------------------ state

    def restart(self) -> None:
        """Stand as at startup: keys not initialized, sequence numbers at zero, nothing pending.

        Session keys do not survive a restart (Table 7-18); the configured users
        and update keys do. The security statistics are kept, since they are
        the record of an attack (Table 11-19), and each moving maximum starts
        again from the count it has now (7.5.2.2).
        """
        self._users = {user.number: _UserState(user) for user in self.config.users}
        self._ksq = 0
        self._csq = 0
        self._last_challenge: bytes | None = None
        self._expected_csq: int | None = None
        self._pending: _Pending | None = None
        self._last_sent: bytes | None = None
        for statistic in _MOVING:
            self._reset_max(statistic)

    def statistics(self) -> list[int]:
        """Return the value of every security statistic, by index (Table 7-6)."""
        return [self._stats[s] for s in Statistic]

    def key_status(self, user: int) -> KeyStatus:
        """Return the session key status of a configured user, after any expiry."""
        self._expire(self._clock())
        return self._users[user].status

    @property
    def waiting_for_reply(self) -> bool:
        """Whether a challenge is outstanding."""
        self._expire(self._clock())
        return self._pending is not None

    def _increment(self, statistic: Statistic, by: int = 1) -> None:
        value = (self._stats[statistic] + by) & 0xFFFFFFFF
        self._stats[statistic] = value
        if value - self._reported[statistic] >= self._thresholds[statistic]:
            self._reported[statistic] = value
            if self.statistic_event is not None:
                self.statistic_event(int(statistic), value)

    def _reset_max(self, statistic: Statistic) -> None:
        self._max[statistic] = self._stats[statistic] + self._thresholds[statistic]

    def _exceeded(self, statistic: Statistic) -> bool:
        return self._stats[statistic] > self._max[statistic]

    def _event(self, kind: SecurityEventKind, user: int, detail: str) -> None:
        level = logging.INFO if kind is SecurityEventKind.SESSION_KEYS_CHANGED else logging.WARNING
        logger.log(level, "dnp3 secure authentication: %s (user %d)", detail, user)
        self._guard.deliver(self.observer, SecurityEvent(kind, user, detail))

    def _discard(self, user: int, detail: str) -> None:
        """Count a message dropped as unexpected, and log it (Table 7-6 rows 0 and 9)."""
        self._increment(Statistic.UNEXPECTED_MESSAGES)
        self._increment(Statistic.DISCARDED_MESSAGES)
        self._event(SecurityEventKind.UNEXPECTED_MESSAGE, user, detail)

    # ---------------------------------------------------------------- timers

    def _expire(self, now: float) -> None:
        """Act on the timers that ran out since the last message.

        The reply timer (Table 7-8 row 7) and the expected session key change
        interval (row 15) are evaluated whenever a message arrives or the state
        is read. Nothing in this state machine acts between messages except to
        count, so the order of what a master sees is the same.
        """
        pending = self._pending
        if pending is not None and now - pending.at > self.config.reply_timeout:
            self._pending = None
            self._increment(Statistic.REPLY_TIMEOUTS)
            self._increment(Statistic.DISCARDED_MESSAGES)
            self._event(
                SecurityEventKind.REPLY_TIMEOUT, USER_UNKNOWN, "a challenge was not answered"
            )
            if self._exceeded(Statistic.REPLY_TIMEOUTS):
                self._communications_failed("the reply timeouts exceeded their maximum")
        interval = self.config.key_change_interval
        for state in self._users.values():
            if state.status is not KeyStatus.OK:
                continue
            expired = interval is not None and now - state.changed_at > interval
            if expired or state.authenticated >= self.config.key_change_count:
                self._invalidate(state, KeyStatus.NOT_INIT)
                self._event(
                    SecurityEventKind.SESSION_KEYS_EXPIRED,
                    state.user.number,
                    "the session keys were not changed within the expected interval or count",
                )

    @staticmethod
    def _invalidate(state: _UserState, status: KeyStatus) -> None:
        state.status = status
        state.control_key = None
        state.monitoring_key = None
        state.replied = False

    def communications_failed(self) -> None:
        """Note a failed connection: session keys in use are no longer trusted (Table 7-8 row 9)."""
        self._communications_failed("the connection to the master was lost")

    def _communications_failed(self, why: str) -> None:
        # Only a failure that leaves something untrusted is reported: a
        # connection that closes before any session key is set changes nothing.
        in_use = [state for state in self._users.values() if state.status is KeyStatus.OK]
        if self._pending is None and not in_use:
            return
        if self._pending is not None:
            self._pending = None
            self._increment(Statistic.DISCARDED_MESSAGES)
        for state in in_use:
            self._invalidate(state, KeyStatus.COMM_FAIL)
        self._reset_max(Statistic.REPLY_TIMEOUTS)
        self._event(SecurityEventKind.COMMUNICATIONS_FAILED, USER_UNKNOWN, why)

    # --------------------------------------------------------------- traffic

    def transmitted(self, fragment: bytes) -> None:
        """Note a fragment the outstation sent, which a master may challenge (7.5.3.2)."""
        self._increment(Statistic.TOTAL_MESSAGES_SENT)
        if len(fragment) >= 2 and fragment[1] != FunctionCode.AUTH_RESPONSE:
            self._last_sent = fragment

    def receive(  # pylint: disable=too-many-return-statements
        self, fragment: bytes, iin: IIN
    ) -> Outcome:
        """Decide what to do with one request fragment.

        ``iin`` is what a response sent now would carry.
        """
        now = self._clock()
        self._increment(Statistic.TOTAL_MESSAGES_RECEIVED)
        self._expire(now)
        if len(fragment) < 2:
            return Outcome(dispatch=fragment)
        function = fragment[1]
        sequence = fragment[0] & 0x0F
        if function == FunctionCode.AUTH_REQUEST:
            return self._authentication_request(fragment, sequence, iin, now)
        if function == FunctionCode.AUTH_REQUEST_NO_ACK:
            self._error_received(fragment)
            return Outcome()
        if fragment[2:4] == bytes([GROUP_AUTHENTICATION, 3]):
            return self._aggressive(fragment, sequence, iin)
        if function in self.config.critical_functions:
            return Outcome(self._challenge(fragment, sequence, iin, now))
        if self._pending is not None:
            # Table 7-8 row 2: a non-critical request while a challenge is
            # outstanding is discarded.
            self._discard(USER_UNKNOWN, "a request arrived while a challenge was outstanding")
            return Outcome()
        return Outcome(dispatch=fragment)

    # -------------------------------------------------------------- challenge

    def _response(self, sequence: int, iin: IIN, body: bytes) -> bytes:
        # The CON bit is never set in an authentication response (7.5.2.3.1).
        return build_response(
            control=AppControl(fir=True, fin=True, sequence=sequence),
            iin=iin,
            body=body,
            function=FunctionCode.AUTH_RESPONSE,
        )

    def _challenge(self, fragment: bytes, sequence: int, iin: IIN, now: float) -> bytes:
        """Challenge a critical request, or discard it while another waits (Table 7-8 row 3)."""
        self._increment(Statistic.CRITICAL_MESSAGES_RECEIVED)
        if self._pending is not None:
            self._discard(USER_UNKNOWN, "a critical request arrived while a challenge was pending")
            return b""
        self._csq = (self._csq + 1) & 0xFFFFFFFF
        data = self._random(self.config.challenge_data)
        # g120v1: CSQ, user 0 because the user is not yet known (Table 7-11),
        # the MAC algorithm, reason 1 (critical), then the challenge data.
        payload = (
            struct.pack("<IHBB", self._csq, USER_UNKNOWN, int(self.config.mac_algorithm), 1) + data
        )
        challenge = self._response(sequence, iin, _sized(1, payload))
        self._pending = _Pending(fragment, challenge, self._csq, now)
        self._last_challenge = challenge
        # 7.5.2.3.3 rule d: the first Aggressive Mode request after a challenge
        # carries that challenge's CSQ (Table 7-8 rows 17 and 18).
        self._expected_csq = self._csq
        return challenge

    def _mac(self, key: bytes, *parts: bytes) -> bytes:
        digest = hmac.new(key, b"".join(parts), self._hash).digest()
        return digest[: self._mac_length]

    def _reply(self, payload: bytes, sequence: int, iin: IIN) -> Outcome:
        """Check a reply to the outstanding challenge (Table 7-8 rows 5 and 6)."""
        if len(payload) < 6:
            self._discard(USER_UNKNOWN, "a malformed authentication reply")
            return Outcome()
        csq, user = struct.unpack_from("<IH", payload)
        mac = payload[6:]
        pending = self._pending
        if pending is None:
            self._discard(user, "a reply arrived with no challenge outstanding")
            return Outcome()
        state = self._users.get(user)
        valid = (
            state is not None
            and state.status is KeyStatus.OK
            and state.control_key is not None
            and csq == pending.sequence
            and hmac.compare_digest(
                mac, self._mac(state.control_key, pending.challenge, pending.fragment)
            )
        )
        self._pending = None
        self._reset_max(Statistic.REPLY_TIMEOUTS)
        if not valid or state is None:
            self._increment(Statistic.AUTHENTICATION_FAILURES)
            self._increment(Statistic.DISCARDED_MESSAGES)
            self._event(
                SecurityEventKind.AUTHENTICATION_FAILED, user, "a challenge reply did not verify"
            )
            response = self._error(ErrorCode.AUTHENTICATION_FAILED, csq, user, sequence, iin)
            self._after_authentication_failure(user)
            return Outcome(response)
        self._increment(Statistic.SUCCESSFUL_AUTHENTICATIONS)
        state.replied = True
        state.authenticated += 1
        self._expected_csq = (csq + 1) & 0xFFFFFFFF
        return Outcome(dispatch=pending.fragment)

    def _after_authentication_failure(self, user: int) -> None:
        """Act on Max Authentication Failures being exceeded (Table 7-8 rows 11 and 12)."""
        if not self._exceeded(Statistic.AUTHENTICATION_FAILURES):
            return
        if (
            self._stats[Statistic.REKEYS_DUE_TO_AUTH_FAILURE]
            <= self._max[Statistic.REKEYS_DUE_TO_AUTH_FAILURE]
        ):
            state = self._users.get(user)
            if state is not None:
                self._invalidate(state, KeyStatus.AUTH_FAIL)
            self._increment(Statistic.REKEYS_DUE_TO_AUTH_FAILURE)
            self._event(
                SecurityEventKind.AUTHENTICATION_FAILURES_EXCEEDED,
                user,
                "authentication failures exceeded their maximum; the session keys are invalid",
            )
        else:
            self._event(
                SecurityEventKind.REKEYS_EXCEEDED,
                user,
                "rekeys due to authentication failure exceeded their maximum",
            )
        self._reset_max(Statistic.AUTHENTICATION_FAILURES)

    # ---------------------------------------------------------- aggressive mode

    def _aggressive(self, fragment: bytes, sequence: int, iin: IIN) -> Outcome:
        """Check an Aggressive Mode request (Table 7-8 rows 17 to 23)."""
        self._increment(Statistic.CRITICAL_MESSAGES_RECEIVED)
        # g120v3 with qualifier 0x07 and a count of 1, then CSQ and user (A.45.3).
        if len(fragment) < 12 or fragment[4:6] != bytes([_QUALIFIER_COUNT, 1]):
            self._discard(USER_UNKNOWN, "a malformed Aggressive Mode request")
            return Outcome()
        csq, user = struct.unpack_from("<IH", fragment, 6)
        waiting = self._pending is not None
        if not self.config.aggressive_mode:
            self._discard(user, "Aggressive Mode is disabled")
            self._event(
                SecurityEventKind.AGGRESSIVE_MODE_REFUSED, user, "Aggressive Mode is disabled"
            )
            if waiting:
                self._pending = None
                self._increment(Statistic.DISCARDED_MESSAGES)
                self._reset_max(Statistic.REPLY_TIMEOUTS)
            # Rows 20 and 21 call the reason "Aggressive Mode Not Supported";
            # its code in A.45.7.2.2 is 4.
            return Outcome(
                self._error(ErrorCode.AGGRESSIVE_MODE_NOT_SUPPORTED, csq, user, sequence, iin)
            )
        state = self._users.get(user)
        stripped = self._strip(fragment)
        valid = (
            stripped is not None
            and state is not None
            and state.status is KeyStatus.OK
            and state.control_key is not None
            and state.replied
            and self._last_challenge is not None
            and self._expected_csq is not None
            and (csq - self._expected_csq) & 0xFFFFFFFF < 0x80000000
            and hmac.compare_digest(
                fragment[-self._mac_length :],
                self._mac(state.control_key, self._last_challenge, fragment[: -self._mac_length]),
            )
        )
        if not valid or stripped is None or state is None:
            self._increment(Statistic.AUTHENTICATION_FAILURES)
            self._event(
                SecurityEventKind.AUTHENTICATION_FAILED,
                user,
                "an Aggressive Mode request did not verify",
            )
            if waiting:
                # Row 22, Wait for Reply: discarded without an error, and the
                # failure counts toward Max Authentication Failures as in rows
                # 10 and 12.
                self._discard(user, "an invalid Aggressive Mode request during a challenge")
                self._after_authentication_failure(user)
                return Outcome()
            response = self._error(ErrorCode.AUTHENTICATION_FAILED, csq, user, sequence, iin)
            self._after_authentication_failure(user)
            return Outcome(response)
        if waiting and stripped[1] != FunctionCode.CONFIRM:
            # Row 17: a valid Aggressive Mode request replaces the pending one.
            self._pending = None
            self._discard(user, "an Aggressive Mode request replaced a pending challenge")
            self._reset_max(Statistic.REPLY_TIMEOUTS)
        self._increment(Statistic.SUCCESSFUL_AUTHENTICATIONS)
        state.authenticated += 1
        # 7.5.2.3.3 rule e: the next challenge follows this CSQ.
        if (csq - self._csq) & 0xFFFFFFFF < 0x80000000:
            self._csq = csq
        self._expected_csq = (csq + 1) & 0xFFFFFFFF
        return Outcome(dispatch=stripped)

    def _strip(self, fragment: bytes) -> bytes | None:
        """Return the request without its g120v3 and g120v9 objects, or None if malformed.

        The MAC object is the last in the fragment (A.45.9.1) and carries the
        length the MAC algorithm gives. The request the session carries out is
        what lies between: TB2016-002 3.1.2.1 has these objects left out when a
        select and its operate are compared.
        """
        tail = 6 + self._mac_length
        if len(fragment) < 12 + tail:
            return None
        trailer = fragment[-tail : -self._mac_length]
        expected = bytes([GROUP_AUTHENTICATION, 9, _QUALIFIER_SIZED, 1]) + struct.pack(
            "<H", self._mac_length
        )
        if trailer != expected:
            return None
        return fragment[:2] + fragment[12:-tail]

    # ------------------------------------------------- authentication requests

    def _authentication_request(  # pylint: disable=too-many-return-statements
        self, fragment: bytes, sequence: int, iin: IIN, now: float
    ) -> Outcome:
        parsed = _parse_one(fragment[2:])
        if parsed is None:
            self._discard(USER_UNKNOWN, "a malformed authentication request")
            return Outcome()
        variation, payload = parsed
        if variation == 2:
            return self._reply(payload, sequence, iin)
        if variation == 4 and len(payload) == 2:
            user = struct.unpack("<H", payload)[0]
            return Outcome(self._key_status_request(user, sequence, iin, now))
        if variation == 6 and len(payload) > 6:
            return Outcome(self._key_change(fragment, payload, sequence, iin, now))
        if variation == 1 and 8 + MIN_CHALLENGE_DATA <= len(payload) <= 8 + MAX_CHALLENGE_DATA:
            return Outcome(self._answer_challenge(fragment, payload, sequence, iin))
        if variation in (8, 10, 11, 13, 14, 15):
            return Outcome(self._update_key_change(variation, sequence, iin))
        self._discard(USER_UNKNOWN, f"an unexpected authentication object g120v{variation}")
        return Outcome()

    def _key_status(self, state: _UserState | None, user: int, sequence: int, iin: IIN) -> bytes:
        self._ksq = (self._ksq + 1) & 0xFFFFFFFF
        data = self._random(self.config.challenge_data)
        if state is None:
            # TB2016-002 3.1.2.3: an unknown user is answered AUTH_FAIL. No
            # update key, so no key wrap algorithm and no MAC.
            body = struct.pack(
                "<IHBBBH", self._ksq, user, 0, int(KeyStatus.AUTH_FAIL), 0, len(data)
            )
            return self._response(sequence, iin, _sized(5, body + data))
        key = state.last_monitoring_key
        mal = int(self.config.mac_algorithm) if key is not None else 0
        status = (
            struct.pack(
                "<IHBBBH",
                self._ksq,
                user,
                int(state.user.key_wrap),
                int(state.status),
                mal,
                len(data),
            )
            + data
        )
        state.last_status = status
        mac = b""
        if key is not None and state.last_key_change is not None:
            # A.45.5.2.2 Table A-4: over the key change fragment last received.
            mac = self._mac(key, state.last_key_change)
        return self._response(sequence, iin, _sized(5, status + mac))

    def _key_status_request(self, user: int, sequence: int, iin: IIN, now: float) -> bytes:
        if self._pending is not None:
            self._discard(user, "a key status request arrived while a challenge was pending")
            return b""
        state = self._users.get(user)
        if state is not None:
            # 7.6.1.4.6 counts the requests within the expected session key
            # change interval, whether or not the keys changed in it, so a
            # master that rekeys continuously still reaches the limit. Without
            # an interval, the default interval is the window.
            window = self.config.key_change_interval or DEFAULT_KEY_CHANGE_INTERVAL
            state.status_requests.append(now)
            while state.status_requests and now - state.status_requests[0] > window:
                state.status_requests.popleft()
            if len(state.status_requests) > self.config.max_key_status_requests:
                if not state.status_alerted:
                    state.status_alerted = True
                    self._event(
                        SecurityEventKind.KEY_STATUS_REQUESTS_EXCEEDED,
                        user,
                        "the master asked for the session key status more often than allowed",
                    )
            else:
                state.status_alerted = False
        else:
            self._event(
                SecurityEventKind.UNEXPECTED_MESSAGE,
                user,
                "a key status request named an unknown user",
            )
        return self._key_status(state, user, sequence, iin)

    def _key_change(
        self, fragment: bytes, payload: bytes, sequence: int, iin: IIN, now: float
    ) -> bytes:
        """Check a session key change (7.5.5.3, Table 7-8 rows 24 and 25)."""
        ksq, user = struct.unpack_from("<IH", payload)
        expected_ksq = self._ksq
        self._ksq = (self._ksq + 1) & 0xFFFFFFFF
        state = self._users.get(user)
        keys = (
            self._unwrap(state, payload[6:])
            if state is not None and ksq == expected_ksq and state.last_status is not None
            else None
        )
        if keys is None or state is None:
            # TB2016-002 3.1.2.2: an invalid key change is not answered.
            # Table 7-8 row 25 sets the status to AUTH_FAIL.
            if state is not None:
                self._invalidate(state, KeyStatus.AUTH_FAIL)
            self._increment(Statistic.FAILED_SESSION_KEY_CHANGES)
            self._event(
                SecurityEventKind.SESSION_KEY_CHANGE_FAILED,
                user,
                "a session key change did not verify",
            )
            return b""
        if self._pending is not None:
            # Row 24, Wait for Reply: a valid key change discards the pending
            # request and is applied.
            self._pending = None
            self._increment(Statistic.DISCARDED_MESSAGES)
            self._reset_max(Statistic.REPLY_TIMEOUTS)
        state.control_key, state.monitoring_key = keys
        state.last_monitoring_key = state.monitoring_key
        state.last_key_change = fragment
        state.status = KeyStatus.OK
        state.changed_at = now
        state.authenticated = 0
        state.replied = False
        self._reset_max(Statistic.ERROR_MESSAGES_SENT)
        self._reset_max(Statistic.REKEYS_DUE_TO_AUTH_FAILURE)
        self._increment(Statistic.SESSION_KEY_CHANGES)
        self._event(SecurityEventKind.SESSION_KEYS_CHANGED, user, "the session keys changed")
        # Back at a lower KSQ so the answer carries the next one.
        self._ksq = (self._ksq - 1) & 0xFFFFFFFF
        return self._key_status(state, user, sequence, iin)

    @staticmethod
    def _unwrap(state: _UserState, wrapped: bytes) -> tuple[bytes, bytes] | None:
        """Return the control and monitoring session keys, or None if the data is not authentic.

        The wrapped data is the key length, the two keys and the key status
        last sent, then padding (A.45.6.2.2 Table A-5). Data longer or shorter
        than that can be is refused before it is unwrapped: a key change needs
        no authentication, and the unwrap is the costly step (D128).
        """
        status = state.last_status
        if status is None:
            return None
        shortest = _wrapped_size(2 + 2 * MIN_KEY_SIZE + len(status))
        longest = _wrapped_size(2 + 2 * MAX_KEY_SIZE + len(status))
        if not shortest <= len(wrapped) <= longest:
            return None
        try:
            plain = unwrap(state.user.update_key, wrapped)
        except KeyWrapError:
            return None
        if len(plain) < 2:
            return None
        length = struct.unpack_from("<H", plain)[0]
        end = 2 + 2 * length
        if not MIN_KEY_SIZE <= length <= MAX_KEY_SIZE or len(plain) < end + len(status):
            return None
        if not hmac.compare_digest(plain[end : end + len(status)], status):
            return None
        return plain[2 : 2 + length], plain[2 + length : end]

    def _answer_challenge(self, fragment: bytes, payload: bytes, sequence: int, iin: IIN) -> bytes:
        """Reply to a master's challenge of this outstation's last response (7.5.3.2)."""
        csq, user, mal, reason = struct.unpack_from("<IHBB", payload)
        state = self._users.get(user)
        if mal not in {int(m) for m in _MAC}:
            return self._error(ErrorCode.MAC_NOT_SUPPORTED, csq, user, sequence, iin)
        name, length = _MAC[MacAlgorithm(mal)]
        if state is None or state.status is not KeyStatus.OK or state.monitoring_key is None:
            self._discard(user, "a challenge arrived for a user without valid session keys")
            return b""
        data = fragment + (self._last_sent or b"") if reason == 1 else fragment
        mac = hmac.new(state.monitoring_key, data, name).digest()[:length]
        self._increment(Statistic.CRITICAL_MESSAGES_SENT)
        state.authenticated += 1
        return self._response(sequence, iin, _sized(2, struct.pack("<IH", csq, user) + mac))

    def _update_key_change(self, variation: int, sequence: int, iin: IIN) -> bytes:
        """Refuse a remote update key or user status change (D130)."""
        self._increment(Statistic.FAILED_UPDATE_KEY_CHANGES)
        self._event(
            SecurityEventKind.UPDATE_KEY_CHANGE_REFUSED,
            USER_UNKNOWN,
            f"remote update key change (g120v{variation}) is not supported",
        )
        if variation == 11:
            # 7.5.5.6: no user was ever added by an authority, so none is known.
            code = ErrorCode.UNKNOWN_USER
        elif variation in (13, 14, 15):
            code = ErrorCode.AUTHENTICATION_FAILED
        else:
            code = ErrorCode.UPDATE_KEY_METHOD_NOT_PERMITTED
        return self._error(code, 0, USER_UNKNOWN, sequence, iin)

    def _error(self, code: ErrorCode, csq: int, user: int, sequence: int, iin: IIN) -> bytes:
        """Build an error response, unless Max Error Messages Sent would be exceeded (7.5.2.4)."""
        if (
            self._stats[Statistic.ERROR_MESSAGES_SENT] + 1
            > self._max[Statistic.ERROR_MESSAGES_SENT]
        ):
            return b""
        self._increment(Statistic.ERROR_MESSAGES_SENT)
        body = struct.pack("<IHHB", csq, user, self.config.association_id, int(code)) + encode_time(
            self._wall_clock()
        )
        return self._response(sequence, iin, _sized(7, body))

    def _error_received(self, fragment: bytes) -> None:
        """Log an error from the master (Table 7-8 row 13).

        Only an error object (g120v7) is an error. Anything else sent with
        function 0x21 is discarded and leaves a pending challenge in place.
        """
        parsed = _parse_one(fragment[2:])
        if parsed is None or parsed[0] != 7 or len(parsed[1]) < 9:
            self._discard(USER_UNKNOWN, "a malformed authentication error")
            return
        self._increment(Statistic.ERROR_MESSAGES_RECEIVED)
        _, user, _, code = struct.unpack_from("<IHHB", parsed[1])
        if self._pending is not None:
            self._pending = None
            self._increment(Statistic.DISCARDED_MESSAGES)
            self._reset_max(Statistic.REPLY_TIMEOUTS)
        self._event(
            SecurityEventKind.ERROR_RECEIVED, user, f"the master sent authentication error {code}"
        )


def _wrapped_size(plain: int) -> int:
    """Return the length of key data of ``plain`` octets once padded and wrapped (RFC 3394)."""
    return plain + (-plain % 8) + 8


def _sized(variation: int, payload: bytes) -> bytes:
    """One g120 object with qualifier 0x5B, a count of 1 and its two-octet size."""
    return (
        bytes([GROUP_AUTHENTICATION, variation, _QUALIFIER_SIZED, 1])
        + struct.pack("<H", len(payload))
        + payload
    )


def _parse_one(body: bytes) -> tuple[int, bytes] | None:
    """Return the variation and data of the one g120 object in a body, or None."""
    if len(body) < 4 or body[0] != GROUP_AUTHENTICATION or body[3] != 1:
        return None
    variation, qualifier = body[1], body[2]
    if qualifier == _QUALIFIER_COUNT and variation == 4:
        data = body[4:]
        return (variation, data) if len(data) == 2 else None
    if qualifier == _QUALIFIER_SIZED and len(body) >= 6:
        size = struct.unpack_from("<H", body, 4)[0]
        data = body[6:]
        return (variation, data) if len(data) == size else None
    return None


def statistic_objects(values: Iterable[int], start: int, stop: int) -> bytes:
    """Encode security statistics start..stop as g121v1 with a range qualifier (A.46.1).

    Each object is the flag octet (ONLINE), association ID 0 for the
    association it is read on (7.5.2.2), and the count.
    """
    values = list(values)
    qualifier = 0x00 if stop <= 0xFF else 0x01
    width = "<BB" if qualifier == 0x00 else "<HH"
    head = bytes([GROUP_SECURITY_STATISTIC, 1, qualifier]) + struct.pack(width, start, stop)
    return head + b"".join(struct.pack("<BHI", 0x01, 0, values[i]) for i in range(start, stop + 1))
