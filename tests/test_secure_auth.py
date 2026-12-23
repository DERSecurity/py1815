"""DNP3 Secure Authentication version 5 at the outstation (IEEE 1815-2012 clause 7).

The master's side of each exchange is built here by hand, from the object
definitions of A.45, with the standard library's HMAC and this library's key
wrap. The key wrap itself is held to the published vectors in
``test_keywrap.py``. Interoperation with a master written by others is in
``interop/opendnp3-sav5``.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Sequence

import pytest
from ied_harness import Fragment, TestMaster

from py1815 import secure_auth
from py1815.application import ObjectHeader
from py1815.attributes import Attribute, DeviceAttributes, Variation
from py1815.control import CommandStatus
from py1815.events import EventBuffers, EventClass
from py1815.keywrap import wrap
from py1815.secure_auth import (
    DEFAULT_THRESHOLDS,
    KeyStatus,
    MacAlgorithm,
    SecureAuthConfig,
    SecureAuthentication,
    SecureAuthUser,
    SecurityEvent,
    SecurityEventKind,
    Statistic,
)
from py1815.session import Control, Session

UPDATE_KEY = bytes(range(0x10, 0x30))
CONTROL_KEY = bytes([0xC1] * 16)
MONITORING_KEY = bytes([0x3A] * 16)
NO_IIN = b"\x00\x00"

# Direct operate of a CROB (g12v1), qualifier 0x17, one object at index 0:
# latch on (0x03), count 1, on and off times 0, status 0.
CROB = bytes.fromhex("0C 01 17 01 00 03 01 00000000 00000000 00")


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Reader:
    def read(self, headers: Sequence[ObjectHeader]) -> bytes:
        return b""


class Outputs:
    def __init__(self) -> None:
        self.operated: list[Control] = []

    def select(self, controls: Sequence[Control]) -> Sequence[CommandStatus]:
        return [CommandStatus.SUCCESS] * len(controls)

    def operate(self, controls: Sequence[Control]) -> Sequence[CommandStatus]:
        self.operated += controls
        return [CommandStatus.SUCCESS] * len(controls)


def counting(n: int) -> bytes:
    """Deterministic challenge data: 0, 1, 2, ..."""
    return bytes(range(n))


class Fresh:
    """Challenge data that differs on every call, as the operating system's does."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, n: int) -> bytes:
        self.calls += 1
        return bytes((self.calls + i) & 0xFF for i in range(n))


def build(**options: object) -> tuple[TestMaster, SecureAuthentication, Outputs, Clock, list]:
    """A session with Secure Authentication and user 1.

    ``buffers`` is an :class:`EventBuffers` to use, or False for none;
    ``random`` replaces the counting challenge data. The rest are settings.
    """
    clock = Clock()
    events: list[SecurityEvent] = []
    config_options = {k: v for k, v in options.items() if k not in ("buffers", "random")}
    auth = SecureAuthentication(
        SecureAuthConfig(users=(SecureAuthUser(1, UPDATE_KEY),), **config_options),  # type: ignore[arg-type]
        clock=clock,
        wall_clock=lambda: 0,
        random=options.get("random", counting),  # type: ignore[arg-type]
        observer=events.append,
    )
    outputs = Outputs()
    buffers = options.get("buffers", True)
    session = Session(
        Reader(),
        control_provider=outputs,
        clock=clock,
        secure_authentication=auth,
        events=buffers
        if isinstance(buffers, EventBuffers)
        else (EventBuffers() if buffers else None),
    )
    return TestMaster(session), auth, outputs, clock, events


def g120(variation: int, payload: bytes) -> bytes:
    return bytes([120, variation, 0x5B, 1]) + struct.pack("<H", len(payload)) + payload


def object_data(fragment: Fragment) -> bytes:
    """The data of the one g120 object a response carries."""
    body = fragment.body
    assert body[0] == 120 and body[2] == 0x5B and body[3] == 1
    size = struct.unpack_from("<H", body, 4)[0]
    assert len(body) == 6 + size
    return body[6:]


def mac(key: bytes, *parts: bytes, length: int = 16) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()[:length]


class MasterKeys:
    """The master's half: the session key change, then challenge replies."""

    def __init__(self, master: TestMaster, user: int = 1, update_key: bytes = UPDATE_KEY):
        self.master = master
        self.user = user
        self.update_key = update_key
        self.key_change: bytes = b""
        self.challenge: bytes = b""

    def raw_fragment(self, function: int, body: bytes) -> bytes:
        sequence = self.master.sequence
        self.master.sequence = (sequence + 1) % 16
        return bytes([0xC0 | sequence, function]) + body

    def send(self, fragment: bytes) -> list[Fragment]:
        return self.master.raw(self.master.frames(fragment)).fragments

    def status(self) -> Fragment:
        # g120v4, qualifier 0x07, count 1, then the user number.
        (reply,) = self.send(
            self.raw_fragment(0x20, bytes([120, 4, 0x07, 1]) + struct.pack("<H", self.user))
        )
        return reply

    def change(
        self, status: Fragment | None = None, *, update_key: bytes | None = None
    ) -> list[Fragment]:
        status = status or self.status()
        data = object_data(status)
        # Key status without its MAC: 11 octets of fields and the challenge data.
        length = struct.unpack_from("<H", data, 9)[0]
        status_object = data[: 11 + length]
        plain = struct.pack("<H", 16) + CONTROL_KEY + MONITORING_KEY + status_object
        plain += bytes(-len(plain) % 8)
        wrapped = wrap(update_key or self.update_key, plain)
        ksq = data[:4]
        self.key_change = self.raw_fragment(
            0x20, g120(6, ksq + struct.pack("<H", self.user) + wrapped)
        )
        return self.send(self.key_change)

    def establish(self) -> Fragment:
        (reply,) = self.change()
        return reply

    def reply(
        self, challenge: Fragment, critical: bytes, *, key: bytes = CONTROL_KEY
    ) -> list[Fragment]:
        data = object_data(challenge)
        csq = data[:4]
        self.challenge = challenge.octets
        payload = csq + struct.pack("<H", self.user) + mac(key, challenge.octets, critical)
        return self.send(bytes([challenge.octets[0] & 0x0F | 0xC0, 0x20]) + g120(2, payload))

    def aggressive(
        self, function: int, body: bytes, csq: int, *, key: bytes = CONTROL_KEY
    ) -> bytes:
        head = self.raw_fragment(function, b"")
        fragment = head + bytes([120, 3, 0x07, 1]) + struct.pack("<IH", csq, self.user) + body
        fragment += bytes([120, 9, 0x5B, 1, 16, 0])
        return fragment + mac(key, self.challenge, fragment)


class TestKeyStatus:
    def test_key_status_before_any_key_change_is_not_init_without_a_mac(self):
        master, _, _, _, _ = build()
        reply = MasterKeys(master).status()
        # FIR FIN seq 0, function 0x83, IIN restart. g120v5, qualifier 0x5B,
        # count 1, size 27: KSQ 1, user 1, key wrap 2 (AES-256), status 2
        # (NOT_INIT), MAC algorithm 0 (none), challenge data length 16.
        assert reply.octets == bytes.fromhex(
            "C0 83 80 00 78 05 5B 01 1B 00 01000000 0100 02 02 00 1000"
        ) + bytes(range(16))

    def test_tb2016_002_key_status_for_an_unknown_user_is_auth_fail(self):
        # TB2016-002 3.1.2.3.
        master, _, _, _, _ = build()
        reply = MasterKeys(master, user=7).status()
        data = object_data(reply)
        assert data[4:6] == b"\x07\x00"
        assert data[7] == KeyStatus.AUTH_FAIL

    def test_valid_key_change_answers_ok_with_a_mac_over_the_key_change(self):
        master, auth, _, _, events = build()
        keys = MasterKeys(master)
        reply = keys.establish()
        data = object_data(reply)
        # KSQ 2: one key status request and one key change received.
        assert data[:11] == bytes.fromhex("02000000 0100 02 01 04 1000")
        assert data[11:27] == bytes(range(16))
        assert data[27:] == mac(MONITORING_KEY, keys.key_change)
        assert auth.key_status(1) is KeyStatus.OK
        assert auth.statistics()[Statistic.SESSION_KEY_CHANGES] == 1
        assert any(e.kind is SecurityEventKind.SESSION_KEYS_CHANGED for e in events)

    def test_tb2016_002_key_change_with_the_wrong_update_key_is_not_answered(self):
        # TB2016-002 3.1.2.2: no response; Table 7-8 row 25: AUTH_FAIL.
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        assert keys.change(update_key=bytes(32)) == []
        assert auth.key_status(1) is KeyStatus.AUTH_FAIL
        assert auth.statistics()[Statistic.FAILED_SESSION_KEY_CHANGES] == 1

    def test_key_change_for_a_stale_key_status_is_refused(self):
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        old = keys.status()
        keys.status()
        assert keys.change(old) == []
        assert auth.key_status(1) is not KeyStatus.OK

    def test_session_keys_expire_after_the_expected_interval(self):
        master, auth, _, clock, _ = build(key_change_interval=60.0)
        MasterKeys(master).establish()
        clock.now += 61
        assert auth.key_status(1) is KeyStatus.NOT_INIT

    def test_session_keys_expire_after_the_expected_count(self):
        master, auth, outputs, _, _ = build(key_change_count=2)
        keys = MasterKeys(master)
        keys.establish()
        for _ in range(2):
            critical = keys.raw_fragment(0x05, CROB)
            (challenge,) = keys.send(critical)
            keys.reply(challenge, critical)
        assert len(outputs.operated) == 2
        assert auth.key_status(1) is KeyStatus.NOT_INIT

    def test_after_expiry_a_key_status_carries_the_last_valid_mac(self):
        master, _, _, clock, _ = build(key_change_interval=60.0)
        keys = MasterKeys(master)
        keys.establish()
        clock.now += 61
        data = object_data(keys.status())
        assert data[7] == KeyStatus.NOT_INIT
        assert data[8] == MacAlgorithm.HMAC_SHA256_16
        assert data[27:] == mac(MONITORING_KEY, keys.key_change)

    def test_too_many_key_status_requests_alert(self):
        master, _, _, _, events = build(max_key_status_requests=2)
        keys = MasterKeys(master)
        for _ in range(3):
            keys.status()
        assert [e.kind for e in events].count(SecurityEventKind.KEY_STATUS_REQUESTS_EXCEEDED) == 1

    def test_lost_connection_sets_comm_fail(self):
        master, auth, _, _, events = build()
        MasterKeys(master).establish()
        master.session.connection_reset()
        assert auth.key_status(1) is KeyStatus.COMM_FAIL
        assert SecurityEventKind.COMMUNICATIONS_FAILED in [e.kind for e in events]

    def test_lost_connection_before_any_key_change_is_not_a_failure(self):
        master, auth, _, _, events = build()
        master.session.connection_reset()
        assert auth.key_status(1) is KeyStatus.NOT_INIT
        assert events == []

    def test_restart_forgets_the_session_keys(self):
        master, auth, _, _, _ = build()
        MasterKeys(master).establish()
        master.session.restart()
        assert auth.key_status(1) is KeyStatus.NOT_INIT


class TestChallenge:
    def test_critical_request_is_challenged_and_not_carried_out(self):
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        # Sequence of the request (2); g120v1 size 24: CSQ 1, user 0 (unknown),
        # MAC algorithm 4 (HMAC-SHA-256, 16 octets), reason 1 (critical).
        assert challenge.octets == bytes.fromhex(
            "C2 83 80 00 78 01 5B 01 18 00 01000000 0000 04 01"
        ) + bytes(range(16))
        assert outputs.operated == []
        assert auth.waiting_for_reply

    def test_valid_reply_carries_out_the_challenged_control(self):
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        (response,) = keys.reply(challenge, critical)
        # The control's own response, under the challenged sequence number.
        assert response.octets[:2] == bytes([0xC2, 0x81])
        assert response.body == CROB
        assert [c.index for c in outputs.operated] == [0]
        assert auth.statistics()[Statistic.SUCCESSFUL_AUTHENTICATIONS] == 1

    def test_reply_with_the_wrong_mac_is_refused_with_an_error(self):
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        (error,) = keys.reply(challenge, critical, key=bytes(16))
        # g120v7 size 15: CSQ 1, user 1, association 0, code 1 (authentication
        # failed), time 0.
        assert error.octets == bytes.fromhex(
            "C2 83 80 00 78 07 5B 01 0F 00 01000000 0100 0000 01 000000000000"
        )
        assert outputs.operated == []
        assert auth.statistics()[Statistic.AUTHENTICATION_FAILURES] == 1

    def test_reply_with_another_challenge_sequence_is_refused(self):
        # 7.5.2.3.3: the reply carries the CSQ of the challenge it answers.
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        payload = struct.pack("<IH", 2, 1) + mac(CONTROL_KEY, challenge.octets, critical)
        (error,) = keys.send(bytes([challenge.octets[0] & 0x0F | 0xC0, 0x20]) + g120(2, payload))
        assert error.octets[4:6] == bytes([120, 7])
        assert outputs.operated == []
        assert auth.statistics()[Statistic.AUTHENTICATION_FAILURES] == 1

    def test_replayed_reply_is_refused(self):
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        keys.reply(challenge, critical)
        replay = bytes([challenge.octets[0] & 0x0F | 0xC0, 0x20]) + g120(
            2,
            object_data(challenge)[:4] + b"\x01\x00" + mac(CONTROL_KEY, challenge.octets, critical),
        )
        assert keys.send(replay) == []
        # A second identical control is challenged anew, with new CSQ.
        again = keys.raw_fragment(0x05, CROB)
        (second,) = keys.send(again)
        assert object_data(second)[:4] == b"\x02\x00\x00\x00"
        # The old reply does not answer the new challenge.
        replay2 = bytes([second.octets[0] & 0x0F | 0xC0, 0x20]) + replay[2:]
        (error,) = keys.send(replay2)
        assert object_data(error)[8] == 1
        assert len(outputs.operated) == 1

    def test_control_before_any_key_change_is_challenged_and_cannot_succeed(self):
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        keys.reply(challenge, critical)
        assert outputs.operated == []

    def test_read_is_not_critical(self):
        master, auth, _, _, _ = build()
        (response,) = master.read(bytes.fromhex("3C 01 06")).fragments
        assert response.function == 0x81
        assert not auth.waiting_for_reply

    def test_read_while_a_challenge_is_pending_is_discarded(self):
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        keys.send(keys.raw_fragment(0x05, CROB))
        assert master.read(bytes.fromhex("3C 01 06")).fragments == []
        assert auth.statistics()[Statistic.DISCARDED_MESSAGES] == 1

    def test_unanswered_challenge_times_out(self):
        master, auth, outputs, clock, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        clock.now += 3
        keys.reply(challenge, critical)
        assert outputs.operated == []
        assert auth.statistics()[Statistic.REPLY_TIMEOUTS] == 1

    def test_select_and_operate_are_each_challenged(self):
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        body = CROB
        select = keys.raw_fragment(0x03, body)
        (challenge,) = keys.send(select)
        (selected,) = keys.reply(challenge, select)
        assert selected.body == body
        operate = keys.raw_fragment(0x04, body)
        (challenge,) = keys.send(operate)
        (operated,) = keys.reply(challenge, operate)
        assert operated.body == body
        assert len(outputs.operated) == 1

    def test_write_is_critical(self):
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        # Clear the restart indication: g80v1 index 7 to 0.
        (challenge,) = keys.send(keys.raw_fragment(0x02, bytes.fromhex("50 01 00 07 07 00")))
        assert challenge.function == 0x83
        assert auth.waiting_for_reply

    def test_too_many_failures_invalidate_the_session_keys(self):
        master, auth, _, _, events = build()
        keys = MasterKeys(master)
        keys.establish()
        for _ in range(DEFAULT_THRESHOLDS[Statistic.AUTHENTICATION_FAILURES] + 1):
            critical = keys.raw_fragment(0x05, CROB)
            (challenge,) = keys.send(critical)
            keys.reply(challenge, critical, key=bytes(16))
        assert auth.key_status(1) is KeyStatus.AUTH_FAIL
        assert auth.statistics()[Statistic.REKEYS_DUE_TO_AUTH_FAILURE] == 1
        assert any(e.kind is SecurityEventKind.AUTHENTICATION_FAILURES_EXCEEDED for e in events)

    def test_error_messages_stop_at_the_maximum(self):
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        errors = 0
        for _ in range(4):
            critical = keys.raw_fragment(0x05, CROB)
            (challenge,) = keys.send(critical)
            errors += len(keys.reply(challenge, critical, key=bytes(16)))
        assert errors == DEFAULT_THRESHOLDS[Statistic.ERROR_MESSAGES_SENT]
        assert auth.statistics()[Statistic.ERROR_MESSAGES_SENT] == errors

    def test_broadcast_direct_operate_is_not_carried_out(self):
        master, _, outputs, _, _ = build()
        session = master.session
        session._broadcast_controls = True  # pylint: disable=protected-access
        fragment = bytes([0xC0, 0x06]) + CROB
        master.raw(master.frames(fragment, destination=0xFFFF))
        assert outputs.operated == []


class TestAggressiveMode:
    def test_aggressive_mode_control_after_one_challenge(self):
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        keys.reply(challenge, critical)
        fragment = keys.aggressive(0x05, CROB, csq=2)
        (response,) = keys.send(fragment)
        assert response.function == 0x81
        assert response.body == CROB
        assert len(outputs.operated) == 2
        assert auth.statistics()[Statistic.SUCCESSFUL_AUTHENTICATIONS] == 2

    def test_aggressive_mode_before_any_challenge_is_refused(self):
        # 7.5.2.3.4: invalid until a reply has been received.
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        (error,) = keys.send(keys.aggressive(0x05, CROB, csq=1))
        assert object_data(error)[8] == 1
        assert outputs.operated == []

    def test_replayed_aggressive_mode_request_is_refused(self):
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        keys.reply(challenge, critical)
        fragment = keys.aggressive(0x05, CROB, csq=2)
        keys.send(fragment)
        (error,) = keys.send(fragment)
        assert error.function == 0x83
        assert len(outputs.operated) == 2

    def test_aggressive_mode_with_a_wrong_mac_is_refused(self):
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        keys.reply(challenge, critical)
        (error,) = keys.send(keys.aggressive(0x05, CROB, csq=2, key=bytes(16)))
        assert object_data(error)[8] == 1
        assert len(outputs.operated) == 1

    def test_disabled_aggressive_mode_answers_error_4(self):
        master, _, outputs, _, _ = build(aggressive_mode=False)
        keys = MasterKeys(master)
        keys.establish()
        critical = keys.raw_fragment(0x05, CROB)
        (challenge,) = keys.send(critical)
        keys.reply(challenge, critical)
        (error,) = keys.send(keys.aggressive(0x05, CROB, csq=2))
        # Error code 4, Aggressive Mode not supported (A.45.7.2.2).
        assert object_data(error)[8] == 4
        assert len(outputs.operated) == 1


class TestStatistics:
    def test_read_of_group_121_returns_every_statistic(self):
        master, _, _, _, _ = build()
        (response,) = master.read(bytes.fromhex("79 00 06")).fragments
        body = response.body
        # g121v1, qualifier 0x00, 0 to 17; each flag ONLINE, association 0, count.
        assert body[:5] == bytes.fromhex("79 01 00 00 11")
        assert len(body) == 5 + 18 * 7
        received = body[5 + 6 * 7 : 5 + 7 * 7]
        assert received == bytes.fromhex("01 0000 01000000")

    def test_class_0_read_includes_the_statistics(self):
        master, _, _, _, _ = build()
        (response,) = master.read(bytes.fromhex("3C 01 06")).fragments
        assert response.body[:5] == bytes.fromhex("79 01 00 00 11")

    def test_statistic_reaching_its_threshold_is_reported_as_an_event(self):
        master, _, _, _, _ = build(thresholds={Statistic.SESSION_KEY_CHANGES: 1})
        MasterKeys(master).establish()
        (response,) = master.read(bytes.fromhex("7A 01 06")).fragments
        # g122v1, qualifier 0x17, one event at index 13: ONLINE, association 0, count 1.
        assert response.body == bytes.fromhex("7A 01 17 01 0D 01 0000 01000000")


class TestUpdateKeyChange:
    @pytest.mark.parametrize(("variation", "code"), [(10, 8), (8, 8), (11, 11), (15, 1)])
    def test_remote_update_key_change_is_refused(self, variation: int, code: int):
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        (error,) = keys.send(keys.raw_fragment(0x20, g120(variation, bytes(8))))
        assert object_data(error)[8] == code
        assert auth.statistics()[Statistic.FAILED_UPDATE_KEY_CHANGES] == 1


class TestResponder:
    def test_master_challenge_of_a_response_is_answered(self):
        master, _, _, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        (response,) = master.read(bytes.fromhex("3C 01 06")).fragments
        # g120v1 from the master: CSQ 9, user 1, MAC 4, reason 1, 4 octets of data.
        challenge = keys.raw_fragment(0x20, g120(1, bytes.fromhex("09000000 0100 04 01 AABBCCDD")))
        (reply,) = keys.send(challenge)
        data = object_data(reply)
        assert data[:6] == bytes.fromhex("09000000 0100")
        assert data[6:] == mac(MONITORING_KEY, challenge, response.octets)


class TestConfig:
    def test_update_key_of_the_wrong_size_is_refused(self):
        with pytest.raises(ValueError, match="16 \\(AES-128 key wrap\\) or 32"):
            SecureAuthUser(1, bytes(20))

    def test_update_key_is_not_in_the_repr(self):
        assert UPDATE_KEY.hex() not in repr(SecureAuthUser(1, UPDATE_KEY))

    def test_tb2016_002_challenge_data_is_4_to_64_octets(self):
        for octets in (3, 65):
            with pytest.raises(ValueError, match="TB2016-002"):
                SecureAuthConfig(users=(SecureAuthUser(1, UPDATE_KEY),), challenge_data=octets)
        for octets in (4, 64):
            SecureAuthConfig(users=(SecureAuthUser(1, UPDATE_KEY),), challenge_data=octets)


class TestDeviceAttributes:
    def test_attributes_report_version_5_and_18_statistics(self):
        auth = SecureAuthentication(SecureAuthConfig(users=(SecureAuthUser(1, UPDATE_KEY),)))
        store = DeviceAttributes(
            {
                Variation.SECURE_AUTHENTICATION_VERSION: Attribute.unsigned(0),
                Variation.SECURITY_STATISTICS_PER_ASSOCIATION: Attribute.unsigned(0),
            }
        )
        master = TestMaster(Session(Reader(), attributes=store, secure_authentication=auth))
        # Two reads of group 0, qualifier 0x00, range 0 to 0: variations 209 and 210.
        (reply,) = master.read(bytes.fromhex("00 D1 00 00 00 00 D2 00 00 00")).fragments
        # Group 0 variation 209, range 0 to 0, unsigned of one octet: 5. Then
        # variation 210, the same: 18.
        assert reply.body == bytes.fromhex("00 D1 00 00 00 02 01 05 00 D2 00 00 00 02 01 12")


def wrapped_key_change(
    keys: MasterKeys, status: Fragment, *, key_length: int = 16, extra: bytes = b""
) -> bytes:
    """A g120v6 for ``status`` with session keys of ``key_length`` octets, then ``extra``."""
    data = object_data(status)
    length = struct.unpack_from("<H", data, 9)[0]
    plain = struct.pack("<H", key_length) + bytes([0xC1] * key_length)
    plain += bytes([0x3A] * key_length) + data[: 11 + length] + extra
    plain += bytes(-len(plain) % 8)
    payload = data[:4] + struct.pack("<H", keys.user) + wrap(keys.update_key, plain)
    return keys.raw_fragment(0x20, g120(6, payload))


def pending_challenge(keys: MasterKeys) -> tuple[bytes, Fragment]:
    """Send a direct operate and return it with the challenge that answered it."""
    critical = keys.raw_fragment(0x05, CROB)
    (challenge,) = keys.send(critical)
    assert challenge.octets[4:6] == bytes([120, 1])
    return critical, challenge


def answered(keys: MasterKeys) -> None:
    """Authenticate one control by challenge and reply, as Aggressive Mode needs first."""
    critical, challenge = pending_challenge(keys)
    (response,) = keys.reply(challenge, critical)
    assert response.function == 0x81


class TestKeyChangeLimits:
    def test_wrapped_data_longer_than_any_valid_key_change_is_not_unwrapped(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        # A key change needs no authentication, so its size is checked before
        # the costly unwrap (D129).
        unwrapped: list[int] = []
        real = secure_auth.unwrap

        def counted(kek: bytes, ciphertext: bytes) -> bytes:
            unwrapped.append(len(ciphertext))
            return real(kek, ciphertext)

        monkeypatch.setattr(secure_auth, "unwrap", counted)
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        status = keys.status()
        data = object_data(status)
        # KSQ 1, user 1, then 2,032 octets that are 254 blocks of "wrapped" data.
        oversized = keys.raw_fragment(0x20, g120(6, data[:4] + b"\x01\x00" + bytes(2032)))
        assert keys.send(oversized) == []
        assert not unwrapped
        assert auth.statistics()[Statistic.FAILED_SESSION_KEY_CHANGES] == 1

    def test_one_block_more_than_the_largest_valid_key_change_is_not_unwrapped(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        unwrapped: list[int] = []
        real = secure_auth.unwrap

        def counted(kek: bytes, ciphertext: bytes) -> bytes:
            unwrapped.append(len(ciphertext))
            return real(kek, ciphertext)

        monkeypatch.setattr(secure_auth, "unwrap", counted)
        master, auth, _, _, _ = build(challenge_data=64)
        keys = MasterKeys(master)
        # Two 64-octet keys and a 75-octet key status: 205 octets, padded to
        # 208, and wrapped to 216. Eight more octets is one block too many.
        assert keys.send(wrapped_key_change(keys, keys.status(), key_length=64)) != []
        assert unwrapped == [216]
        assert auth.key_status(1) is KeyStatus.OK
        too_long = wrapped_key_change(keys, keys.status(), key_length=64, extra=bytes(8))
        assert keys.send(too_long) == []
        assert unwrapped == [216]
        assert auth.key_status(1) is KeyStatus.AUTH_FAIL

    def test_key_change_with_the_key_status_of_another_ksq_is_refused(self):
        # 7.5.5.3: the KSQ of a key change is the one of the key status it answers.
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        fragment = wrapped_key_change(keys, keys.status())
        # Byte 8 is the first octet of the KSQ: 1 becomes 2. The wrapped key
        # status inside still carries KSQ 1.
        changed = fragment[:8] + b"\x02" + fragment[9:]
        assert keys.send(changed) == []
        assert auth.key_status(1) is KeyStatus.AUTH_FAIL

    def test_captured_key_change_replayed_after_a_restart_is_refused(self):
        # KSQ starts again at 0 after a restart, so only the key status inside
        # the wrapped data, with its fresh challenge data, tells the replay apart.
        master, auth, _, _, _ = build(random=Fresh())
        keys = MasterKeys(master)
        keys.establish()
        captured = keys.key_change
        master.session.restart()
        keys.status()
        assert keys.send(captured) == []
        assert auth.key_status(1) is KeyStatus.AUTH_FAIL

    def test_valid_key_change_while_waiting_discards_the_pending_request(self):
        # Table 7-8 row 24: applied, and the pending critical request is dropped.
        master, auth, outputs, _, events = build()
        keys = MasterKeys(master)
        keys.establish()
        # A key status request is discarded while a challenge waits, so the
        # master asks before the critical request.
        status = keys.status()
        critical, challenge = pending_challenge(keys)
        discarded = auth.statistics()[Statistic.DISCARDED_MESSAGES]
        (status,) = keys.change(status)
        assert object_data(status)[7] == KeyStatus.OK
        assert not auth.waiting_for_reply
        assert auth.statistics()[Statistic.SESSION_KEY_CHANGES] == 2
        assert auth.statistics()[Statistic.FAILED_SESSION_KEY_CHANGES] == 0
        assert auth.statistics()[Statistic.DISCARDED_MESSAGES] == discarded + 1
        # The reply to the dropped challenge finds nothing to answer.
        assert keys.reply(challenge, critical) == []
        assert outputs.operated == []
        kinds = [e.kind for e in events]
        assert kinds.count(SecurityEventKind.SESSION_KEYS_CHANGED) == 2

    def test_key_status_requests_count_across_key_changes(self):
        # 7.6.1.4.6: the limit is per key change interval, so a master that
        # rekeys each time it asks still reaches it.
        master, _, _, _, events = build(max_key_status_requests=2)
        keys = MasterKeys(master)
        for _ in range(3):
            keys.establish()
        assert SecurityEventKind.KEY_STATUS_REQUESTS_EXCEEDED in [e.kind for e in events]


class TestRestart:
    def test_restart_keeps_the_security_statistics(self):
        # Table 11-19: security statistics are retained over a restart.
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        before = auth.statistics()
        master.session.restart()
        assert auth.statistics() == before
        assert before[Statistic.SUCCESSFUL_AUTHENTICATIONS] == 1
        assert before[Statistic.TOTAL_MESSAGES_RECEIVED] == 4

    def test_restart_is_not_reported_as_a_communications_failure(self):
        master, auth, _, _, events = build()
        MasterKeys(master).establish()
        master.session.restart()
        assert auth.key_status(1) is KeyStatus.NOT_INIT
        assert SecurityEventKind.COMMUNICATIONS_FAILED not in [e.kind for e in events]

    def test_restart_sets_each_moving_maximum_from_the_current_count(self):
        # 7.5.2.2: after a restart, Max Authentication Failures is the count
        # now plus the threshold, so earlier failures do not count twice.
        master, auth, _, _, events = build(thresholds={Statistic.AUTHENTICATION_FAILURES: 2})
        keys = MasterKeys(master)
        keys.establish()
        for _ in range(2):
            critical, challenge = pending_challenge(keys)
            keys.reply(challenge, critical, key=bytes(16))
        master.session.restart()
        keys.establish()
        critical, challenge = pending_challenge(keys)
        keys.reply(challenge, critical, key=bytes(16))
        assert auth.statistics()[Statistic.AUTHENTICATION_FAILURES] == 3
        assert auth.key_status(1) is KeyStatus.OK
        assert SecurityEventKind.AUTHENTICATION_FAILURES_EXCEEDED not in [e.kind for e in events]


class TestReplyRefusals:
    @pytest.mark.parametrize("user", [0, 7])
    def test_reply_naming_user_0_or_an_unknown_user_is_refused(self, user: int):
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        critical, challenge = pending_challenge(keys)
        payload = object_data(challenge)[:4] + struct.pack("<H", user)
        payload += mac(CONTROL_KEY, challenge.octets, critical)
        (error,) = keys.send(bytes([challenge.octets[0] & 0x0F | 0xC0, 0x20]) + g120(2, payload))
        # g120v7: CSQ 1, the user the reply named, association 0, code 1.
        assert object_data(error)[:9] == bytes.fromhex("01000000") + struct.pack(
            "<H", user
        ) + bytes.fromhex("0000 01")
        assert outputs.operated == []
        assert auth.statistics()[Statistic.AUTHENTICATION_FAILURES] == 1

    def test_reply_timeouts_past_their_maximum_set_comm_fail(self):
        # Table 7-8 row 8: Max Reply Timeouts exceeded is a communications failure.
        master, auth, _, clock, events = build()
        keys = MasterKeys(master)
        keys.establish()
        for _ in range(DEFAULT_THRESHOLDS[Statistic.REPLY_TIMEOUTS] + 1):
            pending_challenge(keys)
            clock.now += 3
        assert auth.key_status(1) is KeyStatus.COMM_FAIL
        assert auth.statistics()[Statistic.REPLY_TIMEOUTS] == 4
        assert SecurityEventKind.COMMUNICATIONS_FAILED in [e.kind for e in events]

    def test_rekeys_past_their_maximum_are_reported(self):
        # Table 7-8 row 11: once rekeys due to authentication failure pass
        # their maximum, the next excess is reported rather than rekeyed (D134).
        master, auth, _, _, events = build(
            thresholds={
                Statistic.AUTHENTICATION_FAILURES: 1,
                Statistic.REKEYS_DUE_TO_AUTH_FAILURE: 1,
                Statistic.ERROR_MESSAGES_SENT: 100,
            }
        )
        keys = MasterKeys(master)
        keys.establish()
        for _ in range(6):
            critical, challenge = pending_challenge(keys)
            keys.reply(challenge, critical, key=bytes(16))
        kinds = [e.kind for e in events]
        assert kinds.count(SecurityEventKind.AUTHENTICATION_FAILURES_EXCEEDED) == 2
        assert kinds.count(SecurityEventKind.REKEYS_EXCEEDED) == 1
        assert auth.statistics()[Statistic.REKEYS_DUE_TO_AUTH_FAILURE] == 2

    def test_error_object_from_the_master_ends_the_pending_challenge(self):
        # Table 7-8 row 13.
        master, auth, _, _, events = build()
        keys = MasterKeys(master)
        keys.establish()
        pending_challenge(keys)
        # g120v7: CSQ 1, user 1, association 0, code 1, time 0.
        error = g120(7, bytes.fromhex("01000000 0100 0000 01 000000000000"))
        assert keys.send(keys.raw_fragment(0x21, error)) == []
        assert not auth.waiting_for_reply
        assert auth.statistics()[Statistic.ERROR_MESSAGES_RECEIVED] == 1
        assert SecurityEventKind.ERROR_RECEIVED in [e.kind for e in events]

    def test_function_0x21_without_an_error_object_leaves_the_challenge_pending(self):
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        pending_challenge(keys)
        # g120v4 (a key status request) is not an error object.
        body = bytes([120, 4, 0x07, 1, 1, 0])
        assert keys.send(keys.raw_fragment(0x21, body)) == []
        assert auth.waiting_for_reply
        assert auth.statistics()[Statistic.ERROR_MESSAGES_RECEIVED] == 0

    def test_tb2016_002_master_challenge_longer_than_64_octets_is_not_answered(self):
        # TB2016-002 3.1.1.4: challenge data is 4 to 64 octets.
        master, auth, _, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        master.read(bytes.fromhex("3C 01 06"))
        sent = auth.statistics()[Statistic.CRITICAL_MESSAGES_SENT]
        head = bytes.fromhex("09000000 0100 04 01")
        assert keys.send(keys.raw_fragment(0x20, g120(1, head + bytes(65)))) == []
        assert auth.statistics()[Statistic.CRITICAL_MESSAGES_SENT] == sent
        (reply,) = keys.send(keys.raw_fragment(0x20, g120(1, head + bytes(64))))
        assert reply.octets[4:6] == bytes([120, 2])


class TestAggressiveModeWhileWaiting:
    def test_valid_aggressive_mode_request_replaces_a_pending_challenge(self):
        # Table 7-8 row 17, with the CSQ of the pending challenge (7.5.2.3.3 rule d).
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        critical, challenge = pending_challenge(keys)
        keys.challenge = challenge.octets
        # A latch off (0x04) at index 1, so the request carried out is told apart.
        other = bytes.fromhex("0C 01 17 01 01 04 01 00000000 00000000 00")
        (response,) = keys.send(keys.aggressive(0x05, other, csq=2))
        assert response.function == 0x81
        assert response.body == other
        assert not auth.waiting_for_reply
        assert keys.reply(challenge, critical) == []
        assert [c.index for c in outputs.operated] == [0, 1]

    def test_aggressive_mode_confirm_is_processed_while_a_challenge_is_pending(self):
        # Table 7-8 row 18: the confirm is processed and the challenge still waits.
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        critical, challenge = pending_challenge(keys)
        keys.challenge = challenge.octets
        assert keys.send(keys.aggressive(0x00, b"", csq=2)) == []
        assert auth.waiting_for_reply
        assert auth.statistics()[Statistic.SUCCESSFUL_AUTHENTICATIONS] == 2
        (response,) = keys.reply(challenge, critical)
        assert response.function == 0x81
        assert len(outputs.operated) == 2

    def test_invalid_aggressive_mode_request_while_waiting_is_discarded(self):
        # Table 7-8 row 22: no error, and the challenge still waits.
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        _, challenge = pending_challenge(keys)
        keys.challenge = challenge.octets
        assert keys.send(keys.aggressive(0x05, CROB, csq=2, key=bytes(16))) == []
        assert auth.waiting_for_reply
        assert auth.statistics()[Statistic.AUTHENTICATION_FAILURES] == 1
        assert len(outputs.operated) == 1

    def test_invalid_aggressive_mode_requests_while_waiting_reach_max_failures(self):
        # Rows 10 and 12: the failure counts toward Max Authentication Failures.
        master, auth, _, _, events = build(thresholds={Statistic.AUTHENTICATION_FAILURES: 1})
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        _, challenge = pending_challenge(keys)
        keys.challenge = challenge.octets
        for csq in (2, 3):
            keys.send(keys.aggressive(0x05, CROB, csq=csq, key=bytes(16)))
        assert auth.key_status(1) is KeyStatus.AUTH_FAIL
        assert SecurityEventKind.AUTHENTICATION_FAILURES_EXCEEDED in [e.kind for e in events]

    def test_aggressive_mode_during_the_first_challenge_is_refused(self):
        # 7.5.2.3.4: Aggressive Mode is invalid until a reply has been received.
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        _, challenge = pending_challenge(keys)
        keys.challenge = challenge.octets
        assert keys.send(keys.aggressive(0x05, CROB, csq=1)) == []
        assert auth.waiting_for_reply
        assert outputs.operated == []

    def test_aggressive_mode_after_a_key_change_needs_a_new_reply(self):
        # 7.5.2.3.4: new session keys need a challenge answered before Aggressive Mode.
        master, auth, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        keys.establish()
        (error,) = keys.send(keys.aggressive(0x05, CROB, csq=2))
        assert object_data(error)[8] == 1
        assert len(outputs.operated) == 1
        assert auth.statistics()[Statistic.AUTHENTICATION_FAILURES] == 1

    def test_aggressive_mode_with_a_malformed_mac_trailer_is_refused(self):
        # A.45.9: g120v9, qualifier 0x5B, count 1, size equal to the MAC length.
        master, _, outputs, _, _ = build()
        keys = MasterKeys(master)
        keys.establish()
        answered(keys)
        fragment = keys.aggressive(0x05, CROB, csq=2)
        # The size field says 8 where the MAC is 16 octets.
        malformed = fragment[:-18] + b"\x08\x00" + fragment[-16:]
        (error,) = keys.send(malformed)
        assert object_data(error)[8] == 1
        assert len(outputs.operated) == 1


class TestStatisticEvents:
    def test_unauthenticated_junk_keeps_one_event_per_statistic(self):
        # Each discarded request moves three statistics toward their thresholds.
        # Only the newest event of each is kept, so the class's buffer does not
        # overflow and its other events are not lost (D130).
        buffers = EventBuffers(capacity=20)
        master, auth, _, _, _ = build(buffers=buffers)
        keys = MasterKeys(master)
        for _ in range(300):
            # Function 0x20 with no object.
            keys.send(keys.raw_fragment(0x20, b""))
        assert auth.statistics()[Statistic.DISCARDED_MESSAGES] == 300
        assert buffers.count(EventClass.CLASS_3) == 3
        assert not buffers.overflowed()

    def test_newer_statistic_event_replaces_the_buffered_one(self):
        buffers = EventBuffers()
        buffers.record_security_statistic(9, 10, event_class=EventClass.CLASS_3, timestamp_ms=1)
        buffers.record_security_statistic(6, 100, event_class=EventClass.CLASS_3, timestamp_ms=2)
        newest = buffers.record_security_statistic(
            9, 20, event_class=EventClass.CLASS_3, timestamp_ms=3
        )
        assert buffers.count(EventClass.CLASS_3) == 2
        buffers.drop([newest])
        assert buffers.count(EventClass.CLASS_3) == 1
        buffers.record_security_statistic(9, 30, event_class=EventClass.CLASS_3, timestamp_ms=4)
        assert buffers.count(EventClass.CLASS_3) == 2


class TestCriticalConfig:
    def test_confirm_cannot_be_made_critical(self):
        # 7.5.2.3.2 e: a critical confirm is challenged inside the response it
        # confirms, which this outstation does not do.
        with pytest.raises(ValueError, match="0x00"):
            SecureAuthConfig(users=(SecureAuthUser(1, UPDATE_KEY),), extra_critical=frozenset({0}))
