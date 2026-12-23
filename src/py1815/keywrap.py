"""AES and the AES key wrap of IETF RFC 3394, in the standard library only.

Secure Authentication carries session keys wrapped under the update key with
the AES key wrap (IEEE 1815-2012 7.6.1.2.1 and 7.6.2.2.1), and Python's standard
library has no AES. Decision D1 rules out a third-party package at run time, so
the block cipher is here: FIPS 197, for 128-bit and 256-bit keys, which are the
two update key sizes the standard names.

The tables are built when the module loads, from the field arithmetic FIPS 197
section 5.1.1 defines, rather than typed in, and the tests hold the cipher to
the FIPS 197 Appendix C vectors and the wrap to the RFC 3394 section 4 vectors.

This is a table-driven implementation, so its timing depends on the key and the
data. The outstation unwraps whatever a session key change carries, and a key
change needs no authentication, so a sender can have the outstation unwrap data
of its choosing once per key status request and key change it sends. The
outstation bounds the length it will unwrap before it starts, which bounds the
cost of each, and D129 records the trade-off.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import hmac

#: The initial value RFC 3394 section 2.2.3.1 defines, which IEEE 1815-2012
#: 7.6.1.2.1 calls the default initialization vector.
DEFAULT_IV = bytes.fromhex("A6A6A6A6A6A6A6A6")

#: Key sizes this module accepts, in octets: AES-128 and AES-256.
KEY_SIZES = frozenset({16, 32})


class KeyWrapError(ValueError):
    """Wrapped data that is malformed, or whose integrity check fails."""


def _xtime(value: int) -> int:
    """Multiply by x in GF(2^8) modulo the AES polynomial (FIPS 197 4.2.1)."""
    value <<= 1
    return (value ^ 0x11B) if value & 0x100 else value


def _multiply(a: int, b: int) -> int:
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = _xtime(a)
        b >>= 1
    return product


def _build_sbox() -> tuple[bytes, bytes]:
    """The S-box and its inverse: the field inverse, then the affine map (FIPS 197 5.1.1)."""
    inverse = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _multiply(a, b) == 1:
                inverse[a] = b
                break
    sbox = bytearray(256)
    for x in range(256):
        b = inverse[x]
        s = b
        for shift in range(1, 5):
            s ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
        sbox[x] = s ^ 0x63
    inverse_sbox = bytearray(256)
    for x, s in enumerate(sbox):
        inverse_sbox[s] = x
    return bytes(sbox), bytes(inverse_sbox)


_SBOX, _INV_SBOX = _build_sbox()
_MUL = {factor: bytes(_multiply(x, factor) for x in range(256)) for factor in (2, 3, 9, 11, 13, 14)}


def _expand_key(key: bytes) -> list[list[int]]:
    """The round keys, one 16-octet list per round (FIPS 197 5.2)."""
    if len(key) not in KEY_SIZES:
        raise ValueError(f"an AES key here is 16 or 32 octets, not {len(key)}")
    nk = len(key) // 4
    rounds = nk + 6
    words = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - nk], temp, strict=True)])
    return [[b for word in words[4 * r : 4 * r + 4] for b in word] for r in range(rounds + 1)]


def _shift_rows(state: list[int]) -> list[int]:
    # State is column-major: octet 4c + r is row r of column c.
    return [state[(4 * ((i // 4 + i % 4) % 4)) + i % 4] for i in range(16)]


def _inv_shift_rows(state: list[int]) -> list[int]:
    return [state[(4 * ((i // 4 - i % 4) % 4)) + i % 4] for i in range(16)]


def _mix_columns(state: list[int]) -> list[int]:
    m2, m3 = _MUL[2], _MUL[3]
    out = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
        out += [
            m2[a0] ^ m3[a1] ^ a2 ^ a3,
            a0 ^ m2[a1] ^ m3[a2] ^ a3,
            a0 ^ a1 ^ m2[a2] ^ m3[a3],
            m3[a0] ^ a1 ^ a2 ^ m2[a3],
        ]
    return out


def _inv_mix_columns(state: list[int]) -> list[int]:
    m9, m11, m13, m14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
    out = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c : 4 * c + 4]
        out += [
            m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3],
            m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3],
            m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3],
            m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3],
        ]
    return out


def _encrypt(schedule: list[list[int]], block: bytes) -> bytes:
    """Encrypt one 16-octet block under an expanded key (FIPS 197 5.1)."""
    state = [b ^ k for b, k in zip(block, schedule[0], strict=True)]
    for round_key in schedule[1:-1]:
        state = _mix_columns(_shift_rows([_SBOX[b] for b in state]))
        state = [b ^ k for b, k in zip(state, round_key, strict=True)]
    state = _shift_rows([_SBOX[b] for b in state])
    return bytes(b ^ k for b, k in zip(state, schedule[-1], strict=True))


def _decrypt(schedule: list[list[int]], block: bytes) -> bytes:
    """Decrypt one 16-octet block under an expanded key (FIPS 197 5.3)."""
    state = [b ^ k for b, k in zip(block, schedule[-1], strict=True)]
    for round_key in reversed(schedule[1:-1]):
        state = [_INV_SBOX[b] for b in _inv_shift_rows(state)]
        state = _inv_mix_columns([b ^ k for b, k in zip(state, round_key, strict=True)])
    state = [_INV_SBOX[b] for b in _inv_shift_rows(state)]
    return bytes(b ^ k for b, k in zip(state, schedule[0], strict=True))


def encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt one 16-octet block with AES (FIPS 197 5.1)."""
    if len(block) != 16:
        raise ValueError(f"an AES block is 16 octets, not {len(block)}")
    return _encrypt(_expand_key(key), block)


def decrypt_block(key: bytes, block: bytes) -> bytes:
    """Decrypt one 16-octet block with AES (FIPS 197 5.3)."""
    if len(block) != 16:
        raise ValueError(f"an AES block is 16 octets, not {len(block)}")
    return _decrypt(_expand_key(key), block)


def wrap(kek: bytes, plaintext: bytes) -> bytes:
    """Wrap key data under a key-encryption key (RFC 3394 2.2.1)."""
    if len(plaintext) < 16 or len(plaintext) % 8:
        raise ValueError("key data to wrap is at least 16 octets, in a multiple of 8")
    n = len(plaintext) // 8
    schedule = _expand_key(kek)
    a = DEFAULT_IV
    r = [plaintext[8 * i : 8 * i + 8] for i in range(n)]
    for j in range(6):
        for i in range(n):
            b = _encrypt(schedule, a + r[i])
            t = n * j + i + 1
            a = (int.from_bytes(b[:8], "big") ^ t).to_bytes(8, "big")
            r[i] = b[8:]
    return a + b"".join(r)


def unwrap(kek: bytes, ciphertext: bytes) -> bytes:
    """Unwrap key data and check its integrity (RFC 3394 2.2.2 and 2.2.3).

    Raises:
        KeyWrapError: The data is not a whole number of 8-octet blocks, or
            the integrity check fails, which is what a wrong key looks like.
    """
    if len(ciphertext) < 24 or len(ciphertext) % 8:
        raise KeyWrapError("wrapped key data is at least 24 octets, in a multiple of 8")
    n = len(ciphertext) // 8 - 1
    # The key schedule is expanded once for the whole unwrap, not once per block.
    schedule = _expand_key(kek)
    a = ciphertext[:8]
    r = [ciphertext[8 * (i + 1) : 8 * (i + 2)] for i in range(n)]
    for j in range(5, -1, -1):
        for i in range(n - 1, -1, -1):
            t = n * j + i + 1
            masked = (int.from_bytes(a, "big") ^ t).to_bytes(8, "big")
            b = _decrypt(schedule, masked + r[i])
            a = b[:8]
            r[i] = b[8:]
    if not hmac.compare_digest(a, DEFAULT_IV):
        raise KeyWrapError("the key wrap integrity check failed")
    return b"".join(r)
