"""A TLS policy: versions, cipher suites, key-exchange groups and signature schemes.

A policy names what a TLS context offers and accepts, so no list is written
into the code that makes the context. Each field is optional. A field left out
keeps the context's default. A list that is given replaces the default list for
that setting completely; it never adds to it.

``pqc`` restricts a connection to TLS 1.3 with ML-KEM key exchange
(FIPS 203) and ML-DSA signatures (FIPS 204), and requires the local certificate
to carry an ML-DSA key. A peer that cannot do this fails the handshake.

Setting the TLS 1.3 suites, the groups and the signature schemes needs the
``SSLContext`` methods Python 3.15 added, and ``pqc`` also needs OpenSSL 3.5 or
later. A policy that asks for one of them on a platform without it raises
``ValueError``: a setting is never ignored.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import base64
import binascii
import platform
import re
import ssl
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, fields
from typing import Any

#: The TLS versions a policy can name, by the text it names them with.
VERSIONS: Mapping[str, ssl.TLSVersion] = {
    "1.2": ssl.TLSVersion.TLSv1_2,
    "1.3": ssl.TLSVersion.TLSv1_3,
}

#: The groups ``pqc`` offers when ``groups`` is left out: hybrid ML-KEM groups.
PQC_GROUPS: tuple[str, ...] = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

#: Every group ``pqc`` allows: the hybrids, and ML-KEM alone.
ML_KEM_GROUPS: tuple[str, ...] = (*PQC_GROUPS, "MLKEM512", "MLKEM768", "MLKEM1024")

#: The signature schemes ``pqc`` offers when ``sigalgs`` is left out, and the only ones it allows.
PQC_SIGALGS: tuple[str, ...] = ("mldsa87", "mldsa65", "mldsa44")

#: The TLS 1.3 suite ``pqc`` offers when ``ciphersuites`` is left out: 256-bit symmetric strength.
PQC_CIPHERSUITES: tuple[str, ...] = ("TLS_AES_256_GCM_SHA384",)

#: The subject public key algorithms of ML-DSA (FIPS 204), by object identifier.
ML_DSA_KEYS: Mapping[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

#: Other key algorithms, by object identifier, to name them in an error.
_OTHER_KEYS: Mapping[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

#: The context methods each field needs, beyond what every supported Python has.
_METHODS: Mapping[str, tuple[str, ...]] = {
    "ciphersuites": ("set_ciphersuites",),
    "groups": ("set_groups",),
    "sigalgs": ("set_client_sigalgs", "set_server_sigalgs"),
    "pqc": ("set_ciphersuites", "set_groups", "set_client_sigalgs", "set_server_sigalgs"),
}

#: The list fields, in the order they are applied.
LISTS: tuple[str, ...] = ("ciphers", "ciphersuites", "groups", "sigalgs")

#: Characters that make an OpenSSL cipher string more than one plain name.
_CIPHER_OPERATORS = re.compile(r"[!:@+,\s]|^-")
#: Characters that cannot be in one group, suite or signature scheme name.
_SEPARATORS = re.compile(r"[:,\s]")

_PEM_CERTIFICATE = re.compile(
    rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL
)


@dataclass(frozen=True)
class TlsPolicy:
    """What a TLS context offers and accepts.

    Every field is optional. With none given the context keeps its defaults.
    A list replaces the context's default list for that setting. Lists are
    stored as tuples; a list or a tuple of names may be given.
    """

    #: The lowest TLS version, ``"1.2"`` or ``"1.3"``.
    min_version: str | None = None
    #: The highest TLS version, ``"1.2"`` or ``"1.3"``.
    max_version: str | None = None
    #: TLS 1.2 suites, by OpenSSL name (``ECDHE-ECDSA-AES128-GCM-SHA256``). Each entry
    #: names one suite. A CCM8 suite lowers the context's OpenSSL security level to 0.
    ciphers: tuple[str, ...] | None = None
    #: TLS 1.3 suites, by IANA name (``TLS_AES_256_GCM_SHA384``), in order of preference.
    ciphersuites: tuple[str, ...] | None = None
    #: Key-exchange groups (``X25519MLKEM768``, ``secp256r1``), in order of preference.
    groups: tuple[str, ...] | None = None
    #: Signature schemes (``mldsa65``, ``ecdsa_secp256r1_sha256``), for both ends.
    sigalgs: tuple[str, ...] | None = None
    #: TLS 1.3 with ML-KEM key exchange and ML-DSA signatures only.
    pqc: bool = False

    def __post_init__(self) -> None:
        for name in ("min_version", "max_version"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or value not in VERSIONS):
                raise ValueError(f"tls.{name} is one of {', '.join(VERSIONS)}, as text")
        for name in LISTS:
            object.__setattr__(self, name, _names(name, getattr(self, name)))
        if not isinstance(self.pqc, bool):
            raise ValueError("tls.pqc is true or false")
        low, high = self.min_version, self.max_version
        if low is not None and high is not None and VERSIONS[low] > VERSIONS[high]:
            raise ValueError(f"tls.min_version {low} is above tls.max_version {high}")
        if self.pqc:
            self._check_pqc()

    def _check_pqc(self) -> None:
        for name in ("min_version", "max_version"):
            value = getattr(self, name)
            if value is not None and value != "1.3":
                raise ValueError(
                    f"tls.pqc uses TLS 1.3 only; set tls.{name} to 1.3 or leave it out"
                )
        if self.ciphers is not None:
            raise ValueError(
                "tls.ciphers names TLS 1.2 suites and tls.pqc uses TLS 1.3 only; "
                "leave tls.ciphers out"
            )
        for name, allowed, kind in (
            ("groups", ML_KEM_GROUPS, "an ML-KEM group"),
            ("sigalgs", PQC_SIGALGS, "an ML-DSA signature scheme"),
        ):
            known = {each.casefold() for each in allowed}
            for each in getattr(self, name) or ():
                if each.casefold() not in known:
                    raise ValueError(
                        f"tls.{name}: {each} is not {kind}, and tls.pqc allows only "
                        f"{', '.join(allowed)}"
                    )

    def effective(self, name: str) -> Any:
        """Return the value a field takes, with the ``pqc`` defaults filled in."""
        value = getattr(self, name)
        if not self.pqc or value is not None:
            return value
        return {
            "min_version": "1.3",
            "max_version": "1.3",
            "ciphersuites": PQC_CIPHERSUITES,
            "groups": PQC_GROUPS,
            "sigalgs": PQC_SIGALGS,
        }.get(name, value)

    def check_platform(self, context: ssl.SSLContext) -> None:
        """Raise ``ValueError`` when this Python or OpenSSL cannot apply the policy."""
        for name, methods in _METHODS.items():
            if not getattr(self, name):
                continue
            if not all(hasattr(context, method) for method in methods):
                raise ValueError(
                    f"tls.{name} needs Python 3.15 or later (this is {platform.python_version()})"
                )
        if self.pqc and ssl.OPENSSL_VERSION_INFO < (3, 5):
            raise ValueError(f"tls.pqc needs OpenSSL 3.5 or later (this is {ssl.OPENSSL_VERSION})")

    def apply(self, context: ssl.SSLContext) -> None:
        """Set the policy on ``context``. Fields left out keep the context's values.

        Raises ``ValueError`` for a name OpenSSL does not know, and for a field
        this Python or OpenSSL cannot apply.
        """
        self.check_platform(context)
        low, high = self.effective("min_version"), self.effective("max_version")
        if low is not None:
            context.minimum_version = VERSIONS[low]
        if high is not None:
            context.maximum_version = VERSIONS[high]
        if self.ciphers is not None:
            _set_ciphers(context, self.ciphers)
        suites = self.effective("ciphersuites")
        if suites is not None:
            _set_ciphersuites(context, suites)
        groups = self.effective("groups")
        if groups is not None:
            _set_names(context, "groups", groups, ("set_groups",))
        sigalgs = self.effective("sigalgs")
        if sigalgs is not None:
            _set_names(context, "sigalgs", sigalgs, ("set_client_sigalgs", "set_server_sigalgs"))

    def check_certificate(self, path: str | None) -> None:
        """Raise ``ValueError`` when ``pqc`` is on and the certificate in ``path`` is not ML-DSA.

        Does nothing when ``pqc`` is off or no certificate is given. Raises
        ``OSError`` for a file that cannot be read.
        """
        if not self.pqc or path is None:
            return
        oid = certificate_key_algorithm(path)
        if oid not in ML_DSA_KEYS:
            algorithm = _OTHER_KEYS.get(oid, "unknown")
            raise ValueError(
                f"tls.pqc needs a certificate with an ML-DSA key; {path} has an "
                f"{algorithm} key (algorithm {oid})"
            )

    def describe(self) -> dict[str, Any]:
        """Return the policy as a JSON-compatible dict, with lists as lists."""
        described: dict[str, Any] = {}
        for each in fields(self):
            value = getattr(self, each.name)
            described[each.name] = list(value) if isinstance(value, tuple) else value
        return described


def _names(name: str, given: Any) -> tuple[str, ...] | None:
    """Return a list field as a tuple of names, or raise ``ValueError`` naming the field."""
    if given is None:
        return None
    if isinstance(given, (str, bytes)) or not isinstance(given, Iterable):
        raise ValueError(f"tls.{name} is a list of names")
    names = tuple(given)
    if not names:
        raise ValueError(f"tls.{name} is empty; give at least one name, or leave it out")
    pattern = _CIPHER_OPERATORS if name == "ciphers" else _SEPARATORS
    for each in names:
        if not isinstance(each, str) or not each:
            raise ValueError(f"tls.{name} is a list of names, as text")
        if pattern.search(each):
            raise ValueError(
                f"tls.{name}: {each!r} is not one name; give each name as its own list item"
            )
    return names


def _tls12_names(context: ssl.SSLContext) -> list[str]:
    return [each["name"] for each in context.get_ciphers() if each["protocol"] != "TLSv1.3"]


def _set_ciphers(context: ssl.SSLContext, ciphers: Sequence[str]) -> None:
    """Set the TLS 1.2 suites, after checking that each entry names one known suite."""
    for each in ciphers:
        if each.startswith("TLS_"):
            raise ValueError(f"tls.ciphers: {each} is a TLS 1.3 suite; name it in tls.ciphersuites")
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            probe.set_ciphers(f"{each}:@SECLEVEL=0")
        except ssl.SSLError:
            raise ValueError(f"tls.ciphers: OpenSSL does not know the suite {each}") from None
        if _tls12_names(probe) != [each]:
            raise ValueError(
                f"tls.ciphers: {each} is not the name of one TLS 1.2 suite; "
                "name each suite on its own"
            )
    text = ":".join(ciphers)
    if any("CCM8" in each.upper() for each in ciphers):
        # OpenSSL 3 puts CCM8 suites, with their 64-bit tag, below security level 1.
        text += ":@SECLEVEL=0"
    context.set_ciphers(text)


def _set_ciphersuites(context: ssl.SSLContext, suites: Sequence[str]) -> None:
    """Set the TLS 1.3 suites, and check that OpenSSL kept every one."""
    method = "set_ciphersuites"
    try:
        getattr(context, method)(":".join(suites))
    except ssl.SSLError:
        raise ValueError(f"tls.ciphersuites: OpenSSL knows none of {', '.join(suites)}") from None
    # OpenSSL drops a TLS 1.3 name it does not know without an error.
    kept = {each["name"] for each in context.get_ciphers() if each["protocol"] == "TLSv1.3"}
    for each in suites:
        if each not in kept:
            raise ValueError(f"tls.ciphersuites: OpenSSL does not know the suite {each}")


def _set_names(
    context: ssl.SSLContext, name: str, names: Sequence[str], methods: Sequence[str]
) -> None:
    """Set the groups or the signature schemes with each method in ``methods``."""
    text = ":".join(names)
    for method in methods:
        try:
            getattr(context, method)(text)
        except ssl.SSLError:
            raise ValueError(
                f"tls.{name}: OpenSSL does not know {_unknown(method, names)}"
            ) from None


def _unknown(method: str, names: Sequence[str]) -> str:
    """Return the first of ``names`` OpenSSL refuses alone, or all of them when none is."""
    for each in names:
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            getattr(probe, method)(each)
        except ssl.SSLError:
            return each
    return ", ".join(names)


def certificate_key_algorithm(path: str) -> str:
    """Return the object identifier of the key algorithm of the first certificate in ``path``.

    ``path`` is a PEM file, as ``SSLContext.load_cert_chain`` reads. Raises
    ``OSError`` for a file that cannot be read and ``ValueError`` for one that
    holds no certificate this can read.
    """
    with open(path, "rb") as file:
        text = file.read()
    found = _PEM_CERTIFICATE.search(text)
    if found is None:
        raise ValueError(f"{path} holds no PEM certificate")
    try:
        der = base64.b64decode(b"".join(found.group(1).split()), validate=True)
        return spki_algorithm(der)
    except (binascii.Error, ValueError):
        raise ValueError(f"{path} holds a certificate that cannot be read") from None


def spki_algorithm(der: bytes) -> str:
    """Return the dotted object identifier of a DER certificate's subject public key algorithm.

    Reads only the structure of RFC 5280 4.1 down to
    ``subjectPublicKeyInfo.algorithm.algorithm``. Raises ``ValueError`` for
    octets that do not have that structure.
    """
    certificate, _ = _element(der, 0, 0x30)
    tbs, _ = _element(der, certificate, 0x30)
    position = tbs
    if der[position : position + 1] == b"\xa0":
        _, position = _element(der, position, 0xA0)  # version [0] EXPLICIT
    # serialNumber, signature, issuer, validity and subject come before the key.
    for tag in (0x02, 0x30, 0x30, 0x30, 0x30):
        _, position = _element(der, position, tag)
    spki, _ = _element(der, position, 0x30)
    algorithm, _ = _element(der, spki, 0x30)
    start, end = _element(der, algorithm, 0x06)
    return _oid(der[start:end])


def _element(der: bytes, position: int, tag: int) -> tuple[int, int]:
    """Return where the content of the DER element at ``position`` starts, and where it ends."""
    if position + 2 > len(der) or der[position] != tag:
        raise ValueError("not the expected DER element")
    length = der[position + 1]
    start = position + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or start + count > len(der):
            raise ValueError("a DER length that cannot be read")
        length = int.from_bytes(der[start : start + count], "big")
        start += count
    end = start + length
    if end > len(der):
        raise ValueError("a DER element longer than the certificate")
    return start, end


def _oid(content: bytes) -> str:
    """Return the dotted form of the content octets of a DER object identifier."""
    if not content or content[-1] & 0x80:
        raise ValueError("an object identifier that cannot be read")
    arcs: list[int] = []
    value = 0
    for octet in content:
        value = (value << 7) | (octet & 0x7F)
        if not octet & 0x80:
            arcs.append(value)
            value = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(each) for each in (first, arcs[0] - 40 * first, *arcs[1:]))


__all__ = [
    "LISTS",
    "ML_DSA_KEYS",
    "ML_KEM_GROUPS",
    "PQC_CIPHERSUITES",
    "PQC_GROUPS",
    "PQC_SIGALGS",
    "VERSIONS",
    "TlsPolicy",
    "certificate_key_algorithm",
    "spki_algorithm",
]
