"""TLS for a master: the client context, made from files.

An outstation that listens with TLS usually checks the master's certificate
against an allow-list, as this library's listener does (D8), so a master
needs a certificate and its key as well as the authority that signed the
outstation's. :class:`TlsSettings` names the files
and makes the context. The key's password, when it has one, is a secret and
is never one of the settings: it is read from ``PY1815_MASTER_KEY_PASSWORD``.

The settings also carry a :class:`~py1815.tlspolicy.TlsPolicy`: the TLS
versions, the suites, the key-exchange groups and the signature schemes, and
``pqc`` for TLS 1.3 with ML-KEM key exchange and ML-DSA signatures only. Left
out, the context keeps its defaults.

Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import os
import ssl
from collections.abc import Mapping
from dataclasses import dataclass, fields
from typing import Any

from py1815.tlspolicy import LISTS, TlsPolicy

#: Where the password of an encrypted key is read from.
PASSWORD_VARIABLE = "PY1815_MASTER_KEY_PASSWORD"


#: The settings that name a file or a host name.
_PATHS = ("ca", "certificate", "key", "server_name")


@dataclass(frozen=True)
class TlsSettings:
    """The files of a master's TLS connection, the name it checks, and its policy.

    Every field is optional. With none given the outstation is checked
    against the system's own authorities, the master offers no certificate,
    which an outstation that requires one refuses, and the context offers
    TLS 1.2 and 1.3 with Python's default suites, groups and signature schemes.
    """

    #: A file of the authorities the outstation's certificate is checked
    #: against, in PEM. The system's own when None.
    ca: str | None = None
    #: The master's certificate, in PEM, with its chain if it has one.
    certificate: str | None = None
    #: The master's private key, in PEM. None when it is in ``certificate``.
    key: str | None = None
    #: The name the outstation's certificate is checked against, when it is
    #: not the host connected to.
    server_name: str | None = None
    #: The lowest TLS version, ``"1.2"`` or ``"1.3"``. 1.2 when None.
    min_version: str | None = None
    #: The highest TLS version, ``"1.2"`` or ``"1.3"``.
    max_version: str | None = None
    #: TLS 1.2 suites by OpenSSL name. Replaces the default list.
    ciphers: tuple[str, ...] | None = None
    #: TLS 1.3 suites by IANA name, in order of preference. Replaces the default list.
    ciphersuites: tuple[str, ...] | None = None
    #: Key-exchange groups, in order of preference. Replaces the default list.
    groups: tuple[str, ...] | None = None
    #: Signature schemes. Replaces the default list.
    sigalgs: tuple[str, ...] | None = None
    #: TLS 1.3 with ML-KEM key exchange and ML-DSA signatures only. The
    #: master's certificate, when one is given, must carry an ML-DSA key.
    pqc: bool = False

    def __post_init__(self) -> None:
        for name in _PATHS:
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"tls.{name} is a path or a name, as text")
        if self.key is not None and self.certificate is None:
            raise ValueError("tls.key is the key of tls.certificate; give the certificate")
        # Validate the policy now, so a mistake is reported where it is written.
        policy = self.policy()
        for name in LISTS:
            object.__setattr__(self, name, getattr(policy, name))

    def policy(self) -> TlsPolicy:
        """Return the TLS policy these settings give."""
        return TlsPolicy(
            min_version=self.min_version,
            max_version=self.max_version,
            ciphers=self.ciphers,
            ciphersuites=self.ciphersuites,
            groups=self.groups,
            sigalgs=self.sigalgs,
            pqc=self.pqc,
        )

    @classmethod
    def from_mapping(cls, given: Mapping[str, Any]) -> TlsSettings:
        """Return the settings named in ``given``. Raises ``ValueError`` for others."""
        known = [each.name for each in fields(cls)]
        unknown = sorted(set(given) - set(known))
        if unknown:
            raise ValueError(f"tls.{unknown[0]} is not a setting; one of {', '.join(known)}")
        return cls(**dict(given))

    def context(self) -> ssl.SSLContext:
        """Return a client context that checks the outstation and offers the certificate.

        Raises ``OSError`` for a file that cannot be read, ``ssl.SSLError``
        for one that is not what it should be, and ``ValueError`` for a policy
        this Python or OpenSSL cannot apply or a name OpenSSL does not know.
        """
        policy = self.policy()
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        policy.apply(context)
        policy.check_certificate(self.certificate)
        if self.certificate is not None:
            context.load_cert_chain(
                self.certificate, self.key, password=os.environ.get(PASSWORD_VARIABLE) or None
            )
        return context

    def describe(self) -> dict[str, Any]:
        """Return the settings as a JSON-compatible dict. It holds no secret."""
        described: dict[str, Any] = {}
        for each in fields(self):
            value = getattr(self, each.name)
            described[each.name] = list(value) if isinstance(value, tuple) else value
        return described


__all__ = ["PASSWORD_VARIABLE", "TlsSettings"]
