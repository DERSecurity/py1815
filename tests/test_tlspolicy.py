"""The TLS policy: validation, what it sets on a context, and the ML-DSA certificate check.

Tests that set TLS 1.3 suites, groups or signature schemes on a real context
need Python 3.15 or later, and skip elsewhere with that reason.
"""

from __future__ import annotations

import ssl
import sys
import types

import pytest

from py1815.master.tls import TlsSettings
from py1815.tlspolicy import (
    ML_KEM_GROUPS,
    PQC_CIPHERSUITES,
    PQC_GROUPS,
    PQC_SIGALGS,
    TlsPolicy,
    certificate_key_algorithm,
    spki_algorithm,
)

#: True where ``SSLContext`` can set TLS 1.3 suites, groups and signature schemes.
AGILE = all(
    hasattr(ssl.SSLContext, name)
    for name in ("set_ciphersuites", "set_groups", "set_client_sigalgs", "set_server_sigalgs")
)
needs_agile = pytest.mark.skipif(not AGILE, reason="needs Python 3.15 or later")


def _client() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def _tls12(context: ssl.SSLContext) -> list[str]:
    return [each["name"] for each in context.get_ciphers() if each["protocol"] != "TLSv1.3"]


def _tls13(context: ssl.SSLContext) -> list[str]:
    return [each["name"] for each in context.get_ciphers() if each["protocol"] == "TLSv1.3"]


class TestValidation:
    @pytest.mark.parametrize("name", ["ciphers", "ciphersuites", "groups", "sigalgs"])
    def test_an_empty_list_is_refused(self, name):
        with pytest.raises(ValueError, match=rf"tls\.{name} is empty; give at least one name"):
            TlsPolicy(**{name: []})

    def test_a_list_given_as_text_is_refused(self):
        with pytest.raises(ValueError, match=r"tls\.groups is a list of names"):
            TlsPolicy(groups="X25519MLKEM768")  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("name", "value"),
        [
            ("groups", "X25519:secp256r1"),
            ("sigalgs", "mldsa65,mldsa44"),
            ("ciphersuites", "TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256"),
            ("ciphers", "HIGH:!aNULL"),
            ("ciphers", "!aNULL"),
            ("ciphers", "ECDHE-ECDSA-AES128-CCM8@SECLEVEL=0"),
            ("ciphers", "+AES"),
            ("ciphers", "-AES"),
        ],
    )
    def test_an_entry_that_holds_more_than_one_name_is_refused(self, name, value):
        with pytest.raises(ValueError, match=rf"tls\.{name}: .* is not one name"):
            TlsPolicy(**{name: [value]})

    def test_a_list_is_kept_as_a_tuple_in_the_order_given(self):
        policy = TlsPolicy(groups=["secp384r1", "X25519"])
        assert policy.groups == ("secp384r1", "X25519")
        assert policy.describe()["groups"] == ["secp384r1", "X25519"]

    @pytest.mark.parametrize("value", ["1.1", "TLSv1.3", 1.3, ["1.3"]])
    def test_a_version_is_1_2_or_1_3(self, value):
        with pytest.raises(ValueError, match=r"tls\.min_version is one of 1\.2, 1\.3"):
            TlsPolicy(min_version=value)

    def test_a_lowest_version_above_the_highest_is_refused(self):
        with pytest.raises(ValueError, match=r"tls\.min_version 1\.3 is above tls\.max_version"):
            TlsPolicy(min_version="1.3", max_version="1.2")

    def test_pqc_is_a_boolean(self):
        with pytest.raises(ValueError, match=r"tls\.pqc is true or false"):
            TlsPolicy(pqc="yes")  # type: ignore[arg-type]


class TestPqcRules:
    @pytest.mark.parametrize("name", ["min_version", "max_version"])
    def test_pqc_refuses_tls_1_2(self, name):
        with pytest.raises(ValueError, match=rf"tls\.pqc uses TLS 1\.3 only; set tls\.{name}"):
            TlsPolicy(pqc=True, **{name: "1.2"})

    def test_pqc_refuses_tls_1_2_suites(self):
        with pytest.raises(ValueError, match=r"leave tls\.ciphers out"):
            TlsPolicy(pqc=True, ciphers=["ECDHE-ECDSA-AES128-GCM-SHA256"])

    def test_pqc_refuses_a_classical_group(self):
        with pytest.raises(ValueError, match=r"tls\.groups: secp256r1 is not an ML-KEM group"):
            TlsPolicy(pqc=True, groups=["X25519MLKEM768", "secp256r1"])

    def test_pqc_refuses_a_classical_signature_scheme(self):
        with pytest.raises(
            ValueError, match=r"tls\.sigalgs: ecdsa_secp256r1_sha256 is not an ML-DSA"
        ):
            TlsPolicy(pqc=True, sigalgs=["ecdsa_secp256r1_sha256"])

    def test_pqc_accepts_every_ml_kem_group_and_tls_1_3_by_name(self):
        policy = TlsPolicy(
            pqc=True, groups=list(ML_KEM_GROUPS), min_version="1.3", max_version="1.3"
        )
        assert policy.groups == ML_KEM_GROUPS

    def test_pqc_fills_in_its_defaults(self):
        policy = TlsPolicy(pqc=True)
        assert policy.effective("min_version") == "1.3"
        assert policy.effective("max_version") == "1.3"
        assert policy.effective("groups") == PQC_GROUPS
        assert policy.effective("sigalgs") == PQC_SIGALGS
        assert policy.effective("ciphersuites") == PQC_CIPHERSUITES == ("TLS_AES_256_GCM_SHA384",)

    def test_pqc_keeps_the_suites_given(self):
        policy = TlsPolicy(pqc=True, ciphersuites=["TLS_CHACHA20_POLY1305_SHA256"])
        assert policy.effective("ciphersuites") == ("TLS_CHACHA20_POLY1305_SHA256",)


class TestPlatform:
    @pytest.mark.parametrize(
        ("given", "field"),
        [
            ({"ciphersuites": ["TLS_AES_256_GCM_SHA384"]}, "ciphersuites"),
            ({"groups": ["X25519"]}, "groups"),
            ({"sigalgs": ["ecdsa_secp256r1_sha256"]}, "sigalgs"),
            ({"pqc": True}, "pqc"),
        ],
    )
    def test_a_context_without_the_python_3_15_methods_is_refused(self, given, field):
        # A context of an older Python: it has none of the methods.
        older = types.SimpleNamespace()
        version = ".".join(str(each) for each in sys.version_info[:3])
        with pytest.raises(
            ValueError, match=rf"tls\.{field} needs Python 3\.15 or later \(this is {version}\)"
        ):
            TlsPolicy(**given).check_platform(older)  # type: ignore[arg-type]

    def test_pqc_on_an_older_openssl_is_refused(self, monkeypatch):
        able = types.SimpleNamespace(
            set_ciphersuites=None, set_groups=None, set_client_sigalgs=None, set_server_sigalgs=None
        )
        monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", (3, 0, 0, 13, 0))
        monkeypatch.setattr(ssl, "OPENSSL_VERSION", "OpenSSL 3.0.13 30 Jan 2024")
        with pytest.raises(
            ValueError, match=r"tls\.pqc needs OpenSSL 3\.5 or later \(this is OpenSSL 3\.0\.13"
        ):
            TlsPolicy(pqc=True).check_platform(able)  # type: ignore[arg-type]

    @pytest.mark.skipif(AGILE, reason="this Python can set groups")
    def test_groups_on_this_python_are_refused_and_not_ignored(self):
        with pytest.raises(ValueError, match=r"tls\.groups needs Python 3\.15 or later"):
            TlsSettings(groups=["X25519"]).context()


class TestApplying:
    def test_versions_are_set_on_the_context(self):
        context = TlsSettings(min_version="1.3").context()
        assert context.minimum_version is ssl.TLSVersion.TLSv1_3
        context = TlsSettings(max_version="1.2").context()
        assert context.minimum_version is ssl.TLSVersion.TLSv1_2
        assert context.maximum_version is ssl.TLSVersion.TLSv1_2

    def test_tls_1_2_suites_replace_the_default_list(self):
        chosen = ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256"]
        context = TlsSettings(ciphers=chosen).context()
        assert _tls12(context) == chosen

    def test_a_ccm8_suite_lowers_the_security_level_to_0(self):
        context = TlsSettings(ciphers=["ECDHE-ECDSA-AES128-CCM8"]).context()
        assert _tls12(context) == ["ECDHE-ECDSA-AES128-CCM8"]
        assert context.security_level == 0

    def test_a_suite_list_without_ccm8_keeps_the_security_level(self):
        context = TlsSettings(ciphers=["ECDHE-ECDSA-AES128-GCM-SHA256"]).context()
        assert context.security_level >= 1

    def test_an_alias_is_not_a_tls_1_2_suite(self):
        with pytest.raises(ValueError, match=r"tls\.ciphers: HIGH is not the name of one"):
            TlsSettings(ciphers=["HIGH"]).context()

    def test_a_tls_1_3_suite_among_the_tls_1_2_suites_is_refused(self):
        with pytest.raises(ValueError, match=r"is a TLS 1\.3 suite; name it in tls\.ciphersuites"):
            TlsSettings(ciphers=["TLS_AES_256_GCM_SHA384"]).context()

    def test_an_unknown_tls_1_2_suite_is_refused(self):
        with pytest.raises(ValueError, match=r"tls\.ciphers: OpenSSL does not know .*NO-SUCH"):
            TlsSettings(ciphers=["ECDHE-ECDSA-AES128-GCM-SHA256", "NO-SUCH-SUITE"]).context()

    @needs_agile
    def test_tls_1_3_suites_replace_the_default_list(self):
        context = _client()
        TlsPolicy(ciphersuites=["TLS_CHACHA20_POLY1305_SHA256"]).apply(context)
        assert _tls13(context) == ["TLS_CHACHA20_POLY1305_SHA256"]

    @needs_agile
    def test_an_unknown_tls_1_3_suite_is_refused_though_openssl_drops_it_quietly(self):
        with pytest.raises(ValueError, match=r"tls\.ciphersuites: OpenSSL does not know .*TLS_NO"):
            TlsPolicy(ciphersuites=["TLS_NO_SUCH", "TLS_AES_256_GCM_SHA384"]).apply(_client())

    @needs_agile
    def test_no_known_tls_1_3_suite_is_refused(self):
        with pytest.raises(ValueError, match=r"tls\.ciphersuites: OpenSSL knows none of"):
            TlsPolicy(ciphersuites=["TLS_NO_SUCH"]).apply(_client())

    @needs_agile
    def test_an_unknown_group_is_named(self):
        with pytest.raises(ValueError, match=r"tls\.groups: OpenSSL does not know no_such_group"):
            TlsPolicy(groups=["X25519", "no_such_group"]).apply(_client())

    @needs_agile
    def test_an_unknown_signature_scheme_is_named(self):
        with pytest.raises(ValueError, match=r"tls\.sigalgs: OpenSSL does not know no_such_sig"):
            TlsPolicy(sigalgs=["ecdsa_secp256r1_sha256", "no_such_sig"]).apply(_client())

    @needs_agile
    @pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="needs OpenSSL 3.5 or later")
    def test_pqc_sets_tls_1_3_and_the_post_quantum_suite(self):
        context = _client()
        TlsPolicy(pqc=True).apply(context)
        assert context.minimum_version is ssl.TLSVersion.TLSv1_3
        assert context.maximum_version is ssl.TLSVersion.TLSv1_3
        assert _tls13(context) == ["TLS_AES_256_GCM_SHA384"]


class TestTheCertificateCheck:
    @pytest.fixture
    def authorities(self, tmp_path):
        pytest.importorskip("cryptography", reason="the certificates are made with it")
        from tls_fixtures import Authority

        return lambda algorithm: Authority(
            tmp_path, f"authority {algorithm}", algorithm=algorithm
        ).issue(f"{algorithm}.test")

    @pytest.mark.parametrize("algorithm", ["ec", "mldsa44", "mldsa65", "mldsa87"])
    def test_the_key_algorithm_is_read_as_cryptography_reads_it(self, authorities, algorithm):
        from cryptography import x509

        issued = authorities(algorithm)
        expected = x509.load_pem_x509_certificate(issued.certificate.read_bytes())
        found = certificate_key_algorithm(str(issued.certificate))
        assert found == expected.public_key_algorithm_oid.dotted_string

    @pytest.mark.parametrize(
        ("algorithm", "oid"),
        [
            ("mldsa44", "2.16.840.1.101.3.4.3.17"),
            ("mldsa65", "2.16.840.1.101.3.4.3.18"),
            ("mldsa87", "2.16.840.1.101.3.4.3.19"),
        ],
    )
    def test_an_ml_dsa_certificate_passes(self, authorities, algorithm, oid):
        issued = authorities(algorithm)
        assert certificate_key_algorithm(str(issued.certificate)) == oid
        TlsPolicy(pqc=True).check_certificate(str(issued.certificate))

    def test_an_ec_certificate_is_refused_with_its_file_and_algorithm(self, authorities):
        issued = authorities("ec")
        with pytest.raises(ValueError) as refused:
            TlsPolicy(pqc=True).check_certificate(str(issued.certificate))
        message = str(refused.value)
        assert "tls.pqc needs a certificate with an ML-DSA key" in message
        assert str(issued.certificate) in message
        assert "EC key (algorithm 1.2.840.10045.2.1)" in message

    def test_without_pqc_any_certificate_passes(self, authorities):
        TlsPolicy().check_certificate(str(authorities("ec").certificate))

    def test_a_file_with_no_certificate_is_refused(self, tmp_path):
        empty = tmp_path / "empty.pem"
        empty.write_text("not a certificate\n", encoding="utf-8", newline="\n")
        with pytest.raises(ValueError, match="holds no PEM certificate"):
            TlsPolicy(pqc=True).check_certificate(str(empty))

    def test_a_certificate_that_cannot_be_read_is_refused(self, tmp_path):
        broken = tmp_path / "broken.pem"
        broken.write_text(
            "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
            newline="\n",
        )
        with pytest.raises(ValueError, match="cannot be read"):
            TlsPolicy(pqc=True).check_certificate(str(broken))

    def test_the_algorithm_is_read_from_hand_built_octets(self):
        # Certificate { tbs { [0] { INTEGER 2 }, INTEGER 1, AlgId {}, Name {}, Validity {},
        # Name {}, SPKI { AlgId { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING 00 } }, ... }
        spki = bytes.fromhex("30 10 30 0B 06 09 60 86 48 01 65 03 04 03 12 03 01 00")
        tbs = bytes.fromhex("A0 03 02 01 02 02 01 01 30 00 30 00 30 00 30 00") + spki
        der = bytes([0x30, len(tbs) + 2, 0x30, len(tbs)]) + tbs
        assert spki_algorithm(der) == "2.16.840.1.101.3.4.3.18"


class TestTheSettings:
    def test_the_policy_fields_are_read_from_a_mapping_with_lists(self):
        settings = TlsSettings.from_mapping(
            {
                "certificate": "m.pem",
                "pqc": True,
                "groups": ["X25519MLKEM768"],
                "ciphersuites": ["TLS_AES_256_GCM_SHA384"],
            }
        )
        assert settings.groups == ("X25519MLKEM768",)
        assert settings.policy() == TlsPolicy(
            pqc=True, groups=("X25519MLKEM768",), ciphersuites=("TLS_AES_256_GCM_SHA384",)
        )
        described = settings.describe()
        assert described["groups"] == ["X25519MLKEM768"]
        assert described["pqc"] is True
        assert TlsSettings.from_mapping(described) == settings

    def test_a_policy_mistake_is_reported_when_the_settings_are_made(self):
        with pytest.raises(ValueError, match=r"tls\.groups is empty"):
            TlsSettings.from_mapping({"groups": []})
