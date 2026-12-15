"""Tests for the AES block cipher and the AES key wrap of RFC 3394.

The vectors are the published ones: FIPS 197 Appendix C for the cipher and
RFC 3394 section 4 for the key wrap.
"""

import pytest

from py1815 import keywrap
from py1815.keywrap import KeyWrapError

KEY_128 = bytes(range(16))
KEY_256 = bytes(range(32))
BLOCK = bytes.fromhex("00112233445566778899AABBCCDDEEFF")


class TestCipher:
    def test_fips_197_c1_aes_128(self):
        assert keywrap.encrypt_block(KEY_128, BLOCK) == bytes.fromhex(
            "69C4E0D86A7B0430D8CDB78070B4C55A"
        )

    def test_fips_197_c3_aes_256(self):
        assert keywrap.encrypt_block(KEY_256, BLOCK) == bytes.fromhex(
            "8EA2B7CA516745BFEAFC49904B496089"
        )

    def test_fips_197_c3_decrypts(self):
        ciphertext = bytes.fromhex("8EA2B7CA516745BFEAFC49904B496089")
        assert keywrap.decrypt_block(KEY_256, ciphertext) == BLOCK

    def test_key_of_another_size_is_refused(self):
        with pytest.raises(ValueError):
            keywrap.encrypt_block(bytes(24), BLOCK)


class TestKeyWrap:
    def test_rfc_3394_4_1_128_bit_data_with_a_128_bit_key(self):
        assert keywrap.wrap(KEY_128, BLOCK) == bytes.fromhex(
            "1FA68B0A8112B447 AEF34BD8FB5A7B82 9D3E862371D2CFE5"
        )

    def test_rfc_3394_4_6_256_bit_data_with_a_256_bit_key(self):
        data = BLOCK + bytes(range(16))
        assert keywrap.wrap(KEY_256, data) == bytes.fromhex(
            "28C9F404C4B810F4 CBCCB35CFB87F826 3F5786E2D80ED326CBC7F0E71A99F43B FB988B9B7A02DD21"
        )

    def test_rfc_3394_4_6_unwraps(self):
        wrapped = bytes.fromhex(
            "28C9F404C4B810F4 CBCCB35CFB87F826 3F5786E2D80ED326CBC7F0E71A99F43B FB988B9B7A02DD21"
        )
        assert keywrap.unwrap(KEY_256, wrapped) == BLOCK + bytes(range(16))

    def test_unwrap_with_the_wrong_key_fails_the_integrity_check(self):
        wrapped = keywrap.wrap(KEY_256, BLOCK)
        with pytest.raises(KeyWrapError):
            keywrap.unwrap(bytes(32), wrapped)

    def test_altered_ciphertext_fails_the_integrity_check(self):
        wrapped = bytearray(keywrap.wrap(KEY_256, BLOCK))
        wrapped[-1] ^= 0x01
        with pytest.raises(KeyWrapError):
            keywrap.unwrap(KEY_256, bytes(wrapped))

    @pytest.mark.parametrize("length", [0, 8, 12])
    def test_data_not_a_multiple_of_8_or_shorter_than_16_is_refused(self, length):
        with pytest.raises((KeyWrapError, ValueError)):
            keywrap.wrap(KEY_256, bytes(length))

    @pytest.mark.parametrize("length", [0, 16, 20])
    def test_ciphertext_not_a_multiple_of_8_or_shorter_than_24_is_refused(self, length):
        with pytest.raises((KeyWrapError, ValueError)):
            keywrap.unwrap(KEY_256, bytes(length))
