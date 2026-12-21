# Quantaureum Python SDK source, version 1.0.0.
"""Fail-closed tests for mnemonic-based wallet creation (GHSA-v5c2-h66v-2mw4).

The canonical Quantaureum mnemonic derivation is Dilithium3-based: HKDF-SHA256
over the raw mnemonic bytes at path m/44'/1668'/0'/0/0, with the address taken
from the last 20 bytes of SHA3-256 over the 1952-byte public key. The Python
SDK is secp256k1-only and cannot reproduce that derivation, so
Wallet.from_mnemonic must always raise ValidationError instead of silently
returning an address the node cannot spend from.
"""

import pytest

from quantaureum.exceptions import ValidationError
from quantaureum.signers.wallet import DEFAULT_PATH, Wallet

# The canonical public cross-SDK test mnemonic (BIP-39 test vector #1).
TEST_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)

# A 24-word BIP-39 mnemonic to cover the other supported length.
TEST_MNEMONIC_24 = " ".join(["abandon"] * 23 + ["art"])


class TestMnemonicFailClosed:
    """Wallet.from_mnemonic must never produce a key or address."""

    def test_from_mnemonic_raises(self) -> None:
        with pytest.raises(ValidationError) as excinfo:
            Wallet.from_mnemonic(TEST_MNEMONIC)
        assert "Mnemonic derivation is not supported" in str(excinfo.value)

    def test_from_mnemonic_with_custom_path_raises(self) -> None:
        with pytest.raises(ValidationError) as excinfo:
            Wallet.from_mnemonic(TEST_MNEMONIC, "m/44'/1668'/0'/0/7")
        assert "Mnemonic derivation is not supported" in str(excinfo.value)

    def test_from_mnemonic_24_words_raises(self) -> None:
        with pytest.raises(ValidationError) as excinfo:
            Wallet.from_mnemonic(TEST_MNEMONIC_24)
        assert "Mnemonic derivation is not supported" in str(excinfo.value)

    def test_from_mnemonic_empty_raises(self) -> None:
        with pytest.raises(ValidationError):
            Wallet.from_mnemonic("")

    def test_error_message_names_canonical_alternative(self) -> None:
        # The error must guide users to the canonical Dilithium3 derivation
        # tools instead of leaving them with a silently wrong address.
        with pytest.raises(ValidationError) as excinfo:
            Wallet.from_mnemonic(TEST_MNEMONIC)
        message = str(excinfo.value)
        assert "Dilithium3" in message
        assert "m/44'/1668'/0'/0/0" in message
        assert "Go SDK" in message

    def test_error_does_not_leak_mnemonic(self) -> None:
        with pytest.raises(ValidationError) as excinfo:
            Wallet.from_mnemonic(TEST_MNEMONIC)
        assert TEST_MNEMONIC not in str(excinfo.value)
        assert TEST_MNEMONIC not in repr(excinfo.value)


class TestMnemonicSurfaceArea:
    """Remaining mnemonic-related API surface must stay consistent."""

    def test_default_path_is_canonical_coin_type(self) -> None:
        # Coin type must be 1668 (Quantaureum mainnet chain ID), not 60
        # (Ethereum). Kept exported for API compatibility.
        assert DEFAULT_PATH == "m/44'/1668'/0'/0/0"

    def test_generate_mnemonic_still_works(self) -> None:
        # Generating a BIP-39 phrase is still supported; only deriving keys
        # from it is fail-closed.
        phrase = Wallet.generate_mnemonic()
        assert len(phrase.split()) == 12

    def test_generate_mnemonic_strengths(self) -> None:
        for strength, words in ((128, 12), (256, 24)):
            phrase = Wallet.generate_mnemonic(strength)
            assert len(phrase.split()) == words

    def test_from_private_key_fail_closed(self) -> None:
        # Importing a secp256k1 private key would also produce an unspendable
        # address, so it is fail-closed as well.
        with pytest.raises(ValidationError) as excinfo:
            Wallet.from_private_key("0x" + "11" * 32)
        assert "not supported" in str(excinfo.value)
