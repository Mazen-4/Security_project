# test_unit.py
# Unit tests: each test checks ONE small piece of the crypto layers alone.
# Run from the secure_voice folder with:   python -m pytest tests/test_unit.py -v

import os
import hashlib
import pytest

import config
from crypto_aes import make_aes_key, aes_encrypt, aes_decrypt
from crypto_hmac import make_hmac_key, hmac_sign, hmac_verify
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt


# ======================= AES tests (Layer 1) =======================

def test_01_aes_encrypt_then_decrypt():
    # Encrypting then decrypting with the same key must give back the original
    key = make_aes_key()
    fake_audio = os.urandom(2048)          # random bytes standing in for audio

    iv, ciphertext = aes_encrypt(key, fake_audio)
    result = aes_decrypt(key, iv, ciphertext)

    assert result == fake_audio
    assert ciphertext != fake_audio        # the ciphertext must not be the plain audio


def test_02_aes_wrong_key_fails():
    # Decrypting with a different key must NOT give back the original audio
    right_key = make_aes_key()
    wrong_key = make_aes_key()
    fake_audio = os.urandom(2048)

    iv, ciphertext = aes_encrypt(right_key, fake_audio)

    # With the wrong key, unpad() usually raises ValueError.
    # In the rare case it does not, the output is still garbage.
    try:
        result = aes_decrypt(wrong_key, iv, ciphertext)
        assert result != fake_audio
    except ValueError:
        pass  # expected: the wrong key was detected


def test_03_aes_empty_input():
    # Edge case: an empty message must still encrypt and decrypt correctly
    key = make_aes_key()

    iv, ciphertext = aes_encrypt(key, b"")
    result = aes_decrypt(key, iv, ciphertext)

    assert result == b""
    assert len(ciphertext) == 16           # one full block of padding only


def test_04_aes_same_audio_gives_different_ciphertext():
    # Because the IV is random each time, encrypting the same audio twice
    # gives two different ciphertexts (an eavesdropper cannot spot repeats)
    key = make_aes_key()
    fake_audio = os.urandom(2048)

    iv1, ciphertext1 = aes_encrypt(key, fake_audio)
    iv2, ciphertext2 = aes_encrypt(key, fake_audio)

    assert iv1 != iv2
    assert ciphertext1 != ciphertext2


# ======================= HMAC tests (Layer 2) =======================

def test_05_hmac_valid_tag():
    # A message with its correct tag must pass verification
    key = make_hmac_key()
    message = os.urandom(2048)

    tag = hmac_sign(key, message)

    assert len(tag) == 32
    assert hmac_verify(key, message, tag) == True


def test_06_hmac_detects_bit_flip():
    # This is exactly what the MITM bit-flip attack does:
    # flip ONE bit in the message -> verification must fail
    key = make_hmac_key()
    message = os.urandom(2048)
    tag = hmac_sign(key, message)

    tampered = bytearray(message)          # make a changeable copy
    tampered[100] = tampered[100] ^ 0x01   # flip the lowest bit of byte 100

    assert hmac_verify(key, bytes(tampered), tag) == False


def test_07_hmac_wrong_key_fails():
    # An attacker without the right key cannot make a valid tag
    real_key = make_hmac_key()
    attacker_key = make_hmac_key()
    message = os.urandom(2048)

    fake_tag = hmac_sign(attacker_key, message)

    assert hmac_verify(real_key, message, fake_tag) == False


# ======================= RSA tests (Layer 3) =======================

def test_08_rsa_key_exchange():
    # The sender encrypts ONLY the AES key with the receiver's public key
    # (the HMAC key is a shared secret and is never sent - see config.py).
    # The receiver must get back exactly the same AES key.
    private_key, public_key = make_rsa_keys()
    aes_key = make_aes_key()

    encrypted_key = rsa_encrypt(public_key, aes_key)
    decrypted_key = rsa_decrypt(private_key, encrypted_key)

    assert decrypted_key == aes_key


def test_09_rsa_wrong_private_key_fails():
    # Someone with a different private key (like the MITM) cannot read the keys
    receiver_private, receiver_public = make_rsa_keys()
    attacker_private, attacker_public = make_rsa_keys()
    secret_keys = os.urandom(64)

    encrypted_keys = rsa_encrypt(receiver_public, secret_keys)

    with pytest.raises(ValueError):
        rsa_decrypt(attacker_private, encrypted_keys)


# ================ The shared integrity key (the MITM demo) ================

def test_10_shared_hmac_key_is_a_32_byte_secret():
    # The HMAC key is NOT sent over the network; both sides derive it from the
    # same pass-phrase. It must be a 32-byte key, and the same every time.
    expected = hashlib.sha256(config.HMAC_PASSPHRASE.encode()).digest()

    assert len(config.SHARED_HMAC_KEY) == 32
    assert config.SHARED_HMAC_KEY == expected


def test_11_attacker_who_changes_message_cannot_match_the_shared_tag():
    # The heart of the attack: the real tag was made with the SHARED key.
    # An attacker who changes the message but does not have that key cannot
    # produce a tag the receiver will accept.
    message = os.urandom(2048)
    real_tag = hmac_sign(config.SHARED_HMAC_KEY, message)

    changed = bytearray(message)
    changed[500] = changed[500] ^ 0x01            # the attacker alters one byte

    # Using the real shared key, the receiver rejects the changed message.
    assert hmac_verify(config.SHARED_HMAC_KEY, bytes(changed), real_tag) == False
