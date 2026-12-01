# test_unit.py
# Unit tests: each test checks ONE small piece of the crypto alone.
# Advanced version = ONE layer (AES) + a deliberately TINY RSA to deliver the key.
# There is no HMAC any more, so there is nothing here that detects tampering.
# Run from the secure_voice folder with:   python -m pytest tests/test_unit.py -v

import os
import pytest

from Crypto.PublicKey import RSA

import config
from crypto_aes import make_aes_key, aes_encrypt, aes_decrypt
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt
from network import build_packet, open_packet


# ======================= AES tests (the one real layer) =======================

def test_01_aes_encrypt_then_decrypt():
    # Encrypting then decrypting with the same key must give back the original
    key = make_aes_key()
    fake_audio = os.urandom(2048)
    iv, ciphertext = aes_encrypt(key, fake_audio)
    assert aes_decrypt(key, iv, ciphertext) == fake_audio
    assert ciphertext != fake_audio


def test_02_aes_key_is_128_bit():
    # AES-128: the key is 16 bytes (small enough to fit in the tiny RSA block)
    assert len(make_aes_key()) == 16
    assert config.AES_KEY_SIZE == 16


def test_03_aes_same_audio_gives_different_ciphertext():
    # A random IV each time -> the same audio encrypts to different bytes
    key = make_aes_key()
    fake_audio = os.urandom(2048)
    iv1, c1 = aes_encrypt(key, fake_audio)
    iv2, c2 = aes_encrypt(key, fake_audio)
    assert iv1 != iv2 and c1 != c2


# ======================= tiny RSA tests (key delivery) =======================

def test_04_rsa_key_exchange():
    # The caller locks the 16-byte AES key with B's public key; B gets it back.
    private_key, public_key = make_rsa_keys()
    aes_key = make_aes_key()
    encrypted = rsa_encrypt(public_key, aes_key)
    assert rsa_decrypt(private_key, encrypted) == aes_key


def test_05_rsa_wrong_private_key_fails():
    # A different private key (the attacker's) cannot unlock the AES key
    receiver_private, receiver_public = make_rsa_keys()
    attacker_private, attacker_public = make_rsa_keys()
    encrypted = rsa_encrypt(receiver_public, make_aes_key())
    with pytest.raises(ValueError):
        rsa_decrypt(attacker_private, encrypted)


def test_06_rsa_modulus_is_tiny_on_purpose():
    # The whole point: the modulus is ~256-bit, small enough for yafu to factor.
    # (A safe key would be 2048-bit.)
    public_key = make_rsa_keys()[1]
    n_bits = RSA.import_key(public_key).n.bit_length()
    assert n_bits <= config.RSA_KEY_BITS + 2      # about 256 bits, never thousands


# ================== single-layer packet (no integrity) ==================

def test_07_packet_round_trip_and_has_no_tag():
    # One frame -> packet -> back to the same frame. The packet is only IV +
    # ciphertext (no 32-byte HMAC tag on the end like the secure version has).
    key = make_aes_key()
    frame = os.urandom(4096)
    packet = build_packet(key, frame)
    assert open_packet(key, packet) == frame
    # Packet = IV(16) + ciphertext(a multiple of 16). At most one 16-byte pad block
    # is added, and there is NO 32-byte HMAC tag on the end (the secure version has
    # one). So the packet is never 32+ bytes longer than the padded audio.
    assert (len(packet) - 16) % 16 == 0
    assert len(packet) <= 16 + len(frame) + 16


def test_08_tampering_is_not_detected():
    # THE weakness this build shows: change a byte in transit and B has no way to
    # notice. Flipping an IV byte corrupts the audio but still decrypts cleanly -
    # there is no integrity check to raise an alarm.
    key = make_aes_key()
    frame = os.urandom(4096)
    packet = bytearray(build_packet(key, frame))
    packet[0] = packet[0] ^ 0x01                  # flip a bit in the IV
    result = open_packet(key, bytes(packet))      # does NOT raise "tampered"
    assert len(result) == len(frame)              # same length, silently wrong bytes
    assert result != frame
