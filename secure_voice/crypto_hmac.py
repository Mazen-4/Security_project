# crypto_hmac.py
# LAYER 2: HMAC-SHA256  ->  gives INTEGRITY and AUTHENTICATION
# (the receiver can detect if anyone changed even one bit of the message)
#
# How HMAC works in short:
#   - It mixes a secret key with the message and hashes them with SHA-256.
#   - The result is a 32-byte "tag" (like a fingerprint of the message).
#   - Only someone who knows the key can make the correct tag.
#   - If the message changes by one bit, the tag becomes completely different.

import os
import hmac
import hashlib

import config


def make_hmac_key():
    # Create a new random 256-bit (32-byte) key for HMAC
    return os.urandom(config.HMAC_KEY_SIZE)


def hmac_sign(key, data):
    # Calculate the 32-byte HMAC-SHA256 tag of the data
    tag = hmac.new(key, data, hashlib.sha256).digest()
    return tag


def hmac_verify(key, data, received_tag):
    # Calculate the tag again on our side...
    expected_tag = hmac_sign(key, data)

    # ...and compare it with the tag that came with the message.
    # compare_digest() is used instead of "==" because it always takes
    # the same time, so an attacker cannot guess the tag byte by byte
    # by measuring how long the comparison takes (timing attack).
    return hmac.compare_digest(expected_tag, received_tag)
