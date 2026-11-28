# crypto_rsa.py
# LAYER 3: RSA-2048 with OAEP padding  ->  gives SECURE KEY EXCHANGE
# (the AES key and HMAC key travel over the network safely)
#
# How RSA works in short:
#   - The receiver makes a pair of keys: a PUBLIC key and a PRIVATE key.
#   - The public key is sent to anyone (it is not secret).
#   - Data encrypted with the public key can ONLY be decrypted
#     with the matching private key, which never leaves the receiver.
#   - RSA is slow, so we only use it to send the small AES + HMAC keys,
#     not the audio itself.

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

import config


def make_rsa_keys():
    # Generate a new 2048-bit RSA key pair
    key_pair = RSA.generate(config.RSA_KEY_BITS)

    # Export both keys as PEM bytes (a standard text format).
    # Bytes are easy to save to a file or send over a socket.
    private_key = key_pair.export_key()
    public_key = key_pair.publickey().export_key()
    return private_key, public_key


def rsa_encrypt(public_key, data):
    # Load the public key from its PEM bytes
    key = RSA.import_key(public_key)

    # OAEP adds random padding, so encrypting the same data twice
    # gives different results (plain "textbook" RSA would not)
    cipher = PKCS1_OAEP.new(key)
    return cipher.encrypt(data)


def rsa_decrypt(private_key, encrypted_data):
    # Load the private key from its PEM bytes
    key = RSA.import_key(private_key)

    # Decrypt. If this is the wrong private key, it raises a ValueError.
    cipher = PKCS1_OAEP.new(key)
    return cipher.decrypt(encrypted_data)
