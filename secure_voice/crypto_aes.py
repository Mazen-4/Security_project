# crypto_aes.py
# LAYER 1: AES-256 in CBC mode  ->  gives CONFIDENTIALITY
# (nobody without the key can understand the audio)
#
# How AES-CBC works in short:
#   - The data is cut into blocks of 16 bytes.
#   - Before encrypting a block, it is XORed with the previous encrypted block.
#   - The very first block is XORed with a random "IV" (Initialization Vector).
#   - Because the IV is random every time, the same audio never gives
#     the same ciphertext twice.

import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

import config


def make_aes_key():
    # Create a new random 256-bit (32-byte) key.
    # os.urandom uses the operating system's secure random generator.
    return os.urandom(config.AES_KEY_SIZE)


def aes_encrypt(key, data):
    # Step 1: create a new random IV (16 bytes) for this message
    iv = os.urandom(config.AES_BLOCK_SIZE)

    # Step 2: AES only works on full 16-byte blocks, so we add "padding"
    # bytes at the end (PKCS7 padding) to make the length a multiple of 16
    padded_data = pad(data, config.AES_BLOCK_SIZE)

    # Step 3: create the AES cipher in CBC mode and encrypt
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded_data)

    # The receiver needs the IV to decrypt, so we return it too.
    # (The IV is not secret, it is sent in the clear with the message.)
    return iv, ciphertext


def aes_decrypt(key, iv, ciphertext):
    # Step 1: create the same AES cipher using the same key and IV
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Step 2: decrypt the ciphertext
    padded_data = cipher.decrypt(ciphertext)

    # Step 3: remove the padding bytes we added during encryption.
    # If the key is wrong, the padding will look wrong and unpad()
    # raises a ValueError.
    data = unpad(padded_data, config.AES_BLOCK_SIZE)
    return data
