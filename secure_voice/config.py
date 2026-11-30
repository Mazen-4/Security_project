# config.py
# All the settings of the project are in this one file.
# On demo day, this is the only file you may need to change.

import os
import hashlib

# ---------------- Network ----------------
# The TCP port every laptop listens on (same port on A, B and C)
PORT = 12347

# How many seconds to wait for the other laptop before giving up
TIMEOUT_SECONDS = 15

# Biggest block of data we accept from the network (20 MB).
# This stops a bad sender from making us use all the memory.
MAX_BLOCK_SIZE = 20 * 1024 * 1024

# ---------------- Audio ----------------
SAMPLE_RATE = 16000     # 16000 samples per second (good enough for voice)
CHANNELS = 1            # 1 = mono (one microphone channel)
SAMPLE_WIDTH = 2        # 2 bytes per sample = 16-bit audio
CHUNK = 1024            # how many samples we read from the microphone at a time
MAX_RECORD_SECONDS = 90 # a voice message can be at most 90 seconds long

# Folder where received voice messages are saved as .wav files.
# It is always inside the secure_voice folder (next to this config.py file),
# no matter which folder you start the program from.
RECEIVED_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "received")

# ---------------- Cryptography ----------------
AES_KEY_SIZE = 32       # 32 bytes = 256-bit AES key
AES_BLOCK_SIZE = 16     # AES always works on blocks of 16 bytes (also the IV size)
HMAC_KEY_SIZE = 32      # 32 bytes = 256-bit HMAC key
HMAC_TAG_SIZE = 32      # SHA-256 always gives a 32-byte result
RSA_KEY_BITS = 2048     # size of the RSA key pair

# ---------------- The pre-shared integrity key ----------------
# This is the heart of the simplified MITM demo, so read it carefully.
#
# The project uses TWO different kinds of key with TWO different jobs:
#   * The AES key  (secrecy)   is made fresh for every message and sent to the
#     receiver locked inside RSA. It travels over the network.
#   * The HMAC key (integrity) is a SHARED SECRET that A and B agree on BEFORE
#     they ever talk - in person, by phone, etc. It is NEVER sent over the
#     network, so an attacker in the middle never sees it.
#
# Why split them? It lets the demo show the two security goals separately:
#   - If the attacker tricks A into doing the key exchange with HIM (he pretends
#     to be the receiver), he gets the AES key and CAN hear the voice  -> this is
#     why key exchange without checking identity is dangerous (secrecy can fail).
#   - But the attacker still does NOT have this HMAC key, so if he CHANGES the
#     message, he cannot make a matching HMAC tag, and the real receiver REJECTS
#     it  -> integrity still holds.
#
# Here we turn an agreed pass-phrase into a 32-byte key with SHA-256.
# On demo day A and B set the SAME pass-phrase; the attacker does not know it.
HMAC_PASSPHRASE = "cs401-shared-secret-change-me"
SHARED_HMAC_KEY = hashlib.sha256(HMAC_PASSPHRASE.encode()).digest()
