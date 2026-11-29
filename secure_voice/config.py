# config.py
# All the settings of the project are in this one file.
# On demo day, this is the only file you may need to change.

import os
import sys

# Base folder for runtime files (received/, captured/).
# Normally this is the secure_voice folder (next to this config.py). When the
# project is run as a PyInstaller .exe, __file__ points inside a temporary
# extraction / _internal folder, so instead we anchor next to the .exe - that
# way captures and received messages land in a folder the user can actually find
# (and not in system32 when the attacker runs elevated).
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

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
RECEIVED_FOLDER = os.path.join(BASE_DIR, "received")

# ---------------- Cryptography ----------------
AES_KEY_SIZE = 32       # 32 bytes = 256-bit AES key
AES_BLOCK_SIZE = 16     # AES always works on blocks of 16 bytes (also the IV size)
HMAC_KEY_SIZE = 32      # 32 bytes = 256-bit HMAC key
HMAC_TAG_SIZE = 32      # SHA-256 always gives a 32-byte result
RSA_KEY_BITS = 2048     # size of the RSA key pair
