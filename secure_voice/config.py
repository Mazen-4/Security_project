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
MAX_RECORD_SECONDS = 90 # (unused in the live-call version; kept for the .wav helpers)

# ---------------- Live call ----------------
# The Advanced version is a LIVE call, not a recorded message: the microphone is
# read in small pieces ("frames") and each frame is encrypted and sent on its own,
# so the other side hears you as you speak. FRAME_CHUNKS mic chunks make one frame.
# 8 chunks x 1024 samples / 16000 Hz = about 0.5 seconds of audio per frame - small
# enough to feel live, big enough that the per-frame overhead stays tiny.
FRAME_CHUNKS = 8

# Folder where received voice messages are saved as .wav files.
# It is always inside the secure_voice folder (next to this config.py file),
# no matter which folder you start the program from.
RECEIVED_FOLDER = os.path.join(BASE_DIR, "received")

# ---------------- Cryptography ----------------
# WARNING: this build is DELIBERATELY WEAK so the attacker can win in the demo.
# It is NOT secure and must never be used for anything real. On purpose:
#   * ONE layer only: AES for the audio. There is NO HMAC, so a forged or injected
#     message is accepted (the attacker can fake the sender's voice).
#   * The RSA key is TINY (256-bit), small enough that the yafu tool can factor it
#     in under a minute and recover the AES key, so the attacker can decrypt.
# The matching "real" project uses AES-256 + HMAC + RSA-2048 and is safe.
AES_KEY_SIZE = 16       # 16 bytes = 128-bit AES key (AES-128). 16 bytes is also the
                        # most a 256-bit RSA block can wrap, which is why it is 16 here.
AES_BLOCK_SIZE = 16     # AES always works on blocks of 16 bytes (also the IV size)
RSA_KEY_BITS = 256      # modulus size. TINY ON PURPOSE so yafu can break it (a real
                        # key is 2048). Built from two 128-bit primes in crypto_rsa.py.
