# mitm_core.py
# The REUSABLE heart of the (simplified) man-in-the-middle attack.
#
# The idea of this attack is deliberately simple, so it is easy to explain:
#
#   The attacker C is given the IP addresses and simply ACTS AS THE RECEIVER.
#   Laptop A is pointed at C's IP (A thinks C is B), so A does the whole secure
#   handshake WITH C. Because the key exchange does not check who it is really
#   talking to, A hands C the AES key - locked with C's OWN RSA public key.
#
#   So C can:
#     1. CAPTURE the encrypted voice packet (and play it back as pure static).
#     2. DECRYPT and actually HEAR the voice, because it got the AES key.
#            -> this shows secrecy is lost when key exchange is not authenticated.
#     3. FORWARD the message on to the REAL receiver B:
#            * PASSIVE: forward it untouched           -> B's HMAC passes  -> "OK".
#            * ACTIVE : change the message, then forward -> B's HMAC fails -> "REJECTED".
#        C cannot forge the HMAC because the HMAC key is a shared secret between
#        A and B that C never sees (see config.py).  -> integrity still holds.
#
# This file holds the plain building blocks. The GUI (hacker_app.py), the command
# line (mitm.py) and the one-laptop demo (demo_mitm_localhost.py) all use them,
# so the attack logic lives (and is tested) in ONE place.
#
# There is NO ARP spoofing or WinDivert here any more - the attacker is simply
# given the addresses, which keeps the whole thing easy to read and to demo.

import os
import math
import time
import struct
import socket

import config
from network import receive_block, send_block
from crypto_aes import aes_decrypt, aes_encrypt
from crypto_rsa import make_rsa_keys, rsa_decrypt, rsa_encrypt
from audio import save_wav

# Where captured packets are saved on disk.
CAPTURE_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captured")


def _noop(*args, **kwargs):
    pass


# =====================================================================
# Helpers the attacker uses on a captured packet
# =====================================================================
# A captured packet is laid out exactly like network.build_packet made it:
#     [ IV 16 bytes ][ AES ciphertext ... ][ HMAC tag 32 bytes ]

def extract_ciphertext(packet):
    # Just the AES ciphertext part (no IV, no tag). Saved as a .wav it is the
    # "static" you hear when you try to play the encrypted message directly.
    return packet[config.AES_BLOCK_SIZE:-config.HMAC_TAG_SIZE]


def decrypt_audio(aes_key, packet):
    # Use the CAPTURED AES key to turn the ciphertext back into real audio.
    # The attacker does NOT check the HMAC here (it has no HMAC key) - it just
    # wants to hear the message, so it decrypts straight away.
    iv = packet[:config.AES_BLOCK_SIZE]
    ciphertext = extract_ciphertext(packet)
    return aes_decrypt(aes_key, iv, ciphertext)


# ---------------------------------------------------------------------
# ACTIVE ATTACKS - different ways for Eve to CHANGE the message.
#
# The big lesson: it does not matter HOW cleverly Eve changes the message.
# The HMAC tag was made over (IV + ciphertext) with the SHARED key that Eve
# does not have, so she can never make a tag that matches her new message.
# Every one of these attacks therefore ends in the receiver replying "REJECTED".
#
# Each attack takes (aes_key, packet) and returns a new, changed packet.
# (Some attacks ignore aes_key; they all share the same shape so the GUI and
# the command line can pick one from a simple list.)
# ---------------------------------------------------------------------

def _make_beep(seconds):
    # A simple fake "voice": a 440 Hz beep, as 16-bit PCM bytes.
    samples = []
    for i in range(config.SAMPLE_RATE * seconds):
        samples.append(int(8000 * math.sin(2 * math.pi * 440 * i / config.SAMPLE_RATE)))
    return struct.pack("<" + str(len(samples)) + "h", *samples)


def _repack(aes_key, new_audio, old_packet):
    # Build a packet that carries NEW audio: encrypt it with the captured AES
    # key (so the ciphertext is perfectly valid), but KEEP THE OLD HMAC TAG,
    # because we cannot make a correct new one. The receiver will reject it.
    iv, ciphertext = aes_encrypt(aes_key, new_audio)
    old_tag = old_packet[-config.HMAC_TAG_SIZE:]
    return iv + ciphertext + old_tag


def attack_bitflip(aes_key, packet):
    # Crude and blind: flip one bit in the middle of the packet, without even
    # decrypting it. The HMAC no longer matches the changed bytes.
    changed = bytearray(packet)
    middle = len(changed) // 2
    changed[middle] = changed[middle] ^ 0x01
    return bytes(changed)


def attack_replace_voice(aes_key, packet):
    # "Change the voice": throw away the real message and put a completely
    # different one (a beep) in its place, re-encrypted with the captured key.
    # Without the HMAC layer the receiver would PLAY this fake voice.
    return _repack(aes_key, _make_beep(2), packet)


def attack_silence(aes_key, packet):
    # Mute the message: replace the audio with the same length of silence.
    original = decrypt_audio(aes_key, packet)
    silence = b"\x00" * len(original)
    return _repack(aes_key, silence, packet)


def attack_truncate(aes_key, packet):
    # Cut the message short: keep only the first half of the audio.
    original = decrypt_audio(aes_key, packet)
    half = original[:len(original) // 2]
    return _repack(aes_key, half, packet)


# The menu of active attacks, shown to the user in the GUI / command line.
ACTIVE_ATTACKS = {
    "Flip one byte": attack_bitflip,
    "Replace the voice": attack_replace_voice,
    "Silence it": attack_silence,
    "Cut it short": attack_truncate,
}


def apply_attack(name, aes_key, packet):
    # Look up an attack by name and run it. Falls back to the bit-flip.
    attack = ACTIVE_ATTACKS.get(name, attack_bitflip)
    return attack(aes_key, packet)


# Kept for older callers/tests: the plain bit-flip attack.
def tamper(packet):
    return attack_bitflip(None, packet)


def save_capture(packet, on_log=print):
    # Save the raw packet, and the ciphertext as a .wav so it can be PLAYED
    # to prove it is only static. Returns the path to that .wav (or None).
    try:
        os.makedirs(CAPTURE_FOLDER, exist_ok=True)
        stamp = time.strftime("%H-%M-%S")
        raw_path = os.path.join(CAPTURE_FOLDER, stamp + "_packet.raw")
        with open(raw_path, "wb") as f:
            f.write(packet)
        noise_path = os.path.join(CAPTURE_FOLDER, stamp + "_noise.wav")
        save_wav(noise_path, extract_ciphertext(packet))
        on_log("    Saved capture: " + raw_path)
        return noise_path
    except Exception as error:
        on_log("    (could not save capture: " + str(error) + ")")
        return None


# =====================================================================
# Forwarding a captured message on to the REAL receiver B
# =====================================================================

def forward_to_receiver(receiver_ip, port, aes_key, packet, on_log=print):
    # Act as a normal SENDER towards B: do the RSA handshake with B and hand it
    # the AES key we captured, then send this exact packet.
    #   * To forward UNTOUCHED (passive): pass the original packet.
    #   * To ATTACK (active): tamper(packet) first, then pass the changed packet.
    # Returns B's reply: "OK" or "REJECTED".
    on_log("Connecting onward to the real receiver B at " + receiver_ip + ":" + str(port))
    sock = socket.create_connection((receiver_ip, port), timeout=config.TIMEOUT_SECONDS)
    try:
        public_key = receive_block(sock)                       # B's RSA public key
        send_block(sock, rsa_encrypt(public_key, aes_key))     # lock the AES key for B
        send_block(sock, packet)                               # the (maybe changed) voice packet
        reply = receive_block(sock).decode(errors="replace")
        on_log("Real receiver B replied: " + reply)
        return reply
    finally:
        sock.close()


# =====================================================================
# The attacker's "receiver": C pretends to be B and collects messages
# =====================================================================

class AttackerReceiver:
    """C listens on the voice port and plays the role of the receiver.

    A is pointed at C's IP, so every message A sends arrives here. For each one
    we learn the AES key (A locked it with OUR public key) and keep the packet,
    then we answer A with "OK" so A believes its message was delivered.

    Callbacks (so this file never imports any GUI code):
        on_capture(sender_ip, aes_key, packet)  - one full message was captured
        on_log(text)                            - a line of progress text
    """

    def __init__(self, listen_port=None, on_capture=None, on_log=None):
        self.listen_port = listen_port if listen_port is not None else config.PORT
        self.on_capture = on_capture or _noop
        self.on_log = on_log or print
        self._server = None
        self._running = False
        self.private_key = None
        self.public_key = None

    def _handle_one(self, conn, sender_ip):
        # Step 1: send OUR OWN RSA public key (A thinks this is B's key).
        send_block(conn, self.public_key)

        # Step 2: A sends the AES key, locked with our public key -> we can open it.
        encrypted_key = receive_block(conn)
        aes_key = rsa_decrypt(self.private_key, encrypted_key)
        self.on_log("Captured the AES key (" + str(len(aes_key))
                    + " bytes) - A locked it with OUR key by mistake")

        # Step 3: A sends the encrypted voice packet. We keep it.
        packet = receive_block(conn)
        self.on_log("Captured the encrypted VOICE packet (" + str(len(packet)) + " bytes)")

        # Step 4: tell A "OK" so it believes the message reached B.
        send_block(conn, b"OK")

        # Hand the captured message to whoever is watching (the GUI / CLI).
        self.on_capture(sender_ip, aes_key, packet)

    def serve_forever(self, on_ready=None):
        os.makedirs(CAPTURE_FOLDER, exist_ok=True)
        self.on_log("Generating our RSA key pair (so we can pose as the receiver) ...")
        self.private_key, self.public_key = make_rsa_keys()

        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # This is the attacker, not the real receiver, so quick re-binding is fine.
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("0.0.0.0", self.listen_port))
        self._server.listen(5)
        self._running = True
        self.on_log("Posing as the receiver on port " + str(self.listen_port)
                    + " - point laptop A at THIS laptop's IP.")
        if on_ready:
            on_ready()

        while self._running:
            try:
                conn, address = self._server.accept()
            except OSError:
                break                       # socket was closed by stop()
            conn.settimeout(config.TIMEOUT_SECONDS)
            self.on_log("Caught a connection from " + address[0])
            try:
                self._handle_one(conn, address[0])
            except Exception as error:
                self.on_log("Error while receiving: " + str(error))
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def stop(self):
        self._running = False
        if self._server is not None:
            try:
                self._server.close()
            except Exception:
                pass
            self._server = None
