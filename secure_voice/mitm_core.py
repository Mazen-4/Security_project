# mitm_core.py
# The REUSABLE heart of the man-in-the-middle attack.
#
# Every A -> C -> B voice message is four blocks in a fixed order (see network.py).
# This file knows how to sit in the middle of ONE such conversation: capture each
# block, optionally tamper with the voice packet, and forward everything on to the
# real receiver B.
#
# The SAME class is used by:
#     * hacker_app.py          (the attacker GUI, real 3-laptop attack)
#     * mitm.py                (the command-line attacker)
#     * demo_mitm_localhost.py (the single-laptop rehearsal)
#
# Keeping the attack logic in ONE place means it only has to be tested once.
#
# It does NOT know anything about ARP spoofing or WinDivert - it just talks to a
# socket that A has (knowingly or not) connected to. How A's connection reaches us
# is the job of arp_mitm.py.

import os
import time
import socket

import config
from network import receive_block, send_block
from audio import save_wav

# Where captured packets are saved on disk (next to the .exe when frozen).
CAPTURE_FOLDER = os.path.join(config.BASE_DIR, "captured")


def _noop(*args, **kwargs):
    pass


class MitmProxy:
    """A transparent relay that sits between sender A and receiver B.

    Callbacks (all optional) let a GUI watch what happens without this file
    importing any GUI code:
        on_log(text)                               - a line of progress text
        on_capture(kind, data, description,        - one block was captured
                   noise_path=None)                  kind is "pubkey"/"keys"/"voice"
        on_result(reply_text, was_attack)          - B's final OK / REJECTED
        get_attack_mode() -> bool                  - read live each message, so a
                                                     GUI toggle affects the NEXT one
    """

    def __init__(self, receiver_ip, forward_port=None, listen_port=None,
                 on_log=None, on_capture=None, on_result=None, get_attack_mode=None):
        self.receiver_ip = receiver_ip
        self.forward_port = forward_port if forward_port is not None else config.PORT
        self.listen_port = listen_port if listen_port is not None else config.PORT
        self.on_log = on_log or print
        self.on_capture = on_capture or _noop
        self.on_result = on_result or _noop
        self.get_attack_mode = get_attack_mode or (lambda: False)

        self._server = None
        self._running = False

    # ---- one conversation ------------------------------------------------
    def handle_one_message(self, sender_conn):
        # True/False is read ONCE here, so flipping the GUI toggle mid-message
        # cannot change the attack half-way through.
        attack = bool(self.get_attack_mode())

        # Open our own connection onward to the REAL receiver B.
        self.on_log("Connecting onward to receiver B at " + self.receiver_ip
                    + ":" + str(self.forward_port))
        receiver_conn = socket.create_connection(
            (self.receiver_ip, self.forward_port), timeout=config.TIMEOUT_SECONDS)

        try:
            # Block 1:  B -> A   RSA public key. Public, so we just relay it.
            public_key = receive_block(receiver_conn)
            send_block(sender_conn, public_key)
            self.on_log("[1] Relayed B's RSA public key to A (" + str(len(public_key)) + " bytes)")
            self.on_capture("pubkey", public_key,
                            "RSA-2048 public key (B->A). Public by design - no secret leaks here.")

            # Block 2:  A -> B   the AES+HMAC keys, locked with RSA.
            # We see the bytes but cannot open them (no RSA private key).
            encrypted_keys = receive_block(sender_conn)
            self.on_log("[2] Captured RSA-locked session keys (" + str(len(encrypted_keys)) + " bytes)")
            self.on_capture("keys", encrypted_keys,
                            "AES + HMAC keys, sealed with RSA-OAEP. Useless to us without B's private key.")
            send_block(receiver_conn, encrypted_keys)

            # Block 3:  A -> B   the real voice packet = IV + AES ciphertext + HMAC tag.
            packet = receive_block(sender_conn)
            self.on_log("[3] Captured encrypted VOICE packet (" + str(len(packet)) + " bytes)")

            noise_path = self._save_capture(packet)
            self.on_capture("voice", packet,
                            "The actual voice message - AES-256 ciphertext. Plays back as pure static.",
                            noise_path=noise_path)

            if attack:
                # ACTIVE ATTACK: flip one bit in the middle of the packet.
                # HMAC covers (IV + ciphertext), so ANY change makes B's check fail.
                packet = bytearray(packet)
                middle = len(packet) // 2
                packet[middle] = packet[middle] ^ 0x01
                packet = bytes(packet)
                self.on_log("[!] ATTACK: flipped one byte at offset " + str(middle)
                            + " before forwarding")

            send_block(receiver_conn, packet)
            self.on_log("[3] Forwarded the voice packet to B" + (" (TAMPERED)" if attack else ""))

            # Block 4:  B -> A   the reply, "OK" or "REJECTED". Pass it straight back.
            reply = receive_block(receiver_conn)
            send_block(sender_conn, reply)
            reply_text = reply.decode(errors="replace")
            self.on_log("[4] B replied: " + reply_text)
            if attack and reply_text == "REJECTED":
                self.on_log("    SUCCESS: B's HMAC caught the tampering and rejected the audio.")
            self.on_result(reply_text, attack)

        finally:
            receiver_conn.close()

    def _save_capture(self, packet):
        # Save the raw packet, and the ciphertext as a .wav so it can be PLAYED
        # to prove it is only static. Returns the path to that .wav (or None).
        try:
            os.makedirs(CAPTURE_FOLDER, exist_ok=True)
            stamp = time.strftime("%H-%M-%S")
            raw_path = os.path.join(CAPTURE_FOLDER, stamp + "_packet.raw")
            with open(raw_path, "wb") as f:
                f.write(packet)

            # Layout: [IV 16][ ciphertext ...][ HMAC tag 32 ]
            ciphertext = packet[config.AES_BLOCK_SIZE:-config.HMAC_TAG_SIZE]
            noise_path = os.path.join(CAPTURE_FOLDER, stamp + "_noise.wav")
            save_wav(noise_path, ciphertext)
            self.on_log("    Saved capture: " + raw_path)
            return noise_path
        except Exception as error:
            self.on_log("    (could not save capture: " + str(error) + ")")
            return None

    # ---- the accept loop -------------------------------------------------
    def serve_forever(self, on_ready=None):
        os.makedirs(CAPTURE_FOLDER, exist_ok=True)
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # A proxy benefits from quick re-binding across runs; this is the attacker,
        # not the receiver, so SO_REUSEADDR is fine here.
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("0.0.0.0", self.listen_port))
        self._server.listen(5)
        self._running = True
        self.on_log("Proxy listening on port " + str(self.listen_port) + " ...")
        if on_ready:
            on_ready()

        while self._running:
            try:
                sender_conn, sender_address = self._server.accept()
            except OSError:
                break                       # socket was closed by stop()
            sender_conn.settimeout(config.TIMEOUT_SECONDS)
            self.on_log("Intercepted a connection from " + sender_address[0])
            try:
                self.handle_one_message(sender_conn)
            except Exception as error:
                self.on_log("Error while relaying: " + str(error))
            finally:
                try:
                    sender_conn.close()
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
