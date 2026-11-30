# demo_mitm_localhost.py
# A self-contained demo of the (simplified) Man-In-The-Middle attack on ONE laptop.
# Use this when you do not have 3 laptops.
#
# It starts all three roles on this one computer:
#     A (sender)  ->  C (Eve, acting as the receiver)  ->  B (the real receiver)
# and runs the scenario twice: once passive, once active.
#
# Ports (they must differ on a single laptop):
#     B (real receiver) listens on 12371
#     C (Eve)           listens on 12372  and forwards to 12371
#     A (sender)        sends to 12372    (it thinks C is the receiver)
#
# The capture / decrypt / forward logic is the SAME mitm_core used by hacker_app.py.
#
# Run:  python demo_mitm_localhost.py

import math
import struct
import threading
import time

import config
import network
import mitm_core

B_PORT = 12371      # the real receiver B
C_PORT = 12372      # the attacker C (Eve)

good_messages = []      # audio of every message B ACCEPTED
tamper_alerts = []      # text of every message B REJECTED


def make_test_tone(seconds):
    # A short fake "voice" (a 440 Hz beep) as 16-bit PCM bytes.
    samples = []
    for i in range(config.SAMPLE_RATE * seconds):
        samples.append(int(8000 * math.sin(2 * math.pi * 440 * i / config.SAMPLE_RATE)))
    return struct.pack("<" + str(len(samples)) + "h", *samples)


def start_receiver_B():
    config.PORT = B_PORT
    network.listen_for_messages(
        on_message=lambda ip, audio: good_messages.append(audio),
        on_tampered=lambda ip, error: tamper_alerts.append(error),
        log=lambda text: None)          # keep B quiet so Eve's output is easy to read


# Eve keeps the captured messages here as (aes_key, packet) so we can forward them.
captured = []


def start_attacker_C():
    config.PORT = C_PORT
    receiver = mitm_core.AttackerReceiver(
        listen_port=C_PORT,
        on_capture=lambda ip, aes_key, packet: captured.append((aes_key, packet)),
        on_log=lambda text: print("  " + text))
    receiver.serve_forever()


# ---- Start B and C in the background ----
threading.Thread(target=start_receiver_B, daemon=True).start()
time.sleep(1.5)                          # give B time to generate its RSA keys
threading.Thread(target=start_attacker_C, daemon=True).start()
time.sleep(2.0)                          # give C time to generate its RSA keys

tone = make_test_tone(5)

# ================= Run 1: PASSIVE =================
print("\n########## RUN 1: PASSIVE (Eve listens, then forwards untouched) ##########")
captured.clear()
config.PORT = C_PORT                      # A sends to C (it thinks C is the receiver)
reply_to_A = network.send_voice_message("127.0.0.1", tone, log=lambda text: None)
time.sleep(0.5)
print("A was told:", reply_to_A, "(Eve answered A so A thinks B received it)")

aes_key, packet = captured[0]
heard = mitm_core.decrypt_audio(aes_key, packet)
print("Eve decrypted the audio with the captured AES key - matches the original:",
      heard == tone, "  <-- secrecy lost")

config.PORT = B_PORT                      # now Eve forwards to the real B
reply_from_B = mitm_core.forward_to_receiver("127.0.0.1", B_PORT, aes_key, packet,
                                             on_log=lambda text: None)
print("Real B replied:", reply_from_B,
      " -> B accepted", len(good_messages), "untouched message(s).")

# ================= Run 2: ACTIVE - flip one byte =================
print("\n########## RUN 2: ACTIVE 'Flip one byte' (crude change) ##########")
captured.clear()
config.PORT = C_PORT
network.send_voice_message("127.0.0.1", tone, log=lambda text: None)
time.sleep(0.5)

aes_key, packet = captured[0]
changed = mitm_core.apply_attack("Flip one byte", aes_key, packet)
config.PORT = B_PORT
reply_from_B = mitm_core.forward_to_receiver("127.0.0.1", B_PORT, aes_key, changed,
                                             on_log=lambda text: None)
print("Real B replied:", reply_from_B, " -> rejected total:", len(tamper_alerts))

# ================= Run 3: ACTIVE - replace the voice =================
print("\n########## RUN 3: ACTIVE 'Replace the voice' (inject a fake message) ##########")
captured.clear()
config.PORT = C_PORT
network.send_voice_message("127.0.0.1", tone, log=lambda text: None)
time.sleep(0.5)

aes_key, packet = captured[0]
# Eve swaps in a totally different voice, re-encrypted with the captured AES key.
changed = mitm_core.apply_attack("Replace the voice", aes_key, packet)
config.PORT = B_PORT
reply_from_B = mitm_core.forward_to_receiver("127.0.0.1", B_PORT, aes_key, changed,
                                             on_log=lambda text: None)
print("Real B replied:", reply_from_B, " -> rejected total:", len(tamper_alerts))
print("=> HMAC worked: even a perfectly re-encrypted FAKE voice is rejected,")
print("   because Eve has no shared HMAC key and cannot forge a matching tag.")

print("\nDemo finished. Captured files are in the 'captured' folder.")
