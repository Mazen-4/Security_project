# demo_mitm_localhost.py
# A self-contained demo of the Man-In-The-Middle attack on ONE laptop.
# Use this when you do not have 3 laptops (or when the hotspot blocks ARP spoofing).
#
# It starts all three roles on this one computer:
#     A (sender)  ->  C (MITM / Eve)  ->  B (receiver)
# and runs the scenario twice: once passive, once with the bit-flip attack.
#
# Ports (they must differ on a single laptop):
#     B (receiver) listens on 12371
#     C (MITM)     listens on 12372 and forwards to 12371
#     A (sender)   sends to 12372 (it thinks C is the receiver)
#
# The capture + relay + tamper logic is the SAME MitmProxy used by hacker_app.py.
#
# Run:  python demo_mitm_localhost.py

import math
import struct
import threading
import time

import config
import network
from mitm_core import MitmProxy

B_PORT = 12371      # receiver B
C_PORT = 12372      # attacker C

good_messages = []      # audio of every ACCEPTED message
tamper_alerts = []      # text of every REJECTED message
attack_flag = [False]   # mutable holder so we can flip the attack on for run 2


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
        log=lambda text: None)          # keep B quiet so C's output is easy to read


def start_attacker_C():
    proxy = MitmProxy(
        receiver_ip="127.0.0.1",
        forward_port=B_PORT,
        listen_port=C_PORT,
        on_log=lambda text: print("  " + text),
        on_capture=lambda kind, data, desc, noise_path=None:
            print("  [" + kind + "] " + str(len(data)) + " bytes  " + data[:48].hex(" ") + " ..."),
        get_attack_mode=lambda: attack_flag[0],
    )
    proxy.serve_forever()


# ---- Start B and C in the background ----
threading.Thread(target=start_receiver_B, daemon=True).start()
time.sleep(1.5)                          # give B time to generate its RSA keys
threading.Thread(target=start_attacker_C, daemon=True).start()
time.sleep(1.0)

tone = make_test_tone(5)
config.PORT = C_PORT                      # A sends to C (it thinks C is the receiver)

# ================= Run 1: PASSIVE =================
print("\n########## RUN 1: PASSIVE attack (Eve only listens) ##########")
attack_flag[0] = False
reply = network.send_voice_message("127.0.0.1", tone, log=lambda text: None)
time.sleep(1.0)
print("A got reply:", reply)
print("B accepted", len(good_messages), "message(s);  audio arrived correct:",
      len(good_messages) == 1 and good_messages[0] == tone)
print("=> AES worked: Eve saw only the encrypted bytes above, not the audio.")

# ================= Run 2: ACTIVE =================
print("\n########## RUN 2: ACTIVE attack (Eve flips one byte) ##########")
attack_flag[0] = True
reply = network.send_voice_message("127.0.0.1", tone, log=lambda text: None)
time.sleep(1.0)
print("A got reply:", reply)
print("B rejected", len(tamper_alerts), "message(s);  B still has only",
      len(good_messages), "good message(s).")
print("=> HMAC worked: B detected the change and refused the tampered audio.")

print("\nDemo finished. Captured files are in the 'captured' folder.")
