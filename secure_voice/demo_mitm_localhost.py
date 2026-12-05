# demo_mitm_localhost.py
# A self-contained demo of the Man-In-The-Middle attack on ONE laptop.
# Use this when you do not have 3 laptops (or when the hotspot blocks ARP spoofing).
#
# It starts all three roles on this one computer and runs a LIVE CALL through C:
#     A (caller)  ->  C (MITM / Eve)  ->  B (receiver)
# twice: once passive (relay + record), once with C taking over the call as A.
#
# Ports (they must differ on a single laptop):
#     B (receiver) listens on 12371
#     C (MITM)     listens on 12372 and forwards to 12371
#     A (caller)   calls 12372 (it thinks C is the receiver)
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

received = []           # frames B decoded
attack_flag = [False]   # mutable holder so we can flip the attack on for run 2
clone_tone = None       # C's cloned-voice clip for the takeover run (set below)


def make_test_tone(seconds, freq=440):
    # A short fake "voice" (a beep) as 16-bit PCM bytes. A different freq gives an
    # obviously different clip (used as C's "clone" for the takeover run).
    samples = [int(8000 * math.sin(2 * math.pi * freq * i / config.SAMPLE_RATE))
               for i in range(config.SAMPLE_RATE * seconds)]
    return struct.pack("<" + str(len(samples)) + "h", *samples)


def start_receiver_B():
    config.PORT = B_PORT
    network.listen_for_calls(
        on_call_start=lambda ip: None,
        on_frame=received.append,
        on_call_end=lambda ip: None,
        log=lambda text: None)          # keep B quiet so C's output is easy to read


def start_attacker_C():
    proxy = MitmProxy(
        receiver_ip="127.0.0.1",
        forward_port=B_PORT,
        listen_port=C_PORT,
        on_log=lambda text: print("  " + text),
        on_capture=lambda kind, data, desc, noise_path=None:
            print("  [" + kind + "] " + str(len(data)) + " bytes  " + data[:32].hex(" ") + " ..."),
        get_attack_mode=lambda: attack_flag[0],
        get_clone_audio=lambda: clone_tone,
    )
    proxy.serve_forever()


# C's "clone" clip for the takeover run: a DIFFERENT tone (880 Hz) so it is obvious
# B heard OUR audio, not A's.
clone_tone = make_test_tone(3, freq=880)

# ---- Start B and C in the background ----
threading.Thread(target=start_receiver_B, daemon=True).start()
time.sleep(1.8)                          # give B time to generate its RSA keys
threading.Thread(target=start_attacker_C, daemon=True).start()
time.sleep(0.8)

# A "call" = a tone cut into ~0.5s frames.
tone = make_test_tone(4)
frame_bytes = config.FRAME_CHUNKS * config.CHUNK * config.SAMPLE_WIDTH
frames = [tone[i:i + frame_bytes] for i in range(0, len(tone), frame_bytes)]
config.PORT = C_PORT                     # A calls C (it thinks C is the receiver)


# Pace frames ~0.5s apart so the takeover run stays live long enough for C to stream.
def paced(frame_list):
    for one in frame_list:
        yield one
        time.sleep(0.5)


# ================= Run 1: PASSIVE =================
print("\n########## RUN 1: PASSIVE attack (Eve only records) ##########")
attack_flag[0] = False
received.clear()
network.run_call("127.0.0.1", frames, log=lambda text: None)
time.sleep(1.0)
print("B received", len(received), "frames;  audio intact:",
      b"".join(received) == b"".join(frames))
print("=> AES held: Eve saw only the encrypted bytes above, not the audio.")

# ================= Run 2: ACTIVE (take over the call) =================
print("\n########## RUN 2: ACTIVE attack (Eve blocks A and talks to B as A) ##########")
attack_flag[0] = True
received.clear()
network.run_call("127.0.0.1", paced(frames), log=lambda text: None)
time.sleep(1.0)
got = b"".join(received)
print("B received", len(received), "frames;  took over as A:",
      len(got) > 0 and got != b"".join(frames) and got in (clone_tone * 4))
print("=> No HMAC: B played Eve's cloned voice believing it was A; A was blocked.")

print("\nDemo finished. Captured files are in the 'captured' folder.")
