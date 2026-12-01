# test_integration.py
# Integration tests: all the parts working TOGETHER over a real TCP socket on this
# one laptop (127.0.0.1 = localhost). No microphone needed - we use random bytes or
# a tone as fake audio frames.
#
# Advanced version = a LIVE CALL: handshake once, then stream frames until hang-up.
# Run from the secure_voice folder with:   python -m pytest tests/test_integration.py -v

import os
import math
import struct
import socket
import threading
import time
import pytest

import config
from crypto_aes import make_aes_key, aes_encrypt, aes_decrypt
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt
from audio import save_wav, load_wav
from network import (run_call, start_call, send_frame, hang_up, listen_for_calls,
                     build_packet, open_packet, send_block, receive_block)

# A different port from the real app, so tests work even if it is running.
config.PORT = 12350

# The test receiver writes what happens into these lists.
received_frames = []     # every decrypted frame that arrived
calls_started = []       # caller_ip of each call that began
calls_ended = []         # caller_ip of each call that ended
receiver_logs = []       # every log line the receiver printed


# ===================== helpers =====================

def wait_until(condition, seconds=10):
    end_time = time.time() + seconds
    while time.time() < end_time:
        if condition():
            return True
        time.sleep(0.05)
    return False


def clear_results():
    received_frames.clear()
    calls_started.clear()
    calls_ended.clear()


def make_tone(seconds):
    # A fake "voice": a 440 Hz beep as 16-bit PCM bytes.
    samples = [int(8000 * math.sin(2 * math.pi * 440 * i / config.SAMPLE_RATE))
               for i in range(config.SAMPLE_RATE * seconds)]
    return struct.pack("<" + str(len(samples)) + "h", *samples)


# ============ one receiver for every test in this file ============

@pytest.fixture(scope="module", autouse=True)
def receiver():
    thread = threading.Thread(
        target=listen_for_calls,
        args=(calls_started.append, received_frames.append, calls_ended.append,
              receiver_logs.append),
        daemon=True)
    thread.start()
    # Wait until it is listening (it first generates its tiny RSA key).
    assert wait_until(lambda: any("Listening" in line for line in receiver_logs))


# ============================ the tests ============================

def test_IT01_single_layer_pipeline_without_network():
    # The whole crypto path in order: RSA delivers the AES key, AES protects audio.
    private_key, public_key = make_rsa_keys()
    aes_key = make_aes_key()
    got_key = rsa_decrypt(private_key, rsa_encrypt(public_key, aes_key))
    assert got_key == aes_key

    frame = os.urandom(32000)
    assert open_packet(got_key, build_packet(got_key, frame)) == frame


def test_IT02_live_call_streams_frames():
    # Make a real call over TCP: handshake, stream 5 frames, hang up. B must
    # receive exactly those frames, in order, unchanged.
    clear_results()
    frames = [make_tone(1) for _ in range(5)]

    run_call("127.0.0.1", frames, log=lambda text: None)

    assert wait_until(lambda: len(received_frames) == 5)
    assert received_frames == frames                 # same bytes, same order
    assert calls_started and calls_ended             # call began and ended cleanly


def test_IT03_no_integrity_tampering_is_not_rejected():
    # The security lesson: with no HMAC, a frame changed in transit is NOT rejected
    # - B just plays the wrong audio. We send a hand-built call and flip a byte in
    # the IV of one frame; B still accepts a frame for it (no "REJECTED" concept).
    clear_results()
    sock, aes_key = start_call("127.0.0.1", log=lambda text: None)
    try:
        good = make_tone(1)
        tampered = bytearray(build_packet(aes_key, good))
        tampered[0] = tampered[0] ^ 0x01             # corrupt the IV
        send_block(sock, bytes(tampered))
    finally:
        hang_up(sock)

    assert wait_until(lambda: len(received_frames) == 1)
    assert received_frames[0] != good                # silently wrong...
    assert len(received_frames[0]) == len(good)      # ...but accepted and played


def test_IT04_receiver_survives_a_bad_call():
    # Garbage instead of the RSA-locked key: the receiver drops that call but keeps
    # running for the next one.
    clear_results()
    sock = socket.create_connection(("127.0.0.1", config.PORT), timeout=10)
    receive_block(sock)                              # the public key (ignored)
    send_block(sock, os.urandom(40))                 # garbage "key"
    sock.close()

    # A normal call right after still works.
    run_call("127.0.0.1", [make_tone(1)], log=lambda text: None)
    assert wait_until(lambda: len(received_frames) == 1)


def test_IT05_two_calls_use_different_keys():
    # Same audio frame, two calls -> two different packets on the wire, because
    # each call gets a fresh random AES key and IV.
    frame = make_tone(1)
    p1 = build_packet(make_aes_key(), frame)
    p2 = build_packet(make_aes_key(), frame)
    assert p1 != p2
    assert len(p1) == len(p2)                        # only the length is visible


def test_IT06_wav_file_round_trip(tmp_path):
    # The .wav helpers still work (used to save a captured call to disk).
    original = str(tmp_path / "a.wav")
    copy = str(tmp_path / "b.wav")
    save_wav(original, make_tone(2))
    save_wav(copy, load_wav(original))
    assert load_wav(copy) == load_wav(original)
