# test_integration.py
# Integration tests: check that ALL the parts work TOGETHER
# (RSA + AES + HMAC + the network protocol + .wav files), using real TCP
# sockets on this one laptop (127.0.0.1 = "localhost" = this computer).
#
# No microphone is needed: we use random bytes or a generated tone as fake audio.
#
# Run from the secure_voice folder with:   python -m pytest tests/test_integration.py -v

import os
import math
import struct
import socket
import threading
import time
import pytest

import config
import mitm_core
from crypto_aes import make_aes_key, aes_encrypt, aes_decrypt
from crypto_hmac import make_hmac_key, hmac_sign, hmac_verify
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt
from audio import save_wav, load_wav
from network import (send_voice_message, listen_for_messages, build_packet,
                     send_block, receive_block)

# Use a different port for the tests, so they still work even if
# the real app is running on port 12347 at the same time.
# The fixture receiver below plays the role of the REAL receiver B.
config.PORT = 12350
REAL_B_PORT = 12350

# The test receiver writes what happens into these lists
received_messages = []   # (sender_ip, audio_bytes) of every good message
tampered_alerts = []     # (sender_ip, error_text) of every rejected message
receiver_logs = []       # every log line printed by the receiver


# ===================== helper functions =====================

def save_good_message(sender_ip, audio_bytes):
    received_messages.append((sender_ip, audio_bytes))


def save_tamper_alert(sender_ip, error_text):
    tampered_alerts.append((sender_ip, error_text))


def wait_until(condition, seconds=10):
    # Wait until condition() is True (the receiver runs in another thread,
    # so its results need a moment to appear)
    end_time = time.time() + seconds
    while time.time() < end_time:
        if condition():
            return True
        time.sleep(0.05)
    return False


def clear_results():
    received_messages.clear()
    tampered_alerts.clear()
    receiver_logs.clear()


def make_tone(seconds):
    # Make a fake "voice": a 440 Hz beep, as 16-bit PCM bytes
    samples = []
    for i in range(config.SAMPLE_RATE * seconds):
        samples.append(int(8000 * math.sin(2 * math.pi * 440 * i / config.SAMPLE_RATE)))
    return struct.pack("<" + str(len(samples)) + "h", *samples)


def send_with_bit_flip(audio_bytes):
    # Act like a hacker: follow the real protocol (seal only the AES key, sign
    # with the SHARED HMAC key), but flip ONE bit inside the packet before
    # sending it. This is what the MITM "active" attack does.
    sock = socket.create_connection(("127.0.0.1", config.PORT), timeout=10)
    public_key = receive_block(sock)
    aes_key = make_aes_key()
    send_block(sock, rsa_encrypt(public_key, aes_key))

    packet = bytearray(build_packet(aes_key, config.SHARED_HMAC_KEY, audio_bytes))
    packet[1000] = packet[1000] ^ 0x01           # flip one bit
    send_block(sock, bytes(packet))

    reply = receive_block(sock).decode()
    sock.close()
    return reply


# ============ start ONE receiver for all the tests in this file ============

@pytest.fixture(scope="module", autouse=True)
def receiver():
    # Run the receiver in a background thread (daemon = it stops when the tests end)
    thread = threading.Thread(target=listen_for_messages,
                              args=(save_good_message, save_tamper_alert, receiver_logs.append),
                              daemon=True)
    thread.start()
    # Wait until it is ready (it first has to generate its RSA keys)
    assert wait_until(lambda: any("Listening" in line for line in receiver_logs))


# ============================ the tests ============================

def test_IT01_full_crypto_pipeline_without_network():
    # All 3 layers one after the other, exactly in the order the app uses them
    # 1. Layer 3 - RSA key exchange
    private_key, public_key = make_rsa_keys()
    aes_key = make_aes_key()
    hmac_key = make_hmac_key()
    encrypted_keys = rsa_encrypt(public_key, aes_key + hmac_key)
    keys = rsa_decrypt(private_key, encrypted_keys)
    assert keys[:32] == aes_key and keys[32:] == hmac_key

    # 2. Layer 1 - AES encrypt a fake audio chunk
    fake_audio = os.urandom(32000)                     # 1 second of "audio"
    iv, ciphertext = aes_encrypt(keys[:32], fake_audio)

    # 3. Layer 2 - HMAC sign, then verify on the receiver side
    tag = hmac_sign(keys[32:], iv + ciphertext)
    assert hmac_verify(keys[32:], iv + ciphertext, tag) == True

    # 4. Decrypt and compare
    assert aes_decrypt(keys[:32], iv, ciphertext) == fake_audio


def test_IT02_send_one_minute_message_over_socket():
    # A full 60-second message goes A -> B over TCP and arrives unchanged
    clear_results()
    one_minute = make_tone(60)                         # 1,920,000 bytes

    reply = send_voice_message("127.0.0.1", one_minute, log=lambda text: None)

    assert reply == "OK"
    assert wait_until(lambda: len(received_messages) == 1)
    assert received_messages[0][1] == one_minute       # same bytes as we sent
    assert len(tampered_alerts) == 0


def test_IT03_bit_flip_is_rejected():
    # One flipped bit on the way -> receiver rejects it and does NOT play it
    clear_results()

    reply = send_with_bit_flip(make_tone(5))

    assert reply == "REJECTED"
    assert wait_until(lambda: len(tampered_alerts) == 1)
    assert "HMAC verification FAILED" in tampered_alerts[0][1]
    assert len(received_messages) == 0                 # nothing was accepted


def test_IT04_receiver_survives_bad_keys():
    # Send garbage instead of the RSA-encrypted keys. The receiver must
    # close that connection, but keep running for the next message.
    clear_results()
    sock = socket.create_connection(("127.0.0.1", config.PORT), timeout=10)
    receive_block(sock)                                # the public key (ignored)
    send_block(sock, os.urandom(256))                  # garbage "keys"
    with pytest.raises(ConnectionError):
        receive_block(sock)                            # receiver hung up on us
    sock.close()

    # The receiver is still alive: a normal message still works
    reply = send_voice_message("127.0.0.1", make_tone(2), log=lambda text: None)
    assert reply == "OK"
    assert wait_until(lambda: len(received_messages) == 1)


def test_IT05_two_messages_use_different_keys():
    # Sending the SAME audio twice must give two DIFFERENT packets on the wire,
    # because new AES/HMAC keys and a new IV are made for every message
    aes_key_1, hmac_key_1 = make_aes_key(), make_hmac_key()
    aes_key_2, hmac_key_2 = make_aes_key(), make_hmac_key()
    audio_bytes = make_tone(1)

    packet_1 = build_packet(aes_key_1, hmac_key_1, audio_bytes)
    packet_2 = build_packet(aes_key_2, hmac_key_2, audio_bytes)

    assert packet_1 != packet_2
    assert len(packet_1) == len(packet_2)              # only the size leaks


def test_IT06_wav_file_send_receive_save(tmp_path):
    # The full path a real user takes: .wav file -> send -> receive -> save .wav
    clear_results()
    original_file = str(tmp_path / "original.wav")
    received_file = str(tmp_path / "received.wav")
    save_wav(original_file, make_tone(3))

    reply = send_voice_message("127.0.0.1", load_wav(original_file), log=lambda text: None)
    assert reply == "OK"
    assert wait_until(lambda: len(received_messages) == 1)

    save_wav(received_file, received_messages[0][1])
    assert load_wav(received_file) == load_wav(original_file)


# ============ the simplified MITM: Eve acts as the receiver ============

def start_eve(listen_port):
    # Start an attacker that poses as the receiver and remembers what it grabs.
    grabbed = []        # list of (aes_key, packet)
    eve = mitm_core.AttackerReceiver(
        listen_port=listen_port,
        on_capture=lambda ip, aes_key, packet: grabbed.append((aes_key, packet)),
        on_log=lambda text: None)
    threading.Thread(target=eve.serve_forever, daemon=True).start()
    # Wait until Eve has generated its RSA keys AND is actually listening.
    assert wait_until(lambda: eve._running, 12)
    return eve, grabbed


def test_IT07_eve_captures_and_decrypts_then_forwards_untouched():
    # A is pointed at Eve, so Eve gets the AES key and can HEAR the message
    # (secrecy lost). Eve forwards it UNTOUCHED to the real B, which accepts.
    clear_results()
    tone = make_tone(2)
    eve, grabbed = start_eve(12362)

    config.PORT = 12362                          # A sends to Eve ...
    reply_to_A = send_voice_message("127.0.0.1", tone, log=lambda t: None)
    config.PORT = REAL_B_PORT                     # ... restore: fixture receiver = real B
    assert reply_to_A == "OK"                     # Eve answered A, so A is fooled

    assert wait_until(lambda: len(grabbed) == 1)
    aes_key, packet = grabbed[0]
    # Eve decrypts with the captured AES key and gets the ORIGINAL audio back.
    assert mitm_core.decrypt_audio(aes_key, packet) == tone

    reply_from_B = mitm_core.forward_to_receiver("127.0.0.1", REAL_B_PORT,
                                                 aes_key, packet, on_log=lambda t: None)
    assert reply_from_B == "OK"
    assert wait_until(lambda: len(received_messages) == 1)
    assert received_messages[0][1] == tone        # B got the correct audio
    eve.stop()


def test_IT08_eve_active_change_is_rejected_by_B():
    # Eve changes the captured message, then forwards it to the real B.
    # B rejects it, because Eve has no shared HMAC key and cannot forge the tag.
    clear_results()
    tone = make_tone(2)
    eve, grabbed = start_eve(12363)

    config.PORT = 12363
    send_voice_message("127.0.0.1", tone, log=lambda t: None)
    config.PORT = REAL_B_PORT
    assert wait_until(lambda: len(grabbed) == 1)

    aes_key, packet = grabbed[0]
    changed = mitm_core.tamper(packet)            # Eve alters the message
    reply_from_B = mitm_core.forward_to_receiver("127.0.0.1", REAL_B_PORT,
                                                 aes_key, changed, on_log=lambda t: None)
    assert reply_from_B == "REJECTED"
    assert wait_until(lambda: len(tampered_alerts) == 1)
    assert len(received_messages) == 0            # nothing changed was accepted
    eve.stop()


def test_IT09_every_active_attack_technique_is_rejected():
    # No matter HOW Eve changes the message (flip, replace, silence, cut),
    # B rejects it - she cannot forge the shared-key HMAC for her new message.
    tone = make_tone(2)
    eve, grabbed = start_eve(12364)
    try:
        for i, name in enumerate(mitm_core.ACTIVE_ATTACKS):
            clear_results()
            config.PORT = 12364
            send_voice_message("127.0.0.1", tone, log=lambda t: None)
            config.PORT = REAL_B_PORT
            assert wait_until(lambda: len(grabbed) == i + 1)

            aes_key, packet = grabbed[i]
            changed = mitm_core.apply_attack(name, aes_key, packet)
            assert changed != packet              # the attack really changed something
            reply = mitm_core.forward_to_receiver("127.0.0.1", REAL_B_PORT,
                                                  aes_key, changed, on_log=lambda t: None)
            assert reply == "REJECTED", name
            assert wait_until(lambda: len(tampered_alerts) == 1)
            assert len(received_messages) == 0
    finally:
        eve.stop()
