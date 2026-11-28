# cli_receiver.py
# A simple command-line receiver (used for testing before the GUI exists).
# It waits for voice messages, saves each one as a .wav file and plays it.
#
# Run:  python cli_receiver.py
# Stop: Ctrl+C

import os
import time

import config
from audio import save_wav, play_audio, audio_length_seconds
from network import listen_for_messages


def when_message_arrives(sender_ip, audio_bytes):
    # Save the message with the time in its name, e.g. received/12-30-05_from_10.0.0.5.wav
    filename = time.strftime("%H-%M-%S") + "_from_" + sender_ip + ".wav"
    path = os.path.join(config.RECEIVED_FOLDER, filename)
    save_wav(path, audio_bytes)

    print("Saved", round(audio_length_seconds(audio_bytes), 1), "seconds of audio to", path)
    print("Playing...")
    play_audio(audio_bytes)
    print("Finished playing. Waiting for the next message...")


def when_message_tampered(sender_ip, error_text):
    print("############################################")
    print("  ALERT: message from", sender_ip, "was TAMPERED")
    print("  ", error_text)
    print("  The message was rejected and NOT played.")
    print("############################################")


# Make sure the folder for received messages exists
os.makedirs(config.RECEIVED_FOLDER, exist_ok=True)

listen_for_messages(when_message_arrives, when_message_tampered)
