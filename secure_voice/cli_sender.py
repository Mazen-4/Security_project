# cli_sender.py
# A simple command-line sender (used for testing before the GUI exists).
#
# Run one of these:
#   python cli_sender.py <receiver_ip>                 -> records 10 seconds from the mic, then sends
#   python cli_sender.py <receiver_ip> <file.wav>      -> sends an existing .wav file
#
# Example:  python cli_sender.py 127.0.0.1 mic_test.wav

import sys

from audio import record_audio, load_wav, audio_length_seconds
from network import send_voice_message


# Check that the user gave at least the receiver's IP
if len(sys.argv) < 2:
    print("Usage: python cli_sender.py <receiver_ip> [file.wav]")
    sys.exit(1)

receiver_ip = sys.argv[1]

if len(sys.argv) >= 3:
    # A .wav file was given: load it
    audio_bytes = load_wav(sys.argv[2])
else:
    # No file given: record from the microphone
    input("Press Enter to start recording 10 seconds...")
    print("Recording... speak now!")
    audio_bytes = record_audio(10)

print("Sending", round(audio_length_seconds(audio_bytes), 1), "seconds of audio")
send_voice_message(receiver_ip, audio_bytes)
