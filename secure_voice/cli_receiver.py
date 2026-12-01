# cli_receiver.py
# A simple command-line RECEIVER (used for testing before/without the GUI).
# It waits for an incoming call and plays the caller's voice live as it arrives.
#
# Run:  python cli_receiver.py
# Stop: Ctrl+C

from audio import open_speaker, play_frame, close_speaker
from network import listen_for_calls

# One speaker stream, opened when a call starts and closed when it ends.
speaker = {"p": None, "stream": None}


def on_call_start(caller_ip):
    print("Call from", caller_ip, "- playing live. (Ctrl+C to quit.)")
    speaker["p"], speaker["stream"] = open_speaker()


def on_frame(audio_bytes):
    # Each decrypted live frame is played immediately.
    play_frame(speaker["stream"], audio_bytes)


def on_call_end(caller_ip):
    if speaker["stream"] is not None:
        close_speaker(speaker["p"], speaker["stream"])
        speaker["p"], speaker["stream"] = None, None
    print("Call ended. Waiting for the next call...")


listen_for_calls(on_call_start, on_frame, on_call_end)
