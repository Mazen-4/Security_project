# cli_sender.py
# A simple command-line CALLER (used for testing before/without the GUI).
# It opens a live call to the receiver and streams your microphone until you
# press Enter to hang up.
#
# Run:  python cli_sender.py <receiver_ip>
# Example:  python cli_sender.py 127.0.0.1

import sys
import threading

from audio import mic_frames
from network import run_call

if len(sys.argv) < 2:
    print("Usage: python cli_sender.py <receiver_ip>")
    sys.exit(1)

receiver_ip = sys.argv[1]

# A flag the Enter-key watcher sets to stop the mic (ends the call).
stop_event = threading.Event()


def wait_for_enter():
    input()                 # blocks until the user presses Enter
    stop_event.set()


print("Calling", receiver_ip, "- speak now. Press Enter to hang up.")
threading.Thread(target=wait_for_enter, daemon=True).start()

# Stream live mic frames until Enter is pressed, then hang up.
run_call(receiver_ip, mic_frames(stop_event))
