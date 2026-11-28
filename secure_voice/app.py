# app.py
# The main program with a window (GUI).
# The SAME app runs on Laptop A and Laptop B, so messages can go both ways.
#
# Run:  python app.py            (or:  python app.py Alice   to show a name in the title)
#
# The window is made with CustomTkinter ("ctk"). It is normal Tkinter, but the
# widgets look modern (rounded corners, dark theme, nice buttons).
# Install it with:  pip install customtkinter
#
# IMPORTANT idea - threads:
#   Recording, sending, playing and listening take time. If we did them
#   directly in a button click, the window would freeze. So each slow job runs
#   in a "background thread".
#   Tkinter does not allow background threads to touch the window, so they put
#   "events" into a queue, and the window checks that queue every 100 ms.

import os
import sys
import time
import socket
import threading
import queue
from tkinter import messagebox, filedialog
import customtkinter as ctk

import config
from audio import record_audio, play_audio, save_wav, load_wav, audio_length_seconds
from network import send_voice_message, listen_for_messages


# ===================================================================
# Shared data
# ===================================================================
events = queue.Queue()              # background threads put events here, the window reads them
stop_recording = threading.Event()  # a flag: when set, the recording stops
recorded_audio = None               # the voice message we are going to send
is_recording = False                # True while the microphone is recording
record_start_time = 0               # when the recording started (to show a timer)


def get_my_ip():
    # Find this laptop's IP address on the network.
    # Trick: "connect" a UDP socket to an outside address. No data is sent,
    # but Windows chooses which network card (and IP) it would use.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except OSError:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def start_thread(job, args=()):
    # Run a function in a background thread.
    # daemon=True means the thread is closed automatically when the window closes.
    threading.Thread(target=job, args=args, daemon=True).start()


def seconds_to_text(seconds):
    # Turn a number of seconds into "m:ss", for example 75 -> "1:15"
    seconds = int(seconds)
    return str(seconds // 60) + ":" + str(seconds % 60).zfill(2)


# ===================================================================
# Functions given to the background threads (they only put events in the queue)
# ===================================================================
def log_from_thread(text):
    events.put(("log", text))


def message_from_thread(sender_ip, audio_bytes):
    events.put(("message", sender_ip, audio_bytes))


def tampered_from_thread(sender_ip, error_text):
    events.put(("tampered", sender_ip, error_text))


# ===================================================================
# Background jobs (each one runs in its own thread)
# ===================================================================
def listening_job():
    # Wait for voice messages forever
    try:
        listen_for_messages(message_from_thread, tampered_from_thread, log_from_thread)
    except OSError as error:
        # Usually means another program (maybe another copy of this app,
        # or cli_receiver.py) is already using the port
        events.put(("listen_failed", str(error)))


def recording_job():
    # Record until the Stop button sets the flag (or the time limit is reached)
    audio_bytes = record_audio(config.MAX_RECORD_SECONDS, stop_recording)
    events.put(("recorded", audio_bytes))


def sending_job(peer_ip, audio_bytes):
    try:
        reply = send_voice_message(peer_ip, audio_bytes, log_from_thread)
    except Exception as error:
        # e.g. wrong IP, receiver not running, firewall blocking
        reply = "FAILED: " + str(error)
    events.put(("sent", reply))


def playing_job(audio_bytes):
    play_audio(audio_bytes)


# ===================================================================
# Button actions (these run in the main window thread)
# ===================================================================
def on_record_click():
    global is_recording, record_start_time
    stop_recording.clear()                     # lower the flag
    is_recording = True
    record_start_time = time.time()            # remember when we started, for the timer
    record_button.configure(state="disabled")
    stop_button.configure(state="normal")
    start_thread(recording_job)


def on_stop_click():
    stop_recording.set()                       # raise the flag -> recording_job stops


def on_load_click():
    # Use an existing .wav file instead of recording
    global recorded_audio
    filename = filedialog.askopenfilename(filetypes=[("WAV files", "*.wav")])
    if filename == "":
        return                                 # the user pressed Cancel
    try:
        recorded_audio = load_wav(filename)
    except Exception as error:
        messagebox.showerror("Cannot use this file", str(error))
        return
    length = seconds_to_text(audio_length_seconds(recorded_audio))
    recording_label.configure(text="✓  Loaded " + os.path.basename(filename) + "   (" + length + ")",
                              text_color=TEXT)


def on_play_mine_click():
    if recorded_audio is None:
        messagebox.showinfo("Nothing to play", "Record or load a message first.")
        return
    start_thread(playing_job, (recorded_audio,))


def on_send_click():
    peer_ip = peer_ip_entry.get().strip()
    if peer_ip == "":
        messagebox.showwarning("Missing IP", "Type the IP address of the other laptop.")
        return
    if recorded_audio is None:
        messagebox.showwarning("No message", "Record or load a message first.")
        return
    send_button.configure(state="disabled", text="Encrypting and sending...")  # avoid double clicks
    send_status_label.configure(text="", text_color=TEXT_MUTED)
    start_thread(sending_job, (peer_ip, recorded_audio))


# ===================================================================
# Small helpers that update the window
# ===================================================================
def add_to_log(text):
    log_box.configure(state="normal")          # unlock the box so we can write in it
    log_box.insert("end", time.strftime("%H:%M:%S") + "   " + text + "\n")
    log_box.see("end")                         # scroll down to the newest line
    log_box.configure(state="disabled")        # lock it again (the user cannot type in it)


def add_inbox_row(sender_ip, audio_bytes, is_ok):
    # Add one message "card" to the inbox.
    # is_ok = True  -> green row with a Play button
    # is_ok = False -> red row that says TAMPERED (it cannot be played)
    empty_inbox_label.pack_forget()            # hide the "no messages yet" text

    color = GREEN if is_ok else RED
    row = ctk.CTkFrame(inbox_list, fg_color=ROW_BG, corner_radius=10)
    row.pack(fill="x", pady=4, padx=2)

    # Small colored icon on the left
    icon = ctk.CTkLabel(row, text="✓" if is_ok else "✗", width=34, height=34, corner_radius=8,
                        fg_color=color, text_color="white", font=ctk.CTkFont("Segoe UI", 15, "bold"))
    icon.pack(side="left", padx=(12, 10), pady=10)

    # Two lines of text in the middle
    text_box = ctk.CTkFrame(row, fg_color="transparent")
    text_box.pack(side="left", fill="x", expand=True)
    ctk.CTkLabel(text_box, text="From " + sender_ip, text_color=TEXT,
                 font=FONT_BOLD, anchor="w").pack(fill="x")
    if is_ok:
        details = time.strftime("%H:%M:%S") + "   •   " + seconds_to_text(audio_length_seconds(audio_bytes)) \
                  + "   •   HMAC verified, decrypted"
    else:
        details = time.strftime("%H:%M:%S") + "   •   HMAC check failed, message rejected"
    ctk.CTkLabel(text_box, text=details, text_color=TEXT_MUTED, font=FONT_SMALL, anchor="w").pack(fill="x")

    # Right side: a Play button for good messages, a red badge for tampered ones
    if is_ok:
        ctk.CTkButton(row, text="▶  Play", width=80, height=32, corner_radius=8,
                      fg_color=BLUE, hover_color=BLUE_HOVER, font=FONT_BOLD,
                      command=lambda: start_thread(playing_job, (audio_bytes,))).pack(side="right", padx=12)
    else:
        ctk.CTkLabel(row, text="  TAMPERED  ", height=26, corner_radius=13, fg_color=RED_DARK,
                     text_color="#fecaca", font=FONT_SMALL_BOLD).pack(side="right", padx=12)


# ===================================================================
# Read the events from the queue and update the window
# ===================================================================
def check_events():
    global recorded_audio, is_recording

    # While recording, show a live timer, e.g. "Recording   0:07 / 1:30"
    if is_recording:
        passed = seconds_to_text(time.time() - record_start_time)
        limit = seconds_to_text(config.MAX_RECORD_SECONDS)
        recording_label.configure(text="●  Recording   " + passed + " / " + limit + "   - press Stop when done",
                                  text_color=RED)

    while not events.empty():
        event = events.get()
        kind = event[0]

        if kind == "log":
            add_to_log(event[1])

        elif kind == "listen_failed":
            add_to_log("Could not listen on port " + str(config.PORT) + ": " + event[1])
            status_pill.configure(text="  ●  Offline  ", text_color="#fecaca", fg_color=RED_DARK)
            messagebox.showerror("Cannot receive messages",
                                 "Port " + str(config.PORT) + " is already used by another program.\n"
                                 "Close the other copy of the app (or cli_receiver.py) and start again.")

        elif kind == "recorded":
            recorded_audio = event[1]
            is_recording = False
            record_button.configure(state="normal")
            stop_button.configure(state="disabled")
            length = seconds_to_text(audio_length_seconds(recorded_audio))
            recording_label.configure(text="✓  Voice message recorded   (" + length + ")   - ready to send",
                                      text_color=TEXT)

        elif kind == "sent":
            reply = event[1]
            send_button.configure(state="normal", text="\U0001F512   Encrypt and Send")
            if reply == "OK":
                send_status_label.configure(text="✓  Delivered - the receiver verified and decrypted it",
                                            text_color=GREEN)
            elif reply == "REJECTED":
                send_status_label.configure(text="✗  REJECTED - the message was changed on the way!",
                                            text_color=RED)
            else:
                send_status_label.configure(text="✗  " + reply, text_color=RED)
                add_to_log(reply)

        elif kind == "message":
            sender_ip = event[1]
            audio_bytes = event[2]
            # Save it as a .wav file, e.g. received/12-30-05_from_10.0.0.5.wav
            filename = time.strftime("%H-%M-%S") + "_from_" + sender_ip + ".wav"
            save_wav(os.path.join(config.RECEIVED_FOLDER, filename), audio_bytes)
            add_inbox_row(sender_ip, audio_bytes, True)
            add_to_log("Saved " + filename)

        elif kind == "tampered":
            sender_ip = event[1]
            error_text = event[2]
            # Add a RED row to the inbox and show a popup alert
            add_inbox_row(sender_ip, None, False)
            messagebox.showerror("SECURITY ALERT",
                                 "A message from " + sender_ip + " was changed on the way!\n\n"
                                 + error_text + "\n\nIt was rejected and NOT played.")

    # Check again after 100 milliseconds
    window.after(100, check_events)


# ===================================================================
# Colors and fonts (one place to change the whole look)
# ===================================================================
# A dark "security app" palette. Changing these values re-skins the whole app.
PAGE_BG    = "#0b1120"   # window background (almost black blue)
HEADER_BG  = "#111827"   # top bar
CARD_BG    = "#161f32"   # panels ("cards")
ROW_BG     = "#1e293b"   # rows / boxes inside the cards
BORDER     = "#27344d"   # thin borders
TEXT       = "#e5e7eb"   # main text (light gray)
TEXT_MUTED = "#8b97ad"   # small hint text
BLUE       = "#3b82f6"   # normal buttons
BLUE_HOVER = "#2563eb"
GREEN      = "#22c55e"   # the main "Send" button and success text
GREEN_HOVER = "#16a34a"
RED        = "#ef4444"   # record button and alerts
RED_HOVER  = "#dc2626"
RED_DARK   = "#4c1d1d"   # background of red badges

ctk.set_appearance_mode("dark")


# ===================================================================
# Build the window
# ===================================================================
os.makedirs(config.RECEIVED_FOLDER, exist_ok=True)

# Optional name in the title, e.g. "python app.py Alice"
my_name = sys.argv[1] if len(sys.argv) >= 2 else ""
title = "Secure Voice Messenger" + (" - " + my_name if my_name else "")

window = ctk.CTk()
window.title(title)
window.geometry("1080x720")
window.minsize(960, 640)
window.configure(fg_color=PAGE_BG)

# Fonts (they must be created after the window exists)
FONT_TITLE      = ctk.CTkFont("Segoe UI", 20, "bold")
FONT_CARD_TITLE = ctk.CTkFont("Segoe UI", 15, "bold")
FONT_TEXT       = ctk.CTkFont("Segoe UI", 13)
FONT_BOLD       = ctk.CTkFont("Segoe UI", 13, "bold")
FONT_SMALL      = ctk.CTkFont("Segoe UI", 11)
FONT_SMALL_BOLD = ctk.CTkFont("Segoe UI", 11, "bold")
FONT_MONO       = ctk.CTkFont("Consolas", 12)


def make_card(parent, title_text, hint_text):
    # Helper that builds one rounded panel with a title and a gray hint under it.
    card = ctk.CTkFrame(parent, fg_color=CARD_BG, corner_radius=14, border_width=1, border_color=BORDER)
    ctk.CTkLabel(card, text=title_text, text_color=TEXT, font=FONT_CARD_TITLE,
                 anchor="w").pack(fill="x", padx=20, pady=(14, 0))
    ctk.CTkLabel(card, text=hint_text, text_color=TEXT_MUTED, font=FONT_SMALL,
                 anchor="w").pack(fill="x", padx=20, pady=(0, 10))
    return card


def make_small_button(parent, text, command, color, hover):
    # Helper for the row of smaller buttons (Record, Stop, Load, Play)
    return ctk.CTkButton(parent, text=text, command=command, height=36, corner_radius=8,
                         fg_color=color, hover_color=hover, font=FONT_BOLD, text_color="white",
                         text_color_disabled="#64748b")


def make_pill(parent, text, text_color, bg_color):
    # A small rounded "badge" label, used in the header
    return ctk.CTkLabel(parent, text="  " + text + "  ", height=26, corner_radius=13,
                        fg_color=bg_color, text_color=text_color, font=FONT_SMALL_BOLD)


# ---- Header bar ----
header = ctk.CTkFrame(window, fg_color=HEADER_BG, corner_radius=0, height=86)
header.pack(fill="x")

# Left side: lock icon + app name + the three security layers
logo = ctk.CTkLabel(header, text="\U0001F512", width=50, height=50, corner_radius=12,
                    fg_color=BLUE, text_color="white", font=ctk.CTkFont("Segoe UI Emoji", 22))
logo.pack(side="left", padx=(24, 14), pady=18)

title_box = ctk.CTkFrame(header, fg_color="transparent")
title_box.pack(side="left")
ctk.CTkLabel(title_box, text="Secure Voice Messenger" + ("   ·   " + my_name if my_name else ""),
             text_color="white", font=FONT_TITLE, anchor="w").pack(fill="x")
layers_row = ctk.CTkFrame(title_box, fg_color="transparent")
layers_row.pack(fill="x", pady=(4, 0))
make_pill(layers_row, "AES-256-CBC", "#bfdbfe", "#1e3a5f").pack(side="left", padx=(0, 6))
make_pill(layers_row, "HMAC-SHA256", "#bbf7d0", "#14402a").pack(side="left", padx=6)
make_pill(layers_row, "RSA-2048 OAEP", "#e9d5ff", "#3b2160").pack(side="left", padx=6)

# Right side: this laptop's address + a "listening" status badge
status_pill = make_pill(header, "●  Listening", "#bbf7d0", "#14402a")
status_pill.pack(side="right", padx=(6, 24))
make_pill(header, "My IP  " + get_my_ip() + " : " + str(config.PORT), TEXT, ROW_BG).pack(side="right", padx=6)

# ---- Body: two columns ----
body = ctk.CTkFrame(window, fg_color="transparent")
body.pack(fill="both", expand=True, padx=20, pady=20)
body.grid_columnconfigure(0, weight=3)   # left column is wider
body.grid_columnconfigure(1, weight=2)
body.grid_rowconfigure(0, weight=1)

left_column = ctk.CTkFrame(body, fg_color="transparent")
left_column.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

# ---- Card 1: send a message ----
send_card = make_card(left_column, "New voice message", "Record (or load) a message, then encrypt and send it")
send_card.pack(fill="x")

ctk.CTkLabel(send_card, text="Receiver IP address", text_color=TEXT_MUTED, font=FONT_SMALL_BOLD,
             anchor="w").pack(fill="x", padx=20)
peer_ip_entry = ctk.CTkEntry(send_card, placeholder_text="e.g. 192.168.1.20", height=38, corner_radius=8,
                             fg_color=ROW_BG, border_color=BORDER, text_color=TEXT, font=FONT_TEXT)
peer_ip_entry.pack(fill="x", padx=20, pady=(4, 12))

# A dark box that shows the state of the recording
recording_box = ctk.CTkFrame(send_card, fg_color=ROW_BG, corner_radius=8)
recording_box.pack(fill="x", padx=20)
recording_label = ctk.CTkLabel(recording_box, text="No message recorded yet", text_color=TEXT_MUTED,
                               font=FONT_TEXT, anchor="w")
recording_label.pack(fill="x", padx=14, pady=8)

# The row of small buttons (grid makes the 4 buttons the same width)
buttons_row = ctk.CTkFrame(send_card, fg_color="transparent")
buttons_row.pack(fill="x", padx=20, pady=12)
for column in range(4):
    buttons_row.grid_columnconfigure(column, weight=1)
record_button = make_small_button(buttons_row, "●  Record", on_record_click, RED, RED_HOVER)
record_button.grid(row=0, column=0, sticky="ew", padx=(0, 4))
stop_button = make_small_button(buttons_row, "■  Stop", on_stop_click, "#475569", "#334155")
stop_button.configure(state="disabled")
stop_button.grid(row=0, column=1, sticky="ew", padx=4)
make_small_button(buttons_row, "Load .wav", on_load_click, ROW_BG, BORDER).grid(row=0, column=2, sticky="ew", padx=4)
make_small_button(buttons_row, "▶  Play mine", on_play_mine_click, ROW_BG, BORDER).grid(row=0, column=3, sticky="ew", padx=(4, 0))

# The big Send button
send_button = ctk.CTkButton(send_card, text="\U0001F512   Encrypt and Send", command=on_send_click,
                            height=46, corner_radius=10, fg_color=GREEN, hover_color=GREEN_HOVER,
                            text_color="white", font=ctk.CTkFont("Segoe UI", 15, "bold"))
send_button.pack(fill="x", padx=20)
send_status_label = ctk.CTkLabel(send_card, text="", text_color=TEXT_MUTED, font=FONT_BOLD, anchor="w")
send_status_label.pack(fill="x", padx=20, pady=(4, 10))

# ---- Card 2: inbox (received messages) ----
inbox_card = make_card(left_column, "Inbox", "Every message is checked with HMAC before it is decrypted")
inbox_card.pack(fill="both", expand=True, pady=(16, 0))

inbox_list = ctk.CTkScrollableFrame(inbox_card, fg_color="transparent")
inbox_list.pack(fill="both", expand=True, padx=12, pady=(0, 12))
empty_inbox_label = ctk.CTkLabel(inbox_list, text="No messages yet  -  they will appear here",
                                 text_color=TEXT_MUTED, font=FONT_TEXT)
empty_inbox_label.pack(pady=30)

# ---- Card 3 (right column): log of everything that happens ----
log_card = make_card(body, "Activity log", "Each step of the encryption and the network")
log_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
log_box = ctk.CTkTextbox(log_card, font=FONT_MONO, fg_color="#070b14", text_color="#a7f3d0",
                         corner_radius=8, border_width=1, border_color=BORDER, wrap="word")
log_box.pack(fill="both", expand=True, padx=20, pady=(0, 20))
log_box.configure(state="disabled")

# ---- Start ----
start_thread(listening_job)     # start waiting for messages right away
window.after(100, check_events) # start reading the event queue
window.mainloop()               # show the window (runs until it is closed)
