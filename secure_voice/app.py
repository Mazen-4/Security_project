# app.py
# The main program with a window (GUI) - ADVANCED version: a LIVE CALL.
# The SAME app runs on Laptop A and Laptop B, so either side can call the other.
#
# Run:  python app.py            (or:  python app.py Alice   to show a name in the title)
#
# How a call works here:
#   - Type the other laptop's IP and press "Call". Your microphone is streamed to
#     them live (small encrypted frames) until you press "Hang up".
#   - At the same time the app is always LISTENING: if someone calls YOU, it answers
#     automatically and plays their voice live.
#
# SECURITY: this build is deliberately weak (one AES layer, no HMAC, a tiny RSA key)
# so the attacker can win in the class demo. It is NOT a secure app.
#
# Threads: recording, sending, listening and playing all take time, so each runs in
# a background thread. Those threads cannot touch the window directly, so they put
# "events" in a queue and the window reads the queue every 100 ms.

import os
import sys
import time
import socket
import threading
import queue
from tkinter import messagebox
import customtkinter as ctk

import config
from audio import mic_frames, open_speaker, play_frame, close_speaker, play_audio
from network import start_call, send_frame, hang_up, listen_for_calls, open_packet


# ===================================================================
# Shared data
# ===================================================================
events = queue.Queue()              # background threads put events here; the window reads them
hangup_event = threading.Event()    # set this to stop the microphone (= hang up)
in_call = False                     # True while WE are calling someone (caller side)
call_start_time = 0                 # when our outgoing call started (for the timer)

# The receiver's live speaker stream (opened when a call comes in, closed at the end).
speaker = {"p": None, "stream": None}

# "Prove it's encrypted" demo (off by default). When ON, an incoming call is played
# as the raw AES static that actually crosses the wire, and every encrypted frame is
# kept so that afterwards you can decrypt the recording and hear A's real voice - proof
# that the channel carried ciphertext, not plain audio.
demo_mode = False
demo_packets = []           # raw encrypted frames of the current/last call
demo_key = None             # that call's AES key (to decrypt the recording on demand)


def get_my_ip():
    # Find this laptop's IP address. Trick: "connect" a UDP socket to an outside
    # address - no data is sent, but Windows picks the network card (and IP) to use.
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
    # Run a function in a background thread (daemon = closes with the window).
    threading.Thread(target=job, args=args, daemon=True).start()


def seconds_to_text(seconds):
    # 75 -> "1:15"
    seconds = int(seconds)
    return str(seconds // 60) + ":" + str(seconds % 60).zfill(2)


# ===================================================================
# Functions handed to the background threads (they only queue events)
# ===================================================================
def log_from_thread(text):
    events.put(("log", text))


# ----- receiver callbacks (run in the listening thread) -----
def on_call_start(caller_ip):
    # Someone is calling us: open the speaker and tell the window.
    if demo_mode:
        demo_packets.clear()            # start recording this call's encrypted frames
    speaker["p"], speaker["stream"] = open_speaker()
    events.put(("incoming_start", caller_ip))


def on_frame(audio_bytes):
    # One live frame arrived and was decrypted - play it right away.
    # In demo mode we play the raw static instead (see on_raw), so skip the clear audio.
    if demo_mode:
        return
    if speaker["stream"] is not None:
        play_frame(speaker["stream"], audio_bytes)


def on_raw(packet, aes_key):
    # The RAW encrypted frame, before decryption. Only used by the "prove it's
    # encrypted" demo: play the ciphertext as static and keep it (with the key) so the
    # recording can be decrypted on demand once the call ends.
    global demo_key
    if not demo_mode:
        return
    demo_key = aes_key
    demo_packets.append(packet)
    if speaker["stream"] is not None:
        play_frame(speaker["stream"], packet[config.AES_BLOCK_SIZE:])   # skip the IV


def on_call_end(caller_ip):
    if speaker["stream"] is not None:
        close_speaker(speaker["p"], speaker["stream"])
        speaker["p"], speaker["stream"] = None, None
    if demo_mode and demo_packets:
        events.put(("demo_ready", len(demo_packets)))
    events.put(("incoming_end", caller_ip))


# ===================================================================
# Background jobs (each runs in its own thread)
# ===================================================================
def listening_job():
    # Always wait for incoming calls.
    try:
        listen_for_calls(on_call_start, on_frame, on_call_end, log_from_thread, on_raw=on_raw)
    except OSError as error:
        # Usually means another program is already using the port.
        events.put(("listen_failed", str(error)))


def call_job(peer_ip):
    # Our outgoing call: handshake, then stream the mic until "Hang up" is pressed.
    hangup_event.clear()
    try:
        sock, aes_key = start_call(peer_ip, log_from_thread)
        events.put(("call_started",))
        for frame in mic_frames(hangup_event):     # yields until hangup_event is set
            send_frame(sock, aes_key, frame)
        hang_up(sock)
    except Exception as error:
        # e.g. wrong IP, no one listening, firewall blocking
        events.put(("call_failed", str(error)))
    events.put(("call_ended",))


# ===================================================================
# Button actions (run in the main window thread)
# ===================================================================
def on_call_click():
    peer_ip = peer_ip_entry.get().strip()
    if peer_ip == "":
        messagebox.showwarning("Missing IP", "Type the IP address of the other laptop.")
        return
    call_button.configure(state="disabled", text="Connecting...")
    start_thread(call_job, (peer_ip,))


def on_hangup_click():
    hangup_event.set()                             # stops mic_frames -> ends the call


def on_demo_toggle():
    # Flip the "prove it's encrypted" mode on/off.
    global demo_mode
    demo_mode = (demo_switch.get() == 1)
    add_to_log("Prove-it's-encrypted demo " + ("ON - the next call plays as static; "
               "decrypt it afterwards." if demo_mode else "OFF - calls play normally."))


def decrypt_demo_job():
    # Decrypt the recorded (encrypted) call and play A's real voice: proof that the
    # wire carried ciphertext, and that only the key turns it back into audio.
    log_from_thread("Decrypting the recorded call with the AES key ...")
    pcm = bytearray()
    for packet in demo_packets:
        try:
            pcm += open_packet(demo_key, packet)
        except Exception:
            pass                                   # skip any odd frame, keep the rest
    log_from_thread("Decrypted - this is A's real voice, rebuilt from the exact static that was on the wire.")
    play_audio(bytes(pcm))
    events.put(("demo_played",))


def on_decrypt_demo_click():
    if not demo_packets:
        return
    decrypt_demo_button.configure(state="disabled", text="Playing A's real voice...")
    start_thread(decrypt_demo_job)


# ===================================================================
# Window helpers
# ===================================================================
def add_to_log(text):
    log_box.configure(state="normal")
    log_box.insert("end", time.strftime("%H:%M:%S") + "   " + text + "\n")
    log_box.see("end")
    log_box.configure(state="disabled")


def set_outgoing(text, color):
    outgoing_label.configure(text=text, text_color=color)


def set_incoming(text, color):
    incoming_label.configure(text=text, text_color=color)


# ===================================================================
# Read events from the queue and update the window
# ===================================================================
def check_events():
    global in_call, call_start_time

    # Live timer while WE are in a call.
    if in_call:
        set_outgoing("●  In call   " + seconds_to_text(time.time() - call_start_time)
                     + "   - streaming your mic. Press Hang up to end.", RED)

    while not events.empty():
        event = events.get()
        kind = event[0]

        if kind == "log":
            add_to_log(event[1])

        elif kind == "listen_failed":
            add_to_log("Could not listen on port " + str(config.PORT) + ": " + event[1])
            status_pill.configure(text="  ●  Offline  ", text_color="#fecaca", fg_color=RED_DARK)
            messagebox.showerror("Cannot receive calls",
                                 "Port " + str(config.PORT) + " is already used by another program.\n"
                                 "Close the other copy of the app (or cli_receiver.py) and start again.")

        elif kind == "call_started":
            in_call = True
            call_start_time = time.time()
            call_button.configure(text="\U0001F4DE   In call")
            hangup_button.configure(state="normal")

        elif kind == "call_failed":
            set_outgoing("✗  " + event[1], RED)
            add_to_log("Call failed: " + event[1])

        elif kind == "call_ended":
            in_call = False
            call_button.configure(state="normal", text="\U0001F4DE   Call")
            hangup_button.configure(state="disabled")
            set_outgoing("Call ended.", TEXT_MUTED)

        elif kind == "incoming_start":
            if demo_mode:
                set_incoming("●  In call with " + event[1]
                             + "   - playing the ENCRYPTED static (decrypt it after)", AMBER)
                add_to_log("Incoming call from " + event[1]
                           + " - playing what is really on the wire: encrypted static, not voice.")
            else:
                set_incoming("●  In call with " + event[1] + "   - playing their voice live", GREEN)
                add_to_log("Incoming call from " + event[1])

        elif kind == "incoming_end":
            set_incoming("Waiting for calls...", TEXT_MUTED)
            add_to_log("Incoming call from " + event[1] + " ended")

        elif kind == "demo_ready":
            decrypt_demo_button.configure(state="normal")
            add_to_log("Recorded the call as encrypted static (" + str(event[1])
                       + " frames). Press Decrypt to hear A's real voice.")

        elif kind == "demo_played":
            decrypt_demo_button.configure(state="normal",
                                          text="Decrypt the recording & play A's real voice")

    window.after(100, check_events)


# ===================================================================
# Colors and fonts (one place to change the whole look)
# ===================================================================
# Three complete looks. The hidden button in the top-right corner cycles them,
# so the SAME app can look like three different projects. Theme 0 is the original.
THEMES = [
    {   # 0 - the original: dark navy, blue accent, rounded cards, log on the right
        "appearance": "dark", "font": "Segoe UI", "mono": "Consolas",
        "radius": 14, "border_w": 1, "log_left": False,
        "PAGE_BG": "#0b1120", "HEADER_BG": "#111827", "CARD_BG": "#161f32",
        "ROW_BG": "#1e293b", "BORDER": "#27344d", "TEXT": "#e5e7eb",
        "TEXT_MUTED": "#8b97ad", "BLUE": "#3b82f6", "BLUE_HOVER": "#2563eb",
        "GREEN": "#22c55e", "GREEN_HOVER": "#16a34a", "RED": "#ef4444",
        "RED_HOVER": "#dc2626", "RED_DARK": "#4c1d1d", "AMBER": "#f59e0b",
        "LOG_BG": "#070b14", "LOG_FG": "#a7f3d0",
    },
    {   # 1 - bright "office" look: light bg, serif font, softly-squared cards, log LEFT
        "appearance": "light", "font": "Georgia", "mono": "Courier New",
        "radius": 6, "border_w": 1, "log_left": True,
        "PAGE_BG": "#eef1f6", "HEADER_BG": "#ffffff", "CARD_BG": "#ffffff",
        "ROW_BG": "#eef2f7", "BORDER": "#d7dee8", "TEXT": "#1f2937",
        "TEXT_MUTED": "#6b7280", "BLUE": "#4f46e5", "BLUE_HOVER": "#4338ca",
        "GREEN": "#0d9488", "GREEN_HOVER": "#0f766e", "RED": "#e11d48",
        "RED_HOVER": "#be123c", "RED_DARK": "#fee2e2", "AMBER": "#d97706",
        "LOG_BG": "#0f172a", "LOG_FG": "#e2e8f0",
    },
    {   # 2 - "retro terminal": amber on black, monospace, hard square boxes, log LEFT
        "appearance": "dark", "font": "Consolas", "mono": "Consolas",
        "radius": 0, "border_w": 2, "log_left": True,
        "PAGE_BG": "#0a0a07", "HEADER_BG": "#161308", "CARD_BG": "#14110a",
        "ROW_BG": "#211b0e", "BORDER": "#3a2f12", "TEXT": "#f5deb3",
        "TEXT_MUTED": "#b89b5e", "BLUE": "#d9a441", "BLUE_HOVER": "#c08f2f",
        "GREEN": "#8bc34a", "GREEN_HOVER": "#7cb342", "RED": "#ff6b4a",
        "RED_HOVER": "#e55335", "RED_DARK": "#3a1410", "AMBER": "#ffb347",
        "LOG_BG": "#000000", "LOG_FG": "#ffb347",
    },
]

# Remember the chosen look in a tiny file next to the script.
THEME_FILE = os.path.join(config.BASE_DIR, ".theme_app")


def load_theme_index():
    # The relaunch hands the chosen index to the new process in SV_THEME_APP; the
    # file is only a fallback so a cold start remembers the last look.
    env = os.environ.get("SV_THEME_APP")
    if env is not None:
        try:
            return int(env) % len(THEMES)
        except ValueError:
            pass
    try:
        return int(open(THEME_FILE).read().strip()) % len(THEMES)
    except Exception:
        return 0


def next_theme():
    # Pick the next look, then relaunch so every widget is rebuilt in it.
    nxt = (load_theme_index() + 1) % len(THEMES)
    try:
        with open(THEME_FILE, "w") as f:
            f.write(str(nxt))
    except Exception:
        pass
    # Popen (not os.execv) so a path with spaces is quoted correctly on Windows.
    # In a frozen .exe sys.argv[0] IS the exe, so drop it; from source it's the script.
    import subprocess
    args = sys.argv[1:] if getattr(sys, "frozen", False) else sys.argv
    subprocess.Popen([sys.executable] + args,
                     env=dict(os.environ, SV_THEME_APP=str(nxt)))
    os._exit(0)


T = THEMES[load_theme_index()]
PAGE_BG    = T["PAGE_BG"]
HEADER_BG  = T["HEADER_BG"]
CARD_BG    = T["CARD_BG"]
ROW_BG     = T["ROW_BG"]
BORDER     = T["BORDER"]
TEXT       = T["TEXT"]
TEXT_MUTED = T["TEXT_MUTED"]
BLUE       = T["BLUE"]
BLUE_HOVER = T["BLUE_HOVER"]
GREEN      = T["GREEN"]
GREEN_HOVER = T["GREEN_HOVER"]
RED        = T["RED"]
RED_HOVER  = T["RED_HOVER"]
RED_DARK   = T["RED_DARK"]
AMBER      = T["AMBER"]
LOG_BG     = T["LOG_BG"]
LOG_FG     = T["LOG_FG"]
RADIUS     = T["radius"]       # card/button roundness: 14 round, 6 soft, 0 square
BORDER_W   = T["border_w"]     # card border thickness
LOG_LEFT   = T["log_left"]     # True = put the activity log in the LEFT column

ctk.set_appearance_mode(T["appearance"])


# ===================================================================
# Build the window
# ===================================================================
my_name = sys.argv[1] if len(sys.argv) >= 2 else ""
title = "Live Voice Call (insecure demo)" + (" - " + my_name if my_name else "")

window = ctk.CTk()
window.title(title)
window.geometry("1080x660")
window.minsize(960, 600)
window.configure(fg_color=PAGE_BG)

FONT_TITLE      = ctk.CTkFont(T["font"], 20, "bold")
FONT_CARD_TITLE = ctk.CTkFont(T["font"], 15, "bold")
FONT_TEXT       = ctk.CTkFont(T["font"], 13)
FONT_BOLD       = ctk.CTkFont(T["font"], 13, "bold")
FONT_SMALL      = ctk.CTkFont(T["font"], 11)
FONT_SMALL_BOLD = ctk.CTkFont(T["font"], 11, "bold")
FONT_MONO       = ctk.CTkFont(T["mono"], 12)


def make_card(parent, title_text, hint_text):
    card = ctk.CTkFrame(parent, fg_color=CARD_BG, corner_radius=RADIUS, border_width=BORDER_W, border_color=BORDER)
    ctk.CTkLabel(card, text=title_text, text_color=TEXT, font=FONT_CARD_TITLE,
                 anchor="w").pack(fill="x", padx=20, pady=(14, 0))
    ctk.CTkLabel(card, text=hint_text, text_color=TEXT_MUTED, font=FONT_SMALL,
                 anchor="w").pack(fill="x", padx=20, pady=(0, 10))
    return card


def make_pill(parent, text, text_color, bg_color):
    return ctk.CTkLabel(parent, text="  " + text + "  ", height=26, corner_radius=RADIUS,
                        fg_color=bg_color, text_color=text_color, font=FONT_SMALL_BOLD)


# ---- Header bar ----
header = ctk.CTkFrame(window, fg_color=HEADER_BG, corner_radius=0, height=86)
header.pack(fill="x")

logo = ctk.CTkLabel(header, text="\U0001F4DE", width=50, height=50, corner_radius=RADIUS,
                    fg_color=BLUE, text_color="white", font=ctk.CTkFont("Segoe UI Emoji", 22))
logo.pack(side="left", padx=(24, 14), pady=18)

title_box = ctk.CTkFrame(header, fg_color="transparent")
title_box.pack(side="left")
ctk.CTkLabel(title_box, text="Live Voice Call" + ("   ·   " + my_name if my_name else ""),
             text_color=TEXT, font=FONT_TITLE, anchor="w").pack(fill="x")
# The pills now show the WEAK crypto this build uses (one layer, no HMAC, tiny RSA).
layers_row = ctk.CTkFrame(title_box, fg_color="transparent")
layers_row.pack(fill="x", pady=(4, 0))
make_pill(layers_row, "AES-128", "#bfdbfe", "#1e3a5f").pack(side="left", padx=(0, 6))
make_pill(layers_row, "NO HMAC", "#fecaca", RED_DARK).pack(side="left", padx=6)
make_pill(layers_row, "RSA-256 (weak!)", "#fde68a", "#4a3410").pack(side="left", padx=6)

# Right side: this laptop's address + a "listening" status badge
status_pill = make_pill(header, "●  Listening", "#bbf7d0", "#14402a")
status_pill.pack(side="right", padx=(6, 24))
make_pill(header, "My IP  " + get_my_ip() + " : " + str(config.PORT), TEXT, ROW_BG).pack(side="right", padx=6)

# Hidden button: a tiny gear in the very top-right corner, same colour as the header
# so it blends in (it only shows faintly on hover). Click it to cycle the look.
theme_button = ctk.CTkButton(header, text="⚙", width=22, height=22, corner_radius=4,
                             fg_color=HEADER_BG, hover_color=BORDER, text_color=HEADER_BG,
                             font=ctk.CTkFont(T["font"], 14), command=next_theme)
theme_button.place(relx=1.0, y=4, x=-6, anchor="ne")
# Invisible until the mouse is over it, then the gear shows.
theme_button.bind("<Enter>", lambda e: theme_button.configure(text_color=TEXT))
theme_button.bind("<Leave>", lambda e: theme_button.configure(text_color=HEADER_BG))

# ---- Body: two columns ----
body = ctk.CTkFrame(window, fg_color="transparent")
body.pack(fill="both", expand=True, padx=20, pady=20)
# The log sits on the right by default; some themes move it to the LEFT column,
# which re-lays-out the whole screen.
content_col = 1 if LOG_LEFT else 0
log_col     = 0 if LOG_LEFT else 1
body.grid_columnconfigure(content_col, weight=3)
body.grid_columnconfigure(log_col, weight=2)
body.grid_rowconfigure(0, weight=1)

left_column = ctk.CTkFrame(body, fg_color="transparent")
left_column.grid(row=0, column=content_col, sticky="nsew",
                 padx=((10, 0) if content_col == 1 else (0, 10)))

# ---- Card 1: make a call ----
call_card = make_card(left_column, "Call the other laptop", "Type their IP and press Call - your mic streams live until you hang up")
call_card.pack(fill="x")

ctk.CTkLabel(call_card, text="Their IP address", text_color=TEXT_MUTED, font=FONT_SMALL_BOLD,
             anchor="w").pack(fill="x", padx=20)
peer_ip_entry = ctk.CTkEntry(call_card, placeholder_text="e.g. 192.168.1.20", height=38, corner_radius=RADIUS,
                             fg_color=ROW_BG, border_color=BORDER, text_color=TEXT, font=FONT_TEXT)
peer_ip_entry.pack(fill="x", padx=20, pady=(4, 12))

outgoing_box = ctk.CTkFrame(call_card, fg_color=ROW_BG, corner_radius=RADIUS)
outgoing_box.pack(fill="x", padx=20)
outgoing_label = ctk.CTkLabel(outgoing_box, text="Not in a call", text_color=TEXT_MUTED,
                              font=FONT_TEXT, anchor="w")
outgoing_label.pack(fill="x", padx=14, pady=8)

buttons_row = ctk.CTkFrame(call_card, fg_color="transparent")
buttons_row.pack(fill="x", padx=20, pady=12)
buttons_row.grid_columnconfigure(0, weight=3)
buttons_row.grid_columnconfigure(1, weight=1)
call_button = ctk.CTkButton(buttons_row, text="\U0001F4DE   Call", command=on_call_click,
                            height=46, corner_radius=RADIUS, fg_color=GREEN, hover_color=GREEN_HOVER,
                            text_color="white", font=ctk.CTkFont(T["font"], 15, "bold"))
call_button.grid(row=0, column=0, sticky="ew", padx=(0, 6))
hangup_button = ctk.CTkButton(buttons_row, text="Hang up", command=on_hangup_click,
                              height=46, corner_radius=RADIUS, fg_color=RED, hover_color=RED_HOVER,
                              text_color="white", font=ctk.CTkFont(T["font"], 15, "bold"),
                              text_color_disabled="#64748b")
hangup_button.configure(state="disabled")
hangup_button.grid(row=0, column=1, sticky="ew", padx=(6, 0))

# ---- Card 2: incoming call ----
incoming_card = make_card(left_column, "Incoming call", "Calls to you are answered automatically and played live")
incoming_card.pack(fill="both", expand=True, pady=(16, 0))
incoming_label = ctk.CTkLabel(incoming_card, text="Waiting for calls...", text_color=TEXT_MUTED,
                              font=FONT_TEXT, anchor="w")
incoming_label.pack(fill="x", padx=20, pady=(0, 10))

# "Prove it's encrypted" demo: play the raw AES static that crosses the wire, then
# decrypt the recording on demand to show the SAME call as A's real voice.
demo_switch = ctk.CTkSwitch(incoming_card, text="Prove it's encrypted  (play static, then decrypt)",
                            command=on_demo_toggle, font=FONT_SMALL_BOLD,
                            progress_color=AMBER, text_color=TEXT)
demo_switch.pack(anchor="w", padx=20, pady=(0, 8))
decrypt_demo_button = ctk.CTkButton(incoming_card, text="Decrypt the recording & play A's real voice",
                                    command=on_decrypt_demo_click, height=40, corner_radius=RADIUS,
                                    fg_color=GREEN, hover_color=GREEN_HOVER, text_color="white",
                                    font=FONT_BOLD, state="disabled", text_color_disabled="#64748b")
decrypt_demo_button.pack(fill="x", padx=20, pady=(0, 14))

# A small "this build is insecure" reminder.
make_pill(incoming_card, "DEMO BUILD - deliberately breakable, not secure", "#fde68a", "#4a3410").pack(
    anchor="w", padx=20, pady=(0, 16))

# ---- Card 3 (right column): activity log ----
log_card = make_card(body, "Activity log", "Each step of the call and the encryption")
log_card.grid(row=0, column=log_col, sticky="nsew",
              padx=((10, 0) if log_col == 1 else (0, 10)))
log_box = ctk.CTkTextbox(log_card, font=FONT_MONO, fg_color=LOG_BG, text_color=LOG_FG,
                         corner_radius=RADIUS, border_width=BORDER_W, border_color=BORDER, wrap="word")
log_box.pack(fill="both", expand=True, padx=20, pady=(0, 20))
log_box.configure(state="disabled")

# ---- Start ----
start_thread(listening_job)      # wait for incoming calls right away
window.after(100, check_events)  # start reading the event queue
window.mainloop()
