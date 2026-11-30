# hacker_app.py
# LAPTOP C - the attacker's console (a window, not a command line).
#
# This is "Eve". The attack here is deliberately SIMPLE and easy to explain:
#
#   1. Eve is GIVEN the IP addresses. On laptop A, the user types THIS laptop's
#      IP as the destination - so A thinks Eve is the receiver B.
#   2. Eve "Starts listening" and plays the role of the receiver: she does the
#      RSA handshake with A, so A locks the AES key with EVE'S public key and
#      Eve can open it.
#   3. For every captured voice message Eve can:
#         - Play it encrypted         -> just static (what a wire-tap would hear).
#         - Decrypt & hear it         -> the REAL voice (she has the AES key!).
#                                        This shows secrecy is lost when the key
#                                        exchange does not check who B really is.
#   4. Eve then FORWARDS the message to the real receiver B and picks:
#         - PASSIVE -> forward untouched            -> B accepts  ("OK").
#         - ACTIVE  -> change it first, then forward -> B rejects ("REJECTED"),
#                      because Eve cannot forge the HMAC (she has no shared key).
#
# There is NO ARP spoofing / WinDivert here any more - Eve is simply given the
# addresses and acts as the receiver, which keeps the demo short and clear.
#
# Run:   python hacker_app.py
#
# Same threading idea as app.py: slow jobs run in background threads and drop
# "events" into a queue; the window reads that queue every 100 ms.

import socket
import threading
import queue
import time

import customtkinter as ctk

import config
import mitm_core
from audio import play_audio, load_wav


# ===================================================================
# Shared state
# ===================================================================
events = queue.Queue()

receiver = None              # mitm_core.AttackerReceiver (None = not listening)
attack_active = False        # False = passive (forward untouched), True = active (tamper)
attack_technique = "Flip one byte"   # which active attack to use (see mitm_core.ACTIVE_ATTACKS)

captures = {}                # capture_id -> dict(sender_ip, aes_key, packet, noise_path)
next_id = [1]                # a tiny counter in a list so inner functions can change it

MY_IP = "unknown"
try:
    # A quick, reliable way to learn our own LAN IP: open a dummy UDP socket.
    _s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _s.connect(("8.8.8.8", 80))
    MY_IP = _s.getsockname()[0]
    _s.close()
except Exception:
    pass


def start_thread(job, args=()):
    threading.Thread(target=job, args=args, daemon=True).start()


# ===================================================================
# Callbacks handed to mitm_core - they ONLY put events in the queue
# ===================================================================
def on_log(text):
    events.put(("log", text))


def on_capture(sender_ip, aes_key, packet):
    # Runs in the receiver's thread. Save the capture to disk and remember it,
    # then tell the window to draw a new card for it.
    noise_path = mitm_core.save_capture(packet, on_log)
    capture_id = next_id[0]
    next_id[0] = next_id[0] + 1
    captures[capture_id] = {
        "sender_ip": sender_ip,
        "aes_key": aes_key,
        "packet": packet,
        "noise_path": noise_path,
    }
    events.put(("capture", capture_id))


# ===================================================================
# Background jobs
# ===================================================================
def listen_job():
    global receiver
    receiver = mitm_core.AttackerReceiver(listen_port=config.PORT,
                                          on_capture=on_capture, on_log=on_log)
    events.put(("listening", None))
    try:
        receiver.serve_forever()
    except Exception as error:
        on_log("Listener stopped: " + str(error))
    events.put(("stopped", None))


def forward_job(capture_id, tamper_it, technique, b_ip):
    info = captures.get(capture_id)
    if not info:
        return
    if not b_ip:
        on_log("Type the real receiver B's IP before forwarding.")
        return

    packet = info["packet"]
    if tamper_it:
        packet = mitm_core.apply_attack(technique, info["aes_key"], packet)
        on_log("ACTIVE [" + technique + "]: changed the message before forwarding.")
    else:
        on_log("PASSIVE: forwarding the message untouched.")

    try:
        reply = mitm_core.forward_to_receiver(b_ip, config.PORT,
                                              info["aes_key"], packet, on_log)
        events.put(("result", capture_id, tamper_it, reply))
    except Exception as error:
        on_log("Could not reach the real receiver B: " + str(error))


def play_encrypted_job(capture_id):
    info = captures.get(capture_id)
    if not info or not info["noise_path"]:
        on_log("No saved static to play for this message.")
        return
    try:
        on_log("Playing the ENCRYPTED message - you should hear only static.")
        play_audio(load_wav(info["noise_path"]))
    except Exception as error:
        on_log("Could not play the static: " + str(error))


def decrypt_and_hear_job(capture_id):
    info = captures.get(capture_id)
    if not info:
        return
    try:
        on_log("Decrypting with the captured AES key, then playing the REAL voice ...")
        audio = mitm_core.decrypt_audio(info["aes_key"], info["packet"])
        play_audio(audio)
        on_log("That was the real message - secrecy was lost (unauthenticated key exchange).")
    except Exception as error:
        on_log("Could not decrypt/play: " + str(error))


# ===================================================================
# Button actions (main thread)
# ===================================================================
def on_start_click():
    if receiver is not None:
        on_log("Already listening.")
        return
    start_button.configure(state="disabled", text="Starting ...")
    start_thread(listen_job)


def on_stop_click():
    global receiver
    if receiver is not None:
        receiver.stop()
        receiver = None


def on_mode_change(value):
    global attack_active
    attack_active = (value == "Active  (tamper)")
    tag = "ACTIVE - will change the message so B REJECTS it" if attack_active \
        else "PASSIVE - forward untouched so B ACCEPTS it"
    mode_hint.configure(text=tag, text_color=RED if attack_active else AMBER)
    # The attack-technique menu only matters in Active mode.
    technique_menu.configure(state="normal" if attack_active else "disabled")


def on_technique_change(value):
    global attack_technique
    attack_technique = value


# ===================================================================
# Window updates
# ===================================================================
def add_log(text):
    log_box.configure(state="normal")
    log_box.insert("end", time.strftime("%H:%M:%S") + "   " + text + "\n")
    log_box.see("end")
    log_box.configure(state="disabled")


def add_capture_card(capture_id):
    info = captures[capture_id]
    packet = info["packet"]
    empty_feed_label.pack_forget()

    card = ctk.CTkFrame(feed_list, fg_color=ROW_BG, corner_radius=10)
    card.pack(fill="x", pady=5, padx=2)

    top = ctk.CTkFrame(card, fg_color="transparent")
    top.pack(fill="x", padx=12, pady=(10, 2))
    ctk.CTkLabel(top, text="  VOICE  -  AES-256 CIPHERTEXT  ", height=22, corner_radius=11,
                 fg_color=RED, text_color="white", font=FONT_SMALL_BOLD).pack(side="left")
    ctk.CTkLabel(top, text="from " + info["sender_ip"] + "   ·   " + str(len(packet)) + " bytes",
                 text_color=TEXT_MUTED, font=FONT_SMALL).pack(side="left", padx=10)

    # First 32 bytes as hex, so you can see it really is scrambled.
    hexview = packet[:32].hex(" ")
    ctk.CTkLabel(card, text=hexview + "  ...", text_color="#a7f3d0", font=FONT_MONO,
                 justify="left", anchor="w", wraplength=440).pack(fill="x", padx=12, pady=(2, 8))

    # Row of actions for this one message.
    actions = ctk.CTkFrame(card, fg_color="transparent")
    actions.pack(fill="x", padx=12, pady=(0, 10))

    ctk.CTkButton(actions, text="Play encrypted (static)", height=30, corner_radius=6,
                  fg_color="#3a2d3f", hover_color="#4a3a50", font=FONT_SMALL_BOLD,
                  command=lambda: start_thread(play_encrypted_job, (capture_id,))
                  ).pack(side="left", padx=(0, 6))
    ctk.CTkButton(actions, text="Decrypt & hear", height=30, corner_radius=6,
                  fg_color=PURPLE, hover_color="#7c3aed", font=FONT_SMALL_BOLD,
                  command=lambda: start_thread(decrypt_and_hear_job, (capture_id,))
                  ).pack(side="left", padx=6)
    ctk.CTkButton(actions, text="Forward to B  ▸", height=30, corner_radius=6,
                  fg_color=RED, hover_color=RED_HOVER, font=FONT_SMALL_BOLD,
                  command=lambda: start_thread(
                      forward_job,
                      (capture_id, attack_active, attack_technique, b_entry.get().strip()))
                  ).pack(side="right")


def add_result_row(was_attack, reply_text):
    if was_attack and reply_text == "REJECTED":
        text = "INTEGRITY HELD:  B caught the change and REJECTED the forged audio."
        color = GREEN
    elif (not was_attack) and reply_text == "OK":
        text = "DELIVERED:  B accepted the untouched audio (passive relay - B never knew)."
        color = AMBER
    elif was_attack and reply_text == "OK":
        text = "!! B accepted a CHANGED message - HMAC did NOT catch it (unexpected)."
        color = RED
    else:
        text = "B replied: " + reply_text
        color = TEXT_MUTED

    card = ctk.CTkFrame(feed_list, fg_color="#15121a", corner_radius=10,
                        border_width=1, border_color=color)
    card.pack(fill="x", pady=(2, 10), padx=2)
    ctk.CTkLabel(card, text=text, text_color=color, font=FONT_BOLD,
                 justify="left", anchor="w", wraplength=460).pack(fill="x", padx=14, pady=10)


def set_status(text, color, bg):
    status_pill.configure(text="  " + text + "  ", text_color=color, fg_color=bg)


def check_events():
    while not events.empty():
        event = events.get()
        kind = event[0]

        if kind == "log":
            add_log(event[1])
        elif kind == "listening":
            start_button.configure(text="Listening")
            stop_button.configure(state="normal")
            set_status("● ACTING AS RECEIVER", "#fecaca", "#4c1d1d")
        elif kind == "stopped":
            start_button.configure(state="normal", text="Start listening  (act as receiver)")
            stop_button.configure(state="disabled")
            set_status("● Idle", TEXT_MUTED, ROW_BG)
        elif kind == "capture":
            add_capture_card(event[1])
        elif kind == "result":
            add_result_row(event[2], event[3])

    window.after(100, check_events)


# ===================================================================
# Colors and fonts (attacker theme - dark, red accent)
# ===================================================================
PAGE_BG    = "#0b0b10"
HEADER_BG  = "#15121a"
CARD_BG    = "#1a1620"
ROW_BG     = "#241c2b"
BORDER     = "#3a2d3f"
TEXT       = "#ececf0"
TEXT_MUTED = "#9a8fa6"
BLUE       = "#3b82f6"
PURPLE     = "#a855f7"
AMBER      = "#f59e0b"
GREEN      = "#22c55e"
RED        = "#ef4444"
RED_HOVER  = "#dc2626"

ctk.set_appearance_mode("dark")

window = ctk.CTk()
window.title("MITM Console - Node C (Eve)")
window.geometry("1120x740")
window.minsize(1000, 660)
window.configure(fg_color=PAGE_BG)

FONT_TITLE      = ctk.CTkFont("Segoe UI", 20, "bold")
FONT_CARD_TITLE = ctk.CTkFont("Segoe UI", 15, "bold")
FONT_TEXT       = ctk.CTkFont("Segoe UI", 13)
FONT_BOLD       = ctk.CTkFont("Segoe UI", 13, "bold")
FONT_SMALL      = ctk.CTkFont("Segoe UI", 11)
FONT_SMALL_BOLD = ctk.CTkFont("Segoe UI", 11, "bold")
FONT_MONO       = ctk.CTkFont("Consolas", 11)


def make_card(parent, title_text, hint_text):
    card = ctk.CTkFrame(parent, fg_color=CARD_BG, corner_radius=14, border_width=1, border_color=BORDER)
    ctk.CTkLabel(card, text=title_text, text_color=TEXT, font=FONT_CARD_TITLE,
                 anchor="w").pack(fill="x", padx=18, pady=(14, 0))
    ctk.CTkLabel(card, text=hint_text, text_color=TEXT_MUTED, font=FONT_SMALL,
                 anchor="w").pack(fill="x", padx=18, pady=(0, 10))
    return card


def make_pill(parent, text, text_color, bg_color):
    return ctk.CTkLabel(parent, text="  " + text + "  ", height=26, corner_radius=13,
                        fg_color=bg_color, text_color=text_color, font=FONT_SMALL_BOLD)


# ---- Header ----
header = ctk.CTkFrame(window, fg_color=HEADER_BG, corner_radius=0, height=86)
header.pack(fill="x")
ctk.CTkLabel(header, text="☠", width=50, height=50, corner_radius=12,
             fg_color=RED, text_color="white", font=ctk.CTkFont("Segoe UI Emoji", 22)
             ).pack(side="left", padx=(24, 14), pady=18)
title_box = ctk.CTkFrame(header, fg_color="transparent")
title_box.pack(side="left")
ctk.CTkLabel(title_box, text="Man-in-the-Middle Console  ·  Node C (Eve)",
             text_color="white", font=FONT_TITLE, anchor="w").pack(fill="x")
ctk.CTkLabel(title_box, text="act as the receiver  ·  capture  ·  decrypt & hear  ·  forward",
             text_color=TEXT_MUTED, font=FONT_SMALL, anchor="w").pack(fill="x", pady=(2, 0))

status_pill = make_pill(header, "● Idle", TEXT_MUTED, ROW_BG)
status_pill.pack(side="right", padx=(6, 24))
make_pill(header, "My IP  " + MY_IP, TEXT, ROW_BG).pack(side="right", padx=6)

# ---- Body ----
body = ctk.CTkFrame(window, fg_color="transparent")
body.pack(fill="both", expand=True, padx=20, pady=20)
body.grid_columnconfigure(0, weight=2)
body.grid_columnconfigure(1, weight=3)
body.grid_rowconfigure(0, weight=1)

left_column = ctk.CTkFrame(body, fg_color="transparent")
left_column.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

# Card: setup / addresses
setup_card = make_card(left_column, "1 · Get in position",
                       "On laptop A, set the destination to THIS laptop's IP (" + MY_IP + ").")
setup_card.pack(fill="x")

ctk.CTkLabel(setup_card, text="Real receiver B's IP  (where you forward to)",
             text_color=TEXT_MUTED, font=FONT_SMALL_BOLD, anchor="w").pack(fill="x", padx=18)
b_entry = ctk.CTkEntry(setup_card, placeholder_text="e.g. 192.168.1.23", height=34,
                       fg_color=ROW_BG, border_color=BORDER, text_color=TEXT, font=FONT_TEXT)
b_entry.pack(fill="x", padx=18, pady=(2, 12))

start_button = ctk.CTkButton(setup_card, text="Start listening  (act as receiver)",
                             command=on_start_click, height=42, corner_radius=10,
                             fg_color=RED, hover_color=RED_HOVER,
                             font=ctk.CTkFont("Segoe UI", 15, "bold"))
start_button.pack(fill="x", padx=18, pady=(0, 6))
stop_button = ctk.CTkButton(setup_card, text="Stop", command=on_stop_click, height=34,
                            corner_radius=8, fg_color="#475569", hover_color="#334155",
                            font=FONT_BOLD, state="disabled")
stop_button.pack(fill="x", padx=18, pady=(0, 16))

# Card: attack mode (controls what "Forward to B" does)
mode_card = make_card(left_column, "2 · Choose the attack",
                      "This sets what the per-message 'Forward to B' button does.")
mode_card.pack(fill="x", pady=(16, 0))

mode_switch = ctk.CTkSegmentedButton(mode_card, values=["Passive  (listen)", "Active  (tamper)"],
                                     command=on_mode_change, font=FONT_BOLD,
                                     selected_color=RED, selected_hover_color=RED_HOVER,
                                     fg_color=ROW_BG, unselected_color=ROW_BG)
mode_switch.set("Passive  (listen)")
mode_switch.pack(fill="x", padx=18, pady=(0, 4))
mode_hint = ctk.CTkLabel(mode_card, text="PASSIVE - forward untouched so B ACCEPTS it",
                         text_color=AMBER, font=FONT_SMALL, anchor="w")
mode_hint.pack(fill="x", padx=18, pady=(0, 8))

# When Active, pick HOW to change the message. They all end in B rejecting it.
ctk.CTkLabel(mode_card, text="Active attack technique", text_color=TEXT_MUTED,
             font=FONT_SMALL_BOLD, anchor="w").pack(fill="x", padx=18)
technique_menu = ctk.CTkOptionMenu(mode_card, values=list(mitm_core.ACTIVE_ATTACKS.keys()),
                                   command=on_technique_change, font=FONT_BOLD,
                                   fg_color=ROW_BG, button_color=BORDER, button_hover_color=PURPLE,
                                   state="disabled")
technique_menu.set("Flip one byte")
technique_menu.pack(fill="x", padx=18, pady=(2, 16))

# ---- Right column: capture feed + log ----
right_column = ctk.CTkFrame(body, fg_color="transparent")
right_column.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
right_column.grid_rowconfigure(0, weight=3)
right_column.grid_rowconfigure(1, weight=2)
right_column.grid_columnconfigure(0, weight=1)

feed_card = make_card(right_column, "Captured messages",
                      "Play it as static, decrypt & hear it, then forward it to B")
feed_card.grid(row=0, column=0, sticky="nsew")
feed_list = ctk.CTkScrollableFrame(feed_card, fg_color="transparent")
feed_list.pack(fill="both", expand=True, padx=12, pady=(0, 12))
empty_feed_label = ctk.CTkLabel(feed_list,
                                text="Nothing captured yet - start listening, then have A send a message",
                                text_color=TEXT_MUTED, font=FONT_TEXT)
empty_feed_label.pack(pady=30)

log_card = make_card(right_column, "Activity log", "Every step of the attack")
log_card.grid(row=1, column=0, sticky="nsew", pady=(16, 0))
log_box = ctk.CTkTextbox(log_card, font=FONT_MONO, fg_color="#070509", text_color="#f9a8a8",
                         corner_radius=8, border_width=1, border_color=BORDER, wrap="word")
log_box.pack(fill="both", expand=True, padx=18, pady=(0, 18))
log_box.configure(state="disabled")

add_log("Ready. Tell laptop A to send to this laptop's IP (" + MY_IP + "), then Start listening.")

window.after(100, check_events)
window.mainloop()
