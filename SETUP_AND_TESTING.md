# Secure Voice Messenger — Setup & Testing Guide

CS401 Computer Security · Fall 2026 · MSA University

This guide explains **how to install the project, how to test everything on one
laptop (what you can do right now), and how to run the real 3-laptop demo** with
the Man-In-The-Middle (MITM) attacker.

All the code lives in the **`secure_voice`** folder. The three laptops are:

| Laptop | Role | Nickname |
|--------|------|----------|
| A | Sends an encrypted voice message | Alice |
| B | Receives and plays it | Bob |
| C | Sits in the middle and attacks | Eve (the hacker) |

The security is built from **three layers**: **AES-256** (hides the audio),
**HMAC-SHA256** (detects any change), and **RSA-2048** (safely delivers the AES
key).

**Two keys, two jobs** — this is the idea behind the attack demo:
- The **AES key** (secrecy) is new for every message and **is sent**, locked in RSA.
- The **HMAC key** (integrity) is a **shared secret** A and B agree on beforehand
  and **never send** over the network (`config.SHARED_HMAC_KEY`).

So an attacker who tricks A into treating him as the receiver can capture the AES
key and **hear** the voice, but without the shared HMAC key he **cannot change** a
message without the real receiver rejecting it.

---

## 1. What each file does

Inside `secure_voice/`:

| File | What it is |
|------|-----------|
| `config.py` | All settings (port, audio, key sizes). **The only file you edit on demo day.** |
| `crypto_aes.py` | Layer 1 — AES-256 encrypt / decrypt |
| `crypto_hmac.py` | Layer 2 — HMAC-SHA256 sign / verify |
| `crypto_rsa.py` | Layer 3 — RSA-2048 key exchange |
| `audio.py` | Record, play, save and load `.wav` sound |
| `network.py` | Sends/receives one encrypted message over TCP |
| `app.py` | **The main app with the window (GUI).** Run this on A and B. |
| `hacker_app.py` | **The attacker console (window).** Run this on C. |
| `mitm.py` | The attacker, command-line version (same attack, no window). |
| `mitm_core.py` | Shared attack logic (capture / decrypt / forward). |
| `demo_mitm_localhost.py` | Runs the whole attack on ONE laptop (for testing now) |
| `cli_sender.py` / `cli_receiver.py` | Simple text-only sender/receiver for quick tests |
| `tests/` | Automatic tests (unit + integration) |
| `received/` | Voice messages you receive are saved here as `.wav` |
| `captured/` | What the attacker captures is saved here |

---

## 2. Install (do this on every laptop)

You need **Python 3.11 or newer**. Tick **"Add Python to PATH"** during install.

Open a terminal **in the project folder** (the folder that contains
`secure_voice`) and run:

```
cd secure_voice
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

> If `.venv\Scripts\activate` is blocked in PowerShell, either use the plain
> Command Prompt (cmd), or run this once in PowerShell:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
> You can also skip activation entirely and just put `.venv\Scripts\python`
> in front of every command (e.g. `.venv\Scripts\python app.py`).

After this, every time you open a new terminal, run `cd secure_voice` then
`.venv\Scripts\activate` first.

---

## 3. Test on ONE laptop (what you can do right now)

You do **not** need a second laptop for any of these.

### 3.1 Test the encryption (automatic tests)

```
python -m pytest tests/ -v
```

You should see **20 passed** (11 unit + 9 integration). Take a screenshot — this
is the unit-test and integration-test evidence for the report. The last three
integration tests are the MITM itself (Eve decrypts the captured audio, B accepts
the untouched forward, and B rejects **every** active-attack technique).

### 3.2 Test the microphone and speakers

```
python audio.py
```

It records 5 seconds, then plays it back. If you hear yourself, sound works.

### 3.3 Send a message to yourself (the GUI)

`127.0.0.1` always means "this same computer", so one laptop can send to itself.

```
python app.py Alice
```

In the window:
1. Type `127.0.0.1` in the **Receiver IP** box.
2. Click **Record**, speak, then click **Stop**.
3. Click **Encrypt and Send**.

The message appears in the **Inbox** as a green ✓ row. Click its **▶ Play** button
to listen. Every step shows in the **Activity log**.

### 3.4 See the MITM attack on one laptop

This is the important one, since you cannot use a second laptop yet:

```
python demo_mitm_localhost.py
```

It plays all three roles for you and prints what happens:
- **Run 1 (passive):** Eve acts as the receiver, so she captures the AES key and
  **decrypts the audio** (the printout confirms it matches the original — secrecy
  is lost). She then forwards the message untouched, and Bob accepts it (`OK`).
- **Run 2 (active):** Eve changes the message before forwarding. Bob's **HMAC**
  check catches it and replies **REJECTED** — Eve could hear the message but could
  not change it without Bob noticing. This proves **integrity** is protected.

Look in the `captured/` folder afterwards: open a `_noise.wav` file in any media
player — it is just static (the raw encrypted bytes). That is your **passive
hacking / confidentiality** evidence; "Decrypt & hear" in the attacker window is
what breaks it once Eve has the captured key.

---

## 4. The real demo on 3 laptops

### 4.1 Put all 3 laptops on the same network

The easiest way in the lab: turn on a **phone hotspot** and connect all three
laptops to it.

Find each laptop's IP address. In a terminal run:

```
ipconfig
```

Look under your Wi-Fi adapter for **IPv4 Address** (something like
`192.168.x.x`). Write down all three:

- Laptop A (sender):   `________________`
- Laptop B (receiver): `________________`
- Laptop C (attacker): `________________`

The app also shows **"My IP"** at the top of its window, so you can read it there.

### 4.2 Copy the project to each laptop

Copy the whole `secure_voice` folder to laptops B and C, **but do not copy the
`.venv` folder** (it only works on the computer that made it). On each new laptop
redo the install from section 2.

### 4.3 Allow Python through the firewall

The first time you run the app or the MITM, Windows asks to allow Python.
**Tick BOTH "Private networks" and "Public networks"** and click Allow. Phone
hotspots are often treated as Public, so this matters.

If you clicked Cancel by mistake: open Start → search **"Allow an app through
Windows Firewall"** → find Python → tick both boxes.

### 4.4 Demo part 1 — normal secure call (no attacker)

1. On **Laptop B** (receiver): `python app.py Bob`
2. On **Laptop A** (sender): `python app.py Alice`
3. On A, type **B's IP** in the Receiver IP box.
4. On A: Record a ~1 minute voice message, Stop, then Encrypt and Send.
5. On B: the message appears in the Inbox, click **▶ Play**. ✅

Do it the **other direction too** (B sends to A) — the same app works both ways,
which covers the "two directions" requirement in the rubric.

### 4.5 Demo part 2 — passive attack (Eve listens)

The whole attack works because **Eve is given the IPs and acts as the receiver**:
you point Laptop A at **C's IP**, and C forwards on to the real B.

**Window version (recommended for the demo):** on **Laptop C** run
`python hacker_app.py`, type **B's IP** in the box, and click **Start listening**.

**Command-line version:** on **Laptop C** run the attacker pointing at B's IP:

```
python mitm.py <B_ip>
```

Now on **Laptop A, change the Receiver IP to C's IP** and send again.
The audio still reaches B correctly. On C you see the captured encrypted bytes,
and `captured/..._noise.wav` plays as pure static — and in the window you can click
**Decrypt & hear** to play the **real voice**, because C captured the AES key.
That contrast (static vs. the real message) is your passive-attack evidence: it
shows secrecy is lost when the key exchange does not check who the receiver is.

**(Optional, for the report):** on C also open **Wireshark**, start capturing on
the Wi-Fi adapter, and type this in the filter box:

```
tcp.port == 12347
```

You will see the packets travelling, but the payload is unreadable ciphertext.
Screenshot the hex view.

### 4.6 Demo part 3 — active attack (Eve tampers)

In the **window version**, switch the toggle to **Active**, pick a technique from
the dropdown, and click **Forward to B** on a captured message. There are four
techniques (all are caught):

- **Flip one byte** — crude, blind change to the ciphertext.
- **Replace the voice** — swap in a different message (a beep), re-encrypted.
- **Silence it** — replace the audio with silence.
- **Cut it short** — keep only the first half.

Or use the command line — stop the MITM (Ctrl+C) and start it again in **attack
mode** with a technique word (`flip` | `replace` | `silence` | `cut`):

```
python mitm.py <B_ip> replace
```

On **Laptop A** send once more (Receiver IP still = C's IP). This time:
- C changes the message before forwarding,
- B shows a red **SECURITY ALERT** popup and a red ✗ row: *HMAC verification FAILED*,
- the message is **rejected and not played**.

This is the active-hacking demo. It proves your HMAC layer works: **no matter how**
Eve changes the message, she cannot forge a valid tag without the shared HMAC key —
even a perfectly re-encrypted fake voice is rejected.

---

## 5. Demo-day checklist

- [ ] All 3 laptops on the same hotspot, Python installed, packages installed.
- [ ] Firewall allows Python (Private **and** Public) on all three.
- [ ] You know all three IP addresses.
- [ ] `python -m pytest tests/ -v` shows 20 passed (screenshot ready).
- [ ] Part 1: clean A→B and B→A voice message works.
- [ ] Part 2: passive MITM + Wireshark screenshot.
- [ ] Part 3: active MITM bit-flip → B rejects it.
- [ ] Screenshots saved: tests, GUI, Wireshark, tamper alert, captured noise file.

---

## 6. If something goes wrong

| Problem | Fix |
|---------|-----|
| "Port 12347 is already used" | Another copy of the app (or `cli_receiver.py`) is still running. Close it. |
| A can't connect to B | Wrong IP, or firewall blocking. Re-check B's "My IP" and allow Python in the firewall. |
| No sound / mic error | Close other apps using the mic. Test with `python audio.py`. |
| They are on different networks | Both must be on the **same** hotspot/Wi-Fi. |
| `pip install pyaudio` fails | Update pip: `python -m pip install --upgrade pip`, then install again. |

All settings (port number, audio quality) are in `secure_voice/config.py` if you
ever need to change them.
