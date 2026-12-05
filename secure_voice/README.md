# Secure Voice Messenger

> **NOTE - this is the Advanced (deliberately insecure) build.** The description
> below is from the original record-then-send project and is kept for background.
> For how THIS build actually works (live call, one breakable AES layer, no HMAC,
> tiny RSA, yafu, voice cloning) and how to run the demo, see the main
> [`../README.md`](../README.md).

A real-time **encrypted voice messaging** app for the CS401 course project.
You record a voice message on one laptop, it is protected by **three
cryptographic layers**, sent over the network, and decrypted & played on another
laptop. A third laptop acts as a **Man-In-The-Middle (MITM)** attacker to show
both passive and active attacks.

> **Full step-by-step setup and 3-laptop demo instructions are in
> [`../SETUP_AND_TESTING.md`](../SETUP_AND_TESTING.md).** This file is a short
> technical summary.

## The three layers


| Layer | Algorithm       | Purpose                                                 |
| ----- | --------------- | ------------------------------------------------------- |
| 1     | AES-256-CBC     | **Confidentiality** — hides the audio                  |
| 2     | HMAC-SHA256     | **Integrity** — detects any change to the data         |
| 3     | RSA-2048 (OAEP) | **Key exchange** — safely delivers the AES & HMAC keys |

## How one message is sent (A = sender, B = receiver)

```
A connects to B on port 12347
1. B -> A : B's RSA public key
2. A -> B : fresh AES key + HMAC key, encrypted with RSA   (Layer 3)
3. A -> B : IV + AES(audio) + HMAC tag                     (Layers 1 + 2)
4. B -> A : "OK" (HMAC passed) or "REJECTED" (tampered)
```

Every message uses **new random keys and a new IV**, so the same audio never
looks the same twice on the wire.

### Packet on the wire


| Field      | Size     | Meaning                                        |
| ---------- | -------- | ---------------------------------------------- |
| IV         | 16 bytes | AES initialization vector (random per message) |
| ciphertext | variable | AES-256-CBC encrypted audio                    |
| HMAC tag   | 32 bytes | HMAC-SHA256 over (IV + ciphertext)             |

(Each block is sent as `[4-byte length][data]` so the other side knows how much
to read.)

## Quick start (one laptop)

```
cd secure_voice
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

python -m pytest tests/ -v      # run all tests (expect 15 passed)
python app.py Alice             # open the app (send to 127.0.0.1 to test yourself)
python demo_mitm_localhost.py   # see the MITM attack on one laptop
```

## Build standalone .exe files (no Python needed on the demo laptops)

On a Windows machine that already has the project set up (the `.venv`), run from
the `secure_voice` folder:

```
.\build.ps1
```

This produces two folders under `dist\`:

| Output                                            | Run on          | Notes                                            |
| ------------------------------------------------- | --------------- | ------------------------------------------------ |
| `dist\SecureVoice\SecureVoice.exe`                | Laptop A and B  | the voice messenger (just double-click)          |
| `dist\SecureVoiceAttacker\SecureVoiceAttacker.exe`| Laptop C        | the MITM attacker; auto-requests Administrator   |

Copy the **whole** folder (not just the `.exe`) to each laptop — the `.exe` needs
the files next to it. Laptop C still needs **Npcap** installed.

**Antivirus note:** the attacker exe bundles packet-injection tools (scapy +
WinDivert) and asks for admin, so most antivirus (Bitdefender, Defender, …) will
lock or quarantine it — both while building *and* when you launch it on C. Add
the `secure_voice` (or `dist`) folder as an exception in your antivirus and
restore the exe from quarantine if needed. The A/B messenger exe is not affected.
If that fight isn't worth it on C, just run `python hacker_app.py` there instead
(C is the one laptop you set up by hand anyway).

## Files

```
config.py                 settings (port, audio, key sizes) - edit this on demo day
crypto_aes.py             Layer 1: AES-256
crypto_hmac.py            Layer 2: HMAC-SHA256
crypto_rsa.py             Layer 3: RSA-2048
audio.py                  record / play / save / load .wav
network.py                the message protocol over TCP
app.py                    main GUI app (run on Laptop A and B)
mitm.py                   MITM attacker (run on Laptop C)
demo_mitm_localhost.py    full MITM demo on a single laptop
cli_sender.py             text-only sender (for quick testing)
cli_receiver.py           text-only receiver (for quick testing)
tests/test_unit.py        9 unit tests (the crypto in isolation)
tests/test_integration.py 6 integration tests (full pipeline over real sockets)
```

## Running the MITM attacker (Laptop C)

**The honest version — A is never told about C.** A always sends to **B's real IP**.
C gets in the middle by itself with **ARP spoofing**, so nothing on A or B is
reconfigured. Run the attacker console (in an **Administrator** terminal, with
**Npcap** installed):

```
python hacker_app.py
```

Then in the window:

1. **Scan network** → the other laptops appear with their MAC addresses.
2. Pick the **sender (A)** and the **receiver (B)**.
3. **Pre-flight check** → confirms this Wi-Fi actually allows the attack.
4. Choose **Passive** (eavesdrop) or **Active** (take over as A) and **Start interception**.
5. Have A place a call → every captured block appears in the feed.
   - **Passive**: you see only AES noise; press **Break RSA & hear the call** to
     factor the tiny key (yafu) and play back A's real voice.
   - **Active**: C blocks A and streams the XTTS-cloned clip (`fake.wav`, box 3)
     to B as A — with no HMAC, B plays it believing it was A.

How it works: C poisons A's and B's ARP caches so A's traffic to B's IP is
diverted to C; a WinDivert redirect hands that traffic to a local proxy that
relays it on to the real B.  `A → (thinks it's B) → C → real B`.

> **Wi-Fi note:** ARP spoofing is a Layer-2 trick. Some phone hotspots block it
> (client isolation). The **Pre-flight check** tells you in advance, and the
> **Localhost lab** button runs the whole attack on one laptop as a guaranteed
> backup.

**Command-line version** (assumes A's traffic already reaches C, e.g. for a quick
localhost test — no ARP spoofing):

```
python mitm.py <receiver_B_ip>                     # passive: capture + relay (audio still works)
python mitm.py <receiver_B_ip> takeover [clip.wav] # active: block A, continue the call as A
```

## Tests

- **Unit tests** (`test_unit.py`): each crypto layer on its own — AES round-trip,
  wrong key fails, HMAC detects a bit-flip, RSA key exchange, etc.
- **Integration tests** (`test_integration.py`): the whole pipeline over real
  localhost sockets, including a full 60-second message and a rejected tampered
  message.

```
python -m pytest tests/ -v
```
