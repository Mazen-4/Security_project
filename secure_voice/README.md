# Secure Voice Messenger

A real-time **encrypted voice messaging** app for the CS401 course project.
You record a voice message on one laptop, it is protected by **three
cryptographic layers**, sent over the network, and decrypted & played on another
laptop. A third laptop acts as a **Man-In-The-Middle (MITM)** attacker to show
both passive and active attacks.

> **Full step-by-step setup and 3-laptop demo instructions are in
> [`../SETUP_AND_TESTING.md`](../SETUP_AND_TESTING.md).** This file is a short
> technical summary.

## The three layers


| Layer | Algorithm       | Purpose                                            |
| ----- | --------------- | -------------------------------------------------- |
| 1     | AES-256-CBC     | **Confidentiality** — hides the audio             |
| 2     | HMAC-SHA256     | **Integrity** — detects any change to the data    |
| 3     | RSA-2048 (OAEP) | **Key exchange** — safely delivers the AES key    |

### Two keys, two jobs (this is the key idea for the MITM demo)

- The **AES key** (secrecy) is **new for every message** and is sent to the
  receiver locked inside RSA — so it travels over the network.
- The **HMAC key** (integrity) is a **shared secret** that A and B agree on
  **beforehand** (out-of-band). It is **never sent over the network**. In code it
  is `config.SHARED_HMAC_KEY` (the SHA-256 of a pass-phrase both sides set).

Splitting them lets the attack demo show the two goals separately: an attacker
who poses as the receiver can capture the AES key and **hear** the voice, but
without the shared HMAC key it **cannot change** a message without the real
receiver noticing.

## How one message is sent (A = sender, B = receiver)

```
A connects to B on port 12347
1. B -> A : B's RSA public key
2. A -> B : a fresh AES key, encrypted with RSA           (Layer 3)
3. A -> B : IV + AES(audio) + HMAC tag                    (Layers 1 + 2)
4. B -> A : "OK" (HMAC passed) or "REJECTED" (tampered)
```

The HMAC tag in step 3 is made with the **shared** HMAC key, not a sent one.
Every message uses a **new random AES key and a new IV**, so the same audio never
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

python -m pytest tests/ -v      # run all tests (expect 20 passed)
python app.py Alice             # open the app (send to 127.0.0.1 to test yourself)
python demo_mitm_localhost.py   # see the MITM attack on one laptop
```

## Files

```
config.py                 settings (port, audio, key sizes) - edit this on demo day
crypto_aes.py             Layer 1: AES-256
crypto_hmac.py            Layer 2: HMAC-SHA256
crypto_rsa.py             Layer 3: RSA-2048
audio.py                  record / play / save / load .wav
network.py                the message protocol over TCP
app.py                    main GUI app (run on Laptop A and B)
hacker_app.py             MITM attacker console / GUI (run on Laptop C)
mitm.py                   MITM attacker, command-line version (Laptop C)
mitm_core.py              shared attack logic (capture / decrypt / forward)
demo_mitm_localhost.py    full MITM demo on a single laptop
cli_sender.py             text-only sender (for quick testing)
cli_receiver.py           text-only receiver (for quick testing)
tests/test_unit.py        11 unit tests (the crypto in isolation)
tests/test_integration.py 9 integration tests (full pipeline + MITM, over real sockets)
```

## Running the MITM attacker (Laptop C)

**The attacker is given the IP addresses and simply acts as the receiver.**
On **Laptop A** you type **C's IP** as the destination, so A does the whole secure
handshake with C. Because the handshake never checks *who* the receiver really is,
A hands C the AES key (locked with C's own RSA key) — so C can **decrypt and hear
the voice**. C then forwards the message on to the **real receiver B**.

`A  →  (thinks C is B)  →  C  →  real B`

Run the attacker console on Laptop C:

```
python hacker_app.py
```

Then in the window:

1. Type the **real receiver B's IP** (where C will forward to).
2. **Start listening** → C now poses as the receiver on port 12347.
3. Choose **Passive** (forward untouched) or **Active** (tamper first). In Active
   mode, pick **how** to change the message:
   - **Flip one byte** — crude, blind change to the ciphertext.
   - **Replace the voice** — swap in a different message (a beep), re-encrypted.
   - **Silence it** — replace the audio with silence.
   - **Cut it short** — keep only the first half.
4. Have A send a voice message **to C's IP** → it appears as a captured card.
   For that card you can:
   - **Play encrypted (static)** — hear only noise, what a wire-tap gets.
   - **Decrypt & hear** — the **real voice** (C captured the AES key).
   - **Forward to B** — sends it on; B replies:
     - **Passive →** `OK` (B accepts the untouched message).
     - **Active →** `REJECTED` — **every** technique is caught, because C cannot
       forge the HMAC without the shared key (even a perfectly re-encrypted fake
       voice is rejected).

> **Why this is a valid attack, not "cheating":** the attacker never gets the
> shared HMAC key, so *integrity still holds* — B rejects any change. What fails is
> *secrecy*, and only because the key exchange does not authenticate the receiver.
> That is exactly the lesson: unauthenticated key exchange lets a man-in-the-middle
> impersonate the receiver and read the message.

**Command-line version** (same attack, no window):

```
python mitm.py <receiver_B_ip>          # passive: decrypt + hear, forward untouched -> B says OK
python mitm.py <receiver_B_ip> flip     # active: flip one byte            -> B says REJECTED
python mitm.py <receiver_B_ip> replace  # active: replace with a fake voice -> B says REJECTED
python mitm.py <receiver_B_ip> silence  # active: silence the message       -> B says REJECTED
python mitm.py <receiver_B_ip> cut      # active: cut the message short     -> B says REJECTED
```

## Tests

- **Unit tests** (`test_unit.py`): each crypto layer on its own — AES round-trip,
  wrong key fails, HMAC detects a bit-flip, RSA key exchange, the shared HMAC key,
  and that an attacker who changes a message cannot match the shared tag.
- **Integration tests** (`test_integration.py`): the whole pipeline over real
  localhost sockets, including a full 60-second message, a rejected tampered
  message, and the **MITM** itself — Eve acting as the receiver, decrypting the
  captured audio, forwarding it untouched (B accepts) and changed (B rejects).

```
python -m pytest tests/ -v
```
