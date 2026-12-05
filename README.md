# Advanced version - live call, broken on purpose

A deliberately **insecure** build of the secure-voice project, made to show how an
attacker wins when the crypto is weak. It is NOT a secure app - do not use it for
anything real. The matching "real" build (AES-256 + HMAC + RSA-2048) is safe.

Four things are different from the real build, and each hands the attacker a win:

1. **Live call** instead of a recorded message - A streams the mic to B until hang-up.
2. The attacker **starts off the Wi-Fi** and has to get on it (scan + crack a password).
3. **One crypto layer only** (AES-128), with **no HMAC** and a **tiny 256-bit RSA key**.
4. The attacker **forges a message in the sender's own cloned voice** (local Coqui XTTS),
   can **hold the live call back from B until they choose to release it**, and can
   **transcribe** a decrypted call to text (local Whisper).

## Why it breaks (the lesson)

| Weakness here | What the attacker does | Real build has |
|---|---|---|
| RSA key is only 256-bit | `yafu` factors it in ~1 min -> recovers the AES key -> **decrypts the call** | RSA-2048 (unbreakable) |
| No HMAC (no integrity/auth) | Tampered or **injected** audio is accepted -> fake voice message | HMAC-SHA256 rejects it |
| Weak Wi-Fi password | Online dictionary (or hashcat on a capture) guesses it | A long random password |

## Setup (each laptop)

```powershell
cd "d:\MSA\Semester 7\Security\Security Project\advanced-version"
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

`setup.ps1` makes the virtual environment, installs the packages, and downloads
`yafu.exe` into `tools\`. Manual equivalent:

```powershell
cd advanced-version\secure_voice
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

**Laptop C (attacker) also needs:**
- **Npcap** (https://npcap.com) and to run as **Administrator** for the real ARP attack.
- **ELEVENLABS_API_KEY** set (Starter plan) to clone a voice:
  `setx ELEVENLABS_API_KEY "sk_..."` then open a new terminal.
- Optional: **hashcat** unzipped into `tools\` for the offline Wi-Fi show-piece.

## Run

- **A and B:** `python app.py Alice` and `python app.py Bob`. Type the other's IP, press **Call**.
- **Attacker C:** `python hacker_app.py` (Administrator terminal).
- **No 3 laptops?** `python demo_mitm_localhost.py`, or the attacker GUI's **Localhost lab**.

## The 3-laptop demo, in order

1. One laptop turns on the **Windows Mobile hotspot**; A and B join it (C stays off it).
2. **C - get on the Wi-Fi:** `hacker_app.py` -> **0 - Join the Wi-Fi** -> dictionary crack.
   (Optional: **Offline hashcat demo** cracks hashcat's own sample handshake.)
3. **A calls B** - confirm the live call works.
4. **C intercepts:** Scan -> pick A and B -> Pre-flight -> **Start interception**. A calls B
   again; the **LIVE VOICE STREAM** fills C's feed (passive = static; active = B hears garbage,
   never noticing, because there is no HMAC).
5. **C decrypts:** **Break RSA & hear the call** -> ~1 min of yafu -> **hear A's real voice**.
6. **C impersonates A:** make `fake.wav` beforehand with `voice_clone.py`, then
   **3 - Impersonate A -> Call B with the cloned voice** -> B hears "A" say the fake line.

## Prepare the fake voice clip (before demo day)

```powershell
cd advanced-version\secure_voice
.\.venv\Scripts\activate
python voice_clone.py alice_sample.wav "Transfer the money now, I approve it."
# -> writes fake.wav  (point the attacker GUI's Impersonate field at it)
```

## Tests

```powershell
cd advanced-version\secure_voice
.\.venv\Scripts\python.exe -m pytest tests\ -q
```

## Files

- `app.py` - the live-call app (runs on A and B).
- `hacker_app.py` - Laptop C console (Wi-Fi, intercept, break RSA, impersonate).
- `network.py` / `audio.py` - the streaming call + microphone/speaker.
- `crypto_aes.py` / `crypto_rsa.py` - AES-128 and the tiny breakable RSA.
- `mitm_core.py` / `arp_mitm.py` - the relay + ARP spoofing.
- `rsa_break.py` / `decrypt_call.py` - factor the key with yafu, then decrypt a call.
- `voice_clone.py` - make the cloned-voice clip (local Coqui XTTS, no subscription).
- `transcribe.py` - speech-to-text on a decrypted call (local Whisper).
- `wifi_crack.py` / `wifi_hashcat.py` - online dictionary / offline hashcat.
- `tools\` - yafu and hashcat (downloaded, not in git).
