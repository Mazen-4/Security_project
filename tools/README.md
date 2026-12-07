# tools/

External attacker tools used by the Advanced version. They are **not** committed to
git (they are large binaries) - download them here on each machine that runs Laptop C.

## Fastest way (use our own release)

On each Laptop C: clone the repo, then grab both tools from our release and drop them
in this folder so you end up with `tools/yafu.exe` and `tools/hashcat-6.2.6/`:

- Release: https://github.com/Mazen-4/Security_project/releases/tag/attacker-tools-v1.0
- `yafu.exe` -> save straight into `tools/`.
- `hashcat-6.2.6.7z` -> extract into `tools/` (gives `tools/hashcat-6.2.6/hashcat.exe`).

Then run the hacker from source: `cd secure_voice` then `python hacker_app.py`.
(The code searches `tools/` next to the repo and in every parent folder, so this
just works - that was the old "yafu not found".)

The manual upstream downloads below are only if you'd rather fetch newer builds.

## yafu (breaks the tiny RSA key)

Used by `rsa_break.py` / `decrypt_call.py` to factor the 256-bit RSA modulus.

- Download: https://github.com/bbuhrow/yafu/releases (v3.1.9 or newer)
- Save the Windows build here as **`yafu.exe`**.
  - `yafu-windows-generic.exe` - safest, runs on any laptop (used for testing; ~1 min
    to factor the 256-bit key).
  - `yafu-windows-avx2.exe` - faster, needs a CPU with AVX2 (most laptops since ~2014).
- The code finds it at `tools/yafu.exe`, or at the path in the `YAFU_PATH` env var.

## hashcat (offline Wi-Fi crack - optional show piece)

Used by `wifi_hashcat.py` to brute-force a captured WPA2 handshake (`.hc22000`).

- Download: https://hashcat.net/hashcat/  (the Windows binaries zip)
- Unzip here so `tools/hashcat.exe` (or `tools/hashcat-*/hashcat.exe`) exists.
- A captured handshake is needed - see the project README (no monitor-mode USB adapter
  is required if you use a supplied sample capture).
