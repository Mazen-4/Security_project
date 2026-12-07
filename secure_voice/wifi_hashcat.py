# wifi_hashcat.py
# The "serious hacker" Wi-Fi crack: hashcat brute-forcing a captured WPA2 handshake
# OFFLINE. This is what people mean by "cracking Wi-Fi with hashcat".
#
# HONEST LIMITS (read this):
#   * hashcat does NOT capture the handshake - it only cracks one you already have,
#     as a .hc22000 file (hashcat mode 22000 = WPA-PBKDF2-PMKID+EAPOL).
#   * Capturing a handshake needs a Wi-Fi adapter with MONITOR MODE. Normal Windows
#     laptop adapters do NOT have it, so on this hardware you cannot capture your own
#     network's handshake. (wifi_crack.py's online dictionary is the crack that really
#     runs against your live network.)
#
# So for a guaranteed, adapter-free classroom demo we crack hashcat's OWN built-in
# EXAMPLE handshake (its password is always "hashcat"). It proves the exact tool and
# technique - feed it a word list, it finds the key - without needing any capture.
# If you DO have a real .hc22000, crack() works on that too.
#
# Needs hashcat in the project's tools/ folder (tools/hashcat.exe or
# tools/hashcat-*/hashcat.exe). See tools/README.md.

import os
import re
import glob
import tempfile
import subprocess

import config

HASH_MODE = "22000"      # WPA-PBKDF2-PMKID+EAPOL


def _find_hashcat():
    # tools/hashcat.exe, or tools/hashcat-x.y.z/hashcat.exe after unzipping.
    exe = "hashcat.exe" if os.name == "nt" else "hashcat"
    # Look in tools/ next to BASE_DIR and in EVERY parent folder above it, so it is
    # found whether run from source (tools/ sits beside secure_voice) or as the frozen
    # .exe (which lives in dist/, two levels below the project's tools/ folder - that
    # path mismatch was the old "hashcat not found").
    tools = []
    folder = config.BASE_DIR
    while True:
        tools.append(os.path.join(folder, "tools"))
        parent = os.path.dirname(folder)
        if parent == folder:        # reached the drive root
            break
        folder = parent
    for base in tools:
        direct = os.path.join(base, exe)
        if os.path.isfile(direct):
            return direct
        for match in glob.glob(os.path.join(base, "hashcat*", exe)):
            return match
    return None


def _run(hashcat, args, timeout=600, capture=True):
    # hashcat must run from its OWN folder (it loads kernels next to the binary).
    # capture=False lets hashcat print progress live (its first GPU run spends a
    # minute or two compiling kernels - without visible output it looks frozen).
    return subprocess.run([hashcat] + args, cwd=os.path.dirname(hashcat),
                          capture_output=capture, text=True, timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if capture else 0)


def crack(hc22000_path, wordlist_path, on_log=print, timeout=600):
    # Run hashcat on one handshake with one word list. Returns the password or None.
    hashcat = _find_hashcat()
    if hashcat is None:
        raise RuntimeError("hashcat not found. Unzip it into the project's 'tools' folder "
                           "(see tools/README.md).")

    # --outfile-format 2 = write ONLY the cracked password, so reading it back is trivial.
    out_handle, out_path = tempfile.mkstemp(suffix=".out")
    os.close(out_handle)
    try:
        on_log("Running hashcat (mode " + HASH_MODE + ") on the handshake ...")
        on_log("(first run compiles GPU kernels - can take a minute or two; hashcat's own progress follows)")
        _run(hashcat, ["-m", HASH_MODE, "-a", "0", "--potfile-disable", "--force",
                       "--outfile", out_path, "--outfile-format", "2",
                       hc22000_path, wordlist_path], timeout=timeout, capture=False)
        with open(out_path, "r", encoding="utf-8", errors="ignore") as f:
            password = f.read().strip().splitlines()
        if password:
            on_log("PASSWORD FOUND: " + password[0])
            return password[0]
        on_log("hashcat finished - password not in the word list.")
        return None
    finally:
        try:
            os.remove(out_path)
        except OSError:
            pass


def _parse_example(text):
    # Pull the example hash and its password out of `hashcat --example-hashes` output.
    # Lines look like:
    #   Example.Hash.......: WPA*01*....***
    #   Example.Pass.......: hashcat
    hash_str, password = None, None
    for line in text.splitlines():
        line = line.strip()   # real hashcat output indents these lines with 2 spaces
        if line.startswith("Example.Hash") and "Format" not in line and ":" in line:
            hash_str = line.split(":", 1)[1].strip()
        elif line.startswith("Example.Pass") and ":" in line:
            password = line.split(":", 1)[1].strip()
    return hash_str, password


def example_hash(on_log=print):
    # Ask hashcat for its built-in example 22000 handshake + its password.
    hashcat = _find_hashcat()
    if hashcat is None:
        raise RuntimeError("hashcat not found (see tools/README.md).")
    result = _run(hashcat, ["--example-hashes", "-m", HASH_MODE], timeout=60)
    hash_str, password = _parse_example(result.stdout)
    if not hash_str or not password:
        raise RuntimeError("Could not read hashcat's example hash. Output:\n" + result.stdout[-400:])
    return hash_str, password


def demo_offline_crack(on_log=print):
    # Self-contained demo: crack hashcat's OWN example handshake (password "hashcat"),
    # hidden in a small word list of decoys. No capture or adapter needed.
    hash_str, real_password = example_hash(on_log)
    tmp = tempfile.mkdtemp()
    hc_path = os.path.join(tmp, "sample.hc22000")
    wl_path = os.path.join(tmp, "wordlist.txt")
    with open(hc_path, "w", encoding="utf-8") as f:
        f.write(hash_str + "\n")
    with open(wl_path, "w", encoding="utf-8") as f:
        f.write("\n".join(["password", "12345678", "letmein123", real_password, "qwerty123"]) + "\n")
    on_log("Cracking hashcat's example WPA2 handshake with a 5-word list ...")
    return crack(hc_path, wl_path, on_log)


# ---- self-check: the example-hash parser (no hashcat needed) ----------------
if __name__ == "__main__":
    sample = (
        "MODE: 22000\n"
        "TYPE: WPA-PBKDF2-PMKID+EAPOL\n"
        "Example.Hash.Format: hex-encoded\n"
        "Example.Hash.......: WPA*01*4d4fe7aac3a2*fc690c15*f4747f87*686173686361742d***\n"
        "Example.Pass.......: hashcat\n")
    h, p = _parse_example(sample)
    assert h == "WPA*01*4d4fe7aac3a2*fc690c15*f4747f87*686173686361742d***", h
    assert p == "hashcat", p
    print("wifi_hashcat self-check passed (example-hash parser).")

    if _find_hashcat():
        print("hashcat found - running the offline example crack ...")
        found = demo_offline_crack()
        print("Result:", found)
    else:
        print("hashcat not in tools/ - skipping the live crack (parser check still passed).")
