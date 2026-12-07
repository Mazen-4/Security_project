# rsa_break.py
# Breaking the (deliberately tiny) RSA key - the attacker's side of the maths.
#
# The receiver's public key is (n, e). Its security rests on NOBODY being able to
# factor n back into its two prime halves p and q. For a real 2048-bit key that is
# impossible. But this demo uses a 256-bit n on purpose, and the "yafu" tool factors
# that in about a minute. Once we have p and q we can rebuild the PRIVATE key exactly
# as the receiver has it, and then read anything sent to them.
#
#   factor n -> p, q   ==>   phi = (p-1)(q-1)   ==>   d = e^-1 mod phi   ==>   private key
#
# yafu is an external program (tools/yafu.exe). We hand it "factor(n)", read the two
# primes it prints, and do the small bit of maths ourselves.

import os
import re
import sys
import subprocess

from Crypto.PublicKey import RSA
from Crypto.Util.number import inverse

import config


def _find_yafu():
    # Look for tools/yafu.exe next to the project (or an explicit YAFU_PATH override).
    # config.BASE_DIR is the secure_voice folder; tools/ sits beside it (and beside
    # the .exe when frozen).
    exe = "yafu.exe" if os.name == "nt" else "yafu"
    candidates = [os.environ.get("YAFU_PATH", "")]
    # Look for tools/<exe> next to BASE_DIR and in EVERY parent folder above it. This
    # finds it whether run from source (tools/ sits beside secure_voice) or as the
    # frozen .exe (which lives in dist/, two levels below the project's tools/ folder -
    # that path mismatch was the old "yafu not found").
    folder = config.BASE_DIR
    while True:
        candidates.append(os.path.join(folder, "tools", exe))
        parent = os.path.dirname(folder)
        if parent == folder:        # reached the drive root
            break
        folder = parent
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def factor_with_yafu(n, on_log=print):
    # Run yafu to factor n. Returns (p, q) with p*q == n.
    yafu = _find_yafu()
    if yafu is None:
        raise RuntimeError(
            "yafu not found. Put yafu.exe in the project's 'tools' folder "
            "(or set the YAFU_PATH environment variable).")

    on_log("Factoring the " + str(n.bit_length()) + "-bit modulus with yafu "
           "(this takes about a minute) ...")
    result = subprocess.run(
        [yafu, "factor(" + str(n) + ")"],
        cwd=os.path.dirname(yafu),          # yafu writes log/session files here
        capture_output=True, text=True, timeout=600,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    # yafu prints each factor as a line like "P39 = 1767058...". We don't rely on the
    # exact label: we take every number it printed that actually divides n.
    factors = []
    for match in re.finditer(r"=\s*(\d+)", result.stdout):
        f = int(match.group(1))
        if 1 < f < n and n % f == 0 and f not in factors:
            factors.append(f)

    if not factors:
        raise RuntimeError("yafu did not return a factor. Output was:\n" + result.stdout[-500:])

    p = factors[0]
    q = n // p
    if p * q != n:
        raise RuntimeError("yafu's factor does not divide n cleanly - something is wrong.")
    on_log("Factored!  p and q recovered - rebuilding the private key.")
    return p, q


def recover_private_key(public_key_pem, on_log=print):
    # From a captured public key, rebuild the matching private key as PEM bytes.
    key = RSA.import_key(public_key_pem)
    n, e = key.n, key.e
    p, q = factor_with_yafu(n, on_log)
    phi = (p - 1) * (q - 1)
    d = inverse(e, phi)                     # the private exponent
    private_key = RSA.construct((n, e, d, p, q))
    return private_key.export_key()


# ---- tiny self-check (needs yafu; uses a small key so it is instant) ----------
# Build a small RSA key, throw away the private half, and prove we can rebuild it
# from the public half alone.  Run:  python rsa_break.py
if __name__ == "__main__":
    from Crypto.Util.number import getPrime
    e = 65537
    while True:
        p0, q0 = getPrime(32), getPrime(32)       # 64-bit n - yafu cracks it instantly
        if p0 != q0 and (p0 - 1) * (q0 - 1) % e != 0:
            break
    n0 = p0 * q0
    pub = RSA.construct((n0, e)).export_key()

    rebuilt = recover_private_key(pub)
    key = RSA.import_key(rebuilt)
    assert key.n == n0 and {key.p, key.q} == {p0, q0}, "rebuilt key does not match"
    print("rsa_break self-check passed - recovered the private key from the public key.")
