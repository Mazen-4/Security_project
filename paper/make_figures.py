# make_figures.py
# Measures the numbers used in the paper and draws the two data charts:
#   figures/fig_histogram.png  - byte statistics: plaintext audio vs ciphertext
#   figures/fig_timing.png     - processing time vs message length
# All numbers are also saved to results.json (the paper's tables use them).
#
# Run from the project root (the folder with secure_voice and paper):
#   secure_voice\.venv\Scripts\python paper\make_figures.py paper\speech_sample.wav
# Needs matplotlib in the venv:  secure_voice\.venv\Scripts\pip install matplotlib

import os
import sys
import json
import math
import time
import threading
import statistics

# Let this script import the project's own modules from the secure_voice folder
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "secure_voice"))

import config
import network
from audio import load_wav, audio_length_seconds
from crypto_aes import make_aes_key, aes_encrypt
from crypto_hmac import make_hmac_key, hmac_sign
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt

import matplotlib
matplotlib.use("Agg")                       # draw to files, no window
import matplotlib.pyplot as plt

FIG_DIR = os.path.join(HERE, "figures")
os.makedirs(FIG_DIR, exist_ok=True)

# Chart colors (same color = same crypto layer in every figure of the paper)
BLUE = "#2a78d6"      # AES
ORANGE = "#eb6834"    # RSA
AQUA = "#1baf7a"      # HMAC
INK = "#0b0b0b"
INK2 = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 8,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "axes.titlecolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False,
    "savefig.dpi": 300, "savefig.facecolor": "white",
})


def median_time_ms(job, repeats):
    # Run job() several times and return the median duration in milliseconds
    times = []
    for i in range(repeats):
        start = time.perf_counter()
        job()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)


# =====================================================================
# Part 1: byte statistics of plaintext vs ciphertext (statistical attack)
# =====================================================================
def byte_histogram(data):
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return counts


def entropy_bits_per_byte(counts):
    # Shannon entropy: 8.0 = perfectly random bytes
    total = sum(counts)
    h = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def chi_square_uniform(counts):
    # Chi-square distance from a perfectly flat (uniform) distribution.
    # With 255 degrees of freedom, values below 293.2 look uniform (5% level).
    expected = sum(counts) / 256
    return sum((c - expected) ** 2 / expected for c in counts)


def statistics_part(wav_path):
    plaintext = load_wav(wav_path)
    iv, ciphertext = aes_encrypt(make_aes_key(), plaintext)

    plain_counts = byte_histogram(plaintext)
    cipher_counts = byte_histogram(ciphertext)
    result = {
        "sample_file": os.path.basename(wav_path),
        "sample_seconds": round(audio_length_seconds(plaintext), 1),
        "sample_bytes": len(plaintext),
        "plain_entropy": round(entropy_bits_per_byte(plain_counts), 4),
        "cipher_entropy": round(entropy_bits_per_byte(cipher_counts), 4),
        "plain_chi2": round(chi_square_uniform(plain_counts), 1),
        "cipher_chi2": round(chi_square_uniform(cipher_counts), 1),
        "plain_top_byte_pct": round(100 * max(plain_counts) / len(plaintext), 2),
    }

    # Draw two panels, one above the other, same y-scale.
    # The y-axis is capped at 4% so the shapes are visible; the few plaintext
    # bars taller than that are clipped and labelled with their real value.
    plain_pct = [100 * c / len(plaintext) for c in plain_counts]
    cipher_pct = [100 * c / len(ciphertext) for c in cipher_counts]
    top = 4.0
    x = list(range(256))

    fig, axes = plt.subplots(2, 1, figsize=(3.5, 3.0), sharex=True)
    panels = [(axes[0], plain_pct, INK2, "Plaintext speech (PCM)", result["plain_entropy"]),
              (axes[1], cipher_pct, BLUE, "AES-256-CBC ciphertext", result["cipher_entropy"])]
    for ax, values, color, title, h in panels:
        ax.fill_between(x, [min(v, top) for v in values], step="mid", color=color, alpha=0.85, linewidth=0)
        ax.axhline(100 / 256, color=INK, linewidth=0.8, linestyle=(0, (3, 2)))
        ax.set_ylim(0, top * 1.12)
        ax.set_xlim(-2, 257)
        ax.grid(axis="y", color=GRID, linewidth=0.5)
        ax.set_axisbelow(True)
        ax.set_title(title + ",  H = " + format(h, ".2f") + " bits/byte", fontsize=8, loc="left", pad=4)
        ax.set_ylabel("Share of bytes (%)")

    # Label the clipped plaintext spikes (byte 0x00 and byte 0xFF)
    for value in (0, 255):
        if plain_pct[value] > top:
            axes[0].annotate("0x" + format(value, "02X") + ": " + format(plain_pct[value], ".1f") + "%",
                             xy=(value, top), xytext=(value + (18 if value == 0 else -18), top * 0.8),
                             ha="left" if value == 0 else "right", fontsize=7, color=INK2,
                             arrowprops=dict(arrowstyle="-", color=INK2, linewidth=0.6))
    axes[1].annotate("uniform = 0.39%", xy=(200, 100 / 256), xytext=(150, top * 0.6),
                     fontsize=7, color=INK2, arrowprops=dict(arrowstyle="-", color=INK2, linewidth=0.6))
    axes[1].set_xlabel("Byte value (0-255)")
    axes[1].set_xticks([0, 64, 128, 192, 255])
    fig.tight_layout(h_pad=1.0)
    fig.savefig(os.path.join(FIG_DIR, "fig_histogram.png"))
    plt.close(fig)
    return result


# =====================================================================
# Part 2: speed of each step, for different message lengths
# =====================================================================
def timing_part():
    lengths = [5, 10, 20, 30, 60, 90]          # seconds of audio
    repeats = 7
    rows = []

    # Start a real receiver on a spare port for the end-to-end measurement
    config.PORT = 12380
    ready = []
    threading.Thread(target=network.listen_for_messages,
                     args=(lambda ip, a: None, lambda ip, e: None,
                           lambda text: ready.append(text)),
                     daemon=True).start()
    while not any("Listening" in t for t in ready):
        time.sleep(0.05)

    for seconds in lengths:
        audio = os.urandom(seconds * config.SAMPLE_RATE * config.SAMPLE_WIDTH)
        aes_key, hmac_key = make_aes_key(), make_hmac_key()
        iv, ciphertext = aes_encrypt(aes_key, audio)
        packet = network.build_packet(aes_key, hmac_key, audio)

        rows.append({
            "seconds": seconds,
            "audio_bytes": len(audio),
            "packet_bytes": len(packet),
            "aes_encrypt_ms": round(median_time_ms(lambda: aes_encrypt(aes_key, audio), repeats), 2),
            "hmac_sign_ms": round(median_time_ms(lambda: hmac_sign(hmac_key, iv + ciphertext), repeats), 2),
            "verify_decrypt_ms": round(median_time_ms(
                lambda: network.open_packet(aes_key, hmac_key, packet), repeats), 2),
            "end_to_end_ms": round(median_time_ms(
                lambda: network.send_voice_message("127.0.0.1", audio, log=lambda t: None), repeats), 1),
        })
        print("  measured", seconds, "s")

    # RSA costs (independent of the message length)
    private_key, public_key = make_rsa_keys()
    session_keys = make_aes_key() + make_hmac_key()
    locked = rsa_encrypt(public_key, session_keys)
    rsa = {
        "keygen_ms": round(median_time_ms(make_rsa_keys, 5), 1),
        "encrypt_ms": round(median_time_ms(lambda: rsa_encrypt(public_key, session_keys), 50), 3),
        "decrypt_ms": round(median_time_ms(lambda: rsa_decrypt(private_key, locked), 50), 3),
        "public_key_pem_bytes": len(public_key),
        "locked_keys_bytes": len(locked),
    }

    # Draw: one line per crypto step (same unit, one axis)
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    x = [r["seconds"] for r in rows]
    series = [("AES-256 encrypt", "aes_encrypt_ms", BLUE),
              ("HMAC-SHA256 sign", "hmac_sign_ms", AQUA),
              ("HMAC verify + AES decrypt", "verify_decrypt_ms", ORANGE)]
    for label, key, color in series:
        y = [r[key] for r in rows]
        ax.plot(x, y, color=color, linewidth=1.4, marker="o", markersize=3.2, label=label)
        ax.annotate(format(y[-1], ".1f") + " ms", xy=(x[-1], y[-1]), xytext=(4, 0),
                    textcoords="offset points", va="center", fontsize=7, color=INK2)
    ax.set_xlabel("Voice message length (s)")
    ax.set_ylabel("Median time (ms)")
    ax.set_xticks(x)
    ax.set_xlim(0, 104)
    ax.set_ylim(0, None)
    ax.grid(axis="y", color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, fontsize=7, loc="upper left")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "fig_timing.png"))
    plt.close(fig)
    return rows, rsa


# =====================================================================
# Part 3: brute-force estimate for the AES-256 key
# =====================================================================
def brute_force_part():
    keys_per_second = 1e12                 # a very strong attacker: 1 trillion keys per second
    average_tries = 2 ** 255               # on average half of the 2^256 keys
    years = average_tries / keys_per_second / (365.25 * 24 * 3600)
    return {"keys_per_second": keys_per_second, "years": years}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python paper/make_figures.py <speech.wav> [--histogram-only]")
        sys.exit(1)

    print("Byte statistics...")
    stats = statistics_part(sys.argv[1])
    if "--histogram-only" in sys.argv:
        print(json.dumps(stats, indent=2))
        sys.exit(0)
    print("Timing (takes about a minute)...")
    timing_rows, rsa = timing_part()
    brute = brute_force_part()

    results = {"statistics": stats, "timing": timing_rows, "rsa": rsa, "brute_force": brute,
               "machine_note": "Measured on the development laptop, localhost, Python " + sys.version.split()[0]}
    with open(os.path.join(HERE, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))
