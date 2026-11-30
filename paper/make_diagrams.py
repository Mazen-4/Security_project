# make_diagrams.py
# Draws the two diagrams of the paper:
#   figures/fig_architecture.png  - the 3 laptops and the crypto layers
#   figures/fig_protocol.png      - the 4 messages of one voice-message exchange
#
# Run from the project root:
#   secure_voice\.venv\Scripts\python paper\make_diagrams.py

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

HERE = os.path.dirname(os.path.abspath(__file__))
FIG_DIR = os.path.join(HERE, "figures")
os.makedirs(FIG_DIR, exist_ok=True)

# Same color = same crypto layer in every figure
BLUE, BLUE_T = "#2a78d6", "#dbe9fa"       # AES
AQUA, AQUA_T = "#1baf7a", "#d6f2e7"       # HMAC
ORANGE, ORANGE_T = "#eb6834", "#fde3d7"   # RSA
RED, RED_T = "#d03b3b", "#fbe4e4"         # attacker
GRAY_T = "#f0efec"
INK, INK2, EDGE = "#0b0b0b", "#52514e", "#c3c2b7"

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7,
                     "savefig.dpi": 300, "savefig.facecolor": "white"})


def box(ax, x, y, w, h, text, fill, edge=EDGE, bold=False, size=7, lw=0.8):
    # A rounded rectangle with centred text
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                facecolor=fill, edgecolor=edge, linewidth=lw))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size,
            color=INK, fontweight="bold" if bold else "normal")


def arrow(ax, start, end, color, lw=1.2, style="-|>", rad=0.0, dashed=False):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle=style, mutation_scale=8,
                                 color=color, linewidth=lw,
                                 connectionstyle="arc3,rad=" + str(rad),
                                 linestyle=(0, (4, 2)) if dashed else "-"))


# =====================================================================
# Figure 1: architecture
# =====================================================================
def architecture():
    fig, ax = plt.subplots(figsize=(7.0, 2.75))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 40)
    ax.axis("off")

    # ---- Laptop A (sender) ----
    ax.add_patch(FancyBboxPatch((1, 1), 31, 31, boxstyle="round,pad=0,rounding_size=1.5",
                                facecolor="white", edgecolor=INK2, linewidth=1.0))
    ax.text(16.5, 29.6, "Laptop A - Sender (Alice)", ha="center", fontsize=7.5, fontweight="bold")
    steps_a = [("Microphone: 16 kHz mono PCM", GRAY_T),
               ("Layer 3: RSA-2048 locks the\nsession keys (B's public key)", ORANGE_T),
               ("Layer 1: AES-256-CBC encrypt", BLUE_T),
               ("Layer 2: HMAC-SHA256 tag", AQUA_T),
               ("TCP send (length-prefixed blocks)", GRAY_T)]
    y = 23.2
    for i, (text, fill) in enumerate(steps_a):
        box(ax, 3, y, 27, 4.2, text, fill)
        if i < len(steps_a) - 1:
            arrow(ax, (16.5, y), (16.5, y - 1.2), INK2, lw=0.8)
        y -= 5.4

    # ---- Laptop B (receiver) ----
    ax.add_patch(FancyBboxPatch((68, 1), 31, 31, boxstyle="round,pad=0,rounding_size=1.5",
                                facecolor="white", edgecolor=INK2, linewidth=1.0))
    ax.text(83.5, 29.6, "Laptop B - Receiver (Bob)", ha="center", fontsize=7.5, fontweight="bold")
    steps_b = [("TCP receive on port 12347", GRAY_T),
               ("Layer 3: RSA-2048 unlocks the\nkeys (B's private key, never sent)", ORANGE_T),
               ("Layer 2: HMAC verify (reject if bad)", AQUA_T),
               ("Layer 1: AES-256-CBC decrypt", BLUE_T),
               ("Speaker / saved .wav file", GRAY_T)]
    y = 23.2
    for i, (text, fill) in enumerate(steps_b):
        box(ax, 70, y, 27, 4.2, text, fill)
        if i < len(steps_b) - 1:
            arrow(ax, (83.5, y), (83.5, y - 1.2), INK2, lw=0.8)
        y -= 5.4

    # ---- Laptop C (attacker) ----
    ax.add_patch(FancyBboxPatch((38, 4), 24, 17, boxstyle="round,pad=0,rounding_size=1.5",
                                facecolor=RED_T, edgecolor=RED, linewidth=1.0))
    ax.text(50, 18.6, "Laptop C - MITM (Eve)", ha="center", fontsize=7.5, fontweight="bold")
    box(ax, 40, 12.2, 20, 4.2, "Passive: capture, hex log,\nsave packet as .wav", "white")
    box(ax, 40, 6.2, 20, 4.2, "Active (flip mode): change\none byte, then forward", "white")

    # ---- Paths ----
    # Attack path for the demo: A -> C -> B
    arrow(ax, (32, 10), (38, 10), RED, lw=1.4)
    arrow(ax, (62, 10), (68, 10), RED, lw=1.4)
    ax.text(50, 1.6, "attack path (demo): A's receiver IP is set to C", ha="center", fontsize=7, color=RED)
    # Normal path: A -> B directly, over the top of C
    arrow(ax, (24, 32), (76, 32), INK2, lw=1.2, rad=-0.18, dashed=True)
    ax.text(50, 38.2, "normal path: A -> B over TCP port 12347", ha="center", fontsize=7, color=INK2)

    fig.tight_layout(pad=0.2)
    fig.savefig(os.path.join(FIG_DIR, "fig_architecture.png"))
    plt.close(fig)


# =====================================================================
# Figure 2: protocol (sequence diagram)
# =====================================================================
def protocol():
    fig, ax = plt.subplots(figsize=(3.5, 3.15))
    ax.set_xlim(0, 100)
    ax.set_ylim(10, 100)
    ax.axis("off")

    a_x, b_x = 14, 86
    box(ax, a_x - 12, 90, 24, 8, "A (sender)", GRAY_T, bold=True)
    box(ax, b_x - 12, 90, 24, 8, "B (receiver)", GRAY_T, bold=True)
    for x in (a_x, b_x):
        ax.plot([x, x], [11, 90], color=EDGE, linewidth=0.8, linestyle=(0, (3, 2)))

    def message(y, from_x, to_x, label, color):
        arrow(ax, (from_x, y), (to_x, y), color, lw=1.3)
        ax.text(50, y + 1.6, label, ha="center", va="bottom", fontsize=6.8, color=INK)

    def note(x, y, w, text, fill):
        box(ax, x - w / 2, y - 3.6, w, 7.2, text, fill, size=6.3)

    message(83, b_x, a_x, "1. RSA public key (PEM, 450 B)", ORANGE)
    note(a_x + 14, 73, 40, "new random K_aes, K_mac\n(32 B each)", "white")
    message(62, a_x, b_x, "2. RSA-OAEP(K_aes || K_mac)  (256 B)", ORANGE)
    note(a_x + 27, 51, 64, "IV = random;  C = AES(K_aes, IV, audio)\nT = HMAC(K_mac, IV || C)", "white")
    message(40, a_x, b_x, "3. IV || C || T   (audio + 64 B)", BLUE)
    note(b_x - 21, 29, 52, "check T first: if wrong -> REJECTED\nelse decrypt C and play", "white")
    message(16, b_x, a_x, '4. reply: "OK" or "REJECTED"', INK2)

    fig.tight_layout(pad=0.2)
    fig.savefig(os.path.join(FIG_DIR, "fig_protocol.png"))
    plt.close(fig)


if __name__ == "__main__":
    architecture()
    protocol()
    print("Saved fig_architecture.png and fig_protocol.png in", FIG_DIR)
