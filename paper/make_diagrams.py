# make_diagrams.py  (ADVANCED version)
# Draws the system-architecture figure for the *deliberately weak* build, where the
# man-in-the-middle WINS. Shows all three roles clearly:
#   Laptop A - Sender (Alice)     Laptop C - Attacker (Eve)     Laptop B - Receiver (Bob)
# Output: figures/fig_architecture_advanced.png
#
# Run:  python advanced-version/paper/make_diagrams.py

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

HERE = os.path.dirname(os.path.abspath(__file__))
FIG_DIR = os.path.join(HERE, "figures")
os.makedirs(FIG_DIR, exist_ok=True)

BLUE, BLUE_T = "#2a78d6", "#dbe9fa"       # AES
ORANGE, ORANGE_T = "#eb6834", "#fde3d7"   # RSA (tiny, breakable)
RED, RED_T = "#d03b3b", "#fbe4e4"         # attacker
GREEN = "#1baf7a"
GRAY_T = "#f0efec"
INK, INK2, EDGE = "#0b0b0b", "#52514e", "#c3c2b7"

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7,
                     "savefig.dpi": 300, "savefig.facecolor": "white"})


def box(ax, x, y, w, h, text, fill, edge=EDGE, bold=False, size=7, lw=0.8, tcolor=INK):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                facecolor=fill, edgecolor=edge, linewidth=lw))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size,
            color=tcolor, fontweight="bold" if bold else "normal")


def arrow(ax, start, end, color, lw=1.2, style="-|>", rad=0.0, dashed=False):
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle=style, mutation_scale=8,
                                 color=color, linewidth=lw,
                                 connectionstyle="arc3,rad=" + str(rad),
                                 linestyle=(0, (4, 2)) if dashed else "-"))


def architecture():
    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 42)
    ax.axis("off")

    # ---- Laptop A (sender) ----
    ax.add_patch(FancyBboxPatch((1, 1), 30, 31, boxstyle="round,pad=0,rounding_size=1.5",
                                facecolor="white", edgecolor=INK2, linewidth=1.0))
    ax.text(16, 29.7, "Laptop A - Sender (Alice)", ha="center", fontsize=7.5, fontweight="bold")
    steps_a = [("Microphone: live 16 kHz frames", GRAY_T),
               ("Layer: RSA-256 locks the AES key\n(tiny key - on purpose)", ORANGE_T),
               ("AES-128-CBC encrypt each frame", BLUE_T),
               ("NO HMAC  (no integrity tag)", RED_T),
               ("TCP send, frame by frame", GRAY_T)]
    y = 23.4
    for i, (text, fill) in enumerate(steps_a):
        box(ax, 3, y, 26, 4.2, text, fill, size=6.2)
        if i < len(steps_a) - 1:
            arrow(ax, (16, y), (16, y - 1.2), INK2, lw=0.8)
        y -= 5.4

    # ---- Laptop B (receiver) ----
    ax.add_patch(FancyBboxPatch((69, 1), 30, 31, boxstyle="round,pad=0,rounding_size=1.5",
                                facecolor="white", edgecolor=INK2, linewidth=1.0))
    ax.text(84, 29.7, "Laptop B - Receiver (Bob)", ha="center", fontsize=7.5, fontweight="bold")
    steps_b = [("TCP receive (live frames)", GRAY_T),
               ("RSA-256 unlocks the AES key", ORANGE_T),
               ("No HMAC to check -> trusts\nevery frame it is given", RED_T),
               ("AES-128-CBC decrypt", BLUE_T),
               ("Speaker: plays whatever arrives", GRAY_T)]
    y = 23.4
    for i, (text, fill) in enumerate(steps_b):
        box(ax, 71, y, 26, 4.2, text, fill, size=6.2)
        if i < len(steps_b) - 1:
            arrow(ax, (84, y), (84, y - 1.2), INK2, lw=0.8)
        y -= 5.4

    # ---- Laptop C (attacker) - the winner ----
    cx0, cy0, cw, ch = 33.5, 2.5, 33, 20.5
    ax.add_patch(FancyBboxPatch((cx0, cy0), cw, ch, boxstyle="round,pad=0,rounding_size=1.5",
                                facecolor=RED_T, edgecolor=RED, linewidth=1.2))
    ax.text(cx0 + cw / 2, cy0 + ch - 1.6, "Laptop C - Attacker (Eve)", ha="center",
            fontsize=7.5, fontweight="bold", color=RED)
    ax.text(cx0 + cw / 2, cy0 + ch - 3.6, "0. crack the Wi-Fi, then ARP-spoof into the path",
            ha="center", fontsize=5.6, color=INK2, fontstyle="italic")
    caps = [("Break RSA-256 with yafu\n-> decrypt the call (~1 min)", "#fff"),
            ("Transcribe to text (Whisper STT)", "#fff"),
            ("Tamper - no HMAC, B accepts it", "#fff"),
            ("Inject cloned voice (XTTS)", "#fff"),
            ("Hold the call: block B until\nEve chooses to release it", "#fff")]
    yy = cy0 + ch - 6.2
    for text, fill in caps:
        box(ax, cx0 + 1.4, yy - 2.0, cw - 2.8, 2.5, text, fill, size=5.4, edge=RED)
        yy -= 3.05

    # ---- Paths ----
    arrow(ax, (23, 33), (77, 33), INK2, lw=1.1, rad=-0.18, dashed=True)
    ax.text(50, 40.0, "what A and B think happens:  A -> B directly", ha="center",
            fontsize=6.6, color=INK2)
    # real attack path A -> C -> B
    arrow(ax, (31, 12.5), (cx0, 12.5), RED, lw=1.6)
    arrow(ax, (cx0 + cw, 12.5), (69, 12.5), RED, lw=1.6)
    ax.text(50, 0.7, "what really happens:  A -> C -> B   (Eve in the middle)",
            ha="center", fontsize=6.8, color=RED, fontweight="bold")

    fig.tight_layout(pad=0.2)
    out = os.path.join(FIG_DIR, "fig_architecture_advanced.png")
    fig.savefig(out)
    plt.close(fig)
    print("Saved", out)


def active_attack():
    # Portrait panel for the "Active attack" slide: Eve's three active moves all
    # reach Bob, who has no HMAC to reject them.
    fig, ax = plt.subplots(figsize=(4.6, 5.4))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")

    box(ax, 18, 90, 64, 8, "Alice's live call", "white", edge=INK2, bold=True, size=9)
    arrow(ax, (50, 90), (50, 84), INK2, lw=1.2)

    # Eve
    ax.add_patch(FancyBboxPatch((6, 42), 88, 40, boxstyle="round,pad=0,rounding_size=2",
                                facecolor=RED_T, edgecolor=RED, linewidth=1.4))
    ax.text(50, 77, "Eve, in the middle", ha="center", fontsize=10,
            fontweight="bold", color=RED)
    moves = ["Tamper with the frames",
             "Inject a cloned voice (XTTS)",
             "Hold the call, release on command"]
    yy = 68
    for m in moves:
        box(ax, 11, yy - 4.5, 78, 7.5, m, "white", edge=RED, size=8.5)
        yy -= 9.5

    arrow(ax, (50, 42), (50, 34), RED, lw=1.8)
    ax.text(72, 38, "no HMAC\nto stop it", ha="center", va="center",
            fontsize=7.5, color=RED, fontstyle="italic")

    # Bob accepts
    ax.add_patch(FancyBboxPatch((10, 8), 80, 22, boxstyle="round,pad=0,rounding_size=2",
                                facecolor="#e7f6ee", edgecolor=GREEN, linewidth=1.4))
    ax.text(50, 24, "Bob: ACCEPTED", ha="center", fontsize=11, fontweight="bold",
            color="#0e7a52")
    ax.text(50, 15, "plays Eve's audio as if\nAlice had spoken",
            ha="center", va="center", fontsize=8.5, color=INK)

    fig.tight_layout(pad=0.2)
    out = os.path.join(FIG_DIR, "fig_active_advanced.png")
    fig.savefig(out)
    plt.close(fig)
    print("Saved", out)


if __name__ == "__main__":
    architecture()
    active_attack()
