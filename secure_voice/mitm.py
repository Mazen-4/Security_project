# mitm.py
# LAPTOP C - the command-line Man-In-The-Middle attacker ("Eve").
#
# This is the text-only version of hacker_app.py. The attack is the simple one:
# Eve is GIVEN the addresses and ACTS AS THE RECEIVER. On laptop A you type THIS
# laptop's IP as the destination, so A does the handshake with Eve and Eve gets
# the AES key. Eve then forwards each message on to the real receiver B.
#
# Modes:
#   python mitm.py <receiver_B_ip>                 PASSIVE: decrypt+hear, forward untouched -> B says OK.
#   python mitm.py <receiver_B_ip> <technique>     ACTIVE : change the message, forward      -> B says REJECTED.
#
# Active techniques (any one makes B reject, because Eve cannot forge the HMAC):
#   flip       flip one byte in the ciphertext (crude, blind)
#   replace    replace the real voice with a different message (a beep)
#   silence    replace the voice with silence
#   cut        keep only the first half of the message
#
# The capture / decrypt / forward logic lives in mitm_core.py and is shared with
# the GUI, so it only has to be trusted once.
#
# Stop with Ctrl+C.

import sys

import config
import mitm_core

# Map the short command-line word to a named attack in mitm_core.ACTIVE_ATTACKS.
TECHNIQUE_WORDS = {
    "flip":     "Flip one byte",
    "replace":  "Replace the voice",
    "silence":  "Silence it",
    "cut":      "Cut it short",
    "truncate": "Cut it short",
}


def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("   python mitm.py <receiver_B_ip>               (passive: decrypt, hear, forward untouched)")
        print("   python mitm.py <receiver_B_ip> <technique>   (active: change the message, forward)")
        print("        techniques: flip | replace | silence | cut")
        print("")
        print("   For the same attack with a window: python hacker_app.py")
        sys.exit(1)

    receiver_B_ip = sys.argv[1]
    technique = TECHNIQUE_WORDS.get(sys.argv[2].lower()) if len(sys.argv) >= 3 else None
    attack_mode = technique is not None

    print("=" * 64)
    print("  MITM (Laptop C / Eve)  -  command line")
    print("  Mode   : " + ("ACTIVE - " + technique if attack_mode else "PASSIVE - forward untouched"))
    print("  Forward: A  ->  this laptop (acting as B)  ->  real B (" + receiver_B_ip + ")")
    print("  Point laptop A at THIS laptop's IP, then send a voice message.")
    print("=" * 64)

    # What to do each time we capture a full message.
    def handle_capture(sender_ip, aes_key, packet):
        print("")
        print("  Captured a voice message from " + sender_ip
              + " (" + str(len(packet)) + " bytes)")
        mitm_core.save_capture(packet, on_log=lambda t: print("  " + t))

        # Prove secrecy is lost: decrypt the audio with the captured AES key.
        audio = mitm_core.decrypt_audio(aes_key, packet)
        print("  Decrypted the audio with the captured AES key ("
              + str(len(audio)) + " bytes of real voice).")

        # Forward to the real receiver B - untouched, or changed first.
        if attack_mode:
            packet_to_send = mitm_core.apply_attack(technique, aes_key, packet)
            print("  Changed the message [" + technique + "] before forwarding.")
        else:
            packet_to_send = packet
        reply = mitm_core.forward_to_receiver(receiver_B_ip, config.PORT, aes_key,
                                              packet_to_send, on_log=lambda t: print("  " + t))
        if attack_mode:
            print("  => " + ("SUCCESS: B rejected the changed message (HMAC caught it)."
                             if reply == "REJECTED" else "B replied: " + reply))
        else:
            print("  => B accepted the message (" + reply + ") - it never knew Eve was there.")

    receiver = mitm_core.AttackerReceiver(listen_port=config.PORT,
                                          on_capture=handle_capture,
                                          on_log=lambda t: print("  " + t))
    try:
        receiver.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        receiver.stop()


if __name__ == "__main__":
    main()
