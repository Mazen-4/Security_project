# network.py
# A LIVE voice CALL over a TCP socket (Advanced version).
#
# Unlike the recorded-message version, here A keeps one connection open and streams
# the microphone to B in small "frames" until it hangs up. B plays each frame as it
# arrives, so it feels like a phone call.
#
# What happens in a call (A = caller, B = receiver):
#
#   A connects to B on port 12347
#   1. B -> A : B's RSA public key                              (once, at the start)
#   2. A -> B : one random AES key, locked with B's RSA key     (once, at the start)
#   then, over and over until A hangs up:
#      A -> B : one frame = IV + AES ciphertext of ~0.5s of audio
#   A closes the socket  ==  "I hung up".
#
# There is ONLY ONE crypto layer: AES encrypts the audio. There is NO HMAC, so B
# cannot tell a real frame from a forged one - that is the weakness this build is
# meant to show (the attacker can inject the sender's cloned voice).
#
# Every piece of data is sent as a "block":  [4 bytes length][the data].

import socket

import config
from crypto_aes import make_aes_key, aes_encrypt, aes_decrypt
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt


# =====================================================================
# Part 1: sending and receiving "blocks" of data over TCP
# =====================================================================

def receive_exact(sock, size):
    # TCP is a stream: one recv() may return only part of the data.
    # So we keep calling recv() until we have exactly "size" bytes.
    data = b""
    while len(data) < size:
        piece = sock.recv(size - len(data))
        if piece == b"":
            # recv() returns empty bytes when the other side closed the connection
            raise ConnectionError("The connection was closed by the other side")
        data = data + piece
    return data


def send_block(sock, data):
    # First send the length as 4 bytes (big-endian), then the data itself
    length = len(data).to_bytes(4, "big")
    sock.sendall(length + data)


def receive_block(sock):
    # First read the 4-byte length, then read exactly that many bytes
    length = int.from_bytes(receive_exact(sock, 4), "big")
    if length > config.MAX_BLOCK_SIZE:
        raise ConnectionError("Block is too big: " + str(length) + " bytes")
    return receive_exact(sock, length)


# =====================================================================
# Part 2: one audio frame = AES only (the single crypto layer)
# =====================================================================

def build_packet(aes_key, audio_bytes):
    # Encrypt one frame of audio with AES. The packet is just IV + ciphertext.
    # (The real project would also add an HMAC tag here; this build does NOT, on
    # purpose, so B has no way to detect a forged or changed frame.)
    iv, ciphertext = aes_encrypt(aes_key, audio_bytes)
    return iv + ciphertext


def open_packet(aes_key, packet):
    # Split off the IV (first 16 bytes) and decrypt the rest.
    iv = packet[:config.AES_BLOCK_SIZE]
    ciphertext = packet[config.AES_BLOCK_SIZE:]
    return aes_decrypt(aes_key, iv, ciphertext)


# =====================================================================
# Part 3: the CALLER side (A)
# =====================================================================

def start_call(peer_ip, log=print):
    # Open the connection and do the one-time handshake.
    # Returns (sock, aes_key) - then call send_frame() for each audio frame.
    log("Calling " + peer_ip + ":" + str(config.PORT) + " ...")
    sock = socket.create_connection((peer_ip, config.PORT), timeout=config.TIMEOUT_SECONDS)

    # Step 1: receive B's RSA public key
    public_key = receive_block(sock)
    log("Got B's RSA public key")

    # Step 2: make one random AES key for this whole call and send it, locked with RSA
    aes_key = make_aes_key()
    send_block(sock, rsa_encrypt(public_key, aes_key))
    log("Sent the AES key (locked with RSA) - call is live")
    return sock, aes_key


def send_frame(sock, aes_key, audio_bytes):
    # Encrypt and send one frame of live audio.
    send_block(sock, build_packet(aes_key, audio_bytes))


def hang_up(sock):
    # Closing the socket tells B the call is over.
    try:
        sock.close()
    except OSError:
        pass


def run_call(peer_ip, frames, log=print):
    # Convenience helper for the CLI: stream an iterable of audio frames, then hang up.
    #   frames - any iterable that yields audio-byte frames (e.g. live mic frames)
    sock, aes_key = start_call(peer_ip, log)
    sent = 0
    try:
        for frame in frames:
            send_frame(sock, aes_key, frame)
            sent += 1
    finally:
        hang_up(sock)
        log("Call ended (" + str(sent) + " frames sent)")


# =====================================================================
# Part 4: the RECEIVER side (B)
# =====================================================================

def accept_call(conn, private_key, public_key, log=print):
    # Do the handshake for one incoming call and return the call's AES key.
    send_block(conn, public_key)                       # Step 1: send our public key
    encrypted_key = receive_block(conn)                # Step 2: receive the AES key...
    aes_key = rsa_decrypt(private_key, encrypted_key)  # ...and unlock it with RSA
    log("Call accepted - got the AES key")
    return aes_key


def receive_frames(conn, aes_key, on_frame, log=print, on_raw=None):
    # Decrypt and hand over every frame until the caller hangs up (socket closes).
    # on_raw(packet, aes_key) - optional: the RAW on-the-wire bytes before decryption
    #   (used by the "prove it's encrypted" demo in app.py to play the ciphertext as
    #   static and to decrypt the recording afterwards). Normal callers leave it None.
    count = 0
    while True:
        try:
            packet = receive_block(conn)
        except (ConnectionError, OSError):
            break                                      # caller hung up
        if on_raw is not None:
            on_raw(packet, aes_key)
        try:
            audio_bytes = open_packet(aes_key, packet)
        except Exception as error:
            # A frame that will not decrypt (bad padding, etc.). Skip it and keep
            # the call going rather than dropping the whole call.
            log("Skipped a bad frame: " + str(error))
            continue
        count += 1
        on_frame(audio_bytes)
    log("Caller hung up (" + str(count) + " frames received)")


def listen_for_calls(on_call_start, on_frame, on_call_end, log=print, on_raw=None):
    # Wait for incoming calls forever.
    #   on_call_start(caller_ip)  - a new call began
    #   on_frame(audio_bytes)     - one live audio frame arrived (already decrypted)
    #   on_call_end(caller_ip)    - the call ended
    #   on_raw(packet, aes_key)   - optional: the raw encrypted frame (see receive_frames)

    # One RSA key pair for this whole listening session.
    log("Generating the (tiny, demo-only) RSA key pair...")
    private_key, public_key = make_rsa_keys()

    # Create the TCP server socket. No SO_REUSEADDR (same reasoning as the receiver
    # in the other versions: avoid two programs grabbing the port at once).
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", config.PORT))              # accept from any network card
    server.listen(1)
    log("Listening for calls on port " + str(config.PORT) + " ...")

    while True:
        conn, address = server.accept()
        caller_ip = address[0]
        conn.settimeout(config.TIMEOUT_SECONDS)
        log("Incoming call from " + caller_ip)
        try:
            aes_key = accept_call(conn, private_key, public_key, log)
            on_call_start(caller_ip)
            receive_frames(conn, aes_key, on_frame, log, on_raw=on_raw)
        except Exception as error:
            log("Error during call: " + str(error))
        finally:
            on_call_end(caller_ip)
            conn.close()
