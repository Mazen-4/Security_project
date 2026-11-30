# network.py
# Sending and receiving ONE encrypted voice message over a TCP socket.
#
# What happens for every voice message (A = sender, B = receiver):
#
#   A connects to B on port 12347
#   1. B  -> A : B's RSA public key
#   2. A  -> B : a new AES key, encrypted with B's RSA public key            (Layer 3)
#   3. A  -> B : the packet  =  IV + AES ciphertext of the audio + HMAC tag   (Layers 1 + 2)
#   4. B  -> A : "OK" if the HMAC check passed, "REJECTED" if not
#   connection is closed
#
# Note on the keys (see config.py for the full explanation):
#   * The AES key (secrecy)   is new every message and IS sent, locked in RSA.
#   * The HMAC key (integrity) is the SHARED SECRET config.SHARED_HMAC_KEY that
#     A and B already agreed on. It is NOT sent over the network.
#
# Every piece of data is sent as a "block":  [4 bytes length][the data]
# so the other side knows exactly how many bytes to read.

import socket

import config
from crypto_aes import make_aes_key, aes_encrypt, aes_decrypt
from crypto_hmac import hmac_sign, hmac_verify
from crypto_rsa import make_rsa_keys, rsa_encrypt, rsa_decrypt


class TamperedMessageError(Exception):
    # Our own error type, raised when the HMAC check fails
    # (it means someone changed the message on the way)
    pass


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
# Part 2: building and opening a protected packet (AES + HMAC)
# =====================================================================

def build_packet(aes_key, hmac_key, audio_bytes):
    # Layer 1: encrypt the audio with AES
    iv, ciphertext = aes_encrypt(aes_key, audio_bytes)

    # Layer 2: sign (IV + ciphertext) with HMAC.
    # We sign the ENCRYPTED data ("encrypt-then-MAC"), so the receiver can
    # check it before decrypting anything.
    tag = hmac_sign(hmac_key, iv + ciphertext)

    # Packet layout:  [ IV 16 bytes ][ ciphertext ... ][ HMAC tag 32 bytes ]
    return iv + ciphertext + tag


def open_packet(aes_key, hmac_key, packet):
    # A valid packet is at least: IV (16) + one AES block (16) + tag (32)
    if len(packet) < config.AES_BLOCK_SIZE * 2 + config.HMAC_TAG_SIZE:
        raise TamperedMessageError("Packet is too short")

    # Cut the packet back into its 3 parts
    iv = packet[:config.AES_BLOCK_SIZE]                                  # first 16 bytes
    tag = packet[-config.HMAC_TAG_SIZE:]                                 # last 32 bytes
    ciphertext = packet[config.AES_BLOCK_SIZE:-config.HMAC_TAG_SIZE]     # everything in between

    # Layer 2: check the HMAC FIRST. If one bit was changed, stop here.
    if not hmac_verify(hmac_key, iv + ciphertext, tag):
        raise TamperedMessageError("HMAC verification FAILED - the message was changed")

    # Layer 1: the message is untouched, so now we decrypt it
    return aes_decrypt(aes_key, iv, ciphertext)


# =====================================================================
# Part 3: the SENDER side
# =====================================================================

def send_voice_message(peer_ip, audio_bytes, log=print):
    # log is the function used to show messages (print, or the GUI log box)
    log("Connecting to " + peer_ip + ":" + str(config.PORT) + " ...")
    sock = socket.create_connection((peer_ip, config.PORT), timeout=config.TIMEOUT_SECONDS)

    try:
        # Step 1: receive the receiver's RSA public key
        public_key = receive_block(sock)
        log("Received the receiver's RSA public key")

        # Step 2: make a NEW random AES key just for this message.
        # The HMAC key is NOT made here - it is the shared secret both sides
        # already agreed on (config.SHARED_HMAC_KEY), so it is never sent.
        aes_key = make_aes_key()
        hmac_key = config.SHARED_HMAC_KEY

        # Step 3 (Layer 3): lock ONLY the AES key with RSA and send it
        encrypted_keys = rsa_encrypt(public_key, aes_key)
        send_block(sock, encrypted_keys)
        log("Sent the AES key (encrypted with RSA)")

        # Step 4 (Layers 1 + 2): encrypt + sign the audio and send it
        packet = build_packet(aes_key, hmac_key, audio_bytes)
        send_block(sock, packet)
        log("Sent the encrypted voice message (" + str(len(packet)) + " bytes)")

        # Step 5: wait for the receiver's answer ("OK" or "REJECTED")
        reply = receive_block(sock).decode()
        log("Receiver replied: " + reply)
        return reply

    finally:
        # Always close the socket, even if an error happened
        sock.close()


# =====================================================================
# Part 4: the RECEIVER side
# =====================================================================

def receive_voice_message(conn, private_key, public_key, log=print):
    # Step 1: send our RSA public key to the sender
    send_block(conn, public_key)

    # Step 2 (Layer 3): receive the encrypted AES key and unlock it
    # with our RSA private key. The HMAC key is the shared secret we already
    # have (config.SHARED_HMAC_KEY), so it does NOT arrive over the network.
    encrypted_keys = receive_block(conn)
    aes_key = rsa_decrypt(private_key, encrypted_keys)
    hmac_key = config.SHARED_HMAC_KEY
    log("Got the AES key (decrypted with our RSA private key)")

    # Step 3: receive the packet
    packet = receive_block(conn)
    log("Received an encrypted voice message (" + str(len(packet)) + " bytes)")

    # Step 4 (Layers 2 + 1): check the HMAC, then decrypt.
    # Tell the sender the result either way.
    try:
        audio_bytes = open_packet(aes_key, hmac_key, packet)
    except TamperedMessageError:
        send_block(conn, b"REJECTED")
        raise                                  # pass the error on to the caller
    send_block(conn, b"OK")
    return audio_bytes


def listen_for_messages(on_message, on_tampered, log=print):
    # Wait for voice messages forever.
    #   on_message(sender_ip, audio_bytes)  is called for every good message
    #   on_tampered(sender_ip, error_text)  is called when the HMAC check fails

    # Make one RSA key pair for this whole listening session
    log("Generating RSA-2048 key pair...")
    private_key, public_key = make_rsa_keys()

    # Create the TCP server socket (same steps as in the course guide)
    # Note: we do NOT use SO_REUSEADDR. On Windows it lets two programs listen
    # on the same port at once, and messages would go to either one at random.
    # Without it, a second program gets a clear "port already in use" error.
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", config.PORT))    # 0.0.0.0 = accept from any network card
    server.listen(1)
    log("Listening on port " + str(config.PORT) + " ...")

    while True:
        # Wait here until someone connects
        conn, address = server.accept()
        sender_ip = address[0]
        conn.settimeout(config.TIMEOUT_SECONDS)
        log("Connection from " + sender_ip)

        try:
            audio_bytes = receive_voice_message(conn, private_key, public_key, log)
            log("HMAC OK - message decrypted")
            on_message(sender_ip, audio_bytes)
        except TamperedMessageError as error:
            log("!!! " + str(error))
            on_tampered(sender_ip, str(error))
        except Exception as error:
            # Any other problem (connection dropped, timeout, wrong data...)
            # We log it and keep listening for the next message.
            log("Error while receiving: " + str(error))
        finally:
            conn.close()
