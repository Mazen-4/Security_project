# crypto_rsa.py
# RSA  ->  used ONLY to deliver the small AES key over the network.
#
# WARNING - DELIBERATELY WEAK. The key here is 256-bit, which is TINY. We make it
# this small ON PURPOSE so the attacker's "yafu" tool can factor the modulus n in
# under a minute, recover the private key, and decrypt the AES key. A real RSA key
# is 2048-bit and cannot be factored in billions of years.
#
# Why we have to BUILD the key by hand:
#   pycryptodome's RSA.generate() refuses to make a key smaller than 1024 bits
#   (it protects you from doing exactly this). So instead we pick two small random
#   primes p and q ourselves and CONSTRUCT the key from them. n = p*q is the public
#   modulus the attacker will try to factor.
#
# Why PKCS#1 v1.5 padding (not OAEP):
#   OAEP padding needs ~42+ spare bytes, which does not fit in a 256-bit (32-byte)
#   RSA block. PKCS#1 v1.5 only needs 11 spare bytes, leaving room for our 16-byte
#   AES key. It is older padding, but fine for this teaching demo.

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
from Crypto.Util.number import getPrime, inverse, GCD
from Crypto.Random import get_random_bytes

import config

# The public exponent. 65537 is the standard choice everywhere.
PUBLIC_EXPONENT = 65537


def make_rsa_keys():
    # Build a tiny RSA key from two random primes, each half the modulus size.
    # (256-bit modulus -> two 128-bit primes.)
    prime_bits = config.RSA_KEY_BITS // 2

    while True:
        p = getPrime(prime_bits)
        q = getPrime(prime_bits)
        if p == q:
            continue                       # the two primes must be different
        phi = (p - 1) * (q - 1)            # Euler's totient
        # The exponent e must have no common factor with phi, or no private key
        # exists. If it does, just pick new primes and try again.
        if GCD(PUBLIC_EXPONENT, phi) == 1:
            break

    n = p * q                              # the public modulus (what yafu factors)
    d = inverse(PUBLIC_EXPONENT, phi)      # the private exponent

    # Assemble a real RSA key object from the numbers we chose.
    key_pair = RSA.construct((n, PUBLIC_EXPONENT, d, p, q))

    # Export both keys as PEM bytes (easy to send over a socket or save to a file).
    private_key = key_pair.export_key()
    public_key = key_pair.publickey().export_key()
    return private_key, public_key


def rsa_encrypt(public_key, data):
    # Lock a small piece of data (our 16-byte AES key) with the public key.
    key = RSA.import_key(public_key)
    cipher = PKCS1_v1_5.new(key)
    return cipher.encrypt(data)


def rsa_decrypt(private_key, encrypted_data):
    # Unlock the data with the private key.
    key = RSA.import_key(private_key)
    cipher = PKCS1_v1_5.new(key)

    # PKCS#1 v1.5 cannot always tell a wrong key from a valid one, so pycryptodome
    # asks for a "sentinel" value to return when unpadding fails, instead of raising.
    # We use a random sentinel and turn it back into an error, so a wrong key (e.g.
    # the attacker guessing) still fails loudly - matching the rest of the code.
    sentinel = get_random_bytes(config.AES_KEY_SIZE)
    result = cipher.decrypt(encrypted_data, sentinel, expected_pt_len=config.AES_KEY_SIZE)
    if result == sentinel:
        raise ValueError("RSA decryption failed - wrong private key")
    return result
