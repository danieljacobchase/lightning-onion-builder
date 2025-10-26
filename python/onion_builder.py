from Crypto.Cipher import ChaCha20
from ecdsa import SigningKey, SECP256k1
from fastecdsa.point import Point
from fastecdsa.curve import secp256k1
from hashlib import sha256
import hashlib
import hmac
import json
import os
import sys

# ECDSA Constants
# y**2 == x**3 + 7
P = 2**256 - 2**32 - 2**9 - 2**8 - 2**7 - 2**6 - 2**4 - 1
N = 115792089237316195423570985008687907852837564279074904382605163141518161494337
G = (55066263022277343669578718895168534326250603453777594175500187360389116729240, 32670510020758816978083085130507043184471273380659243275938904335757337482424)

KEY_TYPES = {
    "rho": bytes.fromhex("72686F"),
    "mu": bytes.fromhex("6d75"),
    "um": bytes.fromhex("756d"),
    "pad": bytes.fromhex("706164")
}

def bytes_to_str(bytes_obj):
    return f"{''.join(['{:02x}'.format(b) for b in bytes_obj])}"

# 32-byte secret; key_type = {rho: 72686F, mu: 6d75, um: 756d, pad: 706164}
def key_generate(secret: bytes, key_type: str) -> bytes:
    return hmac_digest(KEY_TYPES[key_type], secret)

def pseudo_random_byte_stream(shared_secret: bytes, key_type_str: str, len: int) -> bytes:
    key = key_generate(shared_secret, key_type_str)
    data = (0).to_bytes(len)
    return chacha20(data, key)

def hmac_of_type(shared_secret: bytes, msg: bytes, type: str) -> bytes:
    key = key_generate(shared_secret, type)
    return hmac_digest(key, msg)

def hmac_digest(key: bytes, msg: bytes) -> bytes:
    h = hmac.new(key, msg, digestmod=hashlib.sha256)
    return h.digest()

def xor_bytes(arr1: bytes, arr2: bytes) -> bytes:
    if len(arr1) > len(arr2): arr2 += (0).to_bytes(len(arr1)-len(arr2))
    elif len(arr2) > len(arr1): arr1 += (0).to_bytes(len(arr2)-len(arr1))
    return bytes(a ^ b for a, b in zip(arr1, arr2))

def chacha20(data: bytes, key: bytes) -> bytes:
    # Create a ChaCha20 cipher object
    cipher = ChaCha20.new(key=key, nonce=(0).to_bytes(12))

    # Encrypt the data and return
    return cipher.encrypt(data)

def ecdsa_get_y_from_x(x: int, prefix: int) -> bytes: 
    y_square = (pow(x, 3, P) + 7) % P
    y_int = pow(y_square, (P+1)//4, P)
    if (prefix == 2 and y_int & 1) or (prefix == 3 and not y_int & 1):
        return (-y_int) % P
    else:
        return y_int

def ecdsa_get_compressed(x: int, y:int) -> bytes:
    return (2 if y % 2 == 0 else 3).to_bytes(1, 'big') + (x).to_bytes(32)

# Returns tuple containing shared secret along with blinding factor and next ephemeral private key
def get_shared_secret(ephemeral_key: bytes, their_pub: bytes):
    prefix = their_pub[0]
    x_int = (int).from_bytes(their_pub[1:])
    y_int = ecdsa_get_y_from_x(x_int, prefix)
    ephemeral_int = (int).from_bytes(ephemeral_key)

    # Derive shared secret
    their_pub_point = Point(x_int, y_int, curve=secp256k1)   
    shared_unhashed = ephemeral_int * their_pub_point
    shared_secret = hashlib.new('sha256', ecdsa_get_compressed(shared_unhashed.x, shared_unhashed.y)).digest()

    # Derive my pubkey
    G_point = Point(G[0], G[1], curve=secp256k1)
    ephemeral_pub = ephemeral_int * G_point

    # Derive blinding factor
    ephemeral_pubkey = ecdsa_get_compressed(ephemeral_pub.x, ephemeral_pub.y)
    blinding_factor = hashlib.new('sha256', ephemeral_pubkey + shared_secret).digest()

    # Generate next private ephemeral key
    ephemeral_next_int = (ephemeral_int * int.from_bytes(blinding_factor)) % N
    ephemeral_next = ephemeral_next_int.to_bytes(32)

    return (shared_secret, ephemeral_next)

# Derive the secp256k1 compressed public key from a given private key
def get_pub_from_priv(priv: bytes) -> bytes:

    # Generate signing key from private key and convert to pub
    signing_key_priv = SigningKey.from_string(priv, curve=SECP256k1)
    pub = signing_key_priv.get_verifying_key().to_string()

    # Get sign of y coordinate
    pub_int = int.from_bytes(pub[32:], byteorder='big')

    # Extract compressed key and add prefix
    pub_compressed = (2 if pub_int % 2 == 0 else 3).to_bytes(1, 'big') + pub[0:32]

    return pub_compressed

def generate_filler(shared_secrets: list, payloads: list) -> bytes:
    # determine filler length by summing payload lengths excluding the last
    # node provided payloads include bigsize length but do not include 32-byte HMAC
    length_sum = 0
    for i in range(len(payloads)-1):
        length_sum += len(payloads[i]) + 32

    # initialize filler to zero-byte array
    filler = (0).to_bytes(length_sum)

    # compute filler, excluding terminal hop
    running_len = 0
    for i in range(len(shared_secrets)-1):
        stream = pseudo_random_byte_stream(shared_secrets[i], 'rho', 2600)
        xor_len = running_len + len(payloads[i]) + 32
        filler = xor_bytes(filler, stream[1300-running_len:1300-running_len+xor_len])
        running_len = xor_len

    return filler

def build_onion_packet(hop_data: json) -> bytes:
    # get input data
    session_key = bytes.fromhex(hop_data['session_key'])
    associated_data = bytes.fromhex(hop_data['associated_data'])
    
    # build payloads array
    payloads = list(map(lambda a: bytes.fromhex(a['payload']), hop_data['hops']))

    # build public_keys array
    public_keys = list(map(lambda a: bytes.fromhex(a['pubkey']), hop_data['hops']))

    # build shared_secrets array
    shared_secrets = [None] * len(public_keys)
    ephemeral_key = session_key
    for i in range(len(public_keys)):
        shared_secrets[i], ephemeral_key = get_shared_secret(ephemeral_key, public_keys[i])

    # generate filler
    filler = generate_filler(shared_secrets, payloads)

    # initialize packet at terminal node
    padding = pseudo_random_byte_stream(session_key, 'pad', 1300)
    terminal_payload = payloads[len(payloads)-1]
    terminal_shared_secret = shared_secrets[len(payloads)-1]
    packet = terminal_payload + (0).to_bytes(32) + padding[0:1300-(len(terminal_payload)+32)]
    stream_terminal = pseudo_random_byte_stream(terminal_shared_secret, 'rho', 1300)
    packet = xor_bytes(packet, stream_terminal)
    packet = packet[0:1300-len(filler)] + filler
    hmac_next = hmac_of_type(terminal_shared_secret, packet + associated_data, 'mu')

    # working backwards from penultimate hop, build onion
    for i in range(len(payloads)-2, -1, -1):
        # shift in payload
        packet = payloads[i] + hmac_next + packet[0:1300-(len(payloads[i])+32)]

        # xor with stream
        stream = pseudo_random_byte_stream(shared_secrets[i], 'rho', 1300)
        packet = xor_bytes(packet, stream)

        # generate next hmac
        hmac_next = hmac_of_type(shared_secrets[i], packet + associated_data, 'mu')

    # final assembly steps
    ephemeral_key_pub = get_pub_from_priv(session_key)
    packet = (0).to_bytes(1) + ephemeral_key_pub + packet + hmac_next

    return packet

def compare_bytes(arr1: bytes, arr2: bytes) -> list:
    if len(arr1) != len(arr2):
        print(f"byte arrays of unequal length")
        return []
    outlist = [0] * len(arr1)
    for i in range(len(arr1)):
        if arr1[i] == arr2[i]:
            outlist[i] = 1
    return outlist

###########

# Parse input args
output_file = sys.argv[1]
input_json = sys.argv[2]

# Load input file into json object
with open(input_json) as f:
    hop_data = json.load(f)

# Run the program
onion_packet = build_onion_packet(hop_data)

# Write output to specified file
with open(output_file, 'w') as file:
    file.write(bytes_to_str(onion_packet) + "\n")
