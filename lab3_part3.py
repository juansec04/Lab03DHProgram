import hashlib
import hmac

K1 = b"8015079478015079"
K2 = b"801507947"

MESSAGE = "Juan Ramirez does not know which one is Diffie and which is Hellman"

def keystream(key, n):
    out = b""
    counter = 0
    while len(out) < n:
        counter_bytes = counter.to_bytes(4, "big")
        out += hashlib.sha256(key + counter_bytes).digest()
        counter += 1
    return out[:n]

def encrypt_xor(key, plaintext):
    ks = keystream(key, len(plaintext))
    return bytes([p ^ k for p, k in zip(plaintext, ks)])

def decrypt_xor(key, ciphertext):
    return encrypt_xor(key, ciphertext)

def make_hmac(data):
    return hmac.new(K2, data, hashlib.sha256).digest()

print("=== Scenario A: Secure Communication ===")
plaintext = MESSAGE.encode()
ciphertext = encrypt_xor(K1, plaintext)
tag = make_hmac(ciphertext)

print("Alice sends ciphertext:", ciphertext.hex())
print("Alice sends HMAC:", tag.hex())

if hmac.compare_digest(make_hmac(ciphertext), tag):
    print("Bob: HMAC OK")
    print("Bob decrypted:", decrypt_xor(K1, ciphertext).decode())
else:
    print("Bob: HMAC FAILED")

print("\n=== Scenario B: MITM Attack ===")
tampered = bytearray(ciphertext)
tampered[0] ^= 1
tampered = bytes(tampered)

print("Mallory modified ciphertext!")

if hmac.compare_digest(make_hmac(tampered), tag):
    print("Bob: HMAC OK")
    print("Bob decrypted:", decrypt_xor(K1, tampered).decode())
else:
    print("Bob: HMAC FAILED — message modified detected!")
