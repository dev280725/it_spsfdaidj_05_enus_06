import hashlib

from crypto_helper import aes_ctr
from demo_data import DEMO_KEY

MODE = "AES-256-CTR"
NONCE = b"legacy-nonce-001"


def store_record(record_id, plaintext):
    data = plaintext.encode("utf-8")
    checksum = hashlib.md5(data).hexdigest()
    ciphertext = aes_ctr(DEMO_KEY, NONCE, data)
    return {
        "record_id": record_id,
        "cipher": MODE,
        "checksum": checksum,
        "nonce": NONCE.hex(),
        "ciphertext": ciphertext.hex(),
    }


def load_record(stored):
    nonce = bytes.fromhex(stored["nonce"])
    data = aes_ctr(DEMO_KEY, nonce, bytes.fromhex(stored["ciphertext"]))
    if hashlib.md5(data).hexdigest() != stored["checksum"]:
        raise ValueError("checksum mismatch")
    return data.decode("utf-8")
