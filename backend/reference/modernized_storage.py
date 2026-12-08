import os

from crypto_helper import AESGCM, InvalidTag
from demo_data import DEMO_KEY

MODE = "AES-256-GCM"


def store_record(record_id, plaintext):
    nonce = os.urandom(12)
    ciphertext = AESGCM(DEMO_KEY).encrypt(nonce, plaintext.encode("utf-8"), record_id.encode("utf-8"))
    return {
        "record_id": record_id,
        "cipher": MODE,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def load_record(stored):
    nonce = bytes.fromhex(stored["nonce"])
    ciphertext = bytes.fromhex(stored["ciphertext"])
    try:
        data = AESGCM(DEMO_KEY).decrypt(nonce, ciphertext, stored["record_id"].encode("utf-8"))
    except InvalidTag:
        raise ValueError("record failed authentication")
    return data.decode("utf-8")
