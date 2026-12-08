"""Training-only AES helper (pure Python, no installs). Use a vetted library such as `cryptography` in real projects."""
import hmac


class InvalidTag(Exception):
    pass


def _build_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q = (q ^ (q << 1)) & 0xFF
        q = (q ^ (q << 2)) & 0xFF
        q = (q ^ (q << 4)) & 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
        sbox[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _build_sbox()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand_key(key):
    if len(key) != 32:
        raise ValueError("this helper supports 256-bit keys only")
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - 8], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(15)]


def _encrypt_block(round_keys, block):
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 15):
        s = [_SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if rnd != 14:
            mixed = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c:c + 4]
                mixed += [_xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3,
                          a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3,
                          a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3,
                          _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]
    return bytes(s)


def aes_ctr(key, nonce, data):
    if len(nonce) != 16:
        raise ValueError("CTR nonce must be 16 bytes")
    round_keys = _expand_key(key)
    counter = int.from_bytes(nonce, "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        keystream = _encrypt_block(round_keys, ((counter + i // 16) % (1 << 128)).to_bytes(16, "big"))
        out += bytes(d ^ k for d, k in zip(data[i:i + 16], keystream))
    return bytes(out)


_R = 0xE1 << 120


def _gf_mult(x, y):
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h, aad, ciphertext):
    def blocks(data):
        for i in range(0, len(data), 16):
            yield int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big")
    y = 0
    for x in list(blocks(aad)) + list(blocks(ciphertext)):
        y = _gf_mult(y ^ x, h)
    lengths = (len(aad) * 8 << 64) | (len(ciphertext) * 8)
    return _gf_mult(y ^ lengths, h)


class AESGCM:

    def __init__(self, key):
        self._round_keys = _expand_key(key)
        self._h = int.from_bytes(_encrypt_block(self._round_keys, bytes(16)), "big")

    def _gctr(self, j0, data):
        prefix, ctr = j0[:12], int.from_bytes(j0[12:], "big")
        out = bytearray()
        for i in range(0, len(data), 16):
            block = prefix + ((ctr + 1 + i // 16) % (1 << 32)).to_bytes(4, "big")
            keystream = _encrypt_block(self._round_keys, block)
            out += bytes(d ^ k for d, k in zip(data[i:i + 16], keystream))
        return bytes(out)

    def _tag(self, j0, aad, ciphertext):
        s = _ghash(self._h, aad, ciphertext)
        mask = int.from_bytes(_encrypt_block(self._round_keys, j0), "big")
        return (s ^ mask).to_bytes(16, "big")

    def encrypt(self, nonce, data, associated_data=None):
        if len(nonce) != 12:
            raise ValueError("GCM nonce must be 12 bytes")
        aad = associated_data or b""
        j0 = nonce + b"\x00\x00\x00\x01"
        ciphertext = self._gctr(j0, data)
        return ciphertext + self._tag(j0, aad, ciphertext)

    def decrypt(self, nonce, data, associated_data=None):
        if len(nonce) != 12:
            raise ValueError("GCM nonce must be 12 bytes")
        if len(data) < 16:
            raise InvalidTag("record is too short to be authentic")
        aad = associated_data or b""
        ciphertext, tag = data[:-16], data[-16:]
        j0 = nonce + b"\x00\x00\x00\x01"
        if not hmac.compare_digest(tag, self._tag(j0, aad, ciphertext)):
            raise InvalidTag("record failed authentication")
        return self._gctr(j0, ciphertext)


def _self_test():
    h = bytes.fromhex
    key = bytes(range(32))
    assert _encrypt_block(_expand_key(key), h("00112233445566778899aabbccddeeff")) == h("8ea2b7ca516745bfeafc49904b496089")
    k = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    pt = h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    assert aes_ctr(k, h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"), pt) == h(
        "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5")
    zero = bytes(32)
    assert AESGCM(zero).encrypt(bytes(12), b"") == h("530f8afbc74536b9a963b4f1c4cb738b")
    assert AESGCM(zero).encrypt(bytes(12), bytes(16)) == h(
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    k2 = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    iv = h("cafebabefacedbaddecaf888")
    p = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    a = h("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    expected = h("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                 "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                 "76fc6ece0f4e1768cddf8853bb2d551b")
    assert AESGCM(k2).encrypt(iv, p, a) == expected
    assert AESGCM(k2).decrypt(iv, expected, a) == p
    flipped = bytearray(expected)
    flipped[0] ^= 1
    try:
        AESGCM(k2).decrypt(iv, bytes(flipped), a)
        raise AssertionError("tampering was not detected")
    except InvalidTag:
        pass
    print("crypto_helper self-test: PASS (AES-256, CTR, GCM published test vectors)")


if __name__ == "__main__":
    _self_test()
