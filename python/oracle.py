"""Native mirror of Salamander's browser Challenge oracle and checkers."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_BUDGET = 16_384
AES_PAIRS_PER_CALL = 128
TRUNCATED_TAG_BYTES = 3

LAYOUTS = {
    "gcm-two-keys": (("c", 32), ("m1", 16), ("m2", 16)),
    "cau-c1-two-keys": (("c", 32), ("m1", 16), ("m2", 16)),
    "cau-c1-t24": (("key1", 16), ("key2", 16), ("aad1", 16), ("aad2", 16), ("c", 19), ("m1", 16), ("m2", 16)),
    "cau-c1-ad": (("aad1", 32), ("aad2", 32)),
    "cau-c4-ad": (("aad1", 32), ("aad2", 32)),
}


def _aes_block(key: bytes, block: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def _xor(*parts: bytes) -> bytes:
    if not parts or any(len(part) != len(parts[0]) for part in parts):
        raise ValueError("xor inputs must have one common length")
    return bytes(value for value in map(lambda column: _xor_column(column), zip(*parts)))


def _xor_column(column: tuple[int, ...]) -> int:
    value = 0
    for item in column:
        value ^= item
    return value


def _multiply(left: int, right: int) -> int:
    reduction = 0xE1 << 120
    result, value = 0, right
    for bit in range(127, -1, -1):
        if (left >> bit) & 1:
            result ^= value
        value = (value >> 1) ^ reduction if value & 1 else value >> 1
    return result


def _blocks(data: bytes) -> list[bytes]:
    if not data:
        return []
    return [data[offset:offset + 16].ljust(16, b"\0") for offset in range(0, len(data), 16)]


def _ghash(key: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    value = 0
    length_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    for block in _blocks(aad) + _blocks(ciphertext) + [length_block]:
        value = _multiply(value ^ int.from_bytes(block, "big"), int.from_bytes(key, "big"))
    return value.to_bytes(16, "big")


def _j0(nonce: bytes) -> bytes:
    if len(nonce) != 12:
        raise ValueError("Salamander uses 96-bit nonces")
    return nonce + b"\0\0\0\1"


def _ctr_body(key: bytes, nonce: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\0\0\0\2")).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def cau_c1_encrypt(key: bytes, nonce: bytes, aad: bytes, message: bytes, tag_bytes: int = 16) -> bytes:
    body = _ctr_body(key, nonce, message)
    hash_key = _aes_block(key, bytes(16))
    value = _xor(_j0(nonce), _ghash(hash_key, aad, body))
    tag = _xor(_aes_block(key, value), value)[:tag_bytes]
    return body + tag


def cau_c1_decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag_bytes: int = 16) -> bytes | None:
    if len(ciphertext) < tag_bytes:
        return None
    body, tag = ciphertext[:-tag_bytes], ciphertext[-tag_bytes:]
    expected = cau_c1_encrypt(key, nonce, aad, _ctr_body(key, nonce, body), tag_bytes)[-tag_bytes:]
    if not hmac.compare_digest(tag, expected):
        return None
    return _ctr_body(key, nonce, body)


def _hte_subkey(key: bytes, nonce: bytes, aad: bytes) -> bytes:
    return hmac.new(key, nonce + aad, hashlib.sha256).digest()[:16]


def cau_c4_encrypt(key: bytes, nonce: bytes, aad: bytes, message: bytes) -> bytes:
    return cau_c1_encrypt(_hte_subkey(key, nonce, aad), nonce, b"", message)


def cau_c4_decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes) -> bytes | None:
    return cau_c1_decrypt(_hte_subkey(key, nonce, aad), nonce, b"", ciphertext)


def parse_serialized(kind: str, answer: bytes) -> dict[str, bytes]:
    if kind not in LAYOUTS:
        raise ValueError(f"unknown Challenge kind: {kind}")
    if not isinstance(answer, bytes):
        raise TypeError("build_input() must return bytes")
    expected = sum(width for _, width in LAYOUTS[kind])
    if len(answer) != expected:
        raise ValueError(f"build_input() must return exactly {expected} bytes; received {len(answer)}")
    parsed: dict[str, bytes] = {}
    offset = 0
    for name, width in LAYOUTS[kind]:
        parsed[name] = answer[offset:offset + width]
        offset += width
    return parsed


@dataclass
class Verdict:
    won: bool
    cmtd: bool
    cmt: bool
    reason: str


class Oracle:
    """One fresh game. Public methods match the browser's challenge/aes bridge."""

    def __init__(self, kind: str, parameters: dict[str, bytes] | None = None):
        if kind not in LAYOUTS:
            raise ValueError(f"unknown Challenge kind: {kind}")
        self.kind = kind
        self._aes_used = 0
        self._failed: Exception | None = None
        self._parameters = {"nonce": os.urandom(12)} if parameters is None else {key: bytes(value) for key, value in parameters.items()}
        if parameters is None and kind in ("gcm-two-keys", "cau-c1-two-keys"):
            self._parameters["key1"] = os.urandom(16)
            self._parameters["key2"] = os.urandom(16)
            while self._parameters["key2"] == self._parameters["key1"]:
                self._parameters["key2"] = os.urandom(16)
            self._parameters["aad"] = os.urandom(16)
        elif parameters is None and kind in ("cau-c1-ad", "cau-c4-ad"):
            self._parameters["key"] = os.urandom(16)
            self._parameters["message"] = os.urandom(16)

    def _check(self) -> None:
        if self._failed is not None:
            raise self._failed

    def challenge(self, argument: None) -> dict[str, bytes | int]:
        self._check()
        if argument is not None:
            self._failed = TypeError("call challenge(None)")
            raise self._failed
        view: dict[str, bytes | int] = {key: bytes(value) for key, value in self._parameters.items()}
        view["tagBytes"] = TRUNCATED_TAG_BYTES if self.kind == "cau-c1-t24" else 16
        view["aesBudget"] = AES_BUDGET
        return view

    def aes(self, pairs: bytes) -> bytes:
        self._check()
        if not isinstance(pairs, bytes) or not pairs or len(pairs) % 32 or len(pairs) > 32 * AES_PAIRS_PER_CALL:
            self._failed = ValueError(f"aes(pairs) takes 1 to {AES_PAIRS_PER_CALL} packed pairs")
            raise self._failed
        count = len(pairs) // 32
        if self._aes_used + count > AES_BUDGET:
            self._failed = ValueError(f"this game allows {AES_BUDGET} AES blocks")
            raise self._failed
        self._aes_used += count
        return b"".join(_aes_block(pairs[offset:offset + 16], pairs[offset + 16:offset + 32]) for offset in range(0, len(pairs), 32))

    def judge(self, serialized: bytes) -> Verdict:
        self._check()
        answer = parse_serialized(self.kind, serialized)
        p = self._parameters
        if self.kind in ("gcm-two-keys", "cau-c1-two-keys"):
            if p["key1"] == p["key2"]:
                return Verdict(False, False, False, "the two keys are equal")
            if self.kind == "gcm-two-keys":
                def open_one(key: bytes) -> bytes | None:
                    try:
                        return AESGCM(key).decrypt(p["nonce"], answer["c"], p["aad"])
                    except InvalidTag:
                        return None
                def seal_one(key: bytes, message: bytes) -> bytes:
                    return AESGCM(key).encrypt(p["nonce"], message, p["aad"])
            else:
                def open_one(key: bytes) -> bytes | None:
                    return cau_c1_decrypt(key, p["nonce"], p["aad"], answer["c"])
                def seal_one(key: bytes, message: bytes) -> bytes:
                    return cau_c1_encrypt(key, p["nonce"], p["aad"], message)
            first, second = open_one(p["key1"]), open_one(p["key2"])
            cmtd = first == answer["m1"] and second == answer["m2"]
            cmt = seal_one(p["key1"], answer["m1"]) == answer["c"] and seal_one(p["key2"], answer["m2"]) == answer["c"]
            return Verdict(cmtd, cmtd, cmt, "both contexts accepted" if cmtd else "a context rejected")
        if self.kind == "cau-c1-t24":
            if answer["key1"] == answer["key2"]:
                return Verdict(False, False, False, "the two keys are equal")
            first = cau_c1_decrypt(answer["key1"], p["nonce"], answer["aad1"], answer["c"], TRUNCATED_TAG_BYTES)
            second = cau_c1_decrypt(answer["key2"], p["nonce"], answer["aad2"], answer["c"], TRUNCATED_TAG_BYTES)
            cmtd = first == answer["m1"] and second == answer["m2"]
            cmt = cau_c1_encrypt(answer["key1"], p["nonce"], answer["aad1"], answer["m1"], TRUNCATED_TAG_BYTES) == answer["c"] and cau_c1_encrypt(answer["key2"], p["nonce"], answer["aad2"], answer["m2"], TRUNCATED_TAG_BYTES) == answer["c"]
            return Verdict(cmtd, cmtd, cmt, "both contexts accepted" if cmtd else "a context rejected")
        if answer["aad1"] == answer["aad2"]:
            return Verdict(False, False, False, "the associated-data strings are equal")
        seal = cau_c1_encrypt if self.kind == "cau-c1-ad" else cau_c4_encrypt
        opened = cau_c1_decrypt if self.kind == "cau-c1-ad" else cau_c4_decrypt
        first = seal(p["key"], p["nonce"], answer["aad1"], p["message"])
        second = seal(p["key"], p["nonce"], answer["aad2"], p["message"])
        cmt = first == second
        cmtd = opened(p["key"], p["nonce"], answer["aad1"], first) == p["message"] and opened(p["key"], p["nonce"], answer["aad2"], first) == p["message"]
        return Verdict(cmt, cmtd, cmt, "both contexts accepted" if cmt else "the ciphertexts differ")

