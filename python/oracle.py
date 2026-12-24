"""The five games of the Salamander Challenge, for your own computer.

Each game publishes fresh random values and asks for one ciphertext that is
valid in two contexts: under two keys, or with two associated-data strings.
Nothing in a game is secret. The rules, the limits, the checks and the words are
the page's; the words are in fixtures/messages.json, which the page reads too.

AES and AES-GCM come from the `cryptography` package. CAU-C1 and CAU-C4 are
written here from their definitions and checked against fixtures/vectors.json.
This file is for this classroom game only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WORDS = json.loads((Path(__file__).resolve().parent / "fixtures" / "messages.json").read_text(encoding="utf-8"))
ERRORS, REASONS, TITLES, LIMITS = WORDS["errors"], WORDS["reasons"], WORDS["titles"], WORDS["limits"]
AES_BUDGET = LIMITS["aes_blocks_per_game"]
AES_PAIRS_PER_CALL = LIMITS["aes_pairs_per_call"]
MAX_FIELD_BYTES = LIMITS["record_field_bytes"]
TRUNCATED_TAG_BYTES = 3

# The fields of an answer and their widths, in the order build_input() joins them.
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
    out = bytearray(len(parts[0]))
    for part in parts:
        for index, value in enumerate(part):
            out[index] ^= value
    return bytes(out)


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


def gcm_encrypt(key: bytes, nonce: bytes, aad: bytes, message: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, message, aad)


def gcm_decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes) -> bytes | None:
    if len(ciphertext) < 16:
        return None
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        return None


class GameError(Exception):
    """A broken rule. The game ends as an error: never a win, never a loss."""


@dataclass
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict = field(default_factory=dict)


def _is_bytes(value: object) -> bool:
    return isinstance(value, (bytes, bytearray, memoryview))


def parse_answer(kind: str, answer: object) -> dict[str, bytes]:
    """The page's answer rules: the joined byte string, or a dict with the named fields."""
    layout = LAYOUTS[kind]
    names = ", ".join(name for name, _width in layout)
    if _is_bytes(answer):
        data = bytes(memoryview(answer))
        expected = sum(width for _name, width in layout)
        if len(data) != expected:
            raise GameError(ERRORS["answer_length"].format(expected=expected, received=len(data)))
        parsed, offset = {}, 0
        for name, width in layout:
            parsed[name] = data[offset:offset + width]
            offset += width
        return parsed
    if not isinstance(answer, dict):
        raise GameError(ERRORS["answer_type"].format(fields=names))
    if set(answer) != {name for name, _width in layout}:
        raise GameError(ERRORS["record_fields"].format(fields=names))
    parsed = {}
    for name, _width in layout:
        value = answer[name]
        if not _is_bytes(value) or len(bytes(memoryview(value))) > MAX_FIELD_BYTES:
            raise GameError(ERRORS["record_value"].format(field=name))
        if name in ("key1", "key2") and len(bytes(memoryview(value))) != 16:
            raise GameError(ERRORS["record_key"].format(field=name))
        parsed[name] = bytes(memoryview(value))
    return parsed


class Game:
    """One fresh game. Its public values come from os.urandom."""

    def __init__(self, kind: str, parameters: dict[str, bytes] | None = None) -> None:
        if kind not in LAYOUTS:
            raise ValueError(f"unknown Challenge kind: {kind}")
        self.kind = kind
        self._aes_used = 0
        self._failure: GameError | None = None
        self._closed = False
        if parameters is not None:   # fixed values, for tests
            self._parameters = {name: bytes(value) for name, value in parameters.items()}
            return
        self._parameters = {"nonce": os.urandom(12)}
        if kind in ("gcm-two-keys", "cau-c1-two-keys"):
            self._parameters["key1"] = os.urandom(16)
            self._parameters["key2"] = os.urandom(16)
            while self._parameters["key2"] == self._parameters["key1"]:
                self._parameters["key2"] = os.urandom(16)
            self._parameters["aad"] = os.urandom(16)
        elif kind in ("cau-c1-ad", "cau-c4-ad"):
            self._parameters["key"] = os.urandom(16)
            self._parameters["message"] = os.urandom(16)

    def _check_open(self) -> None:
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(ERRORS["closed"])

    def _fail(self, message: str) -> None:
        """The first broken rule ends the game: every later call repeats it."""
        self._failure = GameError(message)
        raise self._failure

    def challenge(self, argument: object) -> dict[str, bytes | int]:
        """The public values of this game."""
        self._check_open()
        if argument is not None:
            self._fail(ERRORS["challenge_argument"])
        view: dict[str, bytes | int] = dict(self._parameters)
        view["tagBytes"] = TRUNCATED_TAG_BYTES if self.kind == "cau-c1-t24" else 16
        view["aesBudget"] = AES_BUDGET
        return view

    def aes(self, pairs: object) -> bytes:
        """AES-128 of each packed pair: 16 key bytes, then 16 block bytes."""
        self._check_open()
        if not _is_bytes(pairs):
            self._fail(ERRORS["aes_input"])
        data = bytes(memoryview(pairs))
        if not data or len(data) % 32 or len(data) > 32 * AES_PAIRS_PER_CALL:
            self._fail(ERRORS["aes_input"])
        count = len(data) // 32
        if self._aes_used + count > AES_BUDGET:
            self._fail(ERRORS["aes_budget"])
        self._aes_used += count
        return b"".join(_aes_block(data[at:at + 16], data[at + 16:at + 32]) for at in range(0, len(data), 32))

    def finish(self, answer: object) -> Outcome:
        """Judge the program's answer. An answer in the wrong format ends the game as an error."""
        self._check_open()
        try:
            parsed = parse_answer(self.kind, answer)
        except GameError as error:
            self._failure = error
            raise
        self._closed = True
        won, cmtd, cmt, reason = judge(self.kind, self._parameters, parsed)
        return Outcome(
            won=won,
            title=TITLES["won" if won else "lost"],
            detail=reason,
            record={"kind": self.kind, "aesBlocks": self._aes_used, "cmtd": cmtd, "cmt": cmt},
        )


def judge(kind: str, p: dict[str, bytes], a: dict[str, bytes]) -> tuple[bool, bool, bool, str]:
    """The page's checks, in the page's order: (won, cmtd, cmt, reason).

    cmtd is the decryption form of the commitment game and cmt the encryption form.
    """
    nonce = p["nonce"]
    if kind in ("gcm-two-keys", "cau-c1-two-keys"):
        if p["key1"] == p["key2"]:
            return False, False, False, REASONS["two_keys_equal"]
        opened, seal = (gcm_decrypt, gcm_encrypt) if kind == "gcm-two-keys" else (cau_c1_decrypt, cau_c1_encrypt)
        first = opened(p["key1"], nonce, p["aad"], a["c"])
        second = opened(p["key2"], nonce, p["aad"], a["c"])
        cmtd = first == a["m1"] and second == a["m2"]
        cmt = seal(p["key1"], nonce, p["aad"], a["m1"]) == a["c"] and seal(p["key2"], nonce, p["aad"], a["m2"]) == a["c"]
        if cmtd:
            reason = REASONS["two_keys_won"]
        elif first is None or second is None:
            reason = REASONS["two_keys_tag"].format(number=1 if first is None else 2)
        else:
            reason = REASONS["two_keys_message"]
        return cmtd, cmtd, cmt, reason
    if kind == "cau-c1-t24":
        if a["key1"] == a["key2"]:
            return False, False, False, REASONS["t24_equal"]
        short = TRUNCATED_TAG_BYTES
        cmtd = (cau_c1_decrypt(a["key1"], nonce, a["aad1"], a["c"], short) == a["m1"]
                and cau_c1_decrypt(a["key2"], nonce, a["aad2"], a["c"], short) == a["m2"])
        cmt = (cau_c1_encrypt(a["key1"], nonce, a["aad1"], a["m1"], short) == a["c"]
               and cau_c1_encrypt(a["key2"], nonce, a["aad2"], a["m2"], short) == a["c"])
        return cmtd, cmtd, cmt, REASONS["t24_won" if cmtd else "t24_lost"]
    if a["aad1"] == a["aad2"]:
        return False, False, False, REASONS["ad_equal"]
    seal, opened = (cau_c1_encrypt, cau_c1_decrypt) if kind == "cau-c1-ad" else (cau_c4_encrypt, cau_c4_decrypt)
    first = seal(p["key"], nonce, a["aad1"], p["message"])
    second = seal(p["key"], nonce, a["aad2"], p["message"])
    cmt = first == second
    cmtd = (opened(p["key"], nonce, a["aad1"], first) == p["message"]
            and opened(p["key"], nonce, a["aad2"], first) == p["message"])
    return cmt, cmtd, cmt, REASONS["ad_won" if cmt else "ad_lost"]
