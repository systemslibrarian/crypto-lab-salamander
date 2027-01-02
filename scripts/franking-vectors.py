#!/usr/bin/env python3
"""Independent derivation of the franking exhibit's expected values.

No published test vectors exist for the franking flow itself (the Messenger
whitepaper and Grubbs-Lu-Ristenpart give the construction, not bytes), so the
expected values pinned in src/crypto/franking-vectors.json are derived here, in
Python, from the construction as the sources state it -- never from the
TypeScript implementation's output:

    K_f    random 256-bit franking key (fixed below)
    record marker "FRK1" || len(body) || body || K_f, zero-padded to 16 bytes
    C2     HMAC-SHA-256(K_f, record)                  (franking tag)
    C1     AES-GCM(K_r, nonce, record), empty AAD     (ciphertext || tag)
    md     len16(sender) || sender || len16(recipient) || recipient || u64be(ts)
    a      HMAC-SHA-256(K_FB, C2 || md)               (reporting tag)

HMAC comes from the standard library, AES-GCM from `cryptography`. The HMAC
primitive is first checked against RFC 4231 test cases 1-4, 6 and 7.

Usage:  python3 scripts/franking-vectors.py write   # regenerate the JSON
        python3 scripts/franking-vectors.py check   # fail if the JSON differs
"""
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OUT = Path(__file__).resolve().parent.parent / "src" / "crypto" / "franking-vectors.json"

# RFC 4231 Section 4, HMAC-SHA-256 rows (cases 1-4, 6, 7; case 5 is a truncation case).
RFC4231 = [
    ("0b" * 20, "4869205468657265", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    ("4a656665", "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    ("aa" * 20, "dd" * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    ("0102030405060708090a0b0c0d0e0f10111213141516171819", "cd" * 50,
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    ("aa" * 131, "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    ("aa" * 131, "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
]


def hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def record(body: bytes, kf: bytes) -> bytes:
    assert len(kf) == 32 and len(body) <= 64
    raw = b"FRK1" + bytes([len(body)]) + body + kf
    return raw + bytes(-len(raw) % 16)


def context(sender: str, recipient: str, ts: int) -> bytes:
    s, r = sender.encode(), recipient.encode()
    return struct.pack(">H", len(s)) + s + struct.pack(">H", len(r)) + r + struct.pack(">Q", ts)


def derive() -> dict:
    for key, data, mac in RFC4231:
        assert hmac256(bytes.fromhex(key), bytes.fromhex(data)).hex() == mac, "RFC 4231 row failed"

    cases = []
    inputs = [
        # (name, text, kf, kr, kfb, nonce, sender, recipient, ts)
        ("short", "I will find you", bytes(range(32)), bytes(range(0x40, 0x50)),
         bytes(range(0x80, 0xA0)), bytes(range(0xC0, 0xCC)), "alice", "bob", 1483228800),
        # A 40-byte body, the panel's maximum, so the record spans five blocks.
        ("forty-byte", "franking binds reports to this message!!", bytes([0x5A] * 32), bytes([0x3C] * 16),
         bytes([0xA5] * 32), bytes([0x01] * 12), "mallory", "bob", 1500000000),
    ]
    for name, text, kf, kr, kfb, nonce, sender, recipient, ts in inputs:
        body = text.encode()
        rec = record(body, kf)
        c2 = hmac256(kf, rec)
        c1 = AESGCM(kr).encrypt(nonce, rec, None)
        md = context(sender, recipient, ts)
        a = hmac256(kfb, c2 + md)
        altered = record((text + " (edited)").encode(), kf)
        a_altered = hmac256(kfb, hmac256(kf, altered) + md)
        md_impostor = context(sender + "-impostor", recipient, ts)
        a_impostor = hmac256(kfb, c2 + md_impostor)
        assert a_altered != a and a_impostor != a
        cases.append({
            "name": name,
            "text": text,
            "kf": kf.hex(), "kr": kr.hex(), "kFb": kfb.hex(), "nonce": nonce.hex(),
            "context": {"sender": sender, "recipient": recipient, "timestamp": ts},
            "record": rec.hex(), "c2": c2.hex(), "c1": c1.hex(), "md": md.hex(), "a": a.hex(),
            "aForAlteredMessage": a_altered.hex(), "aForImpostorContext": a_impostor.hex(),
        })
    return {
        "source": "scripts/franking-vectors.py (Python hmac/hashlib and cryptography AESGCM); not from the TypeScript implementation",
        "rfc4231": [{"key": k, "data": d, "hmacSha256": m} for k, d, m in RFC4231],
        "cases": cases,
    }


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    text = json.dumps(derive(), indent=2) + "\n"
    if mode == "write":
        OUT.write_text(text)
        print(f"wrote {OUT}")
        return 0
    if OUT.read_text() != text:
        print(f"{OUT} differs from the independent derivation; run: python3 scripts/franking-vectors.py write", file=sys.stderr)
        return 1
    print(f"franking vectors: {len(derive()['cases'])} cases and {len(RFC4231)} RFC 4231 rows match the independent derivation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
