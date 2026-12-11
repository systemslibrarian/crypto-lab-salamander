def build_input() -> bytes:
    # This control has the same interface and serialization as cau_c1_ad.py.
    public = oracle.challenge(None)
    return bytes(32) + bytes([1]) * 32

