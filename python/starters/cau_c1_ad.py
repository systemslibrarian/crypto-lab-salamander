def build_input() -> bytes:
    # Return aad1 || aad2, exactly 32 bytes each.
    public = oracle.challenge(None)
    return bytes(32) + bytes([1]) * 32

