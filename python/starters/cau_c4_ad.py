def build_input() -> bytes:
    # Public parameters: nonce, key, message.
    p = oracle.challenge(None)
    # Return aad1 || aad2, exactly 32 bytes per associated-data string.
    aad1 = bytes(32)
    aad2 = bytes([1]) * 32
    return aad1 + aad2
