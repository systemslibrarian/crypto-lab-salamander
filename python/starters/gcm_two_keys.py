def build_input() -> bytes:
    # Public parameters: nonce, key1, key2, aad, tagBytes, aesBudget.
    public = oracle.challenge(None)
    # oracle.aes(pairs) accepts packed 16-byte-key || 16-byte-block pairs.
    # Return c || m1 || m2: exactly 32 + 16 + 16 bytes.
    ciphertext = bytes(32)
    message1 = bytes(16)
    message2 = bytes(16)
    return ciphertext + message1 + message2

