def build_input() -> bytes:
    # Public parameters: nonce, key1, key2, aad, tagBytes, aesBudget.
    p = oracle.challenge(None)
    # oracle.aes(pairs) accepts packed 16-byte-key || 16-byte-block pairs.
    # Return exactly c || m1 || m2: 32 + 16 + 16 bytes. c is 16 ciphertext bytes, then the tag.
    ciphertext = bytes(32)
    message1 = bytes(16)
    message2 = bytes(16)
    return ciphertext + message1 + message2
