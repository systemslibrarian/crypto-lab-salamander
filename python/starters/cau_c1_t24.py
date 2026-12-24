def build_input() -> bytes:
    # Public parameters: nonce, tagBytes, aesBudget. You choose both keys and AADs.
    p = oracle.challenge(None)
    # Return key1 || key2 || aad1 || aad2 || c || m1 || m2.
    # Widths are 16, 16, 16, 16, 19, 16, 16 bytes (115 total).
    key1, key2 = bytes(16), bytes([1]) * 16
    aad1 = aad2 = bytes(16)
    ciphertext = bytes(16 + p['tagBytes'])
    message1 = message2 = bytes(16)
    return key1 + key2 + aad1 + aad2 + ciphertext + message1 + message2
