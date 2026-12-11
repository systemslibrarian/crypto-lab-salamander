def build_input() -> bytes:
    # This control has the same interface and serialization as gcm_two_keys.py.
    public = oracle.challenge(None)
    ciphertext = bytes(32)
    message1 = bytes(16)
    message2 = bytes(16)
    return ciphertext + message1 + message2

