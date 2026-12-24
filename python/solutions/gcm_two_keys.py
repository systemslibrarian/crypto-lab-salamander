def build_input() -> bytes:
    p = oracle.challenge(None)
    # GF(2^128) as GCM uses it: a block is a big integer, its first bit is the highest bit,
    # and the field's 1 is 0x80 00 ... 00. Adding two elements is XOR (^).
    def big(data: bytes) -> int:
        return int.from_bytes(data, 'big')

    def field_bytes(value: int) -> bytes:
        return value.to_bytes(16, 'big')

    reduction = 0xe1 << 120

    def multiply(x: int, y: int) -> int:  # NIST SP 800-38D, Algorithm 1
        z, v = 0, y
        for bit in range(127, -1, -1):
            if (x >> bit) & 1:
                z ^= v
            v = (v >> 1) ^ reduction if v & 1 else v >> 1
        return z

    def inverse(value: int) -> int:  # value to the power 2^128 - 2
        result, base, exponent = 1 << 127, value, (1 << 128) - 2
        while exponent:
            if exponent & 1:
                result = multiply(result, base)
            base = multiply(base, base)
            exponent >>= 1
        return result

    def square(value: int) -> int:
        return multiply(value, value)

    def cube(value: int) -> int:
        return multiply(square(value), value)

    def pack(pairs: list[tuple[bytes, bytes]]) -> bytes:
        return b''.join(key + block for key, block in pairs)

    def counter(nonce: bytes, number: int) -> bytes:
        return nonce + number.to_bytes(4, 'big')
    # For each key: H = E(0), the tag mask E(J0), and the keystream block E(J0 + 1).
    zero = bytes(16)
    j0, j1 = counter(p['nonce'], 1), counter(p['nonce'], 2)
    encrypted = oracle.aes(pack([
        (p['key1'], zero), (p['key1'], j0), (p['key1'], j1),
        (p['key2'], zero), (p['key2'], j0), (p['key2'], j1),
    ]))

    def block(index: int) -> bytes:
        return encrypted[16 * index:16 * index + 16]

    h1, mask1, stream1 = big(block(0)), big(block(1)), block(2)
    h2, mask2, stream2 = big(block(3)), big(block(4)), block(5)
    associated = big(p['aad'])
    lengths = (128 << 64) | 128  # 16 bytes of associated data and 16 of ciphertext, in bits
    # With one block A of associated data and one ciphertext block x, the GCM tag is
    #   T = A*H^3 + x*H^2 + lengths*H + E(J0).
    # T under key 1 = T under key 2 is a linear equation in x, so solve it for x.
    right = multiply(associated, cube(h1) ^ cube(h2)) ^ multiply(lengths, h1 ^ h2) ^ mask1 ^ mask2
    body_number = multiply(right, inverse(square(h1) ^ square(h2)))
    tag_number = multiply(associated, cube(h1)) ^ multiply(body_number, square(h1)) ^ multiply(lengths, h1) ^ mask1
    # Each key decrypts the shared block x with its own keystream.
    body = field_bytes(body_number)
    ciphertext = body + field_bytes(tag_number)
    message1 = xor(body, stream1)
    message2 = xor(body, stream2)
    return ciphertext + message1 + message2
