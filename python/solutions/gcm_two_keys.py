def build_input() -> bytes:
    public = oracle.challenge(None)

    def big(data: bytes) -> int:
        return int.from_bytes(data, "big")

    reduction = 0xE1 << 120

    def multiply(left: int, right: int) -> int:
        result, value = 0, right
        for bit in range(127, -1, -1):
            if (left >> bit) & 1:
                result ^= value
            value = (value >> 1) ^ reduction if value & 1 else value >> 1
        return result

    def inverse(value: int) -> int:
        result, base, exponent = 1 << 127, value, (1 << 128) - 2
        while exponent:
            if exponent & 1:
                result = multiply(result, base)
            base = multiply(base, base)
            exponent >>= 1
        return result

    def pack(pairs: list[tuple[bytes, bytes]]) -> bytes:
        return b"".join(key + block for key, block in pairs)

    zero = bytes(16)
    j0, j1 = public["nonce"] + (1).to_bytes(4, "big"), public["nonce"] + (2).to_bytes(4, "big")
    encrypted = oracle.aes(pack([
        (public["key1"], zero), (public["key1"], j0), (public["key1"], j1),
        (public["key2"], zero), (public["key2"], j0), (public["key2"], j1),
    ]))
    block = lambda index: encrypted[16 * index:16 * index + 16]
    h1, mask1, stream1 = big(block(0)), big(block(1)), block(2)
    h2, mask2, stream2 = big(block(3)), big(block(4)), block(5)
    square = lambda value: multiply(value, value)
    cube = lambda value: multiply(square(value), value)
    associated = big(public["aad"])
    lengths = (128 << 64) | 128
    right = multiply(associated, cube(h1) ^ cube(h2)) ^ multiply(lengths, h1 ^ h2) ^ mask1 ^ mask2
    body_number = multiply(right, inverse(square(h1) ^ square(h2)))
    tag_number = multiply(associated, cube(h1)) ^ multiply(body_number, square(h1)) ^ multiply(lengths, h1) ^ mask1
    body = body_number.to_bytes(16, "big")
    ciphertext = body + tag_number.to_bytes(16, "big")
    return ciphertext + xor(body, stream1) + xor(body, stream2)

