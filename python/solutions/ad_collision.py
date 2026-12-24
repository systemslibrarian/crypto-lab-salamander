def build_input() -> bytes:
    import os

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
    h = big(oracle.aes(pack([(p['key'], bytes(16))]))[0:16])
    # With two blocks (a0, a1) of associated data, GHASH = a0*H^4 + a1*H^3 + (the rest).
    # Changing them by (delta0, delta1) changes GHASH by H^3 * (delta0*H + delta1),
    # which is zero when delta0 = delta1 / H.
    aad1 = os.urandom(32)
    delta1 = big(os.urandom(16)) | 1
    delta0 = multiply(delta1, inverse(h))
    aad2 = bytearray(aad1)
    for index, value in enumerate(field_bytes(delta0)):
        aad2[index] ^= value
    for index, value in enumerate(field_bytes(delta1)):
        aad2[16 + index] ^= value
    return aad1 + bytes(aad2)
