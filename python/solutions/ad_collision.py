def build_input() -> bytes:
    import os

    public = oracle.challenge(None)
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

    h = int.from_bytes(oracle.aes(public["key"] + bytes(16)), "big")
    aad1 = os.urandom(32)
    delta1 = int.from_bytes(os.urandom(16), "big") | 1
    delta0 = multiply(delta1, inverse(h))
    aad2 = bytearray(aad1)
    for index, value in enumerate(delta0.to_bytes(16, "big")):
        aad2[index] ^= value
    for index, value in enumerate(delta1.to_bytes(16, "big")):
        aad2[16 + index] ^= value
    return aad1 + bytes(aad2)

