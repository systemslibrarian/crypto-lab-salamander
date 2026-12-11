def build_input() -> bytes:
    import os

    public = oracle.challenge(None)
    reduction = 0xE1 << 120

    def big(data: bytes) -> int:
        return int.from_bytes(data, "big")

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

    square = lambda value: multiply(value, value)
    cube = lambda value: multiply(square(value), value)
    target = bytes([0x5A]) * 16
    seen: dict[bytes, bytes] = {}
    found = None
    for _ in range(64):
        keys = [os.urandom(16) for _ in range(128)]
        encrypted = oracle.aes(pack([(key, target) for key in keys]))
        for index, key in enumerate(keys):
            tag = xor(encrypted[16 * index:16 * index + 3], target[:3])
            if tag in seen:
                found = seen[tag], key, tag
                break
            seen[tag] = key
        if found:
            break
    if not found:
        return bytes(115)
    key1, key2, tag = found
    body = bytes(16)
    j0, j1 = public["nonce"] + (1).to_bytes(4, "big"), public["nonce"] + (2).to_bytes(4, "big")
    encrypted = oracle.aes(pack([(key1, bytes(16)), (key1, j1), (key2, bytes(16)), (key2, j1)]))
    h1, stream1 = big(encrypted[:16]), encrypted[16:32]
    h2, stream2 = big(encrypted[32:48]), encrypted[48:64]
    lengths = (128 << 64) | 128

    def steer(hash_key: int) -> bytes:
        value = big(target) ^ big(j0) ^ multiply(big(body), square(hash_key)) ^ multiply(lengths, hash_key)
        return multiply(value, inverse(cube(hash_key))).to_bytes(16, "big")

    aad1, aad2 = steer(h1), steer(h2)
    return key1 + key2 + aad1 + aad2 + body + tag + xor(body, stream1) + xor(body, stream2)

