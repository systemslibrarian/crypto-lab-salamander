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
    # The tag is the start of S = E_K(V) XOR V. With V fixed, S depends only on the key,
    # so try random keys until two of them give the same 3 bytes.
    target = bytes([0x5a]) * 16  # V: any fixed block works
    tag_bytes = p['tagBytes']
    seen: dict[bytes, bytes] = {}
    found = None
    for _ in range(64):
        keys = [os.urandom(16) for _ in range(128)]
        encrypted = oracle.aes(pack([(key, target) for key in keys]))
        for index, key in enumerate(keys):
            value = xor(encrypted[16 * index:16 * index + tag_bytes], target[:tag_bytes])
            if value in seen:
                found = (seen[value], key, value)
                break
            seen[value] = key
        if found is not None:
            break
    if found is None:  # no match in 8,192 keys: return a valid answer that loses
        zero = bytes(16)
        return zero + zero + zero + zero + bytes(16 + tag_bytes) + zero + zero

    key1, key2, tag = found
    body = bytes(16)
    j0, j1 = counter(p['nonce'], 1), counter(p['nonce'], 2)
    encrypted = oracle.aes(pack([
        (key1, bytes(16)), (key1, j1),
        (key2, bytes(16)), (key2, j1),
    ]))
    h1, stream1 = big(encrypted[0:16]), encrypted[16:32]
    h2, stream2 = big(encrypted[32:48]), encrypted[48:64]
    lengths = (128 << 64) | 128

    # Choose A so that J0 XOR GHASH = V under this key:
    #   A*H^3 + body*H^2 + lengths*H = V XOR J0, solved for A.
    def steer(h: int) -> bytes:
        numerator = big(target) ^ big(j0) ^ multiply(big(body), square(h)) ^ multiply(lengths, h)
        return field_bytes(multiply(numerator, inverse(cube(h))))

    aad1, aad2 = steer(h1), steer(h2)
    ciphertext = body + tag
    message1, message2 = xor(body, stream1), xor(body, stream2)
    return key1 + key2 + aad1 + aad2 + ciphertext + message1 + message2
