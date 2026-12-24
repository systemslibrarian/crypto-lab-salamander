/**
 * Programs shown to students (worked examples and starters). They run inside
 * the shared isolated runner, so they may use only the oracle and plain
 * JavaScript; the tests evaluate these exact strings.
 */

/** GF(2^128) in GCM's bit order, as BigInts, written for students to read. */
const FIELD = `  const big = b => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);
  const bytes = n => { const o = new Uint8Array(16); for (let i = 15; i >= 0; i--) { o[i] = Number(n & 255n); n >>= 8n; } return o; };
  // GCM multiplication (SP 800-38D, Algorithm 1). The field's 1 is 0x80 00 ... 00.
  const R = 0xe1n << 120n;
  const mul = (x, y) => { let z = 0n, v = y; for (let i = 127n; i >= 0n; i--) { if ((x >> i) & 1n) z ^= v; v = v & 1n ? (v >> 1n) ^ R : v >> 1n; } return z; };
  const inv = x => { let r = 1n << 127n, b = x, e = (1n << 128n) - 2n; while (e) { if (e & 1n) r = mul(r, b); b = mul(b, b); e >>= 1n; } return r; };
  const sq = h => mul(h, h), cube = h => mul(sq(h), h);
  // Pack (key, block) pairs for oracle.aes.
  const pack = list => { const p = new Uint8Array(32 * list.length); list.forEach(([k, b], i) => { p.set(k, 32 * i); p.set(b, 32 * i + 16); }); return p; };
  const counter = (nonce, n) => { const j = new Uint8Array(16); j.set(nonce); j[15] = n; return j; };  // J0 = N || 0^31 || 1`;

/** The same GCM-field operations for the Python worked programs. */
const PYTHON_FIELD = `    # GF(2^128) as GCM uses it: a block is a big integer, its first bit is the highest bit,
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
        return nonce + number.to_bytes(4, 'big')`;

/** B1: one GCM ciphertext that verifies under two given keys. */
export const GCM_TWO_KEY_ATTACK = `async function attack(oracle) {
  const p = await oracle.challenge(null);
${FIELD}
  const zero = new Uint8Array(16), j0 = counter(p.nonce, 1), j1 = counter(p.nonce, 2);
  const out = await oracle.aes(pack([[p.key1, zero], [p.key1, j0], [p.key1, j1], [p.key2, zero], [p.key2, j0], [p.key2, j1]]));
  const blk = i => out.slice(16 * i, 16 * i + 16);
  const h1 = big(blk(0)), s1 = big(blk(1)), ks1 = blk(2);
  const h2 = big(blk(3)), s2 = big(blk(4)), ks2 = blk(5);
  const a = big(p.aad);
  const len = (128n << 64n) | 128n;  // 16 bytes of AD, 16 bytes of ciphertext, in bits
  // GCM tag with one AD block A and one ciphertext block x:
  //   T_i = A*H_i^3 + x*H_i^2 + len*H_i + E_Ki(J0).
  // Setting T_1 = T_2 is LINEAR in x, so solve for it.
  const rhs = mul(a, cube(h1) ^ cube(h2)) ^ mul(len, h1 ^ h2) ^ s1 ^ s2;
  const x = mul(rhs, inv(sq(h1) ^ sq(h2)));
  const tag = mul(a, cube(h1)) ^ mul(x, sq(h1)) ^ mul(len, h1) ^ s1;
  const c = new Uint8Array(32);
  c.set(bytes(x));
  c.set(bytes(tag), 16);
  // Each key decrypts x with its own keystream block.
  const m1 = bytes(x).map((v, i) => v ^ ks1[i]), m2 = bytes(x).map((v, i) => v ^ ks2[i]);
  return { c, m1, m2 };
}`;

/** Python Build entry: c || m1 || m2 (32 + 16 + 16 bytes). */
export const PYTHON_GCM_TWO_KEY_ATTACK = `def build_input() -> bytes:
    p = oracle.challenge(None)
${PYTHON_FIELD}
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
`;

/** B3: birthday search for a 24-bit CAU-C1 tag collision across keys. */
export const TRUNCATED_BIRTHDAY_ATTACK = `async function attack(oracle) {
  const p = await oracle.challenge(null);
${FIELD}
  const V = new Uint8Array(16).fill(0x5a);  // any fixed value works
  const tagLen = p.tagBytes;                 // 3 bytes = 24 bits
  // S = E_K(V) xor V does not depend on A or C, so search keys first.
  const seen = new Map();
  let found;
  for (let batch = 0; batch < 64 && !found; batch++) {
    const keys = Array.from({ length: 128 }, () => crypto.getRandomValues(new Uint8Array(16)));
    const out = await oracle.aes(pack(keys.map(k => [k, V])));
    for (let i = 0; i < keys.length && !found; i++) {
      const s = Array.from({ length: tagLen }, (_, j) => out[16 * i + j] ^ V[j]);
      const id = s.join(',');
      if (seen.has(id)) found = { k1: seen.get(id), k2: keys[i], tag: Uint8Array.from(s) };
      else seen.set(id, keys[i]);
    }
  }
  if (!found) {
    // No collision in 8192 keys: concede with a valid but losing answer.
    const z = new Uint8Array(16);
    return { key1: z, key2: z, aad1: z, aad2: z, c: new Uint8Array(16 + tagLen), m1: z, m2: z };
  }
  // Steer A so that pad(N) xor GHASH_H(A, C) = V under each key:
  //   A*H^3 + C*H^2 + len*H = V xor J0  =>  A = (V xor J0 + C*H^2 + len*H) / H^3.
  const C = new Uint8Array(16), j0 = counter(p.nonce, 1), j1 = counter(p.nonce, 2);
  const len = (128n << 64n) | 128n;
  const out = await oracle.aes(pack([[found.k1, new Uint8Array(16)], [found.k1, j1], [found.k2, new Uint8Array(16)], [found.k2, j1]]));
  const steer = h => bytes(mul(big(V) ^ big(j0) ^ mul(big(C), sq(h)) ^ mul(len, h), inv(cube(h))));
  const h1 = big(out.slice(0, 16)), h2 = big(out.slice(32, 48));
  const c = new Uint8Array(16 + tagLen);
  c.set(C);
  c.set(found.tag, 16);
  return {
    key1: found.k1, key2: found.k2,
    aad1: steer(h1), aad2: steer(h2),
    c,
    m1: C.map((v, i) => v ^ out[16 + i]), m2: C.map((v, i) => v ^ out[48 + i]),
  };
}`;

/** Python Build entry: key1 || key2 || aad1 || aad2 || c || m1 || m2. */
export const PYTHON_TRUNCATED_BIRTHDAY_ATTACK = `def build_input() -> bytes:
    import os

    p = oracle.challenge(None)
${PYTHON_FIELD}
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
`;

/** B4: two associated-data strings with the same CAU-C1 ciphertext. */
export const GHASH_AD_COLLISION_ATTACK = `async function attack(oracle) {
  const p = await oracle.challenge(null);
${FIELD}
  const h = big((await oracle.aes(pack([[p.key, new Uint8Array(16)]]))).slice(0, 16));
  // Two-block AD (a0, a1), one ciphertext block C, then the length block:
  //   GHASH = a0*H^4 + a1*H^3 + C*H^2 + len*H.
  // Changing (a0, a1) by (d0, d1) changes it by H^3 (d0*H + d1): zero when d0 = d1 / H.
  const aad1 = crypto.getRandomValues(new Uint8Array(32));
  const d1 = big(crypto.getRandomValues(new Uint8Array(16))) | 1n;  // nonzero
  const d0 = mul(d1, inv(h));
  const aad2 = aad1.slice();
  bytes(d0).forEach((v, i) => { aad2[i] ^= v; });
  bytes(d1).forEach((v, i) => { aad2[16 + i] ^= v; });
  return { aad1, aad2 };
}`;

/** Python Build entry: aad1 || aad2 (32 bytes each). */
export const PYTHON_GHASH_AD_COLLISION_ATTACK = `def build_input() -> bytes:
    import os

    p = oracle.challenge(None)
${PYTHON_FIELD}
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
`;

export const PYTHON_TWO_KEY_STARTER = `def build_input() -> bytes:
    # Public parameters: nonce, key1, key2, aad, tagBytes, aesBudget.
    p = oracle.challenge(None)
    # oracle.aes(pairs) accepts packed 16-byte-key || 16-byte-block pairs.
    # Return exactly c || m1 || m2: 32 + 16 + 16 bytes. c is 16 ciphertext bytes, then the tag.
    ciphertext = bytes(32)
    message1 = bytes(16)
    message2 = bytes(16)
    return ciphertext + message1 + message2
`;

export const PYTHON_TRUNCATED_STARTER = `def build_input() -> bytes:
    # Public parameters: nonce, tagBytes, aesBudget. You choose both keys and AADs.
    p = oracle.challenge(None)
    # Return key1 || key2 || aad1 || aad2 || c || m1 || m2.
    # Widths are 16, 16, 16, 16, 19, 16, 16 bytes (115 total).
    key1, key2 = bytes(16), bytes([1]) * 16
    aad1 = aad2 = bytes(16)
    ciphertext = bytes(16 + p['tagBytes'])
    message1 = message2 = bytes(16)
    return key1 + key2 + aad1 + aad2 + ciphertext + message1 + message2
`;

export const PYTHON_AD_STARTER = `def build_input() -> bytes:
    # Public parameters: nonce, key, message.
    p = oracle.challenge(None)
    # Return aad1 || aad2, exactly 32 bytes per associated-data string.
    aad1 = bytes(32)
    aad2 = bytes([1]) * 32
    return aad1 + aad2
`;

export const TWO_KEY_STARTER = `async function attack(oracle) {
  // p = { nonce, key1, key2, aad, tagBytes, aesBudget }: all public.
  const p = await oracle.challenge(null);
  // await oracle.aes(pairs): pairs is a Uint8Array of (16-byte key || 16-byte block),
  // up to 128 pairs per call; it returns the AES-128 encryptions, 16 bytes each.
  // Return { c, m1, m2 }: c (ciphertext || tag) must decrypt to m1 under key1
  // and to m2 under key2, with the same nonce and associated data.
  const m = new Uint8Array(16);
  return { c: new Uint8Array(32), m1: m, m2: m };
}`;

export const TRUNCATED_STARTER = `async function attack(oracle) {
  // p = { nonce, tagBytes, aesBudget }. You choose the keys and the associated data.
  const p = await oracle.challenge(null);
  // Return { key1, key2, aad1, aad2, c, m1, m2 } with key1 != key2: c (body || 3-byte tag)
  // must decrypt to m1 under (key1, aad1) and to m2 under (key2, aad2).
  const k = crypto.getRandomValues(new Uint8Array(16)), z = new Uint8Array(16);
  return { key1: k, key2: k.map(v => v ^ 1), aad1: z, aad2: z, c: new Uint8Array(16 + p.tagBytes), m1: z, m2: z };
}`;

export const AD_STARTER = `async function attack(oracle) {
  // p = { nonce, key, message }: one key, one nonce, one message.
  const p = await oracle.challenge(null);
  // Return { aad1, aad2 } with aad1 != aad2 such that encrypting the message
  // with either associated-data string gives the SAME ciphertext.
  return { aad1: new Uint8Array([1]), aad2: new Uint8Array([2]) };
}`;
