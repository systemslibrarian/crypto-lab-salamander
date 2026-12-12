import { describe, expect, it } from 'vitest'
import { aesBlock, gcmEncrypt, hashSubkey, gcmStream } from './aes'
import { fromHex, toHex } from './gf128'
import { gcmTag, ghashBlocks, ghashPolynomial, lengthBlock, toBlocks } from './ghash'

const hex = fromHex

/**
 * Known-answer tests from McGrew & Viega, "The Galois/Counter Mode of
 * Operation", Appendix B, Test Cases 1–3. SP 800-38D separately specifies the
 * standardized construction. These 96-bit-IV, empty-AAD vectors pin the field
 * convention and complete tag calculation to the original numbered examples.
 */
const KATS = [
  {
    name: 'Test Case 1 — empty plaintext',
    key: '00000000000000000000000000000000',
    iv: '000000000000000000000000',
    pt: '',
    ct: '',
    tag: '58e2fccefa7e3061367f1d57a4e7455a',
  },
  {
    name: 'Test Case 2 — single zero block',
    key: '00000000000000000000000000000000',
    iv: '000000000000000000000000',
    pt: '00000000000000000000000000000000',
    ct: '0388dace60b6a392f328c2b971b2fe78',
    tag: 'ab6e47d42cec13bdf53a67b21257bddf',
  },
  {
    name: 'Test Case 3 — 4 blocks, non-trivial key',
    key: 'feffe9928665731c6d6a8f9467308308',
    iv: 'cafebabefacedbaddecaf888',
    pt: 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255',
    ct: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985',
    tag: '4d5c2af327cd64a62cf35abd2ba6fab4',
  },
]

describe('GHASH / GCM tag — McGrew–Viega Appendix B known-answer tests', () => {
  it.each(KATS)('$name: hand-rolled tag matches the spec', async (kat) => {
    const key = hex(kat.key)
    const iv = hex(kat.iv)
    const ct = hex(kat.ct)
    const H = await hashSubkey(key)
    const [S] = await gcmStream(key, iv, 1) // E_K(J0)
    const tag = gcmTag(H, S, ct)
    expect(toHex(tag)).toBe(kat.tag)
  })

  it.each(KATS)('$name: hand-rolled ciphertext+tag matches WebCrypto', async (kat) => {
    const key = hex(kat.key)
    const iv = hex(kat.iv)
    const pt = hex(kat.pt)
    // WebCrypto reference: ct || tag
    const ref = await gcmEncrypt(key, iv, pt)
    const refCt = ref.slice(0, ref.length - 16)
    const refTag = ref.slice(ref.length - 16)
    expect(toHex(refCt)).toBe(kat.ct)
    expect(toHex(refTag)).toBe(kat.tag)
  })

  it('the polynomial form equals the iterated form', async () => {
    const H = await aesBlock(hex('feffe9928665731c6d6a8f9467308308'), new Uint8Array(16))
    const ct = hex('42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e')
    const blocks = [...toBlocks(ct), lengthBlock(0, ct.length)]
    expect(toHex(ghashPolynomial(H, blocks))).toBe(toHex(ghashBlocks(H, blocks)))
  })
})

/**
 * Associated-data cases for gcmTag. Test Case 4 is McGrew & Viega, Appendix B
 * (60-byte plaintext, 20-byte AAD). The GMAC case (empty plaintext, 16-byte
 * AAD) is the first PTlen=0, AADlen=128 entry of NIST CAVP gcmEncryptExtIV128;
 * both tags were also cross-checked with the Python `cryptography` package, and
 * each test below re-checks them against WebCrypto. The GMAC case pins the
 * empty-ciphertext-with-AAD layout that an extra zero block would break.
 */
const AAD_KATS = [
  {
    name: 'Test Case 4 — 60-byte plaintext, 20-byte AAD',
    key: 'feffe9928665731c6d6a8f9467308308',
    iv: 'cafebabefacedbaddecaf888',
    aad: 'feedfacedeadbeeffeedfacedeadbeefabaddad2',
    pt: 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
    ct: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091',
    tag: '5bc94fbc3221a5db94fae95ae7121a47',
  },
  {
    name: 'GMAC — empty plaintext, 16-byte AAD',
    key: '77be63708971c4e240d1cb79e8d77feb',
    iv: 'e0e00f19fed7ba0136a797f3',
    aad: '7a43ec1d9c0a5a78a0b16533a6213cab',
    pt: '',
    ct: '',
    tag: '209fcc8d3675ed938e9c7166709dd946',
  },
]

describe('GCM tag with associated data', () => {
  it.each(AAD_KATS)('$name: hand-rolled tag matches the vector and WebCrypto', async (kat) => {
    const key = hex(kat.key)
    const iv = hex(kat.iv)
    const aad = hex(kat.aad)
    const H = await hashSubkey(key)
    const [S] = await gcmStream(key, iv, 1)
    const tag = gcmTag(H, S, hex(kat.ct), aad)
    expect(toHex(tag)).toBe(kat.tag)

    const params = { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }
    const cryptoKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt'])
    const ref = new Uint8Array(await crypto.subtle.encrypt(params, cryptoKey, hex(kat.pt)))
    expect(toHex(ref.slice(0, ref.length - 16))).toBe(kat.ct)
    expect(toHex(ref.slice(ref.length - 16))).toBe(kat.tag)
  })
})
