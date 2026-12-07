/**
 * CAU-C1 and CAU-C4 — Bellare and Hoang, "Efficient Schemes for Committing
 * Authenticated Encryption", EUROCRYPT 2022 (Master Catalog CL2697,
 * doi:10.1007/978-3-031-07085-3_29), Fig. 8 and §5, with HtE from §3.
 *
 * CAU-C1[AES, GHASH, tau] is GCM with one change to the tag:
 *     L = E_K(0^128)            (GCM's H)
 *     R = GHASH_L(A, C)
 *     V = pad(N) xor R          (pad(N) = N || 0^31 || 1, GCM's J0 for 96-bit N)
 *     S = E_K(V) xor V          (a Davies-Meyer feed-forward)
 *     T = S[1:tau]
 * The ciphertext body is exactly GCM's counter-mode body.
 *
 * CAU-C4 = HtE[CAU-C1, H]: derive a subkey from (K, N, A) and run CAU-C1 under
 * it with EMPTY associated data. This lab takes H(K, (N, A)) =
 * HMAC-SHA256 keyed by K over N || A, truncated to 128 bits. The paper writes
 * "HMAC-SHA256(K||N||A)[1:k]"; reading K as the HMAC key is this lab's choice.
 *
 * Commitment levels (CL2697 §3, WiC_l): CAU-C1 with tau = 128 is CMT-1
 * (Thm 5.1) but NOT CMT-3 — its tag sees A only through GHASH, whose collisions
 * anyone who knows K can solve for. That second fact is derived here and tested,
 * not quoted from the paper. CAU-C4 is CMT-4 (Thm 3.1).
 */
import { aesBlock, gcmStream, hmacSha256, j0For } from './aes'
import { BLOCK, xor } from './gf128'
import { ghashBlocks, lengthBlock, toBlocks } from './ghash'

export const CAU_FULL_TAG = 16

/** GHASH_H(A, C) with no padding blocks for empty inputs. */
export function ghashAC(H: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array {
  const blocks = [...(aad.length ? toBlocks(aad) : []), ...(ct.length ? toBlocks(ct) : []), lengthBlock(aad.length, ct.length)]
  return ghashBlocks(H, blocks)
}

/** GCM's counter-mode body: keystream from inc32(J0). */
async function body(key: Uint8Array, nonce: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const count = Math.ceil(data.length / BLOCK)
  const stream = await gcmStream(key, nonce, count + 1)
  const out = new Uint8Array(data.length)
  for (let i = 0; i < data.length; i++) out[i] = data[i] ^ stream[1 + Math.floor(i / BLOCK)][i % BLOCK]
  return out
}

/** The CAU-C1 tag S[1:tau] for ciphertext body C. */
export async function cauC1Tag(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array, tagBytes: number): Promise<Uint8Array> {
  const H = await aesBlock(key, new Uint8Array(BLOCK))
  const V = xor(j0For(nonce), ghashAC(H, aad, ct))
  const S = xor(await aesBlock(key, V), V)
  return S.slice(0, tagBytes)
}

export async function cauC1Encrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, msg: Uint8Array, tagBytes = CAU_FULL_TAG): Promise<Uint8Array> {
  const ct = await body(key, nonce, msg)
  const tag = await cauC1Tag(key, nonce, aad, ct, tagBytes)
  const out = new Uint8Array(ct.length + tagBytes)
  out.set(ct)
  out.set(tag, ct.length)
  return out
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

/** Returns the plaintext, or null if the tag does not verify. */
export async function cauC1Decrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ctWithTag: Uint8Array, tagBytes = CAU_FULL_TAG): Promise<Uint8Array | null> {
  if (ctWithTag.length < tagBytes) return null
  const ct = ctWithTag.slice(0, ctWithTag.length - tagBytes)
  const tag = ctWithTag.slice(ctWithTag.length - tagBytes)
  if (!equal(await cauC1Tag(key, nonce, aad, ct, tagBytes), tag)) return null
  return body(key, nonce, ct)
}

/** HtE's subkey: HMAC-SHA256 keyed by K over N || A, first 128 bits. */
export async function hteSubkey(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const msg = new Uint8Array(nonce.length + aad.length)
  msg.set(nonce)
  msg.set(aad, nonce.length)
  return (await hmacSha256(key, msg)).slice(0, 16)
}

export async function cauC4Encrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  return cauC1Encrypt(await hteSubkey(key, nonce, aad), nonce, new Uint8Array(0), msg)
}

export async function cauC4Decrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ctWithTag: Uint8Array): Promise<Uint8Array | null> {
  return cauC1Decrypt(await hteSubkey(key, nonce, aad), nonce, new Uint8Array(0), ctWithTag)
}
