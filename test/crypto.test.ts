import { describe, expect, it } from 'vitest'
import { utf8ToBytes } from '@noble/hashes/utils'
import {
  KEY_BYTES,
  canonicalBlobAad,
  canonicalRelayKeyAad,
  decodeRelayBox,
  decodeSealedBox,
  deriveBlobKey,
  deriveChunkKey,
  encodeRelayBox,
  encodeSealedBox,
  generateMasterKey,
  generateInboxKeypair,
  generateRecoveryPhrase,
  isValidRecoveryPhrase,
  kekFromPhrase,
  openFromInbox,
  openBlob,
  openChunk,
  sealToInbox,
  sealBlob,
  sealChunk,
  unwrapInboxKey,
  unwrapMasterKey,
  wrapInboxKey,
  wrapMasterKey,
} from '../src/index.js'

const PARAMS = { typeId: 'steps', dayBucket: '2026-07-05', schemaVersion: 1 }
const HEADER = utf8ToBytes(
  JSON.stringify({ schemaVersion: 1, typeId: 'steps', dayBucket: '2026-07-05' }),
)
const BODY = utf8ToBytes(JSON.stringify({ schemaVersion: 1, entries: [{ value: 8400 }] }))

// Fixed vector: HKDF derivation must never change silently, or every existing
// vault becomes unreadable. If this test breaks, that is a vault-breaking
// change requiring a migration, not a test update.
const FIXED_MK = new Uint8Array(32).fill(7)
const EXPECTED_DK_HEX =
  'fbaab9ab46ccaff257a0a7c86655fee7e64cfa297795b46183a822eedc3d1bc0'
const BLOB_ID = '018f4a2e-0000-7000-8000-0000000000aa'
const EXPECTED_BK_HEX =
  '8c94f6de0bd88ef6393eb1b0ca448b2b22dc1cd2881c064164579a331a4a2dc8'

const textEncoder = new TextEncoder()

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('invalid hex')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

describe('key derivation (Spec 7.1)', () => {
  it('matches the committed HKDF vector', () => {
    const dk = deriveChunkKey(FIXED_MK, PARAMS)
    const hex = Array.from(dk, (b) => b.toString(16).padStart(2, '0')).join('')
    expect(hex).toBe(EXPECTED_DK_HEX)
  })

  it('is deterministic and domain-separated', () => {
    const mk = generateMasterKey()
    expect(deriveChunkKey(mk, PARAMS)).toEqual(deriveChunkKey(mk, PARAMS))
    expect(deriveChunkKey(mk, { ...PARAMS, dayBucket: '2026-07-06' })).not.toEqual(
      deriveChunkKey(mk, PARAMS),
    )
    expect(deriveChunkKey(mk, { ...PARAMS, typeId: 'weight' })).not.toEqual(
      deriveChunkKey(mk, PARAMS),
    )
    expect(deriveChunkKey(mk, { ...PARAMS, schemaVersion: 2 })).not.toEqual(
      deriveChunkKey(mk, PARAMS),
    )
  })

  it('rejects delimiter injection in derivation params', () => {
    const mk = generateMasterKey()
    expect(() => deriveChunkKey(mk, { ...PARAMS, typeId: 'a|b' })).toThrow()
  })
})

describe('chunk seal/open (Spec 7.1)', () => {
  it('round-trips', () => {
    const mk = generateMasterKey()
    const box = sealChunk(mk, PARAMS, HEADER, BODY)
    expect(openChunk(mk, PARAMS, HEADER, box)).toEqual(BODY)
  })

  it('fails on a flipped ciphertext bit', () => {
    const mk = generateMasterKey()
    const box = sealChunk(mk, PARAMS, HEADER, BODY)
    box.ciphertext[0]! ^= 0x01
    expect(() => openChunk(mk, PARAMS, HEADER, box)).toThrow()
  })

  it('fails on a swapped header (AAD binding)', () => {
    const mk = generateMasterKey()
    const box = sealChunk(mk, PARAMS, HEADER, BODY)
    const swappedHeader = utf8ToBytes(
      JSON.stringify({ schemaVersion: 1, typeId: 'steps', dayBucket: '2026-07-06' }),
    )
    expect(() => openChunk(mk, PARAMS, swappedHeader, box)).toThrow()
  })

  it('fails with the wrong key', () => {
    const box = sealChunk(generateMasterKey(), PARAMS, HEADER, BODY)
    expect(() => openChunk(generateMasterKey(), PARAMS, HEADER, box)).toThrow()
  })

  it('nonces never repeat across seals', () => {
    const mk = generateMasterKey()
    const a = sealChunk(mk, PARAMS, HEADER, BODY)
    const b = sealChunk(mk, PARAMS, HEADER, BODY)
    expect(a.nonce).not.toEqual(b.nonce)
  })
})

describe('blob seal/open (Overview E4)', () => {
  it('matches the committed HKDF vector', () => {
    const bk = deriveBlobKey(FIXED_MK, { blobId: BLOB_ID })
    const hex = Array.from(bk, (b) => b.toString(16).padStart(2, '0')).join('')
    expect(hex).toBe(EXPECTED_BK_HEX)
  })

  it('uses canonical blob AAD with fixed key order', () => {
    expect(new TextDecoder().decode(canonicalBlobAad(BLOB_ID))).toBe(
      `{"schemaVersion":1,"blobId":"${BLOB_ID}"}`,
    )
  })

  it('round-trips', () => {
    const mk = generateMasterKey()
    const box = sealBlob(mk, { blobId: BLOB_ID }, BODY)
    expect(openBlob(mk, { blobId: BLOB_ID }, box)).toEqual(BODY)
  })

  it('fails on a flipped nonce bit', () => {
    const mk = generateMasterKey()
    const box = sealBlob(mk, { blobId: BLOB_ID }, BODY)
    box.nonce[0]! ^= 0x01
    expect(() => openBlob(mk, { blobId: BLOB_ID }, box)).toThrow()
  })

  it('fails on a flipped ciphertext bit', () => {
    const mk = generateMasterKey()
    const box = sealBlob(mk, { blobId: BLOB_ID }, BODY)
    box.ciphertext[0]! ^= 0x01
    expect(() => openBlob(mk, { blobId: BLOB_ID }, box)).toThrow()
  })

  it('fails on a swapped blob id', () => {
    const mk = generateMasterKey()
    const box = sealBlob(mk, { blobId: BLOB_ID }, BODY)
    expect(() =>
      openBlob(mk, { blobId: '018f4a2e-0000-7000-8000-0000000000ab' }, box),
    ).toThrow()
  })

  it('rejects malformed blob ids', () => {
    const mk = generateMasterKey()
    expect(() => deriveBlobKey(mk, { blobId: 'not-a-uuid' })).toThrow()
    expect(() =>
      deriveBlobKey(mk, { blobId: '018f4a2e-0000-7000-8000-0000000000aa|x' }),
    ).toThrow()
  })
})

describe('recovery phrase (Spec 7.2)', () => {
  it('generates a valid 12-word phrase', () => {
    const phrase = generateRecoveryPhrase()
    expect(phrase.split(' ')).toHaveLength(12)
    expect(isValidRecoveryPhrase(phrase)).toBe(true)
  })

  it('wrap and unwrap recovers the exact master key', () => {
    const mk = generateMasterKey()
    const phrase = generateRecoveryPhrase()
    const wrapped = wrapMasterKey(mk, kekFromPhrase(phrase))
    // KEK re-derived independently, as on a fresh device
    expect(unwrapMasterKey(wrapped, kekFromPhrase(phrase))).toEqual(mk)
  })

  it('tolerates whitespace and case sloppiness in the typed phrase', () => {
    const phrase = generateRecoveryPhrase()
    const sloppy = `  ${phrase.toUpperCase().split(' ').join('   ')}  `
    expect(kekFromPhrase(sloppy)).toEqual(kekFromPhrase(phrase))
  })

  it('wrong phrase fails to unwrap', () => {
    const wrapped = wrapMasterKey(generateMasterKey(), kekFromPhrase(generateRecoveryPhrase()))
    expect(() => unwrapMasterKey(wrapped, kekFromPhrase(generateRecoveryPhrase()))).toThrow()
  })

  it('rejects an invalid phrase outright', () => {
    expect(isValidRecoveryPhrase('not a real bip39 phrase at all twelve words go here now')).toBe(
      false,
    )
    expect(() => kekFromPhrase('nope nope nope')).toThrow()
  })
})

describe('wire encoding', () => {
  it('sealed box survives base64 round-trip end to end', () => {
    const mk = generateMasterKey()
    const encoded = encodeSealedBox(sealChunk(mk, PARAMS, HEADER, BODY))
    expect(openChunk(mk, PARAMS, HEADER, decodeSealedBox(encoded))).toEqual(BODY)
  })

  it('rejects truncated boxes', () => {
    expect(() => decodeSealedBox('AAAA')).toThrow()
  })

  it('master key is always 32 bytes', () => {
    expect(generateMasterKey()).toHaveLength(KEY_BYTES)
  })
})

describe('relay sealed boxes (Money Spec 6.1)', () => {
  const inboxSk = hexToBytes('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20')
  const inboxPk = hexToBytes('07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c')
  const header = textEncoder.encode(
    JSON.stringify({
      schemaVersion: 1,
      outboxId: '018f4a2e-0000-7000-8000-0000000000bb',
      itemId: 'item-test-1',
      kind: 'transactions',
      createdAtUtc: '2026-07-08T01:02:03Z',
    }),
  )
  const plaintext = textEncoder.encode(
    JSON.stringify({
      schemaVersion: 1,
      itemId: 'item-test-1',
      fetchedAtUtc: '2026-07-08T01:02:03Z',
      data: { merchant: 'CANARY_MERCHANT_9f3e', amount: 77317 },
    }),
  )
  const encodedVector =
    'VxR2nRFr92Q2rnS8eT0sMK0ZA8WaxSc4BcfiaYtBDDbJysvMzc7P0NHS09TV1tfY2drb3N3e3+Dz1uyHT+gLK8mkr2uqKOACCsvLc7YhpsjBm51x7yDq7ezy7FWtcRt3ykWPI9qCr91GUBIt2CWC/XHM8lrsD4JziDaIoMZBPk/BYvzQN5L0HGLPz8XvES5wG0Z9/D0gaCjfCEiW8OADtQeCOWCW6M8fBHC11N7Lx3c9PlYkPRM2g2csl4okfVa4PmHm6PpHoGeccoojZL5mxtvc'

  it('opens the committed relay-box vector', () => {
    const box = decodeRelayBox(encodedVector)
    expect(openFromInbox(inboxSk, header, box)).toEqual(plaintext)
    expect(encodeRelayBox(box)).toBe(encodedVector)
  })

  it('round-trips with fresh ephemeral keys and nonces', () => {
    const pair = generateInboxKeypair()
    const box = sealToInbox(pair.publicKey, header, plaintext)
    expect(openFromInbox(pair.privateKey, header, box)).toEqual(plaintext)
  })

  it('fails on a flipped ciphertext bit', () => {
    const box = decodeRelayBox(encodedVector)
    box.ciphertext[0]! ^= 0x01
    expect(() => openFromInbox(inboxSk, header, box)).toThrow()
  })

  it('fails on swapped AAD header bytes', () => {
    const box = decodeRelayBox(encodedVector)
    const swapped = textEncoder.encode(
      JSON.stringify({
        schemaVersion: 1,
        outboxId: '018f4a2e-0000-7000-8000-0000000000bc',
        itemId: 'item-test-1',
        kind: 'transactions',
        createdAtUtc: '2026-07-08T01:02:03Z',
      }),
    )
    expect(() => openFromInbox(inboxSk, swapped, box)).toThrow()
  })

  it('fails with the wrong recipient key', () => {
    const box = decodeRelayBox(encodedVector)
    const wrong = generateInboxKeypair()
    expect(() => openFromInbox(wrong.privateKey, header, box)).toThrow()
  })

  it('rejects truncated relay boxes', () => {
    expect(() => decodeRelayBox('AAAA')).toThrow()
  })

  it('wraps and unwraps inbox keys under the master key', () => {
    const mk = generateMasterKey()
    const wrapped = wrapInboxKey(mk, inboxSk, inboxPk)
    expect(unwrapInboxKey(mk, wrapped, inboxPk)).toEqual(inboxSk)
    expect(new TextDecoder().decode(canonicalRelayKeyAad(inboxPk))).toBe(
      `{"schemaVersion":1,"purpose":"relay-inbox","publicKey":"B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw="}`,
    )
  })

  it('fails to unwrap inbox keys under a swapped public key', () => {
    const mk = generateMasterKey()
    const wrapped = wrapInboxKey(mk, inboxSk, inboxPk)
    const wrong = generateInboxKeypair()
    expect(() => unwrapInboxKey(mk, wrapped, wrong.publicKey)).toThrow()
  })
})
