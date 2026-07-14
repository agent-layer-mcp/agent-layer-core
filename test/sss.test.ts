import { describe, expect, it } from 'vitest'
import {
  combineRecoveryShares,
  decodeRecoveryShare,
  encodeRecoveryShare,
  generateRecoveryKey,
  RECOVERY_KEY_BYTES,
  splitRecoveryKey,
} from '../src/index.js'

describe('Recovery Mesh two-of-three sharing', () => {
  it('matches the committed GF(256) reduction vector', () => {
    const key = new Uint8Array(RECOVERY_KEY_BYTES).fill(0xa5)
    const [one, two, three] = splitRecoveryKey(
      key,
      () => new Uint8Array(RECOVERY_KEY_BYTES).fill(0x80),
    )
    expect(one.index).toBe(1)
    expect(two.index).toBe(2)
    expect(three.index).toBe(3)
    expect(one.data).toEqual(new Uint8Array(RECOVERY_KEY_BYTES).fill(0x25))
    expect(two.data).toEqual(new Uint8Array(RECOVERY_KEY_BYTES).fill(0xbe))
    expect(three.data).toEqual(new Uint8Array(RECOVERY_KEY_BYTES).fill(0x3e))
  })

  it('reconstructs the recovery key from every two-share combination', () => {
    for (let run = 0; run < 64; run += 1) {
      const key = generateRecoveryKey()
      const shares = splitRecoveryKey(key)
      expect(combineRecoveryShares([shares[0], shares[1]])).toEqual(key)
      expect(combineRecoveryShares([shares[0], shares[2]])).toEqual(key)
      expect(combineRecoveryShares([shares[1], shares[2]])).toEqual(key)
    }
  })

  it('rejects one share, duplicate shares, and malformed shares', () => {
    const shares = splitRecoveryKey(generateRecoveryKey())
    expect(() => combineRecoveryShares([shares[0]])).toThrow('exactly two')
    expect(() => combineRecoveryShares([shares[0], shares[0]])).toThrow('distinct')
    expect(() => combineRecoveryShares([
      shares[0],
      { index: 2, data: new Uint8Array(12) },
    ])).toThrow('32 bytes')
  })

  it('gives the same key unrelated single-share values on separate splits', () => {
    const key = generateRecoveryKey()
    const first = splitRecoveryKey(key)
    const second = splitRecoveryKey(key)
    expect(first[0].data).not.toEqual(second[0].data)
    expect(first[1].data).not.toEqual(second[1].data)
  })

  it('encodes role, index, version, and corruption detection', () => {
    const share = splitRecoveryKey(generateRecoveryKey())[1]
    const encoded = encodeRecoveryShare('service', share)
    expect(decodeRecoveryShare(encoded, 'service')).toEqual({
      role: 'service',
      index: share.index,
      data: share.data,
    })
    expect(() => decodeRecoveryShare(encoded, 'platform')).toThrow('does not match')

    const corrupt = encoded.slice()
    corrupt[10] ^= 0x01
    expect(() => decodeRecoveryShare(corrupt)).toThrow('corrupt')
  })
})
