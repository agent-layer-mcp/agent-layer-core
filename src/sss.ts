/**
 * Recovery Mesh two-of-three secret sharing (RECOVERY_MESH_PROTOCOL.md 2.3).
 *
 * This is Shamir sharing over GF(256), using the AES irreducible polynomial
 * x^8 + x^4 + x^3 + x + 1. Each recovery-key byte gets an independent random
 * degree-one polynomial. Shares contain no raw fragment of the recovery key.
 */
import { randomBytes } from '@noble/ciphers/webcrypto'

export const RECOVERY_KEY_BYTES = 32
export const RECOVERY_SHARE_DATA_BYTES = 32
export const RECOVERY_SHARE_BYTES = 33
export const RECOVERY_SHARE_BLOB_BYTES = 39

export type RecoveryShareRole = 'platform' | 'service' | 'independent'

export interface RecoveryShare {
  index: 1 | 2 | 3
  data: Uint8Array
}

export interface DecodedRecoveryShare extends RecoveryShare {
  role: RecoveryShareRole
}

const ROLE_BYTE: Record<RecoveryShareRole, number> = {
  platform: 1,
  service: 2,
  independent: 3,
}

const BYTE_ROLE = new Map<number, RecoveryShareRole>(
  Object.entries(ROLE_BYTE).map(([role, value]) => [value, role as RecoveryShareRole]),
)

/** Generate the independent key that wraps MK in a Recovery Mesh profile. */
export function generateRecoveryKey(): Uint8Array {
  return randomBytes(RECOVERY_KEY_BYTES)
}

/**
 * Split one recovery key into exactly three shares with threshold two.
 * `randomSource` exists only to make committed known-answer tests possible.
 */
export function splitRecoveryKey(
  recoveryKey: Uint8Array,
  randomSource: (length: number) => Uint8Array = randomBytes,
): [RecoveryShare, RecoveryShare, RecoveryShare] {
  assertRecoveryKey(recoveryKey)
  const slope = Uint8Array.from(randomSource(RECOVERY_KEY_BYTES))
  if (slope.length !== RECOVERY_KEY_BYTES) throw new Error('recovery share randomness is invalid')
  try {
    const shares = [1, 2, 3].map((index) => {
      const data = new Uint8Array(RECOVERY_SHARE_DATA_BYTES)
      for (let offset = 0; offset < data.length; offset += 1) {
        data[offset] = recoveryKey[offset]! ^ gfMultiply(slope[offset]!, index)
      }
      return { index: index as 1 | 2 | 3, data }
    })
    return shares as [RecoveryShare, RecoveryShare, RecoveryShare]
  } finally {
    slope.fill(0)
  }
}

/** Reconstruct RK from exactly two distinct shares. A single share is rejected. */
export function combineRecoveryShares(shares: readonly RecoveryShare[]): Uint8Array {
  if (shares.length !== 2) throw new Error('exactly two recovery shares are required')
  const [left, right] = shares
  assertRecoveryShare(left!)
  assertRecoveryShare(right!)
  if (left!.index === right!.index) throw new Error('recovery share indexes must be distinct')

  const denominator = left!.index ^ right!.index
  const leftWeight = gfDivide(right!.index, denominator)
  const rightWeight = gfDivide(left!.index, denominator)
  const recoveryKey = new Uint8Array(RECOVERY_KEY_BYTES)
  for (let offset = 0; offset < recoveryKey.length; offset += 1) {
    recoveryKey[offset] =
      gfMultiply(left!.data[offset]!, leftWeight) ^
      gfMultiply(right!.data[offset]!, rightWeight)
  }
  return recoveryKey
}

/** Encode a role-bound share with version and CRC for transport/storage. */
export function encodeRecoveryShare(role: RecoveryShareRole, share: RecoveryShare): Uint8Array {
  assertRecoveryShare(share)
  const result = new Uint8Array(RECOVERY_SHARE_BLOB_BYTES)
  result[0] = 1
  result[1] = ROLE_BYTE[role]
  result[2] = share.index
  result.set(share.data, 3)
  writeUint32(result, 35, crc32(result.subarray(0, 35)))
  return result
}

/** Decode and integrity-check a role-bound recovery share. */
export function decodeRecoveryShare(
  blob: Uint8Array,
  expectedRole?: RecoveryShareRole,
): DecodedRecoveryShare {
  if (blob.length !== RECOVERY_SHARE_BLOB_BYTES) throw new Error('recovery share blob length is invalid')
  if (blob[0] !== 1) throw new Error('recovery share blob version is unsupported')
  const role = BYTE_ROLE.get(blob[1]!)
  if (!role) throw new Error('recovery share role is invalid')
  if (expectedRole && role !== expectedRole) throw new Error('recovery share role does not match')
  const expectedCrc = readUint32(blob, 35)
  if (crc32(blob.subarray(0, 35)) !== expectedCrc) throw new Error('recovery share blob is corrupt')
  const share = {
    role,
    index: blob[2] as 1 | 2 | 3,
    data: blob.slice(3, 35),
  }
  assertRecoveryShare(share)
  return share
}

function assertRecoveryKey(value: Uint8Array): void {
  if (value.length !== RECOVERY_KEY_BYTES) {
    throw new Error(`recovery key must be ${RECOVERY_KEY_BYTES} bytes`)
  }
}

function assertRecoveryShare(value: RecoveryShare): void {
  if (value.index !== 1 && value.index !== 2 && value.index !== 3) {
    throw new Error('recovery share index is invalid')
  }
  if (value.data.length !== RECOVERY_SHARE_DATA_BYTES) {
    throw new Error(`recovery share data must be ${RECOVERY_SHARE_DATA_BYTES} bytes`)
  }
}

/** Branch-free Russian-peasant multiplication in GF(256). */
function gfMultiply(left: number, right: number): number {
  let a = left & 0xff
  let b = right & 0xff
  let product = 0
  for (let bit = 0; bit < 8; bit += 1) {
    product ^= a & -(b & 1)
    const high = a >>> 7
    a = ((a << 1) ^ (0x1b & -high)) & 0xff
    b >>>= 1
  }
  return product & 0xff
}

function gfDivide(numerator: number, denominator: number): number {
  if (denominator === 0) throw new Error('cannot divide by zero in GF(256)')
  return gfMultiply(numerator, gfPower(denominator, 254))
}

function gfPower(value: number, exponent: number): number {
  let result = 1
  let base = value
  let power = exponent
  while (power > 0) {
    result = gfMultiply(result, power & 1 ? base : 1)
    base = gfMultiply(base, base)
    power >>>= 1
  }
  return result
}

function crc32(value: Uint8Array): number {
  let crc = 0xffffffff
  for (const byte of value) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

function writeUint32(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value >>> 24
  target[offset + 1] = value >>> 16
  target[offset + 2] = value >>> 8
  target[offset + 3] = value
}

function readUint32(source: Uint8Array, offset: number): number {
  return (
    ((source[offset]! << 24) >>> 0) |
    (source[offset + 1]! << 16) |
    (source[offset + 2]! << 8) |
    source[offset + 3]!
  ) >>> 0
}
