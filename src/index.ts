/**
 * Agent Layer envelope encryption and key recovery.
 *
 * This package is the only code allowed to touch key material. It depends on
 * @noble/@scure only and has zero app dependencies, so it runs identically in
 * Node, Hermes (Expo), and the daemon. Callers supply randomness-free inputs;
 * the only entropy source is the platform CSPRNG via @noble's randomBytes.
 *
 * Envelope:
 *   MK (32 random bytes, device secure store, never leaves unwrapped)
 *   DK = HKDF-SHA256(MK, info = "agent-layer/chunk/v1|typeId|dayBucket|schemaVersion")
 *   chunk ciphertext = XChaCha20-Poly1305(DK, nonce24, plaintext, aad = header bytes)
 *
 * Recovery:
 *   phrase (BIP39, 12 words) -> seed -> KEK = HKDF-SHA256(seed, "agent-layer/kek/v1")
 *   wrappedMK = XChaCha20-Poly1305(KEK, nonce24, MK)   [stored server-side]
 */
import { base64 } from '@scure/base'
import { xchacha20poly1305 } from '@noble/ciphers/chacha'
import { randomBytes } from '@noble/ciphers/webcrypto'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha2'
import { utf8ToBytes } from '@noble/hashes/utils'
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english'
import { RECOVERY_SHARE_BLOB_BYTES } from './sss.js'

export * from './sss.js'

export const KEY_BYTES = 32
export const X25519_KEY_BYTES = 32
export const ED25519_KEY_BYTES = 32
export const NONCE_BYTES = 24

export interface ChunkKeyParams {
  typeId: string
  dayBucket: string
  schemaVersion: number
}

export interface BlobKeyParams {
  /** UUIDv7 client-generated blob id (Overview E4). */
  blobId: string
}

/** Ciphertext container: nonce prepended, AEAD tag appended by the cipher. */
export interface SealedBox {
  nonce: Uint8Array
  ciphertext: Uint8Array
}

export interface RelayBox {
  ephemeralPk: Uint8Array
  nonce: Uint8Array
  ciphertext: Uint8Array
}

export interface DeviceEnrollmentTranscript {
  accountId: string
  deviceId: string
  encPk: Uint8Array
  nonce: Uint8Array
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Generate the per-user master key. Called once, at onboarding. */
export function generateMasterKey(): Uint8Array {
  return randomBytes(KEY_BYTES)
}

/** Derive the per-chunk data key (Spec 7.1). Deterministic: same params, same key. */
export function deriveChunkKey(masterKey: Uint8Array, params: ChunkKeyParams): Uint8Array {
  assertKey(masterKey)
  if (params.typeId.includes('|') || params.dayBucket.includes('|')) {
    throw new Error('typeId/dayBucket must not contain "|"')
  }
  const info = utf8ToBytes(
    `agent-layer/chunk/v1|${params.typeId}|${params.dayBucket}|${params.schemaVersion}`,
  )
  return hkdf(sha256, masterKey, undefined, info, KEY_BYTES)
}

/** Derive the per-blob data key (Overview E4). Deterministic: same blobId, same key. */
export function deriveBlobKey(masterKey: Uint8Array, params: BlobKeyParams): Uint8Array {
  assertKey(masterKey)
  assertBlobId(params.blobId)
  const info = utf8ToBytes(`agent-layer/blob/v1|${params.blobId}`)
  return hkdf(sha256, masterKey, undefined, info, KEY_BYTES)
}

/** Canonical blob AAD: fixed key order, no whitespace. Never reorder. */
export function canonicalBlobAad(blobId: string): Uint8Array {
  assertBlobId(blobId)
  return utf8ToBytes(JSON.stringify({ schemaVersion: 1, blobId }))
}

/** Seal a chunk body. The header bytes ride as AAD so header and body cannot be mixed and matched. */
export function sealChunk(
  masterKey: Uint8Array,
  params: ChunkKeyParams,
  headerBytes: Uint8Array,
  plaintext: Uint8Array,
): SealedBox {
  const dk = deriveChunkKey(masterKey, params)
  const nonce = randomBytes(NONCE_BYTES)
  const ciphertext = xchacha20poly1305(dk, nonce, headerBytes).encrypt(plaintext)
  return { nonce, ciphertext }
}

/** Open a chunk. Throws on any tamper: wrong key, wrong header (AAD), flipped bit. */
export function openChunk(
  masterKey: Uint8Array,
  params: ChunkKeyParams,
  headerBytes: Uint8Array,
  box: SealedBox,
): Uint8Array {
  const dk = deriveChunkKey(masterKey, params)
  return xchacha20poly1305(dk, box.nonce, headerBytes).decrypt(box.ciphertext)
}

/** Seal a blob. AAD is derived from blobId so callers cannot pass mismatched bytes. */
export function sealBlob(
  masterKey: Uint8Array,
  params: BlobKeyParams,
  plaintext: Uint8Array,
): SealedBox {
  const bk = deriveBlobKey(masterKey, params)
  const nonce = randomBytes(NONCE_BYTES)
  const ciphertext = xchacha20poly1305(bk, nonce, canonicalBlobAad(params.blobId)).encrypt(plaintext)
  return { nonce, ciphertext }
}

/** Open a blob. Throws on tamper, wrong key, wrong blobId, or flipped bit. */
export function openBlob(
  masterKey: Uint8Array,
  params: BlobKeyParams,
  box: SealedBox,
): Uint8Array {
  const bk = deriveBlobKey(masterKey, params)
  return xchacha20poly1305(bk, box.nonce, canonicalBlobAad(params.blobId)).decrypt(box.ciphertext)
}

export function generateInboxKeypair(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const privateKey = randomBytes(X25519_KEY_BYTES)
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) }
}

export function generateDeviceSigningKeypair(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const privateKey = randomBytes(ED25519_KEY_BYTES)
  return { privateKey, publicKey: ed25519.getPublicKey(privateKey) }
}

export function signDeviceMessage(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  assertSigningPrivateKey(privateKey)
  return ed25519.sign(message, privateKey)
}

export function verifyDeviceSignature(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  assertSigningPublicKey(publicKey)
  if (signature.length !== 64) return false
  return ed25519.verify(signature, message, publicKey)
}

/** Canonical R3 transcript. Fixed JSON key order is part of the protocol. */
export function canonicalDeviceEnrollmentTranscript(
  params: DeviceEnrollmentTranscript,
): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertIdentifier(params.deviceId, 'deviceId')
  assertPublicKey(params.encPk)
  if (params.nonce.length !== 16) throw new Error('enrollment nonce must be 16 bytes')
  return utf8ToBytes(
    JSON.stringify({
      v: 1,
      accountId: params.accountId,
      deviceId: params.deviceId,
      encPk: base64.encode(params.encPk),
      nonce: base64.encode(params.nonce),
    }),
  )
}

export function deviceEnrollmentCode(transcript: Uint8Array): string {
  const bytes = hkdf(sha256, transcript, undefined, utf8ToBytes('agent-layer/enroll-code/v1'), 4)
  const value = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false)
  return String(value % 1_000_000).padStart(6, '0')
}

export function canonicalDeviceApprovalMessage(
  transcript: Uint8Array,
  expiresAtUtc: string,
): Uint8Array {
  const expiry = new Date(expiresAtUtc)
  if (Number.isNaN(expiry.getTime())) throw new Error('approval expiry must be an ISO timestamp')
  return concatBytes(utf8ToBytes('AL-APPROVE-V1\0'), transcript, utf8ToBytes(`\0${expiry.toISOString()}`))
}

export function canonicalDeviceBootstrapMessage(transcript: Uint8Array): Uint8Array {
  return concatBytes(utf8ToBytes('AL-BOOTSTRAP-V1\0'), transcript)
}

export function canonicalDeviceRevocationMessage(params: {
  accountId: string
  targetDeviceId: string
  expiresAtUtc: string
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertIdentifier(params.targetDeviceId, 'targetDeviceId')
  const expiry = new Date(params.expiresAtUtc)
  if (Number.isNaN(expiry.getTime())) throw new Error('revocation expiry must be an ISO timestamp')
  return utf8ToBytes(
    `AL-REVOKE-V1\0${params.accountId}\0${params.targetDeviceId}\0${expiry.toISOString()}`,
  )
}

export function canonicalDeviceEnvelopeAad(params: {
  accountId: string
  deviceId: string
  envelopeVersion: number
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertIdentifier(params.deviceId, 'deviceId')
  if (!Number.isSafeInteger(params.envelopeVersion) || params.envelopeVersion < 1) {
    throw new Error('envelopeVersion must be a positive integer')
  }
  return utf8ToBytes(
    `agent-layer/device-envelope/v1|${params.accountId}|${params.deviceId}|${params.envelopeVersion}`,
  )
}

export function canonicalRecoveryEnvelopeAad(params: {
  accountId: string
  profileVersion: number
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertPositiveInteger(params.profileVersion, 'profileVersion')
  return utf8ToBytes(`agent-layer/rk-wrap/v1|${params.accountId}|${params.profileVersion}`)
}

export function sealRecoveryEnvelope(
  masterKey: Uint8Array,
  recoveryKey: Uint8Array,
  params: { accountId: string; profileVersion: number },
): SealedBox {
  assertKey(masterKey)
  assertKey(recoveryKey)
  const nonce = randomBytes(NONCE_BYTES)
  const ciphertext = xchacha20poly1305(
    recoveryKey,
    nonce,
    canonicalRecoveryEnvelopeAad(params),
  ).encrypt(masterKey)
  return { nonce, ciphertext }
}

export function openRecoveryEnvelope(
  recoveryKey: Uint8Array,
  box: SealedBox,
  params: { accountId: string; profileVersion: number },
): Uint8Array {
  assertKey(recoveryKey)
  const masterKey = xchacha20poly1305(
    recoveryKey,
    box.nonce,
    canonicalRecoveryEnvelopeAad(params),
  ).decrypt(box.ciphertext)
  assertKey(masterKey)
  return masterKey
}

export function canonicalRecoveryShareAad(params: {
  accountId: string
  profileVersion: number
  role: 'platform'
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertPositiveInteger(params.profileVersion, 'profileVersion')
  return utf8ToBytes(
    `agent-layer/share-wrap/v1|${params.accountId}|${params.profileVersion}|${params.role}`,
  )
}

export function sealPlatformRecoveryShare(
  shareBlob: Uint8Array,
  platformWrappingKey: Uint8Array,
  params: { accountId: string; profileVersion: number; role: 'platform' },
): SealedBox {
  if (shareBlob.length !== RECOVERY_SHARE_BLOB_BYTES) throw new Error('platform share blob is invalid')
  assertKey(platformWrappingKey)
  const nonce = randomBytes(NONCE_BYTES)
  const ciphertext = xchacha20poly1305(
    platformWrappingKey,
    nonce,
    canonicalRecoveryShareAad(params),
  ).encrypt(shareBlob)
  return { nonce, ciphertext }
}

export function openPlatformRecoveryShare(
  platformWrappingKey: Uint8Array,
  box: SealedBox,
  params: { accountId: string; profileVersion: number; role: 'platform' },
): Uint8Array {
  assertKey(platformWrappingKey)
  const shareBlob = xchacha20poly1305(
    platformWrappingKey,
    box.nonce,
    canonicalRecoveryShareAad(params),
  ).decrypt(box.ciphertext)
  if (shareBlob.length !== RECOVERY_SHARE_BLOB_BYTES) throw new Error('platform share blob is invalid')
  return shareBlob
}

export interface RecoveryProfileMessageParams {
  accountId: string
  profileVersion: number
  mode: 'standard' | 'max-privacy'
  delayHours: number
  recoveryEnvelope: string
  serviceShare: string | null
  platformWrappedShare: string | null
  platformSignPk: string | null
  independentRef: string | null
  expiresAtUtc: string
}

/** Fixed-key-order profile authorization signed by an active trusted device. */
export function canonicalRecoveryProfileMessage(params: RecoveryProfileMessageParams): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertPositiveInteger(params.profileVersion, 'profileVersion')
  if (params.mode !== 'standard' && params.mode !== 'max-privacy') throw new Error('recovery mode is invalid')
  if (!Number.isSafeInteger(params.delayHours) || params.delayHours < 0 || params.delayHours > 48) {
    throw new Error('recovery delay is invalid')
  }
  const expiry = canonicalExpiry(params.expiresAtUtc)
  return concatBytes(
    utf8ToBytes('AL-RECOVERY-PROFILE-V1\0'),
    utf8ToBytes(JSON.stringify({
      accountId: params.accountId,
      profileVersion: params.profileVersion,
      mode: params.mode,
      delayHours: params.delayHours,
      recoveryEnvelope: params.recoveryEnvelope,
      serviceShare: params.serviceShare,
      platformWrappedShare: params.platformWrappedShare,
      platformSignPk: params.platformSignPk,
      independentRef: params.independentRef,
      expiresAtUtc: expiry,
    })),
  )
}

export function canonicalRecoveryPlatformProofMessage(params: {
  accountId: string
  attemptId: string
  deviceId: string
  profileVersion: number
  challenge: string
  expiresAtUtc: string
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertIdentifier(params.attemptId, 'attemptId')
  assertIdentifier(params.deviceId, 'deviceId')
  assertPositiveInteger(params.profileVersion, 'profileVersion')
  return utf8ToBytes(
    `AL-RECOVER-V1\0platform\0${params.accountId}\0${params.attemptId}\0${params.deviceId}` +
    `\0${params.profileVersion}\0${params.challenge}\0${canonicalExpiry(params.expiresAtUtc)}`,
  )
}

export function canonicalRecoveryCompletionMessage(params: {
  accountId: string
  attemptId: string
  deviceId: string
  profileVersion: number
  envelope: string
  expiresAtUtc: string
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertIdentifier(params.attemptId, 'attemptId')
  assertIdentifier(params.deviceId, 'deviceId')
  assertPositiveInteger(params.profileVersion, 'profileVersion')
  return utf8ToBytes(
    `AL-RECOVER-V1\0complete\0${params.accountId}\0${params.attemptId}\0${params.deviceId}` +
    `\0${params.profileVersion}\0${params.envelope}\0${canonicalExpiry(params.expiresAtUtc)}`,
  )
}

export function canonicalRecoveryCancellationMessage(params: {
  accountId: string
  attemptId: string
  approverDeviceId: string
  expiresAtUtc: string
}): Uint8Array {
  assertIdentifier(params.accountId, 'accountId')
  assertIdentifier(params.attemptId, 'attemptId')
  assertIdentifier(params.approverDeviceId, 'approverDeviceId')
  return utf8ToBytes(
    `AL-RECOVER-V1\0cancel\0${params.accountId}\0${params.attemptId}\0${params.approverDeviceId}` +
    `\0${canonicalExpiry(params.expiresAtUtc)}`,
  )
}

export function sealMasterKeyToDevice(
  masterKey: Uint8Array,
  recipientEncPk: Uint8Array,
  params: { accountId: string; deviceId: string; envelopeVersion: number },
): RelayBox {
  assertKey(masterKey)
  return sealToInbox(recipientEncPk, canonicalDeviceEnvelopeAad(params), masterKey)
}

export function openMasterKeyFromDeviceEnvelope(
  recipientEncSk: Uint8Array,
  box: RelayBox,
  params: { accountId: string; deviceId: string; envelopeVersion: number },
): Uint8Array {
  const masterKey = openFromInbox(recipientEncSk, canonicalDeviceEnvelopeAad(params), box)
  assertKey(masterKey)
  return masterKey
}

export function deriveRelaySealedKey(
  sharedSecret: Uint8Array,
  ephemeralPk: Uint8Array,
  inboxPk: Uint8Array,
): Uint8Array {
  assertPublicKey(ephemeralPk)
  assertPublicKey(inboxPk)
  const info = utf8ToBytes(
    `agent-layer/relay-sealed/v1|${base64.encode(ephemeralPk)}|${base64.encode(inboxPk)}`,
  )
  return hkdf(sha256, sharedSecret, undefined, info, KEY_BYTES)
}

export function sealToInbox(
  inboxPk: Uint8Array,
  headerBytes: Uint8Array,
  plaintext: Uint8Array,
): RelayBox {
  assertPublicKey(inboxPk)
  const ephemeralSk = randomBytes(X25519_KEY_BYTES)
  const ephemeralPk = x25519.getPublicKey(ephemeralSk)
  const shared = x25519.getSharedSecret(ephemeralSk, inboxPk)
  const key = deriveRelaySealedKey(shared, ephemeralPk, inboxPk)
  const nonce = randomBytes(NONCE_BYTES)
  const ciphertext = xchacha20poly1305(key, nonce, headerBytes).encrypt(plaintext)
  ephemeralSk.fill(0)
  shared.fill(0)
  key.fill(0)
  return { ephemeralPk, nonce, ciphertext }
}

export function openFromInbox(
  inboxSk: Uint8Array,
  headerBytes: Uint8Array,
  box: RelayBox,
): Uint8Array {
  assertKey(inboxSk)
  assertPublicKey(box.ephemeralPk)
  const inboxPk = x25519.getPublicKey(inboxSk)
  const shared = x25519.getSharedSecret(inboxSk, box.ephemeralPk)
  const key = deriveRelaySealedKey(shared, box.ephemeralPk, inboxPk)
  try {
    return xchacha20poly1305(key, box.nonce, headerBytes).decrypt(box.ciphertext)
  } finally {
    shared.fill(0)
    key.fill(0)
  }
}

/** Wire form for RelayBox: base64(ephemeral public key then nonce then ciphertext). */
export function encodeRelayBox(box: RelayBox): string {
  assertPublicKey(box.ephemeralPk)
  const joined = new Uint8Array(box.ephemeralPk.length + box.nonce.length + box.ciphertext.length)
  joined.set(box.ephemeralPk, 0)
  joined.set(box.nonce, box.ephemeralPk.length)
  joined.set(box.ciphertext, box.ephemeralPk.length + box.nonce.length)
  return base64.encode(joined)
}

export function decodeRelayBox(encoded: string): RelayBox {
  const joined = base64.decode(encoded)
  if (joined.length <= X25519_KEY_BYTES + NONCE_BYTES) throw new Error('relay box too short')
  return {
    ephemeralPk: joined.slice(0, X25519_KEY_BYTES),
    nonce: joined.slice(X25519_KEY_BYTES, X25519_KEY_BYTES + NONCE_BYTES),
    ciphertext: joined.slice(X25519_KEY_BYTES + NONCE_BYTES),
  }
}

export function canonicalRelayKeyAad(inboxPk: Uint8Array): Uint8Array {
  assertPublicKey(inboxPk)
  return utf8ToBytes(
    JSON.stringify({
      schemaVersion: 1,
      purpose: 'relay-inbox',
      publicKey: base64.encode(inboxPk),
    }),
  )
}

export function wrapInboxKey(
  masterKey: Uint8Array,
  inboxSk: Uint8Array,
  inboxPk: Uint8Array,
): SealedBox {
  assertKey(masterKey)
  assertKey(inboxSk)
  assertPublicKey(inboxPk)
  const derivedPk = x25519.getPublicKey(inboxSk)
  if (!bytesEqual(derivedPk, inboxPk)) throw new Error('inbox public key does not match private key')
  const wk = deriveRelayInboxWrapKey(masterKey)
  const nonce = randomBytes(NONCE_BYTES)
  try {
    return {
      nonce,
      ciphertext: xchacha20poly1305(wk, nonce, canonicalRelayKeyAad(inboxPk)).encrypt(inboxSk),
    }
  } finally {
    wk.fill(0)
  }
}

export function unwrapInboxKey(
  masterKey: Uint8Array,
  wrapped: SealedBox,
  inboxPk: Uint8Array,
): Uint8Array {
  assertKey(masterKey)
  assertPublicKey(inboxPk)
  const wk = deriveRelayInboxWrapKey(masterKey)
  try {
    const inboxSk = xchacha20poly1305(wk, wrapped.nonce, canonicalRelayKeyAad(inboxPk)).decrypt(
      wrapped.ciphertext,
    )
    assertKey(inboxSk)
    const derivedPk = x25519.getPublicKey(inboxSk)
    if (!bytesEqual(derivedPk, inboxPk)) throw new Error('wrapped inbox key does not match public key')
    return inboxSk
  } finally {
    wk.fill(0)
  }
}

function deriveRelayInboxWrapKey(masterKey: Uint8Array): Uint8Array {
  assertKey(masterKey)
  return hkdf(sha256, masterKey, undefined, utf8ToBytes('agent-layer/relay-inbox/v1'), KEY_BYTES)
}

/** 12-word recovery phrase (128-bit), shown once at onboarding (Spec 7.2). */
export function generateRecoveryPhrase(): string {
  return generateMnemonic(wordlist, 128)
}

export function isValidRecoveryPhrase(phrase: string): boolean {
  return validateMnemonic(normalizePhrase(phrase), wordlist)
}

/** KEK derived from the phrase. The phrase never leaves the user. */
export function kekFromPhrase(phrase: string): Uint8Array {
  const normalized = normalizePhrase(phrase)
  if (!validateMnemonic(normalized, wordlist)) throw new Error('invalid recovery phrase')
  const seed = mnemonicToSeedSync(normalized)
  return hkdf(sha256, seed, undefined, utf8ToBytes('agent-layer/kek/v1'), KEY_BYTES)
}

/** Wrap MK under the phrase-derived KEK. The result is safe to store server-side. */
export function wrapMasterKey(masterKey: Uint8Array, kek: Uint8Array): SealedBox {
  assertKey(masterKey)
  assertKey(kek)
  const nonce = randomBytes(NONCE_BYTES)
  return { nonce, ciphertext: xchacha20poly1305(kek, nonce).encrypt(masterKey) }
}

export function unwrapMasterKey(box: SealedBox, kek: Uint8Array): Uint8Array {
  assertKey(kek)
  const mk = xchacha20poly1305(kek, box.nonce).decrypt(box.ciphertext)
  assertKey(mk)
  return mk
}

/** Wire form for SealedBox: base64(nonce then ciphertext). */
export function encodeSealedBox(box: SealedBox): string {
  const joined = new Uint8Array(box.nonce.length + box.ciphertext.length)
  joined.set(box.nonce, 0)
  joined.set(box.ciphertext, box.nonce.length)
  return base64.encode(joined)
}

export function decodeSealedBox(encoded: string): SealedBox {
  const joined = base64.decode(encoded)
  if (joined.length <= NONCE_BYTES) throw new Error('sealed box too short')
  return { nonce: joined.slice(0, NONCE_BYTES), ciphertext: joined.slice(NONCE_BYTES) }
}

function normalizePhrase(phrase: string): string {
  return phrase.trim().toLowerCase().split(/\s+/).join(' ')
}

function assertKey(key: Uint8Array): void {
  if (key.length !== KEY_BYTES) throw new Error(`key must be ${KEY_BYTES} bytes`)
}

function assertPublicKey(key: Uint8Array): void {
  if (key.length !== X25519_KEY_BYTES) throw new Error(`public key must be ${X25519_KEY_BYTES} bytes`)
}

function assertSigningPrivateKey(key: Uint8Array): void {
  if (key.length !== ED25519_KEY_BYTES) throw new Error(`signing private key must be ${ED25519_KEY_BYTES} bytes`)
}

function assertSigningPublicKey(key: Uint8Array): void {
  if (key.length !== ED25519_KEY_BYTES) throw new Error(`signing public key must be ${ED25519_KEY_BYTES} bytes`)
}

function assertIdentifier(value: string, label: string): void {
  if (!value || value.includes('|') || value.includes('\0')) throw new Error(`${label} is invalid`)
}

function assertPositiveInteger(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(`${label} must be a positive integer`)
}

function canonicalExpiry(value: string): string {
  const expiry = new Date(value)
  if (Number.isNaN(expiry.getTime())) throw new Error('expiry must be an ISO timestamp')
  return expiry.toISOString()
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) {
    result.set(part, offset)
    offset += part.length
  }
  return result
}

function assertBlobId(blobId: string): void {
  if (blobId.includes('|')) throw new Error('blobId must not contain "|"')
  if (!UUID_RE.test(blobId)) throw new Error('blobId must be a UUID')
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!
  return diff === 0
}
