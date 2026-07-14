import { describe, expect, it } from 'vitest'
import {
  canonicalDeviceApprovalMessage,
  canonicalDeviceBootstrapMessage,
  canonicalDeviceEnrollmentTranscript,
  canonicalDeviceRevocationMessage,
  deviceEnrollmentCode,
  generateDeviceSigningKeypair,
  generateInboxKeypair,
  generateMasterKey,
  openMasterKeyFromDeviceEnvelope,
  sealMasterKeyToDevice,
  signDeviceMessage,
  verifyDeviceSignature,
} from '../src/index.js'

const accountId = 'account-a'
const deviceId = '018f4a2e-0000-7000-8000-000000000001'

describe('trusted-device enrollment crypto', () => {
  it('produces a stable six-digit comparison code for the same transcript', () => {
    const inbox = generateInboxKeypair()
    const params = { accountId, deviceId, encPk: inbox.publicKey, nonce: new Uint8Array(16).fill(7) }
    const first = deviceEnrollmentCode(canonicalDeviceEnrollmentTranscript(params))
    const second = deviceEnrollmentCode(canonicalDeviceEnrollmentTranscript(params))
    expect(first).toMatch(/^\d{6}$/)
    expect(second).toBe(first)
  })

  it('signs and verifies a versioned approval transcript', () => {
    const signing = generateDeviceSigningKeypair()
    const inbox = generateInboxKeypair()
    const transcript = canonicalDeviceEnrollmentTranscript({
      accountId,
      deviceId,
      encPk: inbox.publicKey,
      nonce: new Uint8Array(16).fill(3),
    })
    const message = canonicalDeviceApprovalMessage(transcript, '2026-07-12T10:05:00.000Z')
    const signature = signDeviceMessage(signing.privateKey, message)
    expect(verifyDeviceSignature(signing.publicKey, message, signature)).toBe(true)
    message[message.length - 1] ^= 1
    expect(verifyDeviceSignature(signing.publicKey, message, signature)).toBe(false)
    const bootstrap = canonicalDeviceBootstrapMessage(transcript)
    expect(
      verifyDeviceSignature(
        signing.publicKey,
        bootstrap,
        signDeviceMessage(signing.privateKey, bootstrap),
      ),
    ).toBe(true)
    expect(canonicalDeviceRevocationMessage({
      accountId,
      targetDeviceId: deviceId,
      expiresAtUtc: '2026-07-12T10:05:00.000Z',
    })).not.toEqual(message)
  })

  it('delivers MK only to the intended device and account envelope', () => {
    const masterKey = generateMasterKey()
    const recipient = generateInboxKeypair()
    const box = sealMasterKeyToDevice(masterKey, recipient.publicKey, {
      accountId,
      deviceId,
      envelopeVersion: 1,
    })
    expect(
      openMasterKeyFromDeviceEnvelope(recipient.privateKey, box, {
        accountId,
        deviceId,
        envelopeVersion: 1,
      }),
    ).toEqual(masterKey)
    expect(() =>
      openMasterKeyFromDeviceEnvelope(recipient.privateKey, box, {
        accountId: 'account-b',
        deviceId,
        envelopeVersion: 1,
      }),
    ).toThrow()
  })
})
