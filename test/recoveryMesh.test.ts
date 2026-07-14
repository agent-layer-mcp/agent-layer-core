import { describe, expect, it } from 'vitest'
import {
  canonicalRecoveryCancellationMessage,
  canonicalRecoveryCompletionMessage,
  canonicalRecoveryPlatformProofMessage,
  canonicalRecoveryProfileMessage,
  decodeRecoveryShare,
  encodeRecoveryShare,
  generateMasterKey,
  generateRecoveryKey,
  openPlatformRecoveryShare,
  openRecoveryEnvelope,
  sealPlatformRecoveryShare,
  sealRecoveryEnvelope,
  splitRecoveryKey,
} from '../src/index.js'

const ACCOUNT = 'account-a'
const PROFILE = { accountId: ACCOUNT, profileVersion: 1 }

describe('Recovery Mesh envelopes and transcripts', () => {
  it('wraps MK under RK with account and profile substitution protection', () => {
    const masterKey = generateMasterKey()
    const recoveryKey = generateRecoveryKey()
    const envelope = sealRecoveryEnvelope(masterKey, recoveryKey, PROFILE)
    expect(openRecoveryEnvelope(recoveryKey, envelope, PROFILE)).toEqual(masterKey)
    expect(() => openRecoveryEnvelope(recoveryKey, envelope, { ...PROFILE, accountId: 'account-b' })).toThrow()
    expect(() => openRecoveryEnvelope(recoveryKey, envelope, { ...PROFILE, profileVersion: 2 })).toThrow()
  })

  it('wraps the platform share under a separately synced platform key', () => {
    const platformKey = generateRecoveryKey()
    const share = splitRecoveryKey(generateRecoveryKey())[0]
    const encoded = encodeRecoveryShare('platform', share)
    const params = { ...PROFILE, role: 'platform' as const }
    const wrapped = sealPlatformRecoveryShare(encoded, platformKey, params)
    expect(decodeRecoveryShare(openPlatformRecoveryShare(platformKey, wrapped, params), 'platform'))
      .toEqual({ role: 'platform', index: share.index, data: share.data })
    expect(() => openPlatformRecoveryShare(generateRecoveryKey(), wrapped, params)).toThrow()
  })

  it('commits fixed-order signed profile and attempt messages', () => {
    const expiresAtUtc = '2026-07-14T01:02:03.000Z'
    expect(new TextDecoder().decode(canonicalRecoveryProfileMessage({
      accountId: ACCOUNT,
      profileVersion: 1,
      mode: 'standard',
      delayHours: 24,
      recoveryEnvelope: 'recovery-envelope',
      serviceShare: 'service-share',
      platformWrappedShare: 'platform-share',
      platformSignPk: 'platform-sign-pk',
      independentRef: null,
      expiresAtUtc,
    }))).toBe(
      'AL-RECOVERY-PROFILE-V1\0{"accountId":"account-a","profileVersion":1,"mode":"standard",' +
      '"delayHours":24,"recoveryEnvelope":"recovery-envelope","serviceShare":"service-share",' +
      '"platformWrappedShare":"platform-share","platformSignPk":"platform-sign-pk",' +
      '"independentRef":null,"expiresAtUtc":"2026-07-14T01:02:03.000Z"}',
    )
    expect(new TextDecoder().decode(canonicalRecoveryPlatformProofMessage({
      accountId: ACCOUNT,
      attemptId: 'attempt-1',
      deviceId: 'device-1',
      profileVersion: 1,
      challenge: 'challenge',
      expiresAtUtc,
    }))).toBe(
      `AL-RECOVER-V1\0platform\0account-a\0attempt-1\0device-1\0${1}\0challenge\0${expiresAtUtc}`,
    )
    expect(new TextDecoder().decode(canonicalRecoveryCompletionMessage({
      accountId: ACCOUNT,
      attemptId: 'attempt-1',
      deviceId: 'device-1',
      profileVersion: 1,
      envelope: 'device-envelope',
      expiresAtUtc,
    }))).toBe(
      `AL-RECOVER-V1\0complete\0account-a\0attempt-1\0device-1\0${1}\0device-envelope\0${expiresAtUtc}`,
    )
    expect(new TextDecoder().decode(canonicalRecoveryCancellationMessage({
      accountId: ACCOUNT,
      attemptId: 'attempt-1',
      approverDeviceId: 'device-2',
      expiresAtUtc,
    }))).toBe(
      `AL-RECOVER-V1\0cancel\0account-a\0attempt-1\0device-2\0${expiresAtUtc}`,
    )
  })
})
