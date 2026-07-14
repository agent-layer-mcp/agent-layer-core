# Security Model

## Purpose

Agent Layer Crypto protects a user-held vault master key and the personal-data chunks, documents, device envelopes, and recovery material derived from it. Applications remain responsible for authentication, authorization, secure key storage, transport security, lifecycle management, and correct canonical headers.

## Primitive Set

| Purpose | Construction |
|---|---|
| Chunk and blob key derivation | HKDF-SHA256 with versioned, domain-separated info |
| Content encryption | XChaCha20-Poly1305 with 24-byte random nonces |
| Device and relay envelopes | X25519, HKDF-SHA256, XChaCha20-Poly1305 |
| Device authorization | Ed25519 signatures over canonical transcripts |
| Optional phrase recovery | BIP39 seed, HKDF-SHA256, XChaCha20-Poly1305 wrapping |
| Recovery sharing | Two-of-three Shamir sharing over GF(256) |

The implementation uses `@noble` and `@scure` primitives rather than implementing ciphers, hashes, curves, or BIP39 directly. The small GF(256) two-of-three sharing layer is implemented here and covered by committed reduction and reconstruction vectors.

## Invariants

- A random 32-byte master key is generated on a user-controlled device.
- The master key never encrypts records directly; every content key is domain-separated.
- Canonical headers and transcripts use fixed byte order. Changing that order changes the protocol.
- Associated data binds ciphertext to its public identity and routing header.
- Wrong keys, modified headers, modified nonces, modified ciphertext, malformed encodings, duplicate recovery shares, and replayed or mismatched transcripts are rejected by focused tests.
- Recovery requires an authorized device envelope, an optional phrase wrapping key, or two distinct recovery shares. One threshold share is insufficient.

## What Public Source Proves

Public source lets reviewers inspect the algorithms, constants, encodings, domain separation, and negative tests in this package. It does not prove that a distributed mobile binary exactly matches this source, that an integrating application stores keys correctly, or that hosted services operate as documented. Reproducible mobile builds and independent review remain separate assurance work.

## Explicit Non-Claims

- This code has not completed an independent cryptographic audit.
- It is not a replacement for an application threat model or secure key storage.
- It does not protect plaintext already exposed by a compromised endpoint.
- It does not hide routing metadata such as type identifiers, day buckets, sizes, or timing.
- It does not claim formal side-channel resistance in JavaScript runtimes.
- It is not a general-purpose cryptographic toolkit. Its APIs encode Agent Layer protocol contracts.

## Compatibility Evidence

Tests include fixed HKDF vectors for chunk and blob keys, a committed relay sealed-box vector, canonical-message checks, tamper rejection, device-envelope isolation, BIP39 wrapping, and every two-share recovery combination. Run `pnpm check` to reproduce the complete suite.
