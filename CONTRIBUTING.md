# Contributing

Thank you for helping make Agent Layer's cryptographic boundary easier to inspect.

## Before Opening A Pull Request

1. Open an issue for protocol or wire-format changes before implementing them.
2. Keep the package dependency-light and runtime-portable.
3. Add a known-answer or negative test for every cryptographic behavior change.
4. Run `pnpm check` and `pnpm audit --prod --audit-level high`.
5. Explain compatibility and migration impact in the pull request.

Canonical byte order, domain-separation strings, key sizes, encodings, and associated data are protocol contracts. Do not make cosmetic changes to them.

Use GitHub Security Advisories rather than issues or pull requests for suspected vulnerabilities.
