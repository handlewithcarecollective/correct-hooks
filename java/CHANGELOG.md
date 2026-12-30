# Changelog

All notable changes to the `correct_hooks` Java package will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0

- **Added:** `dev.correcthooks.v3` package containing the v3 signature implementation. To sign and verify v3 signatures, change imports from `dev.correcthooks.v2` to `dev.correcthooks.v3`. The v2 implementation is still available in `dev.correcthooks.v2`.
- **Added:** Support for ML-DSA-44 (post-quantum) signatures. Use `CorrectHooks.generateSecretSigningKey(Algorithm.ML_DSA_44)` to generate an ML-DSA-44 signing key. `sign` and `Verifier` select the algorithm from the key.
- **Added:** `CorrectHooks.joinSignatures` combines multiple signatures into a single `correct-hooks-signature` header value. A header can contain any number of v3 signatures and at most one v1 and one v2 signature.
- **Added:** The v3 `Verifier` supports multiple v3 signatures in one header. All v3 signatures must be valid and have the same webhook id.
- **Note:** Correct Hooks versions below 0.4.0 fail v2 verification if the `correct-hooks-signature` header contains more than one v3 signature. If you need to send multiple v3 signatures while you still have consumers on those versions (we believe there are few), temporarily put the v3 signatures in a separate header, eg. `correct-hooks-signature-v3`, and have v3 consumers pass that header's value to `verify`. If you are just starting to use Correct Hooks, or all of your consumers have upgraded, use the standard `correct-hooks-signature` header for all signatures.
- **Changed:** The following changes apply when moving from `dev.correcthooks.v2` to `dev.correcthooks.v3`:
  - `generateSecretSigningKey` takes an optional `Algorithm`. The default is Ed25519.
  - `SecretSigningKey` is validated when it is deserialized, so `SignException.Kind.INVALID_SIGNING_KEY` has been removed. `SecretSigningKey` no longer has public fields or implements `equals`. Keys can be identified with the new `getKeyId` method.
  - `createPublicVerifyingKeySet` throws `CreatePublicVerifyingKeySetException` with `DUPLICATE_KEY_ID` if two keys have the same id. `INVALID_KEY_FOUND` has been removed.
  - `VerifiedData` has been renamed to `VerifiedSignatureData`.
  - The `Verifier` times out requests for the public verifying key set after 5 seconds instead of 10.
- **Changed:** To support webhook consumers that have not upgraded, sign requests with both `v2.CorrectHooks.sign` and `v3.CorrectHooks.sign`, and combine the results with `v3.CorrectHooks.joinSignatures`. Existing serialized Ed25519 signing keys can be used for both versions.
- **Fixed:** The v2 verifier no longer rejects a header that has multiple signatures of a different version.

## 0.3.0 (30. November, 2026)

- **Added:** Initial Release
