# Changelog

All notable changes to the `correct_hooks` C# package will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0

- **Added:** `CorrectHooks.V3` namespace containing the v3 signature implementation. To sign and verify v3 signatures, change `using` directives from `CorrectHooks.V2` to `CorrectHooks.V3`. The v2 implementation is still available in `CorrectHooks.V2`.
- **Added:** Support for ML-DSA-44 (post-quantum) signatures. Use `GenerateSecretSigningKey(Algorithm.MlDsa44)` to generate an ML-DSA-44 signing key. `Sign` and `Verifier` select the algorithm from the key.
- **Added:** `JoinSignatures` combines multiple signatures into a single `correct-hooks-signature` header value. A header can contain any number of v3 signatures and at most one v1 and one v2 signature.
- **Added:** The v3 `Verifier` supports multiple v3 signatures in one header. All v3 signatures must be valid and have the same webhook id.
- **Note:** Correct Hooks versions below 0.4.0 fail v2 verification if the `correct-hooks-signature` header contains more than one v3 signature. If you need to send multiple v3 signatures while you still have consumers on those versions (we believe there are few), temporarily put the v3 signatures in a separate header, eg. `correct-hooks-signature-v3`, and have v3 consumers pass that header's value to `VerifyAsync`. If you are just starting to use Correct Hooks, or all of your consumers have upgraded, use the standard `correct-hooks-signature` header for all signatures.
- **Changed:** The following changes apply when moving from `CorrectHooks.V2` to `CorrectHooks.V3`:
  - `GenerateSecretSigningKey` takes an optional `Algorithm`. The default is Ed25519.
  - `SecretSigningKey` is validated when it is deserialized, so `SignErrorKind.InvalidSigningKey` has been removed. Keys can be identified with the new `KeyId` property.
  - `CreatePublicVerifyingKeySet` throws `CreatePublicVerifyingKeySetException` with `DuplicateKeyId` if two keys have the same id. `InvalidKeyFound` has been removed.
  - `VerifiedData` has been renamed to `VerifiedSignatureData`.
  - The `Verifier` times out requests for the public verifying key set after 5 seconds.
- **Changed:** To support webhook consumers that have not upgraded, sign requests with both `V2.CorrectHooks.Sign` and `V3.CorrectHooks.Sign`, and combine the results with `V3.CorrectHooks.JoinSignatures`. Existing serialized Ed25519 signing keys can be used for both versions.
- **Fixed:** The v2 verifier no longer rejects a header that has multiple signatures of a different version.

## 0.3.0 (6. December, 2026)

- **Added:** Initial Release
