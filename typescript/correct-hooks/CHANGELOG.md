# Changelog

All notable changes to the `correct-hooks` TypeScript package will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0

- **Added:** `v3` export containing the v3 signature implementation.
- **Added:** Support for ML-DSA-44 (post-quantum) signatures. Use `generateSecretSigningKey("MlDsa44")` to generate an ML-DSA-44 signing key. `sign` and `Verifier` select the algorithm from the key.
- **Added:** `joinSignatures` combines multiple signatures into a single `correct-hooks-signature` header value. A header can contain any number of v3 signatures and at most one v1 and one v2 signature.
- **Added:** The v3 `Verifier` supports multiple v3 signatures in one header. All v3 signatures must be valid and have the same webhook id.
- **Note:** Correct Hooks versions below 0.4.0 fail v1 and v2 verification if the `correct-hooks-signature` header contains more than one v3 signature. If you need to send multiple v3 signatures while you still have consumers on those versions (we believe there are few), temporarily put the v3 signatures in a separate header, eg. `correct-hooks-signature-v3`, and have v3 consumers pass that header's value to `verify`. If you are just starting to use Correct Hooks, or all of your consumers have upgraded, use the standard `correct-hooks-signature` header for all signatures.
- **Added:** The v3 `Verifier` times out requests for the public verifying key set after 5 seconds.
- **Changed:** Node.js 24.7.0 or later is required. Importing the package with an earlier version throws an error.
- **Changed:** The package root now re-exports `v3`, so `sign` and `Verifier` produce and verify v3 signatures. To keep signing and verifying v2 signatures, use `import { v2 } from "@handlewithcare/correct-hooks"` and call `v2.sign` / `v2.Verifier`.
- **Changed:** `SecretSigningKey` and `PublicVerifyingKeySet` are now classes. Load a serialized signing key with `SecretSigningKey.fromJson(JSON.parse(secretSigningKeyJson))`. `JSON.stringify` still serializes both.
- **Changed:** `generateSecretSigningKey` takes an optional `Algorithm`. The default is Ed25519.
- **Changed:** `SecretSigningKey` is validated when it is loaded with `fromJson`, so the `InvalidSigningKey` `SignError` has been removed. Keys can be identified with the new `keyId` property.
- **Changed:** `createPublicVerifyingKeySet` throws a `DuplicateKeyId` error if two keys have the same id. The `InvalidKeyFound` error has been removed.
- **Changed:** `VerifiedData` has been renamed to `VerifiedSignatureData`.
- **Changed:** To support webhook consumers that have not upgraded, sign requests with both `v2.sign` and `sign`, and combine the results with `joinSignatures`. Existing serialized Ed25519 signing keys can be used for both versions.
- **Changed:** `SignatureHeaderComponents`, `encodeSignatureHeader`, and `decodeSignatureHeader`, which were only public for internal testing, have been removed from the `v2` export.
- **Fixed:** The v1 and v2 verifiers no longer reject a header that has multiple signatures of a different version.
- **Fixed:** Concurrent calls to the v2 `Verifier` now share the result of a public verifying key set request, including a failed one, instead of each repeating the request in turn. The v1 `Verifier` now shares successful results.

## 0.3.0 (24. November, 2026)

- **Added:** `v2` export containing the v2 signature implementation.
- **Changed:** The package root now re-exports `v2`, so `sign` and `Verifier` produce and verify v2 signatures.
- **Changed:** `sign` returns a single string that should be set as the `correct-hooks-signature` header. The `correct-hooks-signature-components` header is no longer used.
- **Changed:** `verify` no longer requires a `correct-hooks-signature-components` header value.
- **Changed:** The `recipientId` and `targetUrl` pair has been replaced by a single `targetId`. `SignArgs`, `VerifierConfig`, and `VerifyArgs` are affected.
- **Changed:** The previous v1 signing and verification methods can be accessed through the `v1` export. To keep signing and verifying v1 signatures, use `import { v1 } from "correct-hooks"` and call `v1.sign` / `v1.Verifier`.
- **Changed:** To include both v1 and v2 signatures in a webhook request, call both sign methods, and concatenate the `correct-hooks-signature` values together separated by a space.

## 0.2.0 (12. November, 2026)

- **Added:** When loading public verifying key sets, verifiers now ignore keys that have unexpected fields (which could indicate manual manipulation of the key set and a potentially leaked secret).
