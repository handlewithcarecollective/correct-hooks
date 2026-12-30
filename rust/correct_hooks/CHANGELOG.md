# Changelog

All notable changes to the `correct_hooks` Rust crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0

- **Added:** `correct_hooks::v3` module containing the v3 signature implementation.
- **Added:** Support for ML-DSA-44 (post-quantum) signatures. Use `generate_secret_signing_key(Some(Algorithm::MlDsa44))` to generate an ML-DSA-44 signing key. `sign` and `Verifier` select the algorithm from the key.
- **Added:** `join_signatures` combines multiple signatures into a single `correct-hooks-signature` header value. A header can contain any number of v3 signatures and at most one v1 and one v2 signature.
- **Added:** The v3 `Verifier` supports multiple v3 signatures in one header. All v3 signatures must be valid and have the same webhook id.
- **Note:** Correct Hooks versions below 0.4.0 fail v1 and v2 verification if the `correct-hooks-signature` header contains more than one v3 signature. If you still have consumers on these versions (we believe there are few if any), and you need to send multiple v3 signatures, temporarily put the v3 signatures in a separate header, eg. `correct-hooks-signature-v3`, and have v3 consumers pass that header's value to `verify`. If you are just starting to use Correct Hooks, or all of your consumers have upgraded, you should use the regular `correct-hooks-signature` header for all signatures.
- **Added:** The v3 `Verifier` times out requests for the public verifying key set after 5 seconds.
- **Changed:** The crate root (`correct_hooks::*`) now re-exports `correct_hooks::v3`, so `sign` and `Verifier` produce and verify v3 signatures. To keep signing and verifying v2 signatures, change imports from `correct_hooks::*` to `correct_hooks::v2::*`.
- **Changed:** `generate_secret_signing_key` takes an `Option<Algorithm>`. Use `None` for the default, Ed25519.
- **Changed:** `SecretSigningKey` is validated when it is deserialized, so `SignError::InvalidSigningKey` has been removed. `SecretSigningKey` no longer implements `PartialEq`. Keys can be identified with the new `key_id` method.
- **Changed:** `create_public_verifying_key_set` returns `CreatePublicVerifyingKeySetError::DuplicateKeyId` if two keys have the same id. `CreatePublicVerifyingKeySetError::InvalidKeyFound` has been removed.
- **Changed:** `VerifiedData` has been renamed to `VerifiedSignatureData`.
- **Changed:** To support webhook consumers that have not upgraded, sign requests with both `v2::sign` and `sign`, and combine the results with `join_signatures`. Existing serialized Ed25519 signing keys can be used for both versions.
- **Fixed:** The v1 and v2 verifiers no longer reject a header that has multiple signatures of a different version.
- **Fixed:** When the public verifying key set can't be retrieved, concurrent calls to the v2 `Verifier` now share the failed result instead of each retrying the request in turn.

## 0.3.0 (24. November, 2026)

- **Added:** `correct_hooks::v2` module containing the v2 signature implementation.
- **Changed:** The crate root (`correct_hooks::*`) now re-exports `correct_hooks::v2`, so `sign` and `Verifier` produce and verify v2 signatures.
- **Changed:** `sign` returns a single `String` that should be set as the `correct-hooks-signature` header. The `correct-hooks-signature-components` header is no longer used.
- **Changed:** `verify` no longer requires a `correct-hooks-signature-components` header value.
- **Changed:** The `recipient_id` and `target_url` pair has been replaced by a single `target_id`. `SignArgs`, `VerifierConfig`, and `VerifyArgs` are affected.
- **Changed:** The previous v1 signing and verification methods can be accessed through the `correct_hooks::v1` module. To keep signing and verifying v1 signatures, change imports from `correct_hooks::*` to `correct_hooks::v1::*`.
- **Changed:** To include both v1 and v2 signatures in a webhook request, call both sign methods, and concatenate the `correct-hooks-signature` values together separated by a space.

## 0.2.0 (12. November, 2026)

- **Added:** When loading public verifying key sets, verifiers now ignore keys that have unexpected fields (which could indicate manual manipulation of the key set and a potentially leaked secret).
