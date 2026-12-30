# Correct Hooks

See the [Correct Hooks](https://github.com/handlewithcarecollective/correct-hooks) repo for full information.

## Quickstart

### Installation
```
cargo add correct_hooks
```

### Webhook Producers

#### Key generation
To sign requests, you first need to generate a secret signing key. The key serializes to a json string which should be stored in your secret manager. The secret signing key should be treated as an opaque blob, and you should never edit its contents.
```rust
use correct_hooks::generate_secret_signing_key;

let secret_signing_key = generate_secret_signing_key(None);
let secret_signing_key_json = serde_json::to_string(&secret_signing_key).unwrap();
```

#### Public key generation
For your webhook consumers to verify your signatures, they need the public verifying key set for your signing keys.

`create_public_verifying_key_set` creates a public verifying key set from a list of your secret keys. 
You should serialize the public verifying key set to a json string and serve it from a public GET endpoint. Document this endpoint's url
for your webhook consumers. Initial deployments can serve the public verifying key set directly. Moderate and large scale deployments may
want to put this endpoint behind a CDN.
```rust
use correct_hooks::create_public_verifying_key_set;

let public_verifying_key_set = create_public_verifying_key_set(&[secret_signing_key.clone()]).unwrap();
let public_verifying_key_set_json = serde_json::to_string(&public_verifying_key_set).unwrap();
```

#### Sign a request

Sign the request data and set the header `correct-hooks-signature` to
the returned value. See [SignArgs](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/rust/correct_hooks/src/v3.rs#L528) for argument details.
```rust
use correct_hooks::{SignArgs, sign};

let correct_hooks_signature = sign(SignArgs {
  webhook_id,
  target_id,
  method,
  request_body,
  secret_signing_key: &secret_signing_key,
})
.unwrap();
```

#### Sign with alternate and multiple algorithms

Correct Hooks defaults to using Ed25519 signatures but also supports ML-DSA for PQC compatibility. Webhook producers can change the algorithm used to sign their signatures at any time in a matter of minutes without any action required by webhook consumers by creating a new signing key with the desired algorithm and rotating out the old signing key (see [key rotation](https://github.com/handlewithcarecollective/correct-hooks#key-rotation)). You can also sign signatures with multiple algorithms for redundancy. All signatures must be valid and consistent with each other, and all signing keys must be in your public verifying keyset for the request to verify successfully.
```rust
use correct_hooks::{Algorithm, SignArgs, generate_secret_signing_key, join_signatures, sign};

let ed25519_secret_signing_key = generate_secret_signing_key(None);
let mldsa_secret_signing_key = generate_secret_signing_key(Some(Algorithm::MlDsa44));

let ed25519_signature = sign(SignArgs {
  webhook_id,
  target_id,
  method,
  request_body,
  secret_signing_key: &ed25519_secret_signing_key,
})
.unwrap();

let mldsa_signature = sign(SignArgs {
  webhook_id,
  target_id,
  method,
  request_body,
  secret_signing_key: &mldsa_secret_signing_key,
})
.unwrap();

let multi_algorithm_signature = join_signatures(&[ed25519_signature, mldsa_signature]).unwrap();
```

### Webhook Consumers

#### Create a verifier
Create a Verifier with the webhook producer's public verifying key set url. You should create a Verifier once when your backend instance starts and reuse it for all requests to that instance.

See [VerifierConfig](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/rust/correct_hooks/src/v3.rs#L752) for argument details.

```rust
use correct_hooks::{Verifier, VerifierConfig};

let verifier = Verifier::new(VerifierConfig {
  public_verifying_key_set_url,
  signature_ttl_seconds: None,
  public_verifying_key_set_ttl_seconds: None,
});
```

#### Verify a request
Verify a request with the Verifier. Any error indicates that the signature is invalid and that the request should be immediately rejected. When verification is successful, `verify` returns the verified webhook id for the webhook.

See [VerifyArgs](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/rust/correct_hooks/src/v3.rs#L566) for argument details.
```rust
use correct_hooks::VerifyArgs;

let verify_result = verifier
  .verify(VerifyArgs {
    target_id,
    method,
    correct_hooks_signature,
    request_body,
  })
  .await;

if verify_result.is_err() {
  return StatusCode::FORBIDDEN;
}
let verified_data = verify_result.unwrap();
let webhook_id = verified_data.webhook_id;
```