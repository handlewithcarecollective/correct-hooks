# Correct Hooks

A set of cross-language libraries that perform asymmetric signing, verification, and key management for webhook authentication. 

Correct Hooks makes one of the most secure authentication mechanisms for webhooks the easiest to implement for both webhook producers and consumers, so you can securely serve webhooks from your own infrastructure.

## Table of Contents

- [Why](#why)
- [Language Support](#language-support)
- [Under the Hood](#under-the-hood)
- [Quickstart - Typescript](#quickstart---typescript)
- [Quickstart - Python](#quickstart---python)
- [Quickstart - Rust](#quickstart---rust)
- [Key Rotation](#key-rotation)
- [Migration](#migration)
- [Upgrades](#upgrades)
- [Other concerns](#other-concerns)
- [Looking for someone to collaborate with?](#looking-for-someone-to-collaborate-with)
- [Security](#security)

## Why

Because the existing options are bad. If you want to provide webhooks to your users, you quickly discover that unlike with regular api auth there are few prebuilt auth systems intended for use with webhooks. The options that do exist require you to implement complex secret management systems if you want to serve webhooks from your own infrastructure.

Most webhook producers authenticate their webhooks using symmetric signatures (HMAC). Signing and verifying a symmetric signature is easy, and naive authentication implementations using symmetric signatures start off simple. But because symmetric signatures use the same secret key for signing and verification, the webhook producer has to keep a unique shared secret for every user they have (and in practice every endpoint they send a webhook to). Managing a set of shared secrets that scales with the size of your customer base creates a cascade of security and quality of service liabilities that introduce significant system complexity to resolve.

Asymmetric signatures on the other hand do not have this problem. The webhook producer can hold a single private signing key stored in a secret manager and all webhook consumers can access the public verifying key through a public endpoint the webhook producer provides. When the key needs to be rotated, the webhook producer updates their public verifying key set, and webhook consumers can automatically retrieve the new verifying key for a zero-downtime rotation.

But actually signing and verifying asymmetric signatures is much harder than symmetric signatures. Identifying how to format and distribute asymmetric keys is time consuming, and the steps to properly sign and verify an asymmetric signature are not always intuitive, requiring extra data in the signature message and reaching into cryptography libraries that are not always well documented and contain sharp edges. Even if a webhook producer is willing to take the time to implement asymmetric signing they may not want to put the burden of properly verifying those signatures on their customers.

The goal of Correct Hooks is to provide the best of both worlds, encapsulating the code to sign, verify, and manage keys for asymmetric signatures in a user friendly library with language support that covers the needs of the large majority of developers, making the auth solution that is the most fundamentally secure the easiest to implement for both webhook producers and consumers.

## Language Support 
Correct Hooks is in the early stages of development but is usable. We have support for [Typescript](#quickstart---typescript), [Python](#quickstart---python), and [Rust](#quickstart---rust) and are planning to add support for Java, Go, and C#. We will continue evaluating additional languages to support. If you have a language you want us to support [let us know](https://forms.gle/XbpSgS5ubg9x8M826)!

If you want support for your language of choice before we get to it, we would love to help you write a community library! Using the existing library implementations as references, you can implement Correct Hooks in a new language pretty quickly. We can advise on key points of the implementation that need to be covered as well as any questions around the library's cryptographic steps. We have a cross language test suite that is easy to connect to Correct Hooks libraries in any language, so you only have to write code for the library itself and a small test server. We are planning to write a spec for Correct Hooks libraries as well. 

## Under the Hood
Correct Hooks is designed to be used securely without webhook producers or consumers needing in depth knowledge of its underlying cryptographic primitives, but you can see details of Correct Hooks' keys, signatures, and verification steps documented in [Correct Hooks Internals](correct-hooks-internals.md).

## Quickstart - Typescript

[Back to top](#correct-hooks)

### Installation
```
npm i @handlewithcare/correct-hooks
```

### Webhook Producers

#### Key generation
To sign requests, you first need to generate a secret signing key. The key serializes to a json string which should be stored in your secret manager. The secret signing 
key should be treated as an opaque blob, and you should never edit its contents.
```typescript
import { generateSecretSigningKey } from "@handlewithcare/correct-hooks";

const secretSigningKey = generateSecretSigningKey();
const secretSigningKeyJson = JSON.stringify(secretSigningKey);
```

#### Public key generation
For your webhook consumers to verify your signatures, they need the public verifying key set for your signing keys.

`createPublicVerifyingKeySet` creates a public verifying key set from a list of your secret keys. 
You should serialize the public verifying key set to a json string and serve it from a public GET endpoint. Document this endpoint's url
for your webhook consumers. Initial deployments can serve the public verifying key set directly. Moderate and large scale deployments may
want to put this endpoint behind a CDN.
```typescript
import { createPublicVerifyingKeySet } from "@handlewithcare/correct-hooks";

const publicVerifyingKeySet = createPublicVerifyingKeySet([secretSigningKey]);
const publicVerifyingKeySetJson = JSON.stringify(publicVerifyingKeySet);
```

#### Sign a request

Sign the request data and set the header `correct-hooks-signature` to
the returned value. See [SignArgs](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/typescript/correct-hooks/src/v3.ts#L471) for argument details.
```typescript
import { sign } from "@handlewithcare/correct-hooks";

const correctHooksSignature = sign({
  webhookId,
  targetId,
  method,
  requestBody,
  secretSigningKey,
});
```

#### Sign with alternate and multiple algorithms

Correct Hooks defaults to using Ed25519 signatures but also supports ML-DSA for PQC compatibility. Webhook producers can change the algorithm used to sign their signatures at any time in a matter of minutes without any action required by webhook consumers by creating a new signing key with the desired algorithm and rotating out the old signing key (see [key rotation](#key-rotation) below). You can also sign signatures with multiple algorithms for redundancy. All signatures must be valid and consistent with each other, and all signing keys must be in your public verifying keyset for the request to verify successfully.
```typescript
import { generateSecretSigningKey, joinSignatures, sign } from "@handlewithcare/correct-hooks";

const ed25519SecretSigningKey = generateSecretSigningKey();
const mldsaSecretSigningKey = generateSecretSigningKey("MlDsa44");

const ed25519Signature = sign({
  webhookId,
  targetId,
  method,
  requestBody,
  secretSigningKey: ed25519SecretSigningKey,
});

const mldsaSignature = sign({
  webhookId,
  targetId,
  method,
  requestBody,
  secretSigningKey: mldsaSecretSigningKey,
});

const multiAlgorithmSignature = joinSignatures([ed25519Signature, mldsaSignature]);
```

### Webhook Consumers

#### Create a verifier
Create a Verifier with the webhook producer's public verifying key set url. You should create a Verifier once when your backend instance starts and reuse it for all requests to that instance.

See [VerifierConfig](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/typescript/correct-hooks/src/v3.ts#L687) for argument details.

```typescript
import { Verifier } from "@handlewithcare/correct-hooks";

const verifier = new Verifier({
  publicVerifyingKeySetUrl,
});
```

#### Verify a request
Verify a request with the Verifier. Any error indicates that the signature is invalid and that the request should be immediately rejected. When verification is successful, `verify` returns the verified webhook id for the webhook.

See [VerifyArgs](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/typescript/correct-hooks/src/v3.ts#L527) for argument details.
```typescript
let verifiedData;
try {
  verifiedData = await verifier.verify({
    targetId,
    method,
    correctHooksSignature,
    requestBody,
  });
} catch {
  return StatusCode.FORBIDDEN;
}
const { webhookId } = verifiedData;
```

## Quickstart - Python

[Back to top](#correct-hooks)

### Installation
```
pip install correct_hooks
```

### Webhook Producers

#### Key generation
To sign requests, you first need to generate a secret signing key. The key serializes to a json string which should be stored in your secret manager. 

The secret signing key should be treated as an opaque blob, and you should never edit its contents.
```python
from correct_hooks import generate_secret_signing_key

secret_signing_key = generate_secret_signing_key()
secret_signing_key_json = secret_signing_key.to_json()
```

#### Public key generation
For your webhook consumers to verify your signatures, they need the public verifying key set for your signing keys.

`create_public_verifying_key_set` creates a public verifying key set from a list of your secret keys. 
You should serialize the public verifying key set to a json string and serve it from a public GET endpoint. Document this endpoint's url
for your webhook consumers. Initial deployments can serve the public verifying key set directly. Moderate and large scale deployments may
want to put this endpoint behind a CDN.
```python
from correct_hooks import create_public_verifying_key_set

public_verifying_key_set = create_public_verifying_key_set([secret_signing_key])
public_verifying_key_set_json = public_verifying_key_set.to_json()
```

#### Sign a request

Sign the request data and set the header `correct-hooks-signature` to
the returned value. See [SignArgs](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/python/correct_hooks/src/correct_hooks/v3.py#L436) for argument details.
```python
from correct_hooks import (sign, SignArgs)

correct_hooks_signature = sign(
  SignArgs(
    webhook_id=webhook_id,
    target_id=target_id,
    method=method,
    request_body=request_body,
    secret_signing_key=secret_signing_key,
  )
)
```

#### Sign with alternate and multiple algorithms

Correct Hooks defaults to using Ed25519 signatures but also supports ML-DSA for PQC compatibility. Webhook producers can change the algorithm used to sign their signatures at any time in a matter of minutes without any action required by webhook consumers by creating a new signing key with the desired algorithm and rotating out the old signing key (see [key rotation](#key-rotation) below). You can also sign signatures with multiple algorithms for redundancy. All signatures must be valid and consistent with each other, and all signing keys must be in your public verifying keyset for the request to verify successfully.
```python
from correct_hooks import (Algorithm, SignArgs, generate_secret_signing_key, join_signatures, sign)

ed25519_secret_signing_key = generate_secret_signing_key()
mldsa_secret_signing_key = generate_secret_signing_key(Algorithm.ML_DSA_44)

ed25519_signature = sign(
  SignArgs(
    webhook_id=webhook_id,
    target_id=target_id,
    method=method,
    request_body=request_body,
    secret_signing_key=ed25519_secret_signing_key,
  )
)

mldsa_signature = sign(
  SignArgs(
    webhook_id=webhook_id,
    target_id=target_id,
    method=method,
    request_body=request_body,
    secret_signing_key=mldsa_secret_signing_key,
  )
)

multi_algorithm_signature = join_signatures([ed25519_signature, mldsa_signature])
```

### Webhook Consumers

#### Create a verifier
Create a Verifier with the webhook producer's public verifying key set url. You should create a Verifier once when your backend instance starts and reuse it for all requests to that instance.

See [VerifierConfig](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/python/correct_hooks/src/correct_hooks/v3.py#L621) for argument details.

```python
from correct_hooks import (Verifier, VerifierConfig)
from pydantic import AnyUrl

verifier = Verifier(
  VerifierConfig(
    public_verifying_key_set_url=AnyUrl(public_verifying_key_set_url),
  )
)
```

#### Verify a request
Verify a request with the Verifier. Any error indicates that the signature is invalid and that the request should be immediately rejected. When verification is successful, `verify` returns the verified webhook id for the webhook.

See [VerifyArgs](https://github.com/handlewithcarecollective/correct-hooks/blob/fbd44601028f7609965de504b8a9af99d64d2365/python/correct_hooks/src/correct_hooks/v3.py#L465) for argument details.
```python
from correct_hooks import VerifyArgs

try:
  verified_data = await verifier.verify(
    VerifyArgs(
      target_id=target_id,
      method=method,
      correct_hooks_signature=correct_hooks_signature,
      request_body=request_body,
    )
  )
except Exception:
  return HTTPStatus.FORBIDDEN

webhook_id = verified_data.webhook_id
```


## Quickstart - Rust

[Back to top](#correct-hooks)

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

Correct Hooks defaults to using Ed25519 signatures but also supports ML-DSA for PQC compatibility. Webhook producers can change the algorithm used to sign their signatures at any time in a matter of minutes without any action required by webhook consumers by creating a new signing key with the desired algorithm and rotating out the old signing key (see [key rotation](#key-rotation) below). You can also sign signatures with multiple algorithms for redundancy. All signatures must be valid and consistent with each other, and all signing keys must be in your public verifying keyset for the request to verify successfully.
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


## Key Rotation

[Back to top](#correct-hooks)

One of the great things about asymmetric signatures is that rotating keys is exceptionally easy. The basic steps are as follows.
1. Generate a new signing key.
2. Create and publish a new public verifying key set with your new and old secret signing keys (eg. `createPublicVerifyingKeySet([oldSecretKey, newSecretKey])`). If you put your public verifying key set behind a cache or cdn, purge the cache.
3. Start signing requests with your new secret signing key
4. Create and publish a new public verifying key set with just your new secret signing key (eg. `createPublicVerifyingKeySet([newSecretKey])`). If you put your public verifying key set behind a cache or cdn, purge the cache.
5. Enjoy your afternoon

When you rotate your key, your webhook consumer's Verifiers will automatically retrieve the new public verifying key set, so you can do this as much as you want and no one will even notice. Go nuts. What else do you have going on on a Friday?


## Migration

[Back to top](#correct-hooks)

Correct Hooks is designed so that it can be used in parallel with other webhook authentication approaches, allowing you to migrate your existing webhook system to Correct Hooks without downtime. To start migrating to Correct Hooks, all you have to do is add the Correct Hooks header to your webhook requests.


## Upgrades

[Back to top](#correct-hooks)

Correct Hooks is designed to be independently upgradable by webhook producers and consumers. There are two version numbers that need to be paid attention to when upgrading, the library version and the signature version.

Correct Hooks libraries use semantic versioning and may have breaking changes on major version updates or prior to a 1.0 release, on minor version updates.
A Correct Hooks library also has a signature version, generally stored in the `SIGNATURE_VERSION` constant. An update with breaking changes 
will not necessarily change a library's signature version, but changing the signature version will constitute a breaking change.

Correct Hooks libraries sign signatures with their `SIGNATURE_VERSION` by default but provide functions to sign signatures with earlier versions. When performing a Correct Hooks update that has breaking changes, signers should check if the signature version has changed (see [changelogs](CHANGELOG.md)). If it has, you can create signatures with both the new signature version and the old signature version and join them into one header with the `join_signatures` function. Correct Hooks libraries also have functions to verify signatures with versions less than or equal to their signature version. This allows webhook consumers to update their version of Correct Hooks whenever they want, and allows webhook producers to upgrade Correct Hooks without downtime, supporting multiple signature versions until they choose to deprecate and remove support for older versions.

## Other concerns

[Back to top](#correct-hooks)

### I'm using \<INSERT OBSCURE LANGUAGE\>. How do I verify webhooks?
If you are a webhook consumer using a language we do not provide library support for, there are a few things you can do:
1. Let us know. The goal of this project is to provide the language support for the large majority of developers. If there is enough demand, we can add official support for a language.
2. Implement the verification steps yourself, or even better build a community library for your language! Using the existing library implementations as references, you can implement Correct Hooks in a new language pretty quickly. We have resources that make implementing a community library easy, in particular a cross language test suite, and can advise on key steps the library needs function properly (also see [Language Support](#language-support)).

### Don't I still need a unique private key for every endpoint I send webhooks to?
No. I don't know how this idea got started, but I see it cited a lot. Correct hooks includes all the information in its signature needed to confirm that a request was both signed by the webhook producer and is intended to be received by the consumer and endpoint it was sent to. One private key can be used for all webhooks sent by the webhook producer.

### Isn't asymmetric signing slow?
Nope. Evaluations of signing methods often fall into a performance optimization trap, evaluating how fast two algorithms are compared to each other instead of whether the difference matters.

While symmetric HMAC signatures are in fact extremely fast to sign and verify, the modern ed25519 algorithm Correct Hooks uses for its signatures is also very fast. Profiling on my laptop, signing a 5 KiB payload with ed25519 in Rust takes 27μs. That is a rate of 37,000 signatures per second on a single cpu thread. Typescript came in at (a mere) 28,000 signatures per second. This has no meaningful impact on the performance of a webhook system.

Accelerated requirements for PQC support complicate this picture somewhat as the existing standard PQC signing algorithms are slower than the gold standard classical algorithms, and improved PQC algorithms are not quite ready for production. However, the cost of signing with PQC algorithms is still insignificant compared to the overall cost of delivering webhooks.

### What other considerations do I need to keep in mind when building a webook system?
Correct Hooks makes webhook signing, verification, and key management easy, but there are additional security and quality of service considerations to take into account when building a webhook system. These include but are not limited to enforcing https, protecting against SSRF attacks, implementing reliable retries, and dead letter management. The [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md#operational-considerations) spec has good recommendations to consider when building a webhook system.

## Looking for someone to collaborate with?
[Back to top](#correct-hooks)

Reach out to [Handle with Care](https://handlewithcare.dev/#get-in-touch)! The code and infrastructure required for a well designed webhook system is actually not too complicated, but it can be time consuming to identify and design around all of the requirements for the first time and then realize you missed something and have to wedge new requirements in. If you want full control over your webhooks but don't want to reinvent the wheel, come talk to us! We're cool and can help get your team up and running with webhooks quickly.  

## Security
If you discover a security vulnerability within Correct Hooks, please report it via [GitHub Security Advisories](https://github.com/handlewithcarecollective/correct-hooks/security/advisories/new).

All reports will be promptly addressed, and you'll be credited accordingly.
