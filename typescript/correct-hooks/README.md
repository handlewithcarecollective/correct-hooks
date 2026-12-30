# correct-hooks

See the [Correct Hooks](https://github.com/handlewithcarecollective/correct-hooks) repo for full information.

## Quickstart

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

Correct Hooks defaults to using Ed25519 signatures but also supports ML-DSA for PQC compatibility. Webhook producers can change the algorithm used to sign their signatures at any time in a matter of minutes without any action required by webhook consumers by creating a new signing key with the desired algorithm and rotating out the old signing key (see [key rotation](https://github.com/handlewithcarecollective/correct-hooks#key-rotation)). You can also sign signatures with multiple algorithms for redundancy. All signatures must be valid and consistent with each other, and all signing keys must be in your public verifying keyset for the request to verify successfully.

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
