# Correct Hooks Internals

Correct Hooks is designed to be used securely without webhook producers or consumers needing in depth knowledge of its underlying cryptographic primitives, but as a system designer or tech lead, it’s important to verify that your auth system actually works the way it says it does. So if you’re here reading this, like actually reading it, with your eyes, congratulations! You actually care about how the tools you use work and aren’t just accepting my empty promises. That’s great.

If you have not already, I would recommend reading through one of our [quickstarts](https://github.com/handlewithcarecollective/correct-hooks#table-of-contents) to get an understanding of how the library is used. We will be referencing functions explained in the quickstarts throughout this doc.

We’ll go over how keys are managed with Correct Hooks, what goes into the Correct Hooks signature header, and how the verifiers work. When referencing functions and other language symbols, we will be using the [Rust](https://github.com/handlewithcarecollective/correct-hooks#quickstart---rust) library’s naming semantics (snake case for functions, upper camel case for structs/classes).

## The algorithm
Correct Hooks uses [Ed25519](https://www.rfc-editor.org/info/rfc8032/#section-5) and [ML-DSA](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf) signatures. All keys and signatures with made for Ed25519 by default. Webhook producers opt into ML-DSA signatures when creating a key, and that key type determines the algorithm used to sign a signature. A combination of Ed25519 and ML-DSA signatures can also be included in one signature for redundancy. Webhook producers can change the algorithm used to sign their signatures in a matter of minutes at any time without action required by their webhook consumers.

Verifiers currently also verify signatures signed with Ed448, ECDSA P-384, and ECDSA P-521. Correct Hooks does not generate keys for these algorithms or sign signatures with them. Verifier support is included, so that support for these algorithms can be added in the future without requiring any migration by webhook consumers. We may remove verifier support for these algorithms at any time if we conclude that they will not be necessary. Since the security lanscape is evolving, these algorithms are only included to leave future options open.

All base64 encodings are [urlsafe with no padding](https://www.rfc-editor.org/info/rfc4648/#section-5).

## Keys
Correct Hooks has two built in key types, SecretSigningKey and PublicVerifyingKeySet. These classes hold the key details and serialize directly to a JWK and JWKS respectively. If you are not already familiar with JWKs, a JWK is a JSON Web Key and a JWKS is a JSON Web Key Set (see [RFC 7517](https://www.rfc-editor.org/info/rfc7517/)). I avoid using these acronyms in most of Correct Hooks’ public interfaces both to be explicit about the use and secrecy of the keys and to avoid a confusing acronym. 

An Ed25519 SecretSigningKey has the following fields (see [RFC 8037](https://www.rfc-editor.org/info/rfc8037/))
```
{
  "kid": assigned to a key by Correct Hooks when it is created and is used to identify the correct
         public key to verify a request with
  "kty": set to "OKP"
  "crv": set to "Ed25519"
  "x": the key's public bytes
  "d": the key's secret bytes
}
```

An ML-DSA-44 SecretSigningKey has the following fields (see [RFC 9964](https://www.rfc-editor.org/info/rfc9964/))
```
{
  "kid": assigned to a key by Correct Hooks when it is created and is used to identify the correct
         public key to verify a request with
  "kty": set to "AKP"
  "alg": set to "ML-DSA-44"
  "pub": the key's public bytes
  "priv": the 32 byte secret seed the key is generated from
}
```

A PublicVerifyingKeySet has the following fields
```
{
  "keys": an array of public JWKs with the same fields as the SecretSigningKeys, except with no
          "d" field for Ed25519 keys and no "priv" field for ML-DSA-44 keys
}
```

A SecretSigningKey is created with the `generate_secret_signing_key` function. This function defaults to creating an Ed25519, but takes an optional parameter that allows
specifying an ML-DSA key should be created.

A PublicVerifyingKeySet is created with the `create_public_verifying_key_set` function. `create_public_verifying_key_set` takes a list of SecretSigningKey and returns the corresponding public JWKS. The webhook producer must provide all of the signing keys they want to be represented in the public verifying key set when the key set is made. This avoids a situation where a potentially compromised secret key was rotated out, but its public key is not removed from the public verifying key set. 

Correct Hooks is designed to work directly with the keys it creates, and while we cannot stop anyone from manually editing the json of a key after it is serialized, we recommend against it. As an extra security feature, the Verifier class ignores public keys that have unexpected fields or an unsupported key type. In the event that a secret is leaked in the public verifying key set, that key will functionally be disabled until it is rotated.

## Signature
A Correct Hooks signature message contains the following elements
* webhook id: a unique identifier for the webhook and that is reused on any delivery retries.
* key id: the id of the secret signing key used to sign the signature message
* timestamp: the time the signature was created in seconds since unix epoch.
* target id: a unique id the webhook producer assigns to an endpoint when it is registered to receive webhooks. If the same endpoint is registered more than once, each registration must be given a new unique id.
* method: the http method the webhook is being sent with (using exclusively POST is recommended)
* request body: the webhook's raw unparsed request body bytes

These fields are similar to what should typically be included in a symmetric signature with the addition of the target id and method fields. These additional fields allow the webhook producer to sign all requests with a single private key while ensuring that
a malicious consumer cannot masquerade as the webhook producer by forwarding their requests to other consumers and that the producer cannot be tricked into sending a verifiable webhook intended for one consumer to another.

Before being added to the signature message, every field except the request body is base64 encoded.

The signature message consists of the signature fields separated by periods in the following order:

`"<webhook id base64>.<key id base64>.<timestamp base64>.<target id base64>.<method base64>.<request body bytes>"`

This signature message is then signed with the secret signing key to create the signature.

The webhook id, key id, and timestamp fields need to be passed along with the request for the signature to be verified. The sign function includes these fields in the final returned signature header. To create the final header value, the base64 encoded values of these fields and the base64 encoded signature are concatenated together, separated by periods, and prefixed with "v3,". The resulting header value is

`"v3,<webhook id base64>.<key id base64>.<timestamp base64>.<signature base64>"`

The webhook producer sets the "correct-hooks-signature" header to this value. The webhook producer can support multiple signature algorithms as well as old signature versions by calling the `sign` more than once, and joinging the results with the `join_signatures` function.

### Multiple signatures
The "correct-hooks-signature" header can hold more than one signature, separated by spaces. The `join_signatures` function combines signatures into a single header value. This is used to send signatures with different versions while webhook consumers upgrade. v3 signatures signed with different keys can also be sent together.

A header can have any number of v3 signatures, but no more than one v1 and one v2 signature. When there is more than one v3 signature, all of them must be valid and have the same webhook id. If any signature of the same version fails, the request is rejected.

## Verification
Correct Hooks signatures are verified through the library's Verifier class. The Verifier manages caching and refreshing the public verifying key set used to verify requests, and signatures are verified with the Verifier’s `verify` function.

A Verifier takes the following configuration fields on construction
* public_verifying_key_set_url: the public url for the webhook producer’s public verifying key set
* signature_ttl_seconds: how long a signature is considered valid in seconds. Defaults to 300 seconds (5 minutes).
* public_verifying_key_set_ttl_seconds: how long a public verifying key set can be used before a refresh is forced. Defaults to 300 seconds (5 minutes).

When the verifier is created, it is initialized with an empty public verifying key set. 

The Verifier reloads the public verifying key set from public_verifying_key_set_url when the `verify` function is called. The following conditions can trigger a refresh:
1. The key id for a signature is not found in the public verifying key set.
2. public_verifying_key_set_ttl_seconds have passed since the verifying key set was last refreshed.

The public verifying key set refresh function is gated by an async mutex and simultaneous refreshes are consolidated into one request. Only one refresh is attempted when one of the conditions is triggered. If a refresh for a missing key id fails, the verification fails, and webhook consumers are instructed to immediately reject the request. Attempts to re-verify should be triggered by the webhook producer's delivery retry mechanism. 

If a refresh for an expired key set fails, the Verifier continues using the existing key set and tries to refresh again on the next call, so an outage of the webhook producer's key set endpoint does not stop requests signed with known keys from being verified. 

When the Verifier refreshes the public verifying key, it checks that each public key only has fields set by Correct Hooks. If a key has extra or missing fields, potentially indicating a leaked secret, that key is excluded from the set. If two keys in the set have the same key id, the whole set is rejected.

The `verify` function takes the "correct-hooks-signature" header along with the target id, method, and request body. It validates that the expected values provided by the consumer and match the signed values in the signature and confirms that the timestamp for the signature is not older than signature_ttl_seconds. 

If verification is successful, the webhook id is returned, and can be used by the consumer to facilitate idempotency and strict replay protection. If verification fails, an error is either returned or thrown depending on language semantics.
