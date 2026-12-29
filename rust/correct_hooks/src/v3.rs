use std::{
  collections::{HashMap, HashSet},
  sync::Arc,
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{DecodeError, Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::{v1, v2};

/// The signature version produced by this version of the library.
pub const SIGNATURE_VERSION: &str = "v3";
const DEFAULT_SIGNATURE_TTL_SECONDS: u64 = 300;
const DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS: u64 = 300;
const PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS: u64 = 5;

/// Key types that can be generated with [`generate_secret_signing_key`].
///
/// The key type corresponds to the algorithm [`sign`] uses to create a signature.
/// [`Verifier`] will automatically verify a signature with the appropriate algorithm.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Algorithm {
  Ed25519,
  MlDsa44,
  #[cfg(feature = "unsupported-algorithms")]
  Ed448,
  #[cfg(feature = "unsupported-algorithms")]
  Es384,
  #[cfg(feature = "unsupported-algorithms")]
  Es512,
}

#[derive(Serialize, Deserialize, Clone)]
struct SecretSigningJwk {
  kid: Uuid,
  kty: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  crv: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  alg: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  x: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  y: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  d: Option<String>,
  #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
  public: Option<String>,
  #[serde(rename = "priv", skip_serializing_if = "Option::is_none")]
  private: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct PublicVerifyingJwk {
  kid: Uuid,
  kty: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  crv: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  alg: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  x: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  y: Option<String>,
  #[serde(rename = "pub", skip_serializing_if = "Option::is_none")]
  public: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct PublicVerifyingJwks {
  keys: Vec<PublicVerifyingJwk>,
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum SigningKeyMulti {
  Ed25519(ed25519_dalek::SigningKey),
  MlDsa44(ml_dsa::SigningKey<ml_dsa::MlDsa44>),
  #[cfg(feature = "unsupported-algorithms")]
  Ed448(ed448_goldilocks::SigningKey),
  #[cfg(feature = "unsupported-algorithms")]
  Es384(p384::ecdsa::SigningKey),
  #[cfg(feature = "unsupported-algorithms")]
  Es512(p521::ecdsa::SigningKey),
}

/// A key used to sign requests.
///
/// Must be kept secret and should only be held by the signer.
#[derive(Clone)]
pub struct SecretSigningKey {
  kid: Uuid,
  key: SigningKeyMulti,
}

impl SecretSigningKey {
  pub fn key_id(&self) -> Uuid {
    self.kid
  }

  fn to_json(&self) -> serde_json::Value {
    let mut jwk = SecretSigningJwk {
      kid: self.kid,
      kty: String::new(),
      crv: None,
      alg: None,
      x: None,
      y: None,
      d: None,
      public: None,
      private: None,
    };
    match &self.key {
      SigningKeyMulti::Ed25519(key) => {
        jwk.kty = "OKP".to_string();
        jwk.crv = Some("Ed25519".to_string());
        jwk.x = Some(encode_base64(key.verifying_key().as_bytes()));
        jwk.d = Some(encode_base64(key.as_bytes()));
      }
      SigningKeyMulti::MlDsa44(key) => {
        jwk.kty = "AKP".to_string();
        jwk.alg = Some("ML-DSA-44".to_string());
        jwk.public = Some(encode_base64(&ml_dsa::Keypair::verifying_key(key).encode()));
        jwk.private = Some(encode_base64(&key.to_seed()));
      }
      #[cfg(feature = "unsupported-algorithms")]
      SigningKeyMulti::Ed448(key) => {
        jwk.kty = "OKP".to_string();
        jwk.crv = Some("Ed448".to_string());
        jwk.x = Some(encode_base64(key.verifying_key().as_bytes()));
        jwk.d = Some(encode_base64(key.as_bytes()));
      }
      #[cfg(feature = "unsupported-algorithms")]
      SigningKeyMulti::Es384(key) => {
        let point = key.verifying_key().to_sec1_point(false);
        jwk.kty = "EC".to_string();
        jwk.crv = Some("P-384".to_string());
        jwk.x = point.x().map(|x| encode_base64(x));
        jwk.y = point.y().map(|y| encode_base64(y));
        jwk.d = Some(encode_base64(&key.to_bytes()));
      }
      #[cfg(feature = "unsupported-algorithms")]
      SigningKeyMulti::Es512(key) => {
        let point = key.verifying_key().to_sec1_point(false);
        jwk.kty = "EC".to_string();
        jwk.crv = Some("P-521".to_string());
        jwk.x = point.x().map(|x| encode_base64(x));
        jwk.y = point.y().map(|y| encode_base64(y));
        jwk.d = Some(encode_base64(&key.to_bytes()));
      }
    }

    serde_json::to_value(jwk).unwrap()
  }

  fn from_json(json: serde_json::Value) -> Result<SecretSigningKey, ParseSecretSigningKeyError> {
    let jwk: SecretSigningJwk =
      serde_json::from_value(json).map_err(|_| ParseSecretSigningKeyError::InvalidJson)?;
    let decode = |field: &Option<String>| -> Result<Vec<u8>, ParseSecretSigningKeyError> {
      decode_base64(
        field
          .as_deref()
          .ok_or(ParseSecretSigningKeyError::InvalidKey)?,
      )
      .map_err(|_| ParseSecretSigningKeyError::InvalidKey)
    };
    let public_jwk = serde_json::to_value(PublicVerifyingJwk {
      kid: jwk.kid,
      kty: jwk.kty.clone(),
      crv: jwk.crv.clone(),
      alg: jwk.alg.clone(),
      x: jwk.x.clone(),
      y: jwk.y.clone(),
      public: jwk.public.clone(),
    })
    .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;
    let claimed_verifying_key = PublicVerifyingKey::from_jwk(public_jwk)
      .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;

    let kty = jwk.kty.as_str();
    let crv = jwk.crv.as_deref();
    let alg = jwk.alg.as_deref();

    let key = match (kty, crv, alg) {
      ("OKP", Some("Ed25519"), None) => {
        let d: [u8; 32] = decode(&jwk.d)?
          .try_into()
          .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&d);
        if VerifyingKeyMulti::Ed25519(signing_key.verifying_key()) != claimed_verifying_key.key {
          return Err(ParseSecretSigningKeyError::InvalidKey);
        }
        SigningKeyMulti::Ed25519(signing_key)
      }
      ("AKP", None, Some("ML-DSA-44")) => {
        let private = decode(&jwk.private)?;
        let seed = ml_dsa::Seed::try_from(private.as_slice())
          .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;
        let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed);
        if VerifyingKeyMulti::MlDsa44(ml_dsa::Keypair::verifying_key(&signing_key))
          != claimed_verifying_key.key
        {
          return Err(ParseSecretSigningKeyError::InvalidKey);
        }
        SigningKeyMulti::MlDsa44(signing_key)
      }
      #[cfg(feature = "unsupported-algorithms")]
      ("OKP", Some("Ed448"), None) => {
        let d = decode(&jwk.d)?;
        let signing_key = ed448_goldilocks::SigningKey::try_from(d.as_slice())
          .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;
        if VerifyingKeyMulti::Ed448(signing_key.verifying_key()) != claimed_verifying_key.key {
          return Err(ParseSecretSigningKeyError::InvalidKey);
        }
        SigningKeyMulti::Ed448(signing_key)
      }
      #[cfg(feature = "unsupported-algorithms")]
      ("EC", Some("P-384"), None) => {
        let d = decode(&jwk.d)?;
        let signing_key = p384::ecdsa::SigningKey::from_slice(&d)
          .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;
        if VerifyingKeyMulti::Es384(*signing_key.verifying_key()) != claimed_verifying_key.key {
          return Err(ParseSecretSigningKeyError::InvalidKey);
        }
        SigningKeyMulti::Es384(signing_key)
      }
      #[cfg(feature = "unsupported-algorithms")]
      ("EC", Some("P-521"), None) => {
        let d = decode(&jwk.d)?;
        let signing_key = p521::ecdsa::SigningKey::from_slice(&d)
          .map_err(|_| ParseSecretSigningKeyError::InvalidKey)?;
        if VerifyingKeyMulti::Es512(*signing_key.verifying_key()) != claimed_verifying_key.key {
          return Err(ParseSecretSigningKeyError::InvalidKey);
        }
        SigningKeyMulti::Es512(signing_key)
      }
      _ => return Err(ParseSecretSigningKeyError::InvalidKey),
    };

    Ok(SecretSigningKey { kid: jwk.kid, key })
  }

  fn public_verifying_key(&self) -> PublicVerifyingKey {
    let key = match &self.key {
      SigningKeyMulti::Ed25519(key) => VerifyingKeyMulti::Ed25519(key.verifying_key()),
      SigningKeyMulti::MlDsa44(key) => {
        VerifyingKeyMulti::MlDsa44(ml_dsa::Keypair::verifying_key(key))
      }
      #[cfg(feature = "unsupported-algorithms")]
      SigningKeyMulti::Ed448(key) => VerifyingKeyMulti::Ed448(key.verifying_key()),
      #[cfg(feature = "unsupported-algorithms")]
      SigningKeyMulti::Es384(key) => VerifyingKeyMulti::Es384(*key.verifying_key()),
      #[cfg(feature = "unsupported-algorithms")]
      SigningKeyMulti::Es512(key) => VerifyingKeyMulti::Es512(*key.verifying_key()),
    };
    PublicVerifyingKey { kid: self.kid, key }
  }
}

impl Serialize for SecretSigningKey {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    self.to_json().serialize(serializer)
  }
}

impl<'de> Deserialize<'de> for SecretSigningKey {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    SecretSigningKey::from_json(value).map_err(|err| serde::de::Error::custom(format!("{err:?}")))
  }
}

#[derive(Clone, Debug, PartialEq)]
enum VerifyingKeyMulti {
  Ed25519(ed25519_dalek::VerifyingKey),
  MlDsa44(ml_dsa::VerifyingKey<ml_dsa::MlDsa44>),
  Ed448(ed448_goldilocks::VerifyingKey),
  Es384(p384::ecdsa::VerifyingKey),
  Es512(p521::ecdsa::VerifyingKey),
}

/// A key used to verify requests.
#[derive(Clone, Debug, PartialEq)]
struct PublicVerifyingKey {
  kid: Uuid,
  key: VerifyingKeyMulti,
}

impl PublicVerifyingKey {
  fn to_jwk(&self) -> PublicVerifyingJwk {
    let mut jwk = PublicVerifyingJwk {
      kid: self.kid,
      kty: String::new(),
      crv: None,
      alg: None,
      x: None,
      y: None,
      public: None,
    };
    match &self.key {
      VerifyingKeyMulti::Ed25519(key) => {
        jwk.kty = "OKP".to_string();
        jwk.crv = Some("Ed25519".to_string());
        jwk.x = Some(encode_base64(key.as_bytes()));
      }
      VerifyingKeyMulti::MlDsa44(key) => {
        jwk.kty = "AKP".to_string();
        jwk.alg = Some("ML-DSA-44".to_string());
        jwk.public = Some(encode_base64(&key.encode()));
      }
      VerifyingKeyMulti::Ed448(key) => {
        jwk.kty = "OKP".to_string();
        jwk.crv = Some("Ed448".to_string());
        jwk.x = Some(encode_base64(key.as_bytes()));
      }
      VerifyingKeyMulti::Es384(key) => {
        let point = key.to_sec1_point(false);
        jwk.kty = "EC".to_string();
        jwk.crv = Some("P-384".to_string());
        jwk.x = point.x().map(|x| encode_base64(x));
        jwk.y = point.y().map(|y| encode_base64(y));
      }
      VerifyingKeyMulti::Es512(key) => {
        let point = key.to_sec1_point(false);
        jwk.kty = "EC".to_string();
        jwk.crv = Some("P-521".to_string());
        jwk.x = point.x().map(|x| encode_base64(x));
        jwk.y = point.y().map(|y| encode_base64(y));
      }
    }
    jwk
  }

  fn from_jwk(json: serde_json::Value) -> Result<PublicVerifyingKey, ParsePublicVerifyingKeyError> {
    let decode = |field: &Option<String>| -> Result<Vec<u8>, ParsePublicVerifyingKeyError> {
      decode_base64(
        field
          .as_deref()
          .ok_or(ParsePublicVerifyingKeyError::InvalidKey)?,
      )
      .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)
    };

    let jwk = serde_json::from_value::<PublicVerifyingJwk>(json)
      .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?;

    let kty = jwk.kty.as_str();
    let crv = jwk.crv.as_deref();
    let alg = jwk.alg.as_deref();

    let key = match (kty, crv, alg) {
      ("OKP", Some("Ed25519"), None) => {
        let x: [u8; 32] = decode(&jwk.x)?
          .try_into()
          .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?;
        VerifyingKeyMulti::Ed25519(
          ed25519_dalek::VerifyingKey::from_bytes(&x)
            .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?,
        )
      }
      ("AKP", None, Some("ML-DSA-44")) => {
        let encoded =
          ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(decode(&jwk.public)?.as_slice())
            .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?;
        VerifyingKeyMulti::MlDsa44(ml_dsa::VerifyingKey::decode(&encoded))
      }
      ("OKP", Some("Ed448"), None) => {
        let x: [u8; 57] = decode(&jwk.x)?
          .try_into()
          .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?;
        VerifyingKeyMulti::Ed448(
          ed448_goldilocks::VerifyingKey::from_bytes(&x)
            .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?,
        )
      }
      ("EC", Some("P-384"), None) => {
        let (x, y) = (decode(&jwk.x)?, decode(&jwk.y)?);
        if x.len() != 48 || y.len() != 48 {
          return Err(ParsePublicVerifyingKeyError::InvalidKey);
        }
        let sec1 = [&[0x04][..], &x, &y].concat();
        VerifyingKeyMulti::Es384(
          p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?,
        )
      }
      ("EC", Some("P-521"), None) => {
        let (x, y) = (decode(&jwk.x)?, decode(&jwk.y)?);
        if x.len() != 66 || y.len() != 66 {
          return Err(ParsePublicVerifyingKeyError::InvalidKey);
        }
        let sec1 = [&[0x04][..], &x, &y].concat();
        VerifyingKeyMulti::Es512(
          p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| ParsePublicVerifyingKeyError::InvalidKey)?,
        )
      }
      _ => return Err(ParsePublicVerifyingKeyError::InvalidKey),
    };

    Ok(PublicVerifyingKey { kid: jwk.kid, key })
  }
}

/// A set of public keys used to verify signed requests.
#[derive(Clone, Debug)]
pub struct PublicVerifyingKeySet {
  keys: Vec<PublicVerifyingKey>,
}

impl PublicVerifyingKeySet {
  fn to_json(&self) -> serde_json::Value {
    let jwks = PublicVerifyingJwks {
      keys: self.keys.iter().map(|key| key.to_jwk()).collect(),
    };
    serde_json::to_value(jwks).unwrap()
  }

  fn from_json(
    json: serde_json::Value,
  ) -> Result<PublicVerifyingKeySet, ParsePublicVerifyingKeySetError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PublicVerifyingKeySetPartialParse {
      keys: Vec<serde_json::Value>,
    }

    let partially_parsed_key_set =
      serde_json::from_value::<PublicVerifyingKeySetPartialParse>(json)
        .map_err(|_| ParsePublicVerifyingKeySetError::InvalidKeySet)?;

    // Keys that have fields not in PublicVerifyingJwk or that are otherwise unsupported give
    // an error and are excluded with flatten.
    let parsed_keys = partially_parsed_key_set
      .keys
      .into_iter()
      .flat_map(PublicVerifyingKey::from_jwk)
      .collect::<Vec<_>>();

    // Duplicate key ids in a key set are not allowed
    let mut key_ids = HashSet::new();
    for key in parsed_keys.iter() {
      if key_ids.contains(&key.kid) {
        return Err(ParsePublicVerifyingKeySetError::DuplicateKeyId);
      }
      key_ids.insert(key.kid);
    }

    Ok(PublicVerifyingKeySet { keys: parsed_keys })
  }
}

impl Serialize for PublicVerifyingKeySet {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    self.to_json().serialize(serializer)
  }
}

impl<'de> Deserialize<'de> for PublicVerifyingKeySet {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    PublicVerifyingKeySet::from_json(value)
      .map_err(|err| serde::de::Error::custom(format!("{err:?}")))
  }
}

/// Errors that can be returned when parsing a [`PublicVerifyingKeySet`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum ParsePublicVerifyingKeySetError {
  /// The key set could not be parsed.
  InvalidKeySet,
  /// A duplicate key id was found in the key set.
  DuplicateKeyId,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
enum ParsePublicVerifyingKeyError {
  InvalidKey,
}

/// Errors that can be returned when parsing a [`SecretSigningKey`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum ParseSecretSigningKeyError {
  /// The json for the key could not be parsed
  InvalidJson,
  /// The key contains invalid data
  InvalidKey,
}

struct SignatureMessageComponents<'a> {
  pub webhook_id: Uuid,
  pub key_id: Uuid,
  pub signed_at: u64,
  pub target_id: Uuid,
  pub method: &'a str,
  pub request_body: &'a [u8],
}

/// This struct is only public for internal testing purposes and will be made private in a future version of this library.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SignatureHeaderComponents {
  pub webhook_id: Uuid,
  pub key_id: Uuid,
  pub signed_at: u64,
  pub signature: Vec<u8>,
}

/// Errors that can be returned from [`create_public_verifying_key_set`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum CreatePublicVerifyingKeySetError {
  /// More than one key with the same id was found.
  DuplicateKeyId,
}

/// The arguments to the [`sign`] function.
#[derive(Clone, Copy)]
pub struct SignArgs<'a> {
  /// An id for the webhook.
  ///
  /// This id should be unique for the event triggering the webhook, and should
  /// be reused for any delivery retries.
  pub webhook_id: Uuid,
  /// The target_id for the webhook.
  ///
  /// This is a unique id assigned to a target endpoint when a user registers it for webhook delivery. If the same endpoint is
  /// registered more than once, a new unique id should be assigned every time. This is similar to how an auth system using hmac signatures
  /// assigns a unique secret key to every target endpoint, except that the target id is not secret. This id must be controlled by
  /// the webhook producer and not taken as an input from the webhook consumer.
  pub target_id: Uuid,
  /// The HTTP method the webhook will be sent with.
  pub method: &'a str,
  /// The exact body of the webhook request as bytes.
  pub request_body: &'a [u8],
  /// The [`SecretSigningKey`] the signature will be signed with.
  pub secret_signing_key: &'a SecretSigningKey,
}

/// Errors returned by the [`sign`] function.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum SignError {
  /// The arguments provided for signing are not valid.
  InvalidArgs,
}

#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum JoinSignaturesError {
  InvalidSignature,
  DuplicateSignature,
}

/// The arguments to [`Verifier::verify`] and [`Verifier::verify_with_time`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyArgs<'a> {
  /// The target id assigned to a webhook target by the webhook producer.
  pub target_id: Uuid,
  /// The HTTP method the request was sent with. Can be extracted from the request.
  pub method: &'a str,
  /// The value from the request's `correct-hooks-signature` header.
  pub correct_hooks_signature: &'a str,
  /// The raw unparsed request body as bytes.
  pub request_body: &'a [u8],
}

/// Validated request data.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedSignatureData {
  /// The validated `webhook_id` for the request. These ids can be put in a shared cache
  /// by the webhook consumer and checked against for the highest level of replay protection.
  pub webhook_id: Uuid,
}

/// Errors returned by [`Verifier::verify`]. Receiving any of these errors indicates that a request
/// is invalid and should be rejected with a 4xx error code.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum VerifyError {
  /// The key needed to verify the request was not found in the verifying key set provided by the
  /// webhook provider.
  ///
  /// If you receive this error consistently, the webhook provider may need to update their
  /// published public verifying key set. In some specific cases, this error can also be returned
  /// due to an invalid signature.
  PublicVerifyingKeyNotFound,
  /// The webhook provider's public verifying key set could not be retrieved.
  ///
  /// If you get this error, likely either the `public_verifying_key_set_url` the [`Verifier`] was created with is incorrect,
  /// or the webhook producer's endpoint is unavailable.
  PublicVerifyingKeyRetrievalFailed,
  /// The request's signature is invalid.
  InvalidSignature,
  /// The public verifying key set retrieved from `public_verifying_key_set_url` could not be parsed and likely
  /// needs to be updated by the webhook producer.
  InvalidPublicVerifyingKey,
}

/// Generate a new [`SecretSigningKey`].
///
/// # Arguments
/// * `algorithm` - The type of signing key to generate. Defaults to Ed25519 if `algorithm` is `None`.
pub fn generate_secret_signing_key(algorithm: Option<Algorithm>) -> SecretSigningKey {
  use ml_dsa::common::Generate as _;

  let kid = Uuid::new_v4();
  let mut rng = rand::rng();
  let key = match algorithm.unwrap_or(Algorithm::Ed25519) {
    Algorithm::Ed25519 => SigningKeyMulti::Ed25519(ed25519_dalek::SigningKey::generate(&mut rng)),
    Algorithm::MlDsa44 => SigningKeyMulti::MlDsa44(
      ml_dsa::SigningKey::<ml_dsa::MlDsa44>::generate_from_rng(&mut rng),
    ),
    #[cfg(feature = "unsupported-algorithms")]
    Algorithm::Ed448 => {
      SigningKeyMulti::Ed448(ed448_goldilocks::SigningKey::generate_from_rng(&mut rng))
    }
    #[cfg(feature = "unsupported-algorithms")]
    Algorithm::Es384 => {
      SigningKeyMulti::Es384(p384::ecdsa::SigningKey::generate_from_rng(&mut rng))
    }
    #[cfg(feature = "unsupported-algorithms")]
    Algorithm::Es512 => {
      SigningKeyMulti::Es512(p521::ecdsa::SigningKey::generate_from_rng(&mut rng))
    }
  };

  SecretSigningKey { kid, key }
}

/// Creates a [`PublicVerifyingKeySet`] from a list of [`SecretSigningKey`].
///
/// The returned [`PublicVerifyingKeySet`] can be used to verify requests signed
/// by any of the `secret_signing_keys`.
pub fn create_public_verifying_key_set(
  secret_signing_keys: &[SecretSigningKey],
) -> Result<PublicVerifyingKeySet, CreatePublicVerifyingKeySetError> {
  let mut key_ids = HashSet::new();
  let mut keys = vec![];
  for secret_signing_key in secret_signing_keys {
    if !key_ids.insert(secret_signing_key.kid) {
      return Err(CreatePublicVerifyingKeySetError::DuplicateKeyId);
    }
    keys.push(secret_signing_key.public_verifying_key());
  }
  Ok(PublicVerifyingKeySet { keys })
}

fn sign_message(secret_signing_key: &SecretSigningKey, signature_message: &[u8]) -> Vec<u8> {
  use ml_dsa::signature::{SignatureEncoding as _, Signer as _};

  match &secret_signing_key.key {
    SigningKeyMulti::Ed25519(key) => {
      let signature: ed25519_dalek::Signature = key.sign(signature_message);
      signature.to_bytes().to_vec()
    }
    SigningKeyMulti::MlDsa44(key) => {
      let signature: ml_dsa::Signature<ml_dsa::MlDsa44> = key.sign(signature_message);
      signature.to_bytes().to_vec()
    }
    #[cfg(feature = "unsupported-algorithms")]
    SigningKeyMulti::Ed448(key) => key.sign_raw(signature_message).to_bytes().to_vec(),
    #[cfg(feature = "unsupported-algorithms")]
    SigningKeyMulti::Es384(key) => {
      let signature: p384::ecdsa::Signature = key.sign(signature_message);
      signature.to_bytes().to_vec()
    }
    #[cfg(feature = "unsupported-algorithms")]
    SigningKeyMulti::Es512(key) => {
      let signature: p521::ecdsa::Signature = key.sign(signature_message);
      signature.to_bytes().to_vec()
    }
  }
}

/// Returns the signature for a webhook request.
///
/// You must set the request header `correct-hooks-signature` to the returned value.
/// Webhook consumers will pass the header value to the verify function. Future versions of Correct Hooks with
/// convenience functions that verify specific framework's request objects will expect the exact header name
/// `correct-hooks-signature` to be set.
///
/// `sign` should be called every time a webhook delivery is attempted. The signed headers should not be reused
/// between delivery retries.
pub fn sign(args: SignArgs<'_>) -> Result<String, SignError> {
  let SignArgs {
    webhook_id,
    target_id,
    method,
    request_body,
    secret_signing_key,
  } = args;

  if webhook_id.get_version_num() != 4 {
    return Err(SignError::InvalidArgs);
  }

  if target_id.get_version_num() != 4 {
    return Err(SignError::InvalidArgs);
  }

  if !is_valid_http_method(method) {
    return Err(SignError::InvalidArgs);
  }

  let key_id = secret_signing_key.kid;
  let signed_at = seconds_since_unix_epoch();

  let signature_message = construct_signature_message(SignatureMessageComponents {
    webhook_id,
    key_id,
    signed_at,
    target_id,
    method,
    request_body,
  });

  let signature = sign_message(secret_signing_key, &signature_message);

  let signature_header = encode_signature_header(SignatureHeaderComponents {
    webhook_id,
    key_id,
    signed_at,
    signature,
  });
  Ok(signature_header)
}

pub fn join_signatures(signatures: &[String]) -> Result<String, JoinSignaturesError> {
  let joined_signatures = signatures.join(" ");
  let split_signatures = split_versioned_header(&joined_signatures)?;
  let parsed_count = split_signatures.values().map(Vec::len).sum::<usize>();
  if parsed_count != joined_signatures.split(' ').count() {
    return Err(JoinSignaturesError::InvalidSignature);
  }
  Ok(joined_signatures)
}

/// Arguments for creating a [`Verifier`].
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VerifierConfig {
  /// The url serving the webhook provider's verifying key set.
  ///
  /// The webhook provider should give you this url.
  pub public_verifying_key_set_url: Url,
  /// How long a signature is considered valid. Defaults to 300 seconds (5 minutes).
  ///
  /// In most cases, the default parameter should be used.
  /// This parameter should not be set to a value larger than 300 (may be enforced in the future).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub signature_ttl_seconds: Option<u64>,
  /// How long a retrieved `public_verifying_key_set` can be used before it is considered stale. Defaults to 300 seconds (5 minutes).
  ///
  /// In most cases, the default parameter should be used.
  /// This parameter should not be set to a value larger than 300 (may be enforced in the future).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub public_verifying_key_set_ttl_seconds: Option<u64>,
}

#[derive(Clone, Debug)]
struct PublicVerifyingKeySetData {
  pub key_set: PublicVerifyingKeySet,
  pub refreshed_at: u64,
  pub refresh_id: Uuid,
  pub refresh_error: Option<VerifyError>,
}

/// Verifier for signed webhook requests.
///
/// The [`Verifier`] handles retrieving and refreshing the webhook producer's verifying key set for you.
///
/// Ideally you should create one [`Verifier`] when your backend instance starts and reuse it for all requests sent to that backend instance.
///
/// You do not have to wrap the [`Verifier`] in an [`Rc`](std::rc::Rc) or [`Arc`] to reuse it because it already uses [`Arc`]s internally.
#[derive(Clone, Debug)]
pub struct Verifier {
  public_verifying_key_set_url: Url,
  signature_ttl_seconds: u64,
  public_verifying_key_set_ttl_seconds: u64,
  public_verifying_key_set: Arc<std::sync::RwLock<Arc<PublicVerifyingKeySetData>>>,
  public_verifying_key_set_refresh_lock: Arc<tokio::sync::Mutex<()>>,
  http_client: Client,
}

impl Verifier {
  /// Create a new [`Verifier`].
  pub fn new(config: VerifierConfig) -> Verifier {
    let public_verifying_key_set = Arc::new(std::sync::RwLock::new(Arc::new(
      PublicVerifyingKeySetData {
        key_set: PublicVerifyingKeySet { keys: vec![] },
        refreshed_at: 0,
        refresh_id: Uuid::new_v4(),
        refresh_error: None,
      },
    )));
    let public_verifying_key_set_refresh_lock = Arc::new(tokio::sync::Mutex::new(()));
    Verifier {
      public_verifying_key_set_url: config.public_verifying_key_set_url,
      signature_ttl_seconds: config
        .signature_ttl_seconds
        .unwrap_or(DEFAULT_SIGNATURE_TTL_SECONDS),
      public_verifying_key_set_ttl_seconds: config
        .public_verifying_key_set_ttl_seconds
        .unwrap_or(DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS),
      public_verifying_key_set,
      public_verifying_key_set_refresh_lock,
      http_client: reqwest::Client::builder()
        .timeout(Duration::from_secs(
          PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS,
        ))
        .build()
        .unwrap(),
    }
  }

  /// Verifies a request and returns validated information from the Correct Hooks request headers.
  ///
  /// This function confirms that the provided request signature is valid, that the signature has not expired, and that the request was sent to the intended endpoint.
  ///
  /// Any returned error indicates that the signature could not be verified and the request should be immediately rejected with a 4xx error.
  pub async fn verify(&self, args: VerifyArgs<'_>) -> Result<VerifiedSignatureData, VerifyError> {
    let now = seconds_since_unix_epoch();
    self.verify_with_time(args, now).await
  }

  /// The same as [`Verifier::verify`] but with the current time provided by the caller, which
  /// can be useful for testing.
  ///
  /// # Arguments
  /// * `args` - The request data to verify
  /// * `now` - The current time in seconds since Unix epoch.
  pub async fn verify_with_time(
    &self,
    args: VerifyArgs<'_>,
    now: u64,
  ) -> Result<VerifiedSignatureData, VerifyError> {
    let public_verifying_key_set = self.current_key_set();
    if now > public_verifying_key_set.refreshed_at + self.public_verifying_key_set_ttl_seconds {
      let _ = self.refresh_jwks(public_verifying_key_set.refresh_id).await;
    }

    let public_verifying_key_set = self.current_key_set();
    let result = verify_with_time(
      args,
      self.signature_ttl_seconds,
      &public_verifying_key_set.key_set,
      now,
    );
    if let Err(VerifyError::PublicVerifyingKeyNotFound) = result {
      if self
        .refresh_jwks(public_verifying_key_set.refresh_id)
        .await
        .is_err()
      {
        return Err(VerifyError::PublicVerifyingKeyRetrievalFailed);
      }
      let public_verifying_key_set = self.current_key_set();
      return verify_with_time(
        args,
        self.signature_ttl_seconds,
        &public_verifying_key_set.key_set,
        now,
      );
    }
    result
  }

  async fn refresh_jwks(&self, old_refresh_id: Uuid) -> Result<(), VerifyError> {
    let _refresh_lock = self.public_verifying_key_set_refresh_lock.lock().await;
    let current_public_verifying_key_set = self.current_key_set();
    if current_public_verifying_key_set.refresh_id != old_refresh_id {
      if let Some(error) = current_public_verifying_key_set.refresh_error.clone() {
        return Err(error);
      } else {
        return Ok(());
      }
    }

    let fetch_result = self.fetch_jwks().await;

    let new_public_verifying_key_set = match fetch_result {
      Ok(key_set) => PublicVerifyingKeySetData {
        key_set,
        refreshed_at: seconds_since_unix_epoch(),
        refresh_id: Uuid::new_v4(),
        refresh_error: None,
      },
      Err(error) => PublicVerifyingKeySetData {
        key_set: current_public_verifying_key_set.key_set.clone(),
        refreshed_at: current_public_verifying_key_set.refreshed_at,
        refresh_id: Uuid::new_v4(),
        refresh_error: Some(error),
      },
    };

    *self.public_verifying_key_set.write().unwrap() =
      Arc::new(new_public_verifying_key_set.clone());

    if let Some(error) = new_public_verifying_key_set.refresh_error {
      return Err(error);
    }
    Ok(())
  }

  async fn fetch_jwks(&self) -> Result<PublicVerifyingKeySet, VerifyError> {
    let response = self
      .http_client
      .get(self.public_verifying_key_set_url.clone())
      .send()
      .await
      .map_err(|_| VerifyError::PublicVerifyingKeyRetrievalFailed)?;

    if response.status() != StatusCode::OK {
      return Err(VerifyError::PublicVerifyingKeyRetrievalFailed);
    }
    let key_set_json = response
      .text()
      .await
      .map_err(|_| VerifyError::PublicVerifyingKeyRetrievalFailed)?;

    let key_set = serde_json::from_str::<PublicVerifyingKeySet>(&key_set_json)
      .map_err(|_| VerifyError::InvalidPublicVerifyingKey)?;

    Ok(key_set)
  }

  fn current_key_set(&self) -> Arc<PublicVerifyingKeySetData> {
    self.public_verifying_key_set.read().unwrap().clone()
  }
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn verify_with_time(
  args: VerifyArgs<'_>,
  signature_ttl_seconds: u64,
  public_verifying_key_set: &PublicVerifyingKeySet,
  now: u64,
) -> Result<VerifiedSignatureData, VerifyError> {
  let signatures = split_versioned_header(args.correct_hooks_signature)
    .map_err(|_| VerifyError::InvalidSignature)?
    .remove(SIGNATURE_VERSION)
    .ok_or(VerifyError::InvalidSignature)?;

  let mut verified_data: Option<VerifiedSignatureData> = None;
  for encoded_components in signatures {
    let current = verify_signature(
      args,
      &encoded_components,
      signature_ttl_seconds,
      public_verifying_key_set,
      now,
    )?;
    if verified_data
      .as_ref()
      .is_some_and(|x| x.webhook_id != current.webhook_id)
    {
      return Err(VerifyError::InvalidSignature);
    }
    verified_data = Some(current);
  }
  verified_data.ok_or(VerifyError::InvalidSignature)
}

fn verify_signature(
  args: VerifyArgs<'_>,
  encoded_components: &str,
  signature_ttl_seconds: u64,
  public_verifying_key_set: &PublicVerifyingKeySet,
  now: u64,
) -> Result<VerifiedSignatureData, VerifyError> {
  let VerifyArgs {
    target_id,
    method,
    request_body,
    ..
  } = args;
  let signature_components =
    decode_signature_header(encoded_components).map_err(|_| VerifyError::InvalidSignature)?;

  let signature_expiry = signature_components
    .signed_at
    .checked_add(signature_ttl_seconds)
    .ok_or(VerifyError::InvalidSignature)?;
  let max_valid_signed_at = now
    .checked_add(signature_ttl_seconds)
    .ok_or(VerifyError::InvalidSignature)?;
  if now > signature_expiry || signature_components.signed_at > max_valid_signed_at {
    return Err(VerifyError::InvalidSignature);
  }

  let verifying_key = public_verifying_key_set
    .keys
    .iter()
    .find(|x| x.kid == signature_components.key_id)
    .ok_or(VerifyError::PublicVerifyingKeyNotFound)?;

  let signature_message = construct_signature_message(SignatureMessageComponents {
    webhook_id: signature_components.webhook_id,
    key_id: signature_components.key_id,
    signed_at: signature_components.signed_at,
    target_id,
    method,
    request_body,
  });

  let signature_is_valid = verify_message(
    verifying_key,
    &signature_message,
    &signature_components.signature,
  );
  if !signature_is_valid {
    return Err(VerifyError::InvalidSignature);
  }

  Ok(VerifiedSignatureData {
    webhook_id: signature_components.webhook_id,
  })
}

fn verify_message(
  public_verifying_key: &PublicVerifyingKey,
  signature_message: &[u8],
  signature: &[u8],
) -> bool {
  use ml_dsa::signature::Verifier as _;

  match &public_verifying_key.key {
    VerifyingKeyMulti::Ed25519(key) => ed25519_dalek::Signature::from_slice(signature)
      .is_ok_and(|signature| key.verify_strict(signature_message, &signature).is_ok()),
    VerifyingKeyMulti::MlDsa44(key) => ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(signature)
      .is_ok_and(|signature| key.verify(signature_message, &signature).is_ok()),
    VerifyingKeyMulti::Ed448(key) => ed448_goldilocks::Signature::from_slice(signature)
      .is_ok_and(|signature| key.verify_raw(&signature, signature_message).is_ok()),
    VerifyingKeyMulti::Es384(key) => p384::ecdsa::Signature::from_slice(signature)
      .is_ok_and(|signature| key.verify(signature_message, &signature).is_ok()),
    VerifyingKeyMulti::Es512(key) => p521::ecdsa::Signature::from_slice(signature)
      .is_ok_and(|signature| key.verify(signature_message, &signature).is_ok()),
  }
}

fn construct_signature_message(components: SignatureMessageComponents) -> Vec<u8> {
  let webhook_id_base64 = encode_base64_from_string(&components.webhook_id.to_string());
  let key_id_base64 = encode_base64_from_string(&components.key_id.to_string());
  let signed_at_base64 = encode_base64_from_string(&components.signed_at.to_string());
  let target_id_base64 = encode_base64_from_string(&components.target_id.to_string());
  let method_base64 = encode_base64_from_string(components.method);
  let mut signature_message = format!(
    "{webhook_id_base64}.{key_id_base64}.{signed_at_base64}.{target_id_base64}.{method_base64}."
  )
  .bytes()
  .collect::<Vec<_>>();
  signature_message.extend(components.request_body);
  signature_message
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn split_versioned_header(
  header: &str,
) -> Result<HashMap<String, Vec<String>>, JoinSignaturesError> {
  let mut split_signatures: HashMap<String, Vec<String>> = HashMap::new();
  for versioned_signature in header.split(' ') {
    let Some((version, signature)) = versioned_signature.split_once(',') else {
      continue;
    };
    if version == v1::SIGNATURE_VERSION || version == v2::SIGNATURE_VERSION {
      if split_signatures.contains_key(version) {
        return Err(JoinSignaturesError::DuplicateSignature);
      }
      split_signatures.insert(version.to_owned(), vec![signature.to_owned()]);
    } else if version == SIGNATURE_VERSION {
      split_signatures
        .entry(version.to_string())
        .or_default()
        .push(signature.to_string());
    }
  }
  Ok(split_signatures)
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn encode_signature_header(components: SignatureHeaderComponents) -> String {
  let webhook_id_base64 = encode_base64_from_string(&components.webhook_id.to_string());
  let key_id_base64 = encode_base64_from_string(&components.key_id.to_string());
  let signed_at_base64 = encode_base64_from_string(&components.signed_at.to_string());
  let signature_base64 = encode_base64(&components.signature);

  format!(
    "{SIGNATURE_VERSION},{webhook_id_base64}.{key_id_base64}.{signed_at_base64}.{signature_base64}"
  )
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn decode_signature_header(
  encoded_signature_components: &str,
) -> Result<SignatureHeaderComponents, String> {
  let components = encoded_signature_components.split('.').collect::<Vec<_>>();
  if components.len() != 4 {
    return Err("Invalid component count".to_owned());
  }
  let webhook_id = decode_base64_to_string(components[0])?
    .parse()
    .map_err(|_| "invalid webhook_id".to_owned())?;
  let key_id = decode_base64_to_string(components[1])?
    .parse()
    .map_err(|_| "invalid key_id".to_owned())?;
  let signed_at = decode_base64_to_string(components[2])?
    .parse()
    .map_err(|_| "invalid timestamp".to_owned())?;
  let signature = decode_base64(components[3]).map_err(|_| "invalid signature".to_owned())?;

  Ok(SignatureHeaderComponents {
    webhook_id,
    key_id,
    signed_at,
    signature,
  })
}

fn is_valid_http_method(method: &str) -> bool {
  matches!(
    method,
    "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH"
  )
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn encode_base64(data: &[u8]) -> String {
  URL_SAFE_NO_PAD.encode(data)
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn decode_base64(base64_str: &str) -> Result<Vec<u8>, DecodeError> {
  URL_SAFE_NO_PAD.decode(base64_str)
}

fn encode_base64_from_string(data: &str) -> String {
  encode_base64(data.as_bytes())
}

fn decode_base64_to_string(base64_str: &str) -> Result<String, String> {
  let data = decode_base64(base64_str).map_err(|_| "base64 decode error".to_owned())?;
  String::from_utf8(data).map_err(|_| "utf-8 failure".to_owned())
}

/// This function is only public for internal testing purposes and will be made private in a future version of this library.
pub fn seconds_since_unix_epoch() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap()
    .as_secs()
}
