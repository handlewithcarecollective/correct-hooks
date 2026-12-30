from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
  Ed25519PrivateKey,
  Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
  MLDSA44PrivateKey,
  MLDSA44PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pydantic import (
  UUID4,
  AnyUrl,
  BaseModel,
  ConfigDict,
  Field,
  GetCoreSchemaHandler,
  ValidationError,
)
from pydantic.alias_generators import to_camel
from pydantic_core import core_schema

from . import v1, v2

__all__ = [
  "SIGNATURE_VERSION",
  "Algorithm",
  "CamelCaseBaseModel",
  "DuplicateKeyId",
  "DuplicateSignature",
  "InvalidArgs",
  "InvalidJson",
  "InvalidKey",
  "InvalidKeySet",
  "InvalidPublicVerifyingKey",
  "InvalidSignature",
  "PublicVerifyingKeyNotFound",
  "PublicVerifyingKeyRetrievalFailed",
  "PublicVerifyingKeySet",
  "SecretSigningKey",
  "SignArgs",
  "VerifiedSignatureData",
  "Verifier",
  "VerifierConfig",
  "VerifierSync",
  "VerifyArgs",
  "create_public_verifying_key_set",
  "decode_base64",
  "generate_secret_signing_key",
  "join_signatures",
  "sign",
  "verify_with_time",
]

SIGNATURE_VERSION = "v3"
"""The signature version produced by this version of the library."""

_DEFAULT_SIGNATURE_TTL_SECONDS = 300
_DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS = 300
_PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS = 5

VALID_HTTP_METHODS = frozenset(
  {
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "CONNECT",
    "OPTIONS",
    "TRACE",
    "PATCH",
  }
)


class CamelCaseBaseModel(BaseModel):
  model_config = ConfigDict(
    alias_generator=to_camel,
    validate_by_name=True,
    serialize_by_alias=True,
    strict=True,
  )


class Algorithm(StrEnum):
  """Key types that can be generated with `generate_secret_signing_key`.

  The key type corresponds to the algorithm `sign` uses to create a signature.
  `Verifier` will automatically verify a signature with the appropriate algorithm.
  """

  ED25519 = "Ed25519"
  ML_DSA_44 = "MlDsa44"


class _SecretSigningJwk(CamelCaseBaseModel):
  kid: uuid.UUID = Field(strict=False)
  kty: str
  crv: str | None = None
  alg: str | None = None
  x: str | None = None
  y: str | None = None
  d: str | None = None
  pub: str | None = None
  priv: str | None = None


class _PublicVerifyingJwk(CamelCaseBaseModel):
  model_config = ConfigDict(extra="forbid")

  kid: uuid.UUID = Field(strict=False)
  kty: str
  crv: str | None = None
  alg: str | None = None
  x: str | None = None
  y: str | None = None
  pub: str | None = None


class _PublicVerifyingJwks(CamelCaseBaseModel):
  model_config = ConfigDict(extra="forbid")

  keys: list[_PublicVerifyingJwk]


_SigningKeyMulti = Ed25519PrivateKey | MLDSA44PrivateKey


class SecretSigningKey:
  """A key used to sign requests.

  Must be kept secret and should only be held by the signer.
  """

  def __init__(self, kid: uuid.UUID, key: _SigningKeyMulti) -> None:
    self._kid = kid
    self._key = key

  @property
  def key_id(self) -> uuid.UUID:
    return self._kid

  def _to_json(self) -> dict[str, Any]:
    jwk = _SecretSigningJwk(kid=self._kid, kty="")
    match self._key:
      case Ed25519PrivateKey():
        jwk.kty = "OKP"
        jwk.crv = "Ed25519"
        jwk.x = _encode_base64(self._key.public_key().public_bytes_raw())
        jwk.d = _encode_base64(self._key.private_bytes_raw())
      case MLDSA44PrivateKey():
        jwk.kty = "AKP"
        jwk.alg = "ML-DSA-44"
        jwk.pub = _encode_base64(self._key.public_key().public_bytes_raw())
        jwk.priv = _encode_base64(self._key.private_bytes_raw())

    return jwk.model_dump(mode="json", exclude_none=True)

  def to_json(self) -> str:
    return json.dumps(self._to_json())

  @staticmethod
  def _from_json(value: Any) -> SecretSigningKey:
    try:
      jwk = _SecretSigningJwk.model_validate(value)
    except ValidationError as e:
      raise InvalidJson() from e

    def decode(field: str | None) -> bytes:
      if field is None:
        raise InvalidKey()
      try:
        return decode_base64(field)
      except Exception as e:
        raise InvalidKey() from e

    public_jwk = _PublicVerifyingJwk(
      kid=jwk.kid,
      kty=jwk.kty,
      crv=jwk.crv,
      alg=jwk.alg,
      x=jwk.x,
      y=jwk.y,
      pub=jwk.pub,
    ).model_dump(mode="json", exclude_none=True)
    claimed_verifying_key = _PublicVerifyingKey.from_jwk(public_jwk)

    key: _SigningKeyMulti
    try:
      match (jwk.kty, jwk.crv, jwk.alg):
        case ("OKP", "Ed25519", None):
          signing_key = Ed25519PrivateKey.from_private_bytes(decode(jwk.d))
          if signing_key.public_key() != claimed_verifying_key.key:
            raise InvalidKey()
          key = signing_key
        case ("AKP", None, "ML-DSA-44"):
          signing_key = MLDSA44PrivateKey.from_seed_bytes(decode(jwk.priv))
          if signing_key.public_key() != claimed_verifying_key.key:
            raise InvalidKey()
          key = signing_key
        case _:
          raise InvalidKey()
    except InvalidKey:
      raise
    except Exception as e:
      raise InvalidKey() from e

    return SecretSigningKey(kid=jwk.kid, key=key)

  @staticmethod
  def from_json(value: str) -> SecretSigningKey:
    try:
      parsed_value = json.loads(value)
    except ValueError as e:
      raise InvalidJson() from e
    return SecretSigningKey._from_json(parsed_value)

  def _public_verifying_key(self) -> _PublicVerifyingKey:
    return _PublicVerifyingKey(kid=self._kid, key=self._key.public_key())

  @classmethod
  def __get_pydantic_core_schema__(
    cls, source_type: Any, handler: GetCoreSchemaHandler
  ) -> core_schema.CoreSchema:
    def validate(value: Any) -> SecretSigningKey:
      if isinstance(value, SecretSigningKey):
        return value
      try:
        return SecretSigningKey._from_json(value)
      except (InvalidJson, InvalidKey) as e:
        raise ValueError(type(e).__name__) from e

    return core_schema.no_info_plain_validator_function(
      validate,
      json_schema_input_schema=core_schema.dict_schema(),
      serialization=core_schema.plain_serializer_function_ser_schema(
        lambda key: key._to_json(),
        return_schema=core_schema.dict_schema(),
      ),
    )


_VerifyingKeyMulti = (
  Ed25519PublicKey | MLDSA44PublicKey | Ed448PublicKey | ec.EllipticCurvePublicKey
)


@dataclass(frozen=True)
class _PublicVerifyingKey:
  """A key used to verify requests."""

  kid: uuid.UUID
  key: _VerifyingKeyMulti

  def to_jwk(self) -> _PublicVerifyingJwk:
    jwk = _PublicVerifyingJwk(kid=self.kid, kty="")
    match self.key:
      case Ed25519PublicKey():
        jwk.kty = "OKP"
        jwk.crv = "Ed25519"
        jwk.x = _encode_base64(self.key.public_bytes_raw())
      case MLDSA44PublicKey():
        jwk.kty = "AKP"
        jwk.alg = "ML-DSA-44"
        jwk.pub = _encode_base64(self.key.public_bytes_raw())
      case Ed448PublicKey():
        jwk.kty = "OKP"
        jwk.crv = "Ed448"
        jwk.x = _encode_base64(self.key.public_bytes_raw())
      case ec.EllipticCurvePublicKey() if isinstance(self.key.curve, ec.SECP384R1):
        numbers = self.key.public_numbers()
        jwk.kty = "EC"
        jwk.crv = "P-384"
        jwk.x = _encode_base64(numbers.x.to_bytes(48, "big"))
        jwk.y = _encode_base64(numbers.y.to_bytes(48, "big"))
      case ec.EllipticCurvePublicKey() if isinstance(self.key.curve, ec.SECP521R1):
        numbers = self.key.public_numbers()
        jwk.kty = "EC"
        jwk.crv = "P-521"
        jwk.x = _encode_base64(numbers.x.to_bytes(66, "big"))
        jwk.y = _encode_base64(numbers.y.to_bytes(66, "big"))
      case _:
        raise InvalidKey()
    return jwk

  @staticmethod
  def from_jwk(value: Any) -> _PublicVerifyingKey:
    def decode(field: str | None) -> bytes:
      if field is None:
        raise InvalidKey()
      try:
        return decode_base64(field)
      except Exception as e:
        raise InvalidKey() from e

    try:
      jwk = _PublicVerifyingJwk.model_validate(value)
    except ValidationError as e:
      raise InvalidKey() from e

    key: _VerifyingKeyMulti
    try:
      match (jwk.kty, jwk.crv, jwk.alg):
        case ("OKP", "Ed25519", None):
          key = Ed25519PublicKey.from_public_bytes(decode(jwk.x))
        case ("AKP", None, "ML-DSA-44"):
          key = MLDSA44PublicKey.from_public_bytes(decode(jwk.pub))
        case ("OKP", "Ed448", None):
          key = Ed448PublicKey.from_public_bytes(decode(jwk.x))
        case ("EC", "P-384", None):
          x, y = decode(jwk.x), decode(jwk.y)
          if len(x) != 48 or len(y) != 48:
            raise InvalidKey()
          sec1 = b"\x04" + x + y
          key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), sec1)
        case ("EC", "P-521", None):
          x, y = decode(jwk.x), decode(jwk.y)
          if len(x) != 66 or len(y) != 66:
            raise InvalidKey()
          sec1 = b"\x04" + x + y
          key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP521R1(), sec1)
        case _:
          raise InvalidKey()
    except InvalidKey:
      raise
    except Exception as e:
      raise InvalidKey() from e

    return _PublicVerifyingKey(kid=jwk.kid, key=key)


class _PublicVerifyingKeySetPartialParse(CamelCaseBaseModel):
  model_config = ConfigDict(extra="forbid")

  keys: list[Any]


class PublicVerifyingKeySet:
  """A set of public keys used to verify signed requests."""

  def __init__(self, keys: list[_PublicVerifyingKey]) -> None:
    self._keys = keys

  def _to_json(self) -> dict[str, Any]:
    jwks = _PublicVerifyingJwks(keys=[key.to_jwk() for key in self._keys])
    return jwks.model_dump(mode="json", exclude_none=True)

  def to_json(self) -> str:
    return json.dumps(self._to_json())

  @staticmethod
  def _from_json(value: Any) -> PublicVerifyingKeySet:
    try:
      partially_parsed_key_set = _PublicVerifyingKeySetPartialParse.model_validate(
        value
      )
    except ValidationError as e:
      raise InvalidKeySet() from e

    # Keys that have fields not in PublicVerifyingJwk or that are otherwise unsupported give
    # an error and are excluded.
    parsed_keys: list[_PublicVerifyingKey] = []
    for jwk in partially_parsed_key_set.keys:
      try:
        parsed_keys.append(_PublicVerifyingKey.from_jwk(jwk))
      except InvalidKey:
        continue

    # Duplicate key ids in a key set are not allowed
    key_ids: set[uuid.UUID] = set()
    for key in parsed_keys:
      if key.kid in key_ids:
        raise DuplicateKeyId()
      key_ids.add(key.kid)

    return PublicVerifyingKeySet(keys=parsed_keys)

  @staticmethod
  def from_json(value: str) -> PublicVerifyingKeySet:
    try:
      parsed_value = json.loads(value)
    except ValueError as e:
      raise InvalidKeySet() from e
    return PublicVerifyingKeySet._from_json(parsed_value)

  @classmethod
  def __get_pydantic_core_schema__(
    cls, source_type: Any, handler: GetCoreSchemaHandler
  ) -> core_schema.CoreSchema:
    def validate(value: Any) -> PublicVerifyingKeySet:
      if isinstance(value, PublicVerifyingKeySet):
        return value
      try:
        return PublicVerifyingKeySet._from_json(value)
      except (InvalidKeySet, DuplicateKeyId) as e:
        raise ValueError(type(e).__name__) from e

    return core_schema.no_info_plain_validator_function(
      validate,
      json_schema_input_schema=core_schema.dict_schema(),
      serialization=core_schema.plain_serializer_function_ser_schema(
        lambda key_set: key_set._to_json(),
        return_schema=core_schema.dict_schema(),
      ),
    )


class InvalidKeySet(Exception):
  """The key set could not be parsed."""


class DuplicateKeyId(Exception):
  """More than one key with the same id was found."""


class InvalidJson(Exception):
  """The json for the key could not be parsed"""


class InvalidKey(Exception):
  """The key contains invalid data"""


class _SignatureMessageComponents(CamelCaseBaseModel):
  webhook_id: uuid.UUID = Field(strict=False)
  key_id: uuid.UUID = Field(strict=False)
  signed_at: int
  target_id: uuid.UUID = Field(strict=False)
  method: str
  request_body: bytes


class _SignatureHeaderComponents(CamelCaseBaseModel):
  """This class is only public for internal testing purposes and will be made private in a future version of this library."""

  webhook_id: uuid.UUID = Field(strict=False)
  key_id: uuid.UUID = Field(strict=False)
  signed_at: int
  signature: bytes


class SignArgs(CamelCaseBaseModel):
  """The arguments to the `sign` function."""

  webhook_id: UUID4 = Field(strict=False)
  """An id for the webhook.

  This id should be unique for the event triggering the webhook, and should
  be reused for any delivery retries.
  """
  target_id: UUID4 = Field(strict=False)
  """The target_id for the webhook.

  This is a unique id assigned to a target endpoint when a user registers it for webhook delivery. If the same endpoint
  is registered more than once, a new unique id should be assigned every time. This is similar to how an auth system
  using hmac signatures assigns a unique secret key to every target endpoint, except that the target id is not secret.
  This id must be controlled by the webhook producer and not taken as an input from the webhook consumer.
  """
  method: str
  """The HTTP method the webhook will be sent with."""
  request_body: bytes
  """The exact body of the webhook request as bytes."""
  secret_signing_key: SecretSigningKey
  """The `SecretSigningKey` the signature will be signed with."""


class InvalidArgs(Exception):
  """The arguments provided for signing are not valid."""


class VerifyArgs(CamelCaseBaseModel):
  """The arguments to `Verifier.verify` and `Verifier.verify_with_time`."""

  target_id: uuid.UUID = Field(strict=False)
  """The target id assigned to a webhook target by the webhook producer."""
  method: str
  """The HTTP method the request was sent with. Can be extracted from the request."""
  correct_hooks_signature: str
  """The value from the request's `correct-hooks-signature` header."""
  request_body: bytes
  """The raw unparsed request body as bytes."""


class VerifiedSignatureData(CamelCaseBaseModel):
  """Validated request data."""

  webhook_id: uuid.UUID
  """The validated `webhook_id` for the request. These ids can be put in a shared cache
  by the webhook consumer and checked against for the highest level of replay protection.
  """


class PublicVerifyingKeyNotFound(Exception):
  """The key needed to verify the request was not found in the verifying key set provided by the
  webhook provider.

  If you receive this error consistently, the webhook provider may need to update their
  published public verifying key set. In some specific cases, this error can also be returned
  due to an invalid signature.
  """


class PublicVerifyingKeyRetrievalFailed(Exception):
  """The webhook provider's public verifying key set could not be retrieved.

  If you get this error, likely either the `public_verifying_key_set_url` the `Verifier` was created with is incorrect,
  or the webhook producer's endpoint is unavailable.
  """


class InvalidSignature(Exception):
  """The request's signature is invalid."""


class DuplicateSignature(Exception):
  pass


class InvalidPublicVerifyingKey(Exception):
  """The public verifying key set retrieved from `public_verifying_key_set_url` could not be parsed and likely
  needs to be updated by the webhook producer.
  """


def generate_secret_signing_key(
  algorithm: Algorithm | None = None,
) -> SecretSigningKey:
  """Generate a new `SecretSigningKey`.

  Args:
    algorithm: The type of signing key to generate. Defaults to Ed25519 if `algorithm` is `None`.
  """
  kid = uuid.uuid4()
  key: _SigningKeyMulti
  match Algorithm.ED25519 if algorithm is None else algorithm:
    case Algorithm.ED25519:
      key = Ed25519PrivateKey.generate()
    case Algorithm.ML_DSA_44:
      key = MLDSA44PrivateKey.generate()

  return SecretSigningKey(kid=kid, key=key)


def create_public_verifying_key_set(
  secret_signing_keys: list[SecretSigningKey],
) -> PublicVerifyingKeySet:
  """Creates a `PublicVerifyingKeySet` from a list of `SecretSigningKey`.

  The returned `PublicVerifyingKeySet` can be used to verify requests signed
  by any of the `secret_signing_keys`.

  Args:
    secret_signing_keys: The `SecretSigningKey`s to create the `PublicVerifyingKeySet` from.

  Raises:
    DuplicateKeyId
  """
  key_ids: set[uuid.UUID] = set()
  keys: list[_PublicVerifyingKey] = []
  for secret_signing_key in secret_signing_keys:
    if secret_signing_key._kid in key_ids:  # pyright: ignore[reportPrivateUsage]
      raise DuplicateKeyId()
    key_ids.add(secret_signing_key._kid)  # pyright: ignore[reportPrivateUsage]
    keys.append(secret_signing_key._public_verifying_key())  # pyright: ignore[reportPrivateUsage]
  return PublicVerifyingKeySet(keys=keys)


def _sign_message(
  secret_signing_key: SecretSigningKey, signature_message: bytes
) -> bytes:
  return secret_signing_key._key.sign(signature_message)  # pyright: ignore[reportPrivateUsage]


def sign(args: SignArgs) -> str:
  """Returns the signature for a webhook request.

  You must set the request header `correct-hooks-signature` to the returned value.
  Webhook consumers will pass the header value to the verify function. Future versions of Correct Hooks with
  convenience functions that verify specific framework's request objects will expect the exact header name
  `correct-hooks-signature` to be set.

  `sign` should be called every time a webhook delivery is attempted. The signed headers should not be reused
  between delivery retries.

  Raises:
    InvalidArgs
  """

  if not is_valid_http_method(args.method):
    raise InvalidArgs

  key_id = args.secret_signing_key._kid  # pyright: ignore[reportPrivateUsage]
  signed_at = _seconds_since_unix_epoch()

  signature_message = _construct_signature_message(
    _SignatureMessageComponents(
      webhook_id=args.webhook_id,
      key_id=key_id,
      signed_at=signed_at,
      target_id=args.target_id,
      method=args.method,
      request_body=args.request_body,
    )
  )

  signature = _sign_message(args.secret_signing_key, signature_message)

  return _encode_signature_header(
    _SignatureHeaderComponents(
      webhook_id=args.webhook_id,
      key_id=key_id,
      signed_at=signed_at,
      signature=signature,
    )
  )


def join_signatures(signatures: list[str]) -> str:
  joined_signatures = " ".join(signatures)
  split_signatures = _split_versioned_header(joined_signatures)
  parsed_count = sum(len(values) for values in split_signatures.values())
  if parsed_count != len(joined_signatures.split(" ")):
    raise InvalidSignature()
  return joined_signatures


class VerifierConfig(CamelCaseBaseModel):
  """Arguments for creating a `Verifier`."""

  public_verifying_key_set_url: AnyUrl = Field(strict=False)
  """The url serving the webhook provider's verifying key set.

  The webhook provider should give you this url.
  """
  signature_ttl_seconds: int = Field(default=_DEFAULT_SIGNATURE_TTL_SECONDS)
  """How long a signature is considered valid. Defaults to 300 seconds (5 minutes).

  In most cases, the default parameter should be used.
  This parameter should not be set to a value larger than 300 (may be enforced in the future).
  """
  public_verifying_key_set_ttl_seconds: int = Field(
    default=_DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS
  )
  """How long a retrieved `public_verifying_key_set` can be used before it is considered stale. Defaults to 300 seconds (5 minutes).

  In most cases, the default parameter should be used.
  This parameter should not be set to a value larger than 300 (may be enforced in the future).
  """


class Verifier:
  """Verifier for signed webhook requests.

  The `Verifier` handles retrieving and refreshing the webhook producer's verifying key set for you.

  Ideally you should create one `Verifier` when your backend instance starts and reuse it for all requests sent to that backend instance.
  """

  def __init__(self, config: VerifierConfig) -> None:
    """Create a new `Verifier`."""
    self._public_verifying_key_set_url = config.public_verifying_key_set_url
    self._signature_ttl_seconds = config.signature_ttl_seconds
    self._public_verifying_key_set_ttl_seconds = (
      config.public_verifying_key_set_ttl_seconds
    )

    self._public_verifying_key_set = PublicVerifyingKeySet(keys=[])
    self._public_verifying_key_set_refreshed_at = 0
    self._public_verifying_key_set_refresh_id = uuid.uuid4()
    self._public_verifying_key_set_refresh_error: Exception | None = None
    self._public_verifying_key_set_refresh_lock = asyncio.Lock()

  async def verify(self, args: VerifyArgs) -> VerifiedSignatureData:
    """Verifies a request and returns validated information from the Correct Hooks request headers.

    This function confirms that the provided request signature is valid, that the signature has not expired, and that the request was sent to the intended endpoint.

    Any raised error indicates that the signature could not be verified and the request should be immediately rejected with a 4xx error.

    Raises:
      PublicVerifyingKeyNotFound
      PublicVerifyingKeyRetrievalFailed
      InvalidSignature
      InvalidPublicVerifyingKey
    """
    now = _seconds_since_unix_epoch()
    return await self.verify_with_time(
      args=args,
      now=now,
    )

  async def verify_with_time(
    self,
    args: VerifyArgs,
    now: int,
  ) -> VerifiedSignatureData:
    """The same as `Verifier.verify` but with the current time provided by the caller, which
    can be useful for testing.

    Args:
    args: The request data to verify
    now: The current time in seconds since Unix epoch.
    """
    if (
      now
      > self._public_verifying_key_set_refreshed_at
      + self._public_verifying_key_set_ttl_seconds
    ):
      try:
        await self._refresh_jwks(self._public_verifying_key_set_refresh_id)
      except Exception:  # noqa
        pass
    try:
      return verify_with_time(
        args=args,
        signature_ttl_seconds=self._signature_ttl_seconds,
        public_verifying_key_set=self._public_verifying_key_set,
        now=now,
      )
    except PublicVerifyingKeyNotFound:
      try:
        await self._refresh_jwks(self._public_verifying_key_set_refresh_id)
      except Exception:  # noqa
        raise PublicVerifyingKeyRetrievalFailed()
      return verify_with_time(
        args=args,
        signature_ttl_seconds=self._signature_ttl_seconds,
        public_verifying_key_set=self._public_verifying_key_set,
        now=now,
      )

  async def _refresh_jwks(self, old_refresh_id: uuid.UUID) -> None:
    async with self._public_verifying_key_set_refresh_lock:
      if self._public_verifying_key_set_refresh_id != old_refresh_id:
        if self._public_verifying_key_set_refresh_error is not None:
          raise self._public_verifying_key_set_refresh_error
        return

      try:
        key_set = await self._fetch_jwks()
      except Exception as e:
        self._public_verifying_key_set_refresh_error = e
        self._public_verifying_key_set_refresh_id = uuid.uuid4()
        raise

      self._public_verifying_key_set = key_set
      self._public_verifying_key_set_refreshed_at = _seconds_since_unix_epoch()
      self._public_verifying_key_set_refresh_error = None
      self._public_verifying_key_set_refresh_id = uuid.uuid4()

  async def _fetch_jwks(self) -> PublicVerifyingKeySet:
    try:
      async with httpx.AsyncClient(
        timeout=_PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS,
        follow_redirects=True,
      ) as client:
        response = await client.get(str(self._public_verifying_key_set_url))
    except Exception as e:
      raise PublicVerifyingKeyRetrievalFailed() from e
    return _parse_public_verifying_key_set_response(response)


class VerifierSync:
  """A synchronous version of `Verifier`."""

  def __init__(self, config: VerifierConfig) -> None:
    """Create a new `VerifierSync`."""
    self._public_verifying_key_set_url = config.public_verifying_key_set_url
    self._signature_ttl_seconds = config.signature_ttl_seconds
    self._public_verifying_key_set_ttl_seconds = (
      config.public_verifying_key_set_ttl_seconds
    )

    self._public_verifying_key_set = PublicVerifyingKeySet(keys=[])
    self._public_verifying_key_set_refreshed_at = 0
    self._public_verifying_key_set_refresh_id = uuid.uuid4()
    self._public_verifying_key_set_refresh_error: Exception | None = None
    self._public_verifying_key_set_refresh_lock = threading.Lock()

  def verify(self, args: VerifyArgs) -> VerifiedSignatureData:
    """A synchronous version of `Verifier.verify`."""
    now = _seconds_since_unix_epoch()
    return self.verify_with_time(
      args=args,
      now=now,
    )

  def verify_with_time(
    self,
    args: VerifyArgs,
    now: int,
  ) -> VerifiedSignatureData:
    """A synchronous version of `Verifier.verify_with_time`."""
    refresh_id = self._public_verifying_key_set_refresh_id
    if (
      now
      > self._public_verifying_key_set_refreshed_at
      + self._public_verifying_key_set_ttl_seconds
    ):
      try:
        self._refresh_jwks(refresh_id)
      except Exception:  # noqa
        pass

    refresh_id = self._public_verifying_key_set_refresh_id
    public_verifying_key_set = self._public_verifying_key_set
    try:
      return verify_with_time(
        args=args,
        signature_ttl_seconds=self._signature_ttl_seconds,
        public_verifying_key_set=public_verifying_key_set,
        now=now,
      )
    except PublicVerifyingKeyNotFound:
      try:
        self._refresh_jwks(refresh_id)
      except Exception:  # noqa
        raise PublicVerifyingKeyRetrievalFailed()
      result = verify_with_time(
        args=args,
        signature_ttl_seconds=self._signature_ttl_seconds,
        public_verifying_key_set=self._public_verifying_key_set,
        now=now,
      )
      return result

  def _refresh_jwks(self, old_refresh_id: uuid.UUID) -> None:
    with self._public_verifying_key_set_refresh_lock:
      if self._public_verifying_key_set_refresh_id != old_refresh_id:
        if self._public_verifying_key_set_refresh_error is not None:
          raise self._public_verifying_key_set_refresh_error
        return

      try:
        key_set = self._fetch_jwks()
      except Exception as e:
        self._public_verifying_key_set_refresh_error = e
        self._public_verifying_key_set_refresh_id = uuid.uuid4()
        raise

      self._public_verifying_key_set = key_set
      self._public_verifying_key_set_refreshed_at = _seconds_since_unix_epoch()
      self._public_verifying_key_set_refresh_error = None
      self._public_verifying_key_set_refresh_id = uuid.uuid4()

  def _fetch_jwks(self) -> PublicVerifyingKeySet:
    try:
      with httpx.Client(
        timeout=_PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS,
        follow_redirects=True,
      ) as client:
        response = client.get(str(self._public_verifying_key_set_url))
    except Exception as e:
      raise PublicVerifyingKeyRetrievalFailed() from e
    return _parse_public_verifying_key_set_response(response)


def _parse_public_verifying_key_set_response(
  response: httpx.Response,
) -> PublicVerifyingKeySet:
  if response.status_code != 200:
    raise PublicVerifyingKeyRetrievalFailed()
  try:
    key_set_json = response.text
  except Exception as e:
    raise PublicVerifyingKeyRetrievalFailed() from e
  try:
    return PublicVerifyingKeySet._from_json(json.loads(key_set_json))  # pyright: ignore[reportPrivateUsage]
  except Exception as e:
    raise InvalidPublicVerifyingKey() from e


def verify_with_time(
  *,
  args: VerifyArgs,
  signature_ttl_seconds: int,
  public_verifying_key_set: PublicVerifyingKeySet,
  now: int,
) -> VerifiedSignatureData:
  """This function is only public for internal testing purposes and will be made private in a future version of this library."""

  try:
    signatures = _split_versioned_header(args.correct_hooks_signature).get(
      SIGNATURE_VERSION
    )
  except Exception as e:
    raise InvalidSignature() from e
  if signatures is None:
    raise InvalidSignature()

  verified_data: VerifiedSignatureData | None = None
  for encoded_components in signatures:
    current = _verify_signature(
      args=args,
      encoded_components=encoded_components,
      signature_ttl_seconds=signature_ttl_seconds,
      public_verifying_key_set=public_verifying_key_set,
      now=now,
    )
    if verified_data is not None and verified_data.webhook_id != current.webhook_id:
      raise InvalidSignature()
    verified_data = current
  if verified_data is None:
    raise InvalidSignature()
  return verified_data


def _verify_signature(
  *,
  args: VerifyArgs,
  encoded_components: str,
  signature_ttl_seconds: int,
  public_verifying_key_set: PublicVerifyingKeySet,
  now: int,
) -> VerifiedSignatureData:
  try:
    signature_components = _decode_signature_header(encoded_components)
  except Exception as e:
    raise InvalidSignature() from e

  if (
    now > signature_components.signed_at + signature_ttl_seconds
    or signature_components.signed_at > now + signature_ttl_seconds
  ):
    raise InvalidSignature()

  verifying_key = next(
    (
      key
      for key in public_verifying_key_set._keys  # pyright: ignore[reportPrivateUsage]
      if key.kid == signature_components.key_id
    ),
    None,
  )

  if verifying_key is None:
    raise PublicVerifyingKeyNotFound()

  signature_message = _construct_signature_message(
    _SignatureMessageComponents(
      webhook_id=signature_components.webhook_id,
      key_id=signature_components.key_id,
      signed_at=signature_components.signed_at,
      target_id=args.target_id,
      method=args.method,
      request_body=args.request_body,
    )
  )

  signature_is_valid = _verify_message(
    verifying_key, signature_message, signature_components.signature
  )
  if not signature_is_valid:
    raise InvalidSignature()

  return VerifiedSignatureData(webhook_id=signature_components.webhook_id)


def _verify_message(
  public_verifying_key: _PublicVerifyingKey,
  signature_message: bytes,
  signature: bytes,
) -> bool:
  key = public_verifying_key.key
  try:
    match key:
      case Ed25519PublicKey() | MLDSA44PublicKey() | Ed448PublicKey():
        key.verify(signature, signature_message)
      case ec.EllipticCurvePublicKey() if isinstance(key.curve, ec.SECP384R1):
        key.verify(
          _ecdsa_signature_to_der(signature, 48),
          signature_message,
          ec.ECDSA(hashes.SHA384()),
        )
      case ec.EllipticCurvePublicKey() if isinstance(key.curve, ec.SECP521R1):
        key.verify(
          _ecdsa_signature_to_der(signature, 66),
          signature_message,
          ec.ECDSA(hashes.SHA512()),
        )
      case _:
        return False
  except Exception:  # noqa
    return False
  return True


def _ecdsa_signature_to_der(signature: bytes, scalar_length: int) -> bytes:
  if len(signature) != 2 * scalar_length:
    raise ValueError("Invalid signature length")
  r = int.from_bytes(signature[:scalar_length], "big")
  s = int.from_bytes(signature[scalar_length:], "big")
  return encode_dss_signature(r, s)


def _construct_signature_message(components: _SignatureMessageComponents) -> bytes:
  webhook_id_base64 = _encode_base64_from_string(str(components.webhook_id))
  key_id_base64 = _encode_base64_from_string(str(components.key_id))
  signed_at_base64 = _encode_base64_from_string(str(components.signed_at))
  target_id_base64 = _encode_base64_from_string(str(components.target_id))
  method_base64 = _encode_base64_from_string(components.method)
  prefix = f"{webhook_id_base64}.{key_id_base64}.{signed_at_base64}.{target_id_base64}.{method_base64}.".encode()
  return prefix + components.request_body


def _split_versioned_header(header: str) -> dict[str, list[str]]:
  split_signatures: dict[str, list[str]] = {}
  for versioned_signature in header.split(" "):
    version, separator, signature = versioned_signature.partition(",")
    if not separator:
      continue
    if version in (v1.SIGNATURE_VERSION, v2.SIGNATURE_VERSION):
      if version in split_signatures:
        raise DuplicateSignature()
      split_signatures[version] = [signature]
    elif version == SIGNATURE_VERSION:
      split_signatures.setdefault(version, []).append(signature)
  return split_signatures


def _encode_signature_header(components: _SignatureHeaderComponents) -> str:
  webhook_id_base64 = _encode_base64_from_string(str(components.webhook_id))
  key_id_base64 = _encode_base64_from_string(str(components.key_id))
  signed_at_base64 = _encode_base64_from_string(str(components.signed_at))
  signature_base64 = _encode_base64(components.signature)
  return f"{SIGNATURE_VERSION},{webhook_id_base64}.{key_id_base64}.{signed_at_base64}.{signature_base64}"


def _decode_signature_header(
  encoded_signature_components: str,
) -> _SignatureHeaderComponents:
  components = list(encoded_signature_components.split("."))
  if len(components) != 4:
    raise ValueError("Invalid component count")
  webhook_id = uuid.UUID(_decode_base64_to_string(components[0]))
  key_id = uuid.UUID(_decode_base64_to_string(components[1]))
  signed_at = int(_decode_base64_to_string(components[2]))
  signature = decode_base64(components[3])
  return _SignatureHeaderComponents(
    webhook_id=webhook_id,
    key_id=key_id,
    signed_at=signed_at,
    signature=signature,
  )


def is_valid_http_method(method: str) -> bool:
  return method in VALID_HTTP_METHODS


def _encode_base64(data: bytes) -> str:
  return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def decode_base64(base64_string: str) -> bytes:
  """This function is only public for internal testing purposes and will be made private in a future version of this library."""
  return base64.urlsafe_b64decode(base64_string + "===")


def _encode_base64_from_string(data: str) -> str:
  return _encode_base64(data.encode("utf-8"))


def _decode_base64_to_string(base64_string: str) -> str:
  return decode_base64(base64_string).decode("utf-8")


def _seconds_since_unix_epoch() -> int:
  return int(time.time())
