from __future__ import annotations

import argparse
import asyncio
import functools
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Generic, TypeVar

import uvicorn
from correct_hooks import (
  Algorithm,
  CamelCaseBaseModel,
  DuplicateKeyId,
  DuplicateSignature,
  InvalidArgs,
  InvalidPublicVerifyingKey,
  InvalidSignature,
  PublicVerifyingKeyNotFound,
  PublicVerifyingKeyRetrievalFailed,
  PublicVerifyingKeySet,
  SecretSigningKey,
  SignArgs,
  VerifiedSignatureData,
  Verifier,
  VerifierConfig,
  VerifierSync,
  VerifyArgs,
  create_public_verifying_key_set,
  decode_base64,
  generate_secret_signing_key,
  join_signatures,
  sign,
  verify_with_time,
)
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError

T = TypeVar("T")

parser = argparse.ArgumentParser()
env_port = os.environ.get("PYTHON_CORRECT_HOOKS_TEST_SERVER_PORT")
parser.add_argument(
  "--port",
  type=int,
  default=int(env_port) if env_port else None,
  required=env_port is None,
)
parser.add_argument("--mode", type=str, required=True)
parsed_args = parser.parse_args()
PORT = parsed_args.port
if not (parsed_args.mode == "async" or parsed_args.mode == "sync"):
  raise Exception("Missing async/sync mode commandline arg")  # noqa
ASYNC_ENABLED = parsed_args.mode == "async"


class GenerateSecretSigningKeyRequest(CamelCaseBaseModel):
  algorithm: Algorithm | None = Field(default=None, strict=False)


class ApiResponse(BaseModel, Generic[T]):
  output: T | None
  error: str | None


class CreatePublicVerifyingKeySetRequest(BaseModel):
  keys: list[SecretSigningKey]


class SignRequest(CamelCaseBaseModel):
  webhook_id: str
  target_id: str
  method: str
  body: str
  signing_key: SecretSigningKey


class JoinSignaturesRequest(BaseModel):
  signatures: list[str]


class VerifyWithTimeRequest(CamelCaseBaseModel):
  target_id: str
  method: str
  correct_hooks_signature: str
  body: str
  signature_ttl_seconds: int
  public_verifying_key_set: PublicVerifyingKeySet
  now: int


class RegisterPublicVerifyingKeySetRequest(CamelCaseBaseModel):
  public_verifying_key_set: dict[str, Any] | None
  delay_millis: int | None = None
  error: bool | None = None


class GetPublicVerifyingKeySetFetchCountResponse(CamelCaseBaseModel):
  fetch_count: int


class KeySetData:
  def __init__(
    self,
    key_set: dict[str, Any],
    fetch_count: int,
    delay_millis: int | None,
    error: bool,
  ) -> None:
    self.key_set = key_set
    self.fetch_count = fetch_count
    self.delay_millis = delay_millis
    self.error = error


class VerifyWithTimeWithVerifierRequest(CamelCaseBaseModel):
  target_id: str
  method: str
  correct_hooks_signature: str
  body: str
  now: int


app = FastAPI()
public_verifying_key_sets: dict[uuid.UUID, KeySetData] = {}
verifiers: dict[uuid.UUID, Verifier] = {}
sync_verifiers: dict[uuid.UUID, VerifierSync] = {}
sync_verify_thread_pool = ThreadPoolExecutor(max_workers=50)


@app.get("/health")
async def health() -> None:
  return None


@app.post("/generate_secret_signing_key")
async def generate_secret_signing_key_endpoint(
  request: GenerateSecretSigningKeyRequest,
) -> SecretSigningKey:
  return generate_secret_signing_key(request.algorithm)


@app.post("/create_public_verifying_key_set")
async def create_public_verifying_key_set_endpoint(
  request: CreatePublicVerifyingKeySetRequest,
) -> ApiResponse[PublicVerifyingKeySet]:
  try:
    result = create_public_verifying_key_set(secret_signing_keys=request.keys)
    return ApiResponse(
      output=result,
      error=None,
    )
  except DuplicateKeyId as err:
    return ApiResponse(output=None, error=type(err).__name__)


@app.post("/sign")
async def sign_endpoint(request: SignRequest) -> ApiResponse[str]:
  body = decode_base64(base64_string=request.body)
  try:
    result = sign(
      SignArgs(
        webhook_id=uuid.UUID(request.webhook_id),
        target_id=uuid.UUID(request.target_id),
        method=request.method,
        request_body=body,
        secret_signing_key=request.signing_key,
      )
    )
    return ApiResponse(
      output=result,
      error=None,
    )
  except InvalidArgs as err:
    return ApiResponse(output=None, error=type(err).__name__)
  except ValidationError:
    # SignArgs validation (e.g. ids that are not UUIDv4) maps to InvalidArgs
    return ApiResponse(output=None, error=InvalidArgs.__name__)


@app.post("/join_signatures")
async def join_signatures_endpoint(request: JoinSignaturesRequest) -> ApiResponse[str]:
  try:
    result = join_signatures(request.signatures)
    return ApiResponse(
      output=result,
      error=None,
    )
  except (InvalidSignature, DuplicateSignature) as err:
    return ApiResponse(output=None, error=type(err).__name__)


@app.post("/verify_with_time")
async def verify_with_time_endpoint(
  request: VerifyWithTimeRequest,
) -> ApiResponse[VerifiedSignatureData]:
  body = decode_base64(base64_string=request.body)
  try:
    result = verify_with_time(
      args=VerifyArgs(
        target_id=uuid.UUID(request.target_id),
        method=request.method,
        correct_hooks_signature=request.correct_hooks_signature,
        request_body=body,
      ),
      signature_ttl_seconds=request.signature_ttl_seconds,
      public_verifying_key_set=request.public_verifying_key_set,
      now=request.now,
    )
    return ApiResponse(
      output=result,
      error=None,
    )
  except (
    PublicVerifyingKeyNotFound,
    PublicVerifyingKeyRetrievalFailed,
    InvalidSignature,
    InvalidPublicVerifyingKey,
  ) as err:
    return ApiResponse(output=None, error=type(err).__name__)


@app.post("/register_public_verifying_key_set/{id}")
async def register_public_verifying_key_set(
  id: uuid.UUID, request: RegisterPublicVerifyingKeySetRequest
) -> None:
  if request.public_verifying_key_set is not None:
    existing = public_verifying_key_sets.get(id)
    public_verifying_key_sets[id] = KeySetData(
      key_set=request.public_verifying_key_set,
      fetch_count=existing.fetch_count if existing is not None else 0,
      delay_millis=request.delay_millis,
      error=request.error is True,
    )
  else:
    public_verifying_key_sets.pop(id, None)


@app.get("/get_public_verifying_key_set/{id}")
async def get_public_verifying_key_set(id: uuid.UUID) -> dict[str, Any]:
  key_set_data = public_verifying_key_sets.get(id)
  if key_set_data is None:
    raise HTTPException(status_code=404)
  if key_set_data.delay_millis is not None:
    await asyncio.sleep(key_set_data.delay_millis / 1000)
  key_set_data.fetch_count += 1
  if key_set_data.error:
    raise HTTPException(status_code=500)
  return key_set_data.key_set


@app.get("/get_public_verifying_key_set_fetch_count/{id}")
async def get_public_verifying_key_set_fetch_count(
  id: uuid.UUID,
) -> GetPublicVerifyingKeySetFetchCountResponse:
  key_set_data = public_verifying_key_sets.get(id)
  if key_set_data is None:
    raise HTTPException(status_code=404)
  return GetPublicVerifyingKeySetFetchCountResponse(
    fetch_count=key_set_data.fetch_count
  )


@app.post("/register_new_verifier/{id}")
async def register_new_verifier(id: uuid.UUID, request: Request) -> None:
  body = await request.body()
  body_v = VerifierConfig.model_validate_json(body)
  if ASYNC_ENABLED:
    verifiers[id] = Verifier(body_v)
  else:
    sync_verifiers[id] = VerifierSync(body_v)


@app.post("/verify_with_time_with_verifier/{id}")
async def verify_with_time_with_verifier(
  id: uuid.UUID, request: VerifyWithTimeWithVerifierRequest
) -> ApiResponse[VerifiedSignatureData]:
  body = decode_base64(base64_string=request.body)
  try:
    if ASYNC_ENABLED:
      result = await verifiers[id].verify_with_time(
        args=VerifyArgs(
          target_id=uuid.UUID(request.target_id),
          method=request.method,
          correct_hooks_signature=request.correct_hooks_signature,
          request_body=body,
        ),
        now=request.now,
      )
    else:
      result = await asyncio.get_running_loop().run_in_executor(
        sync_verify_thread_pool,
        functools.partial(
          sync_verifiers[id].verify_with_time,
          args=VerifyArgs(
            target_id=uuid.UUID(request.target_id),
            method=request.method,
            correct_hooks_signature=request.correct_hooks_signature,
            request_body=body,
          ),
          now=request.now,
        ),
      )

    return ApiResponse(
      output=result,
      error=None,
    )
  except (
    PublicVerifyingKeyNotFound,
    PublicVerifyingKeyRetrievalFailed,
    InvalidSignature,
    InvalidPublicVerifyingKey,
  ) as err:
    return ApiResponse(output=None, error=type(err).__name__)


def main() -> None:
  uvicorn.run(app, host="0.0.0.0", port=PORT)


main()
