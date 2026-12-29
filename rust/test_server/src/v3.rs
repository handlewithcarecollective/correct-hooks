use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{
  Json, Router,
  routing::{get, post},
};
use clap::Parser;
use correct_hooks::{
  Algorithm, CreatePublicVerifyingKeySetError, JoinSignaturesError, PublicVerifyingKeySet, SecretSigningKey, SignArgs, SignError,
  VerifiedSignatureData, Verifier, VerifierConfig, VerifyArgs, VerifyError, create_public_verifying_key_set,
  decode_base64, generate_secret_signing_key, join_signatures, sign, verify_with_time,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::sleep;
use uuid::Uuid;

#[derive(Parser, Clone, Debug)]
struct ServerConfig {
  #[arg(long = "port", env = "RUST_CORRECT_HOOKS_TEST_SERVER_PORT")]
  pub port: u16,
}

pub struct ServerState {
  pub public_verifying_key_sets: Mutex<HashMap<Uuid, KeySetData>>,
  pub verifiers: Mutex<HashMap<Uuid, Arc<Verifier>>>,
}

pub struct KeySetData {
  pub key_set: serde_json::Value,
  pub fetch_count: usize,
  pub delay_millis: Option<u64>,
  pub error: bool,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GenerateSecretSigningKeyRequest {
  pub algorithm: Option<Algorithm>,
}

#[derive(Serialize, Deserialize)]
pub struct ApiResponse<T> {
  pub output: Option<T>,
  pub error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct CreatePublicVerifyingKeySetRequest {
  pub keys: Vec<SecretSigningKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
  pub webhook_id: String,
  pub target_id: String,
  pub method: String,
  pub body: String,
  pub signing_key: SecretSigningKey,
}

#[derive(Serialize, Deserialize)]
pub struct JoinSignaturesRequest {
  pub signatures: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyWithTimeRequest {
  pub target_id: String,
  pub method: String,
  pub correct_hooks_signature: String,
  pub body: String,
  pub signature_ttl_seconds: u64,
  pub public_verifying_key_set: PublicVerifyingKeySet,
  pub now: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPublicVerifyingKeySetRequest {
  pub public_verifying_key_set: Option<serde_json::Value>,
  pub delay_millis: Option<u64>,
  pub error: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyWithTimeWithVerifierRequest {
  pub target_id: String,
  pub method: String,
  pub correct_hooks_signature: String,
  pub body: String,
  pub now: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetPublicVerifyingKeySetFetchCountResponse {
  pub fetch_count: usize,
}

pub async fn main() {
  let server_config = ServerConfig::parse();
  let port = server_config.port;
  let address: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();

  let server_state = Arc::new(ServerState {
    public_verifying_key_sets: Mutex::new(HashMap::new()),
    verifiers: Mutex::new(HashMap::new()),
  });

  let router = Router::new()
    .route("/health", get(health))
    .route(
      "/generate_secret_signing_key",
      post(generate_secret_signing_key_endpoint),
    )
    .route(
      "/create_public_verifying_key_set",
      post(create_public_verifying_key_set_endpoint),
    )
    .route("/sign", post(sign_endpoint))
    .route("/join_signatures", post(join_signatures_endpoint))
    .route("/verify_with_time", post(verify_with_time_endpoint))
    .route(
      "/register_public_verifying_key_set/{id}",
      post(register_public_verifying_key_set),
    )
    .route(
      "/get_public_verifying_key_set/{id}",
      get(get_public_verifying_key_set),
    )
    .route(
      "/get_public_verifying_key_set_fetch_count/{id}",
      get(get_public_verifying_key_set_fetch_count),
    )
    .route("/register_new_verifier/{id}", post(register_new_verifier))
    .route(
      "/verify_with_time_with_verifier/{id}",
      post(verify_with_time_with_verifier),
    )
    .with_state(server_state);

  axum_server::bind(address)
    .serve(router.into_make_service())
    .await
    .unwrap();
}

async fn health() -> StatusCode {
  StatusCode::OK
}

async fn generate_secret_signing_key_endpoint(
  request: Json<GenerateSecretSigningKeyRequest>,
) -> Json<SecretSigningKey> {
  Json(generate_secret_signing_key(request.algorithm.clone()))
}

async fn create_public_verifying_key_set_endpoint(
  Json(request): Json<CreatePublicVerifyingKeySetRequest>,
) -> Json<ApiResponse<PublicVerifyingKeySet>> {
  let result = create_public_verifying_key_set(&request.keys);
  let response = match result {
    Ok(out) => ApiResponse {
      output: Some(out),
      error: None,
    },
    Err(err) => ApiResponse {
      output: None,
      error: Some(
        match err {
          CreatePublicVerifyingKeySetError::DuplicateKeyId => "DuplicateKeyId",
          _ => panic!("Encountered unexpected error"),
        }
        .to_string(),
      ),
    },
  };
  Json(response)
}

async fn sign_endpoint(Json(request): Json<SignRequest>) -> Json<ApiResponse<String>> {
  let body = decode_base64(&request.body).unwrap();
  let result = sign(SignArgs {
    webhook_id: request.webhook_id.parse().unwrap(),
    target_id: request.target_id.parse().unwrap(),
    method: &request.method,
    request_body: &body,
    secret_signing_key: &request.signing_key,
  });
  let response = match result {
    Ok(out) => ApiResponse {
      output: Some(out),
      error: None,
    },
    Err(err) => ApiResponse {
      output: None,
      error: Some(
        match err {
          SignError::InvalidArgs => "InvalidArgs",
          _ => panic!("Encountered unexpected error"),
        }
        .to_string(),
      ),
    },
  };
  Json(response)
}

async fn join_signatures_endpoint(
  Json(request): Json<JoinSignaturesRequest>,
) -> Json<ApiResponse<String>> {
  let result = join_signatures(&request.signatures);
  let response = match result {
    Ok(out) => ApiResponse {
      output: Some(out),
      error: None,
    },
    Err(err) => ApiResponse {
      output: None,
      error: Some(
        match err {
          JoinSignaturesError::InvalidSignature => "InvalidSignature",
          JoinSignaturesError::DuplicateSignature => "DuplicateSignature",
          _ => panic!("Encountered unexpected error"),
        }
        .to_string(),
      ),
    },
  };
  Json(response)
}

async fn verify_with_time_endpoint(
  Json(request): Json<VerifyWithTimeRequest>,
) -> Json<ApiResponse<VerifiedSignatureData>> {
  let body = decode_base64(&request.body).unwrap();
  let result = verify_with_time(
    VerifyArgs {
      target_id: request.target_id.parse().unwrap(),
      method: &request.method,
      correct_hooks_signature: &request.correct_hooks_signature,
      request_body: &body,
    },
    request.signature_ttl_seconds,
    &request.public_verifying_key_set,
    request.now,
  );
  let response = match result {
    Ok(out) => ApiResponse {
      output: Some(out),
      error: None,
    },
    Err(err) => ApiResponse {
      output: None,
      error: Some(
        match err {
          VerifyError::PublicVerifyingKeyNotFound => "PublicVerifyingKeyNotFound",
          VerifyError::PublicVerifyingKeyRetrievalFailed => "PublicVerifyingKeyRetrievalFailed",
          VerifyError::InvalidSignature => "InvalidSignature",
          VerifyError::InvalidPublicVerifyingKey => "InvalidPublicVerifyingKey",
          _ => panic!("Encountered unexpected error"),
        }
        .to_string(),
      ),
    },
  };
  Json(response)
}

async fn register_public_verifying_key_set(
  State(server_state): State<Arc<ServerState>>,
  Path(id): Path<Uuid>,
  Json(request): Json<RegisterPublicVerifyingKeySetRequest>,
) -> StatusCode {
  if let Some(public_verifying_key_set) = request.public_verifying_key_set {
    let mut key_sets = server_state.public_verifying_key_sets.lock().await;
    let fetch_count = key_sets.get(&id).map_or(0, |existing| existing.fetch_count);
    let key_set = KeySetData {
      key_set: public_verifying_key_set,
      fetch_count,
      delay_millis: request.delay_millis,
      error: request.error.is_some() && request.error.unwrap(),
    };
    key_sets.insert(id, key_set);
  } else {
    server_state
      .public_verifying_key_sets
      .lock()
      .await
      .remove(&id);
  }
  StatusCode::OK
}

async fn get_public_verifying_key_set(
  State(server_state): State<Arc<ServerState>>,
  Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, StatusCode> {
  if let Some(key_set) = server_state
    .public_verifying_key_sets
    .lock()
    .await
    .get_mut(&id)
  {
    if let Some(delay_millis) = key_set.delay_millis {
      sleep(Duration::from_millis(delay_millis)).await;
    }
    key_set.fetch_count += 1;
    if key_set.error {
      return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    return Ok(Json(key_set.key_set.clone()));
  } else {
    Err(StatusCode::NOT_FOUND)
  }
}

async fn get_public_verifying_key_set_fetch_count(
  State(server_state): State<Arc<ServerState>>,
  Path(id): Path<Uuid>,
) -> Result<Json<GetPublicVerifyingKeySetFetchCountResponse>, StatusCode> {
  if let Some(key_set) = server_state
    .public_verifying_key_sets
    .lock()
    .await
    .get_mut(&id)
  {
    Ok(Json(GetPublicVerifyingKeySetFetchCountResponse {
      fetch_count: key_set.fetch_count,
    }))
  } else {
    Err(StatusCode::NOT_FOUND)
  }
}

async fn register_new_verifier(
  State(server_state): State<Arc<ServerState>>,
  Path(id): Path<Uuid>,
  Json(request): Json<VerifierConfig>,
) -> StatusCode {
  let verifier = Verifier::new(request);
  server_state
    .verifiers
    .lock()
    .await
    .insert(id, Arc::new(verifier));
  StatusCode::OK
}

#[axum::debug_handler]
async fn verify_with_time_with_verifier(
  State(server_state): State<Arc<ServerState>>,
  Path(id): Path<Uuid>,
  Json(request): Json<VerifyWithTimeWithVerifierRequest>,
) -> Json<ApiResponse<VerifiedSignatureData>> {
  let body = decode_base64(&request.body).unwrap();
  let verifier = server_state
    .verifiers
    .lock()
    .await
    .get(&id)
    .unwrap()
    .clone();
  let result = verifier
    .verify_with_time(
      VerifyArgs {
        target_id: request.target_id.parse().unwrap(),
        method: &request.method,
        correct_hooks_signature: &request.correct_hooks_signature,
        request_body: &body,
      },
      request.now,
    )
    .await;
  let response = match result {
    Ok(out) => ApiResponse {
      output: Some(out),
      error: None,
    },
    Err(err) => ApiResponse {
      output: None,
      error: Some(
        match err {
          VerifyError::PublicVerifyingKeyNotFound => "PublicVerifyingKeyNotFound",
          VerifyError::PublicVerifyingKeyRetrievalFailed => "PublicVerifyingKeyRetrievalFailed",
          VerifyError::InvalidSignature => "InvalidSignature",
          VerifyError::InvalidPublicVerifyingKey => "InvalidPublicVerifyingKey",
          _ => panic!("Encountered unexpected error"),
        }
        .to_string(),
      ),
    },
  };
  Json(response)
}
