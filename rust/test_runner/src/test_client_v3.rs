use std::time::Duration;

use correct_hooks::{
  Algorithm,
  v3::{
    CreatePublicVerifyingKeySetError, JoinSignaturesError, PublicVerifyingKeySet,
    SIGNATURE_VERSION, SecretSigningKey, SignArgs, SignError, SignatureHeaderComponents,
    VerifiedSignatureData, VerifierConfig, VerifyArgs, VerifyError, decode_signature_header,
    encode_base64, split_versioned_header,
  },
};
use reqwest::Client;
use test_server::v3::{
  ApiResponse, CreatePublicVerifyingKeySetRequest, GenerateSecretSigningKeyRequest,
  GetPublicVerifyingKeySetFetchCountResponse, JoinSignaturesRequest,
  RegisterPublicVerifyingKeySetRequest, SignRequest, VerifyWithTimeRequest,
  VerifyWithTimeWithVerifierRequest,
};
use uuid::Uuid;

pub struct CorrectHooksTestClient {
  test_server_port: u16,
  http_client: Client,
}

impl CorrectHooksTestClient {
  pub fn new(test_server_port: u16) -> Self {
    Self {
      test_server_port,
      http_client: Client::new(),
    }
  }

  #[async_backtrace::framed]
  pub async fn health(&self) -> String {
    self
      .http_client
      .get(format!("http://localhost:{}/health", self.test_server_port))
      .timeout(Duration::from_secs(2))
      .send()
      .await
      .unwrap()
      .json()
      .await
      .unwrap()
  }

  #[async_backtrace::framed]
  pub async fn generate_secret_signing_key(
    &self,
    algorithm: Option<Algorithm>,
  ) -> SecretSigningKey {
    self
      .http_client
      .post(format!(
        "http://localhost:{}/generate_secret_signing_key",
        self.test_server_port
      ))
      .json(&GenerateSecretSigningKeyRequest { algorithm })
      .timeout(Duration::from_secs(2))
      .send()
      .await
      .unwrap()
      .json::<SecretSigningKey>()
      .await
      .unwrap()
  }

  #[async_backtrace::framed]
  pub async fn create_public_verifying_key_set(
    &self,
    secret_signing_keys: &[SecretSigningKey],
  ) -> Result<PublicVerifyingKeySet, CreatePublicVerifyingKeySetError> {
    let response: ApiResponse<PublicVerifyingKeySet> = self
      .http_client
      .post(format!(
        "http://localhost:{}/create_public_verifying_key_set",
        self.test_server_port
      ))
      .timeout(Duration::from_secs(2))
      .json(&CreatePublicVerifyingKeySetRequest {
        keys: secret_signing_keys.to_vec(),
      })
      .send()
      .await
      .unwrap()
      .json()
      .await
      .unwrap();
    if let Some(error) = response.error {
      let error = match error.as_str() {
        "DuplicateKeyId" => CreatePublicVerifyingKeySetError::DuplicateKeyId,
        _ => panic!("found unexpected error"),
      };
      return Err(error);
    }
    Ok(response.output.unwrap())
  }

  #[async_backtrace::framed]
  pub async fn sign(&self, args: SignArgs<'_>) -> Result<String, SignError> {
    let response: ApiResponse<String> = self
      .http_client
      .post(format!("http://localhost:{}/sign", self.test_server_port))
      .timeout(Duration::from_secs(2))
      .json(&SignRequest {
        webhook_id: args.webhook_id.to_string(),
        target_id: args.target_id.to_string(),
        method: args.method.to_string(),
        body: encode_base64(args.request_body),
        signing_key: args.secret_signing_key.clone(),
      })
      .send()
      .await
      .unwrap()
      .json()
      .await
      .unwrap();
    if let Some(error) = response.error {
      let error = match error.as_str() {
        "InvalidArgs" => SignError::InvalidArgs,
        _ => panic!("found unexpected error"),
      };
      return Err(error);
    }
    Ok(response.output.unwrap())
  }

  #[async_backtrace::framed]
  pub async fn join_signatures(
    &self,
    signatures: &[String],
  ) -> Result<String, JoinSignaturesError> {
    let response: ApiResponse<String> = self
      .http_client
      .post(format!(
        "http://localhost:{}/join_signatures",
        self.test_server_port
      ))
      .timeout(Duration::from_secs(2))
      .json(&JoinSignaturesRequest {
        signatures: signatures.to_vec(),
      })
      .send()
      .await
      .unwrap()
      .json()
      .await
      .unwrap();
    if let Some(error) = response.error {
      let error = match error.as_str() {
        "InvalidSignature" => JoinSignaturesError::InvalidSignature,
        "DuplicateSignature" => JoinSignaturesError::DuplicateSignature,
        _ => panic!("found unexpected error"),
      };
      return Err(error);
    }
    Ok(response.output.unwrap())
  }

  #[async_backtrace::framed]
  pub async fn verify_with_time(
    &self,
    args: VerifyArgs<'_>,
    signature_ttl_seconds: u64,
    public_verifying_key_set: &PublicVerifyingKeySet,
    now: u64,
  ) -> Result<VerifiedSignatureData, VerifyError> {
    let response: ApiResponse<VerifiedSignatureData> = self
      .http_client
      .post(format!(
        "http://localhost:{}/verify_with_time",
        self.test_server_port
      ))
      .timeout(Duration::from_secs(2))
      .json(&VerifyWithTimeRequest {
        target_id: args.target_id.to_string(),
        method: args.method.to_string(),
        correct_hooks_signature: args.correct_hooks_signature.to_string(),
        body: encode_base64(args.request_body),
        signature_ttl_seconds,
        public_verifying_key_set: public_verifying_key_set.clone(),
        now,
      })
      .send()
      .await
      .unwrap()
      .json()
      .await
      .unwrap();
    if let Some(error) = response.error {
      return Err(convert_verifying_error(error.as_str()));
    }
    Ok(response.output.unwrap())
  }
  #[async_backtrace::framed]
  pub async fn set_public_verifying_key_set(
    &self,
    public_verifying_key_set_id: Uuid,
    public_verifying_key_set: Option<serde_json::Value>,
  ) {
    self
      .set_public_verifying_key_set_with_params(
        public_verifying_key_set_id,
        public_verifying_key_set,
        None,
        None,
      )
      .await;
  }

  #[async_backtrace::framed]
  pub async fn set_public_verifying_key_set_with_params(
    &self,
    public_verifying_key_set_id: Uuid,
    public_verifying_key_set: Option<serde_json::Value>,
    delay_millis: Option<u64>,
    error: Option<bool>,
  ) {
    let response = self
      .http_client
      .post(format!(
        "http://localhost:{}/register_public_verifying_key_set/{}",
        self.test_server_port, public_verifying_key_set_id
      ))
      .timeout(Duration::from_secs(2))
      .json(&RegisterPublicVerifyingKeySetRequest {
        public_verifying_key_set,
        delay_millis,
        error,
      })
      .send()
      .await
      .unwrap();
    assert!(
      response.status().is_success(),
      "register_public_verifying_key_set failed: {}",
      response.status()
    );
  }

  #[async_backtrace::framed]
  pub async fn get_public_verifying_key_set_fetch_count(
    &self,
    public_verifying_key_set_id: Uuid,
  ) -> usize {
    let response = self
      .http_client
      .get(format!(
        "http://localhost:{}/get_public_verifying_key_set_fetch_count/{}",
        self.test_server_port, public_verifying_key_set_id
      ))
      .timeout(Duration::from_secs(2))
      .send()
      .await
      .unwrap();
    if let Ok(body) = response
      .json::<GetPublicVerifyingKeySetFetchCountResponse>()
      .await
    {
      return body.fetch_count;
    } else {
      panic!("Public verifying key set not found");
    }
  }

  #[async_backtrace::framed]
  pub async fn register_new_verifier(
    &self,
    verifier_id: Uuid,
    public_verifying_key_set_id: Uuid,
    signature_ttl_seconds: Option<u64>,
    public_verifying_key_set_ttl_seconds: Option<u64>,
  ) {
    let response = self
      .http_client
      .post(format!(
        "http://localhost:{}/register_new_verifier/{}",
        self.test_server_port, verifier_id
      ))
      .timeout(Duration::from_secs(2))
      .json(&VerifierConfig {
        public_verifying_key_set_url: format!(
          "http://localhost:{}/get_public_verifying_key_set/{}",
          self.test_server_port, public_verifying_key_set_id
        )
        .parse()
        .unwrap(),
        signature_ttl_seconds,
        public_verifying_key_set_ttl_seconds,
      })
      .send()
      .await
      .unwrap();
    assert!(
      response.status().is_success(),
      "register_new_verifier failed: {}",
      response.status()
    );
  }

  #[async_backtrace::framed]
  pub async fn verify_with_time_with_verifier(
    &self,
    verifier_id: Uuid,
    args: VerifyArgs<'_>,
    now: u64,
  ) -> Result<VerifiedSignatureData, VerifyError> {
    let response: ApiResponse<VerifiedSignatureData> = self
      .http_client
      .post(format!(
        "http://localhost:{}/verify_with_time_with_verifier/{}",
        self.test_server_port, verifier_id
      ))
      .timeout(Duration::from_secs(60))
      .json(&VerifyWithTimeWithVerifierRequest {
        target_id: args.target_id.to_string(),
        method: args.method.to_string(),
        correct_hooks_signature: args.correct_hooks_signature.to_string(),
        body: encode_base64(args.request_body),
        now,
      })
      .send()
      .await
      .unwrap()
      .json()
      .await
      .unwrap();
    if let Some(error) = response.error {
      return Err(convert_verifying_error(error.as_str()));
    }
    Ok(response.output.unwrap())
  }
}

fn convert_verifying_error(error: &str) -> VerifyError {
  match error {
    "PublicVerifyingKeyNotFound" => VerifyError::PublicVerifyingKeyNotFound,
    "PublicVerifyingKeyRetrievalFailed" => VerifyError::PublicVerifyingKeyRetrievalFailed,
    "InvalidSignature" => VerifyError::InvalidSignature,
    "InvalidPublicVerifyingKey" => VerifyError::InvalidPublicVerifyingKey,
    _ => panic!("found unexpected error"),
  }
}

pub fn decode_first_signature_header_test(
  correct_hooks_signature: &str,
) -> SignatureHeaderComponents {
  let signature_header_encoded = split_versioned_header(correct_hooks_signature)
    .unwrap()
    .remove(SIGNATURE_VERSION)
    .unwrap()
    .remove(0);
  decode_signature_header(&signature_header_encoded).unwrap()
}
