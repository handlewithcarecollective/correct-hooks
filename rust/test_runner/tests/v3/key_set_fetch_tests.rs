use std::sync::Arc;

use correct_hooks::v3::{
  Algorithm, SignArgs, VerifiedSignatureData, VerifyArgs, VerifyError, seconds_since_unix_epoch,
};
use test_runner::test_client_v3::{CorrectHooksTestClient, decode_first_signature_header_test};
use uuid::Uuid;

const CONCURRENT_REQUESTS: usize = 50;

async fn verify_concurrently_with_verifier(
  test_library: &Arc<CorrectHooksTestClient>,
  verifier_id: Uuid,
  target_id: &str,
  method: &str,
  signature_header: &str,
  request_body: &[u8],
) -> Vec<Result<VerifiedSignatureData, VerifyError>> {
  let mut handles = Vec::new();
  for _ in 0..CONCURRENT_REQUESTS {
    let test_library = test_library.clone();
    let target_id = target_id.to_string();
    let method = method.to_string();
    let signature_header = signature_header.to_string();
    let request_body = request_body.to_vec();
    handles.push(tokio::spawn(async move {
      test_library
        .verify_with_time_with_verifier(
          verifier_id,
          VerifyArgs {
            target_id: target_id.parse().unwrap(),
            method: &method,
            correct_hooks_signature: &signature_header,
            request_body: &request_body,
          },
          seconds_since_unix_epoch(),
        )
        .await
    }));
  }
  let mut verify_results = Vec::new();
  for handle in handles {
    verify_results.push(handle.await.unwrap());
  }
  verify_results
}

#[tokio::test]
#[async_backtrace::framed]
async fn verifier_concurrent_refresh_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93";
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let public_key_set_id = Uuid::new_v4();
  let verifier_id = Uuid::new_v4();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = Arc::new(CorrectHooksTestClient::new(test_server_port));
  test_library
    .register_new_verifier(verifier_id, public_key_set_id, None, None)
    .await;

  // do an initial sign an validate to load the jwks into the verifier
  let signing_key_1 = test_library.generate_secret_signing_key(None).await;
  let public_key_set_1 = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key_1))
    .await
    .unwrap();
  test_library
    .set_public_verifying_key_set(
      public_key_set_id,
      Some(serde_json::to_value(public_key_set_1).unwrap()),
    )
    .await;
  let signature_header_1 = test_library
    .sign(SignArgs {
      webhook_id,
      target_id: target_id.parse().unwrap(),
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key_1,
    })
    .await
    .unwrap();
  test_library
    .verify_with_time_with_verifier(
      verifier_id,
      VerifyArgs {
        target_id: target_id.parse().unwrap(),
        method,
        correct_hooks_signature: &signature_header_1,
        request_body: &request_body,
      },
      seconds_since_unix_epoch(),
    )
    .await
    .unwrap();
  assert_eq!(
    test_library
      .get_public_verifying_key_set_fetch_count(public_key_set_id)
      .await,
    1
  );

  // Set the key set endpoing to delay 100ms and return an error. Force a refresh by using a new signing key.
  // Trigger multiple verifies
  let signing_key_2 = test_library.generate_secret_signing_key(None).await;
  let public_key_set_2 = serde_json::to_value(
    test_library
      .create_public_verifying_key_set(std::slice::from_ref(&signing_key_2))
      .await
      .unwrap(),
  )
  .unwrap();
  test_library
    .set_public_verifying_key_set_with_params(
      public_key_set_id,
      Some(public_key_set_2.clone()),
      Some(100),
      Some(true),
    )
    .await;
  let signature_header_2 = test_library
    .sign(SignArgs {
      webhook_id,
      target_id: target_id.parse().unwrap(),
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key_2,
    })
    .await
    .unwrap();

  let verify_results_1 = verify_concurrently_with_verifier(
    &test_library,
    verifier_id,
    target_id,
    method,
    &signature_header_2,
    &request_body,
  )
  .await;
  for verify_result in &verify_results_1 {
    assert!(
      verify_result.is_err(),
      "verification should fail while jwks fetch errors"
    );
  }
  assert_eq!(
    test_library
      .get_public_verifying_key_set_fetch_count(public_key_set_id)
      .await,
    2
  );

  // Restore a working jwks and verify concurrently again.
  test_library
    .set_public_verifying_key_set(public_key_set_id, Some(public_key_set_2))
    .await;
  let verify_results_2 = verify_concurrently_with_verifier(
    &test_library,
    verifier_id,
    target_id,
    method,
    &signature_header_2,
    &request_body,
  )
  .await;
  let expected_webhook_id = webhook_id.to_string();
  for verify_result in verify_results_2 {
    assert_eq!(
      verify_result.unwrap().webhook_id.to_string(),
      expected_webhook_id
    );
  }
  assert_eq!(
    test_library
      .get_public_verifying_key_set_fetch_count(public_key_set_id)
      .await,
    3
  );
}

#[tokio::test]
#[async_backtrace::framed]
async fn verifier_one_missing_key_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let public_key_set_id = Uuid::new_v4();
  let verifier_id = Uuid::new_v4();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);
  test_library
    .register_new_verifier(verifier_id, public_key_set_id, None, None)
    .await;

  let ed25519_key = test_library
    .generate_secret_signing_key(Some(Algorithm::Ed25519))
    .await;
  let mldsa_key = test_library
    .generate_secret_signing_key(Some(Algorithm::MlDsa44))
    .await;
  let public_key_set_1 = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&ed25519_key))
    .await
    .unwrap();
  let public_key_set_2 = test_library
    .create_public_verifying_key_set(&[ed25519_key.clone(), mldsa_key.clone()])
    .await
    .unwrap();
  test_library
    .set_public_verifying_key_set(
      public_key_set_id,
      Some(serde_json::to_value(public_key_set_1).unwrap()),
    )
    .await;

  let ed25519_signature = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &ed25519_key,
    })
    .await
    .unwrap();
  let mldsa_signature = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &mldsa_key,
    })
    .await
    .unwrap();
  let joined_signatures = test_library
    .join_signatures(&[ed25519_signature.clone(), mldsa_signature])
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&joined_signatures);

  let verify_result_1 = test_library
    .verify_with_time_with_verifier(
      verifier_id,
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &ed25519_signature,
        request_body: &request_body,
      },
      seconds_since_unix_epoch(),
    )
    .await
    .unwrap();

  assert_eq!(verify_result_1.webhook_id, signature_components.webhook_id);

  let verify_result_2 = test_library
    .verify_with_time_with_verifier(
      verifier_id,
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
        request_body: &request_body,
      },
      seconds_since_unix_epoch(),
    )
    .await;

  assert_eq!(
    verify_result_2,
    Err(VerifyError::PublicVerifyingKeyNotFound)
  );

  test_library
    .set_public_verifying_key_set(
      public_key_set_id,
      Some(serde_json::to_value(public_key_set_2).unwrap()),
    )
    .await;

  let verify_result_3 = test_library
    .verify_with_time_with_verifier(
      verifier_id,
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
        request_body: &request_body,
      },
      seconds_since_unix_epoch(),
    )
    .await
    .unwrap();

  assert_eq!(verify_result_3.webhook_id, signature_components.webhook_id);
}
