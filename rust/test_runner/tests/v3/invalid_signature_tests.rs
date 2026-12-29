use correct_hooks::v3::{
  Algorithm, JoinSignaturesError, SecretSigningKey, SignArgs, SignError, SignatureHeaderComponents,
  VerifyArgs, VerifyError, encode_signature_header,
};
use correct_hooks::{v1, v2};
use test_runner::test_client_v3::{CorrectHooksTestClient, decode_first_signature_header_test};
use uuid::Uuid;

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_target_id_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id: Uuid::new_v4(),
        method,
        correct_hooks_signature: &signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_method_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let expected_method = "PUT";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method: expected_method,
        correct_hooks_signature: &signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_body_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &signature_header,
        request_body: &altered_request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn expired_signature_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + signature_ttl_seconds + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn in_the_future_signature_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at - signature_ttl_seconds - 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_signature_components_webhook_id_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let actual_signature_components = decode_first_signature_header_test(&signature_header);

  let invalid_signature_components = SignatureHeaderComponents {
    webhook_id: Uuid::new_v4(),
    key_id: actual_signature_components.key_id,
    signed_at: actual_signature_components.signed_at,
    signature: actual_signature_components.signature.clone(),
  };

  let invalid_signature_header_value = encode_signature_header(invalid_signature_components);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &invalid_signature_header_value,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      actual_signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_signature_components_signed_at_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let actual_signature_components = decode_first_signature_header_test(&signature_header);

  let invalid_signature_components = SignatureHeaderComponents {
    webhook_id: actual_signature_components.webhook_id,
    key_id: actual_signature_components.key_id,
    signed_at: actual_signature_components.signed_at + 1,
    signature: actual_signature_components.signature.clone(),
  };

  let invalid_signature_header_value = encode_signature_header(invalid_signature_components);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &invalid_signature_header_value,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      actual_signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_public_key_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key_1 = test_library.generate_secret_signing_key(None).await;
  let signing_key_1_value = serde_json::to_value(&signing_key_1).unwrap();
  let signing_key_2 = test_library.generate_secret_signing_key(None).await;
  let mut signing_key_2_value = serde_json::to_value(&signing_key_2).unwrap();
  signing_key_2_value["kid"] = signing_key_1_value["kid"].clone();
  let signing_key_2 = serde_json::from_value::<SecretSigningKey>(signing_key_2_value).unwrap();
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key_2))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key_1,
    })
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn missing_public_key_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let actual_signature_components = decode_first_signature_header_test(&signature_header);

  let invalid_signature_components = SignatureHeaderComponents {
    webhook_id: actual_signature_components.webhook_id,
    key_id: Uuid::new_v4(),
    signed_at: actual_signature_components.signed_at + 1,
    signature: actual_signature_components.signature.clone(),
  };

  let invalid_signature_header_value = encode_signature_header(invalid_signature_components);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &invalid_signature_header_value,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      actual_signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::PublicVerifyingKeyNotFound));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_sign_args_method_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "GETTTTT";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;

  let sign_result = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await;

  assert_eq!(sign_result, Err(SignError::InvalidArgs));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_sign_args_method_lower_case_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "post";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;

  let sign_result = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await;

  assert_eq!(sign_result, Err(SignError::InvalidArgs));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_sign_args_target_id_not_v4_test() {
  let target_id = Uuid::nil();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;

  let sign_result = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await;

  assert_eq!(sign_result, Err(SignError::InvalidArgs));
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_sign_args_webhook_id_not_v4_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = Uuid::nil();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;

  let sign_result = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await;

  assert_eq!(sign_result, Err(SignError::InvalidArgs));
}

#[tokio::test]
#[async_backtrace::framed]
async fn signed_at_overflow_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let mut signature_components = decode_first_signature_header_test(&signature_header);
  let now = signature_components.signed_at;
  signature_components.signed_at = u64::MAX;
  let invalid_signature_header = encode_signature_header(signature_components);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &invalid_signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      now,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}

#[tokio::test]
#[async_backtrace::framed]
async fn key_id_of_different_algorithm_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let ed25519_key = test_library
    .generate_secret_signing_key(Some(Algorithm::Ed25519))
    .await;
  let mldsa_key = test_library
    .generate_secret_signing_key(Some(Algorithm::MlDsa44))
    .await;
  let public_key_set = test_library
    .create_public_verifying_key_set(&[ed25519_key.clone(), mldsa_key.clone()])
    .await
    .unwrap();

  let ed25519_signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &ed25519_key,
    })
    .await
    .unwrap();
  let mldsa_signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &mldsa_key,
    })
    .await
    .unwrap();

  let ed25519_components = decode_first_signature_header_test(&ed25519_signature_header);
  let mldsa_components = decode_first_signature_header_test(&mldsa_signature_header);

  let ed25519_signature_with_mldsa_key_id = SignatureHeaderComponents {
    webhook_id: ed25519_components.webhook_id,
    key_id: mldsa_components.key_id,
    signed_at: ed25519_components.signed_at,
    signature: ed25519_components.signature,
  };
  let mldsa_signature_with_ed25519_key_id = SignatureHeaderComponents {
    webhook_id: mldsa_components.webhook_id,
    key_id: ed25519_components.key_id,
    signed_at: mldsa_components.signed_at,
    signature: mldsa_components.signature,
  };

  for components in [
    ed25519_signature_with_mldsa_key_id,
    mldsa_signature_with_ed25519_key_id,
  ] {
    let now = components.signed_at;
    let invalid_signature_header = encode_signature_header(components);

    let verify_result = test_library
      .verify_with_time(
        VerifyArgs {
          target_id,
          method,
          correct_hooks_signature: &invalid_signature_header,
          request_body: &request_body,
        },
        signature_ttl_seconds,
        &public_key_set,
        now,
      )
      .await;

    assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
  }
}

#[tokio::test]
#[async_backtrace::framed]
async fn no_current_version_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let v2_signing_key = v2::generate_secret_signing_key();
  let v3_signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&v3_signing_key))
    .await
    .unwrap();

  let v2_signature_header = v2::sign(v2::SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &v2_signing_key,
  })
  .unwrap();
  let v3_signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &v3_signing_key,
    })
    .await
    .unwrap();
  let v4_invalid_signature_header = v3_signature_header.replace("v3,", "v4,");

  let signature_header = format!("{v2_signature_header} {v4_invalid_signature_header}");

  let signature_components = decode_first_signature_header_test(&v3_signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &signature_header,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature),);
}

#[tokio::test]
#[async_backtrace::framed]
async fn join_duplicate_signatures_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let v1_key_1 = v1::generate_secret_signing_key();
  let v1_key_2 = v1::generate_secret_signing_key();
  let v2_key_1 = v2::generate_secret_signing_key();
  let v2_key_2 = v2::generate_secret_signing_key();

  let v1_signature_1 = v1::sign(v1::SignArgs {
    webhook_id,
    recipient_id: target_id,
    target_url: "https://example.com/webhook",
    method,
    request_body: &request_body,
    secret_signing_key: &v1_key_1,
  })
  .unwrap()
  .correct_hooks_signature;
  let v1_signature_2 = v1::sign(v1::SignArgs {
    webhook_id,
    recipient_id: target_id,
    target_url: "https://example.com/webhook",
    method,
    request_body: &request_body,
    secret_signing_key: &v1_key_2,
  })
  .unwrap()
  .correct_hooks_signature;
  let v2_signature_1 = v2::sign(v2::SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &v2_key_1,
  })
  .unwrap();
  let v2_signature_2 = v2::sign(v2::SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &v2_key_2,
  })
  .unwrap();

  for signatures in [
    [v1_signature_1, v1_signature_2],
    [v2_signature_1, v2_signature_2],
  ] {
    let join_result = test_library.join_signatures(&signatures).await;

    assert_eq!(join_result, Err(JoinSignaturesError::DuplicateSignature));

    let already_joined_result = test_library.join_signatures(&[signatures.join(" ")]).await;

    assert_eq!(
      already_joined_result,
      Err(JoinSignaturesError::DuplicateSignature)
    );
  }
}

#[tokio::test]
#[async_backtrace::framed]
async fn join_invalid_signatures_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;

  let signature_header = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();

  let no_signatures_result = test_library.join_signatures(&[]).await;

  assert_eq!(
    no_signatures_result,
    Err(JoinSignaturesError::InvalidSignature)
  );

  let unknown_signature_version = signature_header.replace("v3,", "v4,");
  for invalid_signature in ["v1".to_string(), unknown_signature_version] {
    let join_result = test_library
      .join_signatures(&[signature_header.clone(), invalid_signature.clone()])
      .await;

    assert_eq!(
      join_result,
      Err(JoinSignaturesError::InvalidSignature),
      "{invalid_signature}"
    );
  }
}
