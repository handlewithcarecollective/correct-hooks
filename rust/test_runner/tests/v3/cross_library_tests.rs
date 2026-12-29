use correct_hooks::{
  v1, v2,
  v3::{
    Algorithm, SignArgs, VerifyArgs, VerifyError, create_public_verifying_key_set,
    generate_secret_signing_key, join_signatures, sign, verify_with_time,
  },
};
use test_runner::test_client_v3::{CorrectHooksTestClient, decode_first_signature_header_test};

#[tokio::test]
#[async_backtrace::framed]
async fn generate_key_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library.generate_secret_signing_key(None).await;
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
  .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = verify_with_time(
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
  .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn create_public_verifying_key_set_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(None);
  let public_key_set = test_library
    .create_public_verifying_key_set(std::slice::from_ref(&signing_key))
    .await
    .unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
  .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = verify_with_time(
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
  .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn sign_webhook_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(None);
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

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

  let verify_result = verify_with_time(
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
  .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_webhook_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(None);
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
    .await
    .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_webhook_ed25519_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Ed25519));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
    .await
    .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_webhook_mldsa_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::MlDsa44));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
    .await
    .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_webhook_ed448_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Ed448));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
    .await
    .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_webhook_es384_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Es384));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
    .await
    .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_webhook_es512_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Es512));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
    .await
    .unwrap();

  assert_eq!(verify_result.webhook_id, signature_components.webhook_id);
}

#[tokio::test]
#[async_backtrace::framed]
async fn invalid_signature_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(None);
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
async fn invalid_signature_ed25519_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Ed25519));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
async fn invalid_signature_mldsa_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::MlDsa44));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
async fn invalid_signature_ed448_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Ed448));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
async fn invalid_signature_es384_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Es384));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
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
async fn invalid_signature_es512_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let altered_request_body = "{\"ttestfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::Es512));
  let public_key_set = create_public_verifying_key_set(std::slice::from_ref(&signing_key)).unwrap();

  let signature_header = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &signing_key,
  })
  .unwrap();

  let signature_components = decode_first_signature_header_test(&signature_header);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &signature_header,
        // Todo: replace with altered request body for test to pass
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
async fn identical_joined_signatures_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let v1_key = v1::generate_secret_signing_key();
  let v2_key = v2::generate_secret_signing_key();
  let ed25519_key = generate_secret_signing_key(Some(Algorithm::Ed25519));
  let mldsa_key = generate_secret_signing_key(Some(Algorithm::MlDsa44));

  let v1_signature = v1::sign(v1::SignArgs {
    webhook_id,
    recipient_id: target_id,
    target_url: "https://example.com/webhook",
    method,
    request_body: &request_body,
    secret_signing_key: &v1_key,
  })
  .unwrap()
  .correct_hooks_signature;
  let v2_signature = v2::sign(v2::SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &v2_key,
  })
  .unwrap();
  let ed25519_signature = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &ed25519_key,
  })
  .unwrap();
  let mldsa_signature = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &mldsa_key,
  })
  .unwrap();

  let signatures = [
    v1_signature,
    v2_signature,
    ed25519_signature,
    mldsa_signature,
  ];
  let joined_signatures_a = join_signatures(&signatures).unwrap();
  let joined_signatures_b = test_library.join_signatures(&signatures).await.unwrap();

  assert_eq!(joined_signatures_a, joined_signatures_b);
}

// This test is potentially flaky because there is not a way to specify the signed_at timestamp for the signature
// If the two signatures fall on separate second boundaries, the signatures will not match
#[tokio::test]
#[async_backtrace::framed]
async fn identical_signature_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(None);

  for _ in 0..5 {
    let signature_header_base = sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .unwrap();
    let signature_header_lib = test_library
      .sign(SignArgs {
        webhook_id,
        target_id,
        method,
        request_body: &request_body,
        secret_signing_key: &signing_key,
      })
      .await
      .unwrap();

    if signature_header_base == signature_header_lib {
      return;
    }
  }

  panic!("signatures did not match after 5 attempts");
}

// This test is potentially flaky because there is not a way to specify the signed_at timestamp for the signature
// If the two signatures fall on separate second boundaries, the signatures will not match
#[tokio::test]
#[async_backtrace::framed]
async fn identical_signature_mldsa_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  // values lead to base64 encoding with special characters and uneven bytes (that would be padded if the encoder used padding)
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": \">>>???\"}"
    .to_string()
    .as_bytes()
    .to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(Algorithm::MlDsa44));

  for _ in 0..5 {
    let signature_header_base = sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .unwrap();
    let signature_header_lib = test_library
      .sign(SignArgs {
        webhook_id,
        target_id,
        method,
        request_body: &request_body,
        secret_signing_key: &signing_key,
      })
      .await
      .unwrap();

    if signature_header_base == signature_header_lib {
      return;
    }
  }

  panic!("signatures did not match after 5 attempts");
}
