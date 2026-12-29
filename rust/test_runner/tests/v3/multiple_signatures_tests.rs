use correct_hooks::{
  v1, v2,
  v3::{
    Algorithm, JoinSignaturesError, SignArgs, SignatureHeaderComponents, VerifyArgs, VerifyError,
    create_public_verifying_key_set, encode_signature_header, generate_secret_signing_key,
    seconds_since_unix_epoch, sign,
  },
};
use test_runner::test_client_v3::{CorrectHooksTestClient, decode_first_signature_header_test};
use uuid::Uuid;

#[tokio::test]
#[async_backtrace::framed]
async fn verify_multiple_signatures_test() {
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
    .join_signatures(&[ed25519_signature, mldsa_signature])
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&joined_signatures);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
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
async fn verify_multiple_signatures_with_same_algorithm_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  for algorithm in [Algorithm::Ed25519, Algorithm::MlDsa44] {
    let signing_key_1 = test_library
      .generate_secret_signing_key(Some(algorithm.clone()))
      .await;
    let signing_key_2 = test_library
      .generate_secret_signing_key(Some(algorithm))
      .await;
    let public_key_set = test_library
      .create_public_verifying_key_set(&[signing_key_1.clone(), signing_key_2.clone()])
      .await
      .unwrap();

    let signature_header_1 = test_library
      .sign(SignArgs {
        webhook_id,
        target_id,
        method,
        request_body: &request_body,
        secret_signing_key: &signing_key_1,
      })
      .await
      .unwrap();
    let signature_header_2 = test_library
      .sign(SignArgs {
        webhook_id,
        target_id,
        method,
        request_body: &request_body,
        secret_signing_key: &signing_key_2,
      })
      .await
      .unwrap();
    let joined_signatures = test_library
      .join_signatures(&[signature_header_1, signature_header_2])
      .await
      .unwrap();

    let signature_components = decode_first_signature_header_test(&joined_signatures);

    let verify_result = test_library
      .verify_with_time(
        VerifyArgs {
          target_id,
          method,
          correct_hooks_signature: &joined_signatures,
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
}

#[tokio::test]
#[async_backtrace::framed]
async fn verify_all_versions_and_algorithms_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let ed25519_key = generate_secret_signing_key(Some(Algorithm::Ed25519));
  let ed25519_key_value = serde_json::to_value(&ed25519_key).unwrap();
  let v1_key = serde_json::from_value::<v1::SecretSigningKey>(ed25519_key_value.clone()).unwrap();
  let v2_key = serde_json::from_value::<v2::SecretSigningKey>(ed25519_key_value).unwrap();
  let mldsa_key = generate_secret_signing_key(Some(Algorithm::MlDsa44));
  let ed448_key = generate_secret_signing_key(Some(Algorithm::Ed448));
  let es384_key = generate_secret_signing_key(Some(Algorithm::Es384));
  let es512_key = generate_secret_signing_key(Some(Algorithm::Es512));
  let public_key_set = create_public_verifying_key_set(&[
    ed25519_key.clone(),
    mldsa_key.clone(),
    ed448_key.clone(),
    es384_key.clone(),
    es512_key.clone(),
  ])
  .unwrap();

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
  let ed448_signature = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &ed448_key,
  })
  .unwrap();
  let es384_signature = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &es384_key,
  })
  .unwrap();
  let es512_signature = sign(SignArgs {
    webhook_id,
    target_id,
    method,
    request_body: &request_body,
    secret_signing_key: &es512_key,
  })
  .unwrap();
  let joined_signatures = test_library
    .join_signatures(&[
      ed448_signature,
      v2_signature,
      v1_signature,
      es384_signature,
      mldsa_signature,
      ed25519_signature,
      es512_signature,
    ])
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&joined_signatures);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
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
async fn verify_repeated_signature_test() {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();
  let signature_ttl_seconds = 300;

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = test_library
    .generate_secret_signing_key(Some(Algorithm::Ed25519))
    .await;
  let public_key_set = test_library
    .create_public_verifying_key_set(&[signing_key.clone()])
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
  let joined_signatures = test_library
    .join_signatures(&[signature_header.clone(), signature_header])
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&joined_signatures);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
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
async fn one_invalid_signature_test() {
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

  let valid_ed25519_signature = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &ed25519_key,
    })
    .await
    .unwrap();
  let invalid_ed25519_signature = test_library
    .sign(SignArgs {
      webhook_id,
      target_id: Uuid::new_v4(),
      method,
      request_body: &request_body,
      secret_signing_key: &ed25519_key,
    })
    .await
    .unwrap();
  let valid_mldsa_signature = test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &mldsa_key,
    })
    .await
    .unwrap();
  let invalid_mldsa_signature = test_library
    .sign(SignArgs {
      webhook_id,
      target_id: Uuid::new_v4(),
      method,
      request_body: &request_body,
      secret_signing_key: &mldsa_key,
    })
    .await
    .unwrap();

  for signatures in [
    [
      valid_ed25519_signature.clone(),
      invalid_mldsa_signature.clone(),
    ],
    [invalid_mldsa_signature, valid_ed25519_signature],
    [
      valid_mldsa_signature.clone(),
      invalid_ed25519_signature.clone(),
    ],
    [invalid_ed25519_signature, valid_mldsa_signature],
  ] {
    let joined_signatures = test_library.join_signatures(&signatures).await.unwrap();

    let signature_components = decode_first_signature_header_test(&joined_signatures);

    let verify_result = test_library
      .verify_with_time(
        VerifyArgs {
          target_id,
          method,
          correct_hooks_signature: &joined_signatures,
          request_body: &request_body,
        },
        signature_ttl_seconds,
        &public_key_set,
        signature_components.signed_at + 1,
      )
      .await;

    assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
  }
}

#[tokio::test]
#[async_backtrace::framed]
async fn one_expired_signature_test() {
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
    .create_public_verifying_key_set(&[ed25519_key.clone()])
    .await
    .unwrap();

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

  let actual_signature_components = decode_first_signature_header_test(&mldsa_signature);

  let expired_signature_components = SignatureHeaderComponents {
    webhook_id: actual_signature_components.webhook_id,
    key_id: actual_signature_components.key_id,
    signed_at: actual_signature_components.signed_at - signature_ttl_seconds - 10,
    signature: actual_signature_components.signature.clone(),
  };

  let expired_signature = encode_signature_header(expired_signature_components);
  let joined_signatures = test_library
    .join_signatures(&[ed25519_signature, expired_signature])
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&joined_signatures);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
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
async fn missing_key_test() {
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
  let ed25519_public_key_set = test_library
    .create_public_verifying_key_set(&[ed25519_key.clone()])
    .await
    .unwrap();
  let mldsa_public_key_set = test_library
    .create_public_verifying_key_set(&[mldsa_key.clone()])
    .await
    .unwrap();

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

  for public_key_set in [ed25519_public_key_set, mldsa_public_key_set] {
    for signatures in [
      [ed25519_signature.clone(), mldsa_signature.clone()],
      [mldsa_signature.clone(), ed25519_signature.clone()],
    ] {
      let joined_signatures = test_library.join_signatures(&signatures).await.unwrap();

      let signature_components = decode_first_signature_header_test(&joined_signatures);

      let verify_result = test_library
        .verify_with_time(
          VerifyArgs {
            target_id,
            method,
            correct_hooks_signature: &joined_signatures,
            request_body: &request_body,
          },
          signature_ttl_seconds,
          &public_key_set,
          signature_components.signed_at + 1,
        )
        .await;

      assert_eq!(verify_result, Err(VerifyError::PublicVerifyingKeyNotFound));
    }
  }
}

#[tokio::test]
#[async_backtrace::framed]
async fn mismatched_webhook_ids_test() {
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
      webhook_id: Uuid::new_v4(),
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &mldsa_key,
    })
    .await
    .unwrap();
  let joined_signatures = test_library
    .join_signatures(&[ed25519_signature, mldsa_signature])
    .await
    .unwrap();

  let signature_components = decode_first_signature_header_test(&joined_signatures);

  let verify_result = test_library
    .verify_with_time(
      VerifyArgs {
        target_id,
        method,
        correct_hooks_signature: &joined_signatures,
        request_body: &request_body,
      },
      signature_ttl_seconds,
      &public_key_set,
      signature_components.signed_at + 1,
    )
    .await;

  assert_eq!(verify_result, Err(VerifyError::InvalidSignature));
}
