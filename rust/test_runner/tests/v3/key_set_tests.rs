use correct_hooks::{
  v3::{Algorithm,CreatePublicVerifyingKeySetError, SecretSigningKey, generate_secret_signing_key},
};
use test_runner::test_client_v3::CorrectHooksTestClient;

#[tokio::test]
#[async_backtrace::framed]
async fn duplicate_key_id_test() {
  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let key = generate_secret_signing_key(None);

  let result = test_library
    .create_public_verifying_key_set(&[key.clone(), key])
    .await;

  assert_eq!(
    result.unwrap_err(),
    CreatePublicVerifyingKeySetError::DuplicateKeyId
  );
}

#[test]
fn mismatched_public_and_private_key_test() {
  for (algorithm, public_field) in [(Algorithm::Ed25519, "x"), (Algorithm::MlDsa44, "pub")] {
    let key = generate_secret_signing_key(Some(algorithm.clone()));
    let other_key = generate_secret_signing_key(Some(algorithm));
    let mut key = serde_json::to_value(key).unwrap();
    let other_key = serde_json::to_value(other_key).unwrap();
    assert!(serde_json::from_value::<SecretSigningKey>(key.clone()).is_ok());

    key[public_field] = other_key[public_field].clone();

    assert!(serde_json::from_value::<SecretSigningKey>(key).is_err());
  }
}
