use correct_hooks::{
  Algorithm,
  v3::{SignArgs, generate_secret_signing_key},
};
use test_runner::test_client_v3::CorrectHooksTestClient;

async fn create_public_verifying_key_set(algorithm: Algorithm) {
  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(algorithm));

  test_library
    .create_public_verifying_key_set(&[signing_key])
    .await
    .unwrap();
}

async fn sign(algorithm: Algorithm) {
  let target_id = "9f1c2a4e-3b7d-4c58-a6e1-52d8b0c47f93".parse().unwrap();
  let webhook_id = "6c22e7f3-753e-4076-8bf2-bd923dbdd6ba".parse().unwrap();
  let method = "POST";
  let request_body = "{\"testfield\": 234}".to_string().as_bytes().to_vec();

  let test_server_port: u16 = std::env::var("TEST_SERVER_PORT").unwrap().parse().unwrap();
  let test_library = CorrectHooksTestClient::new(test_server_port);

  let signing_key = generate_secret_signing_key(Some(algorithm));

  test_library
    .sign(SignArgs {
      webhook_id,
      target_id,
      method,
      request_body: &request_body,
      secret_signing_key: &signing_key,
    })
    .await
    .unwrap();
}

#[tokio::test]
#[async_backtrace::framed]
#[should_panic]
async fn create_public_verifying_key_set_ed448_test() {
  create_public_verifying_key_set(Algorithm::Ed448).await;
}

#[tokio::test]
#[async_backtrace::framed]
#[should_panic]
async fn create_public_verifying_key_set_es384_test() {
  create_public_verifying_key_set(Algorithm::Es384).await;
}

#[tokio::test]
#[async_backtrace::framed]
#[should_panic]
async fn create_public_verifying_key_set_es512_test() {
  create_public_verifying_key_set(Algorithm::Es512).await;
}

#[tokio::test]
#[async_backtrace::framed]
#[should_panic]
async fn sign_ed448_test() {
  sign(Algorithm::Ed448).await;
}

#[tokio::test]
#[async_backtrace::framed]
#[should_panic]
async fn sign_es384_test() {
  sign(Algorithm::Es384).await;
}

#[tokio::test]
#[async_backtrace::framed]
#[should_panic]
async fn sign_es512_test() {
  sign(Algorithm::Es512).await;
}
