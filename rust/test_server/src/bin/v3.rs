#[tokio::main(flavor = "current_thread")]
async fn main() {
  test_server::v3::main().await;
}
