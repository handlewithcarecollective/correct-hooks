#[tokio::main(flavor = "current_thread")]
async fn main() {
  test_server::v2::main().await;
}
