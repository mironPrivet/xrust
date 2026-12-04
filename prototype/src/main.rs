#[tokio::main]
async fn main() -> anyhow::Result<()> {
    xrust::run_cli().await
}
