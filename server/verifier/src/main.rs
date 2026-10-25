use axum::{Router, routing::get,Json};
use serde::Serialize;
use rand::prelude::*;
use std::time::{Duration, SystemTime,UNIX_EPOCH};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::env;
use tracing::{info, warn, error};
use anyhow::Result;
use dotenv::dotenv;


#[derive(Debug, Clone, Serialize)]
struct NonceResponse {
    expiration_timestamp: u64,
    nonce: u32,
}
 
#[tokio::main]
async fn main() -> Result<()>{
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    info!("Start");

    dotenv().ok();

    // Start DB
    let db_url = env::var("DATABASE_URL").map_err(|e| {
        error!("Fail loading database url var: {}", e);
        e
    })?;
    info!("Load database env var");

    let db_pool = connect(&db_url).await.map_err(|e| {
        error!("Fail initializing the database: {}", e);
        e
    })?;
    info!("Load the database");

    match run_migrations(&db_pool).await{
        Ok(_) => info!("Migration successful"),
        Err(e) => error!("Migration failed: {}", e),
    }


    let app = Router::new()
        .route("/", get(|| async { "Verifier Service!" }))
        .route("/get-nonce", get(get_nonce));
 
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    info!("Listening on http://localhost:3000");
    axum::serve(listener, app).await.unwrap();

    Ok(())
}


async fn get_nonce() -> Json<NonceResponse> {
    info!("Called get_nonce function");
    let expiration = SystemTime::now() + Duration::from_secs(5 * 60);
    let expiration_timestamp: u64 = expiration
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce: u32 = rand::random();
    let reponse = NonceResponse{
        expiration_timestamp: expiration_timestamp,
        nonce: nonce
    };
    Json(reponse)
}


pub async fn connect(db_url:&str)->Result<PgPool>{
    Ok(PgPool::connect(db_url).await?)
}

pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::migrate!("../migrations").run(pool).await?;
    Ok(())
}
