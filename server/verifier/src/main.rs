use anyhow::Result;
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use dotenv::dotenv;
use rand::prelude::*;
use serde::Serialize;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::env;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{error, info, warn};
use alloy::{primitives::{Address, Bytes, FixedBytes}, providers::ProviderBuilder, sol};
use tempfile;


#[derive(Debug, Clone, Serialize)]
pub struct NonceResponse {
    expiration_timestamp: u64,
    nonce: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyProofResponse {
    is_expired: bool,
    is_valid: bool,
}

pub struct PublicInputs {
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
    service_id: u32,
    pub nullifier: [u8; 32],
    pub expiration_nonce: u32,
}

impl PublicInputs{
    fn to_field_elements(&self)->Vec<FixedBytes<32>>{
        let byte = |b: u8| { let mut w = [0u8; 32]; w[31] = b; FixedBytes::from(w) };
        let int  = |n: u32| { let mut w = [0u8; 32]; w[28..].copy_from_slice(&n.to_be_bytes()); FixedBytes::from(w) };
        let mut v = vec![];
        v.extend(self.pub_key_x.iter().map(|b| byte(*b)));
        v.extend(self.pub_key_y.iter().map(|b| byte(*b)));
        v.push(int(self.service_id));
        v.extend(self.nullifier.iter().map(|b| byte(*b)));
        v.push(int(self.expiration_nonce));
        v
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.to_field_elements()
            .iter()
            .flat_map(|w| w.as_slice().iter().copied())
            .collect()
    }
}

#[derive(PartialEq)]
enum Method {
    OnChain,
    OffChain,
}


sol! {
    #[sol(rpc)]
    interface IVerifier {
        function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
    }
}


#[tokio::main]
async fn main() -> Result<()> {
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

    match run_migrations(&db_pool).await {
        Ok(_) => info!("Migration successful"),
        Err(e) => error!("Migration failed: {}", e),
    }

    let app = Router::new()
        .route("/", get(|| async { "Verifier Service!" }))
        .route("/get-nonce", get(get_nonce))
        .with_state(db_pool);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    info!("Listening on http://localhost:3000");
    axum::serve(listener, app).await.unwrap();

    Ok(())
}

async fn get_nonce(State(pool): State<PgPool>) -> Result<Json<NonceResponse>, StatusCode> {
    info!("Called get_nonce function");

    match find_current_nonce(&pool).await {
        Ok(Some(response)) => return Ok(Json(response)),
        Ok(None) => {}
        Err(e) => {
            error!("Fail reading nonce from db: {}", e);
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    let expiration = SystemTime::now() + Duration::from_secs(5 * 60);
    let expiration_timestamp: u64 = expiration.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let nonce: u32 = rand::random();

    insert_nonce(&pool, nonce, expiration_timestamp)
        .await
        .map_err(|e| {
            error!("Fail inserting nonce in db: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(NonceResponse {
        expiration_timestamp,
        nonce,
    }))
}

pub async fn connect(db_url: &str) -> Result<PgPool> {
    Ok(PgPool::connect(db_url).await?)
}

pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::migrate!("../migrations").run(pool).await?;
    Ok(())
}

pub async fn find_current_nonce(pool: &PgPool) -> Result<Option<NonceResponse>> {
    let row: Option<(i64, i64)> = sqlx::query_as(
        "SELECT nonce::BIGINT, EXTRACT(EPOCH FROM timestamp)::BIGINT
         FROM nonces
         WHERE created_at >= date_trunc('minute', NOW()::timestamp)
         ORDER BY created_at DESC
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|(nonce, expiration_timestamp)| NonceResponse {
        expiration_timestamp: expiration_timestamp as u64,
        nonce: nonce as u32,
    }))
}

pub async fn insert_nonce(pool: &PgPool, nonce: u32, expiration_timestamp: u64) -> Result<()> {
    sqlx::query(
        "INSERT INTO nonces (nonce, timestamp)
         VALUES ($1::NUMERIC, to_timestamp($2) AT TIME ZONE 'UTC')",
    )
    .bind(nonce as i64)
    .bind(expiration_timestamp as i64)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn is_nonce_expired(nonce: u32, pool: &PgPool) -> Result<bool> {
    let expiration: Option<i64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM timestamp)::BIGINT
       FROM nonces
       WHERE nonce = $1::BIGINT",
    )
    .bind(nonce as i64)
    .fetch_optional(pool)
    .await?;

    match expiration {
        Some(e) => {
            if e < (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64) {
                Ok(true)
            } else {
                Ok(false)
            }
        }
        None => Ok(true),
    }
}

pub async fn verify_proof(
    pool: &PgPool,
    method: Method,
    proof: Vec<u8>,
    public_inputs: PublicInputs,
) -> Result<Json<VerifyProofResponse>, StatusCode> {
    let mut is_expired = true;
    let mut is_valid = false;

    match is_nonce_expired(public_inputs.expiration_nonce, pool).await {
        Ok(v) => {
            if v {
                is_expired = true;
            } else {
                if method == Method::OnChain {
                    is_valid = verify_proof_validity_on_chain(&proof, &public_inputs)
                        .await
                        .map_err(|e| {
                            error!("Fail checking proof validity: {}", e);
                            StatusCode::INTERNAL_SERVER_ERROR
                        })?;
                }
                if method == Method::OffChain {
                    is_valid = verify_proof_validity_off_chain(&proof, &public_inputs)
                        .await
                        .map_err(|e| {
                            error!("Fail checking proof validity: {}", e);
                            StatusCode::INTERNAL_SERVER_ERROR
                        })?;
                }
            }
        }
        Err(_) => {
            is_expired = true;
            is_valid = false;
        }
    }

    Ok(Json(VerifyProofResponse {
        is_expired: is_expired,
        is_valid: is_valid,
    }))
}



pub async fn verify_proof_validity_on_chain(
    proof: &Vec<u8>,
    public_inputs: &PublicInputs,
) -> Result<bool> {
    let rpc = env::var("RPC_URL")?.parse()?;
    let verifier_address: Address = env::var("VERIFIER_ADDRESS")?.parse()?;
    let provider = ProviderBuilder::new().connect_http(rpc);
    let verifier = IVerifier::new(verifier_address, provider);


    match verifier.verify(Bytes::copy_from_slice(proof), public_inputs.to_field_elements()).call().await{
        Ok(ok)=>return Ok(ok),
        Err(_)=>return Ok(false) // a bad proof might aactually revert
    };
}


// there isn't a clean way to verify the proof using bb
// we'll copy the proof and public inputs in a temp folder and then call the bb command
// not a clean productiion way to handle proof verification
pub async fn verify_proof_validity_off_chain(
    proof: &Vec<u8>,
    public_inputs: &PublicInputs,
) -> Result<bool> {
    let dir = tempfile::tempdir()?;

    tokio::fs::write(dir.path().join("proof"),proof).await?;
    tokio::fs::write(dir.path().join("public_inputs"),public_inputs.to_bytes()).await?;
    let out = tokio::process::Command::new("bb")
          .args(["verify", "-k", &env::var("VK_PATH")?,
                 "-p", dir.path().join("proof").to_str().unwrap(),
                 "-i", dir.path().join("public_inputs").to_str().unwrap(),
                 "-t", "evm"])   // must match how the proof was generated
          .output().await?;
      Ok(out.status.success())
}

