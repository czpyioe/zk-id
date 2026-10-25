use axum::{Router, routing::get,Json};
use serde::Serialize;
use rand::prelude::*;


#[derive(Debug, Clone, Serialize)]
struct NonceResponse {
    expiration_timestamp: u32,
    nonce: u32,
}
 
#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/", get(|| async { "Verifier Service!" }))
        .route("/get-nonce", get(get_nonce));
 
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    println!("Listening on http://localhost:3000");
    axum::serve(listener, app).await.unwrap();
}


async fn get_nonce() -> Json<NonceResponse> {
    let expiration_timestamp = 1;
    let nonce: u32 = rand::random();
    let reponse = NonceResponse{
        expiration_timestamp: expiration_timestamp,
        nonce: nonce
    };
    Json(reponse)
}