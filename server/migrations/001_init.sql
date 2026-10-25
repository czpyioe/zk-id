CREATE TABLE nonces (
    nonce NUMERIC(30, 10) NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
