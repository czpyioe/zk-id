# zk-id

Prove facts about a signed ID card (**"I am over 18"** and **"I am an EU national"**) with a zero-knowledge proof, without revealing the date of birth, the country, or any other field of the card.

## Context

Real biometric ID cards store personal data signed by the issuing authority. Instead of showing that data to a website, a wallet can prove in zero knowledge that *"this card is signed by a trusted authority, and its holder is over 18 / European"*.

This project reproduces that flow at a small scale, as a learning exercise on ECDSA verification inside a Noir circuit:

- no real ID card or NFC: a **mock card** with hardcoded fields
- no government key: a **local P-256 keypair** (`keys/authority_key.bin`) acts as the issuing authority

## Stack

| Part | Tool |
| --- | --- |
| Circuit | [Noir](https://noir-lang.org/) |
| Proving / verification | Barretenberg |
| Authority / fixtures | Rust: `p256` (ECDSA P-256), `sha2` (SHA-256) |

## How it works

```
        Rust (crate/fixtures)                         Noir (circuits)
┌──────────────────────────────────┐   ┌────────────────────────────────────────────┐
│ MockCard                         │   │ rebuild the 52-byte message from the fields│
│  → canonical serialization       │   │ sha256(message) == message_hash            │
│  → sha256  → message_hash        │──▶│ ecdsa_verify(pub_key, message_hash, sig)   │
│  → ECDSA P-256 sign (prehash)    │   │ dob <= threshold_date          (age ≥ 18)  │
│                                  │   │ country_id ∈ eu_countries      (EU)        │
└──────────────────────────────────┘   └────────────────────────────────────────────┘
```

### 1. Off-circuit: the authority (`crate/fixtures`)

- **Mock card**: `document_id`, `name`, `dob` (day/month/year), `country_code` (ISO 3166-1 numeric, e.g. `250` = France).
- **Canonical serialization**: fields concatenated as little-endian bytes, no length prefix. `name` is zero-padded to a fixed 32 bytes so the message has a fixed length (52 bytes), as required in a circuit:

  | `document_id` | `name` | `dob.day` | `dob.month` | `dob.year` | `country_code` |
  | --- | --- | --- | --- | --- | --- |
  | 4 B | 32 B | 4 B | 4 B | 4 B | 4 B |

- **Message hash**: `sha256(serialization)`.
- **ECDSA signature**: the hash is signed with the authority's P-256 key (`sign_prehash`, low-S normalized), then verified off-circuit as a sanity check. The program prints the hash, the signature and the public key, which are copied into `circuits/Prover.toml`.

### 2. In-circuit: the proof (`circuits/src/main.nr`)

- **Message binding**: the circuit rebuilds the exact same 52-byte serialization from the private fields and checks that its SHA-256 equals `message_hash`. The checked fields are therefore the signed ones, not values invented by the prover.
- **ECDSA verification in circuit**: `std::ecdsa_secp256r1::verify_signature(pub_key_x, pub_key_y, signature, message_hash)` checks that the authority signed the card.
- **Age check**: `dob <= threshold_date`, compared on year, then month, then day. `threshold_date` (today − 18 years) is computed outside the circuit.
- **Nationality check**: `country_id` must match one of the 27 EU country codes in `eu_countries`. Every entry is compared, and nothing records which one matched.

### Public vs. private inputs

| Public (seen by the verifier) | Private (never revealed) |
| --- | --- |
| `threshold_date` | `dob`, `country_id`, `name`, `document_id` |
| `pub_key_x`, `pub_key_y` (the authority) | `message_hash` |
| `eu_countries` | `signature` |

`target/public_inputs` contains exactly these 94 field elements (3 + 32 + 32 + 27): no date of birth, country or hash.

## Run it

**1. Sign the mock card** (run from `crate/`, the key path is relative):

```
❯ cargo run
Hashed id: [104, 25, 236, 229, 96, 177, 77, 148, …, 160, 223, 18, 131]
Message signed: Array([134, 59, 100, 8, 133, 231, 84, 170, …, 162, 87, 187, 109])
Public key: EncodedPoint(Uncompressed { x: Array([188, 25, 185, 141, …]), y: Array([52, 138, 138, 184, …]) })
```

**2. Run the circuit tests** (from `circuits/`):

```
❯ nargo test
[circuits] Running 4 test functions
[circuits] Testing test_eu_country_accepted ... ok
[circuits] Testing test_former_eu_country_rejected ... ok
[circuits] Testing test_non_eu_country_rejected ... ok
[circuits] Testing test_main ... ok
[circuits] 4 tests passed
```

**3. Generate the witness** from `Prover.toml`:

```
❯ nargo execute
[circuits] Circuit witness successfully solved
[circuits] Witness saved to target/circuits.gz
```

**4. Generate the proof**:

```
❯ bb prove -b target/circuits.json -w target/circuits.gz -o target --write_vk
Scheme is: ultra_honk, num threads: 16
CircuitProve: Proving key computed in 221 ms
Public inputs saved to "target/public_inputs"
Proof saved to "target/proof"
VK saved to "target/vk"
```

**5. Verify the proof** using only the verification key, the proof and the public inputs:

```
❯ bb verify -k target/vk -p target/proof -i target/public_inputs
Scheme is: ultra_honk, num threads: 16
Proof verified successfully
```

## Limitations

- A single hardcoded authority key: no trusted-issuer list or certificate chain.
- `threshold_date` and `eu_countries` are public inputs, so the verifier must check that they hold the expected values.
- Fixture values are copied into `Prover.toml` by hand. There is no automated proof-level test suite.

## References

- [Noir Docs](https://noir-lang.org/docs/)
- [Noir contract generation](https://barretenberg.aztec.network/docs/how_to_guides/how-to-solidity-verifier/)
- [ZKPassport circuits](https://deepwiki.com/zkpassport/circuits/1-overview)
- [ecdsa crate](https://grokipedia.com/page/ecdsa_Rust_crate)
- [p256 ECDSA (Rust)](https://docs.rs/p256/latest/p256/ecdsa/index.html)
- [Rust axum crate](https://www.rustfinity.com/blog/axum-rust-tutorial)
- [Rust Tokio](https://tokio.rs/)