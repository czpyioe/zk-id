# ZK Attribute Verification — Roadmap (Noir, test-driven, simulated ID)

**Goal of this project:** learn how to implement ECDSA (and a real-world-shaped credential-verification flow) inside a Noir circuit. It is a learning exercise, not a production identity system, and it has **no CLI and no app** — the deliverable is a test suite. Running the tests is the demo: they assert that a proof verifies for true claims ("this person is 18+", "this person is European") without the age or country ever appearing anywhere in the public data the verifier sees.

**Scope decision:** no NFC, no real ID card, no ICAO 9303 parsing. Mock signed credentials are built directly as test fixtures (hardcoded data + a local ECDSA keypair used only in test setup code). A fake "Authority" signs the mock credential; the circuit proves a fact about it in zero-knowledge; a test then checks the proof verifies using *only* public inputs, and that the private fields (DOB, country) never leak into anything the verifier touches.


## 1. What real ID cards do, in one paragraph (why this shape)

Real biometric ID cards store personal data (DOB, nationality...) signed by the issuing authority's key (the "Document Signer Certificate", DSC), itself certified by a national root ("CSCA"). A wallet app reads that data and, instead of showing it to a website, proves in zero-knowledge a fact about it — "this document is signed by a trusted issuer and the DOB is above some threshold," or "...and the nationality is one of these" — without revealing the DOB or country themselves. This project reproduces exactly that logical structure with a **hardcoded mock credential** instead of an NFC read, and a **local test-only ECDSA keypair** instead of a government HSM.


## 2. What gets proved

Two claims, both built on the same underlying "signed credential" sub-circuit:

1. **Age ≥ 18** — private `dob`, public `threshold_date` (`today - 18y`, computed outside the circuit). Constraint: `dob <= threshold_date`.
2. **Nationality ∈ {EU countries}** — private `country_code`, public `eu_set_root` (Merkle root of the allowed country-code list). Constraint: `country_code` is a member of the set committed to by `eu_set_root`, proved via Merkle-path membership (no index/path revealed publicly).

Both share this common sub-circuit, since both attributes live on the same mock credential:

- `sha256(card_fields) == message_hash` — the fields actually being checked are the real signed data, not something the prover invented.
- `ecdsa_verify(authority_pubkey, message_hash, signature) == true` — the credential was genuinely signed by the claimed authority (P-256, matching real EU eID DSCs).
- *(stretch)* `merkle_verify(hash(authority_pubkey), merkle_path, trusted_issuer_root) == true` — that authority is one of several simulated trusted issuers, not just a single hardcoded key.

**Private inputs (witness, never revealed):** `dob`, `country_code`, other `card_fields`, `authority_pubkey`, `signature`, `merkle_path`(s).
**Public inputs (visible to the verifier, checked by the test):** `threshold_date` *or* `eu_set_root` (depending on claim), `trusted_issuer_root` (stretch).

No nullifier, no chip-liveness signature, no session binding — those depend on a real per-chip key from an NFC tap, which is out of scope here.

**Noir specifics:**
- Curve: P-256 (secp256r1) via `std::ecdsa_secp256r1::verify_signature`.
- Hashing: SHA-256 in-circuit for the card-data hash (expect this to dominate constraint count); Poseidon for the two Merkle trees (EU-set tree and, if built, the trusted-issuer tree) since those are our own, not ICAO-mandated.
- Keygen/signing happens **outside** Noir, in Rust test-fixture code (a small crate, not a CLI) — Noir only ever verifies.

**Toolchain:** Noir (`nargo`) + Barretenberg (`bb`) for the circuit/proving; Rust (stable, via `p256`/`ecdsa`/`sha2` crates) for all fixture generation and both test layers — no Python, no JS anywhere in the repo.


## 3. Test suite design — what "running the tests" actually shows

Two layers, both needed to genuinely demonstrate the zero-knowledge property (not just "the circuit compiles"):

### Layer 1 — `nargo test` (fast, in-circuit logic)
Standard Noir `#[test]` functions inside the circuit package. These check constraint *logic* directly (witness generation succeeds/fails as expected) — fast feedback while building each sub-circuit. Examples: age boundary cases, tampered signature rejected, country not in EU set rejected.

### Layer 2 — proof-level integration tests (the real demo)
A Rust integration test crate (`tests/` in a Cargo workspace, plain `#[test]` functions run via `cargo test`) that, per test case:
1. Builds a mock credential fixture (hardcoded fields + a test keypair generated with the `p256` crate, in a small `fixtures` module) and signs it with `ecdsa`/`p256`.
2. Writes the Prover inputs (as TOML), shells out to `nargo execute` + `bb prove` (via `std::process::Command`) to produce an actual proof file and a public-inputs file.
3. Shells out to `bb verify` using **only** the public-inputs file (never the full witness) and asserts it succeeds (exit status + stdout).
4. **Asserts the zero-knowledge property concretely**: reads the public-inputs file and the proof file as bytes and asserts the literal DOB / country code do not appear anywhere in them.
5. For negative cases (under-18 DOB, non-EU country, tampered signature, untrusted issuer), asserts proof generation or verification *fails*.

This is the layer that actually answers "I run the tests and I see someone can prove he's over 18 / European without revealing the age / country" — layer 1 alone doesn't prove that, since `nargo test` doesn't exercise the public/private input boundary the way a real generated proof does.


## 4. Roadmap — 2 weeks

### Week 1 — Shared credential sub-circuit + age claim

**Day 1 — Environment & test-fixture keygen**
- Install `nargo` + `bb`. Get a "hello world" Noir circuit compiling/proving/verifying, and a first `nargo test` passing.
- Set up the Cargo workspace (a `fixtures` crate + a `tests` integration crate). In `fixtures`, use the `p256`/`ecdsa` crates to generate a keypair and sign an arbitrary byte string. Confirm the exact byte/field encoding `ecdsa_secp256r1::verify_signature` expects — get one real signature verifying in a toy circuit before anything else.

**Day 2 — Mock credential fixtures**
- Define the mock card struct (DOB, country_code, name, doc number — DOB and country_code are the only fields that matter). Fixture helper produces signed credentials on demand for tests (valid, tampered, wrong-signer variants).

**Day 3 — Age-check sub-circuit + `nargo test`**
- Private `dob`, public `threshold_date`. Constrain `dob <= threshold_date` correctly on year/month/day (not raw subtraction). `nargo test` cases: exact 18th birthday, day before/after, leap years.

**Day 4 — SHA-256 + message binding**
- In-circuit SHA-256 over `card_fields`, constrained equal to the signed `message_hash`. `nargo test`: tampered field → hash mismatch → constraint fails.

**Day 5 — ECDSA verification sub-circuit**
- `ecdsa_verify(authority_pubkey, message_hash, signature)`. `nargo test`: real signature passes, tampered signature/pubkey fails.

**Day 6 — Merge age-claim circuit + first real proof**
- Combine age check + hash binding + ECDSA verify into one circuit (the "age" claim). Generate a first real proof via `bb` from a fixture credential; hand-verify with `bb verify`.

**Day 7 — Layer-2 integration test harness (age claim)**
- Build the proof-level test harness described in section 3 for the age claim: valid-over-18 verifies and leaks nothing, under-18 fails, tampered signature fails. This is the first fully working "run the tests, see the property demonstrated" milestone — buffer day for Days 1–6 overrun (ECDSA byte-encoding is the likely time sink).

### Week 2 — Nationality claim, multi-issuer trust, polish

**Day 8 — EU-set Merkle tree + nationality sub-circuit**
- Build a small Poseidon Merkle tree of allowed EU country codes (fixture helper, not user-facing). Add the membership constraint (private `country_code` + `merkle_path`, public `eu_set_root`). `nargo test`: EU country passes, non-EU country fails, tampered path fails.

**Day 9 — Merge nationality-claim circuit + layer-2 tests**
- Combine credential sub-circuit + EU-membership constraint into the "nationality" claim circuit. Extend the Layer 2 harness: real proof for a European fixture verifies and leaks nothing; non-European fixture fails; assert `eu_set_root` alone doesn't reveal which country (test with two different EU fixtures producing indistinguishable public inputs).

**Day 10 — Multiple trusted issuers (stretch, if on schedule)**
- Generate 3–4 mock authority keypairs (simulating multiple issuers). Small Merkle tree of trusted issuer-pubkey hashes; add that membership constraint to both claim circuits. Layer-2 test: a "rogue" 5th issuer's signature is rejected — this is the main "security property" demo of the project. Skip if Week 1 ran long.

**Day 11 — Benchmarking**
- Record constraint count / proving time per sub-circuit (age vs. nationality vs. SHA-256 vs. ECDSA vs. Merkle) and for each full claim circuit. This is the main "what did I learn about cost" material.

**Day 12 — Edge cases**
- Layer-2 tests for: boundary DOB, tampered card fields, tampered signature, wrong/rogue authority, country just outside the EU set, stale `threshold_date`.

**Day 13 — Cleanup**
- Consolidate fixtures, dedupe shared credential-verification code between the two claim circuits, make sure `nargo test` and the Layer 2 suite both run green top-to-bottom from a clean checkout.

**Day 14 — Docs**
- README: what's simulated vs. real, how to run both test layers, constraint-count/proving-time table, and what each test actually demonstrates about the zero-knowledge property (point at the specific assertions in Layer 2 that check no secret data leaks into public inputs/proof).


## 5. What "done" looks like

No app, no CLI. From a clean checkout:

```
nargo test                 # fast in-circuit logic checks, all green
cargo test                 # Layer 2: generates real proofs, verifies them
                            # with only public inputs, and asserts the
                            # DOB / country never appear in what the
                            # verifier sees
```

Test output should make the claims directly legible, e.g.:
- ✓ `proves_over_18_without_revealing_dob`
- ✓ `rejects_under_18`
- ✓ `proves_eu_nationality_without_revealing_country`
- ✓ `rejects_non_eu_country`
- ✓ `rejects_untrusted_issuer` *(if Day 10 lands)*
