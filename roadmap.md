# Roadmap

Goal: turn the current CLI exercise into a **small self-contained demo** of the ZKPassport flow —
a single page where a visitor fills in a mock ID card, clicks *Generate proof*, then *Verify*, and
sees that the verifier learns nothing but "over 18 / EU national".

Guiding constraints: stay simple, no framework churn, everything runnable with
`docker compose up` and nothing else installed on the host.

## Target shape

```
┌──────────────── browser (static page, no build step) ────────────────┐
│  card form  →  POST /api/prove  →  proof + public inputs shown       │
│                POST /api/verify →  ok / ko                            │
└──────────────────────────────────────────────────────────────────────┘
                                 │ HTTP
┌─────────────────── Docker image: zk-id-demo ─────────────────────────┐
│  Rust API (axum)                                                     │
│   ├─ fixtures crate  → serialize card, sha256, ECDSA P-256 sign      │
│   ├─ writes Prover.toml                                              │
│   ├─ nargo execute   → witness                                       │
│   └─ bb prove / bb verify                                            │
│  + nargo, bb, the compiled circuit, keys/authority_key.bin           │
└──────────────────────────────────────────────────────────────────────┘
```

Why a server and not in-browser proving: `nargo` + `bb` already work, so this is a thin wrapper
over what exists today. In-browser WASM proving (`noir_js` + `bb.js`) is the nicer end state but a
bigger jump — see Phase 5.

---

## Phase 1 — Make the pipeline scriptable

The demo is only possible once the hand-copy step into `Prover.toml` is gone.

- [ ] In `fixtures`, split the current `main.rs` into a library: `MockCard`, `serialize()`,
      `sign(card) -> Signed { message_hash, signature, pub_key }`.
- [ ] Add `write_prover_toml(card, signed, threshold_date) -> String` that emits a complete
      `Prover.toml` (byte arrays as decimal lists, as Noir expects).
- [ ] Compute `threshold_date` (today − 18 years) in Rust instead of by hand.
- [ ] `cargo run -- --name "Alice" --dob 1998-04-12 --country 250 > ../circuits/Prover.toml`.
- [ ] Unit test: round-trip a card, assert off-circuit ECDSA verify passes.

*Done when:* `cargo run … && nargo execute && bb prove … && bb verify …` works with zero manual
editing.

## Phase 2 — HTTP API

- [ ] New crate `crate/api` (axum + tokio), reusing `fixtures` as a dependency.
- [ ] `POST /api/prove` — body `{ name, dob, country_code }` → runs the full chain in a temp
      working dir, returns `{ proof, public_inputs, vk_hash, timings_ms }` (hex-encoded).
- [ ] `POST /api/verify` — body `{ proof, public_inputs }` → `{ valid: bool, message }`.
- [ ] `POST /api/verify` with a tampered-proof flag, so the demo can show a failure too.
- [ ] `GET /api/healthz` + `GET /api/circuit-info` (circuit size, public input count).
- [ ] Serialize proving: one `tokio::sync::Mutex` or a 1-slot semaphore. `bb` is CPU-hungry and
      this is a demo, not a service.
- [ ] Shell out with `tokio::process::Command`; never interpolate user input into a shell string.
- [ ] Keep the authority key read once at startup from a path given by `AUTHORITY_KEY_PATH`.

*Done when:* `curl -X POST localhost:8080/api/prove -d '{...}'` returns a proof that
`/api/verify` accepts.

## Phase 3 — Frontend

Plain `index.html` + one `app.js` + one `style.css`, served as static files by the same axum
process. No npm, no bundler.

- [ ] **Card panel**: name, date of birth, country dropdown (ISO 3166-1 numeric, EU + a few
      non-EU like `840` US so the failure case is reachable). Preset buttons:
      *EU adult*, *EU minor*, *non-EU adult*.
- [ ] **Step indicator**: `sign → witness → prove → verify`, each step lighting up with its
      duration. This is the part that teaches; proving takes seconds, so show the wait.
- [ ] **Proof panel**: truncated hex proof, byte size, and the 94 public inputs grouped as
      `threshold_date (3) / pub_key_x (32) / pub_key_y (32) / eu_countries (27)`.
- [ ] **"What the verifier sees" panel**: the private fields rendered struck-through / masked next
      to the public ones. The single most important screen for the demo.
- [ ] **Verify button**: green / red, plus a *Tamper with the proof* toggle that flips a byte
      and shows verification failing.
- [ ] Error surface: a minor's card fails at witness generation (`assert` in circuit) — show that
      as "the card does not satisfy the policy", not as a 500.

## Phase 4 — Docker

- [ ] `Dockerfile`, multi-stage:
  - stage `builder`: rust image, `cargo build --release` for the API.
  - stage `circuit`: install `noirup`/`bbup`, `nargo compile` → `circuits.json`.
  - stage `runtime`: slim Debian + `bb` binary + `nargo` + the release binary + compiled circuit +
    static files. Non-root user.
- [ ] Pin versions explicitly as build args: `NOIR_VERSION`, `BB_VERSION`. Unpinned toolchains are
      the main way this demo will rot.
- [ ] `docker-compose.yml`: one service, port `8080:8080`, `./keys` mounted read-only,
      healthcheck on `/api/healthz`.
- [ ] `.dockerignore` (`target/`, `circuits/target/`, `.git`).
- [ ] A dev override that mounts the static dir so frontend edits need no rebuild.
- [ ] README: replace the five manual steps with `docker compose up` → open
      `http://localhost:8080`, and keep the manual steps in a *Running it by hand* section.

*Done when:* a clean machine with only Docker can run the whole demo.

## Phase 5 — Nice to have, after the demo works

- [ ] **In-browser proving** with `noir_js` + `@aztec/bb.js` (WASM): no server-side proving, and it
      makes the privacy story literally true — the private fields never leave the browser. The API
      shrinks to signing the mock card.
- [ ] **Selective disclosure toggles**: prove age only, nationality only, or both — a separate
      circuit entry point or a public `policy_mask`.
- [ ] **Trusted-issuer list**: replace the single hardcoded key with a small set of authority keys,
      and prove membership instead (closes the first README limitation).
- [ ] **Proof-level test suite**: a Rust integration test that proves + verifies each preset and
      asserts the minor / non-EU cards fail. Currently only `nargo test` exists.
- [ ] **Solidity verifier**: `bb write_solidity_verifier`, then verify a proof on an Anvil node —
      the on-chain half of the ZKPassport story.
- [ ] **CI**: GitHub Actions running `cargo test`, `nargo test`, and a `docker build`.

---

## Order of work

Phases 1 → 2 → 3 → 4 are sequential; each one is independently useful and leaves the repo working.
Phase 1 is the unblocker and the smallest. Phase 5 items are independent of each other.
