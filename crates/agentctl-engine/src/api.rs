//! HTTP API for the sidecar. JSON in/out; addresses + byte fields are hex
//! strings, uint256 fields are decimal strings.

use std::sync::LazyLock;

use alloy_primitives::{keccak256, U256};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::behavioral::IsolationForest;
use crate::sig_inspect::{self, Eip3009Auth, Eip712Domain, Permit2Auth};

/// Build the router. `token`, if set, gates every route except `/health` (which
/// stays open so orchestrator liveness probes — which typically can't send
/// custom headers — keep working) behind `Authorization: Bearer <token>`.
pub fn app(token: Option<String>) -> Router {
    let protected = Router::new()
        .route("/score", post(score))
        .route("/inspect/eip3009", post(inspect_eip3009))
        .route("/inspect/permit2", post(inspect_permit2))
        .route_layer(middleware::from_fn_with_state(token, require_bearer_token));

    Router::new()
        .route("/health", get(health))
        .merge(protected)
        // Cap request bodies (defense against a /score vector flood).
        .layer(DefaultBodyLimit::max(1024 * 1024))
}

async fn require_bearer_token(
    State(token): State<Option<String>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(expected) = token else {
        return Ok(next.run(req).await);
    };
    let got = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Comparing hashes: how long it takes says nothing about how much of a guess was right.
    if keccak256(got) == keccak256(format!("Bearer {expected}")) {
        Ok(next.run(req).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn health() -> &'static str {
    "ok"
}

// ─── behavioral scoring ──────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ScoreRequest {
    vectors: Vec<Vec<f64>>,
    point: Vec<f64>,
    #[serde(default = "default_trees")]
    trees: usize,
    #[serde(default = "default_sample")]
    sample_size: usize,
    #[serde(default = "default_seed")]
    seed: u32,
    /// Forest score above which `anomaly` is true (default 0.7 — matches the TS
    /// scorer's default `forestWarnThreshold`; override per caller if tuned).
    #[serde(default = "default_anomaly_threshold")]
    anomaly_threshold: f64,
}
fn default_trees() -> usize {
    100
}
fn default_sample() -> usize {
    256
}
fn default_seed() -> u32 {
    1337
}
fn default_anomaly_threshold() -> f64 {
    0.7
}

#[derive(Serialize)]
struct ScoreResponse {
    score: f64,
    anomaly: bool,
}

/// One request may not ask for unbounded work.
const MAX_TREES: usize = 1_000;
const MAX_SAMPLE: usize = 4_096;

/// Forests are built one per core; more at once would only slow each other down.
static CORES: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(std::thread::available_parallelism().map_or(1, |n| n.get())));

async fn score(Json(req): Json<ScoreRequest>) -> ApiResult<Json<ScoreResponse>> {
    if req.trees > MAX_TREES || req.sample_size > MAX_SAMPLE {
        return Err(bad(format!(
            "trees may be at most {MAX_TREES} and sample_size {MAX_SAMPLE}"
        )));
    }
    let failed = |_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "scoring failed".to_string(),
        )
    };
    let _core = CORES.acquire().await.map_err(|_| failed(()))?;
    // Off the async threads, so that /health keeps answering meanwhile.
    let score = tokio::task::spawn_blocking(move || {
        IsolationForest::fit(&req.vectors, req.trees, req.sample_size, req.seed)
            .anomaly_score(&req.point)
    })
    .await
    .map_err(|_| failed(()))?;
    Ok(Json(ScoreResponse {
        score,
        anomaly: score > req.anomaly_threshold,
    }))
}

// ─── signature inspection ────────────────────────────────────────────────────

type ApiResult<T> = Result<T, (StatusCode, String)>;
fn bad(msg: impl Into<String>) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, msg.into())
}

fn parse_fixed<const N: usize>(s: &str) -> ApiResult<[u8; N]> {
    let v = hex::decode(s.trim_start_matches("0x")).map_err(|e| bad(e.to_string()))?;
    if v.len() != N {
        return Err(bad(format!("expected {N} bytes, got {}", v.len())));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}
fn parse_u256(s: &str) -> ApiResult<U256> {
    s.parse::<U256>()
        .map_err(|_| bad(format!("invalid uint256: {s}")))
}
fn hex_addr(a: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(a))
}

#[derive(Deserialize)]
struct DomainDto {
    name: String,
    #[serde(default)]
    version: Option<String>,
    chain_id: u64,
    verifying_contract: String,
}

#[derive(Deserialize)]
struct Eip3009Dto {
    from: String,
    to: String,
    value: String,
    valid_after: String,
    valid_before: String,
    nonce: String,
}

#[derive(Deserialize)]
struct InspectEip3009Request {
    domain: DomainDto,
    auth: Eip3009Dto,
    signature: String,
    /// Unix seconds to judge validity at. Without it the validity fields are null.
    now: Option<u64>,
}

#[derive(Serialize)]
struct InspectEip3009Response {
    signer: String,
    signer_matches_from: bool,
    recipient: String,
    amount: String,
    expired: Option<bool>,
    not_yet_valid: Option<bool>,
}

async fn inspect_eip3009(
    Json(req): Json<InspectEip3009Request>,
) -> ApiResult<Json<InspectEip3009Response>> {
    let domain = Eip712Domain {
        name: req.domain.name,
        version: req.domain.version,
        chain_id: req.domain.chain_id,
        verifying_contract: parse_fixed::<20>(&req.domain.verifying_contract)?,
    };
    let auth = Eip3009Auth {
        from: parse_fixed::<20>(&req.auth.from)?,
        to: parse_fixed::<20>(&req.auth.to)?,
        value: parse_u256(&req.auth.value)?,
        valid_after: parse_u256(&req.auth.valid_after)?,
        valid_before: parse_u256(&req.auth.valid_before)?,
        nonce: parse_fixed::<32>(&req.auth.nonce)?,
    };
    let sig = parse_fixed::<65>(&req.signature)?;
    let signer = sig_inspect::recover_eip3009(&domain, &auth, &sig)
        .ok_or_else(|| bad("signature recovery failed"))?;
    let now = req.now.map(U256::from);

    Ok(Json(InspectEip3009Response {
        signer: hex_addr(&signer),
        signer_matches_from: signer == auth.from,
        recipient: hex_addr(&auth.to),
        amount: auth.value.to_string(),
        // The token requires validAfter < now < validBefore.
        expired: now.map(|now| auth.valid_before <= now),
        not_yet_valid: now.map(|now| auth.valid_after >= now),
    }))
}

#[derive(Deserialize)]
struct Permit2Dto {
    token: String,
    amount: String,
    spender: String,
    nonce: String,
    deadline: String,
    witness_to: String,
    witness_valid_after: String,
}

#[derive(Deserialize)]
struct InspectPermit2Request {
    domain: DomainDto,
    auth: Permit2Dto,
    signature: String,
    /// Unix seconds to judge validity at. Without it the validity fields are null.
    now: Option<u64>,
}

#[derive(Serialize)]
struct InspectPermit2Response {
    signer: String,
    token: String,
    amount: String,
    recipient: String,
    spender: String,
    expired: Option<bool>,
    not_yet_valid: Option<bool>,
}

async fn inspect_permit2(
    Json(req): Json<InspectPermit2Request>,
) -> ApiResult<Json<InspectPermit2Response>> {
    let domain = Eip712Domain {
        name: req.domain.name,
        version: req.domain.version,
        chain_id: req.domain.chain_id,
        verifying_contract: parse_fixed::<20>(&req.domain.verifying_contract)?,
    };
    let auth = Permit2Auth {
        token: parse_fixed::<20>(&req.auth.token)?,
        amount: parse_u256(&req.auth.amount)?,
        spender: parse_fixed::<20>(&req.auth.spender)?,
        nonce: parse_u256(&req.auth.nonce)?,
        deadline: parse_u256(&req.auth.deadline)?,
        witness_to: parse_fixed::<20>(&req.auth.witness_to)?,
        witness_valid_after: parse_u256(&req.auth.witness_valid_after)?,
    };
    let sig = parse_fixed::<65>(&req.signature)?;
    let signer = sig_inspect::recover_permit2(&domain, &auth, &sig)
        .ok_or_else(|| bad("signature recovery failed"))?;
    let now = req.now.map(U256::from);

    Ok(Json(InspectPermit2Response {
        signer: hex_addr(&signer),
        token: hex_addr(&auth.token),
        amount: auth.amount.to_string(),
        recipient: hex_addr(&auth.witness_to),
        spender: hex_addr(&auth.spender),
        // Permit2 and the x402 proxy accept both ends: validAfter <= now <= deadline.
        expired: now.map(|now| auth.deadline < now),
        not_yet_valid: now.map(|now| auth.witness_valid_after > now),
    }))
}
