use axum::{
    extract::{FromRequest, Json, Multipart, Query, Request, State},
    http::{header::CONTENT_TYPE, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Router,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::Mutex;

use crate::{bootload, call_log, chip_resolve, confirmations, hardware, host_study, lease, logs, manual, publish, run_log, serial, study, test_publish, test_runs};

/// Shared state for every handler. `hw_lock` serializes access to the
/// physical probe/serial connections so a CLI call and a Claude Code call
/// can't collide on the same USB device at the same time.
///
/// `study_lock`/`study_jobs` are `/study*`'s own state (`study.rs`).
/// `study_lock` guards the dev-bench link (decision 15) and is a different
/// guard from `hw_lock`, so an in-flight study and a `/flash`/`/reset` call
/// never contend on the same one. The dev-bench routes (`POST /study`,
/// `GET /dev-bench/hello`) take both, in one fixed order: `study_lock`, then
/// `hw_lock`; `hw_lock` never waits on `study_lock` (`decisions/platform.md`).
#[derive(Clone)]
pub struct AppState {
    /// The agent's token, and the person's (decision 109); either
    /// authenticates, and `auth_middleware` records which one matched.
    pub tokens: crate::token_store::Tokens,
    /// With `--service`, the identity routes answer `403` to the agent's token (decision 132).
    pub person_only: bool,
    pub hw_lock: Arc<Mutex<()>>,
    /// The route currently holding `hw_lock`, or `None` when it's free.
    /// Kept in a plain `std::sync::Mutex` rather than folded into `hw_lock`
    /// itself (e.g. `Arc<Mutex<Option<String>>>`) because a contending
    /// caller must be able to read *who* holds the lock while that same
    /// lock is held — reading it out of the guarded value would need the
    /// guard. `acquire_hw_lock` below is the only way this is set or
    /// cleared (decision 14, `tasks/core/013`).
    pub hw_holder: Arc<StdMutex<Option<String>>>,
    pub study_lock: study::StudyLock,
    /// The Test run holding the bench from its go to its end (`test_runs.rs`, decision 135).
    pub run_lock: lease::RunLock,
    /// The Test run whose setup prompt waits between two benches (decision 139): while it is set to
    /// the run in flight, `lease_middleware` admits [`SETUP_ADMITTED`] too. Opened and closed by the
    /// executor only.
    pub setup_window: Arc<StdMutex<Option<String>>>,
    pub study_jobs: study::JobRegistry,
    /// Live push for `GET /study/{study_id}/events` (SSE) — every
    /// `StudyEvent` `study.rs` produces goes through this one process-wide
    /// channel, same "only one study in flight" assumption `study_lock`
    /// already makes. Capacity is a small backlog, not a full history — a
    /// subscriber that falls behind gets an explicit `lagged` notice
    /// (`study::study_events_handler`) rather than silently missing events.
    pub study_events: tokio::sync::broadcast::Sender<study::StudyEvent>,
    /// The DUT's `outpost-manifest.json`, as the flash that put that image on
    /// the board delivered it (`embarch-outpost` decision 9,
    /// decision 30(c)). Empty until a `POST /flash` carries one.
    pub outpost_manifest: crate::outpost_manifest::ManifestSlot,
    /// Serial ports a study's direct-route taps hold open, so
    /// `POST /bootload` can refuse one by name (decision 77).
    pub tap_ports: study::TapPorts,
    /// The cancel flag of the host study in flight (`host_study.rs`, decision 95).
    pub host_cancel: crate::host_study::HostCancel,
    /// The cancel flag of the device study in flight (`study.rs`, decision 128): the same shape as
    /// `host_cancel`, held apart so a host study's cancel path is not touched.
    pub device_cancel: crate::host_study::HostCancel,
    /// The host study's pending `Prompt` and its answer (`host_study.rs`, decision 105).
    pub host_prompt: crate::host_study::HostPrompt,
    /// Background captures by signal name (`capture.rs`, decision 92).
    pub captures: crate::capture::CaptureRegistry,
    /// The bench lease (`lease.rs`, decision 93).
    pub lease: lease::LeaseSlot,
    /// The last image Core flashed per chip, for `GET /status` (decision 93).
    pub images: lease::ImageLog,
    /// Core's signing key and the ledger of who declared what (`signing.rs`, decision 110).
    pub sealer: crate::signing::Sealer,
    /// The hash-chained run log (`run_log.rs`, decision 111).
    pub run_log: crate::run_log::RunLog,
    /// Core's definitions, premade suites and confirmation nonces (`definitions.rs`, decision 133).
    pub definitions: crate::definitions::Definitions,
    /// The hash-chained log of every gated call (`call_log.rs`, decision 122).
    pub call_log: crate::call_log::CallLog,
    /// Each started Test run's progress, for `GET /test-runs/{run_id}` (`test_executor.rs`, decision 136).
    pub test_progress: crate::test_executor::ProgressBook,
    /// Whether a go starts the executor. Off in the unit tests whose go has no bench behind it.
    pub run_executor: bool,
}

impl AppState {
    /// Tests: `token` is the agent's, and the person's is `person-<token>`.
    #[cfg(test)]
    pub fn new(token: String) -> Self {
        let person = format!("person-{token}");
        let mut s = Self::with_tokens(crate::token_store::Tokens { agent: token, person }, crate::signing::Sealer::ephemeral(), crate::run_log::RunLog::temp());
        s.run_executor = false;
        s
    }

    /// Constructs the `/study*`-only fields fresh — kept here so
    /// `main.rs`'s `serve` doesn't need to know any of their internals.
    pub fn with_tokens(tokens: crate::token_store::Tokens, sealer: crate::signing::Sealer, run_log: crate::run_log::RunLog) -> Self {
        let (study_events, _rx) = tokio::sync::broadcast::channel(256);
        let study_lock: study::StudyLock = Arc::new(StdMutex::new(None));
        let run_lock: lease::RunLock = Arc::new(StdMutex::new(None));
        let images = lease::ImageLog::at(run_log.data_dir());
        Self {
            tokens,
            person_only: crate::token_store::mode() == "service",
            sealer,
            call_log: crate::call_log::CallLog::at(run_log.data_dir().to_path_buf()),
            definitions: crate::definitions::Definitions::from_env(run_log.data_dir()),
            run_log,
            outpost_manifest: crate::outpost_manifest::ManifestSlot::new(),
            tap_ports: study::TapPorts::default(),
            host_cancel: Arc::new(StdMutex::new(None)),
            device_cancel: Arc::new(StdMutex::new(None)),
            host_prompt: Arc::new(StdMutex::new(None)),
            captures: crate::capture::CaptureRegistry::default(),
            lease: lease::LeaseSlot::watching(study_lock.clone(), run_lock.clone()),
            images,
            hw_lock: Arc::new(Mutex::new(())),
            hw_holder: Arc::new(StdMutex::new(None)),
            study_lock,
            run_lock,
            setup_window: Arc::new(StdMutex::new(None)),
            study_jobs: Arc::new(StdMutex::new(HashMap::new())),
            study_events,
            test_progress: Arc::new(StdMutex::new(Default::default())),
            run_executor: true,
        }
    }
}

/// How long a caller waits for a contended `hw_lock` before being refused
/// with `503` naming the holder, rather than queueing silently and
/// indefinitely (decision 14, `tasks/core/013`). Short enough that the
/// common case — a flash or reset in the low hundreds of ms — only ever
/// costs a contending caller a brief wait, not this whole timeout.
const HW_LOCK_WAIT_MS: u64 = 500;

/// A held `hw_lock`, tagged with the route that took it. Clears
/// [`AppState::hw_holder`] on drop so the next contender (or the next
/// `acquire_hw_lock` call) sees the lock as free again — this is the only
/// place that happens, so a holder string can never outlive the guard that
/// set it.
#[derive(Debug)]
pub(crate) struct HwGuard {
    _permit: tokio::sync::OwnedMutexGuard<()>,
    holder: Arc<StdMutex<Option<String>>>,
}

impl Drop for HwGuard {
    fn drop(&mut self) {
        *self.holder.lock().unwrap() = None;
    }
}

/// Takes `hw_lock` for `route`, waiting up to [`HW_LOCK_WAIT_MS`] for a
/// concurrent holder to release it. Past that, refuses with `503` naming
/// the holder instead of the old behaviour — an unbounded silent wait on
/// the mutex, indistinguishable from Core being unresponsive, which is
/// exactly what decision 14 says a `503` exists to avoid (`tasks/core/013`).
///
/// Logs on both paths, at different levels, so a wait and a refusal are
/// distinguishable in `core.log` after the fact rather than both looking
/// like "the handler took a while."
pub(crate) async fn acquire_hw_lock(state: &AppState, route: &'static str) -> Result<HwGuard, (StatusCode, String)> {
    let lock = state.hw_lock.clone();
    match tokio::time::timeout(std::time::Duration::from_millis(HW_LOCK_WAIT_MS), lock.lock_owned()).await {
        Ok(permit) => {
            *state.hw_holder.lock().unwrap() = Some(route.to_string());
            tracing::info!("{route} took hw_lock");
            Ok(HwGuard {
                _permit: permit,
                holder: state.hw_holder.clone(),
            })
        }
        Err(_) => {
            let holder = state
                .hw_holder
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            let msg = format!("hw_lock held by {holder}; {route} refused after waiting {HW_LOCK_WAIT_MS}ms");
            tracing::warn!("{msg}");
            Err((StatusCode::SERVICE_UNAVAILABLE, msg))
        }
    }
}

/// Every route requires the bearer token except `POST /auth/challenge`
/// (`signing.rs`, decision 110), which signs a fixed frame so a client can
/// check which Core answers before it sends a token. (There used to be
/// exactly one other, `GET /enroll`'s static HTML/JS page; retired
/// 2026-08-24 in favor of `embarch-ui`'s Enroll tab, `embarch-ui` decision 1
/// — `POST /probes/enroll` itself is unaffected and still lives below).
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/status", get(status_handler))
        .route("/lease", post(take_lease_handler).get(get_lease_handler).put(renew_lease_handler).delete(release_lease_handler))
        .route("/flash", post(flash_handler))
        .route("/reset", post(reset_handler))
        .route("/bootload", post(bootload_handler))
        .route("/bootload/ports", put(declare_bootload_ports_handler).get(get_bootload_ports_handler).delete(clear_bootload_ports_handler))
        .route("/serial-log", get(serial_log_handler))
        .route("/dev-bench/port", get(dev_bench_port_handler))
        .route("/dev-bench/hello", get(study::hello_handler))
        .route("/resolve-chip", post(resolve_chip_handler))
        .route("/probes/enroll", post(enroll_probe_handler))
        .route("/probes/enrolled", get(list_enrolled_probes_handler))
        .route("/probes/enrolled/{role}", delete(unenroll_probe_handler))
        .route("/probes/enrolled/{role}/board", put(set_role_board_handler))
        .route("/probes/by-serial/{serial}", delete(unenroll_by_probe_handler))
        .route("/dev-bench/link", post(set_dev_bench_link_handler))
        .route("/signals", post(declare_signal_handler).get(list_signals_handler))
        .route("/signals/{name}", delete(remove_signal_handler))
        .route("/signals/{name}/exchange", post(signal_exchange_handler))
        .route("/signals/{name}/capture", post(start_capture_handler).get(read_capture_handler).delete(stop_capture_handler))
        .route("/instruments", put(declare_instrument_handler).get(list_instruments_handler))
        .route("/instruments/{name}", delete(remove_instrument_handler))
        .route("/instruments/{name}/exchange", post(instrument_exchange_handler))
        .route("/live/mem-read", post(live_mem_read_handler))
        .route("/live/core-state", post(live_core_state_handler))
        .route("/serial-ports", get(serial_ports_handler))
        .route("/validate", post(validate_handler))
        .route("/alerts", get(alerts_handler))
        .route("/logs/recent", get(logs_recent_handler))
        .route("/studies", get(study::studies_handler))
        .route("/study", post(study::post_study_handler))
        .route("/host-studies", post(host_study::post_host_study_handler))
        .route("/study/{study_id}/cancel", post(host_study::cancel_study_handler))
        .route("/study/{study_id}/prompt", post(host_study::answer_prompt_handler))
        .route("/study/{study_id}/line-counts", get(host_study::line_counts_handler).post(host_study::line_counts_rerender_handler))
        .route("/call-log", get(call_log::call_log_handler))
        .route("/call-log/quota", put(call_log::put_quota_handler))
        .route("/definitions", post(confirmations::post_definition_handler).get(confirmations::list_definitions_handler))
        .route("/definitions/{hash}", get(confirmations::get_definition_handler))
        .route("/suites", get(confirmations::suites_handler))
        .route("/confirmations/pending", get(confirmations::pending_handler))
        .route("/confirmations/{hash}/card", get(confirmations::card_handler))
        .route("/confirmations", post(confirmations::confirm_handler))
        .route("/statement", get(confirmations::get_statement_handler).put(confirmations::put_statement_handler))
        .route("/statement/card", get(confirmations::statement_card_handler))
        .route("/test-runs", post(test_runs::prepare_handler))
        .route("/test-runs/{run_id}", get(test_runs::status_handler))
        .route("/test-runs/{run_id}/card", get(test_runs::card_handler))
        .route("/test-runs/{run_id}/go", post(test_runs::go_handler))
        .route("/test-runs/{run_id}/cancel", post(test_runs::cancel_handler))
        .route("/test-runs/{run_id}/resume", post(test_runs::resume_handler))
        .route("/test-runs/{run_id}/report-data", post(test_publish::test_report_data_handler))
        .route("/test-runs/{run_id}/publish", post(test_publish::test_publish_handler))
        .route("/test-runs/{run_id}/publish/{revision}/files/{*name}", get(test_publish::test_file_handler))
        .route("/test-runs/{run_id}/restore/{*name}", put(test_publish::test_restore_handler))
        .route("/manual-verdicts", post(manual::manual_verdict_handler))
        .route("/units/{unit_key}", put(manual::put_unit_handler))
        .route("/units/{unit_key}", get(manual::get_unit_handler))
        .route("/person", put(manual::put_person_handler))
        .route("/person", get(manual::get_person_handler))
        .route("/run-log", get(run_log::run_log_handler))
        .route("/study/{study_id}/log", get(run_log::study_log_handler))
        .route("/study/{study_id}/published", post(run_log::publish_handler))
        .route("/study/{study_id}/discard", post(run_log::discard_handler))
        .route("/study/{study_id}/adopt", post(publish::adopt_handler))
        .route("/study/{study_id}/report-data", post(publish::report_data_handler))
        .route("/study/{study_id}/publish", post(publish::publish_handler))
        .route("/study/{study_id}/restore/{*name}", put(publish::restore_handler))
        .route("/study/{study_id}/publish/{revision}/files/{*name}", get(publish::file_handler))
        .route("/study/{study_id}/measurements", get(publish::measurements_handler))
        .route("/study/{study_id}", get(study::get_study_handler))
        .route("/study/{study_id}/events", get(study::study_events_handler))
        .route("/study/{study_id}/steps", get(study::study_steps_handler))
        .route("/study/{study_id}/streams", get(study::stream_index_handler))
        .route("/study/{study_id}/stream/{name}", get(study::stream_data_handler))
        .route("/study/{study_id}/stream/{name}/arrivals", get(study::stream_arrivals_handler))
        .route("/study/{study_id}/stream/{name}/load", get(study::stream_load_handler))
        .layer(middleware::from_fn_with_state(state.clone(), lease_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), person_middleware))
        // Outside the lease layer, so a refusal is logged too (decision 122).
        .layer(middleware::from_fn_with_state(state.clone(), call_log::call_log_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state.clone())
        // The one route with no token: a client has Core sign a challenge before it
        // sends one (decision 110). It sits outside the sweep above on purpose.
        .merge(crate::signing::challenge_router().with_state(state))
}

/// Simple bearer-token check, against two tokens: the match is recorded as
/// a `token_store::Scope` request extension for every handler to take
/// (decision 109). Only `person_middleware` refuses by scope (decision 132). This is deliberately not OAuth or anything
/// fancy — Core may end up reachable over a real network (WSL-to-Windows,
/// or a LAN if Core moves to a Pi), so "open to whoever can see the port"
/// isn't good enough even at single-engineer scale.
async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let scope = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .and_then(|bearer| state.tokens.scope_of(bearer));

    match scope {
        Some(scope) => {
            tracing::debug!(scope = scope.as_str(), path = req.uri().path(), "authenticated");
            req.extensions_mut().insert(scope);
            Ok(next.run(req).await)
        }
        None => Err(StatusCode::UNAUTHORIZED),
    }
}

/// On a `--service` Core, refuses an identity route (`token_store::PERSON_ROUTES`) to the
/// agent's token with `403` naming the person's surfaces (decision 132). Runs inside
/// `auth_middleware` and outside the lease layer, so the refusal precedes any `409`.
async fn person_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let scope = req.extensions().get::<crate::token_store::Scope>().copied();
    let matched = req.extensions().get::<axum::extract::MatchedPath>().map(|p| p.as_str());
    if let (Some(crate::token_store::Scope::Agent), Some(path)) = (scope, matched) {
        if state.person_only && crate::token_store::is_person_route(req.method().as_str(), path) {
            return (StatusCode::FORBIDDEN, crate::token_store::PERSON_REFUSAL).into_response();
        }
        // On every Core, not only an attested one (decision 133).
        if crate::token_store::is_confirmation_route(req.method().as_str(), path) {
            return (StatusCode::FORBIDDEN, crate::token_store::CONFIRMATION_REFUSAL).into_response();
        }
        // So is the statement of where the agent runs (decision 165).
        if crate::token_store::is_statement_route(req.method().as_str(), path) {
            return (StatusCode::FORBIDDEN, crate::token_store::STATEMENT_REFUSAL).into_response();
        }
        // So are a unit's serial and the person's name (decision 147).
        if crate::token_store::is_declaration_route(req.method().as_str(), path) {
            return (StatusCode::FORBIDDEN, crate::token_store::DECLARATION_REFUSAL).into_response();
        }
        // So is the call log's quota (decision 161).
        if crate::token_store::is_quota_route(req.method().as_str(), path) {
            return (StatusCode::FORBIDDEN, crate::token_store::QUOTA_REFUSAL).into_response();
        }
        // The go is the person's on every Core too (decision 135).
        if crate::token_store::is_go_route(req.method().as_str(), path) {
            return (StatusCode::FORBIDDEN, crate::token_store::GO_REFUSAL).into_response();
        }
    }
    next.run(req).await
}

/// Refuses a hardware route's request without the live lease's token, `409`
/// naming the holder (decision 93). Runs inside `auth_middleware`, so an
/// unauthenticated caller still learns nothing; and it matches on the
/// registered path pattern (`lease::LEASE_GATED`), so `/signals/{name}/exchange`
/// is one entry however many signals exist. With no lease live it admits
/// everything, which is today's behaviour exactly.
async fn lease_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let gated = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .is_some_and(|p| lease::is_gated(req.method().as_str(), p.as_str()));
    if gated {
        // A Test run holds the bench from its go to its end, the gaps between its studies too, and
        // refuses the session's own token. The executor's calls (a setup call between benches,
        // EMB-366) are admitted here, by `RUN_ADMITTED`, and nowhere else (decision 135). An
        // admitted route is let through whole: the run holds the lease, so no token is asked.
        let matched = req.extensions().get::<axum::extract::MatchedPath>().map(|p| p.as_str());
        let running = state.run_lock.lock().unwrap().clone();
        if let Some(id) = running {
            if matched.is_some_and(|m| RUN_ADMITTED.contains(&m)) {
                return next.run(req).await;
            }
            // Between two benches, while the setup prompt waits (decision 139): the setup calls,
            // with either token, each entered in the run log under the scope it came with.
            let open = state.setup_window.lock().unwrap().as_deref() == Some(id.as_str());
            if open && matched.is_some_and(|m| SETUP_ADMITTED.contains(&(req.method().as_str(), m))) {
                let scope = req.extensions().get::<crate::token_store::Scope>().copied().unwrap_or(crate::token_store::Scope::Agent);
                if let Err(e) = state.run_log.test_run_setup_call(&id, req.method().as_str(), matched.unwrap_or(""), scope) {
                    tracing::error!(run_id = id, "could not enter the setup call in the run log: {e:#}");
                }
                return next.run(req).await;
            }
            return (StatusCode::CONFLICT, lease::run_refusal(&id)).into_response();
        }
        if let Err(view) = state.lease.admit(lease_token(req.headers())) {
            return (StatusCode::CONFLICT, view.refusal()).into_response();
        }
        // While a study runs, every gated call but its cancel is refused, the lease's own
        // token included (decision 95).
        let matched = req.extensions().get::<axum::extract::MatchedPath>().map(|p| p.as_str());
        if matched != Some(STUDY_CANCEL_ROUTE) {
            if let Some(id) = state.study_lock.lock().unwrap().as_deref().filter(|h| *h != study::HELLO_HOLDER) {
                return (StatusCode::CONFLICT, format!("study {id} is running: every lease-gated call is refused until it ends; only POST /study/{id}/cancel is admitted")).into_response();
            }
        }
    }
    next.run(req).await
}

/// The lease-gated routes a running Test run still admits (decisions 135, 136): the cancel of a
/// study, which stops the run's study and so the run. The setup calls between benches (Make
/// live's declarations, an enrolment) are [`SETUP_ADMITTED`], and only while the setup prompt waits.
const RUN_ADMITTED: &[&str] = &[STUDY_CANCEL_ROUTE];

/// The lease-gated calls a Test run admits only while its setup prompt waits between two benches
/// (decision 139): enrolment, roles, signals, instruments, bootload ports and the dev-bench link.
const SETUP_ADMITTED: &[(&str, &str)] = &[
    ("POST", "/probes/enroll"),
    ("DELETE", "/probes/enrolled/{role}"),
    ("PUT", "/probes/enrolled/{role}/board"),
    ("DELETE", "/probes/by-serial/{serial}"),
    ("PUT", "/bootload/ports"),
    ("DELETE", "/bootload/ports"),
    ("POST", "/dev-bench/link"),
    ("POST", "/signals"),
    ("DELETE", "/signals/{name}"),
    ("PUT", "/instruments"),
    ("DELETE", "/instruments/{name}"),
];

/// The one lease-gated route a running study still admits (decision 95).
const STUDY_CANCEL_ROUTE: &str = "/study/{study_id}/cancel";

fn lease_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers.get(lease::LEASE_HEADER).and_then(|h| h.to_str().ok())
}

fn lease_err(e: lease::LeaseError) -> (StatusCode, String) {
    match e {
        lease::LeaseError::Held(view) => (StatusCode::CONFLICT, view.refusal()),
        lease::LeaseError::NoLease => (
            StatusCode::NOT_FOUND,
            "no lease is live (never taken, released, expired, or Core restarted)".to_string(),
        ),
        lease::LeaseError::IdleReleased(holder) => (
            StatusCode::NOT_FOUND,
            format!("no lease is live: the lease held by '{holder}' was {}", lease::IDLE_RELEASE_REASON),
        ),
        lease::LeaseError::Invalid(msg) => (StatusCode::BAD_REQUEST, msg),
    }
}

// ---- /lease ---------------------------------------------------------------

#[derive(Deserialize)]
struct TakeLeaseRequest {
    holder: String,
    #[serde(default)]
    purpose: String,
    ttl_s: u64,
}

#[derive(Deserialize)]
struct RenewLeaseRequest {
    #[serde(default)]
    ttl_s: Option<u64>,
}

/// Takes the whole bench; `409` naming the holder if a lease is live. The
/// token in the answer is shown once (decision 93).
// route: POST /lease
async fn take_lease_handler(
    State(state): State<AppState>,
    Json(req): Json<TakeLeaseRequest>,
) -> Result<(StatusCode, Json<lease::Granted>), (StatusCode, String)> {
    let granted = state.lease.take(&req.holder, &req.purpose, req.ttl_s).map_err(lease_err)?;
    // Core now holds the bench's serial ports until the lease ends (decision 130).
    crate::port_hold::acquire(crate::port_hold::Owner::Lease);
    state.lease.spawn_expiry_watch();
    Ok((StatusCode::CREATED, Json(granted)))
}

/// The live lease without its token, or `404`.
// route: GET /lease
async fn get_lease_handler(State(state): State<AppState>) -> Result<Json<lease::LeaseView>, (StatusCode, String)> {
    state.lease.view().map(Json).ok_or_else(|| lease_err(state.lease.absent()))
}

/// Extends the live lease to `ttl_s` from now (its own TTL when omitted);
/// needs the token.
// route: PUT /lease
async fn renew_lease_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    req: Option<Json<RenewLeaseRequest>>,
) -> Result<Json<lease::LeaseView>, (StatusCode, String)> {
    let ttl_s = req.and_then(|Json(r)| r.ttl_s);
    state.lease.renew(lease_token(&headers), ttl_s).map(Json).map_err(lease_err)
}

/// Releases the live lease; needs the token. `204`.
// route: DELETE /lease
async fn release_lease_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    state.lease.release(lease_token(&headers)).map_err(lease_err)?;
    // The lease ended: write the call log's pending fold (decision 122).
    state.call_log.flush();
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn internal_err<E: std::fmt::Debug>(e: E) -> (StatusCode, String) {
    let msg = format!("{e:?}");
    tracing::error!("{msg}");
    (StatusCode::INTERNAL_SERVER_ERROR, msg)
}

/// The same `not_attached`-versus-`mismatch` split `POST /validate` renders
/// as JSON (`ValidateMismatchResponse`, decision 59), for the three call
/// sites that only ever surface plain text: `flash`/`reset` (below) and
/// `study.rs`'s dev-bench handshake gate, which all run the exact same
/// `embarch_topology::hardware::validate_serial`/`validate_role` check
/// mid-attach and, before this, rendered both conditions under the same
/// `topology-mismatch: ...` lead via `{e:?}`'s debug chain. Returns the text
/// unchanged (via `internal_err`'s own `{e:?}` formatting) for any other
/// error — only a genuine `TopologyMismatch` gets a distinguishing lead.
///
/// **The `live_hardware_id.is_none()` lead no longer says "not attached"**
/// (`embarch-core` decision 59's second amendment, `core/077`): as of
/// `embarch-topology` decision 34, this arm also carries five failures where
/// the probe *was* found and opened partway — `.open()` itself, the
/// target-power check, `.attach()`, core-select, and the hardware-ID read —
/// each already `None` here for the same reason the truly-absent case is
/// (nothing was ever compared to disagree with). Asserting "not attached"
/// on those would contradict `reason`'s own text ("... is attached but
/// could not be opened ..."), so the lead is now neutral about attachment
/// and lets `reason` — which already names the specific failing step —
/// carry the distinction, same as it always has for a human reading the
/// full message. It is still never `"mismatch"`'s `topology mismatch`
/// wording: that lead is reserved for a live ID actually read and disagreed.
pub(crate) fn describe_topology_error(e: anyhow::Error) -> (StatusCode, String) {
    // The probe is enrolled for another chip family (decision 89): a caller-visible `409`
    // carrying topology's own text, never the identity-gate wording.
    if let Some(m) = e.downcast_ref::<embarch_topology::hardware::RequestedChipMismatch>() {
        return (StatusCode::CONFLICT, m.to_string());
    }
    match e.downcast_ref::<embarch_topology::hardware::TopologyMismatch>() {
        Some(m) if m.live_hardware_id.is_none() => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "probe unavailable for role '{}' (probe {}, chip '{}'): {}",
                m.role, m.probe_serial, m.chip, m.reason
            ),
        ),
        Some(m) => (
            StatusCode::CONFLICT,
            format!(
                "topology mismatch for role '{}' (probe {}, chip '{}'): {} — fix it at {}",
                m.role, m.probe_serial, m.chip, m.reason, m.fix_it_url
            ),
        ),
        None => internal_err(e),
    }
}

// ---- GET /status --------------------------------------------------------

#[derive(Serialize)]
struct StatusResponse {
    status: &'static str,
    probes: Vec<hardware::ProbeInfo>,
    /// The `embarch-study-designer` **host type** schema version this Core
    /// was built against (`embarch-study-designer` decision 12
    /// and its 2026-08-25 amendment). `embarch-api` compares it against its
    /// own compiled-in copy before submitting a `Study`, since `GET /status`
    /// is already that hop's connection-establishment check and there is no
    /// separate handshake call.
    ///
    /// The **host** constant specifically, not the dev-bench wire one: this
    /// hop carries `Study`/`StudyResult` *whole*, including the parts
    /// dev-bench never sees (`validations`, `requires`, `gatt`). Serving the
    /// wire number here would let a host-side-only reshape drift these two
    /// processes undetected — which is exactly the failure the split was
    /// made to prevent.
    study_designer_schema_version: u32,
    /// The same number under the suite's settled name (decision 162).
    /// `study_designer_schema_version` stays beside it until both readers
    /// have moved and a released Core has served this key.
    host_type_schema_version: u32,
    /// This Core binary's own crate version — `CARGO_PKG_VERSION`, the
    /// version field of `embarch-core --version`'s line (which also names the
    /// commit since decision 100; this field does not), resolved at compile
    /// time (decision 13, amended 2026-09-03).
    ///
    /// **Mechanical on purpose.** The version was reachable only by running
    /// the binary, so nothing talking to Core *over HTTP* could say which
    /// build answered — and a deploy that silently did not land looks
    /// exactly like one that did (`embarch-dev-workflow.md` §4a). Reading it
    /// off `env!` rather than a hand-maintained constant is the whole point:
    /// `Cargo.toml`'s version already tracks the release tags, so this field
    /// cannot drift from the build that serves it.
    ///
    /// A consumer should **warn, not refuse**, on a difference from whatever
    /// Core version it was built or tested against — decision 13's posture on
    /// skew, unchanged. There is deliberately no separate hand-bumped
    /// `contract_version` beside this; decision 13's amendment has why.
    core_version: &'static str,
    /// SHA-256 of this process's own executable bytes, lowercase hex —
    /// decision 67's content identity, closing the gap `core_version`
    /// leaves for a same-version rebuild whose deploy silently didn't land
    /// (`embarch-umbrella` doctor check 15). `None` if the executable's own
    /// path couldn't be read back (permissions, a deleted/replaced binary);
    /// `/status` still serves everything else in that case (decision 68).
    binary_sha256: Option<String>,
    /// The live bench lease, without its token, or `null` (decision 93).
    /// Additive: `embarch-api`'s client ignores fields it does not know.
    lease: Option<lease::LeaseView>,
    /// The last image Core flashed (or bootloaded) per chip since it started
    /// (decision 93). Empty means unknown, not "nothing flashed".
    last_images: Vec<lease::FlashedImage>,
    /// `service` (`run --service`) or `development` (decision 129).
    mode: &'static str,
    /// SHA-256 of Core's raw public key, hex: the fingerprint a client pins.
    keyid: String,
    /// The id of the study running now, or `null`.
    study_in_flight: Option<String>,
    /// The person's statement of where the agent runs, as `GET /statement` answers it (decision 165).
    statement: serde_json::Value,
}

/// Hashes `std::env::current_exe()`'s bytes once and caches the result —
/// the running process's own bytes cannot change under it mid-run, so
/// re-hashing per `/status` call would only cost a full-binary read for no
/// new information (decision 67, decision 68).
fn binary_sha256() -> Option<String> {
    static HASH: OnceLock<Option<String>> = OnceLock::new();
    HASH.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let path = std::env::current_exe().ok()?;
        let bytes = std::fs::read(path).ok()?;
        // `sha2` 0.11's `Digest::digest` returns a `hybrid-array` `Array`,
        // which (unlike 0.10's `GenericArray`) does not implement
        // `LowerHex` — hex-encode byte-by-byte instead of formatting the
        // digest directly.
        let digest = Sha256::digest(&bytes);
        Some(digest.iter().map(|b| format!("{b:02x}")).collect())
    })
    .clone()
}

// route: GET /status
async fn status_handler(State(state): State<AppState>) -> Result<Json<StatusResponse>, (StatusCode, String)> {
    let probes = tokio::task::spawn_blocking(hardware::list_probes)
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;
    let log = state.run_log.clone();
    let statement = tokio::task::spawn_blocking(move || log.statement_view())
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;

    Ok(Json(StatusResponse {
        status: "ok",
        probes,
        study_designer_schema_version: embarch_study_designer::HOST_TYPE_SCHEMA_VERSION,
        host_type_schema_version: embarch_study_designer::HOST_TYPE_SCHEMA_VERSION,
        core_version: env!("CARGO_PKG_VERSION"),
        binary_sha256: binary_sha256(),
        lease: state.lease.view(),
        last_images: state.images.all(),
        mode: crate::token_store::mode(),
        keyid: state.sealer.key().keyid().to_string(),
        study_in_flight: state
            .study_lock
            .lock()
            .unwrap()
            .clone()
            .filter(|h| h != study::HELLO_HOLDER),
        statement,
    }))
}

// ---- POST /flash ---------------------------------------------------------

#[derive(Deserialize)]
struct FlashRequest {
    chip: String,
    firmware_path: String,
    #[serde(default = "default_format")]
    format: String,
    /// Only meaningful for `format = "bin"` (`hardware::flash`'s own doc
    /// comment). Hex (`"0x2000"`) or plain decimal — parsed the same way in
    /// both the JSON and multipart bodies, `parse_base_address` below.
    #[serde(default)]
    base_address: Option<String>,
    /// Disambiguates which attached debug probe to use when more than one
    /// is (decision 9, `hardware::open_probe`) — matched
    /// against `ProbeInfo.serial_number`. Omitted behaves as before when
    /// exactly one probe is attached; more than one with this omitted is
    /// now a named `500` rather than a silent, possibly-wrong pick.
    #[serde(default)]
    probe_serial: Option<String>,
    /// An erase before writing, rather than erasing only the sectors the
    /// image covers — never a full chip erase (`hardware::flash`'s own doc
    /// comment has why that distinction matters). The equivalent of
    /// `west flash --erase`.
    /// Defaults to `false` — the previous behavior, so an existing caller
    /// that omits it is unaffected.
    #[serde(default)]
    erase: bool,
    /// The `outpost-manifest.json` this build produced, as a path *this
    /// process* can open — the JSON-body sibling of the multipart `manifest`
    /// part, exactly as `firmware_path` is `firmware`'s.
    ///
    /// On the same call as the artifact rather than on a `POST /manifests` of
    /// its own (decision 30(c), Settlement 1): the manifest and
    /// the image it describes then arrive in **one operation**, which is what
    /// makes "the study's own flash binds it" hold with no "which manifest is
    /// current" record to go stale.
    #[serde(default)]
    manifest_path: Option<String>,
}

fn default_format() -> String {
    "elf".to_string()
}

/// Parses a caller-supplied base address, hex (`0x`-prefixed) or decimal.
fn parse_base_address(s: &str) -> Result<u64, (StatusCode, String)> {
    let trimmed = s.trim();
    let parsed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .map(|hex| u64::from_str_radix(hex, 16))
        .unwrap_or_else(|| trimmed.parse::<u64>());
    parsed.map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid base_address '{s}' (expected hex like '0x2000' or a decimal integer)"),
        )
    })
}

#[derive(Serialize)]
struct FlashResponse {
    flashed: bool,
    chip: String,
    /// Ranges `erase: true` sector-erased, as `0xSTART..0xEND`; empty without `erase`
    /// or when a vendor tool did the flashing.
    erased: Vec<String>,
}

/// A path Core can open directly, or a temp file holding an uploaded
/// artifact's bytes — kept alive (not dropped, which deletes it) until the
/// blocking flash call below has actually read it.
#[derive(Debug)]
struct FlashArgs {
    chip: String,
    path: PathBuf,
    format: String,
    base_address: Option<u64>,
    probe_serial: Option<String>,
    erase: bool,
    /// The manifest's bytes, when this flash carried one. `None` means this
    /// flash carried none, which **clears** whatever that chip had — see
    /// `ManifestSlot::clear_for_chip`.
    manifest_json: Option<String>,
    _uploaded: Option<tempfile::NamedTempFile>,
}

/// `/flash` accepts a JSON body (`firmware_path` — a path *this process*
/// can open directly, the same-machine assumption) or a
/// `multipart/form-data` body carrying the artifact's bytes (decision 10;
/// `embarch-api` decision 15's 2026-08-18 finding is what
/// actually gave this a caller — a `WslHost` Core running as an installed
/// Windows service has no access to the WSL2-side `\\wsl.localhost` share
/// at all, so `embarch-api` now uploads bytes for that case instead of
/// sending a path). Branches on `Content-Type` rather than two separate
/// routes, matching the one-`/flash`-endpoint contract already documented
/// in §4's endpoint table.
// route: POST /flash
async fn flash_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<FlashResponse>, (StatusCode, String)> {
    let is_multipart = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.starts_with("multipart/form-data"))
        .unwrap_or(false);

    let args = if is_multipart {
        let multipart = Multipart::from_request(request, &state)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid multipart body: {e}")))?;
        flash_args_from_multipart(multipart).await?
    } else {
        let Json(req) = Json::<FlashRequest>::from_request(request, &state)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))?;
        let base_address = req.base_address.as_deref().map(parse_base_address).transpose()?;
        // A service Core opens nothing outside its staging folder (decision 160).
        let staging = (crate::token_store::mode() == "service")
            .then(|| crate::staging::dir().map_err(internal_err))
            .transpose()?;
        let manifest_json = match req.manifest_path.as_deref() {
            Some(path) => {
                let read = match &staging {
                    Some(root) => crate::staging::read(root, path)
                        .and_then(|b| String::from_utf8(b).map_err(|e| format!("'{path}' is not text: {e}"))),
                    None => std::fs::read_to_string(path)
                        .map_err(|e| format!("failed to read manifest_path '{path}': {e}")),
                };
                Some(read.map_err(|e| (StatusCode::BAD_REQUEST, e))?)
            }
            None => None,
        };
        let (path, uploaded) = match &staging {
            Some(root) => {
                let bytes = crate::staging::read(root, &req.firmware_path)
                    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                // Flash the bytes that passed the check, never the name again.
                let mut file = tempfile::NamedTempFile::new().map_err(internal_err)?;
                std::io::Write::write_all(&mut file, &bytes).map_err(internal_err)?;
                (file.path().to_path_buf(), Some(file))
            }
            None => (PathBuf::from(&req.firmware_path), None),
        };
        FlashArgs {
            chip: req.chip,
            path,
            format: req.format,
            base_address,
            probe_serial: req.probe_serial,
            erase: req.erase,
            manifest_json,
            _uploaded: uploaded,
        }
    };

    let _guard = acquire_hw_lock(&state, "POST /flash").await?;

    call_log::board_note().set(None, args.probe_serial.as_deref(), Some(&args.chip));
    let chip_for_response = args.chip.clone();
    let FlashArgs {
        chip,
        path,
        format,
        base_address,
        probe_serial,
        erase,
        manifest_json,
        _uploaded,
    } = args;

    // Parsed *before* the flash, so a build-tooling problem is reported while
    // the person who ran the build is still watching rather than at render
    // time, hours later, as an unnamed trace.
    let parsed_manifest = match manifest_json.as_deref() {
        Some(json) => Some(
            crate::outpost_manifest::parse(json)
                .map_err(|e| (StatusCode::BAD_REQUEST, e))?,
        ),
        None => None,
    };

    let uploaded = _uploaded.is_some();
    let image_path = if uploaded { "(uploaded)".to_string() } else { path.display().to_string() };
    let image_probe = probe_serial.clone();
    let note = call_log::board_note();
    let image_format = format.clone();
    let (erased, image_sha, detail) = tokio::task::spawn_blocking(move || {
        let bytes = std::fs::read(&path).ok();
        let sha = bytes.as_deref().map(lease::sha256_hex);
        let result =
            hardware::flash(&chip, &path, &format, base_address, probe_serial.as_deref(), erase);
        drop(_uploaded); // outlives the flash call; dropped (deleted) here, not before
        result.map(|erased| {
            let mut detail = lease::image_detail(bytes.as_deref(), &image_format, base_address);
            detail.role = probe_serial
                .as_deref()
                .and_then(|s| embarch_topology::hardware::find_enrolled_by_probe(s).ok().flatten())
                .map(|row| row.role);
            (erased, sha, detail)
        })
    })
    .await
    .map_err(internal_err)?
    .map_err(describe_topology_error)?;

    // Only after the flash succeeded: the record says what is on the board.
    // The middleware appends it to `flashed-images.jsonl` once the call has its
    // call-log entry.
    state.images.record_detail(
        lease::FlashedImage {
            chip: chip_for_response.clone(),
            probe_serial: image_probe,
            path: image_path,
            sha256: image_sha,
            flashed_at: String::new(),
            lease_holder: state.lease.view().map(|l| l.holder),
        },
        detail,
    );
    note.flashed(&chip_for_response);

    // Only after the flash actually succeeded: a manifest bound to an image
    // that never reached the board would describe firmware that is not running.
    match (manifest_json, parsed_manifest) {
        (Some(json), Some(manifest)) => {
            state.outpost_manifest.store(&chip_for_response, json, manifest)
        }
        // A flash carrying no manifest replaced whatever image the stored one
        // described, so the stored one no longer describes anything on that
        // chip. Keeping it would leave Core holding a plausible, wrong answer.
        _ => state.outpost_manifest.clear_for_chip(&chip_for_response),
    }

    Ok(Json(FlashResponse {
        flashed: true,
        chip: chip_for_response,
        erased: erased.iter().map(|r| format!("{:#010x}..{:#010x}", r.start, r.end)).collect(),
    }))
}

fn bad_multipart_field<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, format!("invalid multipart field: {e}"))
}

/// Fields: `chip` (required), `format` (optional, same default as the JSON
/// body), `base_address` (optional, same hex-or-decimal parsing as the JSON
/// body — only meaningful for `format = "bin"`), `probe_serial` (optional,
/// same as the JSON body), and a `firmware` file part (required) — the
/// artifact's raw bytes, written to a temp file since `hardware::flash`
/// reads from a path. An optional `manifest` text part carries the build's
/// `outpost-manifest.json` (decision 30(c)) — the multipart
/// sibling of the JSON body's `manifest_path`.
async fn flash_args_from_multipart(mut multipart: Multipart) -> Result<FlashArgs, (StatusCode, String)> {
    let mut chip: Option<String> = None;
    let mut format: Option<String> = None;
    let mut base_address_raw: Option<String> = None;
    let mut probe_serial: Option<String> = None;
    let mut erase_raw: Option<String> = None;
    let mut manifest_json: Option<String> = None;
    let mut uploaded: Option<tempfile::NamedTempFile> = None;

    while let Some(field) = multipart.next_field().await.map_err(bad_multipart_field)? {
        match field.name() {
            Some("chip") => chip = Some(field.text().await.map_err(bad_multipart_field)?),
            Some("format") => format = Some(field.text().await.map_err(bad_multipart_field)?),
            Some("base_address") => base_address_raw = Some(field.text().await.map_err(bad_multipart_field)?),
            Some("probe_serial") => probe_serial = Some(field.text().await.map_err(bad_multipart_field)?),
            Some("erase") => erase_raw = Some(field.text().await.map_err(bad_multipart_field)?),
            // The manifest rides the same request as the artifact it
            // describes (decision 30(c)), so there is no interval
            // in which Core holds one without the other.
            Some("manifest") => manifest_json = Some(field.text().await.map_err(bad_multipart_field)?),
            Some("firmware") => {
                let bytes = field.bytes().await.map_err(bad_multipart_field)?;
                let mut temp = tempfile::Builder::new()
                    .prefix("embarch-core-flash-")
                    .tempfile()
                    .map_err(|e| {
                        (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to create a temp file for the uploaded firmware: {e}"))
                    })?;
                temp.write_all(&bytes).map_err(|e| {
                    (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to write the uploaded firmware to a temp file: {e}"))
                })?;
                uploaded = Some(temp);
            }
            _ => {} // ignore unrecognized fields rather than erroring
        }
    }

    let chip = chip.ok_or_else(|| (StatusCode::BAD_REQUEST, "multipart body missing 'chip' field".to_string()))?;
    let format = format.unwrap_or_else(default_format);
    let base_address = base_address_raw.as_deref().map(parse_base_address).transpose()?;
    let uploaded = uploaded
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "multipart body missing 'firmware' file part".to_string()))?;
    let path = uploaded.path().to_path_buf();

    Ok(FlashArgs {
        chip,
        path,
        format,
        base_address,
        probe_serial,
        manifest_json,
        // Accepts the spellings a form actually carries a boolean as; anything
        // else is a caller error rather than a silent `false`, since silently
        // *not* erasing is exactly the surprise this field exists to remove.
        erase: match erase_raw.as_deref().map(str::trim) {
            None | Some("") => false,
            Some("true") | Some("1") | Some("yes") => true,
            Some("false") | Some("0") | Some("no") => false,
            Some(other) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("invalid erase '{other}' (expected true/false)"),
                ))
            }
        },
        _uploaded: Some(uploaded),
    })
}

// ---- POST /reset ----------------------------------------------------------

#[derive(Deserialize)]
struct ResetRequest {
    chip: String,
    /// Same disambiguation as `FlashRequest::probe_serial` above.
    #[serde(default)]
    probe_serial: Option<String>,
}

#[derive(Serialize)]
struct ResetResponse {
    reset: bool,
}

// route: POST /reset
async fn reset_handler(
    State(state): State<AppState>,
    Json(req): Json<ResetRequest>,
) -> Result<Json<ResetResponse>, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "POST /reset").await?;
    call_log::board_note().set(None, req.probe_serial.as_deref(), Some(&req.chip));
    let chip = req.chip;
    let probe_serial = req.probe_serial;

    tokio::task::spawn_blocking(move || hardware::reset(&chip, probe_serial.as_deref()))
        .await
        .map_err(internal_err)?
        .map_err(describe_topology_error)?;

    Ok(Json(ResetResponse { reset: true }))
}

// ---- POST /bootload ---------------------------------------------------------

/// A signed image into the DUT's MCUboot serial-recovery bootloader over its
/// USB CDC ACM port (decision 77; the flow is `bootload.rs`).
///
/// **The image is checked before `hw_lock` is even taken**: serial recovery
/// writes over the running application, so something that is not an MCUboot
/// image is a `400` here rather than an erased DUT. Multipart only — a
/// signed image is small, and one body shape is one less to keep in step.
///
/// Takes `hw_lock` like `/flash`: it is the DUT's one physical connection
/// being written. Refuses a port a running study's direct-route tap holds,
/// since those take no lock.
// route: POST /bootload
async fn bootload_handler(
    State(state): State<AppState>,
    multipart: Multipart,
) -> Result<Json<bootload::BootloadResult>, (StatusCode, String)> {
    let plan = bootload_plan_from_multipart(multipart).await?;
    bootload::check_image(&plan.image).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let _guard = acquire_hw_lock(&state, "POST /bootload").await?;
    let taps = state.tap_ports.clone();
    let manifests = state.outpost_manifest.clone();
    let images = state.images.clone();
    let lease_slot = state.lease.clone();
    let image_sha = lease::sha256_hex(&plan.image);
    let note = call_log::board_note();

    tokio::task::spawn_blocking(move || {
        let dut = embarch_topology::hardware::DUT_ROLE;
        let ports = embarch_topology::hardware::bootload::get(dut)
            .map_err(internal_err)?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    "no bootload ports are declared for the DUT; declare them with PUT /bootload/ports".to_string(),
                )
            })?;
        // The outpost manifest is keyed by chip (`ManifestSlot`), and an
        // enrolled DUT row is the only thing that says which chip this is.
        // With none, no flash of this DUT could have bound one either.
        let dut_row = embarch_topology::hardware::find_enrolled_by_role(dut).map_err(internal_err)?;
        note.set(Some(dut), None, None);
        if let Some(row) = &dut_row {
            note_board(&note, row);
        }
        let dut_chip = dut_row.map(|row| row.chip);
        let result = bootload::run(&mut bootload::UsbBench, &ports, &plan, &taps, &bootload::PLACEHOLDER_TIMEOUTS, || {
            // The same rule `/flash` follows for an image with no manifest:
            // the one stored describes firmware that is about to be gone.
            if let Some(chip) = &dut_chip {
                manifests.clear_for_chip(chip);
            }
        });
        if result.is_ok() {
            // Segments stay `None`: a signed image goes to an MCUboot slot whose
            // address Core is not told here, so there is nothing to compare.
            let chip = dut_chip.unwrap_or_else(|| dut.to_string());
            images.record_detail(
                lease::FlashedImage {
                    chip: chip.clone(),
                    probe_serial: None,
                    path: "(bootload image)".to_string(),
                    sha256: Some(image_sha),
                    flashed_at: String::new(),
                    lease_holder: lease_slot.view().map(|l| l.holder),
                },
                lease::ImageDetail { role: Some(dut.to_string()), ..Default::default() },
            );
            note.flashed(&chip);
        }
        result
    })
    .await
    .map_err(internal_err)?
    .map(Json)
}

/// Fields: `image` (the file, required), `entry_command`,
/// `entry_line_ending` (`lf`/`cr`/`crlf`, default `lf`), `image_index`
/// (default 0) and `buffer_size` (the DUT's
/// `CONFIG_BOOT_SERIAL_MAX_RECEIVE_SIZE`; omitted, the conservative default,
/// `embarch-smp` decision 7). A blank text field counts as omitted.
async fn bootload_plan_from_multipart(mut multipart: Multipart) -> Result<bootload::Plan, (StatusCode, String)> {
    let mut image: Option<Vec<u8>> = None;
    let mut entry_command: Option<String> = None;
    let mut line_ending = bootload::LineEnding::default();
    let mut image_index = 0u32;
    let mut fragmentation = embarch_smp::Fragmentation::default();

    let bad = |msg: String| (StatusCode::BAD_REQUEST, msg);
    while let Some(field) = multipart.next_field().await.map_err(bad_multipart_field)? {
        let name = field.name().unwrap_or_default().to_string();
        if name == "image" {
            image = Some(field.bytes().await.map_err(bad_multipart_field)?.to_vec());
            continue;
        }
        let text = field.text().await.map_err(bad_multipart_field)?;
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        match name.as_str() {
            "entry_command" => entry_command = Some(text.to_string()),
            "entry_line_ending" => line_ending = bootload::LineEnding::parse(text).map_err(bad)?,
            "image_index" => {
                image_index = text.parse().map_err(|_| bad(format!("invalid image_index '{text}'")))?
            }
            "buffer_size" => {
                let size: usize = text.parse().map_err(|_| bad(format!("invalid buffer_size '{text}'")))?;
                fragmentation = embarch_smp::Fragmentation::buffer_size(size);
                fragmentation.validate().map_err(|e| bad(format!("buffer_size {size}: {e}")))?;
            }
            _ => {} // ignore unrecognized fields, as /flash does
        }
    }

    let image = image.ok_or_else(|| bad("multipart body missing 'image' file part".to_string()))?;
    Ok(bootload::Plan { image, image_index, entry_command, line_ending, fragmentation })
}

// ---- PUT/GET/DELETE /bootload/ports --------------------------------------------

/// The DUT's two USB identities for bootloading
/// (`embarch-topology` decision 36): its application's shell port, where
/// the entry command goes, and its bootloader's, where SMP goes. The role
/// is always the DUT's — dev-bench firmware goes on by probe — so it is not
/// in the path.
#[derive(Deserialize)]
struct DeclareBootloadPortsRequest {
    #[serde(default)]
    app: Option<embarch_topology::hardware::UsbPortId>,
    bootloader: embarch_topology::hardware::UsbPortId,
}

/// Declares (or replaces) them. A pair one port could match both of is a
/// `400`: nothing could then tell which one is running. Takes `hw_lock` as
/// an enrollment-file writer, like `POST /signals`.
// route: PUT /bootload/ports
async fn declare_bootload_ports_handler(
    State(state): State<AppState>,
    scope: crate::token_store::Scope,
    Json(req): Json<DeclareBootloadPortsRequest>,
) -> Result<Json<embarch_topology::hardware::BootloadPorts>, (StatusCode, String)> {
    let ports = embarch_topology::hardware::BootloadPorts {
        role: embarch_topology::hardware::DUT_ROLE.to_string(),
        app: req.app,
        bootloader: req.bootloader,
    };
    ports.check().map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let _guard = acquire_hw_lock(&state, "PUT /bootload/ports").await?;
    let stored = ports.clone();
    tokio::task::spawn_blocking(move || embarch_topology::hardware::bootload::declare(stored))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;
    state.sealer.declarations().record("bootload_ports", embarch_topology::hardware::DUT_ROLE, scope);
    Ok(Json(ports))
}

/// What is declared, or `404` when nothing is. A plain file read.
// route: GET /bootload/ports
async fn get_bootload_ports_handler(
) -> Result<Json<embarch_topology::hardware::BootloadPorts>, (StatusCode, String)> {
    tokio::task::spawn_blocking(|| embarch_topology::hardware::bootload::get(embarch_topology::hardware::DUT_ROLE))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "no bootload ports are declared for the DUT".to_string()))
}

/// Retracts the declaration: `204`, or `404` when there was none — the same
/// distinction `DELETE /signals/{name}` draws.
// route: DELETE /bootload/ports
async fn clear_bootload_ports_handler(
    State(state): State<AppState>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "DELETE /bootload/ports").await?;
    let removed =
        tokio::task::spawn_blocking(|| embarch_topology::hardware::bootload::clear(embarch_topology::hardware::DUT_ROLE))
            .await
            .map_err(internal_err)?
            .map_err(internal_err)?;
    if removed {
        state.sealer.declarations().forget("bootload_ports", embarch_topology::hardware::DUT_ROLE);
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "no bootload ports are declared for the DUT".to_string()))
    }
}

// ---- GET /serial-log --------------------------------------------------------

#[derive(Deserialize)]
struct SerialLogQuery {
    /// A COM/tty name. Exactly one of `port` / `signal` (decision 101).
    port: Option<String>,
    /// A declared signal, resolved to its port's current name at request time.
    signal: Option<String>,
    /// `port` form: default 115200. `signal` form: the signal's own baud unless given (override).
    baud: Option<u32>,
    #[serde(default = "default_duration_ms")]
    duration_ms: u64,
    /// `signal` form only: how long to wait for the port to enumerate (decision 79's wait).
    #[serde(default)]
    port_wait_ms: u64,
}

fn default_baud() -> u32 {
    115_200
}

fn default_duration_ms() -> u64 {
    2000
}

#[derive(Debug, Serialize)]
struct SerialLogResponse {
    /// The port actually opened (for `signal`, the name it resolved to).
    port: String,
    lines: Vec<String>,
    /// `true` when the capture hit `serial::serial_log_max_bytes()` before
    /// `duration_ms` (or the source) ran out — the response is a genuine
    /// prefix, not the whole capture.
    truncated: bool,
}

/// Request-shape checks for `GET /serial-log`, before `hw_lock` (decision 101).
fn check_serial_log(q: &SerialLogQuery) -> Result<(), (StatusCode, String)> {
    let bad = |m: String| Err((StatusCode::BAD_REQUEST, m));
    if q.port.is_some() == q.signal.is_some() {
        return bad("give exactly one of `port` (a COM/tty name) or `signal` (a declared signal's name); got ".to_string()
            + if q.port.is_some() { "both" } else { "neither" });
    }
    if q.duration_ms > serial::MAX_DURATION_MS {
        return bad(format!("duration_ms={} exceeds the cap of {} ms", q.duration_ms, serial::MAX_DURATION_MS));
    }
    if q.port_wait_ms > crate::exchange::MAX_TIMEOUT_MS {
        return bad(format!("port_wait_ms={} is above {}", q.port_wait_ms, crate::exchange::MAX_TIMEOUT_MS));
    }
    Ok(())
}

/// The signal form's rate: an explicit `baud` is an override, else the signal's own.
fn serial_log_signal_baud(over: Option<u32>, link: &embarch_topology::hardware::SignalLink) -> u32 {
    over.unwrap_or_else(|| crate::stream_store::signal_baud_for(link))
}

/// `Ok` when Core may read this signal: a `direct` route whose direction carries bytes toward
/// the host. A pure `host-to-dut` signal has nothing to read; a `via-dev-bench` route has no
/// port Core opens (decision 101).
fn check_signal_readable(name: &str, link: &embarch_topology::hardware::SignalLink) -> Result<(), (StatusCode, String)> {
    use embarch_topology::hardware::{Route, SignalDirection};
    if matches!(link.route, Route::ViaDevBench { .. }) {
        return Err((
            StatusCode::CONFLICT,
            format!("signal '{name}' is on a via-dev-bench route; Core reads only a direct signal's port"),
        ));
    }
    if link.direction == SignalDirection::HostToDut {
        return Err((
            StatusCode::CONFLICT,
            format!("signal '{name}' is declared host-to-dut; there is nothing to read on it (dut-to-host or bidirectional only)"),
        ));
    }
    Ok(())
}

// route: GET /serial-log
async fn serial_log_handler(
    State(state): State<AppState>,
    Query(q): Query<SerialLogQuery>,
) -> Result<Json<SerialLogResponse>, (StatusCode, String)> {
    check_serial_log(&q)?;

    let _guard = acquire_hw_lock(&state, "GET /serial-log").await?;

    let duration_ms = q.duration_ms;
    let max_bytes = serial::serial_log_max_bytes();
    let captures = state.captures.clone();

    let (port, result) = tokio::task::spawn_blocking(move || {
        let (port, baud) = match (q.port, q.signal) {
            (Some(port), _) => (port, q.baud.unwrap_or_else(default_baud)),
            (None, Some(name)) => {
                let link = embarch_topology::hardware::find_signal(&name)
                    .map_err(internal_err)?
                    .ok_or_else(|| (StatusCode::NOT_FOUND, format!("no signal is declared under the name '{name}'")))?;
                check_signal_readable(&name, &link)?;
                if captures.running(&name).is_some() {
                    return Err((
                        StatusCode::CONFLICT,
                        format!("a capture is running on signal '{name}' and owns its port; read it with GET /signals/{name}/capture"),
                    ));
                }
                let detected = crate::exchange::resolve_port_waiting(&name, q.port_wait_ms)
                    .map_err(|e| (StatusCode::CONFLICT, format!("{e:#}")))?;
                (detected.port_name, serial_log_signal_baud(q.baud, &link))
            }
            (None, None) => unreachable!("check_serial_log refuses neither"),
        };
        let result = serial::read_log(&port, baud, duration_ms, max_bytes).map_err(internal_err)?;
        Ok((port, result))
    })
    .await
    .map_err(internal_err)??;

    Ok(Json(SerialLogResponse {
        port,
        lines: result.lines,
        truncated: result.truncated,
    }))
}

// ---- POST /resolve-chip ----------------------------------------------------

/// Zephyr SoC name → probe-rs chip target string (`chip_resolve.rs`,
/// decision 8). Pure lookup against probe-rs's own target
/// registry — no hardware touched, so this takes no `hw_lock`, same posture
/// as `/status`'s probe listing and `/dev-bench/port`.
#[derive(Deserialize)]
struct ResolveChipRequest {
    soc: String,
}

#[derive(Serialize)]
struct ResolveChipResponse {
    chip: String,
}

// route: POST /resolve-chip
async fn resolve_chip_handler(
    Json(req): Json<ResolveChipRequest>,
) -> Result<Json<ResolveChipResponse>, (StatusCode, String)> {
    let soc = req.soc.clone();
    let result = tokio::task::spawn_blocking(move || chip_resolve::resolve(&soc))
        .await
        .map_err(internal_err)?;

    match result {
        Ok(chip) => Ok(Json(ResolveChipResponse { chip })),
        Err(e) => {
            let msg = e.to_string();
            tracing::info!("{msg}");
            Err((StatusCode::NOT_FOUND, msg))
        }
    }
}

// ---- POST /probes/enroll ---------------------------------------------------

/// The only sanctioned way to populate/update `embarch-topology`'s
/// enrollment storage (decision 22;
/// `embarch_topology::hardware::enroll`, formerly this crate's own
/// `board_gate::enroll`). Takes `hw_lock` like `/flash`/`/reset` — it
/// attaches to a real chip over the same physical connection those do, and
/// shouldn't be allowed to race either of them.
#[derive(Deserialize)]
struct EnrollProbeRequest {
    /// `dut`, `dev-bench`, or absent for a **bench board** (decision 83,
    /// `embarch-topology` decision 41): a board that is flashed and
    /// identity-checked by its probe serial but holds no role, such as a USB
    /// PD partner. Absent and `""` are the same request.
    #[serde(default)]
    role: Option<String>,
    chip: String,
    /// Picks which currently-attached probe to enroll when more than one
    /// is present, so a human can enroll two visibly-different boards
    /// without unplugging either. Omitted, `enroll` falls back to its
    /// original "exactly one attached" requirement.
    #[serde(default)]
    probe_serial: Option<String>,
    /// What this physical board is called — recorded beside the role and
    /// never interpreted here (`embarch-ui` decision 44,
    /// `EnrolledBoard::name`). Optional on the wire so a pre-name caller
    /// still enrols; it then records an empty name, which renders as
    /// "unnamed" rather than as a name Core invented.
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize)]
struct EnrollProbeResponse {
    probe_serial: String,
    role: String,
    name: String,
    chip: String,
    /// The probe-read (JTAG) hardware ID, not the bench's self-reported one —
    /// `hardware_id`, unprefixed, is this suite's name for the probe/JTAG-read
    /// identity everywhere except `GET /dev-bench/hello` (decision 56).
    hardware_id: String,
    confirmed_at_utc_ms: u64,
    /// The row that held this role under a different probe and lost it to
    /// this enrol (decision 87). Absent when nothing was displaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    displaced: Option<embarch_topology::hardware::EnrolledBoard>,
    /// The row **this probe** held under a different real role, as it was
    /// before (decision 87). Absent when it vacated none.
    #[serde(skip_serializing_if = "Option::is_none")]
    vacated: Option<embarch_topology::hardware::EnrolledBoard>,
    /// Whether `vacated`'s board half stays on record, probe half cleared.
    /// Present only with `vacated`.
    #[serde(skip_serializing_if = "Option::is_none")]
    vacated_kept: Option<bool>,
}

/// Builds the enroll response from the written row and what the write moved.
/// Pure, so role->role is testable without a probe.
fn enroll_response(
    board: embarch_topology::hardware::EnrolledBoard,
    up: embarch_topology::hardware::Upserted,
) -> EnrollProbeResponse {
    // Both halves are `Option` on the row since `embarch-ui` decision 45 —
    // a role can hold a board type with no probe — but *this* route is the
    // one that writes the probe half, so a row it just produced always has
    // both. The probe half stays flat rather than growing two nullable
    // fields nothing could ever see as null.
    let vacated_kept = up.vacated.as_ref().map(|_| up.vacated_kept);
    EnrollProbeResponse {
        probe_serial: board.probe_serial.unwrap_or_default(),
        role: board.role,
        name: board.name,
        chip: board.chip,
        hardware_id: board.hardware_id.unwrap_or_default(),
        confirmed_at_utc_ms: board.confirmed_at_utc_ms.unwrap_or_default(),
        displaced: up.displaced,
        vacated: up.vacated,
        vacated_kept,
    }
}

// route: POST /probes/enroll
async fn enroll_probe_handler(
    State(state): State<AppState>,
    scope: crate::token_store::Scope,
    Json(req): Json<EnrollProbeRequest>,
) -> Result<Json<EnrollProbeResponse>, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "POST /probes/enroll").await?;

    let role = req.role.unwrap_or_default();
    let chip = req.chip;
    let probe_serial = req.probe_serial;
    let name = req.name.unwrap_or_default();
    let declared_as = if role == embarch_topology::hardware::NO_ROLE { name.clone() } else { role.clone() };

    // **A bench board is named or it is nothing** (decision 83). It holds
    // no role, so its name is the only thing a human reads to tell it from
    // the roles' boards and from the other bench boards.
    if role == embarch_topology::hardware::NO_ROLE && name.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "a board enrolled with no role is a bench board, and needs a `name` to be told                  apart — or give it a role: {}",
                embarch_topology::hardware::CANONICAL_ROLES.join(" or ")
            ),
        ));
    }

    // **The role vocabulary is closed on the write path** (`embarch-ui`
    // decision 44, `embarch_topology::hardware::CANONICAL_ROLES`). Refusing
    // here is what stops a board's *name* being written where a role
    // belongs — the state this bench was actually in, with a board enrolled
    // as `client-nucleo`. Nothing re-checks a row already on disk, so
    // such a row still lists and is cleared through
    // `DELETE /probes/enrolled/{role}` below.
    if role != embarch_topology::hardware::NO_ROLE
        && !embarch_topology::hardware::is_canonical_role(&role)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "'{role}' is not a role — the roles are {}. What a board is called goes in `name`",
                embarch_topology::hardware::CANONICAL_ROLES.join(" and ")
            ),
        ));
    }

    let (board, up) = tokio::task::spawn_blocking(move || {
        let enroll = || embarch_topology::hardware::enroll_reporting(&role, &chip, probe_serial.as_deref(), &name);
        match probe_serial.as_deref() {
            Some(serial) => crate::probe_hold::around(serial, crate::probe_hold::Use::Core, enroll),
            None => enroll(),
        }
    })
    .await
    .map_err(internal_err)?
    .map_err(internal_err)?;

    state.sealer.declarations().record("role", &declared_as, scope);
    Ok(Json(enroll_response(board, up)))
}

// ---- GET /probes/enrolled ---------------------------------------------------

/// Every currently-enrolled board — pure read of `embarch-topology`'s own
/// storage, no hardware touched, no `hw_lock` needed (same posture as
/// `/dev-bench/port`'s enumeration below). Added alongside the `/enroll`
/// static UI page so it has something to show without a human needing to
/// run `embarch-topology list` in a separate terminal.
// route: GET /probes/enrolled
async fn list_enrolled_probes_handler() -> Result<Json<Vec<embarch_topology::hardware::EnrolledBoard>>, (StatusCode, String)> {
    tokio::task::spawn_blocking(embarch_topology::hardware::list_enrolled)
        .await
        .map_err(internal_err)?
        .map_err(internal_err)
        .map(Json)
}

// ---- PUT /probes/enrolled/{role}/board --------------------------------------

#[derive(Deserialize)]
struct SetRoleBoardRequest {
    /// The **board type** in this role — a shape a firmware repo builds
    /// for (`nrf54l15dk`), not a piece of hardware.
    board: String,
    /// The probe-rs target that board type attaches as. Recorded now and
    /// used by every later attach on this role, which is why it travels
    /// with the board rather than being asked for at flash time.
    chip: String,
}

/// Declares which board type is in a role, **without opening a probe**
/// (`embarch-ui` decision 45).
///
/// **The half of a role that carries no identity claim.** Which probe
/// serves a role and which board is in it are two independent facts: a
/// probe gets moved between boards, and a board type is a shape rather than
/// a unit of hardware. Saying which shape is in a role is a statement about
/// the bench — it needs no attach, and it must work with nothing plugged
/// in, because that is when a bench is usually being described.
/// `POST /probes/enroll` remains the only route that reads an identity.
///
/// Takes `hw_lock` as an enrollment-file writer, like `/dev-bench/link` and
/// `/signals`, and for the same reason: it races those writes, not any
/// hardware. The role vocabulary is closed here too (decision 75).
///
/// **It deliberately leaves a stale `hardware_id` in place.** Changing the
/// board type in a role usually means different silicon is on that probe
/// now, and the recorded ID is what `POST /validate` compares against to
/// *say so*. Clearing it here would turn a detectable disagreement into a
/// clean-looking row that has simply never been checked.
// route: PUT /probes/enrolled/{role}/board
async fn set_role_board_handler(
    State(state): State<AppState>,
    axum::extract::Path(role): axum::extract::Path<String>,
    scope: crate::token_store::Scope,
    Json(req): Json<SetRoleBoardRequest>,
) -> Result<Json<embarch_topology::hardware::EnrolledBoard>, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "PUT /probes/enrolled/{role}/board").await?;

    if !embarch_topology::hardware::is_canonical_role(&role) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "'{role}' is not a role — the roles are {}",
                embarch_topology::hardware::CANONICAL_ROLES.join(" and ")
            ),
        ));
    }
    if req.board.trim().is_empty() || req.chip.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "a role's board needs both a board type and the chip it attaches as".to_string(),
        ));
    }

    let row = tokio::task::spawn_blocking(move || {
        embarch_topology::hardware::set_role_board(&role, req.board.trim(), req.chip.trim())
    })
    .await
    .map_err(internal_err)?
    .map_err(internal_err)?;

    state.sealer.declarations().record("role", &row.role, scope);
    Ok(Json(row))
}

// ---- DELETE /probes/enrolled/{role} -----------------------------------------

/// Retracts whatever board holds `role`. **The counterpart enrolling never
/// had:** `POST /probes/enroll` could displace a row but nothing could
/// remove one, so a board enrolled by mistake — or, before roles closed to
/// a fixed pair, under an invented role — stayed in `enrollment.toml`
/// permanently, short of hand-editing a file that sits inside the NTFS
/// permission wall on the real deployment (the same wall that makes Core
/// the only writer of `/signals`).
///
/// Takes `hw_lock` for the same reason `/dev-bench/link` and `/signals` do:
/// it writes the enrollment file and must not race `/probes/enroll`'s own
/// write. It opens no probe, so an unplugged board retracts exactly like an
/// attached one — a board that cannot answer is precisely the one a human
/// is most likely to be clearing.
///
/// `204` on a removal, `404` when nothing held that role — the same
/// deliberate `404` `DELETE /signals/{name}` answers, and for the same
/// reason: a caller retracting a row it thought existed should learn it did
/// not.
// route: DELETE /probes/enrolled/{role}
async fn unenroll_probe_handler(
    State(state): State<AppState>,
    axum::extract::Path(role): axum::extract::Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "DELETE /probes/enrolled/{role}").await?;

    let forgotten = role.clone();
    let removed = tokio::task::spawn_blocking(move || embarch_topology::hardware::unenroll(&role))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;

    match removed {
        Some(_) => {
            state.sealer.declarations().forget("role", &forgotten);
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err((StatusCode::NOT_FOUND, "no board enrolled under that role".to_string())),
    }
}

// ---- DELETE /probes/by-serial/{serial} --------------------------------------

/// Retracts the board enrolled through probe `serial`, whatever role it
/// holds. **The only retraction a bench board has** (decision 83): it holds
/// no role, so `DELETE /probes/enrolled/{role}` cannot name it. Same posture
/// as that route otherwise: `hw_lock` as an enrollment-file writer, no probe
/// opened, `204` on a removal and `404` when no row names that probe.
// route: DELETE /probes/by-serial/{serial}
async fn unenroll_by_probe_handler(
    State(state): State<AppState>,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "DELETE /probes/by-serial/{serial}").await?;

    let removed =
        tokio::task::spawn_blocking(move || embarch_topology::hardware::unenroll_probe(&serial))
            .await
            .map_err(internal_err)?
            .map_err(internal_err)?;

    match removed {
        Some(_) => {
            // Which role the probe served is not read back, so none is vouched for.
            state.sealer.declarations().forget_all("role");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err((StatusCode::NOT_FOUND, "no board enrolled through that probe".to_string())),
    }
}

// ---- POST /dev-bench/link ---------------------------------------------------

/// Declares dev-bench's runtime-link USB serial
/// (`embarch_topology::hardware::set_dev_bench_link_port_serial`) — a second
/// fact from its JTAG probe's own serial, needed once dev-bench's link and
/// its JTAG probe are different physical USB devices (a Silabs UART bridge
/// vs. a SEGGER probe, `embarch-topology`'s `port.rs` doc
/// comment). No probe-rs attach happens here — it's a plain enrollment-file
/// write, same class of operation as `/probes/enroll`, so it takes the same
/// `hw_lock` to avoid racing it rather than because it touches hardware
/// itself. dev-bench must already be enrolled via `/probes/enroll` first —
/// this only ever amends that existing row.
/// `interface` answers a question `serial` structurally cannot: a debug
/// probe exposing two VCOM ports gives **both** of them the same USB serial,
/// so neither this endpoint's `serial` nor the enrolled probe's own can
/// narrow that pair down to a port. The nRF54L15DK is that case — its
/// `zephyr,console` is `uart20`, wired to VCOM1 at interface 2, while
/// detection's undeclared fallback guesses the lowest interface and lands on
/// a port that accepts bytes and never answers. Either field may be sent
/// alone; sending neither is a 400 rather than a silent no-op.
///
/// `control_port` records the USB identity of a bench whose control link is a
/// CDC ACM port, not a SEGGER J-Link UART (decision 62): detection then finds
/// the bench by it and never by the SEGGER VID, and `interface` inside it says
/// which of a composite device's ports. `clear_control_port` forgets it and
/// returns detection to the SEGGER VID. Both are additions; a request without
/// them behaves exactly as before.
#[derive(Deserialize)]
struct SetDevBenchLinkRequest {
    #[serde(default)]
    serial: Option<String>,
    #[serde(default)]
    interface: Option<u8>,
    #[serde(default)]
    control_port: Option<ControlPortRequest>,
    #[serde(default)]
    clear_control_port: bool,
    #[serde(default)]
    clear_serial: bool,
    #[serde(default)]
    clear_interface: bool,
}

#[derive(Deserialize)]
struct ControlPortRequest {
    vid: u16,
    pid: u16,
    #[serde(default)]
    serial: Option<String>,
    #[serde(default)]
    interface: Option<u8>,
}

#[derive(Debug, PartialEq, Eq)]
enum LinkFactChange<T> {
    Leave,
    Set(T),
    Clear,
}

fn link_fact_change<T>(
    fact: &str,
    value: Option<T>,
    clear: bool,
) -> Result<LinkFactChange<T>, String> {
    match (value, clear) {
        (Some(_), true) => Err(format!("'{fact}' and 'clear_{fact}' contradict each other")),
        (Some(v), false) => Ok(LinkFactChange::Set(v)),
        (None, true) => Ok(LinkFactChange::Clear),
        (None, false) => Ok(LinkFactChange::Leave),
    }
}

/// What a `POST /dev-bench/link` asks of the recorded control port.
#[derive(Debug, PartialEq, Eq)]
enum ControlPortChange {
    Leave,
    Record(embarch_topology::hardware::UsbPortId),
    Clear,
}

fn control_port_change(
    control_port: Option<ControlPortRequest>,
    clear: bool,
) -> Result<ControlPortChange, String> {
    match (control_port, clear) {
        (Some(_), true) => Err("'control_port' and 'clear_control_port' contradict each other".to_string()),
        (Some(c), false) => Ok(ControlPortChange::Record(embarch_topology::hardware::UsbPortId {
            vid: c.vid,
            pid: c.pid,
            serial: c.serial.filter(|s| !s.is_empty()),
            interface: c.interface,
        })),
        (None, true) => Ok(ControlPortChange::Clear),
        (None, false) => Ok(ControlPortChange::Leave),
    }
}

// route: POST /dev-bench/link
async fn set_dev_bench_link_handler(
    State(state): State<AppState>,
    scope: crate::token_store::Scope,
    Json(req): Json<SetDevBenchLinkRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "POST /dev-bench/link").await?;
    let SetDevBenchLinkRequest {
        serial,
        interface,
        control_port,
        clear_control_port,
        clear_serial,
        clear_interface,
    } = req;
    let serial_change = link_fact_change("serial", serial, clear_serial).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let interface_change =
        link_fact_change("interface", interface, clear_interface).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let control_change =
        control_port_change(control_port, clear_control_port).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    if serial_change == LinkFactChange::Leave
        && interface_change == LinkFactChange::Leave
        && control_change == ControlPortChange::Leave
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "POST /dev-bench/link needs at least one of 'serial', 'interface', 'control_port', \
             'clear_serial', 'clear_interface' or 'clear_control_port'"
                .to_string(),
        ));
    }

    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        match serial_change {
            LinkFactChange::Leave => {}
            LinkFactChange::Set(serial) => embarch_topology::hardware::set_dev_bench_link_port_serial(&serial)?,
            LinkFactChange::Clear => embarch_topology::hardware::clear_dev_bench_link_port_serial()?,
        }
        match interface_change {
            LinkFactChange::Leave => {}
            LinkFactChange::Set(interface) => {
                embarch_topology::hardware::set_dev_bench_link_port_interface(interface)?
            }
            LinkFactChange::Clear => embarch_topology::hardware::clear_dev_bench_link_port_interface()?,
        }
        match control_change {
            ControlPortChange::Leave => {}
            ControlPortChange::Record(id) => embarch_topology::hardware::set_dev_bench_control_port(id)?,
            ControlPortChange::Clear => {
                embarch_topology::hardware::clear_dev_bench_control_port()?;
            }
        }
        Ok(())
    })
    .await
    .map_err(internal_err)?
    .map_err(internal_err)?;

    state.sealer.declarations().record("dev_bench_link", "dev-bench", scope);
    Ok(StatusCode::NO_CONTENT)
}

// ---- POST /signals, GET /signals --------------------------------------------

/// Declares (or re-declares) where a named DUT signal currently goes —
/// `embarch_topology::hardware::declare_signal`, that crate's
/// decision 18 and its 2026-08-25 amendment.
///
/// Same shape and same posture as `POST /dev-bench/link` above, for the same
/// reasons: it is a plain enrollment-file write rather than a hardware
/// operation, and it takes `hw_lock` to avoid racing `/probes/enroll` and
/// `/dev-bench/link` on the same file — not because it touches a probe.
/// Idempotent by name (`declare_signal` overwrites an existing row), and
/// that overwrite *is* the migration path the decision promises: moving the
/// outpost from a `Direct` route onto dev-bench pins is one call.
///
/// **Core owns this write, and there is deliberately no `embarch-topology`
/// CLI mirror**, unlike `embarch-topology` decision 17's `set-dev-bench-link`. That subcommand
/// writes `enrollment.toml` directly and a plain-user run hits the NTFS
/// permission wall on this suite's real primary deployment — which is why
/// the endpoint has to exist at all. A second writer that does not work
/// where the suite actually runs is a surface to keep in step for no one.
/// The cost is stated rather than hidden: a bench with no Core running has
/// no terminal path to declare a signal.
// route: POST /signals
async fn declare_signal_handler(
    State(state): State<AppState>,
    scope: crate::token_store::Scope,
    Json(link): Json<embarch_topology::hardware::SignalLink>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "POST /signals").await?;
    let declared = link.name.clone();

    tokio::task::spawn_blocking(move || embarch_topology::hardware::declare_signal(link))
        .await
        .map_err(internal_err)?
        // A blank name is `declare_signal`'s own rejection, and it is a
        // caller error rather than a Core failure — the same distinction
        // `/dev-bench/port` draws between "not plugged in" and "detection
        // broke".
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("{e:?}")))?;

    state.sealer.declarations().record("signal", &declared, scope);
    Ok(StatusCode::NO_CONTENT)
}

/// Every declared signal link — pure read of `embarch-topology`'s own
/// storage, no hardware touched, no `hw_lock` (same posture as
/// `/probes/enrolled`).
///
/// Added alongside the write because `list_signals` has never had an HTTP
/// caller at all and `embarch-ui`'s Topology tab needs to list rows
/// (`embarch-ui` decision 10, routing half).
// route: GET /signals
async fn list_signals_handler(
) -> Result<Json<Vec<embarch_topology::hardware::SignalLink>>, (StatusCode, String)> {
    tokio::task::spawn_blocking(embarch_topology::hardware::list_signals)
        .await
        .map_err(internal_err)?
        .map_err(internal_err)
        .map(Json)
}

/// Un-declares a signal — `embarch_topology::hardware::remove_signal`.
///
/// Added 2026-08-26 with `embarch-ui`'s signal-route rows
/// (`embarch-ui` decision 10, routing half). Not in that decision's original
/// endpoint pair, and the reason it has to be here is the decision's own
/// consequence: **this tab is the only human surface there is**, and
/// `declare_signal` is idempotent by name, so without a removal the one
/// surface that can state a wire cannot retract one. A signal declared
/// against a bridge that was never bought would otherwise be permanent, and
/// a `Study` naming it would keep passing `POST /study`'s pre-flight while
/// resolving to a port that does not exist.
///
/// `404` when nothing was declared under that name — the same distinction
/// `remove_signal`'s own `Ok(false)` draws, surfaced rather than flattened
/// into a silent success, so a UI that thought a row existed learns it did
/// not. Takes `hw_lock` for the same reason the write above does: it edits
/// the same enrollment file.
// route: DELETE /signals/{name}
async fn remove_signal_handler(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "DELETE /signals/{name}").await?;

    let forgotten = name.clone();
    let removed = tokio::task::spawn_blocking(move || embarch_topology::hardware::remove_signal(&name))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;

    if removed {
        state.sealer.declarations().forget("signal", &forgotten);
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "no signal is declared under that name".to_string()))
    }
}

// ---- POST /signals/{name}/exchange ----------------------------------------

/// Writes text to a declared signal and returns what came back (decision 79):
/// a DUT shell command and its output. See [`crate::exchange`].
///
/// `400` for a request [`crate::exchange::check`] refuses, before `hw_lock`;
/// `404` when nothing is declared under `name`; `409` when the signal is
/// declared but Core may not write it (a `dut-to-host` signal, or a
/// `via-dev-bench` route) or its port is not enumerable now. Takes `hw_lock`:
/// it opens a physical connection, like `/serial-log`.
// route: POST /signals/{name}/exchange
async fn signal_exchange_handler(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(req): Json<crate::exchange::ExchangeRequest>,
) -> Result<Json<crate::exchange::ExchangeResponse>, (StatusCode, String)> {
    crate::exchange::check(&req).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let _guard = acquire_hw_lock(&state, "POST /signals/{name}/exchange").await?;
    let captures = state.captures.clone();
    let note = call_log::board_note();

    tokio::task::spawn_blocking(move || {
        note_signal_board(&note, &name);
        run_signal_exchange(&captures, &name, req)
    })
        .await
        .map_err(internal_err)?
        .map(Json)
}

/// The run state of the core a signal leaves (decision 85), found through the signal's own
/// origin: the board holding its role, or a bench board by its probe (decision 103,
/// `embarch-topology` decision 48).
fn signal_origin_core_state(link: &embarch_topology::hardware::SignalLink) -> crate::exchange::CoreState {
    crate::exchange::core_state_for(
        &link.origin().to_string(),
        || {
            Ok(embarch_topology::hardware::find_signal_origin_board(link)?
                .map(|b| (b.chip.clone(), b.probe_serial.clone().unwrap_or_default())))
        },
        crate::live::read_dhcsr,
    )
}

/// Names an enrolled board in the call log: its role, probe and chip.
pub(crate) fn note_board(note: &call_log::BoardNote, board: &embarch_topology::hardware::EnrolledBoard) {
    note.set(Some(&board.role), board.probe_serial.as_deref(), Some(&board.chip));
}

/// Names the board a declared signal leaves: the origin's role or probe at once, and the
/// enrolled row's role, probe and chip where one is enrolled now. An undeclared name leaves the
/// entry's `board` null.
fn note_signal_board(note: &call_log::BoardNote, name: &str) {
    if let Ok(Some(link)) = embarch_topology::hardware::find_signal(name) {
        note_link_board(note, &link);
    }
}

fn note_link_board(note: &call_log::BoardNote, link: &embarch_topology::hardware::SignalLink) {
    let board = embarch_topology::hardware::find_signal_origin_board(link).ok().flatten();
    note_signal_origin(note, link.origin(), board.as_ref());
}

pub(crate) fn note_signal_origin(
    note: &call_log::BoardNote,
    origin: embarch_topology::hardware::SignalOrigin<'_>,
    board: Option<&embarch_topology::hardware::EnrolledBoard>,
) {
    match origin {
        embarch_topology::hardware::SignalOrigin::Role(role) => note.set(Some(role), None, None),
        embarch_topology::hardware::SignalOrigin::Board { probe_serial } => note.set(None, Some(probe_serial), None),
    }
    if let Some(b) = board {
        note_board(note, b);
    }
}

/// [`note_signal_board`] off the async threads, for the capture routes that open no port.
async fn note_signal_board_blocking(name: &str) {
    let (note, name) = (call_log::board_note(), name.to_string());
    let _ = tokio::task::spawn_blocking(move || note_signal_board(&note, &name)).await;
}

/// The exchange route's whole blocking body, with `hw_lock` already held by the caller: the
/// signal lookup, the writable check, a running capture's open handle or a fresh port, and the
/// exchange itself. `POST /host-studies` runs every `Exchange` step through this same function
/// (decision 95), so a step and the route cannot disagree about what a signal accepts.
pub(crate) fn run_signal_exchange(
    captures: &crate::capture::CaptureRegistry,
    name: &str,
    req: crate::exchange::ExchangeRequest,
) -> Result<crate::exchange::ExchangeResponse, (StatusCode, String)> {
    let link = embarch_topology::hardware::find_signal(name)
        .map_err(internal_err)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("no signal is declared under the name '{name}'")))?;
    if !link.host_can_write() {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "signal '{name}' is declared {:?} on a {} route; Core writes only a direct \
                 host-to-dut or bidirectional signal (embarch-topology decision 37)",
                link.direction,
                match link.route {
                    embarch_topology::hardware::Route::Direct { .. } => "direct",
                    embarch_topology::hardware::Route::ViaDevBench { .. } => "via-dev-bench",
                }
            ),
        ));
    }
    // A capture owns the port: the exchange goes through its open handle (decision 92).
    if let Some(cap) = captures.running(name) {
        let link = link.clone();
        return cap
            .exchange(req, move || signal_origin_core_state(&link))
            .map_err(|e| (StatusCode::CONFLICT, format!("{e:#}")));
    }
    let core_state = || signal_origin_core_state(&link);
    let port = match crate::exchange::resolve_port_waiting(name, req.port_wait_ms) {
        Ok(p) => p,
        Err(e) => {
            let mut msg = format!("{e:#}");
            // A port wait that ran out: say what the core was doing meanwhile (decision 85).
            if req.port_wait_ms > 0 {
                msg.push_str(&format!("; core state: {}", serde_json::to_string(&core_state()).unwrap_or_default()));
            }
            return Err((StatusCode::CONFLICT, msg));
        }
    };
    let baud = crate::stream_store::signal_baud_for(&link);
    crate::exchange::run(name, &port, baud, &req, core_state).map_err(internal_err)
}

// ---- /instruments -------------------------------------------------------------

/// Every declared instrument (decision 104). A plain file read.
// route: GET /instruments
async fn list_instruments_handler() -> Result<Json<Vec<embarch_topology::hardware::Instrument>>, (StatusCode, String)> {
    tokio::task::spawn_blocking(embarch_topology::hardware::instrument::list)
        .await
        .map_err(internal_err)?
        .map(Json)
        .map_err(internal_err)
}

/// Declares an instrument, or replaces the one of the same name. `400` for a
/// declaration `embarch-topology` decision 49 refuses — a malformed name or
/// terminator, or a port identity one live port could match together with
/// another instrument's. Takes `hw_lock` as an enrollment-file writer, like
/// `PUT /bootload/ports`.
// route: PUT /instruments
async fn declare_instrument_handler(
    State(state): State<AppState>,
    scope: crate::token_store::Scope,
    Json(inst): Json<embarch_topology::hardware::Instrument>,
) -> Result<Json<embarch_topology::hardware::Instrument>, (StatusCode, String)> {
    inst.check().map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let _guard = acquire_hw_lock(&state, "PUT /instruments").await?;
    let stored = inst.clone();
    tokio::task::spawn_blocking(move || -> Result<(), (StatusCode, String)> {
        let others = embarch_topology::hardware::instrument::list().map_err(internal_err)?;
        embarch_topology::hardware::instrument::check_against(&stored, &others).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        embarch_topology::hardware::instrument::declare(stored).map_err(internal_err)
    })
    .await
    .map_err(internal_err)??;
    state.sealer.declarations().record("instrument", &inst.name, scope);
    Ok(Json(inst))
}

/// Retracts one: `204`, or `404` when nothing is declared under `name`.
// route: DELETE /instruments/{name}
async fn remove_instrument_handler(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _guard = acquire_hw_lock(&state, "DELETE /instruments/{name}").await?;
    let what = name.clone();
    let removed = tokio::task::spawn_blocking(move || embarch_topology::hardware::instrument::remove(&what))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;
    if removed {
        state.sealer.declarations().forget("instrument", &name);
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, format!("no instrument is declared under the name '{name}'")))
    }
}

/// Refused for every caller, `409`, before any lock and before any port is
/// opened (decision 104): an instrument is reached only through a host study's
/// `Instrument` step, which runs [`run_instrument_exchange`] directly. The route
/// stays registered so an older client reads this reason, not a `404`.
// route: POST /instruments/{name}/exchange
async fn instrument_exchange_handler(
    axum::extract::Path(_name): axum::extract::Path<String>,
    _req: axum::extract::Json<serde_json::Value>,
) -> Result<Json<embarch_topology::hardware::InstrumentReply>, (StatusCode, String)> {
    Err((StatusCode::CONFLICT, INSTRUMENT_EXCHANGE_REFUSED.to_string()))
}

const INSTRUMENT_EXCHANGE_REFUSED: &str = "an instrument is reached only through a host study: run one with an `Instrument` step (POST /host-studies); there is no manual instrument command";

/// The instrument route's blocking body, with `hw_lock` already held by the
/// caller. A host study's `Instrument` step runs through this same function,
/// so a step and the route cannot disagree about an instrument.
pub(crate) fn run_instrument_exchange(
    name: &str,
    req: embarch_topology::hardware::InstrumentExchange,
) -> Result<embarch_topology::hardware::InstrumentReply, (StatusCode, String)> {
    let inst = embarch_topology::hardware::instrument::get(name)
        .map_err(internal_err)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("no instrument is declared under the name '{name}'")))?;
    let port = crate::instrument::find_port_waiting(&inst, req.port_wait_ms)
        .map_err(|e| (StatusCode::CONFLICT, format!("{e:#}")))?
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                format!(
                    "instrument '{name}' ({}) is not enumerated now{}; it is declared, so check it is plugged in and powered",
                    inst.port,
                    if req.port_wait_ms > 0 { format!(" after waiting {} ms", req.port_wait_ms) } else { String::new() }
                ),
            )
        })?;
    crate::instrument::run(&inst, &port, &req).map_err(internal_err)
}

// ---- /signals/{name}/capture ------------------------------------------------

#[derive(Debug, Deserialize)]
struct StartCaptureRequest {
    #[serde(default = "default_capture_s")]
    max_s: u64,
    #[serde(default = "default_capture_bytes")]
    max_bytes: usize,
}

fn default_capture_s() -> u64 {
    crate::capture::DEFAULT_S
}

fn default_capture_bytes() -> usize {
    crate::capture::DEFAULT_BYTES
}

#[derive(Debug, Deserialize)]
struct ReadCaptureQuery {
    #[serde(default)]
    after: u64,
    limit: Option<usize>,
    /// A capture id from `POST`; a different (older) capture is a `404`.
    id: Option<String>,
}

/// The capture on `name`, or the `404` that says there is none (or that `id` names an older one).
fn capture_for(
    state: &AppState,
    name: &str,
    id: Option<&str>,
) -> Result<Arc<crate::capture::Capture>, (StatusCode, String)> {
    let cap = state
        .captures
        .get(name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("no capture on signal '{name}'")))?;
    match id {
        Some(id) if id != cap.id => {
            Err((StatusCode::NOT_FOUND, format!("capture {id} on signal '{name}' is gone; the current one is {}", cap.id)))
        }
        _ => Ok(cap),
    }
}

fn read_limit(q: &ReadCaptureQuery) -> usize {
    q.limit.unwrap_or(crate::capture::DEFAULT_READ).min(crate::capture::MAX_READ)
}

/// Starts a background capture of a declared signal's port (decision 92). Takes **no**
/// `hw_lock`: the capture owns only its port, so flash, reset and exchanges on other signals
/// run while it records. `400` outside the caps; `404` nothing declared; `409` a capture is
/// already running (it is named), the route is not `direct`, the port is not enumerable, or a
/// study tap holds it.
// route: POST /signals/{name}/capture
async fn start_capture_handler(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(req): Json<StartCaptureRequest>,
) -> Result<Json<crate::capture::CaptureRead>, (StatusCode, String)> {
    crate::capture::check(req.max_s, req.max_bytes).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let captures = state.captures.clone();
    let taps = state.tap_ports.clone();
    let note = call_log::board_note();
    tokio::task::spawn_blocking(move || {
        let link = embarch_topology::hardware::find_signal(&name)
            .map_err(internal_err)?
            .ok_or_else(|| (StatusCode::NOT_FOUND, format!("no signal is declared under the name '{name}'")))?;
        note_link_board(&note, &link);
        if matches!(link.route, embarch_topology::hardware::Route::ViaDevBench { .. }) {
            return Err((
                StatusCode::CONFLICT,
                format!("signal '{name}' is a via-dev-bench route; Core captures only a direct one"),
            ));
        }
        if let Some(c) = captures.running(&name) {
            return Err((
                StatusCode::CONFLICT,
                format!("signal '{name}' already has capture {} running; DELETE it first", c.id),
            ));
        }
        let port = embarch_topology::hardware::resolve_signal_port(&name)
            .map_err(|e| (StatusCode::CONFLICT, format!("{e:#}")))?;
        if taps.holds(&port.port_name) {
            return Err((StatusCode::CONFLICT, format!("{} is held by a running study's tap", port.port_name)));
        }
        let baud = crate::stream_store::signal_baud_for(&link);
        let opener: crate::capture::Opener = {
            let name = name.clone();
            Arc::new(move || {
                let p = embarch_topology::hardware::resolve_signal_port(&name)?;
                let mut sp = crate::port_hold::open(p.port_name.as_str(), baud, crate::exchange::READ_POLL)?;
                let _ = sp.write_data_terminal_ready(true);
                Ok(Box::new(sp) as Box<dyn crate::capture::CapturePort>)
            })
        };
        let claim = taps.claim(&port.port_name);
        let identity = Some(crate::exchange::PortIdentity::of(&port));
        let cap = captures
            .start(&name, &port.port_name, baud, req.max_s, req.max_bytes, identity, opener, Box::new(claim))
            .map_err(|e| match e {
                crate::capture::StartError::Conflict(m) => (StatusCode::CONFLICT, m),
                crate::capture::StartError::Open(m) => (StatusCode::CONFLICT, m),
            })?;
        Ok(cap.read(0, 0))
    })
    .await
    .map_err(internal_err)?
    .map(Json)
}

/// What a capture holds from byte `after` (default 0), at most `limit`. No hardware touched.
/// `404` when there is no capture on the signal, or `id` names an older one.
// route: GET /signals/{name}/capture
async fn read_capture_handler(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Query(q): Query<ReadCaptureQuery>,
) -> Result<Json<crate::capture::CaptureRead>, (StatusCode, String)> {
    note_signal_board_blocking(&name).await;
    let cap = capture_for(&state, &name, q.id.as_deref())?;
    Ok(Json(cap.read(q.after, read_limit(&q))))
}

/// Stops the capture, waits briefly for its thread to end, and answers with what it holds from
/// `after`; the record is then dropped, so the next `GET` is a `404`. A capture that already
/// ended on its own (`max_s`, `max_bytes`) is just read and dropped.
// route: DELETE /signals/{name}/capture
async fn stop_capture_handler(
    State(state): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Query(q): Query<ReadCaptureQuery>,
) -> Result<Json<crate::capture::CaptureRead>, (StatusCode, String)> {
    note_signal_board_blocking(&name).await;
    let cap = capture_for(&state, &name, q.id.as_deref())?;
    cap.stop();
    for _ in 0..100 {
        if !cap.state().running() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    state.captures.remove(&name);
    Ok(Json(cap.read(q.after, read_limit(&q))))
}

// ---- POST /live/mem-read --------------------------------------------------

/// Reads words of a board's target memory over its enrolled probe — the board named by role,
/// or by `probe_serial` for any enrolled board, a bench board included (decision 103) — halting a
/// running core for the read and letting it run again (decision 81). See
/// [`crate::live`].
///
/// `400` for a request [`crate::live::check`] refuses, before `hw_lock`;
/// `404` when nothing is enrolled under the role or probe; `409` when the role's board
/// was enrolled without a probe. A refused identity gate maps the way
/// `/reset`'s does. Takes `hw_lock`: it opens the probe, like `/reset`.
// route: POST /live/mem-read
async fn live_mem_read_handler(
    State(state): State<AppState>,
    Json(req): Json<crate::live::MemReadRequest>,
) -> Result<Json<crate::live::MemReadResponse>, (StatusCode, String)> {
    crate::live::check(&req).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let _guard = acquire_hw_lock(&state, "POST /live/mem-read").await?;

    let note = call_log::board_note();
    note.set(req.role.as_deref(), req.probe_serial.as_deref(), None);
    tokio::task::spawn_blocking(move || {
        let target = crate::live::target(&req.role, &req.probe_serial).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let (board, probe_serial) = live_target_board(target)?;
        note.set(Some(&board.role), Some(&probe_serial), Some(&board.chip));
        crate::live::run(&board.chip, &probe_serial, &board.role, &req).map_err(describe_topology_error)
    })
    .await
    .map_err(internal_err)?
    .map(Json)
}

/// The enrolled board and probe a live read reaches, by role or by probe serial (decision 103):
/// `404` when nothing is enrolled there, `409` when a role's board holds no probe. The read
/// itself still passes the identity gate on that probe, whichever way it was named.
fn live_target_board(
    target: crate::live::Target<'_>,
) -> Result<(embarch_topology::hardware::EnrolledBoard, String), (StatusCode, String)> {
    let (found, named) = match target {
        crate::live::Target::Role(role) => {
            (embarch_topology::hardware::find_enrolled_by_role(role), format!("the role '{role}'"))
        }
        crate::live::Target::Probe(probe) => {
            (embarch_topology::hardware::find_enrolled_by_probe(probe), format!("the probe '{probe}'"))
        }
    };
    let board = found
        .map_err(internal_err)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("nothing is enrolled under {named}")))?;
    let probe_serial = board.probe_serial.clone().ok_or_else(|| {
        (StatusCode::CONFLICT, format!("{named} has a board type but no enrolled probe to read through"))
    })?;
    Ok((board, probe_serial))
}

// ---- POST /live/core-state -------------------------------------------------

/// Where a role's core is, read-only: `DHCSR` and `DWT_PCSR` samples without halting, or with
/// `halt=true` one halt for the registers and `SCB_ICSR` (decision 97). `400` before `hw_lock`
/// for a request [`crate::live::check_core_state`] refuses; the rest as `/live/mem-read`.
// route: POST /live/core-state
async fn live_core_state_handler(
    State(state): State<AppState>,
    Json(req): Json<crate::live::CoreStateRequest>,
) -> Result<Json<crate::live::CoreStateResponse>, (StatusCode, String)> {
    crate::live::check_core_state(&req).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let _guard = acquire_hw_lock(&state, "POST /live/core-state").await?;

    let note = call_log::board_note();
    note.set(req.role.as_deref(), req.probe_serial.as_deref(), None);
    tokio::task::spawn_blocking(move || {
        let target = crate::live::target(&req.role, &req.probe_serial).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let (board, probe_serial) = live_target_board(target)?;
        note.set(Some(&board.role), Some(&probe_serial), Some(&board.chip));
        crate::live::run_core_state(&board.chip, &probe_serial, &board.role, &req).map_err(describe_topology_error)
    })
    .await
    .map_err(internal_err)?
    .map(Json)
}

// ---- GET /serial-ports ------------------------------------------------------

/// Every USB serial port this machine currently enumerates, unnarrowed —
/// `embarch_topology::hardware::list_serial_ports`.
///
/// Exists for one caller: declaring a `Route::Direct` signal needs a
/// `port_serial`, and `embarch-ui` decision 10 (routing half) says that pick
/// comes from **Core's own enumeration** rather than being typed from memory.
/// It has to be Core's, not the asking process's: a serial port on the
/// machine running the UI is not a serial port on the machine running Core,
/// which is the entire reason `embarch-ui` links no hardware crate
/// (`embarch-ui` decision 5).
///
/// **Not `/dev-bench/port` with the filter off.** That endpoint answers
/// "which port is dev-bench's link" and applies the VID gate to do it; a
/// `Direct` route's USB-UART bridge is a wire's carrier and can carry any
/// VID, so gating this list would hide the port it exists to name (see
/// `embarch_topology::hardware::list_serial_ports`).
///
/// Takes no `hw_lock` and opens nothing: this reads USB descriptors the OS
/// already enumerated, same posture as `/status`'s probe listing and
/// `/dev-bench/port`. An empty list is a `200` — nothing plugged in is a real
/// answer, not a failure.
// route: GET /serial-ports
async fn serial_ports_handler(
) -> Result<Json<Vec<embarch_topology::hardware::DetectedPort>>, (StatusCode, String)> {
    tokio::task::spawn_blocking(embarch_topology::hardware::list_serial_ports)
        .await
        .map_err(internal_err)?
        .map_err(internal_err)
        .map(Json)
}

// ---- GET /dev-bench/port ----------------------------------------------------

/// Which serial port `embarch-dev-bench` is on
/// (`embarch_topology::hardware::resolve_dev_bench_port`).
///
/// Takes no `hw_lock`: this only reads USB descriptors the OS already
/// enumerated, opening nothing — same as `/status`'s probe listing.
///
/// "Not plugged in" answers `404`, not `500`: it's an expected state of the
/// bench, not a Core failure, and `embarch-api` needs to distinguish it from a
/// genuinely broken detection (an ambiguous match, or an unreadable USB bus),
/// which still comes back as `500` with the full error chain.
// route: GET /dev-bench/port
async fn dev_bench_port_handler(
) -> Result<Json<embarch_topology::hardware::DevBenchPort>, (StatusCode, String)> {
    let detected = tokio::task::spawn_blocking(embarch_topology::hardware::resolve_dev_bench_port)
        .await
        .map_err(internal_err)?;

    match detected {
        Ok(port) => Ok(Json(port)),
        Err(e) if e.downcast_ref::<embarch_topology::hardware::DevBenchNotFound>().is_some() => {
            let msg = format!("{e:?}");
            tracing::info!("{msg}");
            Err((StatusCode::NOT_FOUND, msg))
        }
        Err(e) => Err(internal_err(e)),
    }
}

// ---- POST /validate ---------------------------------------------------

/// Explicit, non-destructive live re-check of an already-enrolled board's
/// identity (`embarch_topology::hardware::validate_role_timed`, decision 28) — the exact same check `flash`/`reset`/the dev-bench
/// handshake already run mid-attach (decision 22), callable on its own,
/// any time, without an actual `flash`/`reset`/`run_study` call to trigger
/// it. Takes `hw_lock` like `/flash`/`/reset` — it opens the same physical
/// probe connection those do, and shouldn't be allowed to race either.
/// Calls the `_timed` variant (`embarch-topology` decision 26) so the
/// response can carry `validated_at_utc_ms` — the instant *this* call's
/// check passed — alongside the unchanged `confirmed_at_utc_ms` from the
/// enrolled record (`embarch-core` decision below).
///
/// Exactly one of `role` and `probe_serial` (decision 103): a probe serial
/// validates any enrolled board, a bench board included, through the same
/// identity gate a role reaches.
#[derive(Deserialize)]
struct ValidateRequest {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    probe_serial: Option<String>,
}

/// What a `POST /validate` names, refused `400` before `hw_lock` unless it is
/// exactly one of the two.
fn validate_target(req: &ValidateRequest) -> Result<crate::live::Target<'_>, (StatusCode, String)> {
    match (req.role.as_deref(), req.probe_serial.as_deref()) {
        (None, None) => Err((StatusCode::BAD_REQUEST, "name the board by role or by probe_serial".to_string())),
        _ => crate::live::target(&req.role, &req.probe_serial).map_err(|e| (StatusCode::BAD_REQUEST, e)),
    }
}

#[derive(Serialize)]
struct ValidateOkResponse {
    ok: bool,
    role: String,
    probe_serial: String,
    chip: String,
    /// The probe-read (JTAG) hardware ID, not the bench's self-reported one —
    /// `hardware_id`, unprefixed, is this suite's name for the probe/JTAG-read
    /// identity everywhere except `GET /dev-bench/hello` (decision 56).
    hardware_id: String,
    confirmed_at_utc_ms: u64,
    /// The instant *this* live check's hardware-ID compare passed — distinct
    /// from `confirmed_at_utc_ms` above, which names *enrolment* time and
    /// does not move on a re-check (`embarch-topology` decision 26;
    /// `embarch-core` decision below). Two `/validate` calls minutes or days
    /// apart used to come back with identical `confirmed_at_utc_ms`, which a
    /// caller reading it as freshness could mistake for a plausible, wrong
    /// answer in the safe-looking direction.
    validated_at_utc_ms: u64,
}

/// Mirrors `embarch_topology::hardware::TopologyMismatch`'s fields — a
/// separate response type, rather than serializing that struct directly, so
/// this endpoint's own JSON contract doesn't silently shift if that crate's
/// internal error type ever gains/renames a field (`EnrollProbeResponse`'s
/// own precedent for the same reasoning against `EnrolledBoard`).
///
/// `kind` is the field a caller branches on — never the leading words of
/// `reason` (`embarch-core` decision 59). `"not_attached"` (`live_hardware_id`
/// is `None`: nothing was compared, so this is not a mismatch at all) and
/// `"mismatch"` (`live_hardware_id` is `Some` and differs from
/// `recorded_hardware_id`) get opposite handling downstream
/// (`../../embarch-fleet/protocol.md`'s `.claude/leg.md`: one leaves a task
/// `open`, the other alerts a human) and must be tellable apart without
/// reading to the end of the sentence. `fix_it_url` is only meaningful for
/// `"mismatch"` — the fix for a detached probe is a USB cable, not the
/// Topology tab — so it is `None` on the `"not_attached"` arm.
///
/// **`"not_attached"` is deliberately still one value, not three, as of
/// `embarch-topology` decision 34 (`core/077`, considered and declined).**
/// That decision routed five more failure points — probe-open,
/// target-power, attach, core-select, hardware-ID-read — through the same
/// `raise()` path, each with `live_hardware_id: None`, so this arm now also
/// covers "the enrolled probe is physically attached but something failed
/// before a live ID could even be read," not only "not currently attached at
/// all." Both a real absence and a stuck-mid-open probe route to the exact
/// same downstream handling this comment already describes — neither is an
/// identity mismatch, both are non-destructive and worth retrying, and
/// `.claude/leg.md`'s "leave the task open" side, not its "alert a human"
/// side, applies to every one of the six causes. A fourth-of-a-kind
/// distinction (unplugged vs. busy/permission-denied vs. unpowered vs. wrong
/// chip name vs. …) would need a wire change here plus consumers in
/// `embarch-api`, `embarch-ui` and the user guide, for a set of causes that
/// already differ, in full, in `reason`'s own text — which every plain-text
/// path already relays verbatim and no caller in this suite currently
/// branches on structurally. See `decisions/surfaces.md` decision 59's
/// second amendment for the full reasoning and the one concrete gap this
/// left (`embarch-api`'s own "plug it in" phrasing), filed to that crate's
/// inbox rather than fixed here.
#[derive(Serialize)]
struct ValidateMismatchResponse {
    ok: bool,
    kind: &'static str,
    role: String,
    probe_serial: String,
    chip: String,
    recorded_hardware_id: String,
    live_hardware_id: Option<String>,
    reason: String,
    fix_it_url: Option<String>,
}

/// `live_hardware_id` is `None` exactly when nothing was compared — the
/// probe couldn't be opened at all, unplugged being the ordinary reason —
/// which is not a mismatch (`embarch-core` decision 59). Distinguished here
/// by a `kind` field and a different status, not by the wording of `reason`:
/// `503` ("try again once it's plugged in") for the absent case, `409` ("a
/// human must reconcile this") only when a live ID was actually read and
/// disagreed. `fix_it_url` — the Topology tab — only makes sense for the
/// latter; the fix for a detached probe is a USB cable.
fn classify_topology_mismatch(
    m: &embarch_topology::hardware::TopologyMismatch,
) -> (StatusCode, &'static str, Option<String>) {
    if m.live_hardware_id.is_none() {
        (StatusCode::SERVICE_UNAVAILABLE, "not_attached", None)
    } else {
        (StatusCode::CONFLICT, "mismatch", Some(m.fix_it_url.clone()))
    }
}

// route: POST /validate
async fn validate_handler(
    State(state): State<AppState>,
    Json(req): Json<ValidateRequest>,
) -> Result<Response, (StatusCode, String)> {
    validate_target(&req)?;
    let _guard = acquire_hw_lock(&state, "POST /validate").await?;

    let note = call_log::board_note();
    note.set(req.role.as_deref(), req.probe_serial.as_deref(), None);
    let result = tokio::task::spawn_blocking(move || match validate_target(&req)? {
        crate::live::Target::Role(role) => {
            if let Ok(Some(row)) = embarch_topology::hardware::find_enrolled_by_role(role) {
                note_board(&note, &row);
            }
            Ok(crate::probe_hold::around_role(role, || embarch_topology::hardware::validate_role_timed(role)))
        }
        crate::live::Target::Probe(probe) => {
            // `validate_serial_timed` refuses an unenrolled probe as plain
            // text; ask first, so it is the same `404` a role answers.
            let Some(row) = embarch_topology::hardware::find_enrolled_by_probe(probe).map_err(internal_err)? else {
                return Err((StatusCode::NOT_FOUND, format!("no board is enrolled on probe '{probe}'")));
            };
            note_board(&note, &row);
            Ok(crate::probe_hold::around(probe, crate::probe_hold::Use::Core, || {
                embarch_topology::hardware::validate_serial_timed(probe)
            }))
        }
    })
    .await
    .map_err(internal_err)??;

    match result {
        Ok(validation) => {
            let board = validation.board;
            Ok((
                StatusCode::OK,
                // Same reasoning as `/probes/enroll` above: a validation
                // that *passed* read an identity through a probe, so both
                // halves are present on the row it returns.
                Json(ValidateOkResponse {
                    ok: true,
                    role: board.role,
                    probe_serial: board.probe_serial.unwrap_or_default(),
                    chip: board.chip,
                    hardware_id: board.hardware_id.unwrap_or_default(),
                    confirmed_at_utc_ms: board.confirmed_at_utc_ms.unwrap_or_default(),
                    validated_at_utc_ms: validation.validated_at_utc_ms,
                }),
            )
                .into_response())
        }
        Err(e) => {
            // A topology mismatch is an expected, structured outcome of a
            // non-destructive check — not a Core failure — so it's a `409
            // Conflict` (matching `/study`'s own use of that status for "a
            // real, named condition the caller can act on"), with the full
            // structured fields as its JSON body, never collapsed into
            // plain-text `500` prose the way an unrelated I/O error still is
            // below.
            if let Some(m) = e.downcast_ref::<embarch_topology::hardware::TopologyMismatch>() {
                let msg = format!("{e:?}");
                tracing::info!("{msg}");
                let (status, kind, fix_it_url) = classify_topology_mismatch(m);
                return Ok((
                    status,
                    Json(ValidateMismatchResponse {
                        ok: false,
                        kind,
                        role: m.role.clone(),
                        probe_serial: m.probe_serial.clone(),
                        chip: m.chip.clone(),
                        recorded_hardware_id: m.recorded_hardware_id.clone(),
                        live_hardware_id: m.live_hardware_id.clone(),
                        reason: m.reason.clone(),
                        fix_it_url,
                    }),
                )
                    .into_response());
            }
            // No board enrolled under this role yet — an ordinary "not
            // configured" state (decision 28), not a Core
            // failure — `404`, matching `/dev-bench/port`'s own "unplugged
            // bench" posture.
            if e.downcast_ref::<embarch_topology::hardware::NotEnrolled>().is_some() {
                let msg = format!("{e:?}");
                tracing::info!("{msg}");
                return Err((StatusCode::NOT_FOUND, msg));
            }
            // The role names a board type but holds no probe (`embarch-ui`
            // decision 45), so there is nothing to read an identity
            // through. **Also a `404`, and deliberately not a `503`**: the
            // absent thing here is a *declaration*, not a cable, so
            // retrying changes nothing until a human binds a probe — which
            // is the same shape as the not-enrolled case above and a
            // different one from `not_attached`, where the declaration
            // exists and the hardware is missing.
            if e.downcast_ref::<embarch_topology::hardware::NoProbeBound>().is_some() {
                let msg = format!("{e:?}");
                tracing::info!("{msg}");
                return Err((StatusCode::NOT_FOUND, msg));
            }
            Err(internal_err(e))
        }
    }
}

// ---- GET /alerts --------------------------------------------------------

/// Recent topology-mismatch alerts from `embarch-topology`'s durable log
/// (`embarch_topology::hardware::recent_alerts`, decision 28) —
/// what a human (or an agent, after a `409` from `/validate` above) checks
/// to see the full mismatch history, not just the one that just happened.
/// Pure read of a local file, no hardware touched — no `hw_lock`, same
/// posture as `/probes/enrolled`/`/dev-bench/port`'s enumeration.
#[derive(Deserialize)]
struct AlertsQuery {
    #[serde(default = "default_alerts_limit")]
    limit: usize,
}

fn default_alerts_limit() -> usize {
    20
}

// route: GET /alerts
async fn alerts_handler(
    Query(q): Query<AlertsQuery>,
) -> Result<Json<Vec<embarch_topology::hardware::Alert>>, (StatusCode, String)> {
    let limit = q.limit;
    tokio::task::spawn_blocking(move || embarch_topology::hardware::recent_alerts(limit))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)
        .map(Json)
}

// ---- GET /logs/recent ---------------------------------------------------
//
// `embarch-ui` decision 7 (the Debug tab): backlog-on-open, mediated through
// Core rather than embarch-ui ever reading a logfile directly — Core can
// run on a different machine than whatever's asking (the whole reason
// `embarch-topology` exists). Reuses `logs.rs`'s existing
// daily-rolling-logfile logic (`main.rs`'s own `Logs` CLI subcommand shares
// it too) rather than a second, size-capped mechanism this decision
// originally proposed before noticing one already existed.
//
// `GET /logs/stream`, the live-tail counterpart `embarch-ui` decision 7 also
// built, was retired (`tasks/core/021`): `embarch-ui` decision 13 in that
// same file structurally
// excludes an SSE source by sharing one poll/diff loop across both log
// sources, nothing replaced it, and no caller anywhere ever used it. This
// route's own `logs::FollowState` poll-follow machinery went with it;
// `read_recent`/`tail_lines` below are unaffected. `decisions/logging.md`
// decision 44 (the hold-past-`\n` rule this route needed) is retired
// alongside it.

#[derive(Deserialize)]
struct LogsRecentQuery {
    #[serde(default = "default_logs_recent_tail")]
    tail: usize,
}

fn default_logs_recent_tail() -> usize {
    200
}

#[derive(Serialize)]
struct LogsRecentResponse {
    lines: Vec<String>,
}

/// Backlog on first open — the tail of Core's current daily log file, pure
/// local read, no hardware touched. `?tail=<n>` (default 200) is the one
/// knob; no level/component filtering server-side (`embarch-core` open.md's open
/// question, resolved this way: the client can filter/color client-side
/// from the same plain lines `tracing_subscriber`'s own formatter already
/// produces — reformatting Core's actual log output into structured JSON
/// just for this would be a real change to a foundational, already-
/// deployed piece of a live service, not something this decision needs).
// route: GET /logs/recent
async fn logs_recent_handler(
    Query(q): Query<LogsRecentQuery>,
) -> Result<Json<LogsRecentResponse>, (StatusCode, String)> {
    let tail = q.tail;
    let lines = tokio::task::spawn_blocking(move || logs::read_recent(tail))
        .await
        .map_err(internal_err)?
        .map_err(internal_err)?;
    Ok(Json(LogsRecentResponse { lines }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    fn board(role: &str, probe: &str) -> embarch_topology::hardware::EnrolledBoard {
        embarch_topology::hardware::EnrolledBoard {
            role: role.to_string(),
            name: String::new(),
            chip: "nrf54l15".to_string(),
            probe_serial: Some(probe.to_string()),
            hardware_id: Some("hw".to_string()),
            confirmed_at_utc_ms: Some(1),
            link_port_serial: None,
            link_port_interface: None,
        }
    }

    /// Decision 103: `POST /validate` takes exactly one of `role` and `probe_serial`, refused
    /// `400` otherwise, and a body naming only `role` (every caller before this) reads as before.
    #[test]
    fn validate_names_a_board_by_exactly_one_of_role_and_probe_serial() {
        let req = |body: &str| serde_json::from_str::<ValidateRequest>(body).unwrap();
        assert_eq!(validate_target(&req(r#"{"role":"dev-bench"}"#)).unwrap(), crate::live::Target::Role("dev-bench"));
        assert_eq!(validate_target(&req(r#"{"probe_serial":"0671FF"}"#)).unwrap(), crate::live::Target::Probe("0671FF"));
        let neither = validate_target(&req("{}")).unwrap_err();
        assert_eq!(neither.0, StatusCode::BAD_REQUEST);
        let both = validate_target(&req(r#"{"role":"dut","probe_serial":"0671FF"}"#)).unwrap_err();
        assert!(both.0 == StatusCode::BAD_REQUEST && both.1.contains("not both"), "{both:?}");
    }

    #[test]
    fn enroll_response_omits_vacated_fields_when_nothing_moved() {
        let v = serde_json::to_value(enroll_response(board("dut", "P1"), Default::default()))
            .unwrap();
        for k in ["displaced", "vacated", "vacated_kept"] {
            assert!(v.get(k).is_none(), "{k} must be absent: {v}");
        }
    }

    #[test]
    fn enroll_response_reports_role_to_role_vacated_row() {
        let up = embarch_topology::hardware::Upserted {
            displaced: Some(board("dut", "P2")),
            vacated: Some(board("dev-bench", "P1")),
            vacated_kept: true,
        };
        let v = serde_json::to_value(enroll_response(board("dut", "P1"), up)).unwrap();
        assert_eq!(v["role"], "dut");
        assert_eq!(v["vacated"]["role"], "dev-bench");
        assert_eq!(v["displaced"]["probe_serial"], "P2");
        assert_eq!(v["vacated_kept"], true);
    }

    #[tokio::test]
    async fn serial_log_over_the_duration_cap_is_a_bad_request_naming_both_numbers() {
        // No port is ever opened: the cap is checked before `hw_lock` is
        // even taken, so a nonexistent port name never gets far enough to
        // matter.
        let state = AppState::new("t".to_string());
        let q = SerialLogQuery {
            port: Some("COM_NONEXISTENT".to_string()),
            signal: None,
            baud: None,
            duration_ms: serial::MAX_DURATION_MS + 1,
            port_wait_ms: 0,
        };
        let err = serial_log_handler(State(state), Query(q)).await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains(&serial::MAX_DURATION_MS.to_string()));
        assert!(err.1.contains(&(serial::MAX_DURATION_MS + 1).to_string()));
    }

    fn slq(port: Option<&str>, signal: Option<&str>) -> SerialLogQuery {
        SerialLogQuery {
            port: port.map(String::from),
            signal: signal.map(String::from),
            baud: None,
            duration_ms: 100,
            port_wait_ms: 0,
        }
    }

    #[test]
    fn serial_log_both_or_neither_of_port_and_signal_is_a_bad_request_naming_both() {
        for q in [slq(Some("COM1"), Some("s")), slq(None, None)] {
            let e = check_serial_log(&q).unwrap_err();
            assert_eq!(e.0, StatusCode::BAD_REQUEST);
            assert!(e.1.contains("`port`") && e.1.contains("`signal`"), "{}", e.1);
        }
        assert!(check_serial_log(&slq(Some("COM1"), None)).is_ok());
        assert!(check_serial_log(&slq(None, Some("s"))).is_ok());
    }

    #[test]
    fn serial_log_port_wait_above_the_cap_is_a_bad_request() {
        let mut q = slq(None, Some("s"));
        q.port_wait_ms = crate::exchange::MAX_TIMEOUT_MS;
        assert!(check_serial_log(&q).is_ok());
        q.port_wait_ms += 1;
        let e = check_serial_log(&q).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        assert!(e.1.contains("port_wait_ms"));
    }

    #[tokio::test]
    async fn serial_log_signal_with_nothing_declared_is_404_naming_it() {
        // Reads the enrollment dir; an unlikely-to-exist name is undeclared on any machine.
        let state = AppState::new("t".to_string());
        let mut q = slq(None, Some("no-such-signal-zz9"));
        q.port_wait_ms = 0;
        let e = serial_log_handler(State(state), Query(q)).await.unwrap_err();
        assert_eq!(e.0, StatusCode::NOT_FOUND);
        assert!(e.1.contains("no-such-signal-zz9"));
    }

    fn link(direction: embarch_topology::hardware::SignalDirection, direct: bool) -> embarch_topology::hardware::SignalLink {
        use embarch_topology::hardware::Route;
        let route = if direct {
            Route::Direct { port_serial: "S".to_string(), interface: None }
        } else {
            Route::ViaDevBench { rx_pin: "P0".to_string(), tx_pin: "P1".to_string() }
        };
        embarch_topology::hardware::SignalLink {
            name: "s".to_string(),
            origin_role: "dut".to_string(),
            origin_board: None,
            direction,
            route,
            baud: None,
            safe_off: None,
        }
    }

    #[test]
    fn signal_readable_needs_a_direct_route_and_a_direction_toward_the_host() {
        use embarch_topology::hardware::SignalDirection::*;
        assert!(check_signal_readable("s", &link(DutToHost, true)).is_ok());
        assert!(check_signal_readable("s", &link(Bidirectional, true)).is_ok());
        let e = check_signal_readable("s", &link(HostToDut, true)).unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);
        assert!(e.1.contains("host-to-dut"));
        let e = check_signal_readable("s", &link(DutToHost, false)).unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);
        assert!(e.1.contains("via-dev-bench"));
    }

    #[test]
    fn serial_log_baud_override_wins_over_the_signals_own() {
        let mut l = link(embarch_topology::hardware::SignalDirection::DutToHost, true);
        l.baud = Some(921_600);
        assert_eq!(serial_log_signal_baud(None, &l), 921_600);
        assert_eq!(serial_log_signal_baud(Some(9600), &l), 9600);
    }

    #[tokio::test]
    async fn serial_log_at_the_duration_cap_is_unchanged() {
        // At-cap must not be rejected by the cap check itself; it fails
        // later, on the nonexistent port, which is the pre-existing
        // behavior this change must not disturb.
        let state = AppState::new("t".to_string());
        let q = SerialLogQuery {
            port: Some("COM_NONEXISTENT".to_string()),
            signal: None,
            baud: None,
            duration_ms: serial::MAX_DURATION_MS,
            port_wait_ms: 0,
        };
        let err = serial_log_handler(State(state), Query(q)).await.unwrap_err();
        // Not the cap's own message — it got past validation and failed
        // opening the port instead.
        assert_ne!(err.0, StatusCode::BAD_REQUEST);
    }

    // ---- decision 14: `503` naming the holder on `hw_lock` contention ------

    /// Real contention, not a mocked one: one task holds `hw_lock` (via
    /// `acquire_hw_lock` itself, the same path every handler uses) for
    /// longer than `HW_LOCK_WAIT_MS`, and a second call observes a `503`
    /// naming the first call's route as the holder. This is the test
    /// `tasks/core/013` calls for — decision 14 built, not merely typed.
    #[tokio::test]
    async fn a_second_caller_is_refused_503_naming_the_holder_under_real_contention() {
        let state = AppState::new("t".to_string());

        let holder_guard = acquire_hw_lock(&state, "POST /flash").await.expect("first caller must succeed uncontended");

        let contender_state = state.clone();
        let contender = tokio::spawn(async move { acquire_hw_lock(&contender_state, "POST /reset").await });

        // Hold past the contender's whole wait window before releasing —
        // this is what makes the contention real rather than a race that
        // might resolve either way.
        tokio::time::sleep(std::time::Duration::from_millis(HW_LOCK_WAIT_MS + 200)).await;
        drop(holder_guard);

        let err = contender.await.unwrap().expect_err("a held hw_lock must refuse, not queue silently");
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            err.1.contains("POST /flash"),
            "503 body must name the actual holder, not just say 'busy': {}",
            err.1
        );
    }

    /// The mirror case: once the holder releases, a fresh caller succeeds
    /// uncontended rather than being wedged by stale holder state left over
    /// from a previous guard — `HwGuard::drop` is what clears it.
    #[tokio::test]
    async fn hw_lock_is_free_again_once_the_holder_drops() {
        let state = AppState::new("t".to_string());

        let first = acquire_hw_lock(&state, "POST /flash").await.unwrap();
        drop(first);

        let second = acquire_hw_lock(&state, "POST /reset").await;
        assert!(second.is_ok(), "hw_lock must be free once the prior guard dropped");
    }

    /// Uncontended acquisitions never wait `HW_LOCK_WAIT_MS` — the common
    /// case this design is meant to stay cheap for.
    #[tokio::test]
    async fn an_uncontended_acquire_does_not_pay_the_wait_timeout() {
        let state = AppState::new("t".to_string());
        let started = std::time::Instant::now();
        let _guard = acquire_hw_lock(&state, "POST /flash").await.unwrap();
        assert!(started.elapsed() < std::time::Duration::from_millis(HW_LOCK_WAIT_MS));
    }

    /// Hand-built `multipart/form-data` body — no HTTP client needed, this
    /// exercises exactly what `/flash` actually parses (`embarch-api` decision 15's
    /// 2026-08-18 finding: `embarch-api` uploads bytes for a `WslHost`/
    /// `Remote` Core rather than sending a path it can't open).
    fn multipart_request(chip: &str, format: Option<&str>, firmware: &[u8]) -> Request {
        multipart_request_full(chip, format, None, firmware)
    }

    fn multipart_request_full(
        chip: &str,
        format: Option<&str>,
        base_address: Option<&str>,
        firmware: &[u8],
    ) -> Request {
        const BOUNDARY: &str = "embarch-core-test-boundary";
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"chip\"\r\n\r\n");
        body.extend_from_slice(chip.as_bytes());
        body.extend_from_slice(b"\r\n");

        if let Some(format) = format {
            body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(b"Content-Disposition: form-data; name=\"format\"\r\n\r\n");
            body.extend_from_slice(format.as_bytes());
            body.extend_from_slice(b"\r\n");
        }

        if let Some(base_address) = base_address {
            body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(b"Content-Disposition: form-data; name=\"base_address\"\r\n\r\n");
            body.extend_from_slice(base_address.as_bytes());
            body.extend_from_slice(b"\r\n");
        }

        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"firmware\"; filename=\"zephyr.hex\"\r\n\
              Content-Type: application/octet-stream\r\n\r\n",
        );
        body.extend_from_slice(firmware);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());

        HttpRequest::builder()
            .method("POST")
            .uri("/flash")
            .header(CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"))
            .body(Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn multipart_flash_args_round_trip_chip_format_and_firmware_bytes() {
        let request = multipart_request("nRF54L15", Some("hex"), b"fake firmware bytes");
        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let args = flash_args_from_multipart(multipart).await.unwrap();

        assert_eq!(args.chip, "nRF54L15");
        assert_eq!(args.format, "hex");
        assert_eq!(
            std::fs::read(&args.path).unwrap(),
            b"fake firmware bytes"
        );
        // The temp file must still exist while `_uploaded` is alive — this
        // is the exact property the flash handler depends on (read the
        // file during the blocking flash call, only then let it drop).
        assert!(args._uploaded.is_some());
    }

    #[tokio::test]
    async fn multipart_flash_args_default_format_when_omitted() {
        let request = multipart_request("nRF54L15", None, b"bytes");
        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let args = flash_args_from_multipart(multipart).await.unwrap();

        assert_eq!(args.format, "elf"); // default_format()
    }

    #[tokio::test]
    async fn multipart_flash_args_missing_chip_is_a_bad_request() {
        const BOUNDARY: &str = "b";
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"firmware\"; filename=\"x.hex\"\r\n\r\nbytes\r\n",
        );
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/flash")
            .header(CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"))
            .body(Body::from(body))
            .unwrap();

        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let err = flash_args_from_multipart(multipart).await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("chip"));
    }

    #[tokio::test]
    async fn multipart_flash_args_missing_firmware_part_is_a_bad_request() {
        const BOUNDARY: &str = "b";
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"chip\"\r\n\r\nnRF54L15\r\n");
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/flash")
            .header(CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"))
            .body(Body::from(body))
            .unwrap();

        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let err = flash_args_from_multipart(multipart).await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("firmware"));
    }

    /// A `POST /bootload` body: `fields` as text parts, then the `image` part.
    fn bootload_request(fields: &[(&str, &str)], image: &[u8]) -> HttpRequest<Body> {
        const BOUNDARY: &str = "b";
        let mut body = Vec::new();
        for (name, value) in fields {
            body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
        }
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"image\"; filename=\"zephyr.signed.bin\"\r\n\r\n",
        );
        body.extend_from_slice(image);
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        HttpRequest::builder()
            .method("POST")
            .uri("/bootload")
            .header(CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"))
            .header("authorization", "Bearer t")
            .body(Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn bootload_fields_parse_and_a_blank_one_counts_as_omitted() {
        let request = bootload_request(
            &[("entry_command", "mcuboot"), ("entry_line_ending", "crlf"), ("image_index", "1"), ("buffer_size", "1024")],
            b"img",
        );
        let plan = bootload_plan_from_multipart(Multipart::from_request(request, &()).await.unwrap()).await.unwrap();
        assert_eq!(plan.image, b"img");
        assert_eq!(plan.entry_command.as_deref(), Some("mcuboot"));
        assert_eq!(plan.line_ending, bootload::LineEnding::CrLf);
        assert_eq!(plan.image_index, 1);
        assert_eq!(plan.fragmentation, embarch_smp::Fragmentation::buffer_size(1024));

        let request = bootload_request(&[("entry_command", " "), ("buffer_size", "")], b"img");
        let plan = bootload_plan_from_multipart(Multipart::from_request(request, &()).await.unwrap()).await.unwrap();
        assert_eq!(plan.entry_command, None);
        assert_eq!(plan.fragmentation, embarch_smp::Fragmentation::default());

        for (field, value) in [("entry_line_ending", "nl"), ("buffer_size", "4"), ("image_index", "-1")] {
            let request = bootload_request(&[(field, value)], b"img");
            let err = bootload_plan_from_multipart(Multipart::from_request(request, &()).await.unwrap())
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "{field}={value}");
        }
    }

    /// Refused before `hw_lock`, before the declared ports are read, and so
    /// before anything could reach a device.
    #[tokio::test]
    async fn an_unsigned_image_is_refused_before_anything_is_touched() {
        use tower::ServiceExt as _;
        let state = AppState::new("t".to_string());
        let _held = state.hw_lock.clone().try_lock_owned().unwrap();
        let response = build_router(state).oneshot(bootload_request(&[], &[0u8; 512])).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("zephyr.signed.bin"), "{text}");
    }

    /// Decision 104: the route refuses every caller `409` naming the host study's
    /// `Instrument` step, even with `hw_lock` held and nothing declared, so no port is opened.
    #[tokio::test]
    async fn instrument_exchange_route_refuses_outside_a_run() {
        let state = AppState::new("t".to_string());
        let _held = state.hw_lock.clone().try_lock_owned().unwrap();
        let (status, body) = capture_call(&state, "POST", "/instruments/eload/exchange", r#"{"line":"VOLT?","query":true}"#).await;
        let refused = instrument_exchange_handler(axum::extract::Path("eload".into()), axum::Json(serde_json::json!({"line": "VOLT?"})))
            .await
            .unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT);
        assert!(refused.1.contains("`Instrument` step"), "{}", refused.1);
        // Through the router a lease may answer first; what it must never be is a success.
        assert!(!status.is_success(), "{status} {body}");
    }

    async fn capture_call(state: &AppState, method: &str, uri: &str, body: &str) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt as _;
        let request = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .header("authorization", "Bearer t")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = build_router(state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    /// Out-of-cap requests are refused before a signal is even looked up, and a capture's
    /// reads and stop never wait on `hw_lock` (decision 92).
    #[tokio::test]
    async fn capture_routes_refuse_bad_caps_and_never_take_hw_lock() {
        let state = AppState::new("t".to_string());
        let _held = state.hw_lock.clone().try_lock_owned().unwrap();
        for body in [r#"{"max_s":0}"#, r#"{"max_s":601}"#, r#"{"max_bytes":0}"#, r#"{"max_bytes":16777217}"#] {
            let (st, _) = capture_call(&state, "POST", "/signals/dut/capture", body).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        }
        assert_eq!(capture_call(&state, "GET", "/signals/dut/capture", "").await.0, StatusCode::NOT_FOUND);
        assert_eq!(capture_call(&state, "DELETE", "/signals/dut/capture", "").await.0, StatusCode::NOT_FOUND);

        let cap = crate::capture::start_fake(&state.captures, "dut", b"boot ok\n");
        let uri = format!("/signals/dut/capture?id={}", cap.id);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let body = loop {
            let (st, body) = capture_call(&state, "GET", &uri, "").await;
            assert_eq!(st, StatusCode::OK);
            if body["total_bytes"] == 8 {
                break body;
            }
            assert!(std::time::Instant::now() < end);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        assert_eq!(body["text"], "boot ok\n");
        assert_eq!(body["running"], true);
        // An id from an older capture is a 404 naming the current one.
        let (st, _) = capture_call(&state, "GET", "/signals/dut/capture?id=cap-0", "").await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let (st, body) = capture_call(&state, "DELETE", "/signals/dut/capture?after=5", "").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["state"], "stopped");
        assert_eq!(body["text"], "ok\n");
        assert_eq!(capture_call(&state, "GET", "/signals/dut/capture", "").await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_bootload_port_pair_one_port_could_match_both_of_is_a_bad_request() {
        use tower::ServiceExt as _;
        let state = AppState::new("t".to_string());
        let _held = state.hw_lock.clone().try_lock_owned().unwrap();
        let body = r#"{"app":{"vid":12259,"pid":4},"bootloader":{"vid":12259,"pid":4}}"#;
        let request = HttpRequest::builder()
            .method("PUT")
            .uri("/bootload/ports")
            .header(CONTENT_TYPE, "application/json")
            .header("authorization", "Bearer t")
            .body(Body::from(body))
            .unwrap();
        let response = build_router(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // base_address (decision 18): only meaningful for format = "bin", but parsed
    // the same way regardless of which format accompanies it — parsing is a
    // pure string→u64 concern, independent of hardware.rs's own decision to
    // ignore it for every format but Bin.

    #[tokio::test]
    async fn multipart_flash_args_base_address_hex() {
        let request = multipart_request_full("esp32c5", Some("bin"), Some("0x2000"), b"bytes");
        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let args = flash_args_from_multipart(multipart).await.unwrap();
        assert_eq!(args.base_address, Some(0x2000));
    }

    #[tokio::test]
    async fn multipart_flash_args_base_address_decimal() {
        let request = multipart_request_full("esp32c5", Some("bin"), Some("8192"), b"bytes");
        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let args = flash_args_from_multipart(multipart).await.unwrap();
        assert_eq!(args.base_address, Some(8192));
    }

    #[tokio::test]
    async fn multipart_flash_args_omitted_base_address_is_none() {
        let request = multipart_request_full("esp32c5", Some("bin"), None, b"bytes");
        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let args = flash_args_from_multipart(multipart).await.unwrap();
        assert_eq!(args.base_address, None);
    }

    #[tokio::test]
    async fn multipart_flash_args_invalid_base_address_is_a_bad_request() {
        let request = multipart_request_full("esp32c5", Some("bin"), Some("not-a-number"), b"bytes");
        let multipart = Multipart::from_request(request, &()).await.unwrap();
        let err = flash_args_from_multipart(multipart).await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("base_address"));
    }

    #[test]
    fn parse_base_address_accepts_hex_and_decimal() {
        assert_eq!(parse_base_address("0x2000").unwrap(), 0x2000);
        assert_eq!(parse_base_address("0X2000").unwrap(), 0x2000);
        assert_eq!(parse_base_address("8192").unwrap(), 8192);
    }

    #[test]
    fn parse_base_address_rejects_garbage() {
        let err = parse_base_address("not-a-number").unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("not-a-number"));
    }

    // ---- build_router requires the bearer token on every route ----
    //
    // `embarch-doc/embarch-core/spec.md` states every route requires
    // `Authorization: Bearer <token>`, "no exceptions" — there used to be
    // exactly one deliberate exemption (`GET /enroll`'s static page),
    // retired 2026-08-24 (`embarch-ui` decision 1).
    //
    // That invariant used to be checked by one hand-written test per route,
    // and the two lists drifted exactly as you would expect: on 2026-09-06,
    // twelve of the twenty-six registered paths had a test and fourteen —
    // including every `/study*` route, the newest surface — had none. So the
    // list is derived from `build_router`'s own source instead
    // (`embarch-doc/embarch-core/decisions/route-sweep.md` decision 42).
    // `every_registered_route_has_an_auth_case` fails when a
    // registered path has no row in `AUTH_CASES`, and the two sweeps below
    // drive every row through the real router with no token and with a wrong
    // one. Adding a route without adding its row is a test failure rather
    // than a silently open path.
    //
    // Nothing here touches hardware: `auth_middleware` is a `.layer` on the
    // whole router, so it rejects before axum routes the request at all and
    // no handler — probe, serial port or study — ever runs.

    use tower::ServiceExt as _;

    fn test_router() -> Router {
        build_router(AppState::new("test-token".to_string()))
    }

    /// The prefix a `build_router` registration line starts with. A `const`
    /// so that this file's own source contains the literal only here, on a
    /// line the scan below skips.
    const ROUTE_MARKER: &str = ".route(\"";

    /// One row per `(method, registered path, concrete URI)` that
    /// `build_router` wires up. The path is matched against the source; the
    /// URI is what actually gets sent, which is why the parameterised routes
    /// carry a substituted segment for `{study_id}` / `{name}`. A path with
    /// two methods gets two rows.
    const AUTH_CASES: &[(&str, &str, &str)] = &[
        ("GET", "/status", "/status"),
        ("POST", "/lease", "/lease"),
        ("GET", "/lease", "/lease"),
        ("PUT", "/lease", "/lease"),
        ("DELETE", "/lease", "/lease"),
        ("POST", "/flash", "/flash"),
        ("POST", "/reset", "/reset"),
        ("POST", "/bootload", "/bootload"),
        ("PUT", "/bootload/ports", "/bootload/ports"),
        ("GET", "/bootload/ports", "/bootload/ports"),
        ("DELETE", "/bootload/ports", "/bootload/ports"),
        ("GET", "/serial-log", "/serial-log"),
        ("GET", "/dev-bench/port", "/dev-bench/port"),
        ("GET", "/dev-bench/hello", "/dev-bench/hello"),
        ("POST", "/resolve-chip", "/resolve-chip"),
        ("POST", "/probes/enroll", "/probes/enroll"),
        ("GET", "/probes/enrolled", "/probes/enrolled"),
        ("DELETE", "/probes/enrolled/{role}", "/probes/enrolled/dut"),
        ("DELETE", "/probes/by-serial/{serial}", "/probes/by-serial/066DFF574885524867182407"),
        ("PUT", "/probes/enrolled/{role}/board", "/probes/enrolled/dut/board"),
        ("POST", "/dev-bench/link", "/dev-bench/link"),
        ("POST", "/signals", "/signals"),
        ("GET", "/signals", "/signals"),
        ("DELETE", "/signals/{name}", "/signals/outpost"),
        ("POST", "/signals/{name}/exchange", "/signals/console/exchange"),
        ("POST", "/signals/{name}/capture", "/signals/console/capture"),
        ("GET", "/signals/{name}/capture", "/signals/console/capture"),
        ("DELETE", "/signals/{name}/capture", "/signals/console/capture"),
        ("PUT", "/instruments", "/instruments"),
        ("GET", "/instruments", "/instruments"),
        ("DELETE", "/instruments/{name}", "/instruments/eload"),
        ("POST", "/instruments/{name}/exchange", "/instruments/eload/exchange"),
        ("POST", "/live/mem-read", "/live/mem-read"),
        ("POST", "/live/core-state", "/live/core-state"),
        ("GET", "/serial-ports", "/serial-ports"),
        ("POST", "/validate", "/validate"),
        ("GET", "/alerts", "/alerts"),
        ("GET", "/logs/recent", "/logs/recent"),
        ("GET", "/studies", "/studies"),
        ("POST", "/study", "/study"),
        ("POST", "/host-studies", "/host-studies"),
        ("POST", "/study/{study_id}/cancel", "/study/abc/cancel"),
        ("POST", "/study/{study_id}/prompt", "/study/abc/prompt"),
        ("GET", "/study/{study_id}/line-counts", "/study/abc/line-counts"),
        ("POST", "/study/{study_id}/line-counts", "/study/abc/line-counts"),
        ("GET", "/call-log", "/call-log"),
        ("PUT", "/call-log/quota", "/call-log/quota"),
        ("POST", "/definitions", "/definitions"),
        ("GET", "/definitions", "/definitions"),
        ("GET", "/definitions/{hash}", "/definitions/abc"),
        ("GET", "/suites", "/suites"),
        ("GET", "/confirmations/pending", "/confirmations/pending"),
        ("GET", "/confirmations/{hash}/card", "/confirmations/abc/card"),
        ("POST", "/confirmations", "/confirmations"),
        ("GET", "/statement", "/statement"),
        ("PUT", "/statement", "/statement"),
        ("GET", "/statement/card", "/statement/card"),
        ("POST", "/test-runs", "/test-runs"),
        ("GET", "/test-runs/{run_id}", "/test-runs/abc"),
        ("GET", "/test-runs/{run_id}/card", "/test-runs/abc/card"),
        ("POST", "/test-runs/{run_id}/go", "/test-runs/abc/go"),
        ("POST", "/test-runs/{run_id}/cancel", "/test-runs/abc/cancel"),
        ("POST", "/test-runs/{run_id}/resume", "/test-runs/abc/resume"),
        ("POST", "/test-runs/{run_id}/report-data", "/test-runs/abc/report-data"),
        ("POST", "/test-runs/{run_id}/publish", "/test-runs/abc/publish"),
        ("GET", "/test-runs/{run_id}/publish/{revision}/files/{*name}", "/test-runs/abc/publish/1/files/report-data.json"),
        ("PUT", "/test-runs/{run_id}/restore/{*name}", "/test-runs/abc/restore/run.json"),
        ("POST", "/manual-verdicts", "/manual-verdicts"),
        ("PUT", "/units/{unit_key}", "/units/DUT-1"),
        ("GET", "/units/{unit_key}", "/units/DUT-1"),
        ("PUT", "/person", "/person"),
        ("GET", "/person", "/person"),
        ("GET", "/run-log", "/run-log"),
        ("GET", "/study/{study_id}/log", "/study/abc/log"),
        ("POST", "/study/{study_id}/published", "/study/abc/published"),
        ("POST", "/study/{study_id}/discard", "/study/abc/discard"),
        ("POST", "/study/{study_id}/adopt", "/study/abc/adopt"),
        ("POST", "/study/{study_id}/report-data", "/study/abc/report-data"),
        ("POST", "/study/{study_id}/publish", "/study/abc/publish"),
        ("PUT", "/study/{study_id}/restore/{*name}", "/study/abc/restore/events.json"),
        ("GET", "/study/{study_id}/publish/{revision}/files/{*name}", "/study/abc/publish/1/files/report-data.json"),
        ("GET", "/study/{study_id}/measurements", "/study/abc/measurements"),
        ("GET", "/study/{study_id}", "/study/abc"),
        ("GET", "/study/{study_id}/events", "/study/abc/events"),
        ("GET", "/study/{study_id}/steps", "/study/abc/steps"),
        ("GET", "/study/{study_id}/streams", "/study/abc/streams"),
        ("GET", "/study/{study_id}/stream/{name}", "/study/abc/stream/power"),
        ("GET", "/study/{study_id}/stream/{name}/arrivals", "/study/abc/stream/power/arrivals"),
        ("GET", "/study/{study_id}/stream/{name}/load", "/study/abc/stream/power/load"),
    ];

    /// Every path `build_router` registers, read out of this file's own
    /// source. Reading the text is the only way in: axum exposes no route
    /// iterator, so a built `Router` cannot be asked what it serves.
    fn registered_route_paths() -> Vec<String> {
        let bare: Vec<usize> = include_str!("api.rs")
            .lines()
            .enumerate()
            .filter(|(_, l)| l.trim() == ".route(")
            .map(|(i, _)| i + 1)
            .collect();
        assert!(
            bare.is_empty(),
            "`.route(` at the end of a line (api.rs line(s) {bare:?}) is a registration \
             the scan cannot read: put the path on the same line (decision 42)."
        );
        include_str!("api.rs")
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with(ROUTE_MARKER))
            .map(|l| l[ROUTE_MARKER.len()..].split('"').next().unwrap().to_string())
            .collect()
    }

    /// The number of distinct `.route(` registration lines `build_router`
    /// carries — i.e. `registered_route_paths().len()`, **not**
    /// `AUTH_CASES.len()`: `/signals` is one `.route()` call chaining
    /// `.get()`/`.post()`, one line but two auth cases, so this number runs
    /// one behind that one. Hand-counted against
    /// `embarch-doc/embarch-core/interfaces.md`'s tables. **Not** derived by
    /// reading that file: this crate has no
    /// reliable relative path to it — the doc repo is a sibling checkout in
    /// the normal layout but a *different* worktree entirely under the
    /// fleet's one-branch-two-worktrees model (`embarch-fleet/protocol.md`
    /// §5), so a path that resolves for a human at a desk breaks under a
    /// worker's checkout with no signal beyond an `include_str!` compile
    /// error naming a path nobody touched (decision 46). A pinned literal,
    /// checked against the same source scan `AUTH_CASES` already relies on,
    /// catches the same drift `tasks/core/018` found without that cross-repo
    /// dependency.
    const DOCUMENTED_ROUTE_COUNT: usize = 77;

    #[test]
    fn registered_route_count_matches_the_count_documented_in_interfaces_md() {
        let registered = registered_route_paths();
        assert_eq!(
            registered.len(),
            DOCUMENTED_ROUTE_COUNT,
            "`build_router` now registers {} `.route(` lines; \
             `embarch-doc/embarch-core/interfaces.md` was last counted at \
             {DOCUMENTED_ROUTE_COUNT}. Add (or remove) the row there, then move \
             `DOCUMENTED_ROUTE_COUNT` to match in the same commit.",
            registered.len()
        );
    }

    #[test]
    fn every_registered_route_has_an_auth_case() {
        let registered = registered_route_paths();
        assert!(
            registered.len() > 20,
            "the scan for `{ROUTE_MARKER}` found {} route registrations, which is fewer \
             than `build_router` has ever had — the scan broke, not the router.",
            registered.len()
        );

        for path in &registered {
            assert!(
                AUTH_CASES.iter().any(|(_, p, _)| p == path),
                "`{path}` is registered in `build_router` but has no row in `AUTH_CASES`, \
                 so nothing asserts it requires the bearer token. Add the row — `spec.md` \
                 says every route requires it, no exceptions."
            );
        }

        for (_, path, _) in AUTH_CASES {
            assert!(
                registered.iter().any(|p| p == path),
                "`AUTH_CASES` covers `{path}`, which `build_router` no longer registers. \
                 Drop the row; a stale row is the same drift in the other direction."
            );
        }
    }

    #[tokio::test]
    async fn every_registered_route_rejects_a_missing_bearer_token() {
        for (method, path, uri) in AUTH_CASES {
            let response = test_router()
                .oneshot(
                    Request::builder()
                        .method(*method)
                        .uri(*uri)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path} (sent as {uri}) answered a request with no \
                 Authorization header"
            );
        }
    }

    #[tokio::test]
    async fn every_registered_route_rejects_a_wrong_bearer_token() {
        for (method, path, uri) in AUTH_CASES {
            let response = test_router()
                .oneshot(
                    Request::builder()
                        .method(*method)
                        .uri(*uri)
                        .header("authorization", "Bearer not-the-token")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path} (sent as {uri}) answered a request carrying the wrong \
                 bearer token"
            );
        }
    }

    // ---- the two tokens, and the scope each one records (decision 109) ----

    /// A one-route router behind the real `auth_middleware`, whose handler
    /// answers with the `Scope` extractor's value: what a later handler sees.
    fn scope_probe_router() -> Router {
        let state = AppState::new("agent-tok".to_string());
        // One line starting `Router::new()`: the route-sweep scan counts lines starting `.route("`.
        Router::new().route("/probe", get(|scope: crate::token_store::Scope| async move { scope.as_str() }))
            .layer(middleware::from_fn_with_state(state, auth_middleware))
    }

    async fn probe(bearer: Option<&str>) -> (StatusCode, String) {
        let mut b = Request::builder().uri("/probe");
        if let Some(t) = bearer {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let r = scope_probe_router().oneshot(b.body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let status = r.status();
        let body = axum::body::to_bytes(r.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    // ---- the setup window between two benches of a Test run (decision 139) ----

    async fn call(state: &AppState, method: &str, uri: &str, tok: &str) -> StatusCode {
        build_router(state.clone())
            .oneshot(Request::builder().method(method).uri(uri).header("authorization", format!("Bearer {tok}")).body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn the_setup_calls_are_admitted_with_either_token_only_while_the_window_is_open() {
        let state = AppState::new("test-token".to_string());
        *state.run_lock.lock().unwrap() = Some("r1".to_string());
        for tok in ["test-token", "person-test-token"] {
            assert_eq!(call(&state, "DELETE", "/signals/nosuch", tok).await, StatusCode::CONFLICT, "{tok} outside the window");
            assert_eq!(call(&state, "POST", "/flash", tok).await, StatusCode::CONFLICT);
        }
        *state.setup_window.lock().unwrap() = Some("r1".to_string());
        for tok in ["test-token", "person-test-token"] {
            assert_ne!(call(&state, "DELETE", "/signals/nosuch", tok).await, StatusCode::CONFLICT, "{tok} in the window");
            // Every other gated call stays refused.
            assert_eq!(call(&state, "POST", "/flash", tok).await, StatusCode::CONFLICT);
            assert_eq!(call(&state, "POST", "/reset", tok).await, StatusCode::CONFLICT);
        }
        let scopes: Vec<_> = state.run_log.lines().unwrap().into_iter().map(|l| l["entry"].clone()).filter(|e| e["type"] == "test_run_setup_call").map(|e| e["scope"].as_str().unwrap().to_string()).collect();
        assert_eq!(scopes, vec!["agent", "person"], "the agent's call is labelled the agent's");
        // A window left open for another run admits nothing.
        *state.setup_window.lock().unwrap() = Some("r2".to_string());
        assert_eq!(call(&state, "DELETE", "/signals/nosuch", "test-token").await, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn each_token_records_its_own_scope_and_neither_is_refused_by_it() {
        assert_eq!(probe(Some("agent-tok")).await, (StatusCode::OK, "agent".to_string()));
        assert_eq!(probe(Some("person-agent-tok")).await, (StatusCode::OK, "person".to_string()));
    }

    #[tokio::test]
    async fn a_call_with_neither_token_is_refused() {
        assert_eq!(probe(None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(probe(Some("nope")).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn both_tokens_reach_a_real_route() {
        // `GET /lease` with none live is 404: past auth, no hardware touched.
        for tok in ["test-token", "person-test-token"] {
            let r = test_router()
                .oneshot(
                    Request::builder()
                        .uri("/lease")
                        .header("authorization", format!("Bearer {tok}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{tok}");
        }
    }

    // ---- build_router wires every route to its intended handler ----
    //
    // The two sweeps above prove rejection: every route refuses an absent or
    // wrong token. They say nothing about *reach* — a route registered
    // against the wrong handler (a copy-paste in `build_router`, a path that
    // shadows another) is invisible to them and still reads green.
    // `embarch-core/open.md` named this gap directly.
    //
    // Closing it the way decision 42 closed the auth gap means never
    // hand-writing a second "route -> intended handler" table: that table is
    // exactly the thing a copy-paste bug would also get wrong, so it would
    // prove nothing. Instead each handler carries a `// route: METHOD path`
    // comment directly above its own definition — authored once, at the
    // handler, with no view of `build_router`'s `.route(...)` line for the
    // same handler. `registered_route_bindings` derives what `build_router`
    // actually wires from its source, `handler_declared_route` derives what
    // each handler believes it answers from *its* source, and the test below
    // requires the two to agree. Wiring a route to the wrong handler makes
    // them disagree and the failure names both sides.

    /// One `(method, path, handler_name)` triple per verb `build_router`
    /// wires to a handler, read out of this file's own `.route(...)` lines.
    /// A path with two chained verbs (`/signals`) yields two rows.
    /// `handler_name` keeps a leading `study::` where the source has one,
    /// since that is also how `handler_declared_route` picks the file to
    /// search.
    fn registered_route_bindings() -> Vec<(String, String, String)> {
        include_str!("api.rs")
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with(ROUTE_MARKER))
            .flat_map(|l| {
                // `l` looks like `.route("PATH", verb(handler)[.verb(handler)])`.
                let rest = &l[ROUTE_MARKER.len()..];
                let mut parts = rest.splitn(2, '"');
                let path = parts.next().unwrap().to_string();
                let after_quote = parts
                    .next()
                    .unwrap_or_else(|| panic!("`{l}` has no closing quote after its path"));
                let verbs_src = after_quote.trim_start_matches(',').trim();
                // Drop the one trailing `)` that closes `.route(...)` itself.
                let verbs_src = &verbs_src[..verbs_src.len() - 1];
                verbs_src
                    .split('.')
                    .map(str::trim)
                    .filter(|seg| !seg.is_empty())
                    .map(|seg| {
                        let open = seg
                            .find('(')
                            .unwrap_or_else(|| panic!("`{seg}` (from `{l}`) has no `(`"));
                        let method = seg[..open].to_uppercase();
                        let handler = seg[open + 1..seg.len() - 1].to_string();
                        (method, path.clone(), handler)
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The `(method, path)` a handler's own `// route: METHOD path` comment
    /// declares, read from directly above its `[pub] async fn NAME(` line in
    /// `api.rs` (bare name) or `study.rs` (`study::`-prefixed name) or `host_study.rs` (`host_study::`). `None`
    /// if the handler has no such comment immediately above its definition.
    fn handler_declared_route(handler_name: &str) -> Option<(String, String)> {
        let (source, bare_name) = match (
            handler_name.strip_prefix("study::"),
            handler_name.strip_prefix("host_study::"),
            handler_name.strip_prefix("run_log::"),
            handler_name.strip_prefix("publish::"),
        ) {
            _ if handler_name.starts_with("manual::") => (include_str!("manual.rs"), &handler_name["manual::".len()..]),
            _ if handler_name.starts_with("confirmations::") => (include_str!("confirmations.rs"), &handler_name["confirmations::".len()..]),
            _ if handler_name.starts_with("test_publish::") => (include_str!("test_publish.rs"), &handler_name["test_publish::".len()..]),
            _ if handler_name.starts_with("test_runs::") => (include_str!("test_runs.rs"), &handler_name["test_runs::".len()..]),
            (Some(stripped), _, _, _) => (include_str!("study.rs"), stripped),
            (_, Some(stripped), _, _) => (include_str!("host_study.rs"), stripped),
            (_, _, Some(stripped), _) => (include_str!("run_log.rs"), stripped),
            (_, _, _, Some(stripped)) => (include_str!("publish.rs"), stripped),
            _ => match handler_name.strip_prefix("call_log::") {
                Some(stripped) => (include_str!("call_log.rs"), stripped),
                None => (include_str!("api.rs"), handler_name),
            },
        };
        let lines: Vec<&str> = source.lines().collect();
        let fn_prefixes = [format!("async fn {bare_name}("), format!("pub async fn {bare_name}(")];
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if !fn_prefixes.iter().any(|p| trimmed.starts_with(p.as_str())) {
                continue;
            }
            let prev = lines.get(i.checked_sub(1)?)?.trim();
            let spec = prev.strip_prefix("// route: ")?;
            let mut it = spec.splitn(2, ' ');
            let method = it.next()?.to_string();
            let path = it.next()?.to_string();
            return Some((method, path));
        }
        None
    }

    #[test]
    fn every_registered_route_reaches_its_intended_handler() {
        let bindings = registered_route_bindings();
        assert!(
            bindings.len() > 20,
            "the scan for `{ROUTE_MARKER}` found {} verb/handler bindings, fewer than \
             `build_router` has ever had — the scan broke, not the router.",
            bindings.len()
        );

        for (method, path, handler) in &bindings {
            let (declared_method, declared_path) = handler_declared_route(handler)
                .unwrap_or_else(|| {
                    panic!(
                        "`{handler}` is wired to {method} {path} in `build_router` but carries \
                         no `// route: METHOD path` comment directly above its definition — add \
                         one so this check can prove the wiring instead of assuming it."
                    )
                });
            assert_eq!(
                (method.as_str(), path.as_str()),
                (declared_method.as_str(), declared_path.as_str()),
                "`build_router` wires {method} {path} to `{handler}`, but `{handler}`'s own \
                 `// route: {declared_method} {declared_path}` comment says it answers a \
                 different route — one of the two is wired to the wrong handler."
            );
        }
    }

    /// **The other half of a mirror no crate can see both sides of.**
    ///
    /// `embarch-core-client`'s `SignalLink` is a hand-maintained mirror of
    /// `embarch_topology::hardware::SignalLink` — it has to be, since the real
    /// type is behind that crate's `hardware` feature and pulling that in
    /// would link `probe-rs`/`serialport` into a client that deliberately
    /// never does. Nothing compiles both types, so the coupling is pinned from
    /// each side against this same literal;
    /// `embarch-core-client`'s `a_declared_signal_serializes_to_the_shape_core_parses`
    /// is the other assertion. If you change one, change both.
    #[test]
    fn the_signal_link_wire_shape_is_what_clients_send() {
        const SIGNAL_LINK_JSON: &str = concat!(
            r#"{"name":"outpost","origin_role":"dut","direction":"dut-to-host","#,
            r#""route":{"kind":"direct","port_serial":"ABC123"}}"#
        );

        let link: embarch_topology::hardware::SignalLink =
            serde_json::from_str(SIGNAL_LINK_JSON).expect("a client's POST /signals body parses");
        assert_eq!(link.name, "outpost");
        assert_eq!(link.origin_role, "dut");
        assert_eq!(link.direction, embarch_topology::hardware::SignalDirection::DutToHost);
        assert_eq!(
            link.route,
            embarch_topology::hardware::Route::Direct { port_serial: "ABC123".to_string(), interface: None }
        );
        assert_eq!(serde_json::to_string(&link).unwrap(), SIGNAL_LINK_JSON);
    }

    /// `embarch-topology` decision 46, amended by `suite/052`: a direct route may declare the
    /// interface carrying it, inside the route and only when declared, so the literal above is
    /// unchanged. `embarch-core-client`'s `a_declared_interface_rides_inside_the_direct_route`
    /// pins the same string from the client side.
    #[test]
    fn a_declared_interface_is_part_of_the_direct_route_on_the_wire() {
        const WITH_INTERFACE: &str = concat!(
            r#"{"name":"outpost","origin_role":"dut","direction":"dut-to-host","#,
            r#""route":{"kind":"direct","port_serial":"ABC123","interface":2}}"#
        );
        let link: embarch_topology::hardware::SignalLink =
            serde_json::from_str(WITH_INTERFACE).expect("a client's POST /signals body parses");
        assert_eq!(
            link.route,
            embarch_topology::hardware::Route::Direct { port_serial: "ABC123".to_string(), interface: Some(2) }
        );
        assert_eq!(serde_json::to_string(&link).unwrap(), WITH_INTERFACE);
    }

    #[tokio::test]
    async fn status_succeeds_with_the_correct_bearer_token() {
        let response = test_router()
            .oneshot(
                Request::builder()
                    .uri("/status")
                    .header("authorization", "Bearer test-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// The parameterised route (decision 30) is actually
    /// wired to `study::stream_data_handler`, not falling through to axum's
    /// own not-found — which is the difference this asserts, since an
    /// unrouted path with a valid token 404s too, just with an empty body.
    #[tokio::test]
    async fn stream_data_is_routed_to_the_handler_rather_than_the_fallback() {
        let response = test_router()
            .oneshot(
                Request::builder()
                    .uri("/study/0123456789abcdef0123456789abcdef/stream/power")
                    .header("authorization", "Bearer test-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("no captured streams"),
            "expected the handler's own 404, got: {body}"
        );
    }

    // ---- GET /status's serialized shape --------------------------------
    //
    // `interfaces.md`'s `/status` row is the published contract, and this
    // sub-project has shipped that row describing fields the code did not
    // emit (decision 13's own note: "the endpoint table described all three
    // fields as shipped for months when none were"). These two tests are
    // what makes that class of drift a test failure instead of a doc bug:
    // the key set is pinned exactly, so **adding** a field to the response
    // without editing the doc row fails just as loudly as removing one.

    #[test]
    fn status_response_serializes_exactly_the_documented_fields() {
        let json = serde_json::to_value(StatusResponse {
            status: "ok",
            probes: Vec::new(),
            study_designer_schema_version: 7,
            host_type_schema_version: 7,
            core_version: "9.9.9",
            binary_sha256: Some("a".repeat(64)),
            lease: None,
            last_images: Vec::new(),
            mode: "development",
            keyid: "k".repeat(64),
            study_in_flight: None,
            statement: serde_json::json!({ "stated": false }),
        })
        .unwrap();

        let mut keys: Vec<&str> = json
            .as_object()
            .expect("a struct serializes to an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "binary_sha256",
                "core_version",
                "host_type_schema_version",
                "keyid",
                "last_images",
                "lease",
                "mode",
                "probes",
                "statement",
                "status",
                "study_designer_schema_version",
                "study_in_flight",
            ],
            "GET /status's field set changed — update embarch-doc/embarch-core/interfaces.md's \
             /status row in the same commit"
        );
        assert_eq!(json["core_version"], "9.9.9");
        assert_eq!(json["host_type_schema_version"], json["study_designer_schema_version"]);
    }

    /// `mode`, `keyid` and `study_in_flight` (decision 129): the study id while
    /// one holds the lock, `null` otherwise and during the dev-bench hello.
    #[tokio::test]
    async fn status_carries_mode_keyid_and_the_study_in_flight() {
        let state = AppState::new("test-token".to_string());
        let keyid = state.sealer.key().keyid().to_string();
        let get = |state: AppState| async move {
            let response = build_router(state)
                .oneshot(Request::builder().uri("/status").header("authorization", "Bearer test-token").body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 256 * 1024).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        };
        let idle = get(state.clone()).await;
        assert_eq!(idle["mode"], "development");
        assert_eq!(idle["keyid"], keyid);
        assert!(idle["study_in_flight"].is_null());

        *state.study_lock.lock().unwrap() = Some(study::HELLO_HOLDER.to_string());
        assert!(get(state.clone()).await["study_in_flight"].is_null());
        *state.study_lock.lock().unwrap() = Some("study-abc".to_string());
        assert_eq!(get(state).await["study_in_flight"], "study-abc");
    }

    /// The served `core_version` is the compiled-in crate version, not a
    /// hand-maintained constant that could disagree with the binary — the
    /// property that makes the field worth trusting at all.
    #[tokio::test]
    async fn status_serves_this_binary_s_own_crate_version() {
        let response = test_router()
            .oneshot(
                Request::builder()
                    .uri("/status")
                    .header("authorization", "Bearer test-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["core_version"], env!("CARGO_PKG_VERSION"));
        assert!(
            body.get("contract_version").is_none(),
            "no hand-bumped contract_version is served (decision 13, amended \
             2026-09-03); if one is added, say so in interfaces.md"
        );
    }

    /// `binary_sha256` matches an independent SHA-256 of the same
    /// `std::env::current_exe()` bytes this test binary is running from —
    /// the property that makes the field worth trusting as "what bytes are
    /// running" (decision 67, decision 68).
    #[tokio::test]
    async fn status_serves_a_self_hash_of_its_own_binary() {
        let response = test_router()
            .oneshot(
                Request::builder()
                    .uri("/status")
                    .header("authorization", "Bearer test-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

        use sha2::{Digest, Sha256};
        let exe = std::env::current_exe().expect("test binary has a resolvable exe path");
        let bytes = std::fs::read(exe).expect("test binary's own exe is readable");
        let expected: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        assert_eq!(body["binary_sha256"], expected);
    }

    // ---- pinning `embarch_topology::hardware::{EnrolledBoard, Alert}` against
    // `embarch-api`'s hand-maintained mirror -------------------------------
    //
    // `embarch-api/crates/embarch-core-client/src/client.rs`'s
    // `EnrolledBoardResponse`/`AlertResponse` are hand-maintained mirrors of
    // these two real types (`GET /probes/enrolled` and `GET /alerts` above
    // serialise them verbatim). Only that client-side crate pinned its own
    // shape (`an_enrolled_board_round_trips_against_the_pinned_shape`,
    // `an_alert_round_trips_against_the_pinned_shape`) — nothing pinned the
    // real types against the same literal, so a field added here without a
    // matching client-side change would typecheck cleanly on both sides and
    // fail only against a live Core (`tasks/core/024`). These two tests use
    // the exact same JSON strings as those client-side tests; a copy, not a
    // shared constant, because the two crates don't share a dependency this
    // could live in without embarch-core depending on embarch-api or vice
    // versa — if the two literals below and the client-side ones you find by
    // searching for `ENROLLED_BOARD_RESPONSE_JSON`/`ALERT_RESPONSE_JSON` in
    // `embarch-api/crates/embarch-core-client/src/client.rs` ever disagree,
    // that disagreement (not just a red test here) is the finding.

    const ENROLLED_BOARD_RESPONSE_JSON: &str = concat!(
        r#"{"probe_serial":"ABC123","role":"dev-bench","name":"bench-nrf54l15dk","#,
        r#""chip":"nrf54l15","#,
        r#""hardware_id":"AAAA","confirmed_at_utc_ms":1725000000000,"#,
        r#""link_port_serial":"D607104","link_port_interface":2}"#
    );

    fn sample_enrolled_board() -> embarch_topology::hardware::EnrolledBoard {
        embarch_topology::hardware::EnrolledBoard {
            probe_serial: Some("ABC123".to_string()),
            role: "dev-bench".to_string(),
            name: "bench-nrf54l15dk".to_string(),
            chip: "nrf54l15".to_string(),
            hardware_id: Some("AAAA".to_string()),
            confirmed_at_utc_ms: Some(1725000000000),
            link_port_serial: Some("D607104".to_string()),
            link_port_interface: Some(2),
        }
    }

    /// A role outside the fixed pair is refused before any probe is
    /// touched — `embarch-ui` decision 44. The check sits after `hw_lock`
    /// and before `enroll`, so this drives the real router with no hardware
    /// attached and still reaches the refusal.
    #[tokio::test]
    async fn enrolling_under_a_board_name_instead_of_a_role_is_refused() {
        let response = test_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/probes/enroll")
                    .header("authorization", "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"role":"client-nucleo","chip":"STM32F407VG"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("client-nucleo"), "{body}");
        assert!(body.contains("dut"), "the refusal names the roles that do exist: {body}");
        assert!(body.contains("name"), "and says where a board name goes: {body}");
    }

    /// Decision 83: no role is a bench board, and a bench board must be
    /// named. Refused before `enroll`, so no hardware is needed to reach it.
    #[tokio::test]
    async fn enrolling_a_bench_board_without_a_name_is_refused() {
        for body in [r#"{"chip":"STM32G0B1VE"}"#, r#"{"role":"","chip":"STM32G0B1VE","name":" "}"#] {
            let response = test_router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/probes/enroll")
                        .header("authorization", "Bearer test-token")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            let text = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let text = String::from_utf8(text.to_vec()).unwrap();
            assert!(text.contains("bench board") && text.contains("name"), "{text}");
        }
    }

    /// Pins `embarch_topology::hardware::EnrolledBoard` against the same
    /// JSON `embarch-api`'s
    /// `an_enrolled_board_round_trips_against_the_pinned_shape` (client.rs)
    /// pins its own mirror type against — including `link_port_interface`,
    /// the field that silently dropped out of the mirror for a release
    /// (`embarch-topology` decision 20) before that test existed.
    #[test]
    fn enrolled_board_round_trips_against_the_client_s_pinned_shape() {
        assert_eq!(
            serde_json::to_string(&sample_enrolled_board()).unwrap(),
            ENROLLED_BOARD_RESPONSE_JSON
        );
        assert_eq!(
            serde_json::from_str::<embarch_topology::hardware::EnrolledBoard>(
                ENROLLED_BOARD_RESPONSE_JSON
            )
            .unwrap(),
            sample_enrolled_board()
        );
    }

    const ALERT_RESPONSE_JSON: &str = concat!(
        r#"{"id":"18f3a2-4242","occurred_at_utc_ms":1725000000000,"role":"dut","#,
        r#""probe_serial":"ABC123","chip":"nrf54l15","recorded_hardware_id":"AAAA","#,
        r#""live_hardware_id":"BBBB","reason":"hardware id mismatch"}"#
    );

    fn sample_alert() -> embarch_topology::hardware::Alert {
        embarch_topology::hardware::Alert {
            id: "18f3a2-4242".to_string(),
            occurred_at_utc_ms: 1725000000000,
            role: "dut".to_string(),
            probe_serial: "ABC123".to_string(),
            chip: "nrf54l15".to_string(),
            recorded_hardware_id: "AAAA".to_string(),
            live_hardware_id: Some("BBBB".to_string()),
            reason: "hardware id mismatch".to_string(),
        }
    }

    /// Pins `embarch_topology::hardware::Alert` against the same JSON
    /// `embarch-api`'s `an_alert_round_trips_against_the_pinned_shape`
    /// (client.rs) pins its own mirror type against.
    ///
    /// `Alert` (unlike `EnrolledBoard`) doesn't derive `PartialEq`, so the
    /// deserialize-then-compare half round-trips through `to_string` instead
    /// of a struct comparison — still asserts the same thing, that parsing
    /// `ALERT_RESPONSE_JSON` and re-serializing it reproduces the literal
    /// exactly.
    #[test]
    fn alert_round_trips_against_the_client_s_pinned_shape() {
        assert_eq!(serde_json::to_string(&sample_alert()).unwrap(), ALERT_RESPONSE_JSON);
        let parsed: embarch_topology::hardware::Alert =
            serde_json::from_str(ALERT_RESPONSE_JSON).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), ALERT_RESPONSE_JSON);
    }

    // ---- decision 59: not-attached is not a mismatch -----------------------

    fn sample_mismatch(live_hardware_id: Option<String>) -> embarch_topology::hardware::TopologyMismatch {
        embarch_topology::hardware::TopologyMismatch {
            role: "dev-bench".to_string(),
            probe_serial: "001057729826".to_string(),
            chip: "nRF54L15".to_string(),
            recorded_hardware_id: "6fcddc36cb781b71".to_string(),
            live_hardware_id,
            reason: "probe '001057729826' enrolled as role 'dev-bench' is not currently attached"
                .to_string(),
            fix_it_url: "http://127.0.0.1:4890/#topology".to_string(),
        }
    }

    /// The regression this whole task is about: a `live_hardware_id` of
    /// `None` — nothing was compared, the probe couldn't be opened — must
    /// come back as `kind: "not_attached"`, never `"mismatch"`, and without
    /// `fix_it_url` (a USB cable, not the Topology tab, is the fix).
    #[test]
    fn a_detached_probe_is_not_attached_not_a_mismatch() {
        let m = sample_mismatch(None);
        let (status, kind, fix_it_url) = classify_topology_mismatch(&m);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(kind, "not_attached");
        assert_eq!(fix_it_url, None);
    }

    /// A live readback that disagrees with the recorded ID — decision 22's
    /// own case — keeps the `mismatch` kind, the `409`, and `fix_it_url`.
    #[test]
    fn a_wrong_live_id_is_a_mismatch() {
        let m = sample_mismatch(Some("deadbeefdeadbeef".to_string()));
        let (status, kind, fix_it_url) = classify_topology_mismatch(&m);
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(kind, "mismatch");
        assert_eq!(fix_it_url, Some("http://127.0.0.1:4890/#topology".to_string()));
    }

    /// `flash`/`reset`'s plain-text path (`describe_topology_error`) must
    /// give the two conditions different lead words too, not just `/validate`'s
    /// JSON — this is the "other call sites" half of the task.
    #[test]
    fn flash_reset_path_leads_differ_between_not_attached_and_mismatch() {
        let not_attached = anyhow::Error::new(sample_mismatch(None));
        let (status, msg) = describe_topology_error(not_attached);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(msg.starts_with("probe unavailable for role"), "got: {msg}");
        assert!(!msg.contains("topology mismatch"), "got: {msg}");

        let mismatch = anyhow::Error::new(sample_mismatch(Some("deadbeefdeadbeef".to_string())));
        let (status, msg) = describe_topology_error(mismatch);
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(msg.starts_with("topology mismatch for role"), "got: {msg}");
    }

    fn enrolled(chip: &str) -> embarch_topology::hardware::EnrolledBoard {
        toml::from_str(&format!(
            "probe_serial = \"000001\"\nrole = \"dut\"\nname = \"nrf54l15dk\"\nchip = \"{chip}\"\n"
        ))
        .expect("an enrollment row with only the required fields parses")
    }

    /// `core/111`: a probe enrolled for chip A and asked for chip B is a `409` carrying topology's
    /// own text, through the same `.context(..)` wrapper `hardware::flash`/`reset` add, and is
    /// neither the `probe unavailable` nor the `topology mismatch` lead. An equal chip passes.
    #[test]
    fn a_requested_chip_that_differs_from_the_enrolled_one_is_its_own_refusal() {
        use anyhow::Context;
        let known = enrolled("nRF54L15_M33");
        assert!(embarch_topology::hardware::check_requested_chip(&known, " nrf54l15_m33 ").is_ok());
        let m = embarch_topology::hardware::check_requested_chip(&known, "STM32G0B1VE").unwrap_err();
        let text = m.to_string();
        let wrapped: anyhow::Result<()> =
            Err(anyhow::Error::new(m)).context("board-identity gate refused this flash");
        let (status, msg) = describe_topology_error(wrapped.unwrap_err());
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(msg, text);
        assert!(msg.starts_with("chip-mismatch:"), "got: {msg}");
        assert!(msg.contains("Nothing was attached"), "got: {msg}");
    }

    /// `core/077`: a probe found but stuck partway through opening it
    /// (`embarch-topology` decision 34's five new `raise()` sites) sets
    /// `live_hardware_id: None` exactly like true not-attached, so it must
    /// classify identically — `kind: "not_attached"`, `503`, no
    /// `fix_it_url` — and the plain-text lead must not claim "not attached"
    /// when `reason` says the probe *is* attached. This is the regression
    /// this task's own decision guards against: a lead that contradicts its
    /// own reason text.
    #[test]
    fn a_stuck_mid_open_probe_classifies_as_not_attached_without_contradicting_reason() {
        let stuck = embarch_topology::hardware::TopologyMismatch {
            role: "dev-bench".to_string(),
            probe_serial: "001057729826".to_string(),
            chip: "nRF54L15".to_string(),
            recorded_hardware_id: "6fcddc36cb781b71".to_string(),
            live_hardware_id: None,
            reason: "probe '001057729826' enrolled as role 'dev-bench' is attached but could not \
                      be opened (permission denied) — another process may be holding it, the OS \
                      may be denying permission, or it may be a half-wedged debug probe; close \
                      other tools that might have it open, or unplug and replug it, then retry"
                .to_string(),
            fix_it_url: "http://127.0.0.1:4890/#topology".to_string(),
        };
        let (status, kind, fix_it_url) = classify_topology_mismatch(&stuck);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(kind, "not_attached");
        assert_eq!(fix_it_url, None);

        let (status, msg) = describe_topology_error(anyhow::Error::new(stuck));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!msg.starts_with("probe not attached"), "lead must not contradict reason: {msg}");
        assert!(msg.contains("is attached but could not be opened"), "got: {msg}");
    }

    /// Decision 95: with a study in flight, every `LEASE_GATED` route but the study's cancel is
    /// refused `409` naming the study, the lease's own token included.
    #[tokio::test]
    async fn a_running_study_refuses_every_lease_gated_route_but_its_cancel() {
        let state = AppState::new("test-token".to_string());
        let router = build_router(state.clone());
        let (_, granted) = take(&router, "session-a", 60).await;
        let token = granted["token"].as_str().unwrap().to_string();
        *state.study_lock.lock().unwrap() = Some("study-abc".to_string());
        for (method, path) in lease::LEASE_GATED {
            let uri = AUTH_CASES.iter().find(|(m, p, _)| m == method && p == path).unwrap().2;
            let (status, text) = send(&router, method, uri, Some(&token), Some("{}")).await;
            if *path == "/study/{study_id}/cancel" {
                assert_ne!(status, StatusCode::CONFLICT, "{method} {uri} must be admitted: {text}");
            } else {
                assert_eq!(status, StatusCode::CONFLICT, "{method} {uri}: {text}");
                assert!(text.contains("study-abc"), "{method} {uri} must name the study: {text}");
            }
        }
        // Lease-open routes stay admitted, and the bench is the lease's again once the run ends.
        assert_ne!(send(&router, "GET", "/study/study-abc", Some(&token), None).await.0, StatusCode::CONFLICT);
        *state.study_lock.lock().unwrap() = None;
        assert_eq!(send(&router, "POST", "/reset", Some(&token), Some("{}")).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // ---- decision 93: the bench lease -------------------------------------
    //
    // Nothing here touches hardware. A gated route that is *admitted* is
    // sent a body its handler rejects before opening anything (`{}` on
    // `/reset` is a `422`), so "not 409" proves the lease let it through.

    /// A new route cannot be added without deciding whether a live lease
    /// gates it: every `AUTH_CASES` row is in exactly one of the two lists.
    #[test]
    fn every_route_is_either_lease_gated_or_lease_open() {
        for (method, path, _) in AUTH_CASES {
            let gated = lease::LEASE_GATED.iter().any(|(m, p)| m == method && p == path);
            let open = lease::LEASE_OPEN.iter().any(|(m, p)| m == method && p == path);
            assert!(
                gated ^ open,
                "{method} {path} must be in exactly one of `lease::LEASE_GATED` / `LEASE_OPEN` \
                 (gated: {gated}, open: {open}) — decide whether a live bench lease refuses it \
                 (decision 93)"
            );
        }
        for (method, path) in lease::LEASE_GATED.iter().chain(lease::LEASE_OPEN) {
            assert!(
                AUTH_CASES.iter().any(|(m, p, _)| m == method && p == path),
                "{method} {path} is in a lease list but is not a registered route"
            );
        }
    }

    /// Every `AUTH_CASES` route the agent's token reaches on a service Core; the rest are
    /// `token_store::PERSON_ROUTES` (decision 132).
    const AGENT_ROUTES: &[(&str, &str)] = &[
        ("GET", "/status"),
        ("POST", "/lease"),
        ("GET", "/lease"),
        ("PUT", "/lease"),
        ("DELETE", "/lease"),
        ("POST", "/flash"),
        ("POST", "/reset"),
        ("POST", "/bootload"),
        ("GET", "/bootload/ports"),
        ("GET", "/serial-log"),
        ("GET", "/dev-bench/port"),
        ("GET", "/dev-bench/hello"),
        ("POST", "/resolve-chip"),
        ("GET", "/probes/enrolled"),
        ("GET", "/signals"),
        ("POST", "/signals/{name}/exchange"),
        ("POST", "/signals/{name}/capture"),
        ("GET", "/signals/{name}/capture"),
        ("DELETE", "/signals/{name}/capture"),
        ("GET", "/instruments"),
        ("POST", "/instruments/{name}/exchange"),
        ("POST", "/live/mem-read"),
        ("POST", "/live/core-state"),
        ("GET", "/serial-ports"),
        ("POST", "/validate"),
        ("GET", "/alerts"),
        ("GET", "/logs/recent"),
        ("GET", "/studies"),
        ("POST", "/study"),
        ("POST", "/host-studies"),
        ("POST", "/study/{study_id}/cancel"),
        ("POST", "/study/{study_id}/prompt"),
        ("GET", "/study/{study_id}/line-counts"),
        ("POST", "/study/{study_id}/line-counts"),
        ("GET", "/call-log"),
        ("POST", "/definitions"),
        ("GET", "/definitions"),
        ("GET", "/definitions/{hash}"),
        ("GET", "/suites"),
        ("GET", "/confirmations/pending"),
        ("GET", "/statement"),
        ("POST", "/test-runs"),
        ("GET", "/test-runs/{run_id}"),
        ("GET", "/test-runs/{run_id}/card"),
        ("POST", "/test-runs/{run_id}/cancel"),
        ("POST", "/test-runs/{run_id}/resume"),
        ("POST", "/test-runs/{run_id}/report-data"),
        ("POST", "/test-runs/{run_id}/publish"),
        ("GET", "/test-runs/{run_id}/publish/{revision}/files/{*name}"),
        ("PUT", "/test-runs/{run_id}/restore/{*name}"),
        ("POST", "/manual-verdicts"),
        ("GET", "/units/{unit_key}"),
        ("GET", "/person"),
        ("GET", "/run-log"),
        ("GET", "/study/{study_id}/log"),
        ("POST", "/study/{study_id}/published"),
        ("POST", "/study/{study_id}/discard"),
        ("POST", "/study/{study_id}/adopt"),
        ("POST", "/study/{study_id}/report-data"),
        ("POST", "/study/{study_id}/publish"),
        ("PUT", "/study/{study_id}/restore/{*name}"),
        ("GET", "/study/{study_id}/publish/{revision}/files/{*name}"),
        ("GET", "/study/{study_id}/measurements"),
        ("GET", "/study/{study_id}"),
        ("GET", "/study/{study_id}/events"),
        ("GET", "/study/{study_id}/steps"),
        ("GET", "/study/{study_id}/streams"),
        ("GET", "/study/{study_id}/stream/{name}"),
        ("GET", "/study/{study_id}/stream/{name}/arrivals"),
        ("GET", "/study/{study_id}/stream/{name}/load"),
    ];

    /// A new route cannot be added without deciding whether it is the person's: every
    /// `AUTH_CASES` row is in exactly one of `PERSON_ROUTES` / `AGENT_ROUTES`.
    #[test]
    fn every_route_is_either_the_persons_or_the_agents() {
        use crate::token_store::{CONFIRMATION_ROUTES, DECLARATION_ROUTES, GO_ROUTES, PERSON_ROUTES, QUOTA_ROUTES, STATEMENT_ROUTES};
        for (method, path, _) in AUTH_CASES {
            let person = PERSON_ROUTES.iter().chain(CONFIRMATION_ROUTES).chain(GO_ROUTES).chain(DECLARATION_ROUTES).chain(QUOTA_ROUTES).chain(STATEMENT_ROUTES).any(|(m, p)| m == method && p == path);
            let agent = AGENT_ROUTES.iter().any(|(m, p)| m == method && p == path);
            assert!(
                person ^ agent,
                "{method} {path} must be in exactly one of `token_store::PERSON_ROUTES` / \
                 `AGENT_ROUTES` (person: {person}, agent: {agent}) — decide whether an attested \
                 Core takes it only from the person (decision 132)"
            );
        }
        for (method, path) in PERSON_ROUTES.iter().chain(CONFIRMATION_ROUTES).chain(GO_ROUTES).chain(DECLARATION_ROUTES).chain(QUOTA_ROUTES).chain(STATEMENT_ROUTES).chain(AGENT_ROUTES) {
            assert!(
                AUTH_CASES.iter().any(|(m, p, _)| m == method && p == path),
                "{method} {path} is in a scope list but is not a registered route"
            );
        }
    }

    /// Decision 132: on a service Core each person's route is `403` to the agent's token and
    /// names the person's surfaces; on a development Core it is served; the person's token
    /// is served in both. "Served" is anything but `401`/`403`: the empty body is rejected
    /// by the handler before it touches anything.
    #[tokio::test]
    async fn identity_routes_are_the_persons_on_a_service_core() {
        for service in [true, false] {
            let mut state = AppState::new("test-token".to_string());
            state.person_only = service;
            let router = build_router(state);
            for (method, path) in crate::token_store::PERSON_ROUTES {
                let uri = AUTH_CASES.iter().find(|(m, p, _)| m == method && p == path).unwrap().2;
                for (bearer, refused) in [("test-token", service), ("person-test-token", false)] {
                    let r = router
                        .clone()
                        .oneshot(
                            Request::builder()
                                .method(*method)
                                .uri(uri)
                                .header("authorization", format!("Bearer {bearer}"))
                                .body(axum::body::Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = r.status();
                    let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
                    if refused {
                        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} (service {service}, {bearer})");
                        assert!(String::from_utf8_lossy(&body).contains("embarch-ui"), "{method} {path}: the refusal names the person's surfaces");
                    } else {
                        assert!(
                            status != StatusCode::FORBIDDEN && status != StatusCode::UNAUTHORIZED,
                            "{method} {path} (service {service}, {bearer}) answered {status}"
                        );
                    }
                }
            }
        }
    }

    async fn send(
        router: &Router,
        method: &str,
        uri: &str,
        lease_token: Option<&str>,
        body: Option<&str>,
    ) -> (StatusCode, String) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", "Bearer test-token");
        if let Some(t) = lease_token {
            b = b.header(lease::LEASE_HEADER, t);
        }
        if body.is_some() {
            b = b.header("content-type", "application/json");
        }
        let req = b.body(axum::body::Body::from(body.unwrap_or("").to_string())).unwrap();
        let response = router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn take(router: &Router, holder: &str, ttl_s: u64) -> (StatusCode, serde_json::Value) {
        let body = format!(r#"{{"holder":"{holder}","purpose":"flash and probe","ttl_s":{ttl_s}}}"#);
        let (status, text) = send(router, "POST", "/lease", None, Some(&body)).await;
        (status, serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text)))
    }

    #[tokio::test]
    async fn no_lease_means_every_hardware_route_behaves_as_before() {
        let router = test_router();
        let (status, _) = send(&router, "POST", "/reset", None, Some("{}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "no lease held: the request reaches its handler");
    }

    #[tokio::test]
    async fn two_clients_a_live_lease_refuses_the_other_by_name() {
        let router = test_router();
        let (status, granted) = take(&router, "session-a", 60).await;
        assert_eq!(status, StatusCode::CREATED);
        let token = granted["token"].as_str().unwrap().to_string();

        // Client B, no token: refused 409 naming holder, purpose, start and expiry.
        for (method, uri) in [
            ("POST", "/reset"),
            ("POST", "/flash"),
            ("GET", "/serial-log"),
            ("POST", "/live/mem-read"),
            ("POST", "/live/core-state"),
            ("POST", "/validate"),
            ("POST", "/study"),
            ("POST", "/probes/enroll"),
            ("POST", "/signals/console/exchange"),
            ("POST", "/signals/console/capture"),
            ("DELETE", "/signals/console/capture"),
            ("POST", "/bootload"),
        ] {
            let (status, text) = send(&router, method, uri, None, Some("{}")).await;
            assert_eq!(status, StatusCode::CONFLICT, "{method} {uri}: {text}");
            for needle in [
                "session-a",
                "flash and probe",
                granted["started_at"].as_str().unwrap(),
                granted["expires_at"].as_str().unwrap(),
            ] {
                assert!(text.contains(needle), "{method} {uri} refusal must name {needle}: {text}");
            }
        }
        // ...and a wrong token is no better than none.
        let (status, _) = send(&router, "POST", "/reset", Some("not-it"), Some("{}")).await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Client A carries the token: the same request reaches its handler.
        let (status, _) = send(&router, "POST", "/reset", Some(&token), Some("{}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        // Reads and the record stay open to B.
        let (status, _) = send(&router, "GET", "/signals/console/capture", None, None).await;
        assert_ne!(status, StatusCode::CONFLICT);
        let (status, body) = send(&router, "GET", "/lease", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains(&token), "GET /lease must not leak the token");

        // B cannot take it, renew it, or release it.
        let (status, _) = take(&router, "session-b", 60).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(send(&router, "PUT", "/lease", None, Some("{}")).await.0, StatusCode::CONFLICT);
        assert_eq!(send(&router, "DELETE", "/lease", None, None).await.0, StatusCode::CONFLICT);

        // A renews, releases; B is then admitted and can take its own.
        let (status, text) = send(&router, "PUT", "/lease", Some(&token), Some(r#"{"ttl_s":120}"#)).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(send(&router, "DELETE", "/lease", Some(&token), None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(send(&router, "POST", "/reset", None, Some("{}")).await.0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(take(&router, "session-b", 60).await.0, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn an_expired_lease_frees_the_bench_with_no_human() {
        let router = test_router();
        assert_eq!(take(&router, "crashed", 1).await.0, StatusCode::CREATED);
        assert_eq!(send(&router, "POST", "/reset", None, Some("{}")).await.0, StatusCode::CONFLICT);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(
            send(&router, "POST", "/reset", None, Some("{}")).await.0,
            StatusCode::UNPROCESSABLE_ENTITY,
            "a crashed holder must not block the bench past its TTL"
        );
        assert_eq!(send(&router, "GET", "/lease", None, None).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn status_reports_the_lease_without_its_token() {
        let router = test_router();
        let (_, body) = send(&router, "GET", "/status", None, None).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(v["lease"].is_null());
        let (_, granted) = take(&router, "session-a", 60).await;
        let (_, body) = send(&router, "GET", "/status", None, None).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["lease"]["holder"], "session-a");
        assert!(!body.contains(granted["token"].as_str().unwrap()));
    }

    #[tokio::test]
    async fn take_validates_ttl_and_holder() {
        let router = test_router();
        assert_eq!(take(&router, "a", 0).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(take(&router, "a", lease::MAX_TTL_S + 1).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(take(&router, " ", 5).await.0, StatusCode::BAD_REQUEST);
    }

    // ---- EMB-472: the control port's USB identity ----

    fn fake_port(name: &str, vid: u16, pid: u16, serial: &str, interface: u8) -> serialport::SerialPortInfo {
        serialport::SerialPortInfo {
            port_name: name.to_string(),
            port_type: serialport::SerialPortType::UsbPort(serialport::UsbPortInfo {
                vid,
                pid,
                serial_number: Some(serial.to_string()),
                manufacturer: None,
                product: None,
                interface: Some(interface),
            }),
        }
    }

    #[test]
    fn a_link_request_clears_a_declared_serial_or_interface_and_refuses_set_with_clear() {
        let req: SetDevBenchLinkRequest = serde_json::from_str(r#"{"clear_serial":true}"#).unwrap();
        assert_eq!(link_fact_change("serial", req.serial, req.clear_serial), Ok(LinkFactChange::Clear));
        assert_eq!(link_fact_change("interface", req.interface, req.clear_interface), Ok(LinkFactChange::Leave));
        let req: SetDevBenchLinkRequest = serde_json::from_str(r#"{"clear_interface":true}"#).unwrap();
        assert_eq!(link_fact_change("interface", req.interface, req.clear_interface), Ok(LinkFactChange::Clear));
        assert_eq!(link_fact_change("serial", req.serial, req.clear_serial), Ok(LinkFactChange::Leave));
        let old: SetDevBenchLinkRequest = serde_json::from_str(r#"{"serial":"D1","interface":2}"#).unwrap();
        assert_eq!(
            link_fact_change("serial", old.serial, old.clear_serial),
            Ok(LinkFactChange::Set("D1".to_string()))
        );
        assert_eq!(link_fact_change("interface", old.interface, old.clear_interface), Ok(LinkFactChange::Set(2)));
        let both: SetDevBenchLinkRequest =
            serde_json::from_str(r#"{"serial":"D1","clear_serial":true,"interface":2,"clear_interface":true}"#).unwrap();
        assert!(link_fact_change("serial", both.serial, both.clear_serial).unwrap_err().contains("clear_serial"));
        assert!(link_fact_change("interface", both.interface, both.clear_interface).is_err());
    }

    #[test]
    fn a_link_request_without_control_port_fields_changes_nothing_there() {
        // A bench enrolled before the change posts `{serial, interface}` only.
        let req: SetDevBenchLinkRequest = serde_json::from_str(r#"{"serial":"D607104","interface":2}"#).unwrap();
        assert!(req.control_port.is_none() && !req.clear_control_port);
        assert_eq!(control_port_change(req.control_port, req.clear_control_port), Ok(ControlPortChange::Leave));
    }

    #[test]
    fn a_control_port_request_records_its_usb_identity_and_clearing_contradicts_it() {
        let req: SetDevBenchLinkRequest =
            serde_json::from_str(r#"{"control_port":{"vid":12259,"pid":256,"serial":"ABCD","interface":0}}"#).unwrap();
        let change = control_port_change(req.control_port, false).unwrap();
        assert_eq!(
            change,
            ControlPortChange::Record(embarch_topology::hardware::UsbPortId {
                vid: 0x2fe3,
                pid: 0x0100,
                serial: Some("ABCD".to_string()),
                interface: Some(0),
            })
        );
        let both: SetDevBenchLinkRequest =
            serde_json::from_str(r#"{"control_port":{"vid":1,"pid":2},"clear_control_port":true}"#).unwrap();
        assert!(control_port_change(both.control_port, both.clear_control_port).is_err());
    }

    /// Fake enumeration: one composite device (control, samples and SMP ports
    /// under one serial) beside a SEGGER J-Link. The recorded identity finds
    /// the control port and never the samples or SMP port; the J-Link is not
    /// what a native-USB bench is found by.
    #[test]
    fn a_bench_enrolled_with_a_usb_identity_is_found_by_it_and_not_by_its_sibling_ports() {
        use embarch_topology::hardware::{select_control_port, UsbPortId};
        let ports = vec![
            fake_port("COM3", 0x1366, 0x0105, "001057729826", 0),
            fake_port("COM10", 0x2fe3, 0x0100, "ABCD", 0),
            fake_port("COM11", 0x2fe3, 0x0100, "ABCD", 2),
            fake_port("COM12", 0x2fe3, 0x0100, "ABCD", 4),
        ];
        let id = |interface| UsbPortId { vid: 0x2fe3, pid: 0x0100, serial: Some("ABCD".into()), interface };
        assert_eq!(select_control_port(&ports, &id(Some(0))).unwrap().port_name, "COM10");
        assert_ne!(select_control_port(&ports, &id(Some(0))).unwrap().port_name, "COM11");
        // Without an interface, three ports match: refused, not guessed.
        assert!(select_control_port(&ports, &id(None)).is_err());
    }
}
