//! The HTTP API of SPEC §6.

use crate::body;
use crate::config::Config;
use crate::db::Db;
use crate::error::{Error, Result};
use crate::files::{Direction, Files};
use crate::hub::{Counted, News, SESSION_LIFETIME, Session, Sessions};
use crate::limit::{Client, Limiter, Network, PerAddress, client_address, lock};
use crate::page::{self, Page};
use crate::pairing::Pairing;
use crate::store::{self, Effect, Id};
use crate::util;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use bytes::Bytes;
use flectar_mail_sync_crypto::{
    self as crypto, GroupState, MIN_RECORD_CIPHERTEXT_BYTES, Op, OpKind, RECOVERY_ID, SignPublicKey,
};
use flectar_mail_sync_proto::{self as proto, ErrorCode};
use futures_util::stream;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::sync::CancellationToken;

const KIB: usize = 1024;
const MAX_RECORD_BYTES: u64 = 256 * KIB as u64;
const MAX_BATCH: u32 = 1000;
const MAX_PAGE: u32 = 1000;
const MAX_COMMIT_BYTES: usize = 8 * KIB * KIB;
/// The largest other body with a session, and without one.
const MAX_BODY: usize = 256 * KIB;
const MAX_OPEN_BODY: usize = 64 * KIB;
const MAX_WRAP_BYTES: usize = 4096;
const MAX_CHAIN: u64 = 1000;
const MAX_GROUP_FILES: u64 = 1000;
pub const FILE_LIFETIME: Duration = Duration::from_secs(60 * 24 * 60 * 60);
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(120);
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// How long a heavy request waits for its slot, and a body for its room.
const SLOT_WAIT: Duration = Duration::from_secs(10);
const MAX_IN_FLIGHT: usize = 1024;
const HEAVY_SLOTS: usize = 32;
/// KiB of commit bodies held in memory at once.
const BODY_KIB: usize = 128 * 1024;
/// Bodies above this are parsed off the async threads.
const LARGE_BODY: usize = 64 * KIB;

/// The address a connection comes from.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub IpAddr);

pub struct Limits {
    info: Limiter<Client>,
    create_group: Limiter<Client>,
    login: Limiter<Client>,
    pairing: Limiter<Client>,
    code: Limiter<Client>,
    code_miss_network: Limiter<Network>,
    code_miss_server: Limiter<()>,
    group: Limiter<i64>,
    append: Limiter<i64>,
    create_file: Limiter<i64>,
}

impl Default for Limits {
    fn default() -> Self {
        let seconds = Duration::from_secs;
        Self {
            info: Limiter::new(120, Duration::from_millis(250)),
            create_group: Limiter::new(5, seconds(4 * 60 * 60)),
            login: Limiter::new(40, seconds(5)),
            pairing: Limiter::new(60, seconds(2)),
            code: Limiter::new(5, seconds(30)),
            code_miss_network: Limiter::new(10, seconds(30)),
            code_miss_server: Limiter::new(120, Duration::from_millis(500)),
            group: Limiter::new(300, Duration::from_millis(100)),
            append: Limiter::new(30, seconds(60)),
            create_file: Limiter::new(20, seconds(60)),
        }
    }
}

impl Limits {
    fn purge(&self) {
        self.info.purge();
        self.create_group.purge();
        self.login.purge();
        self.pairing.purge();
        self.code.purge();
        self.code_miss_network.purge();
        self.code_miss_server.purge();
        self.group.purge();
        self.append.purge();
        self.create_file.purge();
    }
}

struct Challenge {
    nonce: [u8; 32],
    who: Who,
}

#[derive(Clone, Copy)]
enum Who {
    Device { group_id: Id, device_id: Id },
    Recovery { key: [u8; 32] },
}

pub struct App {
    pub config: Config,
    pub db: Db,
    pub sessions: Arc<Sessions>,
    pub files: Option<Arc<Files>>,
    pub shutdown: CancellationToken,
    info: Bytes,
    limits: Limits,
    challenges: Mutex<PerAddress<Challenge>>,
    pairing: Pairing,
    in_flight: Arc<AtomicUsize>,
    heavy: Arc<Semaphore>,
    bodies: Arc<Semaphore>,
    streams: Arc<AtomicUsize>,
    max_streams: usize,
    healthy: tokio::sync::Mutex<Option<Instant>>,
}

impl App {
    pub fn new(
        config: Config,
        db: Db,
        files: Option<Files>,
        max_streams: usize,
        shutdown: CancellationToken,
    ) -> std::result::Result<Self, String> {
        let info = proto::Info {
            server: "flectar-mail-sync".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            protocol_min: proto::PROTOCOL_VERSION,
            protocol_max: proto::PROTOCOL_VERSION,
            limits: proto::Limits {
                max_record_bytes: MAX_RECORD_BYTES,
                max_batch_records: MAX_BATCH,
                max_request_bytes: MAX_COMMIT_BYTES as u64,
                max_group_bytes: config.max_group_bytes,
                max_page_records: MAX_PAGE,
                max_devices: config.max_devices,
            },
            billing: None,
            files: files.is_some().then_some(proto::FilesInfo {
                max_file_bytes: config.max_file_bytes,
                max_group_file_bytes: config.max_group_file_bytes,
                ttl_seconds: FILE_LIFETIME.as_secs(),
            }),
        };
        let info = serde_json::to_vec(&info).map_err(|error| error.to_string())?;
        Ok(Self {
            config,
            db,
            sessions: Arc::default(),
            files: files.map(Arc::new),
            shutdown,
            info: info.into(),
            limits: Limits::default(),
            challenges: Mutex::new(PerAddress::new(64, 100_000)),
            pairing: Pairing::default(),
            in_flight: Arc::default(),
            heavy: Arc::new(Semaphore::new(HEAVY_SLOTS)),
            bodies: Arc::new(Semaphore::new(BODY_KIB)),
            streams: Arc::default(),
            max_streams,
            healthy: tokio::sync::Mutex::default(),
        })
    }

    /// Forget what expired.
    pub fn purge(&self) {
        self.sessions.purge();
        self.limits.purge();
        self.pairing.purge();
        lock(&self.challenges).purge();
    }

    fn disk_low(&self) -> bool {
        util::disk_low(self.config.database_dir(), self.config.min_free_bytes)
    }

    fn files(&self) -> Result<&Arc<Files>> {
        self.files
            .as_ref()
            .ok_or_else(|| Error::not_found("this server stores no files"))
    }
}

type Shared = State<Arc<App>>;

pub fn router(app: Arc<App>, page: Page) -> Router {
    let group = Router::new()
        .route("/commit", post(commit))
        .route("/changes", get(changes))
        .route("/events", get(events))
        .route("/ops", get(ops).post(append))
        .route("/wrap", get(wrap))
        .route("/billing", get(billing))
        .route("/files", post(create_file))
        .route("/files/{id}", get(file_link).delete(delete_file))
        .route("/files/{id}/complete", post(complete_file));
    Router::new()
        .route("/", get(page::page).with_state(page))
        .route("/font.woff2", get(page::font))
        .route("/healthz", get(healthz))
        .route("/v1/info", get(info))
        .route("/v1/groups", post(create_group))
        .route("/v1/auth/challenge", post(challenge))
        .route("/v1/auth/session", post(session))
        .nest("/v1/groups/{group}", group)
        .route("/v1/pairing", post(create_pairing))
        .route("/v1/pairing/codes/{code}", get(pairing_code))
        .route("/v1/pairing/{slot}", axum::routing::delete(delete_pairing))
        .route("/v1/pairing/{slot}/messages", get(pairing_messages))
        .route(
            "/v1/pairing/{slot}/messages/{index}",
            put(put_pairing_message),
        )
        .route("/v1/file-data/{token}", get(download).put(upload))
        .fallback(async || Error::not_found("no such address"))
        .method_not_allowed_fallback(async || {
            Error::new(
                StatusCode::METHOD_NOT_ALLOWED,
                ErrorCode::BadRequest,
                "that method does not work here",
            )
        })
        // Every handler reads its body with a limit of its own.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(Arc::clone(&app), around))
        .with_state(app)
}

/// What every request gets: a client address, a deadline and safe headers,
/// unless its answer has its own.
async fn around(State(app): Shared, mut request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<Peer>()
        .map_or(crate::limit::NO_PEER, |peer| peer.0);
    let forwarded = request
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .flat_map(|value| value.to_str().unwrap_or("").rsplit(','));
    let client = client_address(peer, forwarded, &app.config.trusted_proxies);
    request.extensions_mut().insert(Client::from(client));
    let path = request.uri().path();
    let limit = Duration::from_secs(if path.starts_with("/v1/file-data/") {
        600
    } else if path.ends_with("/commit") {
        120
    } else {
        30
    });
    let mut response = tokio::time::timeout(limit, next.run(request))
        .await
        .unwrap_or_else(|_| Error::timeout().into_response());
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

pub fn json(status: StatusCode, value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => json_body(status, Body::from(body)),
        Err(error) => {
            tracing::error!(%error, "could not write an answer");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn json_body(status: StatusCode, body: Body) -> Response {
    let json = [(header::CONTENT_TYPE, "application/json")];
    (status, json, body).into_response()
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| Error::bad_request("the request body is malformed"))
}

async fn read_json<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<T> {
    parse(&body::read(headers, body, limit).await?)
}

fn take<K: std::hash::Hash + Eq>(limiter: &Limiter<K>, key: K) -> Result<()> {
    limiter.take(key).map_err(Error::rate_limited)
}

// ---- Sessions -------------------------------------------------------------

/// A request's session, counted as in flight until dropped.
struct Access {
    session: Arc<Session>,
    _group_slot: Counted,
}

fn authorise(app: &App, headers: &HeaderMap, group: &str) -> Result<Access> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .ok_or_else(Error::unauthorized)?;
    let session = app.sessions.find(token)?;
    if util::path_id(group) != Some(session.group_id) {
        return Err(Error::forbidden("the session belongs to another group"));
    }
    if session.hub.deleted.load(Ordering::Acquire) {
        return Err(Error::group_deleted());
    }
    take(&app.limits.group, session.gid)?;
    let _group_slot = Counted::take(&session.hub.in_flight, session.max_in_flight)
        .ok_or_else(|| Error::rate_limited(1))?;
    Ok(Access {
        session,
        _group_slot,
    })
}

impl Access {
    fn device(&self) -> Result<Id> {
        self.session
            .device
            .ok_or_else(|| Error::forbidden("recovery may only read the chain and add a device"))
    }
}

fn in_flight(app: &App) -> Result<Counted> {
    Counted::take(&app.in_flight, MAX_IN_FLIGHT).ok_or_else(|| Error::rate_limited(1))
}

/// Wait for one of the slots for heavy requests: the group's, then ours.
async fn heavy(app: &App, session: &Session) -> Result<[OwnedSemaphorePermit; 2]> {
    let slots = async {
        let group = Arc::clone(&session.hub.heavy).acquire_owned().await;
        let server = Arc::clone(&app.heavy).acquire_owned().await;
        Ok([
            group.map_err(Error::internal)?,
            server.map_err(Error::internal)?,
        ])
    };
    tokio::time::timeout(SLOT_WAIT, slots)
        .await
        .map_err(|_| Error::rate_limited(5))?
}

async fn challenge(
    State(app): Shared,
    client: axum::Extension<Client>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    take(&app.limits.login, *client)?;
    let request: proto::ChallengeRequest = read_json(&headers, body, MAX_OPEN_BODY).await?;
    let malformed = || Error::bad_request("name a group and a device, or a recovery key");
    let who = match (
        request.group_id,
        request.device_id,
        request.recovery_public_key,
    ) {
        (Some(group_id), Some(device_id), None) => Who::Device {
            group_id: group_id.to_array().ok_or_else(malformed)?,
            device_id: device_id
                .to_array()
                .filter(|id| *id != RECOVERY_ID)
                .ok_or_else(malformed)?,
        },
        (None, None, Some(key)) => Who::Recovery {
            key: key.to_array().ok_or_else(malformed)?,
        },
        _ => return Err(malformed()),
    };
    let id: Id = util::random()?;
    let nonce: [u8; 32] = util::random()?;
    lock(&app.challenges).insert(
        *client,
        id,
        Instant::now() + CHALLENGE_LIFETIME,
        Challenge { nonce, who },
    );
    Ok(json(
        StatusCode::OK,
        &proto::Challenge {
            challenge_id: id.into(),
            nonce: nonce.into(),
            expires_at: util::now_ms() + CHALLENGE_LIFETIME.as_millis() as i64,
        },
    ))
}

async fn session(
    State(app): Shared,
    client: axum::Extension<Client>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    take(&app.limits.login, *client)?;
    let request: proto::SessionRequest = read_json(&headers, body, MAX_OPEN_BODY).await?;
    let challenge = request
        .challenge_id
        .to_array()
        .and_then(|id| lock(&app.challenges).take(&id))
        .ok_or_else(|| {
            Error::new(
                StatusCode::UNAUTHORIZED,
                ErrorCode::ChallengeExpired,
                "the challenge expired or was used",
            )
        })?;
    let signature = request.signature.as_slice();
    // A membership change between the check and the session's opening could
    // let a removed device in, so then the check is done again.
    for _ in 0..8 {
        let generation = app.sessions.generation();
        let (group, device, devices) = login(&app, &challenge, signature).await?;
        let Some(token) = app.sessions.open(generation, &group, device, devices)? else {
            continue;
        };
        let now = util::now_ms();
        if device.is_some() && now - group.last_login > util::DAY_MS {
            let gid = group.gid;
            app.db
                .write(move |conn| store::touch(conn, gid, now), |()| {})
                .await?;
        }
        return Ok(json(
            StatusCode::OK,
            &proto::Session {
                token,
                expires_at: now + SESSION_LIFETIME.as_millis() as i64,
                group_id: group.group_id.into(),
            },
        ));
    }
    Err(Error::rate_limited(1))
}

/// Check a login's signature. Refusals say no more than SPEC §6.4 allows.
async fn login(
    app: &App,
    challenge: &Challenge,
    signature: &[u8],
) -> Result<(store::Group, Option<Id>, u32)> {
    let verify = |key: &[u8; 32], group_id: &Id, device_id: &Id| {
        SignPublicKey::from_bytes(key).is_ok_and(|key| {
            crypto::verify_auth(
                &key,
                &app.config.public_url,
                group_id,
                device_id,
                &challenge.nonce,
                signature,
            )
            .is_ok()
        })
    };
    match challenge.who {
        Who::Recovery { key } => {
            // Checked before the lookup: only the key's holder gets that far.
            if !verify(&key, &RECOVERY_ID, &RECOVERY_ID) {
                return Err(Error::device_unknown());
            }
            let (group, devices) = app
                .db
                .read(move |conn| {
                    let group = store::group_by_recovery(conn, &key)?;
                    let gid = group.as_ref().map_or(0, |group| group.gid);
                    Ok((group, store::device_count(conn, gid)?))
                })
                .await?;
            Ok((group.ok_or_else(Error::device_unknown)?, None, devices))
        }
        Who::Device {
            group_id,
            device_id,
        } => {
            let (group, deleted, device, devices) = app
                .db
                .read(move |conn| {
                    let group = store::group_by_id(conn, &group_id)?;
                    let gid = group.as_ref().map_or(0, |group| group.gid);
                    Ok((
                        group,
                        store::is_deleted(conn, &group_id)?,
                        store::device(conn, gid, &device_id)?,
                        store::device_count(conn, gid)?,
                    ))
                })
                .await?;
            if deleted {
                return Err(Error::group_deleted());
            }
            // An unknown device costs as much time as a known one.
            let (key, removed) = device.unwrap_or((*DUMMY_KEY, false));
            let valid = verify(&key, &group_id, &device_id);
            match (group, device) {
                (Some(_), Some(_)) if valid && removed => Err(Error::new(
                    StatusCode::FORBIDDEN,
                    ErrorCode::DeviceRemoved,
                    "the device was removed from its group",
                )),
                (Some(group), Some(_)) if valid => Ok((group, Some(device_id), devices)),
                _ => Err(Error::device_unknown()),
            }
        }
    }
}

/// The Ed25519 base point: a valid key nobody logs in with, because its
/// device is unknown whatever the signature says.
static DUMMY_KEY: &[u8; 32] = &{
    let mut key = [0x66; 32];
    key[0] = 0x58;
    key
};

// ---- Groups and their chain -------------------------------------------------

async fn info(State(app): Shared, client: axum::Extension<Client>) -> Result<Response> {
    take(&app.limits.info, *client)?;
    Ok(json_body(StatusCode::OK, Body::from(app.info.clone())))
}

async fn healthz(State(app): Shared) -> Result<&'static str> {
    // One look per second does for however many ask.
    let mut checked = app.healthy.lock().await;
    if checked.is_none_or(|at| at.elapsed() > Duration::from_secs(1)) {
        app.db
            .read(|conn| {
                Ok(conn.query_row(
                    "SELECT count(*) FROM (SELECT 1 FROM groups LIMIT 1)",
                    [],
                    |_| Ok(()),
                )?)
            })
            .await?;
        *checked = Some(Instant::now());
    }
    Ok("ok")
}

/// Check the shape of signatures, returning them joined.
fn join_signatures(signatures: &[proto::Bytes], count: usize) -> Result<Vec<u8>> {
    if signatures.len() != count || signatures.iter().any(|signature| signature.len() != 64) {
        return Err(Error::bad_request("wrong number or size of signatures"));
    }
    Ok(signatures
        .iter()
        .flat_map(|signature| &signature.0)
        .copied()
        .collect())
}

/// Check that wraps are for `allowed` targets only, each once, and that none
/// of `required` is missing.
fn check_wraps(
    wraps: Vec<proto::Wrap>,
    required: &[Id],
    allowed: &[Id],
) -> Result<Vec<(Id, Vec<u8>)>> {
    let mut checked: Vec<(Id, Vec<u8>)> = Vec::with_capacity(wraps.len());
    for wrap in wraps {
        let target = wrap
            .target
            .to_array()
            .filter(|target| allowed.contains(target))
            .filter(|target| checked.iter().all(|(seen, _)| seen != target))
            .ok_or_else(|| Error::bad_request("a wrap this operation does not take"))?;
        if wrap.ciphertext.is_empty() {
            return Err(Error::bad_request("a wrap is empty"));
        }
        if wrap.ciphertext.len() > MAX_WRAP_BYTES {
            return Err(Error::too_large("a wrap is too large"));
        }
        checked.push((target, wrap.ciphertext.0));
    }
    if required
        .iter()
        .any(|id| checked.iter().all(|(target, _)| target != id))
    {
        return Err(Error::bad_request("a required wrap is missing"));
    }
    Ok(checked)
}

fn refused_op(error: impl std::fmt::Display) -> Error {
    Error::bad_request(format!("the operation was refused: {error}"))
}

async fn create_group(
    State(app): Shared,
    client: axum::Extension<Client>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    take(&app.limits.create_group, *client)?;
    let request: proto::CreateGroup = read_json(&headers, body, MAX_OPEN_BODY).await?;
    let signatures = join_signatures(&request.signatures, 2)?;
    let op = request.op.0;
    let borrowed: Vec<&[u8]> = signatures.chunks(64).collect();
    let (state, genesis) = GroupState::from_genesis(&op, &borrowed).map_err(refused_op)?;
    let OpKind::Genesis(kind) = genesis.kind else {
        return Err(Error::bad_request("a group starts with its genesis"));
    };
    let device_id = kind.device.device_id;
    let wraps = check_wraps(request.wraps, &[RECOVERY_ID], &[RECOVERY_ID, device_id])?;
    if app.disk_low() {
        return Err(Error::server_full());
    }
    let new = store::NewGroup {
        group_id: state.group_id,
        recovery_key: kind.recovery_sign_public_key,
        device_id,
        device_key: kind.device.sign_public_key,
        head_hash: state.head_hash,
        op,
        signatures,
        wraps,
    };
    let max_groups = app.config.max_groups;
    app.db
        .write(
            move |conn| store::create_group(conn, &new, max_groups, util::now_ms()),
            |()| {},
        )
        .await?;
    Ok(json(
        StatusCode::CREATED,
        &proto::GroupCreated {
            group_id: state.group_id.into(),
            high_seq: 0,
        },
    ))
}

async fn append(
    State(app): Shared,
    Path(group): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    let _in_flight = in_flight(&app)?;
    let session = &access.session;
    let gid = session.gid;
    take(&app.limits.append, gid)?;
    let request: proto::AppendOp = read_json(&headers, body, MAX_BODY).await?;
    let op = Op::decode(request.op.as_slice()).map_err(refused_op)?;
    if op.group_id != session.group_id {
        return Err(Error::bad_request("the operation names another group"));
    }
    if session.device.is_none() && !matches!(op.kind, OpKind::AddDevice(..)) {
        return Err(Error::forbidden("recovery may only add a device"));
    }
    let signatures = join_signatures(&request.signatures, 1)?;
    let heavy = heavy(&app, session).await?;
    let index = op.index;
    let (stored, devices, chain) = app
        .db
        .read(move |conn| {
            let stored = store::group(conn, gid)?;
            if index <= stored.head_index {
                return Err(Error::conflict("the chain moved on"));
            }
            if index != stored.head_index + 1 {
                return Err(Error::bad_request("the operation skips an index"));
            }
            Ok((
                stored,
                store::device_count(conn, gid)?,
                store::chain(conn, gid)?,
            ))
        })
        .await?;
    let config = &app.config;
    let (max_devices, max_group_bytes) = (config.max_devices, config.max_group_bytes);
    // Replaying checks every signature of the chain, which takes a while.
    let checked = tokio::task::spawn_blocking(move || {
        let _heavy = heavy;
        check_append(
            request,
            signatures,
            &stored,
            devices,
            &chain,
            max_devices,
            max_group_bytes,
        )
    })
    .await
    .map_err(Error::internal)??;
    let (append, epoch) = checked;
    let sessions = Arc::clone(&app.sessions);
    let files = app.files.clone();
    let runtime = tokio::runtime::Handle::current();
    app.db
        .write(
            move |conn| {
                let removed_files = store::append(conn, gid, &append)?;
                Ok((append.effect, removed_files))
            },
            move |(effect, removed_files)| {
                sessions.appended(gid, index);
                match effect {
                    Effect::RemoveDevice { id } => sessions.end(gid, Some(*id)),
                    Effect::ResetRecovery { .. } => sessions.end(gid, None),
                    Effect::DeleteGroup => sessions.group_deleted(gid),
                    _ => {}
                }
                if let Some(files) = files.filter(|_| !removed_files.is_empty()) {
                    let ids = removed_files.clone();
                    runtime.spawn(async move { files.remove(ids).await });
                }
            },
        )
        .await?;
    Ok(json(
        StatusCode::OK,
        &proto::Appended {
            head_index: index,
            epoch,
        },
    ))
}

/// Replay the chain and check the operation against it and our limits.
fn check_append(
    request: proto::AppendOp,
    signatures: Vec<u8>,
    stored: &store::Group,
    devices: u32,
    chain: &[(Vec<u8>, Vec<u8>)],
    max_devices: u32,
    max_group_bytes: u64,
) -> Result<(store::Append, u64)> {
    let mut state = GroupState::replay(
        chain
            .iter()
            .map(|(op, signatures)| (op.as_slice(), signatures.chunks(64).collect())),
    )
    .map_err(|error| Error::internal(format!("a stored chain does not replay: {error}")))?;
    let rotation_due = state.rotation_due;
    let op = state
        .apply(request.op.as_slice(), &[&signatures])
        .map_err(refused_op)?;
    // What a group may always do, or it could not get rid of a device.
    let vital = match op.kind {
        OpKind::RemoveDevice(_) | OpKind::DeleteGroup(_) => true,
        OpKind::Rotate(_) => rotation_due,
        _ => false,
    };
    if !vital && op.index >= MAX_CHAIN {
        return Err(Error::new(
            StatusCode::INSUFFICIENT_STORAGE,
            ErrorCode::ChainFull,
            "the group's chain is full",
        ));
    }
    let (effect, required, allowed) = match &op.kind {
        OpKind::Genesis(_) => return Err(Error::bad_request("the group has its genesis already")),
        OpKind::AddDevice(add) => {
            if devices >= max_devices {
                return Err(Error::quota("the group has as many devices as allowed"));
            }
            let effect = Effect::AddDevice {
                id: add.device.device_id,
                key: add.device.sign_public_key,
            };
            (effect, vec![], vec![add.device.device_id])
        }
        OpKind::RemoveDevice(remove) => (
            Effect::RemoveDevice {
                id: remove.device_id,
            },
            vec![],
            vec![],
        ),
        OpKind::Rotate(_) => {
            let mut targets: Vec<Id> = state.devices.keys().copied().collect();
            targets.push(RECOVERY_ID);
            (
                Effect::Rotate { epoch: state.epoch },
                targets.clone(),
                targets,
            )
        }
        OpKind::ResetRecovery(_) => {
            let key = state.recovery_sign_public_key;
            (Effect::ResetRecovery { key }, vec![], vec![RECOVERY_ID])
        }
        OpKind::MoveServer(_) => (Effect::None, vec![], vec![]),
        OpKind::DeleteGroup(_) => (Effect::DeleteGroup, vec![], vec![]),
    };
    let exempt = vital || matches!(op.kind, OpKind::ResetRecovery(_));
    let append = store::Append {
        index: op.index,
        prev_hash: stored.head_hash,
        hash: state.head_hash,
        wraps: check_wraps(request.wraps, &required, &allowed)?,
        op: request.op.0,
        signatures,
        effect,
        max_bytes: (!exempt).then_some(max_group_bytes),
    };
    Ok((append, state.epoch))
}

async fn wrap(
    State(app): Shared,
    Path(group): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    let _in_flight = in_flight(&app)?;
    let gid = access.session.gid;
    let target = access.session.device.unwrap_or(RECOVERY_ID);
    let (epoch, wrap) = app
        .db
        .read(move |conn| {
            Ok((
                store::group(conn, gid)?.epoch,
                store::wrap(conn, gid, &target)?,
            ))
        })
        .await?;
    let ciphertext = wrap.ok_or_else(|| Error::not_found("no wrap for this device"))?;
    Ok(json(
        StatusCode::OK,
        &proto::CurrentWrap {
            epoch,
            ciphertext: ciphertext.into(),
        },
    ))
}

async fn billing(
    State(app): Shared,
    Path(group): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    authorise(&app, &headers, &group)?.device()?;
    Ok(json(StatusCode::OK, &proto::Billing::free()))
}

// ---- Records --------------------------------------------------------------

async fn commit(
    State(app): Shared,
    Path(group): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    let device = access.device()?;
    let session = &access.session;
    let gid = session.gid;
    let length = body::content_length(&headers).ok_or_else(body::length_required)?;
    if length > MAX_COMMIT_BYTES as u64 {
        return Err(Error::too_large("the request body is too large"));
    }
    let kib = length.div_ceil(KIB as u64).max(1) as u32;
    let room = async {
        let group = Arc::clone(&session.hub.bodies)
            .acquire_many_owned(kib)
            .await;
        let server = Arc::clone(&app.bodies).acquire_many_owned(kib).await;
        Ok::<_, Error>((
            group.map_err(Error::internal)?,
            server.map_err(Error::internal)?,
        ))
    };
    let room = tokio::time::timeout(SLOT_WAIT, room)
        .await
        .map_err(|_| Error::rate_limited(5))??;
    let body = body::read(&headers, body, MAX_COMMIT_BYTES).await?;
    let _in_flight = in_flight(&app)?;
    let heavy = heavy(&app, session).await?;
    let items = if body.len() > LARGE_BODY {
        tokio::task::spawn_blocking(move || check_items(&body))
            .await
            .map_err(Error::internal)??
    } else {
        check_items(&body)?
    };
    if items.iter().any(|item| item.put.is_some()) && app.disk_low() {
        return Err(Error::server_full());
    }
    let sessions = Arc::clone(&app.sessions);
    let max_bytes = app.config.max_group_bytes;
    let (before, ids) = app
        .db
        .write(
            move |conn| {
                // Held until stored, even if the request ends before.
                let _held = (room, heavy);
                let before = store::commit(conn, gid, &device, &items, max_bytes, util::now_ms())?;
                let ids: Vec<Id> = items.iter().map(|item| item.record_id).collect();
                Ok((before, ids))
            },
            move |(before, ids)| sessions.committed(gid, before + ids.len() as u64),
        )
        .await?;
    Ok(json(
        StatusCode::OK,
        &proto::CommitResponse {
            high_seq: before + ids.len() as u64,
            results: (before + 1..)
                .zip(ids)
                .map(|(seq, id)| proto::Committed {
                    record_id: id.into(),
                    seq,
                })
                .collect(),
        },
    ))
}

fn check_items(body: &[u8]) -> Result<Vec<store::Item>> {
    let request: proto::CommitRequest = parse(body)?;
    if request.items.len() > MAX_BATCH as usize {
        return Err(Error::too_large("too many records in one commit"));
    }
    let mut seen = HashSet::with_capacity(request.items.len());
    request
        .items
        .into_iter()
        .map(|item| {
            let put = match item.change(MAX_RECORD_BYTES) {
                Err(proto::ItemError::Invalid(message)) => return Err(Error::bad_request(message)),
                Err(proto::ItemError::TooLarge) => {
                    return Err(Error::too_large("a record is too large"));
                }
                Ok(proto::Change::Delete) if item.expected_seq == 0 => {
                    return Err(Error::bad_request(
                        "a deletion needs the record's expectedSeq",
                    ));
                }
                Ok(proto::Change::Delete) => None,
                Ok(proto::Change::Put { ciphertext, .. })
                    if ciphertext.len() < MIN_RECORD_CIPHERTEXT_BYTES =>
                {
                    return Err(Error::bad_request(
                        "a ciphertext is shorter than any record's",
                    ));
                }
                Ok(proto::Change::Put {
                    tag, epoch, nonce, ..
                }) => {
                    let malformed = |_| Error::bad_request("malformed record");
                    Some((
                        tag.try_into().map_err(malformed)?,
                        epoch,
                        nonce.try_into().map_err(malformed)?,
                    ))
                }
            };
            let record_id: Id = item
                .record_id
                .to_array()
                .filter(|id| seen.insert(*id))
                .ok_or_else(|| Error::bad_request("a record appears twice"))?;
            Ok(store::Item {
                record_id,
                expected_seq: item.expected_seq,
                put: put.map(|(tag, epoch, nonce)| store::Put {
                    tag,
                    epoch,
                    nonce,
                    ciphertext: item.ciphertext.unwrap_or_default().0,
                }),
            })
        })
        .collect()
}

#[derive(serde::Deserialize)]
struct PageQuery {
    #[serde(default)]
    since: u64,
    limit: Option<u32>,
}

type PageOf = Query<PageQuery>;

fn query<T>(
    query: std::result::Result<Query<T>, axum::extract::rejection::QueryRejection>,
) -> Result<T> {
    query
        .map(|Query(query)| query)
        .map_err(|_| Error::bad_request("the query is malformed"))
}

async fn page(
    app: Arc<App>,
    access: Access,
    read: impl FnOnce(&rusqlite::Connection, i64) -> Result<Vec<u8>> + Send + 'static,
) -> Result<Response> {
    let in_flight = in_flight(&app)?;
    let heavy = heavy(&app, &access.session).await?;
    let gid = access.session.gid;
    let page = app.db.read(move |conn| read(conn, gid)).await?;
    // The request counts, and holds its slots, until its page is sent.
    let held = (in_flight, access, heavy);
    Ok(json_body(StatusCode::OK, body::page(page, held)))
}

async fn changes(
    State(app): Shared,
    Path(group): Path<String>,
    range: std::result::Result<PageOf, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    access.device()?;
    let PageQuery { since, limit } = query(range)?;
    let limit = limit.unwrap_or(MAX_PAGE).clamp(1, MAX_PAGE);
    page(app, access, move |conn, gid| {
        store::changes_page(conn, gid, since, limit)
    })
    .await
}

async fn ops(
    State(app): Shared,
    Path(group): Path<String>,
    range: std::result::Result<PageOf, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    let PageQuery { since, .. } = query(range)?;
    page(app, access, move |conn, gid| {
        store::ops_page(conn, gid, since, MAX_PAGE)
    })
    .await
}

// ---- Events ---------------------------------------------------------------

struct Events {
    news: watch::Receiver<News>,
    /// What the client was told last.
    told: News,
    first: bool,
    shutdown: CancellationToken,
    // Keeps the hub alive for as long as someone listens.
    _session: Arc<Session>,
    _slots: [Counted; 2],
}

async fn events(
    State(app): Shared,
    Path(group): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    access.device()?;
    let _in_flight = in_flight(&app)?;
    let session = Arc::clone(&access.session);
    let busy = || Error::rate_limited(30);
    let slots = [
        Counted::take(&session.hub.streams, session.max_streams).ok_or_else(busy)?,
        Counted::take(&app.streams, app.max_streams).ok_or_else(busy)?,
    ];
    let news = session.hub.news.subscribe();
    let ended = news.borrow().ended;
    // If the device was removed before we subscribed, its session is gone by
    // now; if it is removed later, `ended` goes up.
    if !app.sessions.is_open(&session) {
        return Err(Error::unauthorized());
    }
    let gid = session.gid;
    let stored = app.db.read(move |conn| store::group(conn, gid)).await?;
    let events = Events {
        news,
        told: News {
            high_seq: stored.high_seq,
            head_index: stored.head_index,
            ended,
        },
        first: true,
        shutdown: app.shutdown.clone(),
        _session: session,
        _slots: slots,
    };
    let stream = stream::unfold(events, |mut events| async move {
        let text = events.next().await?;
        Some((Ok::<_, std::convert::Infallible>(text), events))
    });
    Ok((
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

impl Events {
    async fn next(&mut self) -> Option<String> {
        if std::mem::take(&mut self.first) {
            return Some(seq_event(self.told.high_seq));
        }
        let keep_alive = tokio::time::Instant::now() + KEEP_ALIVE;
        loop {
            let news = *self.news.borrow_and_update();
            let mut text = String::new();
            if news.high_seq > self.told.high_seq {
                self.told.high_seq = news.high_seq;
                text += &seq_event(news.high_seq);
            }
            while self.told.head_index < news.head_index {
                self.told.head_index += 1;
                text += &format!(
                    "event: chain\ndata: {{\"headIndex\":{}}}\n\n",
                    self.told.head_index
                );
            }
            if !text.is_empty() {
                return Some(text);
            }
            if news.ended != self.told.ended {
                return None;
            }
            tokio::select! {
                changed = self.news.changed() => changed.ok()?,
                () = self.shutdown.cancelled() => return None,
                () = tokio::time::sleep_until(keep_alive) => return Some(":\n\n".into()),
            }
        }
    }
}

fn seq_event(high_seq: u64) -> String {
    format!("event: seq\ndata: {{\"highSeq\":{high_seq}}}\n\n")
}

// ---- Pairing ----------------------------------------------------------------

fn slot_id(text: &str) -> Result<Id> {
    util::path_id(text).ok_or_else(|| Error::not_found("no such pairing"))
}

async fn create_pairing(
    State(app): Shared,
    client: axum::Extension<Client>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    take(&app.limits.pairing, *client)?;
    let request: proto::CreatePairing = read_json(&headers, body, MAX_OPEN_BODY).await?;
    let created = app.pairing.create(*client, request.code)?;
    Ok(json(
        StatusCode::CREATED,
        &proto::PairingCreated {
            slot_id: created.slot_id.into(),
            code: created.code,
            expires_at: created.expires_at,
        },
    ))
}

async fn pairing_code(
    State(app): Shared,
    client: axum::Extension<Client>,
    Path(code): Path<String>,
) -> Result<Response> {
    let limits = &app.limits;
    take(&limits.code, *client)?;
    let network = client.network();
    limits
        .code_miss_network
        .peek(&network)
        .and_then(|()| limits.code_miss_server.peek(&()))
        .map_err(Error::rate_limited)?;
    let Some(slot_id) = app.pairing.redeem(&code) else {
        let _ = limits.code_miss_network.take(network);
        let _ = limits.code_miss_server.take(());
        return Err(Error::not_found("no such code"));
    };
    Ok(json(
        StatusCode::OK,
        &proto::PairingSlot {
            slot_id: slot_id.into(),
        },
    ))
}

async fn put_pairing_message(
    State(app): Shared,
    client: axum::Extension<Client>,
    Path((slot, index)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode> {
    take(&app.limits.pairing, *client)?;
    let slot = slot_id(&slot)?;
    let index = index
        .parse()
        .map_err(|_| Error::bad_request("the message index is not a number"))?;
    let request: proto::PutPairingMessage = read_json(&headers, body, MAX_OPEN_BODY).await?;
    Ok(match app.pairing.put(&slot, index, request.message.0)? {
        true => StatusCode::CREATED,
        false => StatusCode::OK,
    })
}

#[derive(serde::Deserialize)]
struct WaitQuery {
    #[serde(default)]
    from: usize,
    #[serde(default)]
    wait: u64,
}

async fn pairing_messages(
    State(app): Shared,
    client: axum::Extension<Client>,
    Path(slot): Path<String>,
    range: std::result::Result<Query<WaitQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response> {
    take(&app.limits.pairing, *client)?;
    let slot = slot_id(&slot)?;
    let WaitQuery { from, wait } = query(range)?;
    let wait = Duration::from_secs(wait.min(25));
    let found = tokio::select! {
        found = app.pairing.messages(&slot, from, wait) => found?,
        () = app.shutdown.cancelled() => app.pairing.messages(&slot, from, Duration::ZERO).await?,
    };
    Ok(json(
        StatusCode::OK,
        &proto::PairingMessages {
            messages: (from as u32..)
                .zip(found.messages)
                .map(|(index, message)| proto::PairingMessage {
                    index,
                    message: message.into(),
                })
                .collect(),
            expires_at: found.expires_at,
        },
    ))
}

async fn delete_pairing(
    State(app): Shared,
    client: axum::Extension<Client>,
    Path(slot): Path<String>,
) -> Result<StatusCode> {
    take(&app.limits.pairing, *client)?;
    app.pairing.delete(&slot_id(&slot)?)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Files ------------------------------------------------------------------

fn no_file() -> Error {
    Error::not_found("no such file")
}

async fn create_file(
    State(app): Shared,
    Path(group): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    access.device()?;
    let _in_flight = in_flight(&app)?;
    let files = app.files()?;
    let gid = access.session.gid;
    take(&app.limits.create_file, gid)?;
    let proto::CreateFile { size } = read_json(&headers, body, MAX_BODY).await?;
    if size == 0 {
        return Err(Error::bad_request("a file cannot be empty"));
    }
    if size > app.config.max_file_bytes {
        return Err(Error::too_large("the file is too large"));
    }
    if util::disk_low(files.dir(), app.config.min_free_bytes.saturating_add(size)) {
        return Err(Error::server_full());
    }
    let id: Id = util::random()?;
    let max = (app.config.max_group_file_bytes, MAX_GROUP_FILES);
    app.db
        .write(
            move |conn| store::create_file(conn, gid, &id, size, max, util::now_ms()),
            |()| {},
        )
        .await?;
    Ok(json(
        StatusCode::OK,
        &proto::CreatedFile {
            id: id.into(),
            upload: files.address(Direction::Upload, &id, size)?,
        },
    ))
}

async fn complete_file(
    State(app): Shared,
    Path((group, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let access = authorise(&app, &headers, &group)?;
    access.device()?;
    let _in_flight = in_flight(&app)?;
    let files = app.files()?;
    let id = util::path_id(&id).ok_or_else(no_file)?;
    let gid = access.session.gid;
    let file = app
        .db
        .read(move |conn| store::file(conn, Some(gid), &id))
        .await?
        .ok_or_else(no_file)?;
    if !file.confirmed {
        let busy = files.claim(&id)?;
        if files.stored_size(&id).await? != Some(file.size) {
            return Err(Error::conflict("the file was not uploaded whole"));
        }
        app.db
            .write(
                move |conn| {
                    let _busy = busy;
                    store::confirm_file(conn, &id, util::now_ms())
                },
                |()| {},
            )
            .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Forget a file and remove its bytes, even if the request ends meanwhile.
async fn remove_file(app: &App, files: &Arc<Files>, gid: i64, id: Id) -> Result<()> {
    let files = Arc::clone(files);
    let runtime = tokio::runtime::Handle::current();
    app.db
        .write(
            move |conn| store::delete_file(conn, gid, &id),
            move |known| {
                if *known {
                    runtime.spawn(async move { files.remove(vec![id]).await });
                }
            },
        )
        .await
        .map(drop)
}

async fn file_link(
    State(app): Shared,
    Path((group, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response> {
    let access = authorise(&app, &headers, &group)?;
    access.device()?;
    let _in_flight = in_flight(&app)?;
    let files = app.files()?;
    let id = util::path_id(&id).ok_or_else(no_file)?;
    let gid = access.session.gid;
    let file = app
        .db
        .read(move |conn| store::file(conn, Some(gid), &id))
        .await?
        .filter(|file| file.confirmed)
        .ok_or_else(no_file)?;
    if files.stored_size(&id).await? != Some(file.size) {
        tracing::warn!("a stored file lost its bytes; removing it");
        remove_file(&app, files, gid, id).await?;
        return Err(no_file());
    }
    Ok(json(
        StatusCode::OK,
        &proto::FileLink {
            size: file.size,
            download: files.address(Direction::Download, &id, file.size)?,
        },
    ))
}

async fn delete_file(
    State(app): Shared,
    Path((group, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let access = authorise(&app, &headers, &group)?;
    access.device()?;
    let _in_flight = in_flight(&app)?;
    let files = app.files()?;
    let id = util::path_id(&id).ok_or_else(no_file)?;
    remove_file(&app, files, access.session.gid, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn upload(
    State(app): Shared,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode> {
    let files = app.files()?;
    let address = files.check(&token, Direction::Upload)?;
    if body::content_length(&headers).is_some_and(|length| length != address.size) {
        return Err(Error::bad_request(
            "the upload is not of the announced size",
        ));
    }
    let id = address.id;
    let _busy = files.claim(&id)?;
    let find = move |conn: &rusqlite::Connection| store::file(conn, None, &id);
    if app.db.read(find).await?.ok_or_else(no_file)?.confirmed {
        return Err(Error::conflict("the file is stored already"));
    }
    files.receive(&address, body).await?;
    // Deleted while it came in: nothing else would remove it.
    if app.db.read(find).await?.is_none() {
        files.remove(vec![id]).await;
        return Err(no_file());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn download(State(app): Shared, Path(token): Path<String>) -> Result<Response> {
    let files = app.files()?;
    let address = files.check(&token, Direction::Download)?;
    let id = address.id;
    app.db
        .read(move |conn| store::file(conn, None, &id))
        .await?
        .filter(|file| file.confirmed)
        .ok_or_else(no_file)?;
    let octets = [(header::CONTENT_TYPE, "application/octet-stream")];
    Ok((octets, files.send(&address).await?).into_response())
}
