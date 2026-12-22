//! The server over HTTP, driven by Flectar's own client library where it
//! covers the case and by raw requests where a well-behaved client would not.

#![allow(clippy::unwrap_used)]

use flectar_mail_sync_client::{
    Claim, Entry, Error, ErrorCode, Event, Http, Joining, MemoryStore, SyncClient,
};
use flectar_mail_sync_crypto::{RECOVERY_ID, RecoveryCode, sign_auth};
use flectar_mail_sync_proto::{Bytes, ChallengeRequest, CommitItem, CommitRequest, SessionRequest};
use flectar_sync::config::Config;
use futures_util::{Stream, StreamExt};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The status the server refused with, if it did.
fn refusal(error: &Error) -> Option<u16> {
    match error {
        Error::Server { status, .. } => Some(*status),
        _ => None,
    }
}

struct Server {
    url: String,
    config: Config,
    dir: tempfile::TempDir,
    stop: CancellationToken,
    task: JoinHandle<Result<(), String>>,
}

async fn start() -> Server {
    start_with(|_| {}).await
}

async fn start_with(change: impl FnOnce(&mut Config)) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}");
    let mut config = Config::new(&url, address, dir.path().join("sync.db"));
    config.files_dir = Some(dir.path().join("files"));
    config.min_free_bytes = 0;
    change(&mut config);
    let stop = CancellationToken::new();
    let task = tokio::spawn(flectar_sync::run(config.clone(), listener, stop.clone()));
    Server {
        url,
        config,
        dir,
        stop,
        task,
    }
}

impl Server {
    async fn stop(&mut self) {
        self.stop.cancel();
        (&mut self.task).await.unwrap().unwrap();
    }

    async fn restart(&mut self) {
        self.stop().await;
        let listener = tokio::net::TcpListener::bind(self.config.listen)
            .await
            .unwrap();
        self.stop = CancellationToken::new();
        self.task = tokio::spawn(flectar_sync::run(
            self.config.clone(),
            listener,
            self.stop.clone(),
        ));
    }

    async fn group(&self) -> (SyncClient, RecoveryCode) {
        SyncClient::create_group(Client::new(), &self.url)
            .await
            .unwrap()
    }

    fn files(&self) -> usize {
        std::fs::read_dir(self.dir.path().join("files"))
            .unwrap()
            .count()
    }
}

fn entry(text: &str) -> Entry {
    Entry {
        collection: "pref".into(),
        schema: 1,
        body: json!({ "value": text }),
    }
}

async fn put(client: &SyncClient, store: &mut MemoryStore, name: &str, text: &str) -> [u8; 16] {
    let id = client.named_record_id(name).await.unwrap();
    store.change(client.clock(), id, Some(entry(text)));
    client.sync(store).await.unwrap();
    id
}

async fn pair(existing: &SyncClient) -> SyncClient {
    let invitation = existing.invite_with_qr().await.unwrap();
    let mut joining = Joining::scanned(Client::new(), &invitation.qr_code().unwrap()).unwrap();
    let words = joining.request().await.unwrap();
    let attempt = invitation.wait_for_request().await.unwrap();
    assert_eq!(attempt.approval_words(), words);
    let (accepted, joined) = tokio::join!(existing.accept(&invitation, &attempt), joining.finish());
    accepted.unwrap();
    joined.unwrap()
}

/// A session as raw requests need it.
async fn login(client: &SyncClient) -> Result<String, Error> {
    let identity = client.identity();
    let http = Http::new(Client::new(), identity.server_url());
    let challenge = http
        .challenge(&ChallengeRequest {
            group_id: Some(identity.group_id().into()),
            device_id: Some(identity.device_id().into()),
            recovery_public_key: None,
        })
        .await?;
    let signature = sign_auth(
        &identity.signing_key(),
        identity.server_url(),
        &identity.group_id(),
        &identity.device_id(),
        &challenge.nonce.to_array().unwrap(),
    )
    .unwrap();
    let session = http
        .session(&SessionRequest {
            challenge_id: challenge.challenge_id,
            signature: signature.into(),
        })
        .await?;
    Ok(session.token)
}

fn group_url(client: &SyncClient) -> String {
    format!(
        "{}/v1/groups/{}",
        client.identity().server_url(),
        Bytes::from(client.identity().group_id()).encode()
    )
}

fn item(id: u8, expected_seq: u64, epoch: u64) -> CommitItem {
    serde_json::from_value(json!({
        "recordId": Bytes::from([id; 16]).encode(),
        "expectedSeq": expected_seq,
        "tag": Bytes::from([1; 16]).encode(),
        "epoch": epoch,
        "nonce": Bytes::from([2; 24]).encode(),
        "ciphertext": Bytes::from([3; 300]).encode(),
    }))
    .unwrap()
}

async fn commit(url: &str, token: &str, items: Vec<CommitItem>) -> (StatusCode, Value) {
    let response = Client::new()
        .post(format!("{url}/commit"))
        .bearer_auth(token)
        .json(&CommitRequest { items })
        .send()
        .await
        .unwrap();
    (response.status(), response.json().await.unwrap())
}

async fn next(events: &mut (impl Stream<Item = Result<Event, Error>> + Unpin)) -> Option<Event> {
    tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("an event or the stream's end")
        .and_then(Result::ok)
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_share_records() {
    let server = start().await;
    let (one, _) = server.group().await;
    let two = pair(&one).await;
    let (mut first, mut second) = (MemoryStore::default(), MemoryStore::default());

    let mut events = Box::pin(two.events().await.unwrap());
    let Some(Event::Seq(before)) = next(&mut events).await else {
        panic!("a stream starts with the newest sequence number");
    };
    let id = put(&one, &mut first, "pref:theme", "dark").await;
    let Some(Event::Seq(after)) = next(&mut events).await else {
        panic!("a commit is announced");
    };
    assert!(after > before);
    two.sync(&mut second).await.unwrap();
    assert_eq!(second.entries[&id], entry("dark"));

    // Both change it without knowing of the other: the same one wins on both.
    first.change(one.clock(), id, Some(entry("light")));
    second.change(two.clock(), id, Some(entry("system")));
    one.sync(&mut first).await.unwrap();
    two.sync(&mut second).await.unwrap();
    one.sync(&mut first).await.unwrap();
    assert!([entry("light"), entry("system")].contains(&first.entries[&id]));
    assert_eq!(first.entries, second.entries);

    first.change(one.clock(), id, None);
    one.sync(&mut first).await.unwrap();
    two.sync(&mut second).await.unwrap();
    assert!(second.entries.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn many_records_take_many_pages() {
    let mut server = start().await;
    let (one, _) = server.group().await;
    let two = pair(&one).await;
    let (mut first, mut second) = (MemoryStore::default(), MemoryStore::default());
    for n in 0..2500 {
        let id = one.named_record_id(&format!("contact:{n}")).await.unwrap();
        first.change(one.clock(), id, Some(entry(&"x".repeat(n))));
    }
    one.sync(&mut first).await.unwrap();
    server.restart().await;
    two.sync(&mut second).await.unwrap();
    assert_eq!(second.entries.len(), 2500);
    assert_eq!(first.entries, second.entries);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_is_out_at_once() {
    let server = start().await;
    let (one, _) = server.group().await;
    let two = pair(&one).await;
    let mut store = MemoryStore::default();
    put(&two, &mut store, "pref:theme", "dark").await;
    let token = login(&two).await.unwrap();
    let mut events = Box::pin(two.events().await.unwrap());
    next(&mut events).await.unwrap();

    one.remove_device(two.identity().device_id()).await.unwrap();
    while next(&mut events).await.is_some() {}
    let (status, _) = commit(&group_url(&two), &token, vec![]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let refused = login(&two).await.unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::DeviceRemoved));
    assert!(matches!(
        two.sync(&mut store).await,
        Err(Error::Unconfirmed(Claim::Removed) | Error::Removed)
    ));

    // The other rotates and goes on, with the old records still readable.
    let mut store = MemoryStore::default();
    put(&one, &mut store, "pref:font", "large").await;
    assert_eq!(one.state().await.epoch, 2);
    assert_eq!(store.entries.len(), 2);
    let (status, body) = commit(
        &group_url(&one),
        &login(&one).await.unwrap(),
        vec![item(9, 0, 1)],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "stale_epoch");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_code_brings_a_device_back() {
    let server = start().await;
    let (one, code) = server.group().await;
    let mut store = MemoryStore::default();
    put(&one, &mut store, "pref:theme", "dark").await;
    let words = code.to_words();
    let two = SyncClient::recover(Client::new(), &server.url, &words)
        .await
        .unwrap();
    let mut second = MemoryStore::default();
    two.sync(&mut second).await.unwrap();
    assert_eq!(store.entries, second.entries);

    let new = two.reset_recovery().await.unwrap().to_words();
    assert!(
        SyncClient::recover(Client::new(), &server.url, &words)
            .await
            .is_err()
    );
    SyncClient::recover(Client::new(), &server.url, &new)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_sessions_do_little() {
    let server = start().await;
    let (one, code) = server.group().await;
    let http = Http::new(Client::new(), &server.url);
    let key = code.signing_key();
    let challenge = http
        .challenge(&ChallengeRequest {
            group_id: None,
            device_id: None,
            recovery_public_key: Some(key.public_key().to_bytes().into()),
        })
        .await
        .unwrap();
    let nonce = challenge.nonce.to_array().unwrap();
    let signature = sign_auth(&key, &server.url, &RECOVERY_ID, &RECOVERY_ID, &nonce).unwrap();
    let request = SessionRequest {
        challenge_id: challenge.challenge_id,
        signature: signature.into(),
    };
    let token = http.session(&request).await.unwrap().token;
    let again = http.session(&request).await.unwrap_err();
    assert_eq!(again.code(), Some(ErrorCode::ChallengeExpired));

    let group = one.identity().group_id();
    http.ops(&token, &group, 0).await.unwrap();
    http.wrap(&token, &group).await.unwrap();
    for error in [
        http.changes(&token, &group, 0, None).await.unwrap_err(),
        http.create_file(&token, &group, 10).await.unwrap_err(),
        http.billing(&token, &group).await.unwrap_err(),
    ] {
        assert_eq!(refusal(&error), Some(403));
    }
    let (status, _) = commit(&group_url(&one), &token, vec![item(1, 0, 1)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_short_code_pairs_once() {
    let server = start().await;
    let (one, _) = server.group().await;
    let invitation = one.invite_with_code().await.unwrap();
    let code = invitation.short_code().unwrap().to_owned();
    let mut joining = Joining::with_code(Client::new(), &server.url, &code)
        .await
        .unwrap();
    assert!(
        Joining::with_code(Client::new(), &server.url, &code)
            .await
            .is_err()
    );
    // The join request arrives while the other already waits for it.
    let (attempt, words) = tokio::join!(invitation.wait_for_request(), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        joining.request().await.unwrap()
    });
    let attempt = attempt.unwrap();
    assert_eq!(attempt.approval_words(), words);
    one.accept(&invitation, &attempt).await.unwrap();
    let two = joining.finish().await.unwrap();
    assert_eq!(two.state().await.devices.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn guessing_codes_is_slow() {
    let server = start().await;
    let mut statuses = Vec::new();
    for n in 0..8 {
        let url = format!("{}/v1/pairing/codes/{n:08}", server.url);
        statuses.push(Client::new().get(url).send().await.unwrap().status());
    }
    assert_eq!(statuses[0], StatusCode::NOT_FOUND);
    assert_eq!(statuses[7], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn files_travel_whole_or_not_at_all() {
    let mut server = start().await;
    let (one, _) = server.group().await;
    let two = pair(&one).await;
    let data: Vec<u8> = (0..3_000_000u32).map(|n| n as u8).collect();
    let file = one.upload_file(&data).await.unwrap();
    assert_eq!(server.files(), 1);
    server.restart().await;
    assert_eq!(two.download_file(&file).await.unwrap(), data);

    let http = Http::new(Client::new(), &server.url);
    let token = login(&one).await.unwrap();
    let group = one.identity().group_id();
    let created = http.create_file(&token, &group, 1000).await.unwrap();
    let id = created.id.to_array().unwrap();
    let complete = http.complete_file(&token, &group, &id).await.unwrap_err();
    assert_eq!(refusal(&complete), Some(409));
    let link = http.file_link(&token, &group, &id).await.unwrap_err();
    assert_eq!(refusal(&link), Some(404));
    for size in [999, 1001] {
        let upload = http.upload(&created.upload, vec![0; size]).await;
        assert_eq!(refusal(&upload.unwrap_err()), Some(400));
        // Without an announced length, the bytes themselves tell.
        let body = reqwest::Body::wrap_stream(futures_util::stream::iter(
            vec![0u8; size]
                .chunks(100)
                .map(|part| Ok::<_, std::io::Error>(part.to_vec()))
                .collect::<Vec<_>>(),
        ));
        let request = Client::new().put(&created.upload.url).body(body);
        assert!(request.send().await.unwrap().status().is_client_error());
    }
    assert_eq!(server.files(), 1);
    http.upload(&created.upload, vec![7; 1000]).await.unwrap();
    for _ in 0..2 {
        http.complete_file(&token, &group, &id).await.unwrap();
    }
    let again = http.upload(&created.upload, vec![8; 1000]).await;
    assert_eq!(refusal(&again.unwrap_err()), Some(409));
    let link = http.file_link(&token, &group, &id).await.unwrap();
    // The address to download from is not one to upload to.
    let misuse = Client::new().put(&link.download.url).body(vec![0; 1000]);
    assert_eq!(misuse.send().await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(
        http.download(&link.download, 1000).await.unwrap(),
        vec![7; 1000]
    );

    one.delete_file(&id).await.unwrap();
    one.delete_file(&id).await.unwrap();
    assert!(http.download(&link.download, 1000).await.is_err());
    assert!(http.upload(&created.upload, vec![7; 1000]).await.is_err());

    for (size, status) in [(0, 400), (server.config.max_file_bytes + 1, 413)] {
        let refused = http.create_file(&token, &group, size).await.unwrap_err();
        assert_eq!(refusal(&refused), Some(status));
    }

    // Another group sees none of it.
    let (other, _) = server.group().await;
    assert!(other.download_file(&file).await.is_err());
    other.delete_file(&file.id).await.unwrap();
    assert_eq!(two.download_file(&file).await.unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_group_leaves_nothing() {
    let mut server = start().await;
    let (one, _) = server.group().await;
    let two = pair(&one).await;
    let mut store = MemoryStore::default();
    put(&one, &mut store, "pref:theme", "dark").await;
    one.upload_file(b"attachment").await.unwrap();
    let token = login(&two).await.unwrap();
    let mut events = Box::pin(two.events().await.unwrap());
    one.delete_group().await.unwrap();
    while next(&mut events).await.is_some() {}
    let (status, body) = commit(&group_url(&two), &token, vec![]).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(body["error"]["code"], "group_deleted");
    assert_eq!(refusal(&login(&two).await.unwrap_err()), Some(410));
    server.restart().await;
    assert_eq!(refusal(&login(&two).await.unwrap_err()), Some(410));
    assert_eq!(server.files(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn commits_are_all_or_nothing() {
    let server = start().await;
    let (one, _) = server.group().await;
    let (url, token) = (group_url(&one), login(&one).await.unwrap());
    let http = Http::new(Client::new(), &server.url);
    let group = one.identity().group_id();

    let (status, body) = commit(&url, &token, vec![item(1, 0, 1), item(2, 0, 1)]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["highSeq"], 2);
    assert_eq!(body["results"][1]["seq"], 2);

    let (status, body) = commit(&url, &token, vec![item(3, 0, 1), item(1, 0, 1)]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(body["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(body["conflicts"][0]["currentSeq"], 1);
    let changes = http.changes(&token, &group, 0, None).await.unwrap();
    assert_eq!(changes.records.len(), 2);

    let deletion = |id, seq| CommitItem {
        deleted: true,
        tag: None,
        epoch: None,
        nonce: None,
        ciphertext: None,
        ..item(id, seq, 1)
    };
    for (items, expected) in [
        (vec![item(5, 0, 1), item(5, 0, 1)], 400),
        (vec![deletion(5, 0)], 400),
        (vec![item(5, 0, 2)], 409),
        (
            vec![CommitItem {
                ciphertext: Some(vec![0; 271].into()),
                ..item(5, 0, 1)
            }],
            400,
        ),
        (
            vec![CommitItem {
                ciphertext: Some(vec![0; 256 * 1024 + 1].into()),
                ..item(5, 0, 1)
            }],
            413,
        ),
        ((0..1001).map(|_| item(5, 0, 1)).collect(), 413),
        (vec![], 200),
        (vec![deletion(1, 1)], 200),
    ] {
        assert_eq!(commit(&url, &token, items).await.0.as_u16(), expected);
    }
    let changes = http.changes(&token, &group, 2, None).await.unwrap();
    assert_eq!(changes.high_seq, 3);
    assert_eq!(changes.records.len(), 1);
    assert!(changes.records[0].deleted);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_commits_get_every_number_once() {
    let server = start().await;
    let (one, _) = server.group().await;
    let (url, token) = (group_url(&one), login(&one).await.unwrap());
    let commits = (0..60u8).map(|n| {
        let (url, token) = (url.clone(), token.clone());
        async move {
            loop {
                let (status, body) = commit(&url, &token, vec![item(n % 50, 0, 1)]).await;
                if status != StatusCode::TOO_MANY_REQUESTS {
                    return (status, body["highSeq"].as_u64());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    });
    let results = futures_util::future::join_all(commits).await;
    let mut seqs: Vec<u64> = results.iter().filter_map(|(_, seq)| *seq).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=50).collect::<Vec<_>>());
    let conflicts = results
        .iter()
        .filter(|(status, _)| *status == StatusCode::CONFLICT);
    assert_eq!(conflicts.count(), 10);
}

#[tokio::test(flavor = "multi_thread")]
async fn quotas_hold_but_deletions_pass() {
    let server = start_with(|config| {
        config.max_group_bytes = 4000;
        config.max_devices = 1;
        config.max_groups = Some(1);
    })
    .await;
    let (one, _) = server.group().await;
    let (url, token) = (group_url(&one), login(&one).await.unwrap());
    let mut stored = 0;
    for id in 1..20 {
        let (status, body) = commit(&url, &token, vec![item(id, 0, 1)]).await;
        if status == StatusCode::INSUFFICIENT_STORAGE {
            assert_eq!(body["error"]["code"], "quota_exceeded");
            break;
        }
        stored = u64::from(id);
    }
    assert!((1..15).contains(&stored));
    let deletion: CommitItem = serde_json::from_value(
        json!({"recordId": Bytes::from([1; 16]).encode(), "expectedSeq": 1, "deleted": true}),
    )
    .unwrap();
    assert_eq!(commit(&url, &token, vec![deletion]).await.0, StatusCode::OK);
    let refused = SyncClient::create_group(Client::new(), &server.url).await;
    assert_eq!(refusal(&refused.unwrap_err()), Some(403));

    let invitation = one.invite_with_qr().await.unwrap();
    let mut joining = Joining::scanned(Client::new(), &invitation.qr_code().unwrap()).unwrap();
    joining.request().await.unwrap();
    let attempt = invitation.wait_for_request().await.unwrap();
    let refused = one.accept(&invitation, &attempt).await.unwrap_err();
    assert_eq!(refusal(&refused), Some(507));
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_get_nowhere() {
    let server = start().await;
    let (one, _) = server.group().await;
    let (two, _) = server.group().await;
    let token = login(&one).await.unwrap();
    let client = Client::new();

    let changes = |token: String| {
        client
            .get(format!("{}/changes", group_url(&two)))
            .bearer_auth(token)
            .send()
    };
    assert_eq!(
        changes(token.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    for bad in ["", "x", &"A".repeat(43), &"A".repeat(5000)] {
        assert_eq!(
            changes(bad.into()).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    // A login signed for another device, and one of no known group, are
    // refused alike.
    let http = Http::new(Client::new(), &server.url);
    let mut refusals = Vec::new();
    for group in [two.identity().group_id(), [9; 16]] {
        let challenge = http
            .challenge(&ChallengeRequest {
                group_id: Some(group.into()),
                device_id: Some(two.identity().device_id().into()),
                recovery_public_key: None,
            })
            .await
            .unwrap();
        let signature = sign_auth(
            &one.identity().signing_key(),
            &server.url,
            &group,
            &two.identity().device_id(),
            &challenge.nonce.to_array().unwrap(),
        )
        .unwrap();
        let refused = http
            .session(&SessionRequest {
                challenge_id: challenge.challenge_id,
                signature: signature.into(),
            })
            .await
            .unwrap_err();
        refusals.push(refused.to_string());
        assert_eq!(refusal(&refused), Some(401));
    }
    assert_eq!(refusals[0], refusals[1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn odd_requests_get_plain_answers() {
    let server = start().await;
    let (one, _) = server.group().await;
    let (url, token) = (group_url(&one), login(&one).await.unwrap());
    let client = Client::new();
    let base = &server.url;

    let missing = client.get(format!("{base}/nothing")).send().await.unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(missing.headers()["cache-control"], "no-store");
    assert_eq!(missing.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        missing.json::<Value>().await.unwrap()["error"]["code"],
        "not_found"
    );
    let page = client.get(base).send().await.unwrap();
    assert_eq!(page.headers()["content-type"], "text/html; charset=utf-8");
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.starts_with("default-src 'none'; style-src 'sha256-"));
    let font = client
        .get(format!("{base}/font.woff2"))
        .send()
        .await
        .unwrap();
    assert!(font.status().is_success());
    let method = client
        .delete(format!("{base}/v1/info"))
        .send()
        .await
        .unwrap();
    assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
    method.json::<Value>().await.unwrap();

    for (path, body) in [
        ("/v1/groups", "{}"),
        ("/v1/groups", "not json"),
        ("/v1/auth/challenge", "{}"),
        ("/v1/auth/session", "[]"),
        (
            "/v1/auth/challenge",
            r#"{"groupId":"AAAA","deviceId":"AAAA"}"#,
        ),
    ] {
        let answer = client
            .post(format!("{base}{path}"))
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{path} {body}");
    }
    // The rest of a refused body is never read, so the connection ends.
    let large = client
        .post(format!("{base}/v1/auth/challenge"))
        .body(vec![b' '; 70_000]);
    let large = large.send().await.unwrap();
    assert_eq!(large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(large.headers()["connection"], "close");

    let body =
        reqwest::Body::wrap_stream(futures_util::stream::iter([Ok::<_, std::io::Error>("{}")]));
    let chunked = client
        .post(format!("{url}/commit"))
        .bearer_auth(&token)
        .body(body);
    assert_eq!(
        chunked.send().await.unwrap().status(),
        StatusCode::LENGTH_REQUIRED
    );
    for query in ["?since=-1", "?since=x", "?limit=99999999999"] {
        let request = client
            .get(format!("{url}/changes{query}"))
            .bearer_auth(&token);
        assert_eq!(
            request.send().await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    for path in ["..%2f..%2fetc%2fpasswd", "%00", "AAAA"] {
        let request = client
            .get(format!("{url}/files/{path}"))
            .bearer_auth(&token);
        assert_eq!(
            request.send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }
    assert!(
        client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_does_not_wait_for_streams() {
    let mut server = start().await;
    let (one, _) = server.group().await;
    let mut events = Box::pin(one.events().await.unwrap());
    next(&mut events).await.unwrap();
    // A connection that never sends a request, either.
    let mut idle = tokio::net::TcpStream::connect(server.config.listen)
        .await
        .unwrap();
    idle.write_all(b"GET / HT").await.unwrap();
    let before = Instant::now();
    server.stop().await;
    assert!(before.elapsed() < Duration::from_secs(12));
    assert!(next(&mut events).await.is_none());
    let mut rest = Vec::new();
    let _ = idle.read_to_end(&mut rest).await;
    assert!(before.elapsed() < Duration::from_secs(12));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_low_disk_refuses_new_data_only() {
    let mut server = start().await;
    let (one, _) = server.group().await;
    let (url, token) = (group_url(&one), login(&one).await.unwrap());
    assert_eq!(
        commit(&url, &token, vec![item(1, 0, 1)]).await.0,
        StatusCode::OK
    );
    server.config.min_free_bytes = u64::MAX;
    server.restart().await;
    let token = login(&one).await.unwrap();
    let (status, body) = commit(&url, &token, vec![item(2, 0, 1)]).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(body["error"]["code"], "server_full");
    one.delete_group().await.unwrap();
}
