//! Sealed torrents end to end: real sessions, the production dial and accept
//! paths, a tap on the wire, and the ways a transfer is cut off and recovers.

use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use librqbit_core::magnet::Magnet;
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

use crate::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, Id20, ListenerMode,
    ManagedTorrent, MetadataProgress, Session, SessionOptions, SessionPersistenceConfig, SwarmKey,
    api::TorrentIdOrHash,
    create_torrent,
    limits::LimitsConfig,
    listen::ListenerOptions,
    spawn_utils::BlockingSpawner,
    tests::test_util::{
        TestPeerMetadata, create_default_random_dir_with_torrents, setup_test_logging, wait_until,
    },
};

const KEY: [u8; 32] = [7; 32];
const OTHER_KEY: [u8; 32] = [9; 32];

fn quiet(listen: Option<ListenerOptions>) -> SessionOptions {
    SessionOptions {
        dht: None,
        listen,
        disable_local_service_discovery: true,
        disable_trackers: true,
        ..Default::default()
    }
}

fn listening(mode: ListenerMode) -> Option<ListenerOptions> {
    Some(ListenerOptions {
        mode,
        listen_addr: (Ipv4Addr::LOCALHOST, 0).into(),
        ..Default::default()
    })
}

/// Fresh random files and their torrent, in 16 KiB pieces.
async fn content(name: &str, files: usize, size: usize) -> (tempfile::TempDir, Id20, Bytes) {
    let content = create_default_random_dir_with_torrents(files, size, Some(name));
    let torrent = create_torrent(
        content.path(),
        CreateTorrentOptions {
            piece_length: Some(16384),
            ..Default::default()
        },
        &BlockingSpawner::new(1),
    )
    .await
    .unwrap();
    let torrent_bytes = torrent.as_bytes().unwrap();
    (content, torrent.info_hash(), torrent_bytes)
}

/// A session listening on loopback, as `peer_id` when given.
async fn seeder_session(root: &Path, mode: ListenerMode, peer_id: Option<Id20>) -> Arc<Session> {
    let options = SessionOptions {
        peer_id,
        ..quiet(listening(mode))
    };
    Session::new_with_opts(root.to_owned(), options)
        .await
        .unwrap()
}

/// Seeds the files in `content` from `session`, sealed with `key` if given.
async fn seed(session: &Arc<Session>, content: &Path, torrent: &Bytes, key: Option<[u8; 32]>) {
    session
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent.clone()),
            Some(AddTorrentOptions {
                output_folder: Some(content.to_str().unwrap().to_owned()),
                overwrite: true,
                swarm_key: key.map(SwarmKey::from),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
}

struct Seeded {
    content: tempfile::TempDir,
    info_hash: Id20,
    torrent_bytes: Bytes,
    session: Arc<Session>,
}

/// A session seeding fresh random files as a sealed torrent.
async fn sealed_seeder(name: &str, mode: ListenerMode) -> Seeded {
    let (content, info_hash, torrent_bytes) = content(name, 3, 200_000).await;
    let session = seeder_session(content.path(), mode, None).await;
    seed(&session, content.path(), &torrent_bytes, Some(KEY)).await;
    Seeded {
        content,
        info_hash,
        torrent_bytes,
        session,
    }
}

/// A TCP relay that records every byte it forwards. It can drop every
/// connection through it, as a network change does, and forward new ones to
/// another address, as a device that comes back on another port.
struct Tap {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<u8>>>,
    target: Arc<Mutex<SocketAddr>>,
    relays: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Tap {
    fn cut(&self) {
        self.relays.lock().drain(..).for_each(|relay| relay.abort());
    }
}

async fn tap(target: SocketAddr) -> Tap {
    async fn relay(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        seen: Arc<Mutex<Vec<u8>>>,
    ) {
        let mut buf = vec![0; 65536];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            seen.lock().extend_from_slice(&buf[..n]);
            if to.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tap = Tap {
        addr: listener.local_addr().unwrap(),
        seen: Arc::default(),
        target: Arc::new(Mutex::new(target)),
        relays: Arc::default(),
    };
    let (seen, target, relays) = (tap.seen.clone(), tap.target.clone(), tap.relays.clone());
    tokio::spawn(async move {
        while let Ok((inbound, _)) = listener.accept().await {
            let target = *target.lock();
            let Ok(outbound) = TcpStream::connect(target).await else {
                continue;
            };
            let (in_read, in_write) = inbound.into_split();
            let (out_read, out_write) = outbound.into_split();
            let mut relays = relays.lock();
            relays.push(tokio::spawn(relay(in_read, out_write, seen.clone())));
            relays.push(tokio::spawn(relay(out_read, in_write, seen.clone())));
        }
    });
    tap
}

/// A finished download, its session still running.
struct Received {
    root: tempfile::TempDir,
    handle: Arc<ManagedTorrent>,
    _session: Arc<Session>,
}

impl Received {
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        files_in(&self.root.path().join("out"))
    }
}

/// Downloads `info_hash` by magnet alone from `peers`, holding `key`.
async fn download(
    info_hash: Id20,
    peers: Vec<SocketAddr>,
    key: Option<[u8; 32]>,
    options: SessionOptions,
) -> Received {
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_receiver").unwrap();
    let receiver = Session::new_with_opts(root.path().to_owned(), options)
        .await
        .unwrap();
    let handle = receiver
        .add_torrent(
            AddTorrent::Url(
                Magnet::from_id20(info_hash, Vec::new(), None)
                    .to_string()
                    .into(),
            ),
            Some(AddTorrentOptions {
                initial_peers: Some(peers),
                output_folder: Some(root.path().join("out").to_str().unwrap().to_owned()),
                swarm_key: key.map(SwarmKey::from),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .into_handle()
        .unwrap();
    timeout(Duration::from_secs(120), handle.wait_until_completed())
        .await
        .expect("the download should complete")
        .unwrap();
    Received {
        root,
        handle,
        _session: receiver,
    }
}

/// Starts fetching `seeded` from `peer`, held to a crawl so a test can
/// interrupt it part way.
async fn start_slow_download(
    session: &Arc<Session>,
    seeded: &Seeded,
    peer: SocketAddr,
    out: &Path,
) -> Arc<ManagedTorrent> {
    session
        .add_torrent(
            AddTorrent::TorrentFileBytes(seeded.torrent_bytes.clone()),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![peer]),
                output_folder: Some(out.to_str().unwrap().to_owned()),
                swarm_key: Some(SwarmKey::from(KEY)),
                ratelimits: LimitsConfig {
                    download_bps: NonZeroU32::new(96 * 1024),
                    upload_bps: None,
                },
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .into_handle()
        .unwrap()
}

/// Waits until `handle` holds at least one `denominator`-th of its bytes.
async fn until_fetched(handle: &ManagedTorrent, denominator: u64) {
    let total = handle.stats().total_bytes;
    wait_until(
        || {
            let have = handle.stats().progress_bytes;
            anyhow::ensure!(have >= total.div_ceil(denominator), "{have} of {total}");
            Ok(())
        },
        Duration::from_secs(30),
    )
    .await
    .unwrap();
    assert!(!handle.stats().finished, "interrupted before the end");
}

async fn until_completed(handle: &ManagedTorrent) {
    timeout(Duration::from_secs(120), handle.wait_until_completed())
        .await
        .expect("the interrupted download should complete")
        .unwrap();
}

fn files_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .map(|path| {
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    files.sort();
    files
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The files in `content` crossed `wire`, and nothing on it names or shows
/// them.
fn assert_nothing_in_the_clear(wire: &[u8], content: &Path, info_hash: &Id20) {
    let sent = files_in(content);
    let total: usize = sent.iter().map(|(_, bytes)| bytes.len()).sum();
    assert!(wire.len() > total, "the files crossed the tap");
    assert!(!contains(wire, &info_hash.0), "info hash in the clear");
    assert!(!contains(wire, b"BitTorrent protocol"));
    assert!(!contains(wire, b"rqbit"), "client name in the clear");
    for (name, bytes) in sent {
        assert!(
            !contains(wire, name.as_bytes()),
            "file name {name} in the clear"
        );
        let middle = bytes.len() / 2;
        assert!(
            !contains(wire, &bytes[middle..middle + 64]),
            "content of {name} in the clear"
        );
    }
}

/// What a lookup of `info_hash` at `peer` learned while holding `key`. It
/// must never resolve.
async fn outsider_lookup(
    info_hash: Id20,
    peer: SocketAddr,
    key: Option<[u8; 32]>,
) -> Vec<MetadataProgress> {
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_outsider").unwrap();
    let receiver = Session::new_with_opts(root.path().to_owned(), quiet(None))
        .await
        .unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    let lookup = receiver.add_torrent(
        AddTorrent::Url(
            Magnet::from_id20(info_hash, Vec::new(), None)
                .to_string()
                .into(),
        ),
        Some(AddTorrentOptions {
            list_only: true,
            initial_peers: Some(vec![peer]),
            swarm_key: key.map(SwarmKey::from),
            metadata_observer: Some(Arc::new(move |progress| observed.lock().push(progress))),
            ..Default::default()
        }),
    );
    assert!(
        timeout(Duration::from_secs(4), lookup).await.is_err(),
        "an outsider must not resolve the torrent"
    );
    events.lock().clone()
}

fn assert_learned_nothing(events: &[MetadataProgress]) {
    assert!(
        events
            .iter()
            .any(|event| matches!(event, MetadataProgress::Dialing { .. })),
        "the outsider did dial"
    );
    assert!(
        !events.iter().any(|event| matches!(
            event,
            MetadataProgress::Offered { .. } | MetadataProgress::Received { .. }
        )),
        "the outsider was offered metadata: {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_torrent_crosses_tcp_with_nothing_in_the_clear() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_tcp", ListenerMode::TcpOnly).await;
    let tap = tap(seeded.session.listen_addr().unwrap()).await;

    let received = download(seeded.info_hash, vec![tap.addr], Some(KEY), quiet(None)).await;

    assert_eq!(received.files(), files_in(seeded.content.path()));
    assert_nothing_in_the_clear(&tap.seen.lock(), seeded.content.path(), &seeded.info_hash);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_torrent_crosses_utp() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_utp", ListenerMode::UtpOnly).await;
    let options = SessionOptions {
        connect: Some(ConnectionOptions {
            enable_tcp: false,
            ..Default::default()
        }),
        ..quiet(listening(ListenerMode::UtpOnly))
    };

    let peer = seeded.session.listen_addr().unwrap();
    let received = download(seeded.info_hash, vec![peer], Some(KEY), options).await;

    assert_eq!(received.files(), files_in(seeded.content.path()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_the_key_learns_nothing() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_outsiders", ListenerMode::TcpOnly).await;
    let peer = seeded.session.listen_addr().unwrap();
    for key in [None, Some(OTHER_KEY)] {
        assert_learned_nothing(&outsider_lookup(seeded.info_hash, peer, key).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_torrent_is_restored_sealed() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_restore", ListenerMode::TcpOnly).await;
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_persistence").unwrap();
    let options = || SessionOptions {
        persistence: Some(SessionPersistenceConfig::Json {
            folder: Some(root.path().join("session")),
        }),
        ..quiet(None)
    };
    let add = || AddTorrentOptions {
        paused: true,
        output_folder: Some(root.path().join("out").to_str().unwrap().to_owned()),
        swarm_key: Some(SwarmKey::from(KEY)),
        ..Default::default()
    };
    let first = Session::new_with_opts(root.path().to_owned(), options())
        .await
        .unwrap();
    first
        .add_torrent(
            AddTorrent::TorrentFileBytes(seeded.torrent_bytes.clone()),
            Some(add()),
        )
        .await
        .unwrap();
    first.stop().await;
    drop(first);

    let restored = Session::new_with_opts(root.path().to_owned(), options())
        .await
        .unwrap();
    let handle = restored
        .get(TorrentIdOrHash::Hash(seeded.info_hash))
        .expect("restored from the session file");
    assert_eq!(handle.shared().options.swarm_key, Some(SwarmKey::from(KEY)));
}

/// Stop and recreate the receiver session during a download. Its persisted
/// state restores a sealed transfer and retains verified pieces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_sealed_download_resumes_after_a_session_restart() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_resume", ListenerMode::TcpOnly).await;
    let tap = tap(seeded.session.listen_addr().unwrap()).await;
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_resume_receiver").unwrap();
    let out = root.path().join("out");
    let options = || SessionOptions {
        persistence: Some(SessionPersistenceConfig::Json {
            folder: Some(root.path().join("session")),
        }),
        ..quiet(None)
    };

    let first = Session::new_with_opts(root.path().to_owned(), options())
        .await
        .unwrap();
    let handle = start_slow_download(&first, &seeded, tap.addr, &out).await;
    until_fetched(&handle, 4).await;
    first.stop().await;
    drop((handle, first));

    let restored = Session::new_with_opts(root.path().to_owned(), options())
        .await
        .unwrap();
    let handle = restored
        .get(TorrentIdOrHash::Hash(seeded.info_hash))
        .expect("restored from the session file");
    handle.wait_until_initialized().await.unwrap();
    assert!(
        handle.stats().progress_bytes > 0,
        "the pieces it had are kept"
    );
    // Only the initial peers are persisted. A peer added later is handed over
    // again by the app, as Portalis does from the hints it stored.
    let live = handle.live().expect("the restored download is running");
    live.add_peer_if_not_seen(tap.addr).unwrap();
    until_completed(&handle).await;

    assert_eq!(files_in(&out), files_in(seeded.content.path()));
    assert_nothing_in_the_clear(&tap.seen.lock(), seeded.content.path(), &seeded.info_hash);
}

/// Paused and resumed, as by a person or by Portalis holding storage: the
/// download reconnects sealed and finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_sealed_download_resumes_sealed() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_pause", ListenerMode::TcpOnly).await;
    let tap = tap(seeded.session.listen_addr().unwrap()).await;
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_pause_receiver").unwrap();
    let out = root.path().join("out");
    let receiver = Session::new_with_opts(root.path().to_owned(), quiet(None))
        .await
        .unwrap();

    let handle = start_slow_download(&receiver, &seeded, tap.addr, &out).await;
    until_fetched(&handle, 4).await;
    receiver.pause(&handle).await.unwrap();
    assert!(handle.is_paused());
    receiver.unpause(&handle).await.unwrap();
    until_completed(&handle).await;

    assert_eq!(files_in(&out), files_in(seeded.content.path()));
    assert_nothing_in_the_clear(&tap.seen.lock(), seeded.content.path(), &seeded.info_hash);
}

/// Exercise resume with TCP disabled on the receiver, so it cannot fall back
/// to TCP when the uTP connection is restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_sealed_utp_download_resumes() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_utp_resume", ListenerMode::UtpOnly).await;
    let root = tempfile::TempDir::new().unwrap();
    let out = root.path().join("out");
    let receiver = Session::new_with_opts(
        root.path().to_owned(),
        SessionOptions {
            connect: Some(ConnectionOptions {
                enable_tcp: false,
                ..Default::default()
            }),
            ..quiet(listening(ListenerMode::UtpOnly))
        },
    )
    .await
    .unwrap();
    let handle = start_slow_download(
        &receiver,
        &seeded,
        seeded.session.listen_addr().unwrap(),
        &out,
    )
    .await;
    until_fetched(&handle, 4).await;
    receiver.pause(&handle).await.unwrap();
    assert!(handle.is_paused());
    receiver.unpause(&handle).await.unwrap();
    until_completed(&handle).await;
    assert_eq!(files_in(&out), files_in(seeded.content.path()));
}

/// The relay drops every TCP connection twice, simulating a link interruption.
/// Each reconnect is a new sealed handshake with the
/// same running seeder, and the files arrive whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_download_survives_its_connections_being_cut() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_cut", ListenerMode::TcpOnly).await;
    let tap = tap(seeded.session.listen_addr().unwrap()).await;
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_cut_receiver").unwrap();
    let out = root.path().join("out");
    let receiver = Session::new_with_opts(root.path().to_owned(), quiet(None))
        .await
        .unwrap();

    let handle = start_slow_download(&receiver, &seeded, tap.addr, &out).await;
    for denominator in [4, 2] {
        until_fetched(&handle, denominator).await;
        tap.cut();
    }
    until_completed(&handle).await;

    assert_eq!(files_in(&out), files_in(seeded.content.path()));
    assert_nothing_in_the_clear(&tap.seen.lock(), seeded.content.path(), &seeded.info_hash);
}

/// The sharing device goes away half way and comes back on another port, as
/// when Portalis is closed and reopened. The receiver keeps redialling it and
/// finishes, sealed on every connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_download_survives_its_seeder_going_away_and_back() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_seeder_back", ListenerMode::TcpOnly).await;
    let tap = tap(seeded.session.listen_addr().unwrap()).await;
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_back_receiver").unwrap();
    let out = root.path().join("out");
    let receiver = Session::new_with_opts(root.path().to_owned(), quiet(None))
        .await
        .unwrap();

    let handle = start_slow_download(&receiver, &seeded, tap.addr, &out).await;
    until_fetched(&handle, 4).await;
    seeded.session.stop().await;
    let back = seeder_session(seeded.content.path(), ListenerMode::TcpOnly, None).await;
    seed(
        &back,
        seeded.content.path(),
        &seeded.torrent_bytes,
        Some(KEY),
    )
    .await;
    *tap.target.lock() = back.listen_addr().unwrap();
    until_completed(&handle).await;

    assert_eq!(files_in(&out), files_in(seeded.content.path()));
    assert_nothing_in_the_clear(&tap.seen.lock(), seeded.content.path(), &seeded.info_hash);
}

/// Seeders that drop connections and corrupt blocks: the test build's fault
/// injection, 5% of blocks each, for odd server ids. Every seeder here is
/// flaky and ~250 blocks cross, so faults are all but certain. Each reconnect
/// is a fresh sealed handshake, each corrupt piece fails its hash and is
/// fetched again, and the files arrive whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flaky_sealed_seeders_still_deliver_whole_files() {
    setup_test_logging();
    let (content, info_hash, torrent_bytes) = content("rqbit_sealed_flaky", 4, 1_000_000).await;
    let mut seeders = Vec::new();
    for server_id in [1, 3, 5, 7] {
        let peer_id = TestPeerMetadata {
            server_id,
            max_random_sleep_ms: 3,
        }
        .as_peer_id();
        let session = seeder_session(content.path(), ListenerMode::TcpOnly, Some(peer_id)).await;
        seed(&session, content.path(), &torrent_bytes, Some(KEY)).await;
        seeders.push(session);
    }
    let peers = seeders
        .iter()
        .map(|session| session.listen_addr().unwrap())
        .collect();

    let received = download(info_hash, peers, Some(KEY), quiet(None)).await;

    assert_eq!(received.files(), files_in(content.path()));
    let stats = received.handle.live().unwrap().stats_snapshot();
    assert!(
        stats.fetched_bytes > stats.downloaded_and_checked_bytes,
        "corrupt pieces were fetched again: {stats:?}"
    );
}

/// One listener serves an open torrent and two sealed with different keys.
/// Each key holder gets its own torrent; an opening reaches no torrent but the
/// one its key belongs to, and never an open one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_listener_keeps_open_and_differently_sealed_torrents_apart() {
    setup_test_logging();
    let open = content("rqbit_shared_open", 2, 100_000).await;
    let sealed = content("rqbit_shared_sealed", 2, 100_000).await;
    let other = content("rqbit_shared_other", 2, 100_000).await;
    let session = seeder_session(open.0.path(), ListenerMode::TcpOnly, None).await;
    seed(&session, open.0.path(), &open.2, None).await;
    seed(&session, sealed.0.path(), &sealed.2, Some(KEY)).await;
    seed(&session, other.0.path(), &other.2, Some(OTHER_KEY)).await;
    let peer = session.listen_addr().unwrap();

    let (got_open, got_sealed, got_other) = tokio::join!(
        download(open.1, vec![peer], None, quiet(None)),
        download(sealed.1, vec![peer], Some(KEY), quiet(None)),
        download(other.1, vec![peer], Some(OTHER_KEY), quiet(None)),
    );
    for (received, sent) in [
        (got_open, &open),
        (got_sealed, &sealed),
        (got_other, &other),
    ] {
        assert_eq!(received.files(), files_in(sent.0.path()));
    }

    let lookups = tokio::join!(
        outsider_lookup(sealed.1, peer, Some(OTHER_KEY)),
        outsider_lookup(other.1, peer, Some(KEY)),
        outsider_lookup(open.1, peer, Some(KEY)),
    );
    for events in [lookups.0, lookups.1, lookups.2] {
        assert_learned_nothing(&events);
    }
}
