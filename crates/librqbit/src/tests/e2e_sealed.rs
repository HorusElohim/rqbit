//! Sealed torrents end to end: two real sessions, the production dial and
//! accept paths, and a tap on the wire.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use librqbit_core::magnet::Magnet;
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, CreateTorrentOptions, ListenerMode,
    MetadataProgress, Session, SessionOptions, SessionPersistenceConfig, SwarmKey,
    api::TorrentIdOrHash,
    create_torrent,
    listen::ListenerOptions,
    spawn_utils::BlockingSpawner,
    tests::test_util::{create_default_random_dir_with_torrents, setup_test_logging},
};

const KEY: [u8; 32] = [7; 32];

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

struct Seeded {
    content: tempfile::TempDir,
    info_hash: crate::Id20,
    torrent_bytes: bytes::Bytes,
    session: Arc<Session>,
}

/// A session seeding fresh random files as a sealed torrent.
async fn sealed_seeder(name: &str, mode: ListenerMode) -> Seeded {
    let content = create_default_random_dir_with_torrents(3, 200_000, Some(name));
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
    let session = Session::new_with_opts(content.path().to_owned(), quiet(listening(mode)))
        .await
        .unwrap();
    session
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent_bytes.clone()),
            Some(AddTorrentOptions {
                output_folder: Some(content.path().to_str().unwrap().to_owned()),
                overwrite: true,
                swarm_key: Some(SwarmKey::from(KEY)),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    Seeded {
        content,
        info_hash: torrent.info_hash(),
        torrent_bytes,
        session,
    }
}

/// A TCP relay to `target` that records every byte it forwards.
async fn tap(target: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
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
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    tokio::spawn(async move {
        while let Ok((inbound, _)) = listener.accept().await {
            let Ok(outbound) = TcpStream::connect(target).await else {
                continue;
            };
            let (in_read, in_write) = inbound.into_split();
            let (out_read, out_write) = outbound.into_split();
            tokio::spawn(relay(in_read, out_write, recorded.clone()));
            tokio::spawn(relay(out_read, in_write, recorded.clone()));
        }
    });
    (address, seen)
}

/// Downloads `seeded` by magnet alone through `peer`, sealed with `KEY`.
async fn download(seeded: &Seeded, peer: SocketAddr, options: SessionOptions) -> tempfile::TempDir {
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_receiver").unwrap();
    let receiver = Session::new_with_opts(root.path().to_owned(), options)
        .await
        .unwrap();
    let handle = receiver
        .add_torrent(
            AddTorrent::Url(
                Magnet::from_id20(seeded.info_hash, Vec::new(), None)
                    .to_string()
                    .into(),
            ),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![peer]),
                output_folder: Some(root.path().join("out").to_str().unwrap().to_owned()),
                swarm_key: Some(SwarmKey::from(KEY)),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .into_handle()
        .unwrap();
    timeout(Duration::from_secs(30), handle.wait_until_completed())
        .await
        .expect("a sealed download should complete")
        .unwrap();
    root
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_torrent_crosses_tcp_with_nothing_in_the_clear() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_tcp", ListenerMode::TcpOnly).await;
    let (peer, seen) = tap(seeded.session.listen_addr().unwrap()).await;

    let received = download(&seeded, peer, quiet(None)).await;

    let sent = files_in(seeded.content.path());
    assert_eq!(files_in(&received.path().join("out")), sent);
    let wire = seen.lock().clone();
    assert!(wire.len() > 600_000, "the files crossed the tap");
    assert!(
        !contains(&wire, &seeded.info_hash.0),
        "info hash in the clear"
    );
    assert!(!contains(&wire, b"BitTorrent protocol"));
    assert!(!contains(&wire, b"rqbit"), "client name in the clear");
    for (name, bytes) in sent {
        assert!(
            !contains(&wire, name.as_bytes()),
            "file name {name} in the clear"
        );
        let middle = bytes.len() / 2;
        assert!(
            !contains(&wire, &bytes[middle..middle + 64]),
            "content of {name} in the clear"
        );
    }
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

    let received = download(&seeded, seeded.session.listen_addr().unwrap(), options).await;

    assert_eq!(
        files_in(&received.path().join("out")),
        files_in(seeded.content.path())
    );
}

/// What a lookup learned from a sealed seeder while holding `key`.
async fn lookup_with(seeded: &Seeded, key: Option<SwarmKey>) -> Vec<MetadataProgress> {
    let root = tempfile::TempDir::with_prefix("rqbit_sealed_outsider").unwrap();
    let receiver = Session::new_with_opts(root.path().to_owned(), quiet(None))
        .await
        .unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    let lookup = receiver.add_torrent(
        AddTorrent::Url(
            Magnet::from_id20(seeded.info_hash, Vec::new(), None)
                .to_string()
                .into(),
        ),
        Some(AddTorrentOptions {
            list_only: true,
            initial_peers: Some(vec![seeded.session.listen_addr().unwrap()]),
            swarm_key: key,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_the_key_learns_nothing() {
    setup_test_logging();
    let seeded = sealed_seeder("rqbit_sealed_outsiders", ListenerMode::TcpOnly).await;
    for key in [None, Some(SwarmKey::from([9; 32]))] {
        let events = lookup_with(&seeded, key).await;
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
