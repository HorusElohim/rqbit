use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use librqbit_core::magnet::Magnet;
use parking_lot::Mutex;
use tokio::time::timeout;

use crate::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, CreateTorrentOptions, ListenerMode,
    MetadataFailure, MetadataProgress, Session, SessionOptions, SessionPersistenceConfig,
    api::TorrentIdOrHash,
    create_torrent,
    listen::ListenerOptions,
    spawn_utils::BlockingSpawner,
    tests::test_util::{create_default_random_dir_with_torrents, setup_test_logging},
};

/// A port nothing listens on yet: bound once by the OS, then released.
fn free_local_port() -> SocketAddr {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

fn quiet_session_options(listen: Option<ListenerOptions>) -> SessionOptions {
    SessionOptions {
        dht: None,
        listen,
        disable_local_service_discovery: true,
        disable_trackers: true,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_peer_that_starts_listening_late_is_redialled_and_reported() {
    setup_test_logging();
    let content = create_default_random_dir_with_torrents(2, 300_000, Some("rqbit_progress"));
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
    let info_hash = torrent.info_hash();
    let torrent_bytes = torrent.as_bytes().unwrap();
    let sender_addr = free_local_port();

    let events = Arc::new(Mutex::new(Vec::<MetadataProgress>::new()));
    let receiver_root = tempfile::TempDir::with_prefix("rqbit_progress_receiver").unwrap();
    let receiver =
        Session::new_with_opts(receiver_root.path().to_owned(), quiet_session_options(None))
            .await
            .unwrap();
    let lookup = {
        let events = events.clone();
        let magnet = Magnet::from_id20(info_hash, Vec::new(), None).to_string();
        tokio::spawn(async move {
            receiver
                .add_torrent(
                    AddTorrent::Url(magnet.into()),
                    Some(AddTorrentOptions {
                        list_only: true,
                        initial_peers: Some(vec![sender_addr]),
                        metadata_observer: Some(Arc::new(move |progress| {
                            events.lock().push(progress)
                        })),
                        ..Default::default()
                    }),
                )
                .await
        })
    };

    // The receiver's first dial is refused; the sender only starts listening now.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let sender = Session::new_with_opts(
        content.path().to_owned(),
        quiet_session_options(Some(ListenerOptions {
            mode: ListenerMode::TcpOnly,
            listen_addr: sender_addr,
            ..Default::default()
        })),
    )
    .await
    .unwrap();
    sender
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent_bytes),
            Some(AddTorrentOptions {
                output_folder: Some(content.path().to_str().unwrap().to_owned()),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    let listed = match timeout(Duration::from_secs(20), lookup)
        .await
        .expect("the lookup should finish once the sender listens")
        .unwrap()
        .unwrap()
    {
        AddTorrentResponse::ListOnly(listed) => listed,
        _ => panic!("expected a list-only response"),
    };
    assert_eq!(listed.info_hash, info_hash);

    let events = events.lock().clone();
    assert_eq!(
        events.first(),
        Some(&MetadataProgress::Dialing {
            addr: sender_addr,
            attempt: 1
        })
    );
    assert!(events.contains(&MetadataProgress::Failed {
        addr: sender_addr,
        failure: MetadataFailure::Refused,
        retry_in: Some(Duration::from_secs(1)),
    }));
    assert!(events.contains(&MetadataProgress::Connected { addr: sender_addr }));
    let offered = events.iter().find_map(|event| match event {
        MetadataProgress::Offered { metadata_bytes, .. } => Some(*metadata_bytes),
        _ => None,
    });
    let offered = offered.expect("the sender should announce the metadata size");
    assert!(offered > 0 && offered as usize <= listed.torrent_bytes.len());
    assert_eq!(
        events.last(),
        Some(&MetadataProgress::Received {
            addr: sender_addr,
            received_bytes: offered,
            metadata_bytes: offered,
        })
    );
}

/// The sender a download names directly (an invitation's peer) can be away
/// for a while, like an iPhone app in the background. Once it listens again
/// the download must reach it within seconds, not after an hour-long backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_redials_its_direct_peer_within_seconds_once_it_listens() {
    setup_test_logging();
    let content = create_default_random_dir_with_torrents(2, 300_000, Some("rqbit_redial"));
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
    let sender_addr = free_local_port();

    let receiver_root = tempfile::TempDir::with_prefix("rqbit_redial_receiver").unwrap();
    let receiver =
        Session::new_with_opts(receiver_root.path().to_owned(), quiet_session_options(None))
            .await
            .unwrap();
    let download = receiver
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent_bytes.clone()),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![sender_addr]),
                output_folder: Some(
                    receiver_root
                        .path()
                        .join("out")
                        .to_str()
                        .unwrap()
                        .to_owned(),
                ),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .into_handle()
        .unwrap();

    // The first dial is refused: nothing listens yet. Ordinary peers would
    // now wait at least ten seconds before the next dial.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let sender = Session::new_with_opts(
        content.path().to_owned(),
        quiet_session_options(Some(ListenerOptions {
            mode: ListenerMode::TcpOnly,
            listen_addr: sender_addr,
            ..Default::default()
        })),
    )
    .await
    .unwrap();
    sender
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent_bytes),
            Some(AddTorrentOptions {
                output_folder: Some(content.path().to_str().unwrap().to_owned()),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    timeout(Duration::from_secs(8), download.wait_until_completed())
        .await
        .expect("the download should redial its sender within seconds")
        .unwrap();
}

/// The receiver restarts while its direct peer is offline. The restored
/// download keeps that peer and redials it as soon as it listens, with no
/// DHT, tracker or app to hand the address over again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_download_redials_its_direct_peer() {
    setup_test_logging();
    let content = create_default_random_dir_with_torrents(2, 300_000, Some("rqbit_restore_redial"));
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
    let info_hash = torrent.info_hash();
    let torrent_bytes = torrent.as_bytes().unwrap();
    let sender_addr = free_local_port();

    let receiver_root = tempfile::TempDir::with_prefix("rqbit_restore_redial_receiver").unwrap();
    let options = || SessionOptions {
        persistence: Some(SessionPersistenceConfig::Json {
            folder: Some(receiver_root.path().join("session")),
        }),
        ..quiet_session_options(None)
    };
    let first = Session::new_with_opts(receiver_root.path().to_owned(), options())
        .await
        .unwrap();
    first
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent_bytes.clone()),
            Some(AddTorrentOptions {
                initial_peers: Some(vec![sender_addr]),
                output_folder: Some(
                    receiver_root
                        .path()
                        .join("out")
                        .to_str()
                        .unwrap()
                        .to_owned(),
                ),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    first.stop().await;
    drop(first);

    let restored = Session::new_with_opts(receiver_root.path().to_owned(), options())
        .await
        .unwrap();
    let download = restored
        .get(TorrentIdOrHash::Hash(info_hash))
        .expect("restored from the session file");
    assert_eq!(download.shared().options.initial_peers, vec![sender_addr]);

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let sender = Session::new_with_opts(
        content.path().to_owned(),
        quiet_session_options(Some(ListenerOptions {
            mode: ListenerMode::TcpOnly,
            listen_addr: sender_addr,
            ..Default::default()
        })),
    )
    .await
    .unwrap();
    sender
        .add_torrent(
            AddTorrent::TorrentFileBytes(torrent_bytes),
            Some(AddTorrentOptions {
                output_folder: Some(content.path().to_str().unwrap().to_owned()),
                overwrite: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    timeout(Duration::from_secs(8), download.wait_until_completed())
        .await
        .expect("the restored download should redial its sender within seconds")
        .unwrap();
}
