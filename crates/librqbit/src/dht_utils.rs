use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use buffers::ByteBufOwned;
use futures::{Stream, StreamExt, stream::FuturesUnordered};
use librqbit_core::torrent_metainfo::TorrentMetaV1Info;
use tracing::{Instrument, debug, debug_span};

use crate::{
    SwarmKey,
    metadata_progress::{MetadataObserver, MetadataProgress, classify_failure, redial_delay},
    peer_connection::PeerConnectionOptions,
    peer_info_reader,
    spawn_utils::BlockingSpawner,
    stream_connect::StreamConnector,
};
use librqbit_core::hash_id::Id20;

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ReadMetainfoResult<Rx> {
    Found {
        info: TorrentMetaV1Info<ByteBufOwned>,
        info_bytes: ByteBufOwned,
        rx: Rx,
        seen: HashSet<SocketAddr>,
    },
    ChannelClosed {
        #[allow(dead_code)]
        seen: HashSet<SocketAddr>,
    },
}

/// Reads a torrent's metadata from the first peer that serves it.
///
/// Peers from `addrs_stream` are each dialled once. `direct_addrs` are peers
/// the caller was told about directly (for example in an invitation): they are
/// dialled first and, after a failure, dialled again with a short backoff, so
/// a sender that starts listening late is still reached within this lookup.
#[allow(clippy::too_many_arguments)]
pub async fn read_metainfo_from_peer_receiver<A: Stream<Item = SocketAddr> + Unpin>(
    peer_id: Id20,
    info_hash: Id20,
    direct_addrs: Vec<SocketAddr>,
    addrs_stream: A,
    peer_connection_options: Option<PeerConnectionOptions>,
    connector: Arc<StreamConnector>,
    client_name_and_version: String,
    swarm_key: Option<SwarmKey>,
    observer: Option<MetadataObserver>,
) -> ReadMetainfoResult<A> {
    let mut seen = HashSet::<SocketAddr>::new();
    let direct: HashSet<SocketAddr> = direct_addrs.iter().copied().collect();
    let mut addrs = addrs_stream;

    let semaphore = tokio::sync::Semaphore::new(128);
    let report = |progress: MetadataProgress| {
        if let Some(observer) = &observer {
            observer(progress);
        }
    };

    let read_info_guarded = |addr: SocketAddr, attempt: u32, delay: Duration| {
        let semaphore = &semaphore;
        let connector = connector.clone();
        let client_name_and_version = client_name_and_version.clone();
        let swarm_key = swarm_key.clone();
        let observer = observer.clone();
        async move {
            tokio::time::sleep(delay).await;
            let token = semaphore.acquire().await;
            report(MetadataProgress::Dialing { addr, attempt });
            let ret = peer_info_reader::read_metainfo_from_peer(
                addr,
                peer_id,
                info_hash,
                peer_connection_options,
                // This shouldn't be called anyway as we aren't reading/writing to disk, so it's
                // ok not to use a shared one.
                BlockingSpawner::new(1),
                connector,
                client_name_and_version,
                swarm_key,
                observer,
            )
            .instrument(debug_span!("read_metainfo_from_peer", ?addr))
            .await
            .with_context(|| format!("error reading metainfo from {addr}"));
            drop(token);
            (addr, attempt, ret)
        }
    };

    let mut unordered = FuturesUnordered::new();

    for a in direct_addrs {
        if seen.insert(a) {
            unordered.push(read_info_guarded(a, 1, Duration::ZERO));
        }
    }

    let mut addrs_completed = false;

    loop {
        if addrs_completed && unordered.is_empty() {
            return ReadMetainfoResult::ChannelClosed { seen };
        }

        tokio::select! {
            done = unordered.next(), if !unordered.is_empty() => {
                match done {
                    Some((_, _, Ok((info, info_bytes)))) => return ReadMetainfoResult::Found { info, info_bytes, seen, rx: addrs },
                    Some((addr, attempt, Err(e))) => {
                        debug!("{:#}", e);
                        let retry_in = direct.contains(&addr).then(|| redial_delay(attempt));
                        report(MetadataProgress::Failed {
                            addr,
                            failure: classify_failure(&e),
                            retry_in,
                        });
                        if let Some(delay) = retry_in {
                            unordered.push(read_info_guarded(addr, attempt + 1, delay));
                        }
                    },
                    None => unreachable!()
                }
            }

            next_addr = addrs.next(), if !addrs_completed => {
                match next_addr {
                    Some(addr) => {
                        if seen.insert(addr) {
                            unordered.push(read_info_guarded(addr, 1, Duration::ZERO));
                        }
                        continue;
                    },
                    None => {
                        addrs_completed = true;
                    },
                }
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use dht::{DhtBuilder, Id20};
    use librqbit_core::peer_id::generate_peer_id;

    use super::*;
    use std::{
        str::FromStr,
        sync::{Arc, Once},
    };

    static LOG_INIT: Once = Once::new();

    fn init_logging() {
        #[allow(unused_must_use)]
        LOG_INIT.call_once(|| {
            // pretty_env_logger::try_init();
        })
    }

    #[tokio::test]
    #[ignore]
    async fn read_metainfo_from_dht() {
        init_logging();

        let info_hash = Id20::from_str("cab507494d02ebb1178b38f2e9d7be299c86b862").unwrap();
        let dht = DhtBuilder::new().await.unwrap();

        let peer_rx = dht.get_peers(info_hash, None);
        let peer_id = generate_peer_id(b"-xx1234-");
        match read_metainfo_from_peer_receiver(
            peer_id,
            info_hash,
            Vec::new(),
            peer_rx,
            None,
            Arc::new(StreamConnector::new(Default::default()).await.unwrap()),
            crate::client_name_and_version().to_owned(),
            None,
            None,
        )
        .await
        {
            ReadMetainfoResult::Found { info, .. } => dbg!(info),
            ReadMetainfoResult::ChannelClosed { .. } => todo!("should not have happened"),
        };
    }
}
