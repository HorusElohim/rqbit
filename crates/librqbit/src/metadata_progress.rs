//! What a magnet's metadata lookup is doing, peer by peer, as it happens.
//!
//! A lookup can take seconds or never finish; these events let a caller show
//! which peer was tried, how it answered, and how much of the metadata has
//! arrived, instead of an unexplained wait.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

/// Why one attempt to read metadata from a peer ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataFailure {
    /// The peer's device answered, but nothing accepted the connection.
    Refused,
    /// No route reached the peer's address.
    Unreachable,
    /// The peer did not answer in time.
    TimedOut,
    /// The metadata the peer sent does not match the info hash.
    Corrupt,
    /// The peer connected, then closed or would not serve the metadata.
    Closed,
}

/// One step of a metadata lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataProgress {
    /// Dialling `addr`; `attempt` counts from 1.
    Dialing { addr: SocketAddr, attempt: u32 },
    /// The peer answered the handshake for this info hash.
    Connected { addr: SocketAddr },
    /// The peer has the metadata and announced its size.
    Offered {
        addr: SocketAddr,
        metadata_bytes: u32,
    },
    /// Bytes of metadata received from `addr` so far.
    Received {
        addr: SocketAddr,
        received_bytes: u32,
        metadata_bytes: u32,
    },
    /// The attempt ended. A direct peer is dialled again after `retry_in`.
    Failed {
        addr: SocketAddr,
        failure: MetadataFailure,
        retry_in: Option<Duration>,
    },
}

/// Receives every [`MetadataProgress`] of one lookup. Called inline: keep it
/// cheap and non-blocking.
pub type MetadataObserver = Arc<dyn Fn(MetadataProgress) + Send + Sync>;

/// How long a direct peer waits before its next dial, by failed attempt.
pub(crate) fn redial_delay(failed_attempts: u32) -> Duration {
    const BACKOFF_SECONDS: [u64; 3] = [1, 2, 4];
    let step = (failed_attempts.saturating_sub(1) as usize).min(BACKOFF_SECONDS.len() - 1);
    Duration::from_secs(BACKOFF_SECONDS[step])
}

/// The metadata a peer sent hashed to something other than the info hash.
#[derive(Debug, thiserror::Error)]
#[error("info checksum invalid")]
pub(crate) struct InfoChecksumMismatch;

pub(crate) fn classify_failure(error: &anyhow::Error) -> MetadataFailure {
    for cause in error.chain() {
        if cause.is::<InfoChecksumMismatch>() {
            return MetadataFailure::Corrupt;
        }
        let io_error = match cause.downcast_ref::<crate::Error>() {
            Some(crate::Error::Timeout(_)) => return MetadataFailure::TimedOut,
            Some(error) => tcp_connect_io_error(error),
            None => cause.downcast_ref::<io::Error>(),
        };
        if let Some(failure) = io_error.and_then(failure_of_io_error) {
            return failure;
        }
    }
    MetadataFailure::Closed
}

/// The socket error behind a failed TCP dial. The dual-stack socket error
/// carries it as a field, not as an error source.
fn tcp_connect_io_error(error: &crate::Error) -> Option<&io::Error> {
    match error {
        crate::Error::TcpConnect(tcp) | crate::Error::Connect { tcp, .. } => match tcp {
            librqbit_dualstack_sockets::Error::Connect(io_error) => Some(io_error),
            _ => None,
        },
        _ => None,
    }
}

fn failure_of_io_error(error: &io::Error) -> Option<MetadataFailure> {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => Some(MetadataFailure::Refused),
        io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::AddrNotAvailable => Some(MetadataFailure::Unreachable),
        io::ErrorKind::TimedOut => Some(MetadataFailure::TimedOut),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_peers_back_off_to_four_seconds() {
        let delays: Vec<u64> = (1..=5).map(|n| redial_delay(n).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 4, 4]);
    }

    #[test]
    fn a_failure_is_named_by_its_deepest_known_cause() {
        let refused = anyhow::Error::new(crate::Error::TcpConnect(
            librqbit_dualstack_sockets::Error::Connect(io::ErrorKind::ConnectionRefused.into()),
        ))
        .context("error reading metainfo");
        let unreachable = anyhow::Error::new(io::Error::from(io::ErrorKind::HostUnreachable));
        let timed_out = anyhow::Error::new(crate::Error::Timeout("connecting"));
        let corrupt = anyhow::Error::new(InfoChecksumMismatch);
        let closed = anyhow::anyhow!("peer does not support ut_metadata");

        assert_eq!(classify_failure(&refused), MetadataFailure::Refused);
        assert_eq!(classify_failure(&unreachable), MetadataFailure::Unreachable);
        assert_eq!(classify_failure(&timed_out), MetadataFailure::TimedOut);
        assert_eq!(classify_failure(&corrupt), MetadataFailure::Corrupt);
        assert_eq!(classify_failure(&closed), MetadataFailure::Closed);
    }
}
