use std::net::Ipv4Addr;

use librqbit_core::hash_id::Id20;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::{HANDSHAKE_LEN, MAX_PLAINTEXT, OPENING_LEN, REPLY_LEN, SwarmKey, initiate, open};
use crate::type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite};

const KEY: [u8; 32] = [7; 32];
const INFO_HASH: Id20 = librqbit_core::hash_id::Id([0xab; 20]);

fn handshake() -> [u8; HANDSHAKE_LEN] {
    std::array::from_fn(|index| u8::try_from(index).unwrap())
}

async fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (connected, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    (connected.unwrap(), accepted.unwrap().0)
}

fn boxed(stream: TcpStream) -> (BoxAsyncReadVectored, BoxAsyncWrite) {
    let (read, write) = stream.into_split();
    (Box::new(read), Box::new(write))
}

/// Our initiator against our responder, the way the session drives them.
async fn sealed_pair(
    responder_key: SwarmKey,
) -> std::io::Result<(
    (BoxAsyncReadVectored, BoxAsyncWrite),
    (BoxAsyncReadVectored, BoxAsyncWrite),
)> {
    let (left, right) = socket_pair().await;
    let (left_read, left_write) = boxed(left);
    let (mut right_read, right_write) = boxed(right);
    let responder = async move {
        let mut opening = [0; OPENING_LEN];
        right_read.read_exact(&mut opening).await?;
        let opened = open(&responder_key, &INFO_HASH, &opening)
            .ok_or_else(|| std::io::Error::other("opening refused"))?;
        assert_eq!(opened.handshake, handshake());
        opened.reply(right_read, right_write).await
    };
    let (key, handshake) = (SwarmKey::from(KEY), handshake());
    let initiator = initiate(&key, &INFO_HASH, left_read, left_write, &handshake);
    let (initiator, responder) = tokio::join!(initiator, responder);
    Ok((initiator?, responder?))
}

#[tokio::test]
async fn a_sealed_pair_carries_bytes_both_ways() {
    let ((mut a_read, mut a_write), (mut b_read, mut b_write)) =
        sealed_pair(SwarmKey::from(KEY)).await.unwrap();
    // Larger than one frame, and not a multiple of one.
    let payload: Vec<u8> = (0..=u8::MAX)
        .cycle()
        .take(3 * MAX_PLAINTEXT + 123)
        .collect();
    let (sent_a, sent_b, received_b, received_a) = tokio::join!(
        a_write.write_all(&payload),
        b_write.write_all(&payload[..1000]),
        async {
            let mut out = vec![0; payload.len()];
            b_read.read_exact(&mut out).await.map(|_| out)
        },
        async {
            let mut out = vec![0; 1000];
            a_read.read_exact(&mut out).await.map(|_| out)
        },
    );
    sent_a.unwrap();
    sent_b.unwrap();
    assert_eq!(received_b.unwrap(), payload);
    assert_eq!(received_a.unwrap(), payload[..1000]);
}

#[tokio::test]
async fn another_key_cannot_open_the_connection() {
    assert!(sealed_pair(SwarmKey::from([8; 32])).await.is_err());
}

/// The opening our initiator sends, captured before any reply.
async fn an_opening() -> [u8; OPENING_LEN] {
    let (ours, theirs) = socket_pair().await;
    let (read, write) = boxed(ours);
    let initiator = tokio::spawn(async move {
        initiate(&SwarmKey::from(KEY), &INFO_HASH, read, write, &handshake())
            .await
            .map(drop)
    });
    let mut opening = [0; OPENING_LEN];
    theirs
        .into_split()
        .0
        .read_exact(&mut opening)
        .await
        .unwrap();
    initiator.abort();
    opening
}

#[tokio::test]
async fn an_opening_opens_only_with_its_key_and_torrent() {
    let opening = an_opening().await;
    assert!(open(&SwarmKey::from(KEY), &INFO_HASH, &opening).is_some());
    assert!(open(&SwarmKey::from([8; 32]), &INFO_HASH, &opening).is_none());
    assert!(open(&SwarmKey::from(KEY), &Id20::new([0xcd; 20]), &opening).is_none());
    let mut tampered = opening;
    tampered[OPENING_LEN - 1] ^= 1;
    assert!(open(&SwarmKey::from(KEY), &INFO_HASH, &tampered).is_none());
}

#[tokio::test]
async fn two_openings_never_repeat() {
    // Fresh ephemeral keys: a recorded opening reveals nothing about the next.
    assert_ne!(an_opening().await, an_opening().await);
}

/// Our handshake and frames against `snow`, a reference Noise implementation.
mod conformance {
    use super::*;

    fn snow_builder() -> snow::Builder<'static> {
        let mut prologue = super::super::PROLOGUE.to_vec();
        prologue.extend_from_slice(&INFO_HASH.0);
        let prologue: &'static [u8] = prologue.leak();
        snow::Builder::new("Noise_NNpsk0_25519_ChaChaPoly_SHA256".parse().unwrap())
            .psk(0, &KEY)
            .unwrap()
            .prologue(prologue)
            .unwrap()
    }

    /// Two frames each way, so the counter nonce is checked past zero, where
    /// its byte order first shows.
    const MESSAGES: [&[u8]; 2] = [b"first", b"second"];

    async fn write_frame(
        transport: &mut snow::TransportState,
        write: &mut tokio::net::tcp::OwnedWriteHalf,
        message: &[u8],
    ) {
        let mut frame = vec![0; 64];
        let len = transport.write_message(message, &mut frame).unwrap();
        write
            .write_all(&u16::try_from(len).unwrap().to_be_bytes())
            .await
            .unwrap();
        write.write_all(&frame[..len]).await.unwrap();
    }

    async fn read_frame(read: &mut tokio::net::tcp::OwnedReadHalf) -> Vec<u8> {
        let mut header = [0; 2];
        read.read_exact(&mut header).await.unwrap();
        let mut body = vec![0; usize::from(u16::from_be_bytes(header))];
        read.read_exact(&mut body).await.unwrap();
        body
    }

    #[tokio::test]
    async fn our_initiator_talks_to_a_reference_responder() {
        let (ours, theirs) = socket_pair().await;
        let (read, write) = boxed(ours);
        let (mut their_read, mut their_write) = theirs.into_split();
        let reference = async move {
            let mut responder = snow_builder().build_responder().unwrap();
            let mut opening = [0; OPENING_LEN];
            their_read.read_exact(&mut opening).await.unwrap();
            let mut payload = [0; OPENING_LEN];
            let len = responder.read_message(&opening, &mut payload).unwrap();
            assert_eq!(payload[..len], handshake());
            let mut reply = [0; REPLY_LEN];
            assert_eq!(responder.write_message(&[], &mut reply).unwrap(), REPLY_LEN);
            their_write.write_all(&reply).await.unwrap();
            let mut transport = responder.into_transport_mode().unwrap();

            for message in MESSAGES {
                let mut plain = vec![0; MAX_PLAINTEXT];
                let len = transport
                    .read_message(&read_frame(&mut their_read).await, &mut plain)
                    .unwrap();
                assert_eq!(&plain[..len], message);
            }
            for message in MESSAGES {
                write_frame(&mut transport, &mut their_write, message).await;
            }
        };
        let ours = async move {
            let (mut read, mut write) =
                initiate(&SwarmKey::from(KEY), &INFO_HASH, read, write, &handshake())
                    .await
                    .unwrap();
            for message in MESSAGES {
                write.write_all(message).await.unwrap();
            }
            for message in MESSAGES {
                let mut answer = vec![0; message.len()];
                read.read_exact(&mut answer).await.unwrap();
                assert_eq!(answer, message);
            }
        };
        tokio::join!(reference, ours);
    }

    #[tokio::test]
    async fn a_reference_initiator_talks_to_our_responder() {
        let (ours, theirs) = socket_pair().await;
        let (mut read, write) = boxed(ours);
        let (mut their_read, mut their_write) = theirs.into_split();
        let reference = async move {
            let mut initiator = snow_builder().build_initiator().unwrap();
            let mut opening = [0; OPENING_LEN];
            assert_eq!(
                initiator.write_message(&handshake(), &mut opening).unwrap(),
                OPENING_LEN
            );
            their_write.write_all(&opening).await.unwrap();
            let mut reply = [0; REPLY_LEN];
            their_read.read_exact(&mut reply).await.unwrap();
            initiator.read_message(&reply, &mut []).unwrap();
            let mut transport = initiator.into_transport_mode().unwrap();

            for message in MESSAGES {
                write_frame(&mut transport, &mut their_write, message).await;
            }
            for message in MESSAGES {
                let mut plain = vec![0; MAX_PLAINTEXT];
                let len = transport
                    .read_message(&read_frame(&mut their_read).await, &mut plain)
                    .unwrap();
                assert_eq!(&plain[..len], message);
            }
        };
        let ours = async move {
            let mut opening = [0; OPENING_LEN];
            read.read_exact(&mut opening).await.unwrap();
            let opened = open(&SwarmKey::from(KEY), &INFO_HASH, &opening).unwrap();
            assert_eq!(opened.handshake, handshake());
            let (mut read, mut write) = opened.reply(read, write).await.unwrap();
            for message in MESSAGES {
                let mut greeting = vec![0; message.len()];
                read.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, message);
            }
            for message in MESSAGES {
                write.write_all(message).await.unwrap();
            }
        };
        tokio::join!(reference, ours);
    }

    #[tokio::test]
    async fn a_tampered_frame_is_refused() {
        let (ours, theirs) = socket_pair().await;
        let (mut read, write) = boxed(ours);
        let (mut their_read, mut their_write) = theirs.into_split();
        let reference = async move {
            let mut initiator = snow_builder().build_initiator().unwrap();
            let mut opening = [0; OPENING_LEN];
            initiator.write_message(&handshake(), &mut opening).unwrap();
            their_write.write_all(&opening).await.unwrap();
            let mut reply = [0; REPLY_LEN];
            their_read.read_exact(&mut reply).await.unwrap();
            initiator.read_message(&reply, &mut []).unwrap();
            let mut transport = initiator.into_transport_mode().unwrap();
            let mut frame = vec![0; 64];
            let len = transport.write_message(b"from snow", &mut frame).unwrap();
            frame[0] ^= 1;
            their_write
                .write_all(&u16::try_from(len).unwrap().to_be_bytes())
                .await
                .unwrap();
            their_write.write_all(&frame[..len]).await.unwrap();
            their_write
        };
        let ours = async move {
            let mut opening = [0; OPENING_LEN];
            read.read_exact(&mut opening).await.unwrap();
            let opened = open(&SwarmKey::from(KEY), &INFO_HASH, &opening).unwrap();
            let (mut read, _write) = opened.reply(read, write).await.unwrap();
            let mut greeting = [0; 9];
            read.read_exact(&mut greeting).await.unwrap_err().kind()
        };
        let (_keep_open, error) = tokio::join!(reference, ours);
        assert_eq!(error, std::io::ErrorKind::InvalidData);
    }
}
