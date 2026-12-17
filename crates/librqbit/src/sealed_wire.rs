//! The peer wire protocol inside a Noise channel, for torrents given a
//! [`SwarmKey`].
//!
//! Such a torrent talks to peers only through
//! `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, keyed by the swarm key and bound to
//! the torrent's info hash. A peer without the key cannot open a connection
//! and learns nothing from one: not the info hash, not a file name, not a
//! byte. Torrents without a key keep speaking plain BitTorrent on the same
//! port.
//!
//! The opening message carries the initiator's BitTorrent handshake, and the
//! responder sends its own right behind its reply, so sealing adds no round
//! trip. Every later write becomes one frame, `[u16 length][ciphertext][tag]`,
//! sealed in place with a per-direction key and a counter nonce.
//!
//! Built on `ring` alone (already in every build through rustls); the tests
//! check it against `snow`, a reference Noise implementation.

use std::{
    fmt,
    io::{self, IoSliceMut},
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
};

use librqbit_core::hash_id::Id20;
use ring::{aead, agreement, digest, hmac, rand::SystemRandom};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    type_aliases::{BoxAsyncReadVectored, BoxAsyncWrite},
    vectored_traits::AsyncReadVectored,
};

const PROTOCOL_NAME: &[u8] = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// Followed by the info hash, so one key can never open another torrent's swarm.
const PROLOGUE: &[u8] = b"rqbit sealed peer wire v1";

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// The BitTorrent handshake an opening carries.
const HANDSHAKE_LEN: usize = 68;
/// What an initiator sends first: its ephemeral key and sealed handshake.
pub(crate) const OPENING_LEN: usize = KEY_LEN + HANDSHAKE_LEN + TAG_LEN;
/// What a responder answers: its ephemeral key and an empty sealed payload.
const REPLY_LEN: usize = KEY_LEN + TAG_LEN;

/// Large enough that a 16 KiB block message is one frame.
const MAX_PLAINTEXT: usize = 0x4400;
const MAX_FRAME: usize = 2 + MAX_PLAINTEXT + TAG_LEN;
/// Room for a frame being received while the one before it is handed out.
const READ_BUFFER: usize = 2 * MAX_FRAME;

/// The secret that admits a peer to a torrent's sealed swarm.
#[derive(Clone, PartialEq, Eq)]
pub struct SwarmKey([u8; KEY_LEN]);

impl From<[u8; KEY_LEN]> for SwarmKey {
    fn from(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for SwarmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SwarmKey(..)")
    }
}

impl Serialize for SwarmKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for SwarmKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut bytes = [0; KEY_LEN];
        hex::decode_to_slice(String::deserialize(deserializer)?, &mut bytes)
            .map_err(serde::de::Error::custom)?;
        Ok(Self(bytes))
    }
}

/// Opens a sealed connection: sends `handshake` inside the opening, reads the
/// reply, and answers with the sealed halves.
pub(crate) async fn initiate(
    key: &SwarmKey,
    info_hash: &Id20,
    mut read: BoxAsyncReadVectored,
    mut write: BoxAsyncWrite,
    handshake: &[u8],
) -> io::Result<(BoxAsyncReadVectored, BoxAsyncWrite)> {
    let handshake: &[u8; HANDSHAKE_LEN] = handshake.try_into().map_err(|_| invalid("handshake"))?;
    let mut noise = NoiseState::new(key, info_hash);
    let ephemeral = generate_ephemeral()?;
    let mut opening = [0; OPENING_LEN];
    noise.send_ephemeral(&ephemeral, &mut opening[..KEY_LEN])?;
    opening[KEY_LEN..KEY_LEN + HANDSHAKE_LEN].copy_from_slice(handshake);
    noise.encrypt_and_hash(&mut opening[KEY_LEN..])?;
    write.write_all(&opening).await?;

    let mut reply = [0; REPLY_LEN];
    read.read_exact(&mut reply).await?;
    let (their_ephemeral, payload) = reply.split_at_mut(KEY_LEN);
    noise.receive_ephemeral(their_ephemeral);
    noise.mix_shared_secret(ephemeral, their_ephemeral)?;
    noise.decrypt_and_hash(payload)?;
    let [sending, receiving] = noise.split();
    Ok(seal(read, write, sending, receiving))
}

/// An opening that one of our keys could read.
pub(crate) struct Opened {
    noise: NoiseState,
    their_ephemeral: [u8; KEY_LEN],
    /// The initiator's BitTorrent handshake.
    pub(crate) handshake: [u8; HANDSHAKE_LEN],
}

/// Reads `opening` with `key`, or `None` when it was sealed with another key
/// or for another torrent.
pub(crate) fn open(
    key: &SwarmKey,
    info_hash: &Id20,
    opening: &[u8; OPENING_LEN],
) -> Option<Opened> {
    let mut noise = NoiseState::new(key, info_hash);
    let mut opening = *opening;
    let (their_ephemeral, payload) = opening.split_at_mut(KEY_LEN);
    noise.receive_ephemeral(their_ephemeral);
    let handshake = noise.decrypt_and_hash(payload).ok()?.try_into().ok()?;
    Some(Opened {
        noise,
        their_ephemeral: their_ephemeral.try_into().ok()?,
        handshake,
    })
}

impl Opened {
    /// Sends the reply that completes the handshake, and answers with the
    /// sealed halves.
    pub(crate) async fn reply(
        mut self,
        read: BoxAsyncReadVectored,
        mut write: BoxAsyncWrite,
    ) -> io::Result<(BoxAsyncReadVectored, BoxAsyncWrite)> {
        let ephemeral = generate_ephemeral()?;
        let mut reply = [0; REPLY_LEN];
        self.noise
            .send_ephemeral(&ephemeral, &mut reply[..KEY_LEN])?;
        self.noise
            .mix_shared_secret(ephemeral, &self.their_ephemeral)?;
        self.noise.encrypt_and_hash(&mut reply[KEY_LEN..])?;
        write.write_all(&reply).await?;
        let [receiving, sending] = self.noise.split();
        Ok(seal(read, write, sending, receiving))
    }
}

fn seal(
    read: BoxAsyncReadVectored,
    write: BoxAsyncWrite,
    sending: Cipher,
    receiving: Cipher,
) -> (BoxAsyncReadVectored, BoxAsyncWrite) {
    (
        Box::new(SealedReader {
            inner: read,
            cipher: receiving,
            buf: vec![0; READ_BUFFER].into_boxed_slice(),
            plain: 0..0,
            sealed: 0..0,
        }),
        Box::new(SealedWriter {
            inner: write,
            cipher: sending,
            frame: vec![0; MAX_FRAME].into_boxed_slice(),
            unsent: 0..0,
            accepted: 0,
        }),
    )
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("sealed peer wire: bad {what}"),
    )
}

fn generate_ephemeral() -> io::Result<agreement::EphemeralPrivateKey> {
    agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
        .map_err(|_| io::Error::other("sealed peer wire: no randomness"))
}

/// ChaCha20-Poly1305 with Noise's nonce: 32 zero bits, then a little-endian
/// counter.
struct Cipher {
    key: aead::LessSafeKey,
    nonce: u64,
}

impl Cipher {
    fn new(key: &[u8; KEY_LEN]) -> Self {
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key)
            .expect("a 32-byte ChaCha20-Poly1305 key");
        Self {
            key: aead::LessSafeKey::new(key),
            nonce: 0,
        }
    }

    fn next_nonce(&mut self) -> io::Result<aead::Nonce> {
        let mut nonce = [0; aead::NONCE_LEN];
        nonce[4..].copy_from_slice(&self.nonce.to_le_bytes());
        // Noise reserves the last value; reaching it would take centuries.
        self.nonce = self
            .nonce
            .checked_add(1)
            .filter(|next| *next != u64::MAX)
            .ok_or_else(|| invalid("nonce"))?;
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }

    /// Seals `in_out` (plaintext followed by room for the tag) in place.
    fn seal(&mut self, ad: &[u8], in_out: &mut [u8]) -> io::Result<()> {
        let (plaintext, tag) = in_out.split_at_mut(in_out.len() - TAG_LEN);
        let nonce = self.next_nonce()?;
        let sealed = self
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(ad), plaintext)
            .map_err(|_| invalid("plaintext"))?;
        tag.copy_from_slice(sealed.as_ref());
        Ok(())
    }

    /// Opens `in_out` (ciphertext and tag) in place, answering the plaintext.
    fn open<'a>(&mut self, ad: &[u8], in_out: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.next_nonce()?;
        self.key
            .open_in_place(nonce, aead::Aad::from(ad), in_out)
            .map_err(|_| invalid("frame"))
    }
}

/// Noise's symmetric state for `NNpsk0`, which needs only its ephemeral keys.
struct NoiseState {
    chaining_key: [u8; KEY_LEN],
    hash: [u8; KEY_LEN],
    cipher: Cipher,
}

impl NoiseState {
    /// Initialized, with the prologue and the `psk` token already mixed in.
    fn new(key: &SwarmKey, info_hash: &Id20) -> Self {
        // The name is longer than a hash, so the state starts from its hash.
        let name = digest::digest(&digest::SHA256, PROTOCOL_NAME);
        let name: [u8; KEY_LEN] = name.as_ref().try_into().expect("SHA-256 is 32 bytes");
        let mut state = Self {
            chaining_key: name,
            hash: name,
            cipher: Cipher::new(&[0; KEY_LEN]),
        };
        state.mix_hash(&[PROLOGUE, &info_hash.0]);
        let [chaining_key, hash, cipher] = hkdf(&state.chaining_key, &key.0);
        state.chaining_key = chaining_key;
        state.mix_hash(&[&hash]);
        state.cipher = Cipher::new(&cipher);
        state
    }

    /// The hash of the current hash followed by `data`.
    fn hash_with(&self, data: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(&self.hash);
        data.iter().for_each(|part| context.update(part));
        context
            .finish()
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    fn mix_hash(&mut self, data: &[&[u8]]) {
        self.hash = self.hash_with(data);
    }

    fn mix_key(&mut self, input: &[u8]) {
        let [chaining_key, cipher] = hkdf(&self.chaining_key, input);
        self.chaining_key = chaining_key;
        self.cipher = Cipher::new(&cipher);
    }

    /// The `e` token in a `psk` handshake: hashed, and mixed into the key.
    fn send_ephemeral(
        &mut self,
        ephemeral: &agreement::EphemeralPrivateKey,
        out: &mut [u8],
    ) -> io::Result<()> {
        let public = ephemeral
            .compute_public_key()
            .map_err(|_| invalid("ephemeral key"))?;
        out.copy_from_slice(public.as_ref());
        self.receive_ephemeral(out);
        Ok(())
    }

    fn receive_ephemeral(&mut self, public: &[u8]) {
        self.mix_hash(&[public]);
        self.mix_key(public);
    }

    /// The `ee` token.
    fn mix_shared_secret(
        &mut self,
        ours: agreement::EphemeralPrivateKey,
        theirs: &[u8],
    ) -> io::Result<()> {
        let theirs = agreement::UnparsedPublicKey::new(&agreement::X25519, theirs);
        let secret =
            agreement::agree_ephemeral(ours, &theirs, |secret| <[u8; KEY_LEN]>::try_from(secret))
                .map_err(|_| invalid("ephemeral key"))?
                .map_err(|_| invalid("shared secret"))?;
        self.mix_key(&secret);
        Ok(())
    }

    fn encrypt_and_hash(&mut self, in_out: &mut [u8]) -> io::Result<()> {
        self.cipher.seal(&self.hash, in_out)?;
        self.mix_hash(&[in_out]);
        Ok(())
    }

    fn decrypt_and_hash<'a>(&mut self, in_out: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        // The transcript takes the ciphertext, which opening overwrites.
        let next_hash = self.hash_with(&[in_out]);
        let plaintext = self.cipher.open(&self.hash, in_out)?;
        self.hash = next_hash;
        Ok(plaintext)
    }

    /// The initiator's sending cipher first, then the responder's.
    fn split(self) -> [Cipher; 2] {
        let [first, second] = hkdf(&self.chaining_key, &[]);
        [Cipher::new(&first), Cipher::new(&second)]
    }
}

/// Noise's HKDF: HMAC-SHA256 with the chaining key, then `N` chained outputs.
fn hkdf<const N: usize>(chaining_key: &[u8; KEY_LEN], input: &[u8]) -> [[u8; KEY_LEN]; N] {
    let temp = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, chaining_key), input);
    let temp = hmac::Key::new(hmac::HMAC_SHA256, temp.as_ref());
    let mut outputs = [[0; KEY_LEN]; N];
    for (index, counter) in (0..N).zip(1u8..) {
        let mut context = hmac::Context::with_key(&temp);
        if let Some(previous) = index.checked_sub(1) {
            context.update(&outputs[previous]);
        }
        context.update(&[counter]);
        outputs[index].copy_from_slice(context.sign().as_ref());
    }
    outputs
}

/// Opens frames as they arrive and hands out their plaintext.
struct SealedReader {
    inner: BoxAsyncReadVectored,
    cipher: Cipher,
    buf: Box<[u8]>,
    /// Opened bytes not yet handed out.
    plain: Range<usize>,
    /// Received bytes not yet opened.
    sealed: Range<usize>,
}

impl SealedReader {
    /// Ready once plaintext is waiting, or with none at a clean end of stream.
    fn poll_plain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.plain.is_empty() {
            if let Some(frame_len) = self.complete_frame()? {
                let start = self.sealed.start + 2;
                let plaintext = self
                    .cipher
                    .open(&[], &mut self.buf[start..start + frame_len])?
                    .len();
                self.plain = start..start + plaintext;
                self.sealed.start = start + frame_len;
                continue;
            }
            if self.sealed.is_empty() {
                self.sealed = 0..0;
            } else if self.sealed.start + MAX_FRAME > READ_BUFFER {
                self.buf.copy_within(self.sealed.clone(), 0);
                self.sealed = 0..self.sealed.len();
            }
            let mut unfilled = tokio::io::ReadBuf::new(&mut self.buf[self.sealed.end..]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut unfilled))?;
            let received = unfilled.filled().len();
            if received == 0 {
                return Poll::Ready(if self.sealed.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.sealed.end += received;
        }
        Poll::Ready(Ok(()))
    }

    /// The length of the frame at the front, once all of it has arrived.
    fn complete_frame(&self) -> io::Result<Option<usize>> {
        let sealed = &self.buf[self.sealed.clone()];
        let Some(header) = sealed.first_chunk::<2>() else {
            return Ok(None);
        };
        let frame_len = usize::from(u16::from_be_bytes(*header));
        if !(TAG_LEN..=MAX_FRAME - 2).contains(&frame_len) {
            return Err(invalid("frame length"));
        }
        Ok((sealed.len() >= 2 + frame_len).then_some(frame_len))
    }

    fn take_plain(&mut self, out: &mut [u8]) -> usize {
        let taken = out.len().min(self.plain.len());
        out[..taken].copy_from_slice(&self.buf[self.plain.start..self.plain.start + taken]);
        self.plain.start += taken;
        taken
    }
}

impl AsyncRead for SealedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_plain(cx))?;
        let taken = this.take_plain(out.initialize_unfilled());
        out.advance(taken);
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadVectored for SealedReader {
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        vec: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_plain(cx))?;
        Poll::Ready(Ok(vec.iter_mut().map(|out| this.take_plain(out)).sum()))
    }
}

/// Seals each write into one frame.
///
/// Like any record layer, a write that returned `Pending` must be retried with
/// the same bytes, as `write_all` does: its frame is already sealed.
struct SealedWriter {
    inner: BoxAsyncWrite,
    cipher: Cipher,
    frame: Box<[u8]>,
    unsent: Range<usize>,
    /// The plaintext length the frame in flight carries.
    accepted: usize,
}

impl SealedWriter {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.unsent.is_empty() {
            let sent =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.frame[self.unsent.clone()]))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.unsent.start += sent;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SealedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.unsent.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let len = buf.len().min(MAX_PLAINTEXT);
            let frame_len = len + TAG_LEN;
            let header = u16::try_from(frame_len).map_err(|_| invalid("frame length"))?;
            this.frame[2..2 + len].copy_from_slice(&buf[..len]);
            this.cipher.seal(&[], &mut this.frame[2..2 + frame_len])?;
            this.frame[..2].copy_from_slice(&header.to_be_bytes());
            this.unsent = 0..2 + frame_len;
            this.accepted = len;
        }
        ready!(this.poll_send(cx))?;
        Poll::Ready(Ok(this.accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
