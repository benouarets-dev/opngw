//! The encrypted container of a tenant export (ADR-0071).
//!
//! `OPNGWTX1`, a random salt and the Argon2id parameters form the header; the key is derived
//! from the passphrase with them. The body is a series of AES-256-GCM chunks of up to 1 MiB
//! (`u32` length, ciphertext with tag); the nonce is the chunk's index, the additional data is the
//! header and whether the chunk is the last, so chunks cannot be reordered, dropped or appended,
//! and a truncated archive is noticed. The plaintext is a series of entries: kind (`u8`), name
//! (`u32` length, UTF-8), data (`u64` length, bytes).

use std::io::{Read, Write};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

const MAGIC: &[u8; 8] = b"OPNGWTX1";
const HEADER: usize = 8 + 16 + 12;
const CHUNK: usize = 1024 * 1024;
const TAG: usize = 16;
/// Longest entry name.
const MAX_NAME: usize = 4096;

/// Argon2id cost of the key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Memory in KiB.
    pub memory: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl Default for Cost {
    /// 64 MiB, three passes: about a second per guess on a server.
    fn default() -> Self {
        Self {
            memory: 64 * 1024,
            iterations: 3,
            lanes: 1,
        }
    }
}

/// Why an archive cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("not a tenant export")]
    Format,
    #[error("wrong passphrase or damaged archive")]
    Decrypt,
    #[error("the archive is incomplete")]
    Truncated,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

fn key(passphrase: &str, salt: &[u8], cost: Cost) -> Result<LessSafeKey, ArchiveError> {
    // Weaker settings than these would make guessing cheap, stronger ones could keep an import
    // busy for hours; the header comes from the archive.
    if !(8 * 1024..=1024 * 1024).contains(&cost.memory)
        || !(1..=10).contains(&cost.iterations)
        || !(1..=8).contains(&cost.lanes)
    {
        return Err(ArchiveError::Format);
    }
    let params = argon2::Params::new(cost.memory, cost.iterations, cost.lanes, Some(32))
        .map_err(|_| ArchiveError::Format)?;
    let mut bytes = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut bytes)
        .map_err(|_| ArchiveError::Format)?;
    let key = UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| ArchiveError::Format)?;
    Ok(LessSafeKey::new(key))
}

fn nonce(index: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn aad(header: &[u8; HEADER], last: bool) -> Vec<u8> {
    let mut aad = header.to_vec();
    aad.push(u8::from(last));
    aad
}

/// Encrypts into `out`; call [`Writer::finish`] at the end.
pub struct Writer<W: Write> {
    out: W,
    key: LessSafeKey,
    header: [u8; HEADER],
    buffer: Vec<u8>,
    index: u64,
}

impl<W: Write> std::fmt::Debug for Writer<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("chunks", &self.index)
            .finish_non_exhaustive()
    }
}

impl<W: Write> Writer<W> {
    /// Writes the header and derives the key.
    ///
    /// # Errors
    ///
    /// The random number generator or `out` failed.
    pub fn new(mut out: W, passphrase: &str, cost: Cost) -> Result<Self, ArchiveError> {
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(MAGIC);
        SystemRandom::new()
            .fill(&mut header[8..24])
            .map_err(|_| ArchiveError::Format)?;
        header[24..28].copy_from_slice(&cost.memory.to_be_bytes());
        header[28..32].copy_from_slice(&cost.iterations.to_be_bytes());
        header[32..36].copy_from_slice(&cost.lanes.to_be_bytes());
        let key = key(passphrase, &header[8..24], cost)?;
        out.write_all(&header)?;
        Ok(Self {
            out,
            key,
            header,
            buffer: Vec::with_capacity(CHUNK),
            index: 0,
        })
    }

    fn seal(&mut self, last: bool) -> std::io::Result<()> {
        let mut chunk = std::mem::take(&mut self.buffer);
        self.key
            .seal_in_place_append_tag(
                nonce(self.index),
                Aad::from(aad(&self.header, last)),
                &mut chunk,
            )
            .map_err(|_| std::io::Error::other("encryption failed"))?;
        self.index += 1;
        let length = u32::try_from(chunk.len()).map_err(std::io::Error::other)?;
        self.out.write_all(&length.to_be_bytes())?;
        self.out.write_all(&chunk)?;
        self.buffer = Vec::with_capacity(CHUNK);
        Ok(())
    }

    /// Writes one entry whose data comes from `data` (exactly `length` bytes).
    ///
    /// # Errors
    ///
    /// `data` was shorter, or writing failed.
    pub fn entry(
        &mut self,
        kind: u8,
        name: &str,
        length: u64,
        data: &mut dyn Read,
    ) -> Result<(), ArchiveError> {
        let name_length = u32::try_from(name.len()).map_err(|_| ArchiveError::Format)?;
        self.write_all(&[kind])?;
        self.write_all(&name_length.to_be_bytes())?;
        self.write_all(name.as_bytes())?;
        self.write_all(&length.to_be_bytes())?;
        let copied = std::io::copy(&mut data.take(length), self)?;
        if copied == length {
            Ok(())
        } else {
            Err(ArchiveError::Truncated)
        }
    }

    /// Writes an entry from memory.
    ///
    /// # Errors
    ///
    /// Writing failed.
    pub fn bytes(&mut self, kind: u8, name: &str, data: &[u8]) -> Result<(), ArchiveError> {
        self.entry(kind, name, data.len() as u64, &mut &data[..])
    }

    /// Seals the last chunk.
    ///
    /// # Errors
    ///
    /// Writing failed.
    pub fn finish(mut self) -> Result<W, ArchiveError> {
        self.seal(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let room = CHUNK - self.buffer.len();
        let taken = data.len().min(room);
        self.buffer.extend_from_slice(&data[..taken]);
        if self.buffer.len() == CHUNK {
            self.seal(false)?;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Decrypts what a [`Writer`] produced.
pub struct Reader<R: Read> {
    input: R,
    key: LessSafeKey,
    header: [u8; HEADER],
    plain: Vec<u8>,
    at: usize,
    index: u64,
    done: bool,
}

impl<R: Read> std::fmt::Debug for Reader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("chunks", &self.index)
            .finish_non_exhaustive()
    }
}

impl<R: Read> Reader<R> {
    /// Reads the header and derives the key.
    ///
    /// # Errors
    ///
    /// Not an export, or reading failed.
    pub fn new(mut input: R, passphrase: &str) -> Result<Self, ArchiveError> {
        let mut header = [0u8; HEADER];
        input
            .read_exact(&mut header)
            .map_err(|_| ArchiveError::Format)?;
        if &header[..8] != MAGIC {
            return Err(ArchiveError::Format);
        }
        let number = |at: usize| {
            u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        let cost = Cost {
            memory: number(24),
            iterations: number(28),
            lanes: number(32),
        };
        let key = key(passphrase, &header[8..24], cost)?;
        Ok(Self {
            input,
            key,
            header,
            plain: Vec::new(),
            at: 0,
            index: 0,
            done: false,
        })
    }

    /// Decrypts the next chunk; `false` after the last.
    fn next_chunk(&mut self) -> Result<bool, ArchiveError> {
        if self.done {
            // Nothing may follow the last chunk.
            let mut probe = [0u8; 1];
            return match self.input.read(&mut probe)? {
                0 => Ok(false),
                _ => Err(ArchiveError::Decrypt),
            };
        }
        let mut length = [0u8; 4];
        self.input
            .read_exact(&mut length)
            .map_err(|_| ArchiveError::Truncated)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(TAG..=CHUNK + TAG).contains(&length) {
            return Err(ArchiveError::Decrypt);
        }
        let mut chunk = vec![0u8; length];
        self.input
            .read_exact(&mut chunk)
            .map_err(|_| ArchiveError::Truncated)?;
        // Not last first: every chunk but the final one.
        for last in [false, true] {
            let mut attempt = chunk.clone();
            if let Ok(plain) = self.key.open_in_place(
                nonce(self.index),
                Aad::from(aad(&self.header, last)),
                &mut attempt,
            ) {
                let plain = plain.to_vec();
                self.index += 1;
                self.done = last;
                self.plain = plain;
                self.at = 0;
                return Ok(true);
            }
        }
        Err(ArchiveError::Decrypt)
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<usize, ArchiveError> {
        while self.at == self.plain.len() {
            if !self.next_chunk()? {
                return Ok(0);
            }
        }
        let n = out.len().min(self.plain.len() - self.at);
        out[..n].copy_from_slice(&self.plain[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }

    /// The next entry: kind, name and data length; `None` at the end. Read the data with
    /// [`Read`] (exactly the length) before asking for the next entry.
    ///
    /// # Errors
    ///
    /// Wrong passphrase, damage or truncation.
    pub fn next_entry(&mut self) -> Result<Option<(u8, String, u64)>, ArchiveError> {
        let mut kind = [0u8; 1];
        if self.fill(&mut kind)? == 0 {
            // The end must be the end of the last chunk.
            return if self.done {
                Ok(None)
            } else {
                Err(ArchiveError::Truncated)
            };
        }
        let mut length = [0u8; 4];
        self.read_exact(&mut length)
            .map_err(|_| ArchiveError::Truncated)?;
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_NAME {
            return Err(ArchiveError::Format);
        }
        let mut name = vec![0u8; length];
        self.read_exact(&mut name)
            .map_err(|_| ArchiveError::Truncated)?;
        let name = String::from_utf8(name).map_err(|_| ArchiveError::Format)?;
        let mut size = [0u8; 8];
        self.read_exact(&mut size)
            .map_err(|_| ArchiveError::Truncated)?;
        Ok(Some((kind[0], name, u64::from_be_bytes(size))))
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.fill(out).map_err(|e| match e {
            ArchiveError::Io(e) => e,
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: Cost = Cost {
        memory: 8 * 1024,
        iterations: 1,
        lanes: 1,
    };

    fn archive(passphrase: &str) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), passphrase, CHEAP).unwrap();
        writer.bytes(1, "manifest.json", b"{}").unwrap();
        let big: Vec<u8> = (0..3 * CHUNK + 17)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        writer.bytes(2, "big", &big).unwrap();
        writer.bytes(3, "empty", b"").unwrap();
        writer.finish().unwrap()
    }

    fn entries(bytes: &[u8], passphrase: &str) -> Result<Vec<(u8, String, Vec<u8>)>, ArchiveError> {
        let mut reader = Reader::new(bytes, passphrase)?;
        let mut out = Vec::new();
        while let Some((kind, name, length)) = reader.next_entry()? {
            let mut data = vec![0u8; usize::try_from(length).unwrap()];
            reader.read_exact(&mut data)?;
            out.push((kind, name, data));
        }
        Ok(out)
    }

    #[test]
    fn round_trip() {
        let bytes = archive("correct horse");
        let read = entries(&bytes, "correct horse").unwrap();
        assert_eq!(read.len(), 3);
        assert_eq!(read[0], (1, "manifest.json".to_owned(), b"{}".to_vec()));
        assert_eq!(read[1].2.len(), 3 * CHUNK + 17);
        assert_eq!(read[2].2.len(), 0);
    }

    #[test]
    fn wrong_passphrases_damage_and_truncation_are_noticed() {
        let bytes = archive("correct horse");
        assert!(matches!(
            entries(&bytes, "wrong"),
            Err(ArchiveError::Decrypt)
        ));
        let mut damaged = bytes.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 1;
        assert!(entries(&damaged, "correct horse").is_err());
        // Dropping the last chunk (cut at a chunk boundary) is noticed as well.
        let first_chunk = HEADER + 4 + CHUNK + TAG;
        assert!(entries(&bytes[..first_chunk], "correct horse").is_err());
        assert!(entries(&bytes[..bytes.len() - 1], "correct horse").is_err());
        let mut appended = bytes.clone();
        appended.extend_from_slice(&bytes[HEADER..HEADER + 40]);
        assert!(entries(&appended, "correct horse").is_err());
        assert!(matches!(
            entries(b"something else entirely......................", "x"),
            Err(ArchiveError::Format)
        ));
    }
}
