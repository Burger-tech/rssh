//! Streaming compression that keeps its history across frames, so repetitive
//! terminal traffic shrinks well, and that gets out of the way for data that
//! does not compress.

use anyhow::{Result, ensure};
use zstd::stream::raw::{CParameter, DParameter, Decoder, Encoder, InBuffer, Operation, OutBuffer};

const WINDOW_LOG: u32 = 18;
/// Below this, zstd's block header costs more than it saves.
const MIN_INPUT: usize = 24;
/// Frames to send uncompressed after compression proves useless.
const BACKOFF: u32 = 64;

pub struct Packer {
    enc: Encoder<'static>,
    enabled: bool,
    misses: u32,
    skip: u32,
}

impl Packer {
    pub fn new(enabled: bool) -> Result<Self> {
        let mut enc = Encoder::new(3)?;
        enc.set_parameter(CParameter::WindowLog(WINDOW_LOG))?;
        Ok(Self { enc, enabled, misses: 0, skip: 0 })
    }

    /// Compress `data` if that is likely to help; `None` means send it as is.
    pub fn pack(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if !self.enabled || data.len() < MIN_INPUT {
            return Ok(None);
        }
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(None);
        }
        let out = self.compress(data)?;
        if data.len() >= 512 {
            let useful = out.len() < data.len() / 20 * 19;
            self.misses = if useful { 0 } else { self.misses + 1 };
            if self.misses >= 2 {
                (self.misses, self.skip) = (1, BACKOFF);
            }
        }
        Ok(Some(out))
    }

    pub fn compress(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        // Compress and flush, growing the output as needed.
        let mut out = vec![0; data.len() / 2 + 256];
        let mut len = 0;
        let mut input = InBuffer::around(data);
        loop {
            let done;
            {
                let mut o = OutBuffer::around(&mut out[len..]);
                if input.pos() < data.len() {
                    self.enc.run(&mut input, &mut o)?;
                    done = false;
                } else {
                    done = self.enc.flush(&mut o)? == 0;
                }
                len += o.pos();
            }
            if done {
                out.truncate(len);
                return Ok(out);
            }
            if len == out.len() {
                out.resize(out.len() * 2, 0);
            }
        }
    }
}

pub struct Unpacker(Decoder<'static>);

impl Unpacker {
    pub fn new() -> Result<Self> {
        let mut dec = Decoder::new()?;
        dec.set_parameter(DParameter::WindowLogMax(WINDOW_LOG))?;
        Ok(Self(dec))
    }

    /// Decompress one frame, refusing to produce more than `max` bytes.
    pub fn unpack(&mut self, data: &[u8], max: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = vec![0; 32 * 1024];
        let mut input = InBuffer::around(data);
        loop {
            let mut o = OutBuffer::around(&mut buf[..]);
            self.0.run(&mut input, &mut o)?;
            let n = o.pos();
            out.extend_from_slice(&buf[..n]);
            ensure!(out.len() <= max, "decompressed frame exceeds limit");
            if input.pos() == data.len() && n < buf.len() {
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_history() {
        let (mut p, mut u) = (Packer::new(true).unwrap(), Unpacker::new().unwrap());
        let line = b"drwxr-xr-x 4 user user 4096 Dec 29 20:47 some-directory-name\r\n";
        let first = p.pack(line).unwrap().unwrap();
        assert_eq!(u.unpack(&first, 1000).unwrap(), line);
        let again = p.pack(line).unwrap().unwrap();
        assert_eq!(u.unpack(&again, 1000).unwrap(), line);
        assert!(again.len() < first.len() / 2, "{} vs {}", again.len(), first.len());
    }

    #[test]
    fn backs_off_on_random_data_and_stays_in_sync() {
        let (mut p, mut u) = (Packer::new(true).unwrap(), Unpacker::new().unwrap());
        let mut raw = 0;
        for i in 0..200 {
            let mut d = vec![0u8; 65536];
            if i < 150 {
                getrandom::fill(&mut d).unwrap();
            }
            match p.pack(&d).unwrap() {
                Some(z) => assert_eq!(u.unpack(&z, 65536).unwrap(), d),
                None => raw += 1,
            }
        }
        assert!(raw > 100);
    }

    #[test]
    fn bombs_and_garbage_are_refused() {
        let z = Packer::new(true).unwrap().compress(&vec![0; 1 << 22]).unwrap();
        assert!(z.len() < 4096);
        assert!(Unpacker::new().unwrap().unpack(&z, 65536).is_err());
        assert!(Unpacker::new().unwrap().unpack(&[0xaa; 64], 65536).is_err());
    }
}
