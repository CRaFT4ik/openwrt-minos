use sha2::{Digest, Sha256};
use std::{fs::File, io, os::unix::fs::FileExt};

/// Hash the executable descriptor without sharing a cursor with any probes.
pub(super) fn sha256(binary: &File) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buf = [0; 32768];
    let mut offset = 0;
    loop {
        let n = binary.read_at(&mut buf, offset)?;
        if n == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buf[..n]);
        offset += n as u64;
    }
}
