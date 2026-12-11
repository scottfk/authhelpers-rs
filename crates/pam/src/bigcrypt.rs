//! `bigcrypt.c`: DES-crypt extended to passwords longer than 8 bytes, as some old
//! Unixes stored them: each further 8-byte segment is crypted with the first two
//! characters of the previous segment's result as its salt, and the results are
//! joined (13 characters, then 11 more per segment, up to 16 segments).

use crate::sys::{CryptData, Secret, cstring, wipe};
use std::ffi::CStr;

const MAX_PASS_LEN: usize = 16;
const SEGMENT_SIZE: usize = 8;
const SALT_SIZE: usize = 2;
const KEYBUF_SIZE: usize = MAX_PASS_LEN * SEGMENT_SIZE + SALT_SIZE;
const ESEGMENT_SIZE: usize = 11;
const CBUF_SIZE: usize = MAX_PASS_LEN * ESEGMENT_SIZE + SALT_SIZE + 1;

/// The C string at the start of `b` (which has a NUL in it).
fn c_at(b: &[u8]) -> &CStr {
    CStr::from_bytes_until_nul(b).expect("a NUL in the buffer")
}

/// `strncpy(dst, src, dst.len())`.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// `bigcrypt(key, salt)`; `None` where `crypt_r()` fails.
pub fn bigcrypt(key: &[u8], salt: &[u8]) -> Option<Secret> {
    let mut cbuf = Secret(vec![0u8; CBUF_SIZE]);
    let mut keybuf = Secret(vec![0u8; KEYBUF_SIZE + 1]);
    let mut cdata = CryptData::new();
    let salt = cstring(salt);

    strncpy(&mut keybuf.0[..KEYBUF_SIZE], key);
    // A conventional DES hash: only the first segment counts.
    if salt.as_bytes().len() == SALT_SIZE + ESEGMENT_SIZE {
        keybuf.0[SEGMENT_SIZE] = 0;
    }
    let keylen = c_at(&keybuf.0).to_bytes().len();
    let n_seg = if keylen == 0 { 1 } else { 1 + (keylen - 1) / SEGMENT_SIZE }.min(MAX_PASS_LEN);

    let tmp = cdata.crypt(c_at(&keybuf.0), &salt)?;
    strncpy(&mut cbuf.0[..ESEGMENT_SIZE + SALT_SIZE], &tmp.0);
    let mut cipher = ESEGMENT_SIZE + SALT_SIZE;
    let mut plain = SEGMENT_SIZE;
    let mut salt_at = cipher - ESEGMENT_SIZE;

    for _ in 2..=n_seg {
        let setting = c_at(&cbuf.0[salt_at..]).to_owned();
        let tmp = cdata.crypt(c_at(&keybuf.0[plain..]), &setting)?;
        // Skip the salt of the segments after the first.
        strncpy(&mut cbuf.0[cipher..cipher + ESEGMENT_SIZE], tmp.0.get(SALT_SIZE..).unwrap_or(&[]));
        cipher += ESEGMENT_SIZE;
        plain += SEGMENT_SIZE;
        salt_at = cipher - ESEGMENT_SIZE;
    }
    wipe(&mut keybuf.0);
    Some(Secret(c_at(&cbuf.0).to_bytes().to_vec()))
}
