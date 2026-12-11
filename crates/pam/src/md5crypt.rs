//! `md5.c` and `md5_crypt.c`: pam_unix's own MD5 and `$1$` MD5-crypt, built twice
//! upstream. `Goodcrypt_md5()` (`md5_good.c`, with `HIGHFIRST`) is standard MD5;
//! `Brokencrypt_md5()` (`md5_broken.c`) skips the byte reversals, so it reads and
//! writes words in the host's byte order. On a little-endian host the two are the
//! same; on a big-endian one the broken variant matches hashes made by an old
//! buggy build, which is why `verify_pwd_hash()` tries it second.

use crate::sys::wipe;

/// Which build: `Good` is standard MD5, `Broken` uses the host's byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Good,
    Broken,
}

/// `struct MD5Context`.
struct Md5 {
    buf: [u32; 4],
    bits: [u32; 2],
    input: [u8; 64],
    variant: Variant,
}

/// The sines' constants, one per step.
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8,
    0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87,
    0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039,
    0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
];

/// Each round's rotations.
const S: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];

/// `MD5Transform()`.
fn transform(buf: &mut [u32; 4], x: &[u32; 16]) {
    let [mut a, mut b, mut c, mut d] = *buf;
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => (d ^ (b & (c ^ d)), i),
            1 => (c ^ (d & (b ^ c)), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let t = a.wrapping_add(f).wrapping_add(x[g]).wrapping_add(K[i]).rotate_left(S[i / 16][i % 4]).wrapping_add(b);
        (a, b, c, d) = (d, t, b, c);
    }
    buf[0] = buf[0].wrapping_add(a);
    buf[1] = buf[1].wrapping_add(b);
    buf[2] = buf[2].wrapping_add(c);
    buf[3] = buf[3].wrapping_add(d);
}

impl Md5 {
    /// `MD5Init()`.
    fn new(variant: Variant) -> Md5 {
        Md5 { buf: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], bits: [0, 0], input: [0; 64], variant }
    }

    /// The first `n` words of the input block, as `byteReverse()` leaves them.
    fn words(&self, n: usize) -> [u32; 16] {
        let mut w = [0u32; 16];
        for (i, b) in self.input.as_chunks::<4>().0.iter().take(n).enumerate() {
            w[i] = match self.variant {
                Variant::Good => u32::from_le_bytes(*b),
                Variant::Broken => u32::from_ne_bytes(*b),
            };
        }
        w
    }

    fn transform_block(&mut self) {
        let w = self.words(16);
        transform(&mut self.buf, &w);
    }

    /// `MD5Update()`.
    fn update(&mut self, mut data: &[u8]) {
        let len = data.len() as u32;
        let t = self.bits[0];
        self.bits[0] = t.wrapping_add(len << 3);
        if self.bits[0] < t {
            self.bits[1] = self.bits[1].wrapping_add(1);
        }
        self.bits[1] = self.bits[1].wrapping_add(len >> 29);
        let t = ((t >> 3) & 0x3f) as usize;
        if t != 0 {
            let room = 64 - t;
            if data.len() < room {
                self.input[t..t + data.len()].copy_from_slice(data);
                return;
            }
            self.input[t..].copy_from_slice(&data[..room]);
            self.transform_block();
            data = &data[room..];
        }
        while data.len() >= 64 {
            self.input.copy_from_slice(&data[..64]);
            self.transform_block();
            data = &data[64..];
        }
        self.input[..data.len()].copy_from_slice(data);
    }

    /// `MD5Final()`.
    fn finish(mut self) -> [u8; 16] {
        let count = ((self.bits[0] >> 3) & 0x3f) as usize;
        self.input[count] = 0x80;
        let p = count + 1;
        let count = 63 - count;
        if count < 8 {
            self.input[p..].fill(0);
            self.transform_block();
            self.input[..56].fill(0);
        } else {
            self.input[p..p + count - 8].fill(0);
        }
        let mut w = self.words(14);
        w[14] = self.bits[0];
        w[15] = self.bits[1];
        transform(&mut self.buf, &w);
        let mut digest = [0u8; 16];
        for (i, v) in self.buf.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&match self.variant {
                Variant::Good => v.to_le_bytes(),
                Variant::Broken => v.to_ne_bytes(),
            });
        }
        wipe(&mut self.input);
        self.buf = [0; 4];
        digest
    }
}

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(out: &mut Vec<u8>, mut v: u32, n: usize) {
    for _ in 0..n {
        out.push(ITOA64[(v & 0x3f) as usize]);
        v >>= 6;
    }
}

/// `Goodcrypt_md5()` / `Brokencrypt_md5()`: `$1$SALT$HASH` for `pw`, with the salt
/// taken from `salt` after an optional `$1$`, up to a `$` and at most 8 bytes.
pub fn crypt_md5(pw: &[u8], salt: &[u8], variant: Variant) -> Vec<u8> {
    const MAGIC: &[u8] = b"$1$";
    let sp = salt.strip_prefix(MAGIC).unwrap_or(salt);
    let sl = sp.iter().take(8).take_while(|&&c| c != b'$' && c != 0).count();
    let sp = &sp[..sl];

    let mut ctx = Md5::new(variant);
    ctx.update(pw);
    ctx.update(MAGIC);
    ctx.update(sp);

    let mut ctx1 = Md5::new(variant);
    ctx1.update(pw);
    ctx1.update(sp);
    ctx1.update(pw);
    let mut fin = ctx1.finish();
    let mut pl = pw.len() as isize;
    while pl > 0 {
        ctx.update(&fin[..pl.min(16) as usize]);
        pl -= 16;
    }
    wipe(&mut fin);

    // "Then something really weird": j stays 0, and final is all zeros by now.
    let mut i = pw.len();
    while i != 0 {
        if i & 1 != 0 {
            ctx.update(&fin[..1]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    fin = ctx.finish();

    for i in 0..1000 {
        let mut ctx1 = Md5::new(variant);
        if i & 1 != 0 {
            ctx1.update(pw);
        } else {
            ctx1.update(&fin);
        }
        if i % 3 != 0 {
            ctx1.update(sp);
        }
        if i % 7 != 0 {
            ctx1.update(pw);
        }
        if i & 1 != 0 {
            ctx1.update(&fin);
        } else {
            ctx1.update(pw);
        }
        fin = ctx1.finish();
    }

    let f = |i: usize| fin[i] as u32;
    let mut out = Vec::with_capacity(3 + sl + 1 + 22);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(sp);
    out.push(b'$');
    to64(&mut out, (f(0) << 16) | (f(6) << 8) | f(12), 4);
    to64(&mut out, (f(1) << 16) | (f(7) << 8) | f(13), 4);
    to64(&mut out, (f(2) << 16) | (f(8) << 8) | f(14), 4);
    to64(&mut out, (f(3) << 16) | (f(9) << 8) | f(15), 4);
    to64(&mut out, (f(4) << 16) | (f(10) << 8) | f(5), 4);
    to64(&mut out, f(11), 2);
    wipe(&mut fin);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: [u8; 16]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md5_vectors() {
        for (input, want) in [
            (&b""[..], "d41d8cd98f00b204e9800998ecf8427e"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            let mut m = Md5::new(Variant::Good);
            m.update(input);
            assert_eq!(hex(m.finish()), want);
        }
    }

    #[test]
    fn md5_crypt_vectors() {
        // From libxcrypt's crypt("pw", "$1$saltsalt").
        assert_eq!(crypt_md5(b"pw", b"$1$saltsalt", Variant::Good), b"$1$saltsalt$6SNdNaZLKst2LlSm7oPPL1");
        #[cfg(target_endian = "little")]
        assert_eq!(crypt_md5(b"pw", b"$1$saltsalt", Variant::Broken), b"$1$saltsalt$6SNdNaZLKst2LlSm7oPPL1");
    }
}
