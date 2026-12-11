//! The parts of `passverify.c` (and `pam_inline.h`) that `unix_chkpwd` is built
//! with (`HELPER_COMPILE`): looking up the user's hash, checking a password against
//! it, reading the password from pam_unix, and the `shadow` aging rules.

use crate::md5crypt::{Variant, crypt_md5};
use crate::sys::{self, CryptData, Passwd, Secret, Spwd, cstring};
use crate::{PAM_ACCT_EXPIRED, PAM_AUTH_ERR, PAM_AUTHINFO_UNAVAIL, PAM_AUTHTOK_ERR, PAM_AUTHTOK_EXPIRED};
use crate::{PAM_MAX_RESP_SIZE, PAM_NEW_AUTHTOK_REQD, PAM_SUCCESS, PAM_USER_UNKNOWN};
use core::ffi::{CStr, c_int, c_long};

/// `strip_hpux_aging()`: a non-`$` hash longer than 13 bytes ends at the first byte
/// past the 13th that isn't in the crypt alphabet (HP-UX appends aging after a
/// comma).
fn strip_hpux_aging(hash: &mut Vec<u8>) {
    const VALID: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./";
    if hash.first() != Some(&b'$')
        && hash.len() > 13
        && let Some(i) = hash[13..].iter().position(|c| !VALID.contains(c))
    {
        sys::wipe(&mut hash[13 + i..]);
        hash.truncate(13 + i);
    }
}

/// `pam_consttime_streq()`: whether `u` and `s` are equal, in time that depends on
/// `u`'s length only.
fn consttime_streq(u: &[u8], s: &[u8]) -> bool {
    let mut ret = 0u8;
    let mut j = 0;
    for i in 0..=u.len() {
        let uc = u.get(i).copied().unwrap_or(0);
        let sc = s.get(j).copied().unwrap_or(0);
        ret |= uc ^ sc;
        j += (sc != 0) as usize;
    }
    core::hint::black_box(ret) == 0
}

/// `verify_pwd_hash()`: whether the password `p` matches `hash` (which loses any
/// HP-UX aging first).
pub fn verify_pwd_hash(p: &[u8], hash: &mut Secret, nullok: bool) -> c_int {
    strip_hpux_aging(&mut hash.0);
    let h = &hash.0;
    if p.is_empty() && !nullok {
        return PAM_AUTH_ERR;
    }
    if h.is_empty() {
        // An empty stored password: only an empty one, with nullok, matches.
        return if p.is_empty() && nullok { PAM_SUCCESS } else { PAM_AUTH_ERR };
    }
    if h[0] == b'*' || h[0] == b'!' {
        return PAM_AUTH_ERR;
    }
    let pp: Option<Secret> = if h.starts_with(b"$1$") {
        let good = Secret(crypt_md5(p, h, Variant::Good));
        if consttime_streq(&good.0, h) { Some(good) } else { Some(Secret(crypt_md5(p, h, Variant::Broken))) }
    } else if h[0] != b'$' && h.len() >= 13 {
        let mut pp = crate::bigcrypt::bigcrypt(p, h);
        if let Some(pp) = pp.as_mut()
            && h.len() == 13
            && pp.0.len() > 13
        {
            sys::wipe(&mut pp.0[13..]);
            pp.0.truncate(13);
        }
        pp
    } else {
        // Not one pam_unix knows: maybe libcrypt does.
        let setting = cstring(h);
        let shown = &h[..h.len().min(6)];
        match sys::checksalt(&setting) {
            sys::CRYPT_SALT_METHOD_DISABLED => sys::log(
                libc::LOG_ERR,
                &[&b"The support for password hash \""[..], shown, b"\" has been disabled in libcrypt configuration."]
                    .concat(),
            ),
            sys::CRYPT_SALT_INVALID => {
                sys::log(libc::LOG_ERR, &[&b"The password hash \""[..], shown, b"\" is unknown to libcrypt."].concat())
            }
            _ => {}
        }
        CryptData::new().crypt(&cstring(p), &setting)
    };
    match pp {
        Some(pp) if consttime_streq(&pp.0, h) => PAM_SUCCESS,
        _ => PAM_AUTH_ERR,
    }
}

/// `is_pwd_shadowed()`: the hash is in `shadow` (`x`, or `##` and the user's name).
fn is_pwd_shadowed(pw: &Passwd) -> bool {
    let p = &pw.passwd.0;
    p == b"x" || (p.starts_with(b"##") && p[2..] == pw.name[..])
}

/// `get_account_info()`: the user's `passwd` entry and, if the hash is shadowed,
/// `shadow` entry. `Err` is `PAM_USER_UNKNOWN` (no `passwd` entry) or
/// `PAM_AUTHINFO_UNAVAIL` (a shadowed hash that can't be read), with the `passwd`
/// entry if there was one.
pub fn get_account_info(name: &CStr) -> Result<(Passwd, Option<Spwd>), (c_int, Option<Passwd>)> {
    let Some(pw) = sys::getpwnam(name) else { return Err((PAM_USER_UNKNOWN, None)) };
    if !is_pwd_shadowed(&pw) {
        return Ok((pw, None));
    }
    match sys::getspnam(name) {
        Some(sp) if sp.pwdp.is_some() => Ok((pw, Some(sp))),
        _ => Err((PAM_AUTHINFO_UNAVAIL, Some(pw))),
    }
}

/// `helper_verify_password()`.
pub fn helper_verify_password(name: &CStr, p: &[u8], nullok: bool) -> c_int {
    // get_pwd_hash(): the shadow hash, or else passwd's.
    let hash = match get_account_info(name) {
        Ok((pw, sp)) => Some(match sp.and_then(|mut sp| sp.pwdp.take()) {
            Some(h) => h,
            None => Secret(pw.passwd.0.clone()),
        }),
        Err(_) => None,
    };
    match hash {
        Some(mut hash) => verify_pwd_hash(p, &mut hash, nullok),
        None => {
            sys::log(libc::LOG_NOTICE, b"check pass; user unknown");
            PAM_USER_UNKNOWN
        }
    }
}

/// `check_shadow_expiry()`: the account's status by its `shadow` aging, and the
/// days left to change the password (-1 when there's nothing to say).
pub fn check_shadow_expiry(sp: &Spwd) -> (c_int, c_long) {
    let mut daysleft: c_long = -1;
    let curdays = (sys::time() / (60 * 60 * 24)) as c_long;
    if sp.expire >= 0 && curdays >= sp.expire {
        return (PAM_ACCT_EXPIRED, daysleft);
    }
    if sp.lstchg == 0 {
        return (PAM_NEW_AUTHTOK_REQD, 0);
    }
    if sp.lstchg < 0 {
        return (PAM_SUCCESS, daysleft);
    }
    if curdays < sp.lstchg {
        sys::log(libc::LOG_DEBUG, &[&b"account "[..], &sp.namp, b" has password changed in future"].concat());
        return (PAM_SUCCESS, daysleft);
    }
    let passed = curdays.wrapping_sub(sp.lstchg);
    if sp.max >= 0 {
        if sp.inact >= 0 {
            let inact = if sp.max < c_long::MAX - sp.inact { sp.max + sp.inact } else { c_long::MAX };
            if passed >= inact {
                return (PAM_AUTHTOK_EXPIRED, inact.wrapping_sub(passed));
            }
        }
        if passed >= sp.max {
            return (PAM_NEW_AUTHTOK_REQD, daysleft);
        }
        if sp.warn > 0 {
            let warn = if sp.warn > sp.max { -1 } else { sp.max - sp.warn };
            if passed >= warn {
                daysleft = sp.max.wrapping_sub(passed);
            }
        }
    }
    if sp.min > 0 && passed < sp.min {
        // Too soon to change it again; ignored unless a change is attempted.
        return (PAM_AUTHTOK_ERR, daysleft);
    }
    (PAM_SUCCESS, daysleft)
}

/// `pam_read_passwords(fd, 1, ...)`: reads one NUL-terminated password into `buf`
/// (`PAM_MAX_RESP_SIZE + 1` bytes), wiping whatever came after the NUL. Returns
/// whether it got one: without a NUL in the first `PAM_MAX_RESP_SIZE + 1` bytes,
/// or on end of file or a read error first, there's none (and `buf` is wiped).
pub fn read_password(fd: c_int, buf: &mut [u8; PAM_MAX_RESP_SIZE + 1]) -> bool {
    let mut offset = 0;
    loop {
        let rbytes = match sys::read(fd, &mut buf[offset..]) {
            Err(libc::EINTR) => continue,
            Err(_) | Ok(0) => break,
            Ok(n) => n,
        };
        if let Some(nul) = buf[offset..offset + rbytes].iter().position(|&c| c == 0) {
            sys::wipe(&mut buf[offset + nul + 1..offset + rbytes]);
            return true;
        }
        offset += rbytes;
    }
    sys::wipe(&mut buf[..offset]);
    false
}
