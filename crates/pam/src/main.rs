//! `unix_chkpwd`: a port of Linux-PAM 1.7.4's pam_unix helper (`unix_chkpwd.c`).
//!
//! Installed setgid `shadow`. pam_unix runs it when the process it's in can't
//! read `shadow` itself (a screen locker, say), in two ways:
//!
//! - `unix_chkpwd USER nullok|nonull`, with the password and a NUL on stdin (a
//!   pipe): exits 0 if it's right, 7 (`PAM_AUTH_ERR`) if not, 9
//!   (`PAM_AUTHINFO_UNAVAIL`) if the user or their hash can't be found;
//! - `unix_chkpwd USER chkexpiry`: prints the days left before the password must
//!   be changed (-1 if nothing to say) and exits with the account's status by its
//!   `shadow` aging.
//!
//! A caller other than root may ask only about itself: for anyone else, the helper
//! first drops its privileges for good, so it can't read `shadow`. Run from a
//! terminal, or with the wrong number of arguments, it complains, logs, and
//! sleeps 10 seconds.
//!
//! Gentoo's build has no audit, SELinux or pwaccess support, and neither has this.

#![cfg_attr(not(test), no_main)]

mod bigcrypt;
mod md5crypt;
mod passverify;
mod sys;

use core::ffi::{CStr, c_char, c_int};

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_SYSTEM_ERR: c_int = 4;
pub const PAM_AUTH_ERR: c_int = 7;
pub const PAM_AUTHINFO_UNAVAIL: c_int = 9;
pub const PAM_USER_UNKNOWN: c_int = 10;
pub const PAM_NEW_AUTHTOK_REQD: c_int = 12;
pub const PAM_ACCT_EXPIRED: c_int = 13;
pub const PAM_AUTHTOK_ERR: c_int = 20;
pub const PAM_AUTHTOK_EXPIRED: c_int = 27;

/// The longest password pam_unix passes.
pub const PAM_MAX_RESP_SIZE: usize = 512;

/// `_check_expiry()`.
fn check_expiry(uname: &CStr) -> c_int {
    match passverify::get_account_info(uname) {
        Err((retval, _)) => {
            sys::log(libc::LOG_ERR, &[&b"could not obtain user info ("[..], uname.to_bytes(), b")"].concat());
            sys::write(1, b"-1\n");
            retval
        }
        Ok((_, None)) => {
            sys::write(1, b"-1\n");
            PAM_SUCCESS
        }
        Ok((_, Some(sp))) => {
            let (retval, daysleft) = passverify::check_shadow_expiry(&sp);
            sys::write(1, format!("{daysleft}\n").as_bytes());
            retval
        }
    }
}

/// Drops to the real uid and gid for good (for a caller asking about someone
/// else); `false` if that fails or can be undone.
fn drop_privileges() -> bool {
    let (ruid, euid, rgid, egid) = sys::ids();
    if rgid != egid && !sys::setregid(rgid, rgid) {
        return false;
    }
    if ruid != euid && !sys::setreuid(ruid, ruid) {
        return false;
    }
    // Check that it can't change back.
    if rgid != egid && sys::setegid(egid) {
        return false;
    }
    if ruid != euid && sys::seteuid(euid) {
        return false;
    }
    true
}

fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    sys::setup_signals();
    let (ruid, ..) = sys::ids();

    // A pipe from pam_unix, not a terminal: to discourage casual use.
    if sys::isatty(libc::STDIN_FILENO) || argc != 3 {
        sys::log(libc::LOG_NOTICE, format!("inappropriate use of Unix helper binary [UID={}]", ruid as i32).as_bytes());
        sys::write(
            2,
            b"This binary is not designed for running in this way\n\
              -- the system administrator has been informed\n",
        );
        sys::sleep(10); // to discourage/annoy the user
        return PAM_SYSTEM_ERR;
    }
    // SAFETY: argc is 3, so argv[1] and argv[2] are C's NUL-terminated arguments.
    let (user, option) = unsafe { (CStr::from_ptr(*argv.add(1)), CStr::from_ptr(*argv.add(2))) };

    // Anyone but root may ask only about themselves.
    if ruid != 0 && sys::getpwuid_name(ruid).as_deref() != Some(user.to_bytes()) && !drop_privileges() {
        return PAM_AUTH_ERR;
    }

    let nullok = match option.to_bytes() {
        b"chkexpiry" => return check_expiry(user),
        b"nullok" => true,
        b"nonull" => false,
        _ => return PAM_SYSTEM_ERR,
    };

    let mut pass = sys::Secret(vec![0u8; PAM_MAX_RESP_SIZE + 1]);
    let buf: &mut [u8; PAM_MAX_RESP_SIZE + 1] = pass.0.as_mut_slice().try_into().expect("the buffer's size");
    if !passverify::read_password(libc::STDIN_FILENO, buf) {
        sys::log(libc::LOG_DEBUG, b"no password supplied");
        buf[0] = 0;
    }
    let p = CStr::from_bytes_until_nul(buf).expect("a NUL in the buffer").to_bytes();
    let blankpass = p.is_empty();

    let retval = passverify::helper_verify_password(user, p, nullok);
    drop(pass);

    if retval != PAM_SUCCESS {
        if !nullok || !blankpass {
            // A blank password, with nullok, is only a test: not logged.
            sys::log(libc::LOG_NOTICE, &[&b"password check failed for user ("[..], user.to_bytes(), b")"].concat());
        }
        // Unknown to the helper means unavailable to pam_unix.
        return if retval == PAM_USER_UNKNOWN { PAM_AUTHINFO_UNAVAIL } else { PAM_AUTH_ERR };
    }
    PAM_SUCCESS
}

/// C's `main()`. Going through it rather than Rust's keeps the process as C would
/// have it: the Rust runtime's start-up doesn't run, so it doesn't open `/dev/null`
/// over closed standard descriptors, change `SIGPIPE`, or install its own
/// `SIGSEGV` handler over the helper's.
#[cfg(not(test))]
#[unsafe(export_name = "main")]
extern "C" fn c_main(argc: c_int, argv: *const *const c_char) -> c_int {
    main(argc, argv)
}
