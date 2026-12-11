//! Every call into libc and libcrypt that `unix_chkpwd` makes, as safe wrappers.

use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use std::ffi::CString;

#[link(name = "crypt")]
unsafe extern "C" {
    fn crypt_r(phrase: *const c_char, setting: *const c_char, data: *mut c_void) -> *mut c_char;
    fn crypt_checksalt(setting: *const c_char) -> c_int;
}

/// `crypt_checksalt()`: the hash isn't one libcrypt knows.
pub const CRYPT_SALT_INVALID: c_int = 1;
/// `crypt_checksalt()`: the hash's method is disabled.
pub const CRYPT_SALT_METHOD_DISABLED: c_int = 2;

/// Overwrites `b` with zeros in a way the compiler keeps.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: x is a valid, aligned &mut u8.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// A byte string that's wiped when dropped: passwords and hashes.
#[derive(Default)]
pub struct Secret(pub Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A NUL-terminated copy of `b`, which has no NUL in it (it came from a C string).
pub fn cstring(b: &[u8]) -> CString {
    CString::new(b).expect("no NUL in a C string's bytes")
}

/// libxcrypt's `struct crypt_data` (32768 bytes), zeroed as by `calloc()` and wiped
/// when dropped.
pub struct CryptData(Box<[u128]>);

impl core::fmt::Debug for CryptData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CryptData(..)")
    }
}

impl CryptData {
    const WORDS: usize = 32768 / 16;

    pub fn new() -> CryptData {
        CryptData(vec![0u128; Self::WORDS].into_boxed_slice())
    }

    /// `crypt_r(phrase, setting, data)`, copied; `None` where it returns NULL.
    pub fn crypt(&mut self, phrase: &CStr, setting: &CStr) -> Option<Secret> {
        // SAFETY: both strings are NUL-terminated, and the buffer is a whole struct
        // crypt_data; the result points into it and is copied before it changes.
        unsafe {
            let p = crypt_r(phrase.as_ptr(), setting.as_ptr(), self.0.as_mut_ptr().cast());
            if p.is_null() { None } else { Some(Secret(CStr::from_ptr(p).to_bytes().to_vec())) }
        }
    }
}

impl Drop for CryptData {
    fn drop(&mut self) {
        // SAFETY: the u128 slice is also a valid, initialized u8 slice of 16 times
        // the length.
        let bytes = unsafe { core::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast::<u8>(), self.0.len() * 16) };
        wipe(bytes);
    }
}

/// `crypt_checksalt(setting)`.
pub fn checksalt(setting: &CStr) -> c_int {
    // SAFETY: setting is NUL-terminated.
    unsafe { crypt_checksalt(setting.as_ptr()) }
}

/// `helper_log_err()`: one message to syslog as `unix_chkpwd[PID]`, facility
/// authpriv, opening and closing the log around it.
pub fn log(priority: c_int, msg: &[u8]) {
    let msg = CString::new(msg).unwrap_or_default();
    // SAFETY: the ident is a static string (openlog keeps the pointer), the format
    // takes one string argument, and msg is NUL-terminated.
    unsafe {
        libc::openlog(c"unix_chkpwd".as_ptr(), libc::LOG_CONS | libc::LOG_PID, libc::LOG_AUTHPRIV);
        libc::syslog(priority, c"%s".as_ptr(), msg.as_ptr());
        libc::closelog();
    }
}

/// `write(fd, data)` once, as an unbuffered (or flushed) stdio write; errors are
/// ignored, as `printf()` and `fprintf()`'s are.
pub fn write(fd: c_int, data: &[u8]) {
    // SAFETY: data is a valid buffer of its length.
    let _ = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
}

/// `read(fd, buf)`: `Ok(n)`, or `Err(errno)`.
pub fn read(fd: c_int, buf: &mut [u8]) -> Result<usize, c_int> {
    // SAFETY: buf is a valid, writable buffer of its length (which may be 0).
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        // SAFETY: __errno_location() returns this thread's errno.
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(n as usize)
    }
}

/// `isatty(fd)`.
pub fn isatty(fd: c_int) -> bool {
    // SAFETY: plain call.
    unsafe { libc::isatty(fd) == 1 }
}

/// `sleep(seconds)`.
pub fn sleep(seconds: u32) {
    // SAFETY: plain call.
    unsafe { libc::sleep(seconds) };
}

/// `time(NULL)`.
pub fn time() -> libc::time_t {
    // SAFETY: a NULL argument is allowed.
    unsafe { libc::time(core::ptr::null_mut()) }
}

/// The process's ids: `getuid()`, `geteuid()`, `getgid()`, `getegid()`.
pub fn ids() -> (libc::uid_t, libc::uid_t, libc::gid_t, libc::gid_t) {
    // SAFETY: plain calls.
    unsafe { (libc::getuid(), libc::geteuid(), libc::getgid(), libc::getegid()) }
}

/// `setregid(r, e) == 0`.
pub fn setregid(r: libc::gid_t, e: libc::gid_t) -> bool {
    // SAFETY: plain call.
    unsafe { libc::setregid(r, e) == 0 }
}

/// `setreuid(r, e) == 0`.
pub fn setreuid(r: libc::uid_t, e: libc::uid_t) -> bool {
    // SAFETY: plain call.
    unsafe { libc::setreuid(r, e) == 0 }
}

/// `setegid(g) == 0`.
pub fn setegid(g: libc::gid_t) -> bool {
    // SAFETY: plain call.
    unsafe { libc::setegid(g) == 0 }
}

/// `seteuid(u) == 0`.
pub fn seteuid(u: libc::uid_t) -> bool {
    // SAFETY: plain call.
    unsafe { libc::seteuid(u) == 0 }
}

/// `su_sighandler()`: a crash signal ends the helper with status 128 + the signal.
extern "C" fn su_sighandler(sig: c_int) {
    if sig > 0 {
        // SAFETY: _exit() is async-signal-safe.
        unsafe { libc::_exit(128 + (sig & 127)) };
    }
}

/// `setup_signals()`: SIGILL, SIGTRAP, SIGBUS and SIGSEGV exit (once, with
/// `SA_RESETHAND`); SIGTERM, SIGHUP, SIGINT and SIGQUIT are ignored.
pub fn setup_signals() {
    // SAFETY: a zeroed sigaction is valid (empty mask); the handler is an extern "C"
    // fn(c_int), and SIG_IGN is a valid disposition.
    unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        action.sa_sigaction = su_sighandler as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESETHAND;
        for sig in [libc::SIGILL, libc::SIGTRAP, libc::SIGBUS, libc::SIGSEGV] {
            libc::sigaction(sig, &action, core::ptr::null_mut());
        }
        action.sa_sigaction = libc::SIG_IGN;
        action.sa_flags = 0;
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
            libc::sigaction(sig, &action, core::ptr::null_mut());
        }
    }
}

/// `getpwuid(uid)->pw_name`, copied; `None` if there's no entry or no name.
pub fn getpwuid_name(uid: libc::uid_t) -> Option<Vec<u8>> {
    // SAFETY: getpwuid's result is valid until the next call; it's copied at once.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        Some(CStr::from_ptr((*pw).pw_name).to_bytes().to_vec())
    }
}

/// What the helper uses of a `passwd` entry.
#[derive(Debug)]
pub struct Passwd {
    pub name: Vec<u8>,
    pub passwd: Secret,
}

/// `getpwnam(name)`, copied.
pub fn getpwnam(name: &CStr) -> Option<Passwd> {
    // SAFETY: name is NUL-terminated; the result is valid until the next call and
    // is copied at once (NULL fields as empty, which glibc never gives).
    unsafe {
        let pw = libc::getpwnam(name.as_ptr());
        if pw.is_null() {
            return None;
        }
        let s = |p: *const c_char| if p.is_null() { Vec::new() } else { CStr::from_ptr(p).to_bytes().to_vec() };
        Some(Passwd { name: s((*pw).pw_name), passwd: Secret(s((*pw).pw_passwd)) })
    }
}

/// A `shadow` entry, copied.
#[derive(Debug)]
pub struct Spwd {
    pub namp: Vec<u8>,
    pub pwdp: Option<Secret>,
    pub lstchg: c_long,
    pub min: c_long,
    pub max: c_long,
    pub warn: c_long,
    pub inact: c_long,
    pub expire: c_long,
}

/// `getspnam(name)`, copied.
pub fn getspnam(name: &CStr) -> Option<Spwd> {
    // SAFETY: name is NUL-terminated; the result is valid until the next call and
    // is copied at once.
    unsafe {
        let sp = libc::getspnam(name.as_ptr());
        if sp.is_null() {
            return None;
        }
        let sp = &*sp;
        Some(Spwd {
            namp: if sp.sp_namp.is_null() { Vec::new() } else { CStr::from_ptr(sp.sp_namp).to_bytes().to_vec() },
            pwdp: (!sp.sp_pwdp.is_null()).then(|| Secret(CStr::from_ptr(sp.sp_pwdp).to_bytes().to_vec())),
            lstchg: sp.sp_lstchg,
            min: sp.sp_min,
            max: sp.sp_max,
            warn: sp.sp_warn,
            inact: sp.sp_inact,
            expire: sp.sp_expire,
        })
    }
}
