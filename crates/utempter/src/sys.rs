//! Every call into libc that `utempter` makes, as safe wrappers.

use core::ffi::{CStr, c_char, c_int};

/// glibc's `struct utmp`, which on x86-64 has the same layout as `struct utmpx`.
pub type Utmp = libc::utmpx;

unsafe extern "C" {
    fn setutent();
    fn pututline(ut: *const Utmp) -> *mut Utmp;
    fn endutent();
    fn updwtmp(file: *const c_char, ut: *const Utmp);
}

/// `errno`.
pub fn errno() -> c_int {
    // SAFETY: __errno_location() returns this thread's errno.
    unsafe { *libc::__errno_location() }
}

/// `exit(status)`: runs atexit handlers and flushes stdio, as C's does.
pub fn exit(status: c_int) -> ! {
    // SAFETY: plain call.
    unsafe { libc::exit(status) }
}

/// `fstat(fd, &sb) == 0`: whether the descriptor is open.
pub fn fd_is_open(fd: c_int) -> bool {
    // SAFETY: sb is a valid buffer for fstat to fill.
    unsafe {
        let mut sb: libc::stat = core::mem::zeroed();
        libc::fstat(fd, &mut sb) == 0
    }
}

/// `getppid()`.
pub fn getppid() -> libc::pid_t {
    // SAFETY: plain call.
    unsafe { libc::getppid() }
}

/// `getuid()`.
pub fn getuid() -> libc::uid_t {
    // SAFETY: plain call.
    unsafe { libc::getuid() }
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

/// `ptsname(fd)`, copied; `Err(errno)` on failure.
pub fn ptsname(fd: c_int) -> Result<Vec<u8>, c_int> {
    // SAFETY: ptsname's static buffer is copied at once; one thread.
    unsafe {
        let p = libc::ptsname(fd);
        if p.is_null() { Err(errno()) } else { Ok(CStr::from_ptr(p).to_bytes().to_vec()) }
    }
}

/// `fcntl(fd, F_GETFL, 0)`; `Err(errno)` on failure.
pub fn getfl(fd: c_int) -> Result<c_int, c_int> {
    // SAFETY: plain call.
    let r = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if r < 0 { Err(errno()) } else { Ok(r) }
}

/// `stat(path, &stb)`'s `st_uid`; `Err(errno)` on failure.
pub fn stat_uid(path: &CStr) -> Result<libc::uid_t, c_int> {
    // SAFETY: path is NUL-terminated; stb is a valid buffer.
    unsafe {
        let mut stb: libc::stat = core::mem::zeroed();
        if libc::stat(path.as_ptr(), &mut stb) < 0 { Err(errno()) } else { Ok(stb.st_uid) }
    }
}

/// `gettimeofday(&tv, 0)`, its result ignored as in C: zeros if it fails.
pub fn gettimeofday() -> (i64, i64) {
    // SAFETY: tv is a valid buffer; a null timezone is allowed.
    unsafe {
        let mut tv: libc::timeval = core::mem::zeroed();
        let _ = libc::gettimeofday(&mut tv, core::ptr::null_mut());
        (tv.tv_sec, tv.tv_usec)
    }
}

/// An all-zero `struct utmp`.
pub fn utmp_zeroed() -> Utmp {
    // SAFETY: struct utmp is plain data; all zeros is valid.
    unsafe { core::mem::zeroed() }
}

/// `setutent(); pututline(ut); endutent();`, without the `endutent()` when
/// `pututline()` fails (C exits then). `Err(errno)` if it failed.
pub fn put_utmp_line(ut: &Utmp) -> Result<(), c_int> {
    // SAFETY: ut is a valid struct utmp; glibc's utmp functions are only used from
    // this one thread.
    unsafe {
        setutent();
        if pututline(ut).is_null() {
            return Err(errno());
        }
        endutent();
    }
    Ok(())
}

/// `updwtmp(_PATH_WTMP, ut)`, its failures ignored as in C.
pub fn updwtmp_default(ut: &Utmp) {
    // SAFETY: the path is NUL-terminated; ut is a valid struct utmp.
    unsafe { updwtmp(c"/var/log/wtmp".as_ptr(), ut) }
}
