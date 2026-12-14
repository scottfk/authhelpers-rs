//! Every call into C that the polkit helpers make: libc's stdio (so buffering is
//! C's), syslog, libpam, GLib and libpolkit-gobject-1. Safe wrappers where the
//! callers need them; the raw declarations otherwise.

#![allow(non_camel_case_types)]

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};

unsafe extern "C" {
    pub static mut stdin: *mut libc::FILE;
    pub static mut stdout: *mut libc::FILE;
    pub static mut stderr: *mut libc::FILE;
}

/// `fputs(s, stdout)`.
pub fn out(s: &[u8]) {
    // SAFETY: stdout is glibc's stream; s is written by length.
    unsafe { libc::fwrite(s.as_ptr().cast(), 1, s.len(), stdout) };
}

/// `fputs(s, stderr)`.
pub fn err(s: &[u8]) {
    // SAFETY: as out().
    unsafe { libc::fwrite(s.as_ptr().cast(), 1, s.len(), stderr) };
}

/// `fflush(stdout)`.
pub fn flush_stdout() {
    // SAFETY: plain call on glibc's stream.
    unsafe { libc::fflush(stdout) };
}

/// `fgets(buf, buf.len(), stdin)`: the bytes read (up to the first NUL, as C's
/// `strlen()` sees them), or `None` at end of file or on an error.
pub fn fgets(buf: &mut [u8]) -> Option<&[u8]> {
    // SAFETY: buf is writable for its length, which fits a c_int.
    let p = unsafe { libc::fgets(buf.as_mut_ptr().cast(), buf.len() as c_int, stdin) };
    if p.is_null() {
        return None;
    }
    Some(CStr::from_bytes_until_nul(buf).expect("fgets ends with a NUL").to_bytes())
}

/// `feof(stdin)`.
pub fn feof_stdin() -> bool {
    // SAFETY: plain call on glibc's stream.
    unsafe { libc::feof(stdin) != 0 }
}

/// `perror(s)`.
pub fn perror(s: &CStr) {
    // SAFETY: s is NUL-terminated.
    unsafe { libc::perror(s.as_ptr()) };
}

/// `flush_and_wait()`: flush and sync stdout and stderr, then wait 100 ms, so the
/// agent reads everything before the helper exits.
pub fn flush_and_wait() {
    // SAFETY: plain calls on glibc's streams and their descriptors.
    unsafe {
        libc::fflush(stdout);
        libc::fflush(stderr);
        libc::fdatasync(libc::fileno(stdout));
        libc::fdatasync(libc::fileno(stderr));
        libc::usleep(100 * 1000);
    }
}

/// `syslog(priority, "%s", msg)`.
pub fn syslog(priority: c_int, msg: &[u8]) {
    let msg = std::ffi::CString::new(msg).unwrap_or_default();
    // SAFETY: the format takes one string; msg is NUL-terminated.
    unsafe { libc::syslog(priority, c"%s".as_ptr(), msg.as_ptr()) };
}

/// `openlog(ident, LOG_CONS | LOG_PID, LOG_AUTHPRIV)`; ident must be static.
pub fn openlog(ident: &'static CStr) {
    // SAFETY: the ident outlives the process's use of syslog.
    unsafe { libc::openlog(ident.as_ptr(), libc::LOG_CONS | libc::LOG_PID, libc::LOG_AUTHPRIV) };
}

// libpam.

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_BUF_ERR: c_int = 5;
pub const PAM_CONV_ERR: c_int = 19;
pub const PAM_USER: c_int = 2;
pub const PAM_RUSER: c_int = 8;
pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub const PAM_PROMPT_ECHO_ON: c_int = 2;
pub const PAM_ERROR_MSG: c_int = 3;
pub const PAM_TEXT_INFO: c_int = 4;
pub const PAM_MAX_NUM_MSG: c_int = 32;
pub const PAM_MAX_RESP_SIZE: usize = 512;

#[repr(C)]
pub struct pam_message {
    pub msg_style: c_int,
    pub msg: *const c_char,
}

#[repr(C)]
pub struct pam_response {
    pub resp: *mut c_char,
    pub resp_retcode: c_int,
}

pub type ConvFn = unsafe extern "C" fn(c_int, *mut *const pam_message, *mut *mut pam_response, *mut c_void) -> c_int;

#[repr(C)]
pub struct pam_conv {
    pub conv: Option<ConvFn>,
    pub appdata_ptr: *mut c_void,
}

#[repr(C)]
pub struct pam_handle_t {
    _private: [u8; 0],
}

#[link(name = "pam")]
unsafe extern "C" {
    pub fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const pam_conv,
        pamh: *mut *mut pam_handle_t,
    ) -> c_int;
    pub fn pam_set_item(pamh: *mut pam_handle_t, item: c_int, value: *const c_void) -> c_int;
    pub fn pam_get_item(pamh: *const pam_handle_t, item: c_int, value: *mut *const c_void) -> c_int;
    pub fn pam_authenticate(pamh: *mut pam_handle_t, flags: c_int) -> c_int;
    pub fn pam_acct_mgmt(pamh: *mut pam_handle_t, flags: c_int) -> c_int;
    pub fn pam_end(pamh: *mut pam_handle_t, status: c_int) -> c_int;
    pub fn pam_strerror(pamh: *mut pam_handle_t, errnum: c_int) -> *const c_char;
    pub fn pam_open_session(pamh: *mut pam_handle_t, flags: c_int) -> c_int;
    pub fn pam_getenvlist(pamh: *mut pam_handle_t) -> *mut *mut c_char;
}

/// `pam_strerror(pamh, rc)`, copied.
pub fn pam_strerror_of(pamh: *mut pam_handle_t, rc: c_int) -> Vec<u8> {
    // SAFETY: pam_strerror() takes any handle (it ignores it) and returns a static
    // or translated string.
    unsafe {
        let s = pam_strerror(pamh, rc);
        if s.is_null() { b"(null)".to_vec() } else { CStr::from_ptr(s).to_bytes().to_vec() }
    }
}

// GLib and libpolkit-gobject-1.

#[repr(C)]
pub struct GError {
    pub domain: u32,
    pub code: c_int,
    pub message: *mut c_char,
}

pub type gpointer = *mut c_void;

#[link(name = "glib-2.0")]
unsafe extern "C" {
    pub fn g_strescape(source: *const c_char, exceptions: *const c_char) -> *mut c_char;
    pub fn g_strchomp(string: *mut c_char) -> *mut c_char;
    pub fn g_free(mem: gpointer);
    pub fn g_error_free(error: *mut GError);
    pub fn g_printerr(format: *const c_char, ...);
    pub fn g_assertion_message_expr(
        domain: *const c_char,
        file: *const c_char,
        line: c_int,
        func: *const c_char,
        expr: *const c_char,
    ) -> !;
}

#[link(name = "gobject-2.0")]
unsafe extern "C" {
    pub fn g_object_unref(object: gpointer);
}

#[link(name = "polkit-gobject-1")]
unsafe extern "C" {
    pub fn polkit_authority_get_sync(cancellable: gpointer, error: *mut *mut GError) -> gpointer;
    pub fn polkit_unix_user_new_for_name(name: *const c_char, error: *mut *mut GError) -> gpointer;
    pub fn polkit_unix_process_new_pidfd(pidfd: c_int, uid: c_int, gids: gpointer) -> gpointer;
    pub fn polkit_authority_authentication_agent_response_sync(
        authority: gpointer,
        cookie: *const c_char,
        identity: gpointer,
        cancellable: gpointer,
        error: *mut *mut GError,
    ) -> c_int;
    pub fn polkit_authority_authentication_agent_response_with_subject_sync(
        authority: gpointer,
        cookie: *const c_char,
        identity: gpointer,
        subject: gpointer,
        cancellable: gpointer,
        error: *mut *mut GError,
    ) -> c_int;
}

/// `g_printerr("%s", msg)`.
pub fn printerr(msg: &[u8]) {
    let msg = std::ffi::CString::new(msg).unwrap_or_default();
    // SAFETY: the format takes one string; msg is NUL-terminated.
    unsafe { g_printerr(c"%s".as_ptr(), msg.as_ptr()) };
}

/// `g_strescape(s, NULL)`, copied.
pub fn strescape(s: &CStr) -> Vec<u8> {
    // SAFETY: s is NUL-terminated; the result is a new string, freed here.
    unsafe {
        let e = g_strescape(s.as_ptr(), core::ptr::null());
        let v = CStr::from_ptr(e).to_bytes().to_vec();
        g_free(e.cast());
        v
    }
}

/// `g_strchomp()` on a copy of `s`: without its trailing whitespace (GLib's
/// `g_ascii_isspace()`).
pub fn strchomp(s: &[u8]) -> std::ffi::CString {
    let mut c = std::ffi::CString::new(s).expect("from a C string").into_bytes_with_nul();
    // SAFETY: c is a writable NUL-terminated string; g_strchomp() only shortens it.
    unsafe { g_strchomp(c.as_mut_ptr().cast()) };
    CStr::from_bytes_until_nul(&c).expect("NUL-terminated").to_owned()
}

/// The message of a `GError`, which is then freed.
///
/// # Safety
/// `e` is a valid `GError` the caller owns.
pub unsafe fn take_error_message(e: *mut GError) -> Vec<u8> {
    // SAFETY: per the contract.
    unsafe {
        let m = if (*e).message.is_null() { Vec::new() } else { CStr::from_ptr((*e).message).to_bytes().to_vec() };
        g_error_free(e);
        m
    }
}

/// `SO_PEERPIDFD`, where libc's headers lack it.
pub const SO_PEERPIDFD: c_int = 77;

/// `getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD)`: the peer's pidfd, or `Err(errno)`.
pub fn peer_pidfd(fd: c_int) -> Result<c_int, c_int> {
    let mut pidfd: c_int = -1;
    let mut len = core::mem::size_of::<c_int>() as libc::socklen_t;
    // SAFETY: pidfd and len are valid for getsockopt to fill.
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, SO_PEERPIDFD, (&raw mut pidfd).cast(), &mut len) };
    if rc < 0 { Err(errno()) } else { Ok(pidfd) }
}

/// `getsockopt(fd, SOL_SOCKET, SO_PEERCRED)`'s uid, or `None`.
pub fn peer_uid(fd: c_int) -> Option<libc::uid_t> {
    // SAFETY: a zeroed ucred is valid; it and len are valid for getsockopt to fill.
    unsafe {
        let mut cred: libc::ucred = core::mem::zeroed();
        let mut len = core::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len);
        (rc >= 0).then_some(cred.uid)
    }
}

/// `errno`.
pub fn errno() -> c_int {
    // SAFETY: __errno_location() returns this thread's errno.
    unsafe { *libc::__errno_location() }
}

/// Sets `errno`.
pub fn set_errno(e: c_int) {
    // SAFETY: as errno().
    unsafe { *libc::__errno_location() = e };
}

/// `getuid()` and `geteuid()`.
pub fn uids() -> (libc::uid_t, libc::uid_t) {
    // SAFETY: plain calls.
    unsafe { (libc::getuid(), libc::geteuid()) }
}

/// Dies of SIGSEGV, as C does where it reads through a NULL pointer: the
/// signal's default action, unblocked (as the kernel forces it on a real fault),
/// then raised; `abort()` if the process somehow survives.
pub fn segfault() -> ! {
    // SAFETY: plain calls on a local signal set; abort() doesn't return.
    unsafe {
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        let mut set: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGSEGV);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, core::ptr::null_mut());
        libc::raise(libc::SIGSEGV);
        libc::abort()
    }
}

/// `isatty(fd)`.
pub fn isatty(fd: c_int) -> bool {
    // SAFETY: plain call.
    unsafe { libc::isatty(fd) != 0 }
}

/// `close(fd)`.
pub fn close(fd: c_int) {
    // SAFETY: closes a descriptor this process owns.
    unsafe { libc::close(fd) };
}

/// `getenv(name)`, copied.
pub fn getenv(name: &CStr) -> Option<std::ffi::CString> {
    // SAFETY: name is NUL-terminated; the result is copied at once.
    unsafe {
        let p = libc::getenv(name.as_ptr());
        (!p.is_null()).then(|| CStr::from_ptr(p).to_owned())
    }
}

/// `clearenv()`.
pub fn clearenv() -> c_int {
    // SAFETY: nothing else touches the environment (single-threaded).
    unsafe { libc::clearenv() }
}

/// `setenv(name, value, overwrite)`.
pub fn setenv(name: &CStr, value: &CStr, overwrite: bool) {
    // SAFETY: both strings are NUL-terminated; single-threaded.
    unsafe { libc::setenv(name.as_ptr(), value.as_ptr(), overwrite as c_int) };
}

// More of GLib and libpolkit-gobject-1, for pkexec.

#[repr(C)]
pub struct GList {
    pub data: gpointer,
    pub next: *mut GList,
    pub prev: *mut GList,
}

pub const G_LOG_LEVEL_WARNING: c_int = 1 << 4;

#[link(name = "glib-2.0")]
unsafe extern "C" {
    pub fn g_getenv(variable: *const c_char) -> *const c_char;
    pub fn g_setenv(variable: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    pub fn g_get_user_name() -> *const c_char;
    pub fn g_get_current_dir() -> *mut c_char;
    pub fn g_get_home_dir() -> *const c_char;
    pub fn g_find_program_in_path(program: *const c_char) -> *mut c_char;
    pub fn g_build_filename(first: *const c_char, ...) -> *mut c_char;
    pub fn g_strerror(errnum: c_int) -> *const c_char;
    pub fn g_file_get_contents(
        filename: *const c_char,
        contents: *mut *mut c_char,
        length: *mut usize,
        error: *mut *mut GError,
    ) -> c_int;
    pub fn g_print(format: *const c_char, ...);
    pub fn g_log(domain: *const c_char, level: c_int, format: *const c_char, ...);
    pub fn g_fdwalk_set_cloexec(lowfd: c_int) -> c_int;
    pub fn g_list_free(list: *mut GList);
}

#[link(name = "polkit-gobject-1")]
unsafe extern "C" {
    pub fn polkit_authority_enumerate_actions_sync(
        authority: gpointer,
        cancellable: gpointer,
        error: *mut *mut GError,
    ) -> *mut GList;
    pub fn polkit_action_description_get_annotation(desc: gpointer, key: *const c_char) -> *const c_char;
    pub fn polkit_action_description_get_action_id(desc: gpointer) -> *const c_char;
    pub fn polkit_details_new() -> gpointer;
    pub fn polkit_details_insert(details: gpointer, key: *const c_char, value: *const c_char);
    pub fn polkit_unix_process_new_for_owner(pid: c_int, start_time: u64, uid: c_int) -> gpointer;
    pub fn polkit_unix_process_get_pid(process: gpointer) -> c_int;
    pub fn polkit_unix_process_get_uid(process: gpointer) -> c_int;
    pub fn polkit_unix_process_get_start_time(process: gpointer) -> u64;
    pub fn polkit_authority_check_authorization_sync(
        authority: gpointer,
        subject: gpointer,
        action_id: *const c_char,
        details: gpointer,
        flags: c_uint,
        cancellable: gpointer,
        error: *mut *mut GError,
    ) -> gpointer;
    pub fn polkit_authorization_result_get_is_authorized(result: gpointer) -> c_int;
    pub fn polkit_authorization_result_get_is_challenge(result: gpointer) -> c_int;
    pub fn polkit_authorization_result_get_dismissed(result: gpointer) -> c_int;
}

/// A C string GLib or libc returned, copied (`None` for NULL).
///
/// # Safety
/// `p` is NULL or a valid NUL-terminated string.
pub unsafe fn copy_str(p: *const c_char) -> Option<Vec<u8>> {
    // SAFETY: per the contract.
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
}

/// `g_strerror(errnum)`, copied.
pub fn strerror(errnum: c_int) -> Vec<u8> {
    // SAFETY: g_strerror() returns a string GLib keeps.
    unsafe { copy_str(g_strerror(errnum)) }.unwrap_or_default()
}

/// `g_print("%s", msg)`.
pub fn print(msg: &[u8]) {
    let msg = std::ffi::CString::new(msg).unwrap_or_default();
    // SAFETY: the format takes one string; msg is NUL-terminated.
    unsafe { g_print(c"%s".as_ptr(), msg.as_ptr()) };
}

/// `g_getenv(name)`, copied.
pub fn g_getenv_of(name: &CStr) -> Option<Vec<u8>> {
    // SAFETY: name is NUL-terminated; the result is copied at once.
    unsafe { copy_str(g_getenv(name.as_ptr())) }
}
