//! `utempter`: a port of libutempter 1.2.1's privileged helper (`utempter.c`).
//!
//! Installed setgid `utmp`. A terminal emulator runs it with the master side of a
//! pty on stdin, as `utempter add [HOST]` when a session starts and `utempter del`
//! when it ends; it writes the matching `utmp` and `wtmp` records for the pty's
//! slave, in the caller's name and with the caller's parent's pid.
//!
//! Gentoo's build defines neither `UTEMPTER_LOG` nor `UTEMPTER_DEBUG`, so the
//! helper says nothing: every error is a silent `exit(EXIT_FAILURE)`.

#![cfg_attr(not(test), no_main)]

mod sys;

use core::ffi::{CStr, c_char, c_int};

const DEV_PREFIX: &[u8] = b"/dev/";

const EXIT_SUCCESS: c_int = 0;
const EXIT_FAILURE: c_int = 1;

/// `fatal_error()` without `UTEMPTER_LOG` or `UTEMPTER_DEBUG`: exit, quietly.
fn fatal_error() -> ! {
    sys::exit(EXIT_FAILURE)
}

/// `validate_device()`.
fn validate_device(device: &[u8]) {
    if !device.starts_with(DEV_PREFIX) {
        fatal_error(); // "invalid device name"
    }
    let flags = sys::getfl(libc::STDIN_FILENO).unwrap_or_else(|_| fatal_error());
    if flags & libc::O_RDWR != libc::O_RDWR {
        fatal_error(); // "invalid descriptor mode"
    }
    // ptsname() never returns a string with a NUL in it.
    let path = std::ffi::CString::new(device).unwrap_or_else(|_| fatal_error());
    let uid = sys::stat_uid(&path).unwrap_or_else(|_| fatal_error());
    if sys::getuid() != uid {
        fatal_error(); // "%s belongs to another user"
    }
}

/// `isgraph()` in the C locale (the helper never calls `setlocale()`).
fn isgraph(c: u8) -> bool {
    (0x21..=0x7e).contains(&c)
}

/// `isprint()` in the C locale.
fn isprint(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

/// `validate_hostname()`: the first byte printable and not a space, the rest
/// printable.
fn validate_hostname(host: &[u8]) {
    for (i, &c) in host.iter().enumerate() {
        if !(if i == 0 { isgraph(c) } else { isprint(c) }) {
            fatal_error(); // "invalid host name"
        }
    }
}

/// `memcpy(dst, src, MIN(sizeof(dst), src.len()))`.
fn copy_field(dst: &mut [c_char], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d = s as c_char;
    }
}

/// `write_uwtmp_record()`.
fn write_uwtmp_record(user: &[u8], term: &[u8], host: Option<&[u8]>, pid: libc::pid_t, add: bool) -> c_int {
    let mut ut = sys::utmp_zeroed();
    let (sec, usec) = sys::gettimeofday();

    copy_field(&mut ut.ut_user, user);
    if let Some(host) = host {
        copy_field(&mut ut.ut_host, host);
    }
    copy_field(&mut ut.ut_line, term);

    // The last sizeof(ut_id) bytes of the terminal's name, or all of a shorter one.
    let len = term.len();
    let offset = len.saturating_sub(ut.ut_id.len());
    copy_field(&mut ut.ut_id, &term[offset..]);

    ut.ut_type = if add { libc::USER_PROCESS } else { libc::DEAD_PROCESS };
    ut.ut_pid = pid;

    // struct utmp's ut_tv has 32-bit fields on x86-64; C casts the same way.
    ut.ut_tv.tv_sec = sec as i32;
    ut.ut_tv.tv_usec = usec as i32;

    if sys::put_utmp_line(&ut).is_err() {
        fatal_error(); // "pututline: %s"
    }
    sys::updwtmp_default(&ut);

    // debug_msg("utmp/wtmp record %s for terminal '%s'"): nothing in this build.
    EXIT_SUCCESS
}

/// `main()`.
fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    for fd in 0..=2 {
        if !sys::fd_is_open(fd) {
            // "At this stage, we shouldn't even report error."
            sys::exit(EXIT_FAILURE);
        }
    }

    // argv[0..=argc], argv[argc] being NULL.
    let arg = |i: c_int| -> Option<&[u8]> {
        if i > argc {
            return None;
        }
        // SAFETY: argv has argc + 1 entries, the last NULL, each NUL-terminated.
        unsafe {
            let p = *argv.add(i as usize);
            if p.is_null() { None } else { Some(CStr::from_ptr(p).to_bytes()) }
        }
    };

    if argc < 2 {
        fatal_error(); // "usage error"
    }
    let add = match arg(1) {
        Some(b"add") => {
            if argc > 3 {
                fatal_error();
            }
            true
        }
        Some(b"del") => {
            if argc != 2 {
                fatal_error();
            }
            false
        }
        _ => fatal_error(),
    };

    // argv[2], which is argv[argc] (NULL) when there's no host.
    let host = arg(2);

    let pid = sys::getppid();
    if pid == 1 {
        fatal_error(); // "parent process should not be init"
    }

    let uid = sys::getuid();
    let Some(name) = sys::getpwuid_name(uid) else {
        fatal_error(); // "cannot find a valid user with uid=%u"
    };

    let device = sys::ptsname(libc::STDIN_FILENO).unwrap_or_else(|_| fatal_error());

    validate_device(&device);
    if let Some(host) = host {
        validate_hostname(host);
    }

    write_uwtmp_record(&name, &device[DEV_PREFIX.len()..], host, pid, add)
}

/// C's `main()`. Going through it rather than Rust's keeps the process as C would
/// have it: the Rust runtime's start-up doesn't run, so it doesn't open `/dev/null`
/// over closed standard descriptors (which the helper checks for) or change
/// `SIGPIPE`.
#[cfg(not(test))]
#[unsafe(export_name = "main")]
extern "C" fn c_main(argc: c_int, argv: *const *const c_char) -> c_int {
    main(argc, argv)
}
