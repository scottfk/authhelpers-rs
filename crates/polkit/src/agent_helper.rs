//! `polkit-agent-helper-1`: a port of polkit 128's PAM authentication helper
//! (`polkitagenthelper-pam.c` and `polkitagenthelperprivate.c`).
//!
//! Installed setuid root. An authentication agent (on hydra, polkit-kde's) runs it
//! as `polkit-agent-helper-1 USER` with the cookie polkitd gave the agent on stdin,
//! then relays the PAM conversation: the helper writes `PAM_PROMPT_ECHO_OFF TEXT`,
//! `PAM_PROMPT_ECHO_ON TEXT`, `PAM_ERROR_MSG TEXT` or `PAM_TEXT_INFO TEXT` lines
//! (the text escaped as C does) and reads one answer line per prompt. If PAM
//! service `polkit-1` authenticates USER, the helper tells polkitd (D-Bus
//! `AuthenticationAgentResponse2`, as root) that the cookie's authentication
//! succeeded, and writes `SUCCESS`; otherwise `FAILURE`. Exit status: 0, 2 if PAM
//! refused the password, 1 for anything else.
//!
//! With `--socket-activated` (systemd's `polkit-agent-helper.socket`), stdin and
//! stdout are a socket: the user comes first on it, and the caller's pidfd and uid
//! go to polkitd with the answer (`AuthenticationAgentResponse3`).

#![cfg_attr(not(test), no_main)]

// Shared with pkexec, which uses other parts.
#[allow(dead_code)]
mod sys;

use core::ffi::{CStr, c_char, c_int, c_void};
use std::ffi::CString;
use sys::{pam_handle_t, pam_message, pam_response};

/// `POLKIT_AGENT_MAX_COOKIE`.
const MAX_COOKIE: usize = 4096;

/// `send_to_helper()`: one line to the agent: `str1`, a space, and `str2` (less
/// one trailing newline) escaped by `g_strescape()`.
fn send_to_helper(str1: &[u8], str2: Option<&CStr>) {
    let Some(str2) = str2 else {
        // g_strdup(NULL) is NULL: C's g_assert() aborts.
        // SAFETY: the strings are static and NUL-terminated; it doesn't return.
        unsafe {
            sys::g_assertion_message_expr(
                core::ptr::null(),
                c"../polkit-128/src/polkitagent/polkitagenthelper-pam.c".as_ptr(),
                57,
                c"send_to_helper".as_ptr(),
                c"tmp2 != NULL".as_ptr(),
            )
        }
    };
    let mut tmp2 = str2.to_bytes().to_vec();
    if tmp2.last() == Some(&b'\n') {
        tmp2.pop();
    }
    let escaped = sys::strescape(&CString::new(tmp2).expect("from a C string"));
    sys::out(&[str1, b" "].concat());
    sys::out(&escaped);
    sys::out(b"\n");
    sys::flush_stdout();
}

/// `read_cookie()`: `argv[2]` if there is one, else a line of stdin, which must
/// end with a newline and is stripped of trailing whitespace.
fn read_cookie(argv: &[&CStr]) -> Option<CString> {
    if argv.len() == 3 {
        return Some(argv[2].to_owned());
    }
    let mut buf = [0u8; MAX_COOKIE + 2];
    let Some(line) = sys::fgets(&mut buf) else {
        if !sys::feof_stdin() {
            sys::perror(c"fgets");
        }
        return None;
    };
    if line.is_empty() {
        sys::set_errno(libc::EINVAL);
        return None;
    }
    if line.last() != Some(&b'\n') {
        sys::set_errno(libc::EOVERFLOW);
        return None;
    }
    Some(sys::strchomp(line))
}

/// `send_dbus_message()`: tell polkitd that `user` authenticated for `cookie`.
fn send_dbus_message(cookie: &CStr, user: &CStr, pidfd: c_int, uid: c_int) -> bool {
    let mut error: *mut sys::GError = core::ptr::null_mut();
    // SAFETY: every pointer passed is valid or NULL where the API allows it; each
    // object returned is unreferenced once, and each GError freed once.
    unsafe {
        let authority = sys::polkit_authority_get_sync(core::ptr::null_mut(), &mut error);
        if authority.is_null() {
            let m = sys::take_error_message(error);
            sys::printerr(&[&b"Error getting authority: "[..], &m, b"\n"].concat());
            return false;
        }
        let identity = sys::polkit_unix_user_new_for_name(user.as_ptr(), &mut error);
        if identity.is_null() {
            let m = sys::take_error_message(error);
            sys::printerr(&[&b"Error constructing identity: "[..], &m, b"\n"].concat());
            sys::g_object_unref(authority);
            return false;
        }
        let mut subject = core::ptr::null_mut();
        let ok = if pidfd >= 0 && uid >= 0 {
            subject = sys::polkit_unix_process_new_pidfd(pidfd, uid, core::ptr::null_mut());
            sys::polkit_authority_authentication_agent_response_with_subject_sync(
                authority,
                cookie.as_ptr(),
                identity,
                subject,
                core::ptr::null_mut(),
                &mut error,
            )
        } else {
            sys::polkit_authority_authentication_agent_response_sync(
                authority,
                cookie.as_ptr(),
                identity,
                core::ptr::null_mut(),
                &mut error,
            )
        };
        if ok == 0 {
            let m = sys::take_error_message(error);
            sys::printerr(&[&b"polkit-agent-helper-1: error response to PolicyKit daemon: "[..], &m, b"\n"].concat());
        }
        sys::g_object_unref(identity);
        sys::g_object_unref(authority);
        if !subject.is_null() {
            sys::g_object_unref(subject);
        }
        ok != 0
    }
}

/// `conversation_function()`: relays each message to the agent, and reads an
/// answer line (less its newline, at most `PAM_MAX_RESP_SIZE - 1` bytes) for each
/// prompt.
unsafe extern "C" fn conversation(
    n: c_int,
    msg: *mut *const pam_message,
    resp: *mut *mut pam_response,
    _data: *mut c_void,
) -> c_int {
    if n <= 0 || n > sys::PAM_MAX_NUM_MSG {
        return sys::PAM_CONV_ERR;
    }
    let n = n as usize;
    // PAM frees the answers with free(): they're malloc()ed.
    // SAFETY: calloc of n entries; checked for NULL.
    let aresp = unsafe { libc::calloc(n, core::mem::size_of::<pam_response>()) }.cast::<pam_response>();
    if aresp.is_null() {
        return sys::PAM_BUF_ERR;
    }
    // SAFETY: PAM passes n valid message pointers; aresp has n zeroed entries.
    unsafe {
        for i in 0..n {
            let m = &**msg.add(i);
            let text = (!m.msg.is_null()).then(|| CStr::from_ptr(m.msg));
            let prompt = match m.msg_style {
                sys::PAM_PROMPT_ECHO_OFF => {
                    send_to_helper(b"PAM_PROMPT_ECHO_OFF", text);
                    true
                }
                sys::PAM_PROMPT_ECHO_ON => {
                    send_to_helper(b"PAM_PROMPT_ECHO_ON", text);
                    true
                }
                sys::PAM_ERROR_MSG => {
                    send_to_helper(b"PAM_ERROR_MSG", text);
                    false
                }
                sys::PAM_TEXT_INFO => {
                    send_to_helper(b"PAM_TEXT_INFO", text);
                    false
                }
                _ => return conversation_error(aresp, n, resp),
            };
            if prompt {
                let mut buf = [0u8; sys::PAM_MAX_RESP_SIZE];
                let Some(line) = sys::fgets(&mut buf) else { return conversation_error(aresp, n, resp) };
                let line = line.strip_suffix(b"\n").unwrap_or(line);
                let answer = libc::malloc(line.len() + 1).cast::<u8>();
                if answer.is_null() {
                    return conversation_error(aresp, n, resp);
                }
                core::ptr::copy_nonoverlapping(line.as_ptr(), answer, line.len());
                *answer.add(line.len()) = 0;
                (*aresp.add(i)).resp = answer.cast();
                buf.iter_mut().for_each(|b| core::ptr::write_volatile(b, 0));
            }
        }
        *resp = aresp;
    }
    sys::PAM_SUCCESS
}

/// The conversation's error path: wipe and free what was answered.
///
/// # Safety
/// `aresp` holds `n` entries from `conversation()`; `resp` is PAM's.
unsafe fn conversation_error(aresp: *mut pam_response, n: usize, resp: *mut *mut pam_response) -> c_int {
    // SAFETY: per the contract; each answer is a malloc()ed C string.
    unsafe {
        for i in 0..n {
            let r = (*aresp.add(i)).resp;
            if !r.is_null() {
                core::ptr::write_bytes(r, 0, libc::strlen(r));
                libc::free(r.cast());
            }
        }
        core::ptr::write_bytes(aresp, 0, n);
        libc::free(aresp.cast());
        *resp = core::ptr::null_mut();
    }
    sys::PAM_CONV_ERR
}

/// The PAM transaction and everything after the checks; `Ok` when polkitd has
/// the answer, `Err((exit status, the failing PAM result))` otherwise. A `pamh`
/// still set is the caller's to end.
fn authenticate(
    user: &CStr,
    cookie: &CStr,
    pidfd: c_int,
    uid: c_int,
    pamh: &mut *mut pam_handle_t,
) -> Result<(), (c_int, c_int)> {
    let conv = sys::pam_conv { conv: Some(conversation), appdata_ptr: core::ptr::null_mut() };
    let fail = |what: &[u8], h: *mut pam_handle_t, rc: c_int| {
        sys::err(&[&b"polkit-agent-helper-1: "[..], what, b" failed: ", &sys::pam_strerror_of(h, rc), b"\n"].concat());
    };
    // SAFETY: PAM's calls get valid strings, the conversation (pam_start() copies
    // the struct; the function is static), and the handle pam_start() made.
    unsafe {
        let rc = sys::pam_start(c"polkit-1".as_ptr(), user.as_ptr(), &conv, pamh);
        if rc != sys::PAM_SUCCESS {
            fail(b"pam_start", *pamh, rc);
            return Err((1, rc));
        }
        let rc = sys::pam_set_item(*pamh, sys::PAM_RUSER, user.as_ptr().cast());
        if rc != sys::PAM_SUCCESS {
            fail(b"pam_set_item", *pamh, rc);
            return Err((1, rc));
        }
        let rc = sys::pam_authenticate(*pamh, 0);
        if rc != sys::PAM_SUCCESS {
            fail(b"pam_authenticate", *pamh, rc);
            // A failed authentication; socket-activated, it isn't a unit failure.
            return Err((2, rc));
        }
        let rc = sys::pam_acct_mgmt(*pamh, 0);
        if rc != sys::PAM_SUCCESS {
            fail(b"pam_acct_mgmt", *pamh, rc);
            return Err((1, rc));
        }
        let mut authed: *const c_void = core::ptr::null();
        let rc = sys::pam_get_item(*pamh, sys::PAM_USER, &mut authed);
        if rc != sys::PAM_SUCCESS {
            fail(b"pam_get_item", *pamh, rc);
            return Err((1, rc));
        }
        if authed.is_null() {
            // C's strcmp() reads through the NULL.
            libc::signal(libc::SIGSEGV, libc::SIG_DFL);
            libc::raise(libc::SIGSEGV);
        }
        let authed = CStr::from_ptr(authed.cast());
        if authed != user {
            sys::err(
                &[
                    &b"polkit-agent-helper-1: Tried to auth user '"[..],
                    user.to_bytes(),
                    b"' but we got auth for user '",
                    authed.to_bytes(),
                    b"' instead",
                ]
                .concat(),
            );
            return Err((1, rc));
        }
        sys::pam_end(*pamh, rc);
        *pamh = core::ptr::null_mut();
    }
    if !send_dbus_message(cookie, user, pidfd, uid) {
        return Err((1, sys::PAM_SUCCESS));
    }
    Ok(())
}

fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    // SAFETY: C's argv: argc NUL-terminated strings.
    let argv: Vec<&CStr> = (0..argc.max(0) as usize).map(|i| unsafe { CStr::from_ptr(*argv.add(i)) }).collect();
    let mut pidfd: c_int = -1;
    let mut pamh: *mut pam_handle_t = core::ptr::null_mut();
    let status = run(&argv, &mut pidfd, &mut pamh);
    let status = match status {
        Ok(()) => {
            if pidfd >= 0 {
                sys::close(pidfd);
            }
            sys::out(b"SUCCESS\n");
            0
        }
        Err((status, rc)) => {
            if pidfd >= 0 {
                sys::close(pidfd);
            }
            if !pamh.is_null() {
                // SAFETY: the transaction's handle, ended once.
                unsafe { sys::pam_end(pamh, rc) };
            }
            sys::out(b"FAILURE\n");
            status
        }
    };
    sys::flush_and_wait();
    status
}

/// Everything up to `SUCCESS`; `Err((exit status, the last PAM result))`.
fn run(argv: &[&CStr], pidfd: &mut c_int, pamh: &mut *mut pam_handle_t) -> Result<(), (c_int, c_int)> {
    let lang = sys::getenv(c"LANG");
    let language = sys::getenv(c"LANGUAGE");
    let lc_messages = sys::getenv(c"LC_MESSAGES");

    // Clear the environment against attacks through libraries that honor it.
    if sys::clearenv() != 0 {
        return Err((1, 0));
    }
    sys::setenv(c"PATH", c"/usr/sbin:/usr/bin:/sbin:/bin", true);
    for (name, value) in [(c"LANG", &lang), (c"LANGUAGE", &language), (c"LC_MESSAGES", &lc_messages)] {
        if let Some(v) = value {
            sys::setenv(name, v, false);
        }
    }

    let (ruid, euid) = sys::uids();
    if euid != 0 {
        sys::err(b"polkit-agent-helper-1: needs to be setuid root\n");
        let argv0 = argv.first().map_or(&b"(null)"[..], |a| a.to_bytes());
        let s = [&b"Incorrect permissions on "[..], argv0, b" (needs to be setuid root)"].concat();
        send_to_helper(b"PAM_ERROR_MSG", Some(&CString::new(s).expect("from C strings")));
        return Err((1, 0));
    }

    sys::openlog(c"polkit-agent-helper-1");

    if !(argv.len() == 2 || argv.len() == 3) {
        sys::syslog(
            libc::LOG_NOTICE,
            format!("inappropriate use of helper, wrong number of arguments [uid={}]", ruid as i32).as_bytes(),
        );
        sys::err(b"polkit-agent-helper-1: wrong number of arguments. This incident has been logged.\n");
        return Err((1, 0));
    }

    let mut uid: c_int = -1;
    let user: CString = if argv[1] == c"--socket-activated" {
        let user = read_cookie(argv).ok_or((1, 0))?;
        match sys::peer_pidfd(libc::STDIN_FILENO) {
            Ok(fd) => *pidfd = fd,
            Err(e) => {
                if e == libc::ENOPROTOOPT || e == libc::ENODATA {
                    sys::syslog(
                        libc::LOG_ERR,
                        b"Pidfd not supported on this platform, disable polkit-agent-helper.socket and use setuid helper",
                    );
                    sys::err(b"polkit-agent-helper-1: pidfd not supported on this platform, disable polkit-agent-helper.socket and use setuid helper.\n");
                }
                if e == libc::EINVAL {
                    sys::syslog(libc::LOG_ERR, b"Caller already exited, unable to get pidfd");
                    sys::err(b"polkit-agent-helper-1: caller already exited, unable to get pidfd.\n");
                }
                return Err((1, 0));
            }
        }
        match sys::peer_uid(libc::STDIN_FILENO) {
            Some(u) => uid = u as c_int,
            None => {
                sys::syslog(libc::LOG_ERR, b"Unable to get credentials from socket");
                sys::err(b"polkit-agent-helper-1: unable to get credentials from socket.\n");
                return Err((1, 0));
            }
        }
        user
    } else {
        argv[1].to_owned()
    };

    let cookie = read_cookie(argv).ok_or((1, 0))?;

    if ruid != 0 && sys::isatty(libc::STDIN_FILENO) {
        sys::syslog(
            libc::LOG_NOTICE,
            format!("inappropriate use of helper, stdin is a tty [uid={}]", ruid as i32).as_bytes(),
        );
        sys::err(
            b"polkit-agent-helper-1: inappropriate use of helper, stdin is a tty. This incident has been logged.\n",
        );
        return Err((1, 0));
    }

    authenticate(&user, &cookie, *pidfd, uid, pamh)
}

/// C's `main()`. Going through it rather than Rust's keeps the process as C would
/// have it: the Rust runtime's start-up doesn't run, so it doesn't open `/dev/null`
/// over closed standard descriptors, change `SIGPIPE`, or install a `SIGSEGV`
/// handler.
#[cfg(not(test))]
#[unsafe(export_name = "main")]
extern "C" fn c_main(argc: c_int, argv: *const *const c_char) -> c_int {
    main(argc, argv)
}
