//! `pkexec`: a port of polkit 128's `pkexec.c`, with Gentoo's
//! `restore-realpath-fallback` patch.
//!
//! Installed setuid root. `pkexec [--keep-cwd] [--user USER] [PROGRAM [ARGS...]]`
//! asks polkitd whether the calling process (pkexec's parent) may run PROGRAM as
//! USER (root by default; with no PROGRAM, USER's shell): under the action whose
//! `org.freedesktop.policykit.exec.path` annotation names the program (and
//! `exec.argv1` its first argument, where set), or else
//! `org.freedesktop.policykit.exec`. When polkitd wants authentication and no
//! agent answers for the caller, pkexec registers its own text agent on the
//! controlling terminal (unless `--disable-internal-agent`). Once authorized, it
//! sets a small, checked environment, opens a PAM session (service `polkit-1`),
//! becomes USER, changes to USER's home (unless `--keep-cwd`), logs, and execs
//! the program. It exits 127 on any error, and 126 if the user dismissed the
//! authentication.

#![cfg_attr(not(test), no_main)]
// Shared with polkit-agent-helper-1, which uses other parts.
#[allow(dead_code)]
mod sys;

use core::ffi::{CStr, c_char, c_int, c_void};
use std::ffi::CString;
use sys::gpointer;

const PACKAGE_BUGREPORT: &str = "https://github.com/polkit-org/polkit#bugs-and-development";
const PACKAGE_NAME: &str = "polkit";
const PACKAGE_URL: &str = "https://github.com/polkit-org/polkit";
const PACKAGE_VERSION: &str = "128";
const GETTEXT_PACKAGE: &CStr = c"polkit-1";
const EXEC_ACTION: &[u8] = b"org.freedesktop.policykit.exec";
/// Where GLib's assertion messages say the code is: Gentoo's build path.
const SOURCE_FILE: &CStr = c"../polkit-128/src/programs/pkexec.c";

/// The environment variables carried over, if they pass the checks.
const ENVIRONMENT_VARIABLES_TO_SAVE: &[&CStr] = &[
    c"SHELL",
    c"LANG",
    c"LINGUAS",
    c"LANGUAGE",
    c"LC_COLLATE",
    c"LC_CTYPE",
    c"LC_MESSAGES",
    c"LC_MONETARY",
    c"LC_NUMERIC",
    c"LC_TIME",
    c"LC_ALL",
    c"TERM",
    c"COLORTERM",
    // Only passed to programs whose action allows a GUI.
    c"DISPLAY",
    c"XAUTHORITY",
];

#[link(name = "polkit-agent-1")]
unsafe extern "C" {
    fn polkit_agent_text_listener_new(cancellable: gpointer, error: *mut *mut sys::GError) -> gpointer;
    fn polkit_agent_listener_register(
        listener: gpointer,
        flags: c_int,
        subject: gpointer,
        object_path: *const c_char,
        cancellable: gpointer,
        error: *mut *mut sys::GError,
    ) -> gpointer;
    fn polkit_agent_listener_unregister(handle: gpointer);
}

/// `POLKIT_AGENT_REGISTER_FLAGS_RUN_IN_THREAD`.
const REGISTER_RUN_IN_THREAD: c_int = 1;
/// `POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION`.
const ALLOW_USER_INTERACTION: core::ffi::c_uint = 1;

/// `g_assert()` / `g_assert_not_reached()` failing at `line` of `func`: GLib's
/// message (`expr` None: "code should not be reached") and abort.
fn assertion_failed(line: c_int, func: &CStr, expr: Option<&CStr>) -> ! {
    // SAFETY: static NUL-terminated strings, or NULL for expr; doesn't return.
    unsafe {
        sys::g_assertion_message_expr(
            core::ptr::null(),
            SOURCE_FILE.as_ptr(),
            line,
            func.as_ptr(),
            expr.map_or(core::ptr::null(), CStr::as_ptr),
        )
    }
}

fn cstring(b: &[u8]) -> CString {
    CString::new(b).expect("no NUL in a C string's bytes")
}

/// `g_printerr("%s", msg)`.
fn printerr(msg: &[u8]) {
    sys::printerr(msg);
}

/// The target user's `passwd` entry, as `getpwnam_r()` gave it.
#[derive(Debug)]
struct Pw {
    name: Vec<u8>,
    uid: libc::uid_t,
    gid: libc::gid_t,
    gecos: Option<Vec<u8>>,
    dir: Vec<u8>,
    shell: Option<Vec<u8>>,
}

/// What `log_message()` puts in each line.
#[derive(Debug, Default)]
struct LogContext {
    original_user_name: Vec<u8>,
    original_cwd: Vec<u8>,
    command_line: Option<Vec<u8>>,
    user: Vec<u8>,
    log_open: bool,
}

impl LogContext {
    /// `log_message()`: to syslog as `pkexec[PID]` (authpriv), with who, where and
    /// what; and to stderr if asked.
    fn log(&mut self, level: c_int, print_to_stderr: bool, s: &[u8]) {
        if !self.log_open {
            // SAFETY: a static ident.
            unsafe { libc::openlog(c"pkexec".as_ptr(), libc::LOG_PID, libc::LOG_AUTHPRIV) };
            self.log_open = true;
        }
        // SAFETY: ttyname() returns NULL or a string valid until the next call.
        let tty = unsafe { sys::copy_str(libc::ttyname(0)) }.unwrap_or_else(|| b"unknown".to_vec());
        let line = [
            &self.original_user_name[..],
            b": ",
            s,
            b" [USER=",
            &self.user,
            b"] [TTY=",
            &tty,
            b"] [CWD=",
            &self.original_cwd,
            b"] [COMMAND=",
            self.command_line.as_deref().unwrap_or(b"(null)"),
            b"]",
        ]
        .concat();
        sys::syslog(level, &line);
        if print_to_stderr {
            printerr(&[s, b"\n"].concat());
        }
    }
}

fn usage() {
    printerr(
        format!(
            "pkexec --version |\n       --help |\n       --disable-internal-agent |\n       \
             [--keep-cwd] [--user username] [PROGRAM] [ARGUMENTS...]\n\n\
             See the pkexec manual page for more details.\n\n\
             Report bugs to: {PACKAGE_BUGREPORT}\n{PACKAGE_NAME} home page: <{PACKAGE_URL}>\n"
        )
        .as_bytes(),
    );
}

/// `pam_conversation_function()`: the session stack mustn't talk.
unsafe extern "C" fn pam_conversation(
    _n: c_int,
    _msg: *mut *const sys::pam_message,
    _resp: *mut *mut sys::pam_response,
    _data: *mut c_void,
) -> c_int {
    assertion_failed(144, c"pam_conversation_function", None)
}

/// `open_session()`: the PAM session stack for the target user, and the
/// environment it sets (but `XDG_RUNTIME_DIR` only where the user owns it).
fn open_session(user: &[u8], target_uid: libc::uid_t) -> bool {
    let user = cstring(user);
    let conv = sys::pam_conv { conv: Some(pam_conversation), appdata_ptr: core::ptr::null_mut() };
    let mut pamh: *mut sys::pam_handle_t = core::ptr::null_mut();
    let mut ret = false;
    // SAFETY: PAM gets valid strings and the conversation (copied by pam_start());
    // pam_getenvlist()'s strings are handed to putenv(), which keeps them, as C's
    // code does, and its array is freed.
    unsafe {
        let mut rc = sys::pam_start(c"polkit-1".as_ptr(), user.as_ptr(), &conv, &mut pamh);
        if rc != sys::PAM_SUCCESS {
            printerr(&[&b"pam_start() failed: "[..], &sys::pam_strerror_of(pamh, rc), b"\n"].concat());
        } else {
            rc = sys::pam_open_session(pamh, 0);
            if rc != sys::PAM_SUCCESS {
                printerr(&[&b"pam_open_session() failed: "[..], &sys::pam_strerror_of(pamh, rc), b"\n"].concat());
            } else {
                ret = true;
                let envlist = sys::pam_getenvlist(pamh);
                if !envlist.is_null() {
                    let mut n = 0;
                    while !(*envlist.add(n)).is_null() {
                        let item = *envlist.add(n);
                        let bytes = CStr::from_ptr(item).to_bytes();
                        let keep = match bytes.strip_prefix(b"XDG_RUNTIME_DIR=") {
                            Some(dir) => {
                                let mut st: libc::stat = core::mem::zeroed();
                                libc::stat(cstring(dir).as_ptr(), &mut st) == 0 && st.st_uid == target_uid
                            }
                            None => true,
                        };
                        if keep {
                            libc::putenv(item);
                        }
                        n += 1;
                    }
                    libc::free(envlist.cast());
                }
            }
        }
        if !pamh.is_null() {
            sys::pam_end(pamh, rc);
        }
    }
    ret
}

/// `find_action_for_path()`: the first action whose `exec.path` annotation is
/// `path` (and whose `exec.argv1`, if set, is `argv1`), and whether it allows a
/// GUI (a non-empty `exec.allow_gui`).
fn find_action_for_path(authority: gpointer, path: &[u8], argv1: Option<&[u8]>) -> (Option<Vec<u8>>, bool) {
    let mut error: *mut sys::GError = core::ptr::null_mut();
    // SAFETY: the authority is valid; the list and its descriptions are read,
    // then each unreferenced once and the list freed.
    unsafe {
        let actions = sys::polkit_authority_enumerate_actions_sync(authority, core::ptr::null_mut(), &mut error);
        if actions.is_null() {
            if error.is_null() {
                // QUIRK: no actions at all is a NULL list with no error, and
                // C's g_warning() reads error->message through the NULL.
                sys::segfault();
            }
            let m = sys::take_error_message(error);
            let m = cstring(&[&b"Error enumerating actions: "[..], &m].concat());
            sys::g_log(core::ptr::null(), sys::G_LOG_LEVEL_WARNING, c"%s".as_ptr(), m.as_ptr());
            return (None, false);
        }
        let mut found = (None, false);
        let mut l = actions;
        while !l.is_null() {
            let desc = (*l).data;
            l = (*l).next;
            let annotation =
                |key: &CStr| sys::copy_str(sys::polkit_action_description_get_annotation(desc, key.as_ptr()));
            let Some(path_for_action) = annotation(c"org.freedesktop.policykit.exec.path") else { continue };
            let argv1_for_action = annotation(c"org.freedesktop.policykit.exec.argv1");
            if path_for_action != path {
                continue;
            }
            if let Some(a) = &argv1_for_action
                && argv1 != Some(&a[..])
            {
                continue;
            }
            let id = sys::copy_str(sys::polkit_action_description_get_action_id(desc));
            let gui = annotation(c"org.freedesktop.policykit.exec.allow_gui").is_some_and(|g| !g.is_empty());
            found = (id, gui);
            break;
        }
        let mut l = actions;
        while !l.is_null() {
            sys::g_object_unref((*l).data);
            l = (*l).next;
        }
        sys::g_list_free(actions);
        found
    }
}

/// `is_valid_shell()`: whether `shell` is a line of `/etc/shells` (one starting
/// with `/`).
fn is_valid_shell(shell: &[u8]) -> bool {
    let mut contents: *mut c_char = core::ptr::null_mut();
    let mut error: *mut sys::GError = core::ptr::null_mut();
    // SAFETY: the out-pointers are valid; contents is NUL-terminated and freed.
    unsafe {
        if sys::g_file_get_contents(c"/etc/shells".as_ptr(), &mut contents, core::ptr::null_mut(), &mut error) == 0 {
            let m = sys::take_error_message(error);
            printerr(&[&b"Error getting contents of /etc/shells: "[..], &m, b"\n"].concat());
            return false;
        }
        // g_strsplit() works on the C string: up to the first NUL.
        let text = CStr::from_ptr(contents).to_bytes().to_vec();
        sys::g_free(contents.cast());
        text.split(|&c| c == b'\n').any(|line| line.first() == Some(&b'/') && line == shell)
    }
}

/// `validate_environment_variable()`: `SHELL` must be in `/etc/shells`; any other
/// value may not have `/` (but `XAUTHORITY`'s may), `%` or `..`.
fn validate_environment_variable(log: &mut LogContext, key: &CStr, value: &[u8]) -> bool {
    let has = |needle: &[u8]| value.windows(needle.len()).any(|w| w == needle);
    if key == c"SHELL" {
        if !is_valid_shell(value) {
            log.log(libc::LOG_CRIT, true, b"The value for the SHELL variable was not found in the /etc/shells file");
            printerr(b"\nThis incident has been reported.\n");
            return false;
        }
    } else if (key != c"XAUTHORITY" && has(b"/")) || has(b"%") || has(b"..") {
        log.log(
            libc::LOG_CRIT,
            true,
            &[&b"The value for environment variable "[..], key.to_bytes(), b" contains suspicious content"].concat(),
        );
        printerr(b"\nThis incident has been reported.\n");
        return false;
    }
    true
}

/// `getpwnam_r()` into an 8192-byte buffer, as C's does: `Ok(None)` if there's
/// no such user, `Err(rc)` on an error (`ERANGE` for an entry that doesn't fit).
fn getpwnam(name: &[u8]) -> Result<Option<Pw>, c_int> {
    let name = cstring(name);
    let mut buf = vec![0 as c_char; 8192];
    // SAFETY: a zeroed passwd is valid; buf and the out-pointers are valid; the
    // entry's strings point into buf and are copied before it goes.
    unsafe {
        let mut pwstruct: libc::passwd = core::mem::zeroed();
        let mut pw: *mut libc::passwd = core::ptr::null_mut();
        let rc = libc::getpwnam_r(name.as_ptr(), &mut pwstruct, buf.as_mut_ptr(), buf.len(), &mut pw);
        if pw.is_null() {
            return if rc == 0 { Ok(None) } else { Err(rc) };
        }
        let p = &*pw;
        Ok(Some(Pw {
            name: sys::copy_str(p.pw_name).unwrap_or_default(),
            uid: p.pw_uid,
            gid: p.pw_gid,
            gecos: sys::copy_str(p.pw_gecos),
            dir: sys::copy_str(p.pw_dir).unwrap_or_default(),
            shell: sys::copy_str(p.pw_shell),
        }))
    }
}

/// `errno`, as `g_strerror()` words it.
fn errno_text() -> Vec<u8> {
    sys::strerror(sys::errno())
}

/// The run's state that outlives `run()`: the local agent, unregistered on the
/// way out.
#[derive(Debug, Default)]
struct Cleanup {
    local_agent_handle: Option<usize>,
}

fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    if argc < 1 {
        // Called THIS wrong, someone's probably evil-doing.
        // SAFETY: plain call.
        unsafe { libc::exit(127) };
    }
    // SAFETY: C's argv: argc NUL-terminated strings.
    let args: Vec<Vec<u8>> =
        (0..argc as usize).map(|i| unsafe { CStr::from_ptr(*argv.add(i)) }.to_bytes().to_vec()).collect();
    let mut cleanup = Cleanup::default();
    let ret = run(&args, &mut cleanup);
    if let Some(h) = cleanup.local_agent_handle {
        // SAFETY: the handle polkit_agent_listener_register() returned.
        unsafe { polkit_agent_listener_unregister(h as gpointer) };
    }
    ret
}

fn run(args: &[Vec<u8>], cleanup: &mut Cleanup) -> c_int {
    let mut ret = 127;
    let argc = args.len();

    // Disable remote file access from GIO.
    sys::setenv(c"GIO_USE_VFS", c"local", true);

    // Options first, without library routines that read the environment.
    let mut opt_show_help = false;
    let mut opt_show_version = false;
    let mut opt_disable_internal_agent = false;
    let mut opt_keep_cwd = false;
    let mut opt_user: Option<Vec<u8>> = None;
    let mut n = 1;
    while n < argc {
        match &args[n][..] {
            b"--help" => opt_show_help = true,
            b"--version" => opt_show_version = true,
            b"--user" | b"-u" => {
                n += 1;
                if n >= argc {
                    usage();
                    return ret;
                }
                if opt_user.is_some() {
                    printerr(b"--user specified twice\n");
                    return ret;
                }
                opt_user = Some(args[n].clone());
            }
            b"--disable-internal-agent" => opt_disable_internal_agent = true,
            b"--keep-cwd" => opt_keep_cwd = true,
            _ => break,
        }
        n += 1;
    }

    if opt_show_help {
        usage();
        return 0;
    } else if opt_show_version {
        sys::print(format!("pkexec version {PACKAGE_VERSION}\n").as_bytes());
        return 0;
    }

    let (ruid, euid) = sys::uids();
    if euid != 0 {
        printerr(b"pkexec must be setuid root\n");
        return ret;
    }

    let mut log = LogContext::default();
    // SAFETY: g_get_user_name() returns a string GLib keeps.
    match unsafe { sys::copy_str(sys::g_get_user_name()) } {
        Some(u) => log.original_user_name = u,
        None => {
            printerr(b"Error getting user name.\n");
            return ret;
        }
    }
    // SAFETY: g_get_current_dir() returns a new string, freed here.
    let cwd = unsafe { sys::g_get_current_dir() };
    if cwd.is_null() {
        printerr(&[&b"Error getting cwd: "[..], &errno_text(), b"\n"].concat());
        return ret;
    }
    // SAFETY: cwd is a valid string GLib allocated.
    log.original_cwd = unsafe { sys::copy_str(cwd) }.unwrap_or_default();
    // SAFETY: allocated by GLib, freed once.
    unsafe { sys::g_free(cwd.cast()) };

    let opt_user = opt_user.unwrap_or_else(|| b"root".to_vec());
    let pw = match getpwnam(&opt_user) {
        Ok(Some(pw)) => pw,
        Ok(None) => {
            printerr(&[&b"User `"[..], &opt_user, b"' does not exist.\n"].concat());
            return ret;
        }
        Err(rc) => {
            printerr(
                &[&b"Error getting information for user `"[..], &opt_user, b"': ", &sys::strerror(rc), b"\n"].concat(),
            );
            return ret;
        }
    };
    log.user = pw.name.clone();

    // The program: argv[n], found in PATH if it isn't absolute, or else the
    // user's shell.
    let mut argv_tail: Vec<Vec<u8>> = args[n.min(argc)..].to_vec();
    let mut exec_argv: Option<Vec<Vec<u8>>> = None;
    let mut command_line: Option<Vec<u8>> = None;
    let mut path: Vec<u8> = match argv_tail.first() {
        Some(p) => p.clone(),
        None => {
            let Some(shell) = pw.shell.clone() else {
                printerr(b"No shell configured or error retrieving pw_shell\n");
                return ret;
            };
            command_line = Some(shell.clone());
            exec_argv = Some(vec![shell.clone()]);
            shell
        }
    };
    if path.first() != Some(&b'/') {
        // SAFETY: path is NUL-terminated; the result is new and freed here.
        let found = unsafe {
            let s = sys::g_find_program_in_path(cstring(&path).as_ptr());
            let v = sys::copy_str(s);
            sys::g_free(s.cast());
            v
        };
        let Some(found) = found else {
            printerr(&[&b"Cannot run program "[..], &path, b": ", &sys::strerror(libc::ENOENT), b"\n"].concat());
            return ret;
        };
        path = found;
        // The program sees the path it was called by, made absolute.
        if let Some(first) = argv_tail.first_mut() {
            *first = path.clone();
        }
    }

    let cpath = cstring(&path);
    // SAFETY: cpath is NUL-terminated.
    if unsafe { libc::access(cpath.as_ptr(), libc::F_OK) } != 0 {
        printerr(&[&b"Error accessing "[..], &path, b": ", &errno_text(), b"\n"].concat());
        return ret;
    }

    if command_line.is_none() {
        command_line = Some(argv_tail.join(&b' '));
        exec_argv = Some(argv_tail.clone());
    }
    let command_line = command_line.expect("set above");
    let exec_argv = exec_argv.expect("set with command_line");
    log.command_line = Some(command_line.clone());

    // Save the environment variables we care about, checking each.
    let mut saved_env: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for key in ENVIRONMENT_VARIABLES_TO_SAVE {
        let Some(value) = sys::g_getenv_of(key) else { continue };
        if !validate_environment_variable(&mut log, key, &value) {
            return ret;
        }
        saved_env.push((key.to_bytes().to_vec(), value));
    }

    // $XAUTHORITY defaults to ~/.Xauthority (fdo #51623).
    if sys::g_getenv_of(c"XAUTHORITY").is_none() {
        // SAFETY: g_get_home_dir() returns a string GLib keeps.
        let home = sys::g_getenv_of(c"HOME").or_else(|| unsafe { sys::copy_str(sys::g_get_home_dir()) });
        if let Some(home) = home {
            // SAFETY: NUL-terminated arguments, NULL-terminated list; the result
            // is new and freed here.
            let xauth = unsafe {
                let p = sys::g_build_filename(
                    cstring(&home).as_ptr(),
                    c".Xauthority".as_ptr(),
                    core::ptr::null::<c_char>(),
                );
                let v = sys::copy_str(p).unwrap_or_default();
                sys::g_free(p.cast());
                v
            };
            saved_env.push((b"XAUTHORITY".to_vec(), xauth));
        }
    }

    // A known, clean environment (DBUS_SYSTEM_BUS_ADDRESS, for one).
    if sys::clearenv() != 0 {
        printerr(&[&b"Error clearing environment: "[..], &errno_text(), b"\n"].concat());
        return ret;
    }

    // Die with the parent.
    // SAFETY: plain call.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        printerr(&[&b"prctl(PR_SET_PDEATHSIG, SIGTERM) failed: "[..], &errno_text(), b"\n"].concat());
        return ret;
    }

    // SAFETY: plain call.
    let pid_of_caller = unsafe { libc::getppid() };
    if pid_of_caller == 1 {
        printerr(b"Refusing to render service to dead parents.\n");
        return ret;
    }

    // The subject is the caller, with the real uid it exec'd us with.
    // SAFETY: the subject is checked as C checks it; polkit's calls get valid
    // objects.
    let subject = unsafe { sys::polkit_unix_process_new_for_owner(pid_of_caller, 0, ruid as c_int) };
    if subject.is_null() {
        assertion_failed(816, c"main", Some(c"subject != NULL"));
    }
    // SAFETY: subject is a valid PolkitUnixProcess.
    unsafe {
        if sys::polkit_unix_process_get_pid(subject) != pid_of_caller {
            assertion_failed(
                817,
                c"main",
                Some(c"polkit_unix_process_get_pid (POLKIT_UNIX_PROCESS (subject)) == pid_of_caller"),
            );
        }
        if sys::polkit_unix_process_get_uid(subject) < 0 {
            assertion_failed(818, c"main", Some(c"polkit_unix_process_get_uid (POLKIT_UNIX_PROCESS (subject)) >= 0"));
        }
        if sys::polkit_unix_process_get_start_time(subject) == 0 {
            assertion_failed(
                819,
                c"main",
                Some(c"polkit_unix_process_get_start_time (POLKIT_UNIX_PROCESS (subject)) > 0"),
            );
        }
    }

    let mut error: *mut sys::GError = core::ptr::null_mut();
    // SAFETY: valid out-pointer.
    let authority = unsafe { sys::polkit_authority_get_sync(core::ptr::null_mut(), &mut error) };
    if authority.is_null() {
        // SAFETY: the GError polkit set.
        let m = unsafe { sys::take_error_message(error) };
        printerr(&[&b"Error getting authority: "[..], &m, b"\n"].concat());
        return ret;
    }

    // The action: by the program's real path, then (Gentoo's patch) by the path
    // as given, then the generic one.
    let argv1 = exec_argv.get(1).map(|a| &a[..]);
    let mut action_id = None;
    let mut allow_gui = false;
    // SAFETY: cpath is NUL-terminated; realpath() allocates the result, freed here.
    let real = unsafe {
        let s = libc::realpath(cpath.as_ptr(), core::ptr::null_mut());
        let v = sys::copy_str(s);
        libc::free(s.cast());
        v
    };
    if let Some(real) = real {
        let (id, gui) = find_action_for_path(authority, &real, argv1);
        if id.is_some() {
            action_id = id;
            allow_gui = gui;
            path = real;
        }
    }
    if action_id.is_none() {
        let (id, gui) = find_action_for_path(authority, &path, argv1);
        action_id = id;
        allow_gui = gui;
    }
    let action_id = action_id.unwrap_or_else(|| EXEC_ACTION.to_vec());

    // SAFETY: details is a new PolkitDetails; every key and value is a
    // NUL-terminated string.
    let details = unsafe { sys::polkit_details_new() };
    let insert = |k: &CStr, v: &[u8]| {
        let v = cstring(v);
        // SAFETY: as above.
        unsafe { sys::polkit_details_insert(details, k.as_ptr(), v.as_ptr()) };
    };
    insert(c"user", &pw.name);
    if let Some(g) = &pw.gecos {
        insert(c"user.gecos", g);
    }
    let display = match &pw.gecos {
        Some(g) if !g.is_empty() => [&g[..], b" (", &pw.name, b")"].concat(),
        _ => pw.name.clone(),
    };
    insert(c"user.display", &display);
    insert(c"program", &path);
    insert(c"command_line", &command_line);
    // Longer than 80 bytes: the first 38, " ... ", and the last 37.
    let cmdline_short = if command_line.len() > 80 {
        [&command_line[..38], b" ... ", &command_line[command_line.len() - 37..]].concat()
    } else {
        command_line.clone()
    };
    insert(c"cmdline_short", &cmdline_short);
    if action_id == EXEC_ACTION {
        let message: &[u8] = if pw.uid == 0 {
            b"Authentication is needed to run `$(cmdline_short)' as the super user"
        } else {
            b"Authentication is needed to run `$(cmdline_short)' as user $(user.display)"
        };
        insert(c"polkit.message", message);
    }
    insert(c"polkit.gettext_domain", GETTEXT_PACKAGE.to_bytes());

    let caction = cstring(&action_id);
    loop {
        let mut error: *mut sys::GError = core::ptr::null_mut();
        // SAFETY: valid objects and out-pointer.
        let result = unsafe {
            sys::polkit_authority_check_authorization_sync(
                authority,
                subject,
                caction.as_ptr(),
                details,
                ALLOW_USER_INTERACTION,
                core::ptr::null_mut(),
                &mut error,
            )
        };
        if result.is_null() {
            if error.is_null() {
                assertion_failed(933, c"main", Some(c"error != NULL"));
            }
            // SAFETY: the GError polkit set.
            let m = unsafe { sys::take_error_message(error) };
            printerr(&[&b"Error checking for authorization "[..], &action_id, b": ", &m, b"\n"].concat());
            return ret;
        }
        // SAFETY: result is a valid PolkitAuthorizationResult, unreferenced once.
        let (authorized, challenge, dismissed) = unsafe {
            let v = (
                sys::polkit_authorization_result_get_is_authorized(result) != 0,
                sys::polkit_authorization_result_get_is_challenge(result) != 0,
                sys::polkit_authorization_result_get_dismissed(result) != 0,
            );
            sys::g_object_unref(result);
            v
        };
        if authorized {
            break;
        } else if challenge {
            if cleanup.local_agent_handle.is_none() && !opt_disable_internal_agent {
                let mut error: *mut sys::GError = core::ptr::null_mut();
                // SAFETY: valid out-pointer; the listener is unreferenced once
                // registered (the registration keeps it).
                unsafe {
                    // Fails without a controlling terminal.
                    let listener = polkit_agent_text_listener_new(core::ptr::null_mut(), &mut error);
                    if listener.is_null() {
                        let m = sys::take_error_message(error);
                        printerr(&[&b"Error creating textual authentication agent: "[..], &m, b"\n"].concat());
                        return ret;
                    }
                    let handle = polkit_agent_listener_register(
                        listener,
                        REGISTER_RUN_IN_THREAD,
                        subject,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &mut error,
                    );
                    sys::g_object_unref(listener);
                    if handle.is_null() {
                        let m = sys::take_error_message(error);
                        printerr(&[&b"Error registering local authentication agent: "[..], &m, b"\n"].concat());
                        return ret;
                    }
                    cleanup.local_agent_handle = Some(handle as usize);
                }
                continue;
            }
            printerr(b"Error executing command as another user: No authentication agent found.\n");
            return ret;
        } else {
            if dismissed {
                log.log(libc::LOG_WARNING, true, b"Error executing command as another user: Request dismissed");
                ret = 126;
            } else {
                log.log(libc::LOG_WARNING, true, b"Error executing command as another user: Not authorized");
                printerr(b"\nThis incident has been reported.\n");
            }
            return ret;
        }
    }

    // A safe PATH, and who's who.
    let path_env = if pw.uid != 0 {
        [&b"/usr/bin:/bin:/usr/sbin:/sbin:"[..], &pw.dir, b"/bin"].concat()
    } else {
        [&b"/usr/sbin:/usr/bin:/sbin:/bin:"[..], &pw.dir, b"/bin"].concat()
    };
    saved_env.push((b"PATH".to_vec(), path_env));
    saved_env.push((b"LOGNAME".to_vec(), pw.name.clone()));
    saved_env.push((b"USER".to_vec(), pw.name.clone()));
    saved_env.push((b"HOME".to_vec(), pw.dir.clone()));
    let uid_s = (ruid as i32).to_string().into_bytes();
    saved_env.push((b"PKEXEC_UID".to_vec(), uid_s.clone()));
    saved_env.push((b"SUDO_UID".to_vec(), uid_s));
    // SAFETY: plain call.
    let gid_s = (unsafe { libc::getgid() } as i32).to_string().into_bytes();
    saved_env.push((b"SUDO_GID".to_vec(), gid_s));

    for (key, value) in &saved_env {
        // $DISPLAY and $XAUTHORITY only where the action allows a GUI.
        if !allow_gui && (key == b"DISPLAY" || key == b"XAUTHORITY") {
            continue;
        }
        // SAFETY: NUL-terminated strings.
        if unsafe { sys::g_setenv(cstring(key).as_ptr(), cstring(value).as_ptr(), 1) } == 0 {
            printerr(
                &[&b"Error setting environment variable "[..], key, b" to '", value, b"': ", &errno_text(), b"\n"]
                    .concat(),
            );
            return ret;
        }
    }

    // Close everything but stdin, stdout and stderr on exec.
    // SAFETY: plain call.
    if unsafe { sys::g_fdwalk_set_cloexec(3) } != 0 {
        printerr(b"Error setting close-on-exec for file descriptors\n");
        return ret;
    }

    // To another user: become uid 0 first.
    if pw.uid != 0 {
        // SAFETY: plain calls.
        unsafe { libc::setreuid(0, 0) };
        let (r, e) = sys::uids();
        if e != 0 || r != 0 {
            printerr(&[&b"Error becoming uid 0: "[..], &errno_text(), b"\n"].concat());
            return ret;
        }
    }

    // The PAM session (pam_limits and the rest).
    if !open_session(&pw.name, pw.uid) {
        return ret;
    }

    // Become the user.
    // SAFETY: plain calls; the name is NUL-terminated.
    unsafe {
        if libc::setgroups(0, core::ptr::null()) != 0 {
            printerr(&[&b"Error setting groups: "[..], &errno_text(), b"\n"].concat());
            return ret;
        }
        if libc::initgroups(cstring(&pw.name).as_ptr(), pw.gid) != 0 {
            printerr(&[&b"Error initializing groups for "[..], &pw.name, b": ", &errno_text(), b"\n"].concat());
            return ret;
        }
        libc::setregid(pw.gid, pw.gid);
        libc::setreuid(pw.uid, pw.uid);
        if libc::geteuid() != pw.uid
            || libc::getuid() != pw.uid
            || libc::getegid() != pw.gid
            || libc::getgid() != pw.gid
        {
            printerr(
                format!("Error becoming real+effective uid {} and gid {}: ", pw.uid as i32, pw.gid as i32)
                    .as_bytes()
                    .iter()
                    .chain(errno_text().iter())
                    .chain(b"\n")
                    .copied()
                    .collect::<Vec<u8>>()
                    .as_slice(),
            );
            return ret;
        }
    }

    if !opt_keep_cwd {
        // SAFETY: NUL-terminated path.
        if unsafe { libc::chdir(cstring(&pw.dir).as_ptr()) } != 0 {
            printerr(&[&b"Error changing to home directory "[..], &pw.dir, b": ", &errno_text(), b"\n"].concat());
            return ret;
        }
    }

    log.log(libc::LOG_NOTICE, false, b"Executing command");

    let cargs: Vec<CString> = exec_argv.iter().map(|a| cstring(a)).collect();
    let mut ptrs: Vec<*const c_char> = cargs.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(core::ptr::null());
    // SAFETY: path and the NULL-terminated argument array are valid.
    if unsafe { libc::execv(cstring(&path).as_ptr(), ptrs.as_ptr()) } != 0 {
        printerr(&[&b"Error executing "[..], &path, b": ", &errno_text(), b"\n"].concat());
        return ret;
    }
    assertion_failed(1138, c"main", None)
}

/// C's `main()`. Going through it rather than Rust's keeps the process as C would
/// have it: the Rust runtime's start-up doesn't run, so it doesn't open `/dev/null`
/// over closed standard descriptors, change `SIGPIPE` (which the program run
/// inherits), or install a `SIGSEGV` handler.
#[cfg(not(test))]
#[unsafe(export_name = "main")]
extern "C" fn c_main(argc: c_int, argv: *const *const c_char) -> c_int {
    main(argc, argv)
}
