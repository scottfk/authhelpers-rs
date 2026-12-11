//! Differential tests for `utempter`: C's helper and the port, run the way a
//! terminal emulator runs them (a pty master on stdin), against the same `utmp`,
//! `wtmp`, `passwd` and `group` files. What's compared: the exit status, output
//! (there is none), and the `utmp` and `wtmp` files left behind, byte for byte.

use difftest::{Case, check, references, tool};
use std::path::PathBuf;

const UTMP_GID: u32 = 406;
const ALICE: &str = "1000:1000:406";

fn progs() -> (PathBuf, PathBuf) {
    (references().join("libutempter/utempter"), PathBuf::from(env!("CARGO_BIN_EXE_utempter")))
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
    alice:x:1000:1000:Alice:/home/alice:/bin/sh\n\
    bob:x:1001:1001:Bob:/home/bob:/bin/sh\n\
    averyveryveryveryverylongusernamethatdoesnotfit:x:1003:1000::/:/bin/sh\n";
const GROUP: &str = "root:x:0:\nutmp:x:406:\nalice:x:1000:\nbob:x:1001:\n";

/// One `struct utmp` (384 bytes on x86-64).
fn rec(ty: i16, pid: i32, line: &str, id: &str, user: &str, host: &str, sec: i32) -> Vec<u8> {
    let mut r = vec![0u8; 384];
    r[0..2].copy_from_slice(&ty.to_le_bytes());
    r[4..8].copy_from_slice(&pid.to_le_bytes());
    let put = |r: &mut Vec<u8>, off: usize, len: usize, s: &str| {
        let b = s.as_bytes();
        r[off..off + b.len().min(len)].copy_from_slice(&b[..b.len().min(len)]);
    };
    put(&mut r, 8, 32, line);
    put(&mut r, 40, 4, id);
    put(&mut r, 44, 32, user);
    put(&mut r, 76, 256, host);
    r[340..344].copy_from_slice(&sec.to_le_bytes());
    r
}

/// Normalizes the times in `utmp` or `wtmp` records: a program running with egid
/// `utmp` but another real gid (as the setgid helper does) can't have the fake
/// clock preloaded, so its times are real. Each record's `ut_tv` becomes 1 if the
/// second is within a day of now (0 otherwise) and its microseconds 0.
#[allow(clippy::ptr_arg)] // Case::normalize takes a Vec: other normalizers change lengths.
fn real_times(d: &mut Vec<u8>) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    for r in d.chunks_mut(384).filter(|r| r.len() == 384) {
        let sec = i32::from_le_bytes(r[340..344].try_into().unwrap()) as i64;
        let ok = (sec - now).abs() < 86400;
        r[340..344].copy_from_slice(&(ok as i32).to_le_bytes());
        r[344..348].copy_from_slice(&0i32.to_le_bytes());
    }
}

/// A case with the usual files: an empty `utmp` and `wtmp` (root:utmp 0664) bound
/// over the real ones, and the test `passwd` and `group`. The program runs under
/// `runpty` with `opts`.
fn case(name: &str, opts: &[&str]) -> Case {
    let c = Case::new(name, progs())
        .file("utmp", b"", 0o664)
        .file("wtmp", b"", 0o664)
        .file("passwd", PASSWD.as_bytes(), 0o644)
        .file("group", GROUP.as_bytes(), 0o644)
        .setup(&format!(
            "chown 0:{UTMP_GID} /tmp/utmp /tmp/wtmp\n\
             mount --bind /tmp/utmp /run/utmp\n\
             mount --bind /tmp/wtmp /var/log/wtmp\n\
             mount --bind /tmp/passwd /etc/passwd\n\
             mount --bind /tmp/group /etc/group"
        ))
        .wrapper(&[tool("runpty", false).to_str().unwrap()])
        .wrapper(opts)
        .wrapper(&["--"])
        .compare(&["utmp", "wtmp"]);
    // -U U:G:E with E other than G: setgid, so no fake clock.
    let setgid = opts.windows(2).any(|w| {
        w[0] == "-U" && {
            let f: Vec<&str> = w[1].split(':').collect();
            f.len() == 3 && f[1] != f[2]
        }
    });
    if setgid { c.normalize(real_times) } else { c }
}

#[test]
fn add_and_del() {
    for (who, u) in [("root", &[][..]), ("alice", &["-O", "1000", "-U", ALICE][..])] {
        for (name, args) in [
            ("add", &["add"][..]),
            ("add_host", &["add", ":1"]),
            ("add_host_long", &["add", "workstation.example.org"]),
            ("del", &["del"]),
        ] {
            let out = check(case(&format!("{name}_{who}"), u).args(args));
            assert_eq!(out.status, "exit 0", "{name}_{who}: {}", out.stderr_str());
            assert_eq!(out.file("utmp").unwrap().len(), 384, "{name}_{who}");
        }
    }
    // The terminal's name in ut_id: the last four bytes (pts/12 -> "s/12").
    for n in ["1", "9", "10", "12", "100"] {
        check(case(&format!("add_pts{n}"), &["-k", n]).args(&["add"]));
        check(case(&format!("del_pts{n}"), &["-k", n, "-O", "1000", "-U", ALICE]).args(&["del"]));
    }
}

#[test]
fn existing_records() {
    // An add over a session already in utmp, a del that ends it, others left alone.
    let mut utmp = Vec::new();
    utmp.extend(rec(2, 1, "~", "~~", "reboot", "6.18", 1699990000)); // BOOT_TIME
    utmp.extend(rec(7, 900, "tty1", "tty1", "alice", "", 1699990100)); // USER_PROCESS
    utmp.extend(rec(7, 901, "pts/0", "ts/0", "bob", ":0", 1699990200));
    utmp.extend(rec(8, 902, "pts/1", "ts/1", "", "", 1699990300)); // DEAD_PROCESS
    utmp.extend(rec(6, 903, "tty2", "tty2", "LOGIN", "", 1699990400)); // LOGIN_PROCESS
    let wtmp = utmp.clone();
    for (name, args, opts) in [
        ("existing_add", &["add", ":1"][..], &[][..]),
        ("existing_add_alice", &["add"], &["-O", "1000", "-U", ALICE][..]),
        ("existing_del", &["del"], &[]),
        ("existing_add_pts1", &["add", "host"], &["-k", "1"]),
        ("existing_del_pts1", &["del"], &["-k", "1"]),
        ("existing_add_pts2", &["add"], &["-k", "2"]),
    ] {
        check(case(name, opts).file("utmp", &utmp, 0o664).file("wtmp", &wtmp, 0o664).args(args));
    }
    // A utmp file that ends in the middle of a record, and one of garbage.
    let mut partial = utmp.clone();
    partial.truncate(utmp.len() - 100);
    check(case("partial_utmp", &[]).file("utmp", &partial, 0o664).file("wtmp", &partial, 0o664).args(&["add"]));
    let garbage: Vec<u8> = (0..384 * 3).map(|i| (i * 37 % 251) as u8).collect();
    check(case("garbage_utmp", &[]).file("utmp", &garbage, 0o664).file("wtmp", &garbage, 0o664).args(&["del"]));
}

#[test]
fn usage() {
    for (name, args) in [
        ("usage_none", &[][..]),
        ("usage_unknown", &["list"]),
        ("usage_upper", &["ADD"]),
        ("usage_empty", &[""]),
        ("usage_add_two", &["add", "a", "b"]),
        ("usage_del_host", &["del", "a"]),
        ("usage_del_empty", &["del", ""]),
        ("usage_add_prefix", &["addx"]),
    ] {
        let out = check(case(name, &[]).args(args));
        assert_eq!(out.status, "exit 1", "{name}");
        assert!(out.file("utmp").unwrap().is_empty(), "{name}");
    }
}

#[test]
fn host_names() {
    let long = "h".repeat(300);
    let exact = "e".repeat(256);
    for (name, host) in [
        ("host_empty", ""),
        ("host_space_first", " host"),
        ("host_space_inside", "a b"),
        ("host_tab", "a\tb"),
        ("host_newline", "a\nb"),
        ("host_del", "a\x7fb"),
        ("host_long", &long),
        ("host_exact", &exact),
        ("host_punct", "!#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
    ] {
        check(case(name, &[]).args(&["add", host]));
    }
    // Bytes above 0x7f aren't printable in the C locale.
    use std::os::unix::ffi::OsStrExt;
    let high = std::ffi::OsStr::from_bytes(b"caf\xc3\xa9");
    let out = check(case("host_utf8", &[]).args(&[std::ffi::OsStr::new("add"), high]));
    assert_eq!(out.status, "exit 1");
}

#[test]
fn descriptors() {
    for (name, opts) in [
        ("stdin_ro", &["-m", "ro"][..]),
        ("stdin_wo", &["-m", "wo"]),
        ("stdin_rwx", &["-m", "rwx"]),
        ("stdin_slave", &["-m", "slave"]),
        ("stdin_file", &["-m", "file:/tmp/passwd"]),
        ("stdin_null", &["-m", "null"]),
        ("stdin_closed", &["-m", "none"]),
        ("stdout_closed", &["-c", "1"]),
        ("stderr_closed", &["-c", "2"]),
    ] {
        check(case(name, opts).args(&["add"]));
    }
}

#[test]
fn caller() {
    for (name, opts) in [
        // The parent is the namespace's init (the shell).
        ("parent_init", &["-n"][..]),
        // No passwd entry for the caller.
        ("no_passwd_entry", &["-U", "1002:1002:406"]),
        // A user name longer than ut_user.
        ("long_user", &["-U", "1003:1000:406"]),
        // The pty belongs to someone else: made by root, used by alice.
        ("pty_owned_by_root", &["-U", ALICE]),
        ("pty_owned_by_bob", &["-O", "1001", "-U", ALICE]),
        // The caller's own pty, but not in group utmp: utmp can't be written.
        ("not_utmp_group", &["-U", "1000:1000"]),
    ] {
        // For these, the pty is made before -U drops to the user: chown it to the
        // user first unless the case is about its owner.
        let opts: Vec<&str> = if name.starts_with("pty_") || name == "parent_init" {
            opts.to_vec()
        } else {
            let uid = opts[1].split(':').next().unwrap();
            [&["-O", uid][..], opts].concat()
        };
        check(case(name, &opts).args(&["add", "h"]));
    }
}

#[test]
fn files() {
    // wtmp not writable: utmp is still written, and it succeeds.
    check(
        case("wtmp_readonly", &["-O", "1000", "-U", ALICE])
            .file("wtmp", b"", 0o644)
            .setup("chmod 644 /tmp/wtmp")
            .args(&["add"]),
    );
    // utmp not writable by the group: fails.
    check(case("utmp_readonly", &["-O", "1000", "-U", ALICE]).setup("chmod 644 /tmp/utmp").args(&["add"]));
    // No utmp or wtmp at all.
    check(case("utmp_missing", &[]).setup("mount -t tmpfs tmpfs /run").args(&["add"]));
    check(case("wtmp_missing", &[]).setup("mount -t tmpfs tmpfs /var/log").args(&["add"]));
    // utmp is a directory.
    check(case("utmp_dir", &[]).setup("mount -t tmpfs tmpfs /run && mkdir /run/utmp").args(&["add"]));
}

/// Started badly (see `difftest::hostile`): installed setgid utmp as on Gentoo,
/// run by alice on her own pty.
#[test]
fn hostile() {
    let huge = vec![b'h'; 131071];
    let env = &["PATH=/usr/bin:/bin"];
    let parsed = [
        difftest::Hostile::with("host_huge", &[b"utempter", b"add", &huge], env),
        difftest::Hostile::with("host_newline", &[b"utempter", b"add", b"a\nb"], env),
        difftest::Hostile::with("host_not_utf8", &[b"utempter", b"add", b"\xff\xfe"], env),
        difftest::Hostile::with("op_huge", &[b"utempter", &huge], env),
    ];
    let all = difftest::hostile("utempter", &["add", "host"], env);
    for h in all.into_iter().chain(parsed) {
        let c = case(&format!("hostile_{}", h.name), &["-O", "1000", "-U", "1000:1000"])
            .prog_via_env()
            .setup(&format!("cp \"$PROG\" /tmp/ut && chgrp {UTMP_GID} /tmp/ut && chmod 2711 /tmp/ut"))
            .normalize(real_times);
        let (c, w) = h.apply(c, "/tmp/ut");
        check(c.wrapper(&w));
    }
}
