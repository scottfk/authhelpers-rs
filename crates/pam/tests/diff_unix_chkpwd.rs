//! Differential tests for `unix_chkpwd`: C's helper and the port, run as pam_unix
//! runs them (the password and a NUL through a pipe on stdin), against the same
//! `passwd`, `group` and `shadow` files (`shadow` root:shadow 0640, as on
//! Gentoo). What's compared: the exit status, stdout and stderr, what's sent to
//! syslog, and the fake clock's log of `sleep()` calls.
//!
//! The helper is installed setgid `shadow`; a caller is simulated with `runpty -U`
//! (real ids the user's, effective gid `shadow`). Such runs can't have the fake
//! clock (the kernel marks them secure), so their `shadow` aging is set from the
//! real date, and a misuse costs a real 10-second sleep.

use difftest::{Case, Outcome, check, references, tool};
use std::path::PathBuf;

const SHADOW_GID: u32 = 42;
/// Alice, running the helper as installed: setgid shadow.
const ALICE: &str = "1000:1000:42";
/// The fake clock's day (FAKECLOCK_START 1700000000).
const FAKE_DAY: i64 = 1700000000 / 86400;

fn progs() -> (PathBuf, PathBuf) {
    (
        references().join("Linux-PAM/build/modules/pam_unix/unix_chkpwd"),
        PathBuf::from(env!("CARGO_BIN_EXE_unix_chkpwd")),
    )
}

/// Hashes of `secret` (unless noted in [`password_for`]), by name.
const HASHES: &[(&str, &str)] = &[
    ("des", "abNANd1rDfiNc"),
    ("des_pw8", "cdlRbNJGImptk"),
    ("bsdi", "_J9..rasmz0.F/jqjWck"),
    ("big", "eftifGwZcbtwIDDWKuqQBq3cV4gFBrwmx7M"),
    (
        "big16",
        "gh9Gm1OqA21VsRIURbKbSTJMBDz9d6qtlEkox.zoc0374kQOED3J5N55Yjv0I9oA0dgY.SZE/7zOvNc.5rkb.4IeEQbDB8ovBlYeIXKRzIIKQmPYZyEtXECgRWMWpoFj2wZl4kcSgQ7QEFl06yxmt5zOmE3gK7mceTacfJ2Z/NzRkRD.0M",
    ),
    ("md5", "$1$saltsalt$9xy1btjgzLYfb7hivXtC//"),
    ("md5_odd", "$1$s!%a t*$Oy7FK.AOrbpp4q8f5n6R1/"),
    ("md5_long", "$1$abcdefgh$cHJi5PXp/ki/ktXzqlk6I1"),
    ("md5_nosalt", "$1$$ysVNzQc4CTMkp5daOdZ.3/"),
    ("md5_empty_pw", "$1$qwerty$UCK.oBBXeCDqDaAUf0UWm1"),
    ("sha256", "$5$salt$kpa26zwgX83BPSR8d7w93OIXbFt/d3UOTZaAu5vsTM6"),
    ("sha512", "$6$saltsalt$TVLlQcbpFVof5W3Yz4DTP6gRstiNuHwwTt6GLc1E5n0U0aDehy0S5knV8wiOQSpT0Y77vwPZN.Pq.H91p5hVO1"),
    ("sha512_511", "$6$longpw$a7lvMl9HJKLgElVQ6wWp9jsNB5YmSyPi8yeLNeqLdYbJQ9K0AguaGXz8tT2afizRyanUk0bPDSrSqxr.t0ePq1"),
    ("md5_512", "$1$longpw$Uix8fdahgGSsoGtEQNTRo1"),
    ("yescrypt", "$y$j9T$saltsaltsalt$AnbE4uovRUrp5W/7h65lVXbBxJijULPRqRjd39xI5w9"),
    ("gost", "$gy$j9T$saltsalt$3q1atlju9jgIw3EmyD2Dp8lr9SsS0X3ZtX9BkcRoDn8"),
    ("bcrypt", "$2b$05$abcdefghijklmnopqrstuuOQiyCxlgf/oeuTqixKmWdcYUh4Hjl0a"),
    ("scrypt", "$7$CU..../....saltsalt$NUwJnl2EzU4ACwYC9BDHKGDt.PCVFKyF6Hlr/CUA09D"),
    ("sha1", "$sha1$1000$saltsalt$Afd9xS7u8w4h.ywETK2u0ha2i2TG"),
    ("sunmd5", "$md5$saltsalt$jkqD2f3bOSLT/F5WH9UGb/"),
    ("nt", "$3$$878d8014606cda29677a44efa1353fc7"),
    // Salts longer than 8: pam_unix's MD5 uses 8, so they never match (this one
    // is right for its 9-byte salt).
    ("md5_salt9", "$1$abcdefghi$L6hyrdxDE.S3ZVl1HQdwU/"),
    ("md5_longsalt", "$1$abcdefghijk$cHJi5PXp/ki/ktXzqlk6I1"),
];

/// The password each hash in [`HASHES`] was made from.
fn password_for(name: &str) -> Vec<u8> {
    match name {
        "des_pw8" => b"password".to_vec(),
        "big" => b"secretpassword123".to_vec(),
        "big16" => vec![b'x'; 140],
        "md5_empty_pw" => Vec::new(),
        "sha512_511" => vec![b'a'; 511],
        "md5_512" => vec![b'a'; 512],
        _ => b"secret".to_vec(),
    }
}

fn hash(name: &str) -> &'static str {
    HASHES.iter().find(|h| h.0 == name).unwrap().1
}

/// Hashes stored as is for odd cases, in `shadow` as user `h_NAME`.
fn odd_hashes() -> Vec<(&'static str, String)> {
    vec![
        ("empty", String::new()),
        ("star", "*".into()),
        ("bang", "!".into()),
        ("locked", format!("!{}", hash("sha512"))),
        ("hpux", format!("{},B.aa", hash("des"))),
        ("hpux_comma", format!("{},", hash("des"))),
        ("hpux_long", format!("{},9Ab", hash("big"))),
        // Valid characters after a DES hash: kept, so the 13 bytes made never match.
        ("des_suffix", format!("{}Ab", hash("des"))),
        ("short", "ab".into()),
        ("one", "a".into()),
        ("unknown", "$9$abcdef".into()),
        ("badsalt", "a:bcdefghijklm".into()),
        ("md5_bare", "$1$saltsalt".into()),
    ]
}

/// `shadow` aging cases, as user `e_NAME`: (name, lstchg, min, max, warn, inact,
/// expire), relative to the day given (None: empty).
type Aging = (&'static str, Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>);
const AGING: &[Aging] = &[
    ("noage", None, None, None, None, None, None),
    ("lst0", Some(i64::MIN), None, None, None, None, None),
    ("expired", Some(-10), Some(0), Some(99999), Some(7), None, Some(0)),
    ("expired_past", Some(-10), Some(0), Some(99999), Some(7), None, Some(-1)),
    ("expire_future", Some(-10), Some(0), Some(99999), Some(7), None, Some(1)),
    ("future", Some(5), Some(0), Some(99999), Some(7), None, None),
    ("max_passed", Some(-100), None, Some(90), None, None, None),
    ("max_today", Some(-90), None, Some(90), None, None, None),
    ("inact", Some(-100), None, Some(90), None, Some(5), None),
    ("inact_edge", Some(-95), None, Some(90), None, Some(5), None),
    ("inact_not", Some(-92), None, Some(90), None, Some(5), None),
    ("warn", Some(-85), None, Some(90), Some(7), None, None),
    ("warn_edge", Some(-83), None, Some(90), Some(7), None, None),
    ("warn_not", Some(-80), None, Some(90), Some(7), None, None),
    ("warn_gt_max", Some(-1), None, Some(5), Some(10), None, None),
    ("min", Some(-1), Some(7), Some(99999), Some(7), None, None),
    ("min_warn", Some(-1), Some(7), Some(5), Some(10), None, None),
    ("min_done", Some(-7), Some(7), Some(99999), Some(7), None, None),
    // glibc reads shadow's numbers as 32-bit, so max + inact can't overflow a long.
    ("overflow", Some(-1), None, Some(99999), None, Some(2147483647), None),
    ("max0", Some(-1), None, Some(0), None, None, None),
    ("today", Some(0), Some(0), Some(99999), Some(7), None, None),
];

fn passwd() -> String {
    let mut s = String::from(
        "root:x:0:0:root:/root:/bin/sh\n         alice:x:1000:1000:Alice:/home/alice:/bin/sh\n         bob:x:1001:1001:Bob:/home/bob:/bin/sh\n         carol::1002:1002::/:/bin/sh\n         dave:##dave:1003:1003::/:/bin/sh\n",
    );
    s += &format!("erin:{}:1004:1004::/:/bin/sh\n", hash("des"));
    s += "frank:x:1005:1005::/:/bin/sh\n          notdave:##dave:1006:1006::/:/bin/sh\n          p%s%n:x:1007:1007::/:/bin/sh\n";
    for (i, (n, _)) in HASHES.iter().enumerate() {
        s += &format!("h_{n}:x:{}:100::/:/bin/sh\n", 2100 + i);
    }
    for (i, (n, _)) in odd_hashes().iter().enumerate() {
        s += &format!("h_{n}:x:{}:100::/:/bin/sh\n", 2200 + i);
    }
    for (i, a) in AGING.iter().enumerate() {
        s += &format!("e_{}:x:{}:100::/:/bin/sh\n", a.0, 2300 + i);
    }
    s
}

const GROUP: &str = "root:x:0:\nshadow:x:42:\nusers:x:100:\nalice:x:1000:\nbob:x:1001:\n";

/// `shadow`, with the aging cases relative to `day`.
fn shadow(day: i64) -> String {
    let normal = |n: &str, h: &str| format!("{n}:{h}:19000:0:99999:7:::\n");
    let mut s = normal("root", hash("sha512"));
    s += &normal("alice", hash("sha512"));
    s += &normal("bob", hash("md5"));
    s += &normal("dave", hash("des"));
    s += &normal("notdave", hash("des"));
    s += &normal("p%s%n", hash("sha256"));
    for (n, h) in HASHES {
        s += &normal(&format!("h_{n}"), h);
    }
    for (n, h) in odd_hashes() {
        s += &normal(&format!("h_{n}"), &h);
    }
    let f = |v: Option<i64>, rel: bool| match v {
        None => String::new(),
        Some(i64::MIN) => "0".into(),
        Some(v) if rel => (day + v).to_string(),
        Some(v) => v.to_string(),
    };
    for (n, lst, min, max, warn, inact, exp) in AGING {
        s += &format!(
            "e_{n}:{}:{}:{}:{}:{}:{}:{}:\n",
            hash("sha512"),
            f(*lst, true),
            f(*min, false),
            f(*max, false),
            f(*warn, false),
            f(*inact, false),
            f(*exp, true)
        );
    }
    s
}

/// Whether `runpty` options make the run secure (`-U` with effective ids other
/// than the real ones): then there's no fake clock.
fn secure(opts: &[&str]) -> bool {
    opts.windows(2).any(|w| {
        w[0] == "-U" && {
            let f: Vec<&str> = w[1].split(':').collect();
            f.get(2).is_some_and(|e| *e != f[1]) || f.get(3).is_some_and(|e| *e != f[0])
        }
    })
}

fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 / 86400
}

/// A case: `unix_chkpwd ARGS` under `runpty -m pipe:/tmp/pw OPTS`, with `input`
/// in the pipe, and the test `passwd`, `group`, `shadow` and `nsswitch.conf`
/// bound over the real ones.
fn case(name: &str, opts: &[&str], args: &[&[u8]], input: &[u8]) -> Case {
    let day = if secure(opts) { today() } else { FAKE_DAY };
    let args: Vec<std::ffi::OsString> = args
        .iter()
        .map(|a| std::os::unix::ffi::OsStrExt::from_bytes(a))
        .map(|a: &std::ffi::OsStr| a.to_owned())
        .collect();
    Case::new(name, progs())
        .syslog()
        .file("passwd", passwd().as_bytes(), 0o644)
        .file("group", GROUP.as_bytes(), 0o644)
        .file("shadow", shadow(day).as_bytes(), 0o640)
        .file("nsswitch.conf", b"passwd: files\ngroup: files\nshadow: files\n", 0o644)
        .file("pw", input, 0o644)
        .setup(&format!(
            "chown 0:{SHADOW_GID} /tmp/shadow\n             mount --bind /tmp/passwd /etc/passwd\n             mount --bind /tmp/group /etc/group\n             mount --bind /tmp/shadow /etc/shadow\n             mount --bind /tmp/nsswitch.conf /etc/nsswitch.conf"
        ))
        .wrapper(&[tool("runpty", false).to_str().unwrap(), "-m", "pipe:/tmp/pw"])
        .wrapper(opts)
        .wrapper(&["--"])
        .args(&args)
        .compare(&["clock.log"])
}

/// A password as pam_unix sends it: with a NUL.
fn z(p: &[u8]) -> Vec<u8> {
    [p, b"\0"].concat()
}

/// Checks the case and that C's run ended with `status`.
fn expect(c: Case, status: &str) -> Outcome {
    let name = c.name.clone();
    let out = check(c);
    assert_eq!(out.status, status, "{name}: C's status; stderr {} syslog {}", out.stderr_str(), out.syslog_str());
    out
}

#[test]
fn hashes() {
    let fails = ["bsdi", "md5_longsalt", "md5_salt9"];
    for (n, _) in HASHES {
        let user = format!("h_{n}");
        let pw = password_for(n);
        let ok = if fails.contains(n) { "exit 7" } else { "exit 0" };
        // An empty password, without nullok, is refused before its hash is tried.
        let nonull = if pw.is_empty() { "exit 7" } else { ok };
        expect(case(&format!("hash_{n}"), &[], &[user.as_bytes(), b"nonull"], &z(&pw)), nonull);
        expect(case(&format!("hash_{n}_nullok"), &[], &[user.as_bytes(), b"nullok"], &z(&pw)), ok);
        expect(case(&format!("hash_{n}_wrong"), &[], &[user.as_bytes(), b"nonull"], &z(b"Secret")), "exit 7");
        if !pw.is_empty() {
            expect(case(&format!("hash_{n}_blank"), &[], &[user.as_bytes(), b"nullok"], &z(b"")), "exit 7");
        }
    }
    // DES uses 8 bytes; bigcrypt 8 per segment, up to 16 of them (128 bytes).
    for (name, user, pw, st) in [
        ("des_longer", "h_des_pw8", &b"password123"[..], "exit 0"),
        ("des_shorter", "h_des_pw8", b"passwor", "exit 7"),
        ("big_first_segment", "h_big", b"secretpa", "exit 7"),
        ("big_two_segments", "h_big", b"secretpassword12", "exit 7"),
        ("big_extra", "h_big", b"secretpassword1234", "exit 7"),
        ("big_case", "h_big", b"secretpassword12X", "exit 7"),
        ("md5_511", "h_md5_512", &[b'a'; 511], "exit 7"),
        ("sha512_512", "h_sha512_511", &[b'a'; 512], "exit 7"),
    ] {
        expect(case(name, &[], &[user.as_bytes(), b"nonull"], &z(pw)), st);
    }
    for n in [127, 128, 129, 130, 131, 200] {
        let st = if n >= 128 { "exit 0" } else { "exit 7" };
        expect(case(&format!("big16_{n}"), &[], &[b"h_big16", b"nonull"], &z(&vec![b'x'; n])), st);
    }
}

#[test]
fn odd_hashes_and_users() {
    for (n, _) in odd_hashes() {
        let user = format!("h_{n}");
        for (pw, opt) in [(&b"secret"[..], &b"nonull"[..]), (b"secret", b"nullok"), (b"", b"nullok"), (b"", b"nonull")]
        {
            let name =
                format!("odd_{n}_{}_{}", if pw.is_empty() { "blank" } else { "pw" }, String::from_utf8_lossy(opt));
            check(case(&name, &[], &[user.as_bytes(), opt], &z(pw)));
        }
    }
    expect(case("odd_empty_nullok", &[], &[b"h_empty", b"nullok"], &z(b"")), "exit 0");
    expect(case("odd_hpux", &[], &[b"h_hpux", b"nonull"], &z(b"secret")), "exit 0");
    expect(case("odd_hpux_comma", &[], &[b"h_hpux_comma", b"nonull"], &z(b"secret")), "exit 0");
    expect(case("odd_des_suffix", &[], &[b"h_des_suffix", b"nonull"], &z(b"secret")), "exit 7");
    expect(case("odd_hpux_long", &[], &[b"h_hpux_long", b"nonull"], &z(b"secretpassword123")), "exit 0");
    for (name, user, pw, st) in [
        ("user_carol_blank", &b"carol"[..], &b""[..], "exit 0"),
        ("user_carol_pw", b"carol", b"secret", "exit 7"),
        ("user_dave", b"dave", b"secret", "exit 0"),
        ("user_erin", b"erin", b"secret", "exit 0"),
        ("user_erin_wrong", b"erin", b"secreT", "exit 7"),
        ("user_notdave", b"notdave", b"secret", "exit 7"),
        ("user_frank", b"frank", b"secret", "exit 9"),
        ("user_unknown", b"nobody", b"secret", "exit 9"),
        ("user_unknown_blank", b"nobody", b"", "exit 9"),
        ("user_empty", b"", b"secret", "exit 9"),
        ("user_percent", b"p%s%n", b"secret", "exit 0"),
        ("user_percent_wrong", b"p%s%n", b"x", "exit 7"),
        ("user_root", b"root", b"secret", "exit 0"),
        ("user_utf8", "jos\u{e9}".as_bytes(), b"secret", "exit 9"),
        ("user_newline", b"alice\nbob", b"secret", "exit 9"),
    ] {
        expect(case(name, &[], &[user, b"nullok"], &z(pw)), st);
    }
}

#[test]
fn input() {
    let u: &[&[u8]] = &[b"h_sha512", b"nonull"];
    let n: &[&[u8]] = &[b"h_empty", b"nullok"];
    for (name, args, data, st) in [
        ("in_ok", u, z(b"secret"), "exit 0"),
        ("in_trailing", u, b"secret\0more\0and more".to_vec(), "exit 0"),
        // No NUL: no password, so blank.
        ("in_no_nul", u, b"secret".to_vec(), "exit 7"),
        ("in_no_nul_nullok", n, b"secret".to_vec(), "exit 0"),
        ("in_newline_no_nul", u, b"secret\n".to_vec(), "exit 7"),
        ("in_eof", u, Vec::new(), "exit 7"),
        ("in_eof_nullok", n, Vec::new(), "exit 0"),
        ("in_nul_only", n, b"\0".to_vec(), "exit 0"),
        ("in_newline", u, b"secret\n\0".to_vec(), "exit 7"),
        ("in_512", &[b"h_md5_512", b"nonull"], z(&[b'a'; 512]), "exit 0"),
        ("in_513_no_nul", &[b"h_md5_512", b"nonull"], vec![b'a'; 513], "exit 7"),
        ("in_513_no_nul_nullok", n, vec![b'a'; 513], "exit 0"),
        ("in_514_nul", &[b"h_md5_512", b"nonull"], z(&[b'a'; 513]), "exit 7"),
        ("in_long", n, vec![b'a'; 100000], "exit 0"),
        ("in_511", &[b"h_sha512_511", b"nonull"], z(&[b'a'; 511]), "exit 0"),
    ] {
        expect(case(name, &[], args, &data), st);
    }
    // Something other than a pipe on stdin.
    for (name, mode, st) in
        [("in_file", "file:/tmp/pw", "exit 0"), ("in_null", "null", "exit 7"), ("in_closed", "none", "exit 7")]
    {
        expect(case(name, &["-m", mode], u, &z(b"secret")), st);
    }
}

#[test]
fn misuse() {
    let ok: &[&[u8]] = &[b"alice", b"nonull"];
    for (name, opts, args) in [
        ("misuse_no_args", &[][..], &[][..]),
        ("misuse_one_arg", &[], &[&b"alice"[..]]),
        ("misuse_three_args", &[], &[&b"alice"[..], b"nonull", b"x"]),
        ("misuse_tty", &["-m", "slave"], ok),
        ("misuse_pty_master", &["-m", "rw"], ok),
        ("misuse_tty_chkexpiry", &["-m", "slave"], &[&b"alice"[..], b"chkexpiry"]),
        ("misuse_no_user", &["-U", "2000:2000"], &[]),
        ("misuse_uid_max", &["-U", "65534:65534"], &[]),
    ] {
        let out = expect(case(name, opts, args, &z(b"secret")), "exit 4");
        assert!(out.stderr_str().contains("not designed"), "{name}");
        assert_eq!(out.file("clock.log"), Some(&b"sleep 10\n"[..]), "{name}");
    }
    // As installed: secure, so a real 10-second sleep.
    let out = expect(case("misuse_alice", &["-U", ALICE], &[], b""), "exit 4");
    assert!(out.syslog_str().contains("[UID=1000]"));
}

#[test]
fn options() {
    for (name, opt, st) in [
        ("opt_bogus", &b"bogus"[..], "exit 4"),
        ("opt_empty", b"", "exit 4"),
        ("opt_upper", b"NULLOK", "exit 4"),
        ("opt_space", b"nullok ", "exit 4"),
        ("opt_prefix", b"null", "exit 4"),
        ("opt_nonull", b"nonull", "exit 0"),
        ("opt_nullok", b"nullok", "exit 0"),
    ] {
        expect(case(name, &[], &[b"alice", opt], &z(b"secret")), st);
    }
}

#[test]
fn callers() {
    for (name, opts, user, pw, st) in [
        // As installed (setgid shadow): only about themselves.
        ("caller_alice_self", &["-U", ALICE][..], &b"alice"[..], &b"secret"[..], "exit 0"),
        ("caller_alice_self_wrong", &["-U", ALICE], b"alice", b"wrong", "exit 7"),
        ("caller_alice_bob", &["-U", ALICE], b"bob", b"secret", "exit 9"),
        ("caller_alice_carol", &["-U", ALICE], b"carol", b"", "exit 0"),
        ("caller_alice_erin", &["-U", ALICE], b"erin", b"secret", "exit 0"),
        ("caller_alice_unknown", &["-U", ALICE], b"nobody", b"secret", "exit 9"),
        // Not setgid: shadow can't be read.
        ("caller_alice_plain", &["-U", "1000:1000"], b"alice", b"secret", "exit 9"),
        // No passwd entry: never "themselves".
        ("caller_no_entry", &["-U", "2000:2000:42"], b"alice", b"secret", "exit 9"),
        ("caller_no_entry_carol", &["-U", "2000:2000:42"], b"carol", b"", "exit 0"),
        // Setuid root, as some systems install it: the uid is dropped too.
        ("caller_setuid_self", &["-U", "1000:1000:1000:0"], b"alice", b"secret", "exit 0"),
        ("caller_setuid_bob", &["-U", "1000:1000:1000:0"], b"bob", b"secret", "exit 9"),
        ("caller_setuid_setgid_bob", &["-U", "1000:1000:42:0"], b"bob", b"secret", "exit 9"),
        // Root (real uid 0) may ask about anyone, even with other effective ids.
        ("caller_root_euid", &["-U", "0:0:42:1000"], b"bob", b"secret", "exit 0"),
        ("caller_bob_as_alice_gid", &["-U", "1001:1000:42"], b"bob", b"secret", "exit 0"),
    ] {
        expect(case(name, opts, &[user, b"nullok"], &z(pw)), st);
    }
    for (name, opts, user, st) in [
        ("caller_expiry_self", &["-U", ALICE][..], &b"alice"[..], "exit 0"),
        ("caller_expiry_bob", &["-U", ALICE], b"bob", "exit 9"),
        ("caller_expiry_carol", &["-U", ALICE], b"carol", "exit 0"),
        ("caller_expiry_plain", &["-U", "1000:1000"], b"alice", "exit 9"),
    ] {
        expect(case(name, opts, &[user, b"chkexpiry"], b""), st);
    }
}

#[test]
fn expiry() {
    for (n, ..) in AGING {
        let user = format!("e_{n}");
        check(case(&format!("expiry_{n}"), &[], &[user.as_bytes(), b"chkexpiry"], b""));
    }
    for (name, user, st, out) in [
        ("expiry_e_inact", &b"e_inact"[..], "exit 27", "-5\n"),
        ("expiry_e_warn", b"e_warn", "exit 0", "5\n"),
        ("expiry_e_warn_gt_max", b"e_warn_gt_max", "exit 0", "4\n"),
        ("expiry_e_min_warn", b"e_min_warn", "exit 20", "4\n"),
        ("expiry_e_lst0", b"e_lst0", "exit 12", "0\n"),
        ("expiry_e_expired", b"e_expired", "exit 13", "-1\n"),
        ("expiry_e_future", b"e_future", "exit 0", "-1\n"),
        ("expiry_carol", b"carol", "exit 0", "-1\n"),
        ("expiry_erin", b"erin", "exit 0", "-1\n"),
        ("expiry_frank", b"frank", "exit 9", "-1\n"),
        ("expiry_unknown", b"nobody", "exit 10", "-1\n"),
        ("expiry_root", b"root", "exit 0", "-1\n"),
    ] {
        let o = expect(case(name, &[], &[user, b"chkexpiry"], b""), st);
        assert_eq!(String::from_utf8_lossy(&o.stdout), out, "{name}");
    }
    // As installed, about themselves, by the real date.
    for (n, ..) in AGING.iter().filter(|a| ["warn", "inact", "min_warn", "expired"].contains(&a.0)) {
        let user = format!("e_{n}");
        let uid = 2300 + AGING.iter().position(|a| a.0 == *n).unwrap();
        check(case(
            &format!("expiry_setgid_{n}"),
            &["-U", &format!("{uid}:100:42")],
            &[user.as_bytes(), b"chkexpiry"],
            b"",
        ));
    }
}

#[test]
fn signals() {
    let args: &[&[u8]] = &[b"alice", b"nonull"];
    for (name, sigs, want) in [
        // Ignored while it waits for the password.
        ("sig_ignored", "15,1,2,3", "exited 0"),
        // A crash signal: exits 128 + the signal.
        ("sig_segv", "11", "exited 139"),
        ("sig_bus", "7", "exited 135"),
        ("sig_ill", "4", "exited 132"),
        ("sig_trap", "5", "exited 133"),
        // Others keep their default.
        ("sig_usr1", "10", "signaled 10"),
        ("sig_alrm", "14", "signaled 14"),
    ] {
        let out = check(case(name, &["-K", sigs, "-W"], args, &z(b"secret")));
        assert_eq!(out.stderr_str(), format!("{want}\n"), "{name}");
    }
}

/// Started badly (see `difftest::hostile`): installed setgid shadow as on Gentoo,
/// run by alice to check her own password, as pam_unix does.
#[test]
fn hostile() {
    let huge = vec![b'u'; 131071];
    let env = &["PATH=/usr/bin:/bin"];
    let parsed = [
        difftest::Hostile::with("user_huge", &[b"unix_chkpwd", &huge, b"nullok"], env),
        difftest::Hostile::with("user_newline", &[b"unix_chkpwd", b"alice\n", b"nullok"], env),
        difftest::Hostile::with("user_not_utf8", &[b"unix_chkpwd", b"\xffalice", b"nullok"], env),
        difftest::Hostile::with("option_huge", &[b"unix_chkpwd", b"alice", &huge], env),
    ];
    let all = difftest::hostile("unix_chkpwd", &["alice", "nullok"], env);
    for h in all.into_iter().chain(parsed) {
        let c = case(&format!("hostile_{}", h.name), &["-U", "1000:1000"], &[], &z(b"secret"))
            .prog_via_env()
            .setup(&format!("cp \"$PROG\" /tmp/uc && chgrp {SHADOW_GID} /tmp/uc && chmod 2755 /tmp/uc"));
        let (c, w) = h.apply(c, "/tmp/uc");
        check(c.wrapper(&w));
    }
}
