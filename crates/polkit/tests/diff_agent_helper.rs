//! Differential tests for `polkit-agent-helper-1`: C's helper and the port, each
//! installed setuid root over `/usr/lib/polkit-1/polkit-agent-helper-1` in the
//! namespace, with a private system bus (`dbus-daemon`) and the reference
//! `polkitd` on it, test actions and rules, and a PAM service `polkit-1` that's
//! either scripted (`tests/tools/pam_script.c`) or Gentoo's real stack against a
//! test `shadow`.
//!
//! Most cases run `tests/tools/testagent.c` as alice: it registers as the agent
//! for its own process, asks polkitd for a test action, and answers the helper's
//! prompts through libpolkit-agent-1, as KDE's agent does. polkitd's real cookie,
//! its check that root answered, and its verdict are all part of the run. The
//! others run the helper directly, for its misuse checks, input handling and exit
//! statuses. Compared: the agent's (or helper's) exit status, stdout and stderr,
//! syslog (the helper's, PAM modules' and polkitd's), and the scripted module's
//! trace of each conversation.

use difftest::{Case, Outcome, check, references, tool, tool_with};
use std::path::PathBuf;

fn progs() -> (PathBuf, PathBuf) {
    (
        references().join("polkit/build/src/polkitagent/polkit-agent-helper-1"),
        PathBuf::from(env!("CARGO_BIN_EXE_polkit-agent-helper-1")),
    )
}

const ROOT_HASH: &str =
    "$6$rootsalt$Q8D143gwEgCHtPBdzk/Bne./j/UAnEvTsOp8QpLzJPBjQPLnN3QmnT/k4UupQwU9ZZJoe0DuxfpT2yXlsLeNH.";
const ALICE_HASH: &str =
    "$6$alicesalt$MZ0Qi4h0IzF2XDiaLRaObma36mftDpVab4hCPKo.jBBNlb0n.6OxPAhZSkBkEdse32VUN3XiFVUa8E4ua0nXE.";
const BOB_HASH: &str =
    "$6$bobsalt$IhA7fEXYETHpLFgwZi2nGUYVPco9XweVR.JSY8SgjFb/1XG7SkSkejTBgBF2e6niNAngJBa9SfespiJFW69sh0";

const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
    polkitd:x:102:102:polkitd:/var/lib/polkit-1:/sbin/nologin\n\
    alice:x:1000:1000:Alice:/home/alice:/bin/sh\n\
    bob:x:1001:1001:Bob:/home/bob:/bin/sh\n\
    locked:x:1002:1002::/:/bin/sh\n\
    expired:x:1003:1003::/:/bin/sh\n\
    mustchange:x:1004:1004::/:/bin/sh\n\
    nopw:x:1005:1005::/:/bin/sh\n";
const GROUP: &str = "root:x:0:\nwheel:x:10:alice\npolkitd:x:102:\nalice:x:1000:\nbob:x:1001:\n";

fn shadow() -> String {
    format!(
        "root:{ROOT_HASH}:19000:0:99999:7:::\n\
         alice:{ALICE_HASH}:19000:0:99999:7:::\n\
         bob:{BOB_HASH}:19000:0:99999:7:::\n\
         locked:!{BOB_HASH}:19000:0:99999:7:::\n\
         expired:{BOB_HASH}:19000:0:99999:7::1:\n\
         mustchange:{BOB_HASH}:0:0:99999:7:::\n\
         nopw::19000:0:99999:7:::\n"
    )
}

const BUS_CONF: &str = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
  </policy>
</busconfig>
"#;

const ACTIONS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="org.authhelpers.test.admin">
    <description>Test as an administrator</description>
    <message>Authentication is needed to test as an administrator</message>
    <defaults><allow_any>auth_admin</allow_any><allow_inactive>auth_admin</allow_inactive><allow_active>auth_admin</allow_active></defaults>
  </action>
  <action id="org.authhelpers.test.self">
    <description>Test as yourself</description>
    <message>Authentication is needed to test as yourself</message>
    <defaults><allow_any>auth_self</allow_any><allow_inactive>auth_self</allow_inactive><allow_active>auth_self</allow_active></defaults>
  </action>
</policyconfig>
"#;

/// Gentoo's `/usr/lib/pam.d/polkit-1`.
const PAM_POLKIT: &str = "#%PAM-1.0\n\nauth       include      system-auth\naccount    include      system-auth\n\
    password   include      system-auth\nsession    include      system-auth\n";

/// hydra's `/etc/pam.d/system-auth` (Gentoo's, with pam_faillock and passwdqc).
const PAM_SYSTEM_AUTH: &str = "auth\t\trequired\tpam_env.so\n\
    auth\t\trequisite\tpam_faillock.so preauth\n\
    auth\t\t[success=1 new_authtok_reqd=1 ignore=ignore default=bad]\tpam_unix.so nullok  try_first_pass\n\
    auth\t\t[default=die]\tpam_faillock.so authfail\n\
    account\t\trequired\tpam_unix.so\n\
    account\t\trequired\tpam_faillock.so\n\
    password\trequired\tpam_passwdqc.so config=/etc/security/passwdqc.conf\n\
    password\trequired\tpam_unix.so try_first_pass shadow use_authtok nullok yescrypt\n\
    session\t\trequired\tpam_limits.so\n\
    session\t\trequired\tpam_env.so\n\
    session\t\trequired\tpam_unix.so\n";

/// hydra's `/etc/pam.d/other`.
const PAM_OTHER: &str = "auth\t\trequired\tpam_deny.so\naccount\t\trequired\tpam_deny.so\n\
    password\trequired\tpam_deny.so\nsession\t\trequired\tpam_deny.so\n";

/// The PAM service: Gentoo's, or the scripted module for auth and account.
#[derive(Clone, Copy)]
enum Pam<'a> {
    Real,
    Script { auth: &'a str, acct: &'a str },
}

/// Blanks what differs from run to run: GLib's message timestamps
/// (`HH:MM:SS.mmm`), process start times (`unix-process:PID:START`), and pids in
/// syslog idents (`name[PID]:`) and GLib messages (`(name:PID)`): the setup
/// polls for polkitd, so the number of processes before the helper varies.
#[allow(clippy::ptr_arg)] // Case::normalize_output takes a Vec.
fn blank_times(d: &mut Vec<u8>) {
    let mut out = Vec::with_capacity(d.len());
    let mut i = 0;
    let digit = |b: Option<&u8>| b.is_some_and(u8::is_ascii_digit);
    while i < d.len() {
        let rest = &d[i..];
        let ts = rest.len() >= 12
            && rest[..12].iter().enumerate().all(|(k, &c)| match k {
                2 | 5 => c == b':',
                8 => c == b'.',
                _ => c.is_ascii_digit(),
            });
        if ts {
            out.extend_from_slice(b"HH:MM:SS.mmm");
            i += 12;
        } else if (rest[0] == b'[' || rest[0] == b':')
            && i > 0
            && (d[i - 1].is_ascii_alphanumeric() || d[i - 1] == b'-' || d[i - 1] == b'_')
            && digit(rest.get(1))
            && {
                let n = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
                let close = rest.get(1 + n).copied();
                (rest[0] == b'[' && close == Some(b']')) || (rest[0] == b':' && close == Some(b')'))
            }
        {
            let n = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
            out.push(rest[0]);
            out.extend_from_slice(b"PID");
            i += 1 + n;
        } else if rest.starts_with(b"unix-process:") {
            out.extend_from_slice(b"unix-process:");
            i += 13;
            while digit(d.get(i)) {
                out.push(d[i]);
                i += 1;
            }
            if d.get(i) == Some(&b':') && digit(d.get(i + 1)) {
                out.extend_from_slice(b":T");
                i += 1;
                while digit(d.get(i)) {
                    i += 1;
                }
            }
        } else {
            out.push(d[i]);
            i += 1;
        }
    }
    *d = out;
}

/// The environment: files, the private bus and polkitd. `extra` runs before
/// the bus starts (more mounts, a socket activator).
fn env(name: &str, pam: Pam, extra: &str) -> Case {
    let polkitd = references().join("polkit/build/src/polkitbackend/polkitd");
    let rules = std::fs::read(references().join("polkit/build/src/polkitbackend/50-default.rules")).unwrap();
    let mut c = Case::new(name, progs())
        .prog_via_env()
        .syslog()
        .normalize_output(blank_times)
        .file("passwd", PASSWD.as_bytes(), 0o644)
        .file("group", GROUP.as_bytes(), 0o644)
        .file("shadow", shadow().as_bytes(), 0o600)
        .file("nsswitch.conf", b"passwd: files\ngroup: files\nshadow: files\n", 0o644)
        .file("bus.conf", BUS_CONF.as_bytes(), 0o644)
        .file("actions/org.authhelpers.test.policy", ACTIONS.as_bytes(), 0o644)
        .file("rules/50-default.rules", &rules, 0o644)
        .file("etcrules/.keep", b"", 0o644);
    c = c.file("pamd/other", PAM_OTHER.as_bytes(), 0o644);
    match pam {
        Pam::Real => {
            c = c.file("pamd/polkit-1", PAM_POLKIT.as_bytes(), 0o644).file(
                "pamd/system-auth",
                PAM_SYSTEM_AUTH.as_bytes(),
                0o644,
            )
        }
        Pam::Script { auth, acct } => {
            let module = tool_with("pam_script", true, &["-lpam"]);
            let m = module.to_str().unwrap();
            c = c
                .file(
                    "pamd/polkit-1",
                    format!("auth required {m} /tmp/auth.script\naccount required {m} /tmp/acct.script\n").as_bytes(),
                    0o644,
                )
                .file("auth.script", auth.as_bytes(), 0o644)
                .file("acct.script", acct.as_bytes(), 0o644)
                .compare(&["auth.script.trace", "acct.script.trace"])
        }
    }
    c.setup(&format!(
        "mount -t tmpfs -o mode=755 tmpfs /run\n\
         mkdir -p /run/dbus /run/faillock\n\
         mount --bind /tmp/passwd /etc/passwd\n\
         mount --bind /tmp/group /etc/group\n\
         mount --bind /tmp/shadow /etc/shadow\n\
         mount --bind /tmp/nsswitch.conf /etc/nsswitch.conf\n\
         mount --bind /tmp/actions /usr/share/polkit-1/actions\n\
         mount --bind /tmp/rules /usr/share/polkit-1/rules.d\n\
         mount --bind /tmp/etcrules /etc/polkit-1/rules.d\n\
         mount --bind /tmp/pamd /etc/pam.d\n\
         cp \"$PROG\" /tmp/helper && chmod 4755 /tmp/helper\n\
         cp \"$PROG\" /tmp/plain && chmod 755 /tmp/plain\n\
         mount --bind /tmp/helper /usr/lib/polkit-1/polkit-agent-helper-1\n\
         {extra}\n\
         env -u LD_PRELOAD dbus-daemon --config-file=/tmp/bus.conf --fork --nopidfile --nosyslog\n\
         env -u LD_PRELOAD {} --no-debug >/tmp/polkitd.log 2>&1 &\n\
         i=0; until dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
           org.freedesktop.DBus.NameHasOwner string:org.freedesktop.PolicyKit1 2>/dev/null | grep -q 'boolean true'; \
           do i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.05; done",
        polkitd.display()
    ))
}

/// The agent, as alice, asking for `action` with `script` (see testagent.c).
fn agent(name: &str, pam: Pam, action: &str, script: &str) -> Case {
    agent_with(name, pam, action, script, "")
}

fn agent_with(name: &str, pam: Pam, action: &str, script: &str, extra: &str) -> Case {
    env(name, pam, extra)
        .file("agent.script", script.as_bytes(), 0o644)
        .wrapper(&[tool("runpty", false).to_str().unwrap(), "-m", "null", "-U", "1000:1000", "--"])
        .wrapper(&[
            tool_with("testagent", false, &pkg_config("polkit-agent-1")).to_str().unwrap(),
            &format!("org.authhelpers.test.{action}"),
            "/tmp/agent.script",
        ])
}

fn pkg_config(pkg: &str) -> Vec<&'static str> {
    static FLAGS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let f = FLAGS.get_or_init(|| {
        let o = std::process::Command::new("pkg-config").args(["--cflags", "--libs", pkg]).output().unwrap();
        String::from_utf8(o.stdout).unwrap()
    });
    f.split_whitespace().collect()
}

/// The helper run directly, as `uid:gid` (or root, `None`), with `input` in a pipe
/// on stdin, under `runpty OPTS`.
fn direct(name: &str, pam: Pam, who: Option<&str>, opts: &[&str], helper: &str, args: &[&str], input: &[u8]) -> Case {
    let mut w = vec![tool("runpty", false).to_str().unwrap().to_string(), "-m".into(), "pipe:/tmp/in".into()];
    if let Some(u) = who {
        w.extend(["-U".into(), u.into()]);
    }
    w.extend(opts.iter().map(|s| s.to_string()));
    w.push("--".into());
    w.push(helper.into());
    env(name, pam, "").file("in", input, 0o644).wrapper(&w).args(args)
}

const HELPER: &str = "/usr/lib/polkit-1/polkit-agent-helper-1";
const ALICE: Option<&str> = Some("1000:1000");

fn s<'a>(auth: &'a str) -> Pam<'a> {
    Pam::Script { auth, acct: "" }
}

const ASK: &str = "off Password: \nexpect secret\n";

fn expect_agent(c: Case, lines: &[&str]) -> Outcome {
    let name = c.name.clone();
    let out = check(c);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    for l in lines {
        assert!(text.contains(l), "{name}: no {l:?} in the agent's output:\n{text}\nstderr: {}", out.stderr_str());
    }
    out
}

#[test]
fn agent_scripted() {
    for (name, action, pam, script, want) in [
        ("ok_admin", "admin", s(ASK), "respond secret\n", "result authorized=1"),
        ("ok_self", "self", s(ASK), "respond secret\n", "result authorized=1"),
        ("wrong", "admin", s(ASK), "respond nope\n", "result authorized=0"),
        ("empty_answer", "admin", s(ASK), "respond\n", "result authorized=0"),
        ("third_try", "admin", s(ASK), "attempts 3\nrespond a\nrespond b\nrespond secret\n", "result authorized=1"),
        ("all_tries_fail", "admin", s(ASK), "attempts 2\nrespond a\nrespond b\n", "result authorized=0"),
        ("cancel", "admin", s(ASK), "cancel\n", "result authorized=0"),
        (
            "info_error",
            "admin",
            s("info Hello\nerror Careful\noff Password: \nexpect secret\n"),
            "respond secret\n",
            "info 'Hello'",
        ),
        (
            "echo_on",
            "admin",
            s("on Login: \nexpect root\noff Password: \nexpect secret\n"),
            "respond root\nrespond secret\n",
            "request echo=1 'Login: '",
        ),
        (
            "multi",
            "admin",
            s("multi\ninfo one\non Name: \noff Password: \nerror two\nend\nexpect secret\n"),
            "respond alice\nrespond secret\n",
            "result authorized=1",
        ),
        (
            "newline_text",
            "admin",
            s("info ends with a newline\\n\noff Password:\\n\nexpect secret\n"),
            "respond secret\n",
            "result authorized=1",
        ),
        (
            "escapes",
            "admin",
            s("info tab\there \"quoted\" back\\slash é ü \u{1}\u{7f}\noff Pass\twørd: \nexpect secret\n"),
            "respond secret\n",
            "info 'tab",
        ),
        ("no_messages", "admin", s("count 0\nreturn 0\n"), "", "result authorized=1"),
        ("max_messages", "admin", s("count 32\nreturn 0\n"), "", "result authorized=1"),
        ("too_many_messages", "admin", s("count 33\nreturn 0\n"), "", "result authorized=1"),
        ("bad_style", "admin", s("style 7 what\nreturn 0\n"), "", "result authorized=1"),
        (
            "bad_style_after_prompt",
            "admin",
            s("multi\noff Password: \nstyle 0 zero\nend\nreturn 0\n"),
            "respond secret\n",
            "result authorized=1",
        ),
        ("no_prompt", "admin", s("return 0\n"), "", "result authorized=1"),
        ("auth_err", "admin", s("return 7\n"), "", "result authorized=0"),
        ("user_unknown", "admin", s("return 10\n"), "", "result authorized=0"),
        ("maxtries", "admin", s("return 11\n"), "", "result authorized=0"),
        ("authinfo_unavail", "admin", s("return 9\n"), "", "result authorized=0"),
        ("abort", "admin", s("return 26\n"), "", "result authorized=0"),
        ("changed_user", "admin", s("user bob\nreturn 0\n"), "", "result authorized=0"),
        ("same_user_set", "admin", s("user root\nreturn 0\n"), "", "result authorized=1"),
        (
            "long_answer",
            "admin",
            s("off P1: \noff P2: \nreturn 0\n"),
            &format!("respond {}\nrespond second\n", "a".repeat(600)),
            "result authorized=1",
        ),
        (
            "answer_511",
            "admin",
            s(&format!("off P: \nexpect {}\n", "b".repeat(511))),
            &format!("respond {}\n", "b".repeat(511)),
            "result authorized=1",
        ),
        (
            "answer_512",
            "admin",
            s(&format!("off P: \nexpect {}\n", "b".repeat(512))),
            &format!("respond {}\n", "b".repeat(512)),
            "result authorized=0",
        ),
    ] {
        expect_agent(agent(name, pam, action, script), &[want]);
    }
    for (name, acct, want) in [
        ("acct_expired", "return 13\n", "result authorized=0"),
        ("acct_new_authtok", "return 12\n", "result authorized=0"),
        ("acct_info", "info Welcome\nreturn 0\n", "info 'Welcome'"),
        ("acct_prompt", "off Again: \nexpect again\n", "result authorized=1"),
    ] {
        let pam = Pam::Script { auth: ASK, acct };
        expect_agent(agent(name, pam, "admin", "respond secret\nrespond again\n"), &[want]);
    }
}

#[test]
fn agent_crashes() {
    // A NULL message: C's g_assert() aborts the helper.
    expect_agent(agent("null_info", s("null 4\nreturn 0\n"), "admin", ""), &["result authorized=0"]);
    expect_agent(agent("null_prompt", s("null 1\nreturn 0\n"), "admin", ""), &["result authorized=0"]);
    // PAM_USER set to NULL: C's strcmp() crashes.
    expect_agent(agent("null_user", s("user -\nreturn 0\n"), "admin", ""), &["result authorized=0"]);
}

#[test]
fn agent_real_pam() {
    for (name, action, script, want) in [
        ("real_root", "admin", "respond rootpw\n", "result authorized=1"),
        ("real_root_wrong", "admin", "respond secret\n", "result authorized=0"),
        ("real_alice", "self", "respond secret\n", "result authorized=1"),
        ("real_alice_wrong", "self", "attempts 2\nrespond x\nrespond secret\n", "result authorized=1"),
        ("real_alice_blank", "self", "respond\n", "result authorized=0"),
    ] {
        expect_agent(agent(name, Pam::Real, action, script), &[want]);
    }
    // Accounts that can't: the admin rule names them.
    for (user, script) in [
        ("bob", "respond bobpw\n"),
        ("locked", "respond bobpw\n"),
        ("expired", "respond bobpw\n"),
        ("mustchange", "respond bobpw\n"),
        ("nopw", "respond\n"),
        ("nobody", "respond x\n"),
    ] {
        let rule = format!("polkit.addAdminRule(function(action, subject) {{ return [\"unix-user:{user}\"]; }});\n");
        let c = agent(&format!("real_{user}"), Pam::Real, "admin", &format!("identity unix-user:{user}\n{script}"))
            .file("etcrules/10-admin.rules", rule.as_bytes(), 0o644);
        check(c);
    }
}

#[test]
fn agent_socket_activated() {
    let act = tool("sockact", false);
    let extra =
        format!("mkdir -p /run/polkit\n{} /run/polkit/agent-helper.socket {HELPER} --socket-activated", act.display());
    for (name, pam, script, want) in [
        ("sock_ok", s(ASK), "respond secret\n", "result authorized=1"),
        ("sock_wrong", s(ASK), "respond nope\n", "result authorized=0"),
        ("sock_real", Pam::Real, "respond rootpw\n", "result authorized=1"),
        ("sock_info", s("info hi\nreturn 0\n"), "", "info 'hi'"),
    ] {
        expect_agent(agent_with(name, pam, "admin", script, &extra), &[want]);
    }
}

#[test]
fn direct_misuse() {
    let ok = s("return 0\n");
    for (name, who, opts, helper, args, input, st) in [
        ("not_setuid", ALICE, &[][..], "/tmp/plain", &["root"][..], &b"cookie\n"[..], "exit 1"),
        ("not_setuid_no_args", ALICE, &[], "/tmp/plain", &[], b"", "exit 1"),
        ("no_args", ALICE, &[], HELPER, &[], b"", "exit 1"),
        ("three_args", ALICE, &[], HELPER, &["root", "c", "x"], b"", "exit 1"),
        ("no_args_root", None, &[], HELPER, &[], b"", "exit 1"),
        ("tty", ALICE, &["-m", "slave"], HELPER, &["root", "cookie"], b"", "exit 1"),
        ("tty_master", ALICE, &["-m", "rw"], HELPER, &["root", "cookie"], b"", "exit 1"),
        ("socket_on_pipe", ALICE, &[], HELPER, &["--socket-activated"], b"root\ncookie\n", "exit 1"),
        ("socket_on_pipe_3", ALICE, &[], HELPER, &["--socket-activated", "root"], b"", "exit 1"),
        // Root may have a terminal on stdin.
        ("tty_root", None, &["-m", "slave"], HELPER, &["root", "cookie"], b"", "exit 1"),
    ] {
        let o = check(direct(name, ok, who, opts, helper, args, input));
        assert_eq!(o.status, st, "{name}: {}", o.stderr_str());
    }
}

#[test]
fn direct_cookie() {
    let ok = s("return 0\n");
    let long = |n: usize| [vec![b'c'; n], b"\n".to_vec()].concat();
    for (name, args, input) in [
        ("cookie_arg", &["root", "the-cookie"][..], &b""[..]),
        ("cookie_stdin", &["root"], b"the-cookie\n"),
        ("cookie_trailing_space", &["root"], b"the-cookie \t\x0b\x0c\r\n"),
        ("cookie_eof", &["root"], b""),
        ("cookie_no_newline", &["root"], b"the-cookie"),
        ("cookie_nul", &["root"], b"\0cookie\n"),
        ("cookie_nul_inside", &["root"], b"coo\0kie\n"),
        ("cookie_empty_line", &["root"], b"\n"),
        ("cookie_4096", &["root"], &long(4096)),
        ("cookie_4097", &["root"], &long(4097)),
        ("user_unknown", &["nobody"], b"the-cookie\n"),
        ("user_empty", &[""], b"the-cookie\n"),
    ] {
        check(direct(name, ok, ALICE, &[], HELPER, args, input));
    }
    check(direct("cookie_closed_stdin", ok, ALICE, &["-m", "none"], HELPER, &["root"], b""));
    check(direct("cookie_root", ok, None, &[], HELPER, &["root"], b"the-cookie\n"));
}

#[test]
fn direct_conversation() {
    for (name, auth, input, st) in [
        ("conv_answered", ASK, &b"cookie\nsecret\n"[..], "exit 1"),
        ("conv_wrong", ASK, b"cookie\nnope\n", "exit 2"),
        ("conv_eof", ASK, b"cookie\n", "exit 2"),
        ("conv_no_newline", ASK, b"cookie\nsecret", "exit 1"),
        ("conv_crlf", ASK, b"cookie\nsecret\r\n", "exit 2"),
        ("conv_nul", ASK, b"cookie\nsec\0ret\n", "exit 2"),
        ("conv_two_prompts_one_line", "off A: \noff B: \nexpect y\n", b"cookie\nx\ny\n", "exit 1"),
        ("conv_acct_fails", ASK, b"cookie\nsecret\n", "exit 1"),
    ] {
        let pam = if name == "conv_acct_fails" { Pam::Script { auth, acct: "return 13\n" } } else { s(auth) };
        let o = check(direct(name, pam, ALICE, &[], HELPER, &["root"], input));
        assert_eq!(o.status, st, "{name}: {}", o.stderr_str());
    }
}

#[test]
fn direct_environment() {
    // Only PATH and the three locale variables survive into PAM.
    for (name, env) in [
        ("env_none", &[][..]),
        ("env_locale", &[("LANG", "de_DE.UTF-8"), ("LANGUAGE", "de:en"), ("LC_MESSAGES", "fr_FR.UTF-8")][..]),
        ("env_lang_only", &[("LANG", "C.UTF-8")]),
        (
            "env_hostile",
            &[
                ("LD_LIBRARY_PATH", "/tmp"),
                ("GCONV_PATH", "/tmp"),
                ("PATH", "/tmp:/usr/bin:/bin:/usr/sbin:/sbin"),
                ("LANG", ""),
            ],
        ),
    ] {
        let mut c = direct(name, s("env\nreturn 0\n"), ALICE, &[], HELPER, &["root"], b"cookie\n");
        for (k, v) in env {
            c = c.env(k, v);
        }
        check(c);
    }
}

#[test]
fn direct_crashes() {
    for (name, auth) in [("crash_null_message", "null 4\nreturn 0\n"), ("crash_null_user", "user -\nreturn 0\n")] {
        let o = check(direct(name, s(auth), ALICE, &[], HELPER, &["root"], b"cookie\n"));
        assert_ne!(o.status, "exit 1", "{name}");
    }
}

#[test]
fn direct_no_bus() {
    // No polkitd: the helper authenticates, then can't tell anyone.
    let c = direct("no_polkitd", s("return 0\n"), ALICE, &[], HELPER, &["root"], b"cookie\n");
    let setup = c.setup.replace(" --no-debug >/tmp/polkitd.log 2>&1 &", " --version >/dev/null 2>&1");
    check(Case { setup, ..c });
    let c = direct("no_bus", s("return 0\n"), ALICE, &[], HELPER, &["root"], b"cookie\n");
    let setup = c.setup.replace("env -u LD_PRELOAD dbus-daemon", "true");
    check(Case { setup, ..c });
}
