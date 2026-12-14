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

mod common;

use common::*;
use difftest::{Case, Outcome, check, references, tool, tool_with};
use std::path::PathBuf;

fn progs() -> (PathBuf, PathBuf) {
    (
        references().join("polkit/build/src/polkitagent/polkit-agent-helper-1"),
        PathBuf::from(env!("CARGO_BIN_EXE_polkit-agent-helper-1")),
    )
}

/// The environment: the helper (`$PROG`) installed setuid over its path.
fn env(name: &str, pam: Pam, extra: &str) -> Case {
    base(
        Case::new(name, progs()),
        pam,
        PASSWD,
        ACTIONS,
        "cp \"$PROG\" /tmp/helper && chmod 4755 /tmp/helper\n\
         cp \"$PROG\" /tmp/plain && chmod 755 /tmp/plain\n\
         mount --bind /tmp/helper /usr/lib/polkit-1/polkit-agent-helper-1",
        extra,
    )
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
    let polkitd = references().join("polkit/build/src/polkitbackend/polkitd");
    let start = format!("env -u LD_PRELOAD {} >/tmp/polkitd.log 2>&1 &", polkitd.display());
    let setup = replaced(&c.setup, &start, &format!("touch {NO_POLKITD}"));
    let o = check(Case { setup, ..c });
    assert!(!o.syslog_str().contains("Started polkitd"), "no_polkitd: polkitd ran:\n{}", o.syslog_str());
    let c = direct("no_bus", s("return 0\n"), ALICE, &[], HELPER, &["root"], b"cookie\n");
    let setup = replaced(&c.setup, "env -u LD_PRELOAD dbus-daemon", &format!("touch {NO_POLKITD}; true"));
    check(Case { setup, ..c });
}

/// Started badly (see `difftest::hostile`): the setuid helper run by alice with
/// a cookie on stdin, against the scripted module.
#[test]
fn hostile() {
    let huge = vec![b'r'; 131071];
    let vars = &["PATH=/usr/bin:/bin", "LANG=C"];
    let parsed = [
        difftest::Hostile::with("user_huge", &[b"polkit-agent-helper-1", &huge], vars),
        difftest::Hostile::with("user_newline", &[b"polkit-agent-helper-1", b"ro\not"], vars),
        difftest::Hostile::with("user_not_utf8", &[b"polkit-agent-helper-1", b"\xffroot"], vars),
        difftest::Hostile::with("cookie_huge", &[b"polkit-agent-helper-1", b"root", &huge], vars),
    ];
    let all = difftest::hostile("polkit-agent-helper-1", &["root"], vars);
    for h in all.into_iter().chain(parsed) {
        let c = env(&format!("hostile_{}", h.name), s("off Password: \n"), "")
            .file("in", b"cookie\n", 0o644)
            .wrapper(&[tool("runpty", false).to_str().unwrap(), "-m", "pipe:/tmp/in", "-U", "1000:1000", "--"]);
        let (c, w) = h.apply(c, HELPER);
        check(c.wrapper(&w));
    }
}

/// The fake polkitd (`tests/tools/fakepolkit.c`) answering the helper's
/// response oddly; what the helper sent it is compared.
#[test]
fn odd_polkitd() {
    let fake = tool_with("fakepolkit", false, &pkg_config("gio-2.0"));
    let polkitd = references().join("polkit/build/src/polkitbackend/polkitd");
    for (name, mode) in [
        ("odd_response_ok", ""),
        ("odd_response_error", "response error\n"),
        ("odd_response_wrongtype", "response wrongtype\n"),
    ] {
        for (user, script) in [("root", "return 0\n"), ("alice", "return 0\n"), ("root", "return 7\n")] {
            let n = format!("{name}_{user}_{}", script.trim().replace(' ', ""));
            let c = direct(&n, s(script), ALICE, &[], HELPER, &[user], b"the-cookie\n")
                .file("fake.mode", mode.as_bytes(), 0o644)
                .compare(&["polkitd.log"])
                .normalize(blank_times);
            // The fake goes in before the bus starts: direct() set up the case
            // already, so put it in place over polkitd's path first of all.
            let c = Case { setup: format!("mount --bind {} {}\n{}", fake.display(), polkitd.display(), c.setup), ..c };
            check(c);
        }
    }
}
