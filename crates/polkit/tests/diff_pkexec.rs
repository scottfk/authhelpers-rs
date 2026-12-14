//! Differential tests for `pkexec`: C's and the port, each installed setuid root
//! over `/usr/bin/pkexec` in the namespace, with a private system bus and the
//! reference `polkitd` on it, Gentoo's `org.freedesktop.policykit.exec` action
//! plus test actions for programs in `/tmp`, a rule that logs every check's
//! details (so the details pkexec sends are compared), and C's
//! `polkit-agent-helper-1` setuid in place for pkexec's own text agent.
//!
//! Each case runs pkexec as alice from a shell on a new controlling terminal
//! (`tests/tools/ttyrun.c`), which answers the agent's prompts from a script.
//! The program run (`/tmp/show`) prints what it got: its arguments, ids and
//! groups, directory, environment, open descriptors and signal dispositions.
//! Compared: everything the terminal showed, pkexec's exit status, syslog
//! (pkexec's, PAM modules' and polkitd's), and the scripted PAM module's traces.

mod common;

use common::*;
use difftest::{Case, Outcome, check, references, tool, tool_with};
use std::path::PathBuf;

fn progs() -> (PathBuf, PathBuf) {
    (references().join("polkit/build/src/programs/pkexec"), PathBuf::from(env!("CARGO_BIN_EXE_pkexec")))
}

/// Users for pkexec: homes that exist in the namespace, a user whose shell is
/// the test program, users with no GECOS, a missing home, and a relative shell.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
    polkitd:x:102:102:polkitd:/var/lib/polkit-1:/sbin/nologin\n\
    alice:x:1000:1000:Alice:/home/alice:/bin/sh\n\
    bob:x:1001:1001:Bob Builder,,,:/home/bob:/bin/sh\n\
    shelly:x:1006:1006:Shelly:/home/shelly:/tmp/show\n\
    nogecos:x:1007:1007::/home/nogecos:/bin/sh\n\
    homeless:x:1008:1008:Homeless:/nonexistent:/bin/sh\n\
    relshell:x:1009:1009::/home/relshell:show\n\
    noshell:x:1010:1010::/home/noshell:\n";

/// PASSWD and a user whose entry doesn't fit pkexec's 8192-byte buffer (glibc
/// then fails every lookup that reaches it with `ERANGE`).
fn passwd_big() -> String {
    format!("{PASSWD}big:x:1011:1011:{}:/home/big:/bin/sh\n", "g".repeat(9000))
}

const SHELLS: &str = "# /etc/shells\n/bin/sh\n/bin/bash\n/tmp/show\n";

/// The test actions: programs in /tmp, by path (and first argument).
const ACTIONS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="org.authhelpers.test.free">
    <description>Run the free program</description>
    <message>Free for all</message>
    <defaults><allow_any>yes</allow_any><allow_inactive>yes</allow_inactive><allow_active>yes</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/tmp/free</annotate>
  </action>
  <action id="org.authhelpers.test.never">
    <description>Never</description>
    <message>Never</message>
    <defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>no</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/tmp/never</annotate>
  </action>
  <action id="org.authhelpers.test.magic">
    <description>Run show with --magic</description>
    <message>Magic</message>
    <defaults><allow_any>yes</allow_any><allow_inactive>yes</allow_inactive><allow_active>yes</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/tmp/show</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">--magic</annotate>
  </action>
  <action id="org.authhelpers.test.gui">
    <description>Run the GUI program</description>
    <message>GUI</message>
    <defaults><allow_any>yes</allow_any><allow_inactive>yes</allow_inactive><allow_active>yes</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/tmp/gui</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
  <action id="org.authhelpers.test.nogui">
    <description>Run with an empty allow_gui</description>
    <message>No GUI</message>
    <defaults><allow_any>yes</allow_any><allow_inactive>yes</allow_inactive><allow_active>yes</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/tmp/nogui</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui"></annotate>
  </action>
  <action id="org.authhelpers.test.alias">
    <description>Annotated by a symlink's path</description>
    <message>Alias</message>
    <defaults><allow_any>yes</allow_any><allow_inactive>yes</allow_inactive><allow_active>yes</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/tmp/alias</annotate>
  </action>
</policyconfig>
"#;

/// Logs each check's action, subject and details; then decides by the
/// `/tmp/verdict` file's first line, if there is one (yes, no, auth_admin...,
/// or slow: yes after two seconds),
/// for `org.freedesktop.policykit.exec`.
const RULES: &str = r#"polkit.addRule(function(action, subject) {
    var keys = ["user", "user.gecos", "user.display", "program", "command_line",
                "cmdline_short", "polkit.message", "polkit.gettext_domain"];
    var s = "check " + action.id + " by " + subject.user;
    for (var i = 0; i < keys.length; i++)
        s += " [" + keys[i] + "=" + action.lookup(keys[i]) + "]";
    polkit.log(s);
    if (action.id == "org.freedesktop.policykit.exec") {
        try {
            var v = polkit.spawn(["/bin/sh", "-c", "head -n1 /tmp/verdict 2>/dev/null || true"]).trim();
            if (v == "yes") return polkit.Result.YES;
            if (v == "no") return polkit.Result.NO;
            if (v == "auth_self") return polkit.Result.AUTH_SELF;
            if (v == "auth_admin") return polkit.Result.AUTH_ADMIN;
            if (v == "slow") {
                polkit.spawn(["/bin/sleep", "2"]);
                return polkit.Result.YES;
            }
        } catch (e) {
            polkit.log("spawn failed: " + e);
        }
    }
    return polkit.Result.NOT_HANDLED;
});
"#;

/// The program pkexec runs: what it was given and what it runs as.
const SHOW: &str = r#"#!/bin/sh
# Builtins only: no fork while the status is read (bash blocks every signal
# while it forks).
while read -r k v; do
    case $k in SigBlk:|SigIgn:|CapEff:|NoNewPrivs:) echo "$k $v" ;; esac
done < /proc/$$/status
echo "argv0=$0"
for a in "$@"; do echo "arg=[$a]"; done
echo "id=$(id)"
echo "cwd=$(pwd)"
env | grep -v '^PWD=\|^SHLVL=\|^_=' | LC_ALL=C sort | sed 's/^/env /'
for f in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    t=$(readlink /proc/$$/fd/$f) && echo "fd $f -> $t"
done | sed 's/:\[[0-9]*\]$/:[N]/'
echo "umask=$(umask)"
"#;

/// Where the cases' extras go before the bus starts.
fn env(name: &str, pam: Pam, extra: &str) -> Case {
    let helper = references().join("polkit/build/src/polkitagent/polkit-agent-helper-1");
    let default_actions =
        std::fs::read(references().join("polkit/build/actions/org.freedesktop.policykit.policy")).unwrap();
    base(
        Case::new(name, progs()),
        pam,
        PASSWD,
        ACTIONS,
        &format!(
            "cp \"$PROG\" /tmp/pkexec && chmod 4755 /tmp/pkexec\n\
             cp \"$PROG\" /tmp/plain && chmod 755 /tmp/plain\n\
             mount --bind /tmp/pkexec /usr/bin/pkexec\n\
             cp {} /tmp/helper && chmod 4755 /tmp/helper\n\
             mount --bind /tmp/helper /usr/lib/polkit-1/polkit-agent-helper-1\n\
             mount --bind /tmp/shells /etc/shells\n\
             mount -t tmpfs -o mode=755 tmpfs /home\n\
             for u in alice bob shelly nogecos relshell noshell; do mkdir /home/$u; chown $u /home/$u; done\n\
             mkdir /tmp/roothome && mount --bind /tmp/roothome /root\n\
             for p in free never gui nogui target; do cp /tmp/show /tmp/$p; done\n\
             ln -s /tmp/target /tmp/alias\n\
             ln -s /tmp/free /tmp/freelink",
            helper.display()
        ),
        extra,
    )
    .file("show", SHOW.as_bytes(), 0o755)
    .file("shells", SHELLS.as_bytes(), 0o644)
    .file("actions/org.freedesktop.policykit.policy", &default_actions, 0o644)
    .file("etcrules/10-log.rules", RULES.as_bytes(), 0o644)
    .file("tty.script", b"", 0o644)
    .compare(&["polkitd.log"])
    .normalize(blank_times)
}

/// pkexec ARGS run as alice by a shell on a terminal, which plays `tty` at it.
fn pk(name: &str, pam: Pam, tty: &str, args: &[&str]) -> Case {
    pk_with(name, pam, tty, "", "pkexec", args)
}

/// The same, with `extra` before the bus and `pkexec` naming the binary (e.g.
/// `/tmp/plain`, not setuid), with the shell's `pre` commands first.
fn pk_with(name: &str, pam: Pam, tty: &str, extra: &str, pkexec: &str, args: &[&str]) -> Case {
    env(name, pam, extra)
        .file("tty.script", tty.as_bytes(), 0o644)
        .wrapper(&[tool("ttyrun", false).to_str().unwrap(), "-U", "1000:1000", "-s", "/tmp/tty.script", "--"])
        .wrapper(&["/bin/sh", "-c", &format!("cd /tmp; {pkexec} \"$@\"; echo \"[pkexec $?]\""), "sh"])
        .args(args)
}

/// pkexec ARGS run as alice by a shell that first runs `pre` (a redirection,
/// `umask`...), on a terminal.
fn pk_pre(name: &str, pam: Pam, tty: &str, pre: &str, args: &[&str]) -> Case {
    pk_with(name, pam, tty, "", &format!("{pre}; pkexec"), args)
}

/// The verdict the rule gives for `org.freedesktop.policykit.exec`.
fn verdict(c: Case, v: &str) -> Case {
    c.file("verdict", format!("{v}\n").as_bytes(), 0o644)
}

fn s<'a>(auth: &'a str) -> Pam<'a> {
    Pam::Script { auth, acct: "" }
}

const NONE: Pam = Pam::Script { auth: "", acct: "" };
const ASK: &str = "off Password: \nexpect secret\n";

fn expect(c: Case, wants: &[&str]) -> Outcome {
    let name = c.name.clone();
    let out = check(c);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    for w in wants {
        assert!(text.contains(w), "{name}: no {w:?} in the terminal's output:\n{text}");
    }
    out
}

const WRONG3: &str = "expect Password: \nnoecho\nsend nope\nexpect Password: \nnoecho\nsend nope2\n\
    expect Password: \nnoecho\nsend nope3\n";
const ROOTPW: &str = "expect Password: \nnoecho\nsend rootpw\n";

#[test]
fn misuse() {
    for (name, args, want) in [
        ("version", &["--version"][..], "pkexec version 128"),
        ("version_late", &["--keep-cwd", "--version", "/tmp/never"], "pkexec version 128"),
        ("help", &["--help"], "pkexec --version |"),
        ("help_and_version", &["--version", "--help"], "See the pkexec manual page"),
        ("user_missing", &["--user"], "Report bugs to:"),
        ("u_missing", &["--keep-cwd", "-u"], "Report bugs to:"),
        ("user_twice", &["--user", "root", "-u", "bob", "/tmp/free"], "--user specified twice"),
        ("user_unknown", &["--user", "nosuch", "/tmp/free"], "User `nosuch' does not exist."),
        ("user_empty", &["--user", "", "/tmp/free"], "does not exist"),
        ("missing_abs", &["/tmp/nosuch"], "Error accessing /tmp/nosuch: No such file or directory"),
        ("missing_rel", &["nosuch"], "Cannot run program nosuch: No such file or directory"),
        ("not_dir", &["/tmp/show/x"], "Not a directory"),
        ("loop", &["/tmp/loop"], "Too many levels of symbolic links"),
        ("too_long", &[&format!("/tmp/{}", "x".repeat(5000))], "File name too long"),
        ("dash_arg", &["--", "/tmp/free"], "Cannot run program --"),
        ("unknown_option", &["--frobnicate"], "Cannot run program --frobnicate"),
        ("no_shell", &["--user", "noshell"], "Cannot run program : No such file or directory"),
    ] {
        let c = pk_with(name, NONE, "", "ln -s /tmp/loop /tmp/loop", "pkexec", args);
        expect(c, &[want, "[pkexec "]);
    }
    for (name, user) in [("user_too_big", "big"), ("user_after_big", "nosuch")] {
        let c = pk(name, NONE, "", &["--user", user, "/tmp/free"]).file("passwd", passwd_big().as_bytes(), 0o644);
        expect(c, &["Numerical result out of range"]);
    }
    expect(pk_with("not_setuid", NONE, "", "", "/tmp/plain", &["/tmp/free"]), &["pkexec must be setuid root"]);
    expect(pk_with("not_setuid_help", NONE, "", "", "/tmp/plain", &["--help"]), &["[pkexec 0]"]);
    // The caller's parent died first: pkexec's parent is init.
    let c = env("dead_parent", NONE, "").wrapper(&[
        tool("ttyrun", false).to_str().unwrap(),
        "-d",
        "-U",
        "1000:1000",
        "--",
        "pkexec",
        "/tmp/free",
    ]);
    expect(c, &["Refusing to render service to dead parents.", "[detached]"]);
}

#[test]
fn programs() {
    for (name, args) in [
        ("free", &["/tmp/free", "a b", "", "--", "-x", "$HOME", "*"][..]),
        ("free_relative", &["free", "rel"]),
        ("free_symlink", &["/tmp/freelink", "x"]),
        ("alias_fallback", &["/tmp/alias"]),
        ("magic", &["/tmp/show", "--magic", "more"]),
        ("magic_not_argv1", &["/tmp/show", "--other", "--magic"]),
        ("keep_cwd", &["--keep-cwd", "/tmp/free"]),
        ("options_mixed", &["--disable-internal-agent", "--keep-cwd", "-u", "root", "/tmp/free"]),
        ("never", &["/tmp/never"]),
        ("utf8_args", &["/tmp/free", "h\u{e9}llo", "\u{1f600}"]),
    ] {
        let c = pk_with(name, NONE, "", "", "PATH=/tmp:/usr/bin:/bin pkexec", args);
        expect(c, &["[pkexec "]);
    }
    for (name, args) in [
        ("root_explicit", &["--user", "root", "/tmp/show", "x"][..]),
        ("bob", &["--user", "bob", "/tmp/show"]),
        ("alice_self", &["-u", "alice", "/tmp/show"]),
        ("nogecos", &["-u", "nogecos", "/tmp/show"]),
        ("homeless", &["-u", "homeless", "/tmp/show"]),
        ("homeless_keep_cwd", &["--keep-cwd", "-u", "homeless", "/tmp/show"]),
        ("shell_of_root", &[]),
        ("shell_shelly", &["-u", "shelly"]),
        ("shell_relative", &["-u", "relshell"]),
        ("system_program", &["/usr/bin/id", "-u"]),
        ("path_program", &["id", "-un"]),
        ("cmdline_80", &["/tmp/show", &"a".repeat(70)]),
        ("cmdline_81", &["/tmp/show", &"a".repeat(71)]),
        ("cmdline_long", &["/tmp/show", &"0123456789".repeat(12), "tail end"]),
        ("not_executable", &["/tmp/noexec"]),
        ("directory", &["/tmp/adir"]),
    ] {
        let tty = if name == "shell_of_root" { "expect # \nsend echo hi from $0; exit 3\n" } else { "" };
        let c = pk_with(
            name,
            NONE,
            tty,
            "mkdir /tmp/adir; cp /tmp/show /tmp/noexec; chmod 644 /tmp/noexec",
            "pkexec",
            args,
        );
        expect(verdict(c, "yes"), &["[pkexec "]);
    }
}

#[test]
fn environment() {
    const RAN: &str = "id=uid=0(root)";
    const SHELL_REFUSED: &str = "The value for the SHELL variable was not found in the /etc/shells file";
    let suspicious = |k: &str| format!("The value for environment variable {k} contains suspicious content");
    // Each case: the variables (for pkexec only: the shell that runs it exports
    // them), what's run, and what the terminal must show and mustn't.
    let no_display: &[&str] = &["env DISPLAY=", "env XAUTHORITY="];
    for (name, vars, args, wants, unwanted) in [
        (
            "env_kept",
            &[
                ("SHELL", "/bin/sh"),
                ("LANG", "en_US.UTF-8"),
                ("TERM", "xterm-256color"),
                ("COLORTERM", "truecolor"),
                ("LC_TIME", "C"),
                ("LINGUAS", "de fr"),
            ][..],
            &["/tmp/free"][..],
            vec![
                RAN.to_string(),
                "env SHELL=/bin/sh\n".into(),
                "env LANG=en_US.UTF-8\n".into(),
                "env TERM=xterm-256color\n".into(),
                "env COLORTERM=truecolor\n".into(),
                "env LC_TIME=C\n".into(),
                "env LINGUAS=de fr\n".into(),
            ],
            &[][..],
        ),
        (
            "env_dropped",
            &[
                ("FOO", "bar"),
                ("LD_LIBRARY_PATH", "/tmp"),
                ("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/evil"),
                ("GCONV_PATH", "/tmp"),
                ("IFS", "x"),
            ],
            &["/tmp/free"],
            vec![RAN.into()],
            &["env FOO=", "env LD_LIBRARY_PATH=", "env DBUS_SYSTEM_BUS_ADDRESS=", "env GCONV_PATH=", "env IFS="],
        ),
        ("shell_bad", &[("SHELL", "/bin/zsh")], &["/tmp/free"], vec![SHELL_REFUSED.into()], &[RAN]),
        (
            "shell_listed",
            &[("SHELL", "/tmp/show")],
            &["/tmp/free"],
            vec![RAN.into(), "env SHELL=/tmp/show\n".into()],
            &[],
        ),
        ("shell_relative_env", &[("SHELL", "sh")], &["/tmp/free"], vec![SHELL_REFUSED.into()], &[RAN]),
        ("shell_empty", &[("SHELL", "")], &["/tmp/free"], vec![SHELL_REFUSED.into()], &[RAN]),
        ("shell_comment", &[("SHELL", "# /etc/shells")], &["/tmp/free"], vec![SHELL_REFUSED.into()], &[RAN]),
        ("term_slash", &[("TERM", "../../tmp/x")], &["/tmp/free"], vec![suspicious("TERM")], &[RAN]),
        ("term_dotdot", &[("TERM", "x..y")], &["/tmp/free"], vec![suspicious("TERM")], &[RAN]),
        ("lang_percent", &[("LANG", "%n%n")], &["/tmp/free"], vec![suspicious("LANG")], &[RAN]),
        ("lc_all_slash", &[("LC_ALL", "/tmp/locale")], &["/tmp/free"], vec![suspicious("LC_ALL")], &[RAN]),
        ("empty_value", &[("TERM", "")], &["/tmp/free"], vec![RAN.into(), "env TERM=\n".into()], &[]),
        (
            "display_no_gui",
            &[("DISPLAY", ":0"), ("XAUTHORITY", "/home/alice/.Xauthority")],
            &["/tmp/free"],
            vec![RAN.into()],
            no_display,
        ),
        (
            "display_gui",
            &[("DISPLAY", ":0"), ("XAUTHORITY", "/home/alice/.Xauthority")],
            &["/tmp/gui"],
            vec![RAN.into(), "env DISPLAY=:0\n".into(), "env XAUTHORITY=/home/alice/.Xauthority\n".into()],
            &[],
        ),
        ("display_empty_gui", &[("DISPLAY", ":0")], &["/tmp/nogui"], vec![RAN.into()], no_display),
        (
            "xauth_from_home",
            &[("DISPLAY", ":1"), ("HOME", "/somewhere/else")],
            &["/tmp/gui"],
            vec![RAN.into(), "env XAUTHORITY=/somewhere/else/.Xauthority\n".into()],
            &[],
        ),
        (
            "xauth_from_passwd",
            &[("DISPLAY", ":1")],
            &["/tmp/gui"],
            vec![RAN.into(), "env XAUTHORITY=/home/alice/.Xauthority\n".into()],
            &[],
        ),
        ("xauth_suspicious", &[("XAUTHORITY", "/tmp/%s")], &["/tmp/gui"], vec![suspicious("XAUTHORITY")], &[RAN]),
        ("display_suspicious", &[("DISPLAY", "../x")], &["/tmp/gui"], vec![suspicious("DISPLAY")], &[RAN]),
        (
            "home_slash_only",
            &[("DISPLAY", ":1"), ("HOME", "/")],
            &["/tmp/gui"],
            vec![RAN.into(), "env XAUTHORITY=/.Xauthority\n".into()],
            &[],
        ),
    ] {
        let exports: Vec<String> = vars.iter().map(|(k, v)| format!("{k}='{v}'")).collect();
        let c = pk_pre(name, NONE, "", &format!("export {}", exports.join(" ")), args);
        // The terminal ends its lines with "\r\n".
        let text = String::from_utf8_lossy(&check(c).stdout).replace("\r\n", "\n");
        for w in wants.iter().map(String::as_str).chain(["[pkexec "]) {
            assert!(text.contains(w), "{name}: no {w:?} in the terminal's output:\n{text}");
        }
        for u in unwanted {
            assert!(!text.contains(u), "{name}: {u:?} in the terminal's output:\n{text}");
        }
    }
    // An /etc/shells pkexec can't read (the host's gshadow: not even ns-root may).
    let c = pk_with("shells_unreadable", NONE, "", "mount --bind /etc/gshadow /etc/shells", "pkexec", &["/tmp/free"]);
    expect(c.env("SHELL", "/bin/sh"), &["Error getting contents of /etc/shells"]);
    for (name, pre) in [
        ("fds_open", "exec 5</tmp/show 7>/dev/null 9<>/dev/null"),
        ("fd_high", "exec 63</tmp/show"),
        ("stdin_closed", "exec 0<&-"),
        ("stdout_null", "exec 1>/dev/null"),
        ("umask_077", "umask 077"),
        ("signals_ignored", "trap '' INT HUP TERM USR1"),
    ] {
        // (With stdout on /dev/null, only how the shell ended shows.)
        expect(verdict(pk_pre(name, NONE, "", pre, &["/tmp/show"]), "yes"), &["[exit 0]"]);
    }
}

#[test]
fn sessions() {
    for (name, session, extra) in [
        ("session_env", "putenv FOO=bar\nputenv PATH=/evil:/usr/bin:/bin\nputenv HOME=/elsewhere\nenv\n", ""),
        ("session_unset", "putenv PKEXEC_UID\nputenv LANG\n", ""),
        ("xdg_owned", "putenv XDG_RUNTIME_DIR=/run/user/0\n", "mkdir -p /run/user/0"),
        ("xdg_not_owned", "putenv XDG_RUNTIME_DIR=/home/alice\n", ""),
        ("xdg_missing", "putenv XDG_RUNTIME_DIR=/run/user/nosuch\n", ""),
        ("xdg_empty", "putenv XDG_RUNTIME_DIR=\n", ""),
        ("session_fails", "return 14\n", ""),
        ("session_ignored", "return 25\n", ""),
        ("session_talks", "info hello\n", ""),
    ] {
        let c = pk_with(name, NONE, "", extra, "pkexec", &["/tmp/show"])
            .file("session.script", session.as_bytes(), 0o644)
            .compare(&["session.script.trace"]);
        expect(verdict(c, "yes"), &["[pkexec "]);
    }
    // Gentoo's real session stack (pam_limits, pam_env, pam_unix), to another user.
    expect(verdict(pk("real_session_bob", Pam::Real, "", &["-u", "bob", "/tmp/show"]), "yes"), &["uid=1001(bob)"]);
    // No polkit-1 service: "other" denies.
    let c = pk_with("no_service", NONE, "", "rm /tmp/pamd/polkit-1", "pkexec", &["/tmp/show"]);
    expect(verdict(c, "yes"), &["pam_open_session() failed"]);
}

#[test]
fn authentication() {
    for (name, pam, v, tty, args) in [
        ("auth_ok", Pam::Real, "", ROOTPW, &["/tmp/show"][..]),
        ("auth_ok_bob", Pam::Real, "", ROOTPW, &["-u", "bob", "/tmp/show"]),
        ("auth_wrong", Pam::Real, "", WRONG3, &["/tmp/show"]),
        ("auth_dismiss", Pam::Real, "", "expect Password: \nnoecho\neof\n", &["/tmp/show"]),
        ("auth_self", Pam::Real, "auth_self", "expect Password: \nnoecho\nsend secret\n", &["/tmp/show"]),
        ("auth_admin_rule", Pam::Real, "auth_admin", ROOTPW, &["/tmp/show"]),
        (
            "auth_scripted",
            s("info Look here\noff Token: \nexpect 42\n"),
            "",
            "expect Token: \nnoecho\nsend 42\n",
            &["/tmp/show"],
        ),
        ("auth_scripted_fail", s("return 7\n"), "", "", &["/tmp/show"]),
        ("auth_long_cmdline", Pam::Real, "", ROOTPW, &["/tmp/show", &"x".repeat(100)]),
        ("auth_other_user_msg", Pam::Real, "", ROOTPW, &["-u", "bob", "/tmp/show", "arg"]),
        ("auth_disabled", Pam::Real, "", "", &["--disable-internal-agent", "/tmp/show"]),
    ] {
        let mut c = pk(name, pam, tty, args);
        if !v.is_empty() {
            c = verdict(c, v);
        }
        expect(c, &["[pkexec "]);
    }
    // An agent of the caller's own (testagent --serve, for the shell's process),
    // not pkexec's: it dismisses the request, answers, or cancels.
    let agent = tool_with("testagent", false, &pkg_config("polkit-agent-1"));
    let pre = format!(
        "{} --serve $$ /tmp/agent.script & while [ ! -e /tmp/agent.ready ]; do sleep 0.05; done",
        agent.display()
    );
    for (name, script, want) in [
        ("agent_dismiss", "dismiss\n", "[pkexec 126]"),
        ("agent_answers", "respond secret\n", "[pkexec 0]"),
        ("agent_cancels", "cancel\n", "[pkexec 127]"),
    ] {
        let c = pk_pre(name, s(ASK), "", &pre, &["--disable-internal-agent", "/tmp/show"]).file(
            "agent.script",
            script.as_bytes(),
            0o644,
        );
        expect(c, &[want]);
    }
    // The caller dies while polkitd decides: pkexec dies with it (SIGTERM, from
    // PR_SET_PDEATHSIG), so nothing runs. It ignores the terminal's hangup, as
    // the shell does.
    let c = pk_pre("parent_dies", NONE, "", "trap '' HUP; pkexec /tmp/show & sleep 0.5; kill -9 $$", &[]);
    let o = expect(verdict(c, "slow"), &["[signal 9]"]);
    assert!(!o.syslog_str().contains("Executing"), "parent_dies: the program ran:\n{}", o.syslog_str());
    // No terminal for the text agent.
    let c = env("auth_no_tty", Pam::Real, "").wrapper(&[
        tool("runpty", false).to_str().unwrap(),
        "-m",
        "null",
        "-U",
        "1000:1000",
        "--",
        "/bin/sh",
        "-c",
        "pkexec /tmp/show; echo \"[pkexec $?]\"",
    ]);
    expect(c, &["[pkexec 127]"]);
    // No polkitd, or no bus at all.
    let polkitd = references().join("polkit/build/src/polkitbackend/polkitd");
    let c = pk_with(
        "no_polkitd",
        NONE,
        "",
        &format!("touch {NO_POLKITD}; mount --bind /bin/true {}", polkitd.display()),
        "pkexec",
        &["/tmp/free"],
    );
    expect(c, &["[pkexec 127]"]);
    let no_bus = format!("touch {NO_POLKITD}; mount --bind /bin/true /usr/bin/dbus-daemon");
    let c = pk_with("no_bus", NONE, "", &no_bus, "pkexec", &["/tmp/free"]);
    expect(c, &["[pkexec 127]"]);
}

/// Started badly (see `difftest::hostile`): pkexec run by alice's shell on its
/// terminal, for a program polkit allows.
#[test]
fn hostile() {
    for h in difftest::hostile("pkexec", &["/tmp/free", "arg"], &["PATH=/usr/bin:/bin", "LC_ALL=C", "TERM=xterm"]) {
        let c = env(&format!("hostile_{}", h.name), NONE, "");
        let (c, w) = h.apply(c, "/usr/bin/pkexec");
        let cmd = w.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(" ");
        // If a shell starts (no program), it's told to say who it is and leave.
        let c = c.file("tty.script", b"expect # \nsend id; exit\n", 0o644);
        let c = c
            .wrapper(&[tool("ttyrun", false).to_str().unwrap(), "-U", "1000:1000", "-s", "/tmp/tty.script", "--"])
            .wrapper(&["/bin/sh", "-c", &format!("cd /tmp; {cmd}; echo \"[pkexec $?]\"")]);
        expect(c, &["[pkexec "]);
    }
}

/// The fake polkitd (`tests/tools/fakepolkit.c`) in polkitd's place, answering
/// as `mode` says; what pkexec asked it is compared (its log is polkitd.log).
fn odd(name: &str, mode: &str, tty: &str, args: &[&str]) -> Case {
    let fake = tool_with("fakepolkit", false, &pkg_config("gio-2.0"));
    let polkitd = references().join("polkit/build/src/polkitbackend/polkitd");
    // A reply of the wrong type can leave libpolkit waiting for ever (in C and
    // the port alike): those runs are killed after a while.
    let pkexec = if mode.contains("wrongtype") { "timeout -s KILL 5 pkexec" } else { "pkexec" };
    pk_with(name, NONE, tty, &format!("mount --bind {} {}", fake.display(), polkitd.display()), pkexec, args).file(
        "fake.mode",
        mode.as_bytes(),
        0o644,
    )
}

#[test]
fn odd_polkitd() {
    for (name, mode, args) in [
        ("odd_usual", "", &["/tmp/free", "x"][..]),
        ("odd_enum_error", "enum error\n", &["/tmp/free"]),
        ("odd_enum_empty", "enum empty\n", &["/tmp/free"]),
        ("odd_enum_wrongtype", "enum wrongtype\n", &["/tmp/free"]),
        ("odd_enum_odd_free", "enum odd\n", &["/tmp/free", ""]),
        ("odd_enum_odd_free_noarg", "enum odd\n", &["/tmp/free"]),
        ("odd_enum_odd_show", "enum odd\n", &["/tmp/show"]),
        ("odd_enum_odd_gui", "enum odd\n", &["/tmp/gui"]),
        ("odd_check_no", "check no\n", &["/tmp/free"]),
        ("odd_check_dismissed", "check dismissed\n", &["/tmp/free"]),
        ("odd_check_dismissed_yes", "check dismissed_yes\n", &["/tmp/free"]),
        ("odd_check_both", "check both\n", &["/tmp/free"]),
        ("odd_check_details", "check odd_details\n", &["/tmp/free"]),
        ("odd_check_error", "check error\n", &["/tmp/free"]),
        ("odd_check_wrongtype", "check wrongtype\n", &["/tmp/free"]),
        ("odd_challenge", "check challenge\n", &["/tmp/free"]),
        ("odd_challenge_no_agent", "check challenge\n", &["--disable-internal-agent", "/tmp/free"]),
        ("odd_challenge_then_yes", "check twice_challenge_then_yes\n", &["/tmp/free"]),
        ("odd_register_error", "check challenge\nregister error\n", &["/tmp/free"]),
    ] {
        expect(odd(name, mode, "", args), &["[pkexec "]);
    }
}
