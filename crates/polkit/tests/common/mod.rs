//! What the polkit differential tests share: users, the private system bus with
//! the reference polkitd on it, PAM services, and the output normalizer.

#![allow(dead_code)] // Each test file uses its own part.

use difftest::{Case, references, tool_with};

pub const ROOT_HASH: &str =
    "$6$rootsalt$Q8D143gwEgCHtPBdzk/Bne./j/UAnEvTsOp8QpLzJPBjQPLnN3QmnT/k4UupQwU9ZZJoe0DuxfpT2yXlsLeNH.";
pub const ALICE_HASH: &str =
    "$6$alicesalt$MZ0Qi4h0IzF2XDiaLRaObma36mftDpVab4hCPKo.jBBNlb0n.6OxPAhZSkBkEdse32VUN3XiFVUa8E4ua0nXE.";
pub const BOB_HASH: &str =
    "$6$bobsalt$IhA7fEXYETHpLFgwZi2nGUYVPco9XweVR.JSY8SgjFb/1XG7SkSkejTBgBF2e6niNAngJBa9SfespiJFW69sh0";

pub const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
    polkitd:x:102:102:polkitd:/var/lib/polkit-1:/sbin/nologin\n\
    alice:x:1000:1000:Alice:/home/alice:/bin/sh\n\
    bob:x:1001:1001:Bob:/home/bob:/bin/sh\n\
    locked:x:1002:1002::/:/bin/sh\n\
    expired:x:1003:1003::/:/bin/sh\n\
    mustchange:x:1004:1004::/:/bin/sh\n\
    nopw:x:1005:1005::/:/bin/sh\n";
pub const GROUP: &str = "root:x:0:\nwheel:x:10:alice\npolkitd:x:102:\nalice:x:1000:\nbob:x:1001:\n";

pub fn shadow() -> String {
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

pub const BUS_CONF: &str = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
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

pub const ACTIONS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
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
pub const PAM_POLKIT: &str = "#%PAM-1.0\n\nauth       include      system-auth\naccount    include      system-auth\n\
    password   include      system-auth\nsession    include      system-auth\n";

/// hydra's `/etc/pam.d/system-auth` (Gentoo's, with pam_faillock and passwdqc).
pub const PAM_SYSTEM_AUTH: &str = "auth\t\trequired\tpam_env.so\n\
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
pub const PAM_OTHER: &str = "auth\t\trequired\tpam_deny.so\naccount\t\trequired\tpam_deny.so\n\
    password\trequired\tpam_deny.so\nsession\t\trequired\tpam_deny.so\n";

/// The PAM service: Gentoo's, or the scripted module for auth and account.
#[derive(Clone, Copy)]
pub enum Pam<'a> {
    Real,
    Script { auth: &'a str, acct: &'a str },
}

/// Blanks what differs from run to run: GLib's message timestamps
/// (`HH:MM:SS.mmm`), processes (`unix-process:PID:START`), and pids in
/// syslog idents (`name[PID]:`) and GLib messages (`(name:PID)`): the setup
/// polls for polkitd, so the number of processes before the helper varies.
#[allow(clippy::ptr_arg)] // Case::normalize_output takes a Vec.
pub fn blank_times(d: &mut Vec<u8>) {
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
            if digit(d.get(i)) {
                out.extend_from_slice(b"PID");
            }
            while digit(d.get(i)) {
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

/// The environment around `c`: the files, the private bus and polkitd, with
/// `passwd` for `/etc/passwd`, `actions` for the test actions, `install` to put
/// the programs in place (`$PROG` is the one under test), and `extra` run before
/// the bus starts (more mounts, a socket activator). The setup fails if polkitd
/// doesn't take its bus name, unless `extra` creates [`NO_POLKITD`] first (for a
/// case without polkitd or a bus). With scripted PAM, the
/// `polkit-1` service plays `/tmp/auth.script`, `/tmp/acct.script` and (for
/// sessions) `/tmp/session.script`, empty unless the case writes it.
/// Created by a case's `extra` that leaves polkitd or the bus out on purpose.
pub const NO_POLKITD: &str = "/tmp/.no-polkitd";

pub fn base(mut c: Case, pam: Pam, passwd: &str, actions: &str, install: &str, extra: &str) -> Case {
    let polkitd = references().join("polkit/build/src/polkitbackend/polkitd");
    let rules = std::fs::read(references().join("polkit/build/src/polkitbackend/50-default.rules")).unwrap();
    c = c
        .prog_via_env()
        .syslog()
        .normalize_output(blank_times)
        .file("passwd", passwd.as_bytes(), 0o644)
        .file("group", GROUP.as_bytes(), 0o644)
        .file("shadow", shadow().as_bytes(), 0o600)
        .file("nsswitch.conf", b"passwd: files\ngroup: files\nshadow: files\n", 0o644)
        .file("bus.conf", BUS_CONF.as_bytes(), 0o644)
        .file("actions/org.authhelpers.test.policy", actions.as_bytes(), 0o644)
        .file("rules/50-default.rules", &rules, 0o644)
        .file("etcrules/.keep", b"", 0o644)
        .file("pamd/other", PAM_OTHER.as_bytes(), 0o644);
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
                    format!(
                        "auth required {m} /tmp/auth.script\naccount required {m} /tmp/acct.script\n\
                         session required {m} /tmp/session.script\n"
                    )
                    .as_bytes(),
                    0o644,
                )
                .file("auth.script", auth.as_bytes(), 0o644)
                .file("acct.script", acct.as_bytes(), 0o644)
                .file("session.script", b"", 0o644)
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
         {install}\n\
         {extra}\n\
         env -u LD_PRELOAD dbus-daemon --config-file=/tmp/bus.conf --fork --nopidfile --nosyslog\n\
         env -u LD_PRELOAD {} >/tmp/polkitd.log 2>&1 &\n\
         i=0; until dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
           org.freedesktop.DBus.NameHasOwner string:org.freedesktop.PolicyKit1 2>/dev/null | grep -q 'boolean true'; \
           do [ -e {NO_POLKITD} ] && break; i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.05; done\n\
         [ -e {NO_POLKITD} ] || [ $i -le 200 ] || {{ echo 'difftest: polkitd never took its bus name' >&2; exit 1; }}",
        polkitd.display()
    ))
}

/// `s` with `from` replaced by `to`, where `from` must be there: a case that edits
/// its setup this way fails if the setup changes under it, rather than going on
/// unedited.
pub fn replaced(s: &str, from: &str, to: &str) -> String {
    assert!(s.contains(from), "{from:?} isn't in:\n{s}");
    s.replace(from, to)
}

pub fn pkg_config(pkg: &str) -> Vec<&'static str> {
    static FLAGS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let f = FLAGS.get_or_init(|| {
        let o = std::process::Command::new("pkg-config").args(["--cflags", "--libs", pkg]).output().unwrap();
        String::from_utf8(o.stdout).unwrap()
    });
    f.split_whitespace().collect()
}
