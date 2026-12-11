# authhelpers-rs

Drop-in ports, in Rust, of four small privileged helpers that sit behind
authentication prompts and login records:

| Program | From | Installed as | What it does |
|---|---|---|---|
| `pkexec` | [polkit](https://github.com/polkit-org/polkit) 128 | setuid root | Runs a program as another user (root by default) once polkit allows it, asking for authentication if the rules say so. |
| `polkit-agent-helper-1` | polkit 128 | setuid root | Runs the PAM conversation for a polkit authentication agent (KDE's dialog, or `pkexec`'s own text agent) and tells polkitd whether it succeeded. |
| `unix_chkpwd` | [Linux-PAM](https://github.com/linux-pam/linux-pam) 1.7.4 | setgid `shadow` | Checks a password against `/etc/shadow` for `pam_unix` when the caller can't read `/etc/shadow` itself (a screen locker, for one). |
| `utempter` | [libutempter](https://github.com/altlinux/libutempter) 1.2.1 | setgid `utmp` | Adds and removes a terminal's entry in `utmp` and `wtmp` for terminal emulators. |

Currently just something fun for me to tinker with in Claude, and the follow-on to
[rng-tools-rs](https://github.com/scottfk/rng-tools-rs),
[chrony-rs](https://github.com/scottfk/chrony-rs) and the ports before them.

Any local user can run all four, and they cross a privilege boundary with input that
user controls: the command line, the environment, file descriptors, and what they
write to the helper's stdin. That, and their size (about 1,800 lines of C between
them), makes them a good fit for a strict-compatibility port.

## Goals

- **Drop-in compatible with Gentoo's builds** (`sys-auth/polkit-128-r1`,
  `sys-libs/pam-1.7.4`, `sys-libs/libutempter-1.2.1`) as built for hydra: the same
  command lines, environment handling, messages, exit statuses, syslog text, PAM
  calls, D-Bus requests to polkitd, and `utmp`/`wtmp` records. Upstream quirks are
  reproduced on purpose and listed in QUIRKS.md. Improvements come later, as
  deliberate changes.
- **Linux on x86-64 with glibc only**, which is what hydra is.
- **Small and boring:** `libc` as the only outside crate dependency, and `unsafe`
  confined to `sys` modules. The C libraries the programs already link stay, through
  FFI:
  - GLib and GObject, for `pkexec`'s and the helper's messages, strings and errors,
    so they come out byte for byte
  - libpolkit-gobject-1 and libpolkit-agent-1, for the D-Bus calls to polkitd and
    `pkexec`'s text agent
  - libpam, for the PAM conversations and sessions
  - libcrypt (libxcrypt), for `unix_chkpwd`'s password hashes
- **The same binaries' interfaces:** each Rust program needs the same libraries
  (`NEEDED`) as its C counterpart, plus `libgcc_s` (Rust's unwinder), so the
  packages can swap them in place.

## Status

All six phases are done (PRs #2 to #7, 2026-12-11): the harness; `utempter`, which matches C
byte for byte in every `utmp` and `wtmp` record it writes; `unix_chkpwd`, which
matches C's answer, output and syslog messages for every kind of hash, caller and
input tried; `polkit-agent-helper-1`, which matches C end to end, from the agent's
prompts to polkitd's verdict; and `pkexec`, which matches C in what it asks polkitd,
what it prints and logs, and what the program it runs gets. All four also match C
when started badly or answered oddly, and installed for real on a test VM. Three Gentoo
ebuilds (`contrib/gentoo`) build polkit, Linux-PAM and libutempter as Gentoo's ebuilds
do and install the four programs over C's; they are rehearsed on the test VM. Since
2026-12-11 hydra runs them (see [below](#how-hydra-uses-them)), and portwatch watches
all three Gentoo packages.

- **`utempter`:** 64 cases in 7 differential tests. They cover:
  - `add`, `add HOST` and `del`, as root and as a user with group `utmp`
  - ptys from `pts/0` to `pts/100` (the `ut_id` is the name's last four bytes)
  - `utmp` and `wtmp` files with sessions already in them, cut short, or garbage
  - every usage error, and host names that are empty, too long, or have spaces,
    control characters or bytes above 0x7f
  - stdin read-only, write-only, a pty's slave, a file, `/dev/null` or closed, and
    stdout or stderr closed
  - init as the parent, a caller with no `passwd` entry or a long name, a pty that
    belongs to someone else, and a caller outside group `utmp`
  - `utmp` and `wtmp` read-only, missing or a directory

  Mutation check: 15 of 17 changes caught. The other two can't change behavior:
  glibc's `ptsname()` always starts with `/dev/`, and a weaker `O_RDWR` test
  rejects the same pty modes.
- **`unix_chkpwd`:** 273 cases in 8 differential tests, run as pam_unix runs it
  (the password and a NUL through a pipe). They cover:
  - every hash libxcrypt makes (DES, BSDi, MD5, SHA-256, SHA-512, yescrypt,
    gost-yescrypt, bcrypt, scrypt, SHA-1, Sun MD5, NT), and pam_unix's own MD5-crypt
    and bigcrypt, with odd salts and passwords from 0 to 512 bytes
  - locked, empty, HP-UX aged and malformed hashes, hashes in `passwd` and in
    `shadow`, users that are missing or have odd names
  - input with no NUL, data after the NUL, nothing at all, and stdin a file,
    `/dev/null` or closed
  - callers as installed (setgid `shadow`): about themselves, about others, with
    no `passwd` entry, without the setgid bit, and set-uid root
  - every `chkexpiry` result from `shadow`'s aging fields, at their edges
  - misuse (a terminal on stdin, wrong arguments: the 10-second sleep is checked),
    bad options, and signals while it waits for the password

  Mutation check: 48 of 50 changes caught. The other two can't change behavior:
  bigcrypt never reads past 128 bytes, and glibc reads `shadow`'s numbers as 32-bit,
  so the overflow guard on `max + inact` can't fire.
- **`polkit-agent-helper-1`:** 90 cases in 10 differential tests. Each helper is
  installed setuid root over `/usr/lib/polkit-1/polkit-agent-helper-1` in the
  namespace, beside a private system bus with the reference `polkitd` on it. Most
  cases run a test agent (built on libpolkit-agent-1, as KDE's is) as a user: it
  asks polkitd for a test action, polkitd hands it a real cookie, and the agent
  runs the helper and answers its prompts. They cover:
  - right, wrong, empty and retried passwords, for admin and self actions, and
    cancelling
  - every conversation shape a PAM module can send, through a scripted module:
    info, error, echoed and hidden prompts, several in one call, 0 to 33
    messages, unknown styles, text with escapes and UTF-8, answers of 511, 512
    and 600 bytes
  - PAM failures in `auth` and `account`, a module that changes or clears the
    user, and a message with no text (both crash C, and the port the same way)
  - Gentoo's real `system-auth` stack against a test `shadow`: root, the user,
    locked, expired and must-change accounts, an empty password, unknown users
  - socket activation (`--socket-activated`, as systemd runs it), through a test
    activator on `/run/polkit/agent-helper.socket`
  - run directly: misuse (not setuid, wrong arguments, a terminal), the cookie on
    the command line or stdin at every length and shape, the environment it
    passes to PAM, and no polkitd or no bus at all

  Mutation check: 31 of 32 changes caught. The one missed is the 100 ms pause
  before exiting, which only gives the agent time to read.
- **`pkexec`:** 104 cases in 5 differential tests. Each pkexec is installed setuid
  root over `/usr/bin/pkexec` in the namespace, with the reference polkitd, Gentoo's
  `org.freedesktop.policykit.exec` action, test actions and a rule that logs every
  check's details (so what pkexec asks polkitd is compared too). It's run as a user
  by a shell on its own terminal (`tests/tools/ttyrun.c`), which types answers at
  prompts; the program it runs prints its arguments, ids, directory, environment,
  descriptors, signal state and umask. They cover:
  - misuse: every option and its errors, unknown and oversized users, missing,
    relative, looping and too-long program paths, not setuid, a dead caller
  - programs: actions found by path, by real path (symlinks) and by Gentoo's
    fallback, by first argument, the generic action and its messages (with long
    command lines shortened), other users and their groups, login shells, homes
    that don't exist, `--keep-cwd`, programs that can't be run
  - the environment: what's kept, checked (`SHELL` against `/etc/shells`,
    suspicious values) and dropped, `DISPLAY` and `XAUTHORITY` for GUI actions,
    open descriptors, closed stdin, umask and ignored signals
  - the PAM session: its environment (and `XDG_RUNTIME_DIR`'s owner check),
    failures, a module that talks (C aborts, and the port the same way), and
    Gentoo's real session stack
  - authentication: right, wrong and abandoned passwords at pkexec's own text
    agent with Gentoo's real PAM, `auth_self`, an agent of the caller's that
    answers, cancels or dismisses (exit 126), no agent, no terminal, a caller
    killed while polkitd decides, no polkitd, no bus

  Mutation check: 40 of 43 changes caught. The other three can't change behavior:
  GLib's home directory already honors `$HOME`, polkitd never passes an empty
  `allow_gui`, and `GIO_USE_VFS` only matters with gvfs installed.
- **Hostile input** (phase 5), in every program's suite:
  - each started badly through `tests/tools/rawexec.c`, installed with its real
    mode (setuid root, setgid `shadow` or `utmp`): no arguments at all (as
    pwnkit did; the kernel now passes an empty `argv[0]`), pwnkit's environment,
    an empty or 8 KiB `argv[0]`, no environment, entries without `=`, every
    variable twice with a hostile value first, 3000 variables, a 128 KiB value,
    a 128 KiB argument (also in the places each program parses), 20000
    arguments, newlines and invalid UTF-8, stdin, stdout or stderr closed
  - a fake polkitd (`tests/tools/fakepolkit.c`) that refuses, answers with no
    actions or odd ones (empty and huge annotations, two actions for one path),
    says authorized and challenge at once, dismissed but authorized, challenges
    until an agent is registered, refuses the agent, refuses the helper's
    response, or answers with the wrong types; what each program sent it is
    compared
- **The setuid tier** (`make vmcheck`, `tools/vmcheck.sh`): on the test VM, as
  real root, a test user runs each program as Gentoo installs it: utempter on a
  real pty against `/run/utmp`, unix_chkpwd as pam_unix does, a real agent
  through polkitd and the helper on the system bus with its real policy, and
  pkexec at a terminal (right and wrong passwords, another user, what the
  program gets: capabilities, signals, environment, descriptors). It runs with
  the VM's C programs, then the Rust ones over them, then C again: all three
  identical.
- **The harness** captures syslog (a socket bound over `/dev/log`) and fakes
  `time()` and `sleep()` (which returns at once and is logged); `runpty` can feed
  stdin through a pipe and send signals while the program waits on it. `ttyrun`
  runs a program on its own controlling terminal and types at its prompts
  (waiting for echo to go off before a password, as a person would); a failed
  comparison prints both outputs in full.
- **Quirks:** twenty-two, in QUIRKS.md, and one deliberate difference. For `utempter`: errors are silent in Gentoo's
  build, a `wtmp` that can't be written is ignored, and `del` records keep the
  user's name. For `unix_chkpwd`: BSDi hashes and MD5 salts over 8 bytes never
  match, bigcrypt ignores bytes past 128, valid bytes after a DES hash are kept,
  a password without a NUL counts as blank, 512-byte passwords match only pam_unix's
  own hashes, and a `warn` longer than `max` warns every day. For
  `polkit-agent-helper-1`: a PAM message with no text aborts it, a module that
  clears the user crashes it, answers over 510 bytes run into the next prompt,
  one error message has no newline, and `--socket-activated` on a non-socket
  fails silently. For `pkexec`: the PAM session is never closed, a session module
  that talks aborts it, the session's environment overrides pkexec's, `--` isn't
  an option, one oversized `passwd` entry breaks user lookups, `XAUTHORITY`
  defaults to the caller's `$HOME`, and a polkitd reply of the wrong type hangs it.
  The difference: when the target's login shell
  is found through `PATH`, C hands it freed memory as `argv[0]` (a use after
  free); the port hands it the shell's name.

The references are the release tarballs from Gentoo's distfiles, each imported into
its own git repository next to this one with the ebuild's patches and `src_prepare`
committed on top, and built as the ebuild builds it
([tools/build-reference.sh](tools/build-reference.sh), [tools/REFERENCES](tools/REFERENCES)):

- **polkit 128-r1:** Gentoo's `restore-realpath-fallback` patch (`pkexec` falls back
  to the path as given when its real path has no action), and the default rules
  naming `unix-user:0` as the administrator. meson with hydra's USE flags: PAM,
  elogind session tracking, introspection; no examples, NLS or tests.
- **pam 1.7.4:** no patches. meson with hydra's USE flags: elogind; no audit,
  Berkeley DB, debug, NIS or NLS.
- **libutempter 1.2.1:** the ebuild's Makefile edits.

All with hydra's CFLAGS (`-O3 -pipe -march=native`) and LDFLAGS. Each reference
program needs the same libraries and imports the same symbols as the installed one.

### How hydra uses them

Since 2026-12-11 hydra runs the three `_p9999` packages from localrepo, keyworded
`~<pkg>-<version>_p9999 **` (every revision) with Gentoo's builds masked
(`sys-auth/polkit::gentoo`, `sys-libs/pam::gentoo`, `sys-libs/libutempter::gentoo`).
portwatch watches each Gentoo package as its own port (`polkit`, `pam`, `libutempter`)
with its own baseline in `tools/GENTOO_EBUILD.<port>` and `tools/REFERENCE_TAG.<port>`.

- **`pkexec`:** Claude's sessions run their root steps through it, and scottfk
  approves each one in KDE's polkit dialog. polkit's rules are the defaults, so the
  administrator is root.
- **`polkit-agent-helper-1`:** KDE's polkit agent (`polkit-kde-authentication-agent-1`)
  starts it for every authentication, including the `pkexec` ones above. Its PAM
  service is `polkit-1` (`/usr/lib/pam.d/polkit-1`, which includes `system-auth`).
- **`unix_chkpwd`:** `pam_unix` (in `system-auth`) runs it whenever a process that
  isn't root checks a password, which is the screen locker unlocking the session.
- **`utempter`:** Konsole (through KDE's kpty, built with `/usr/sbin/utempter`) runs it
  for every terminal it opens and closes; those are the `pts/N (:1)` lines in `who`.

## Layout

The plan is one workspace, one crate per upstream package, each under its upstream's
license:

| Path | What |
|---|---|
| `crates/polkit/` | `pkexec` (`src/programs/pkexec.c`) and `polkit-agent-helper-1` (`src/polkitagent/polkitagenthelper-pam.c` and `polkitagenthelperprivate.c`) |
| `crates/pam/` | `unix_chkpwd` (`modules/pam_unix/unix_chkpwd.c` and the parts of `passverify.c` it uses) |
| `crates/utempter/` | `utempter` (`utempter.c`) |
| `crates/*/src/sys` | every call into C: GLib, libpolkit, libpam, libcrypt, syslog |
| `crates/*/tests/` | differential tests |
| `crates/difftest/` | the differential test harness |
| `tests/tools/` | the harness's C helpers: `runpty` (a pty master on stdin), `ttyrun` (a terminal that types at prompts), `fakeclock`, `testagent` (a polkit agent), `rawexec` (exact argv and environment), `fakepolkit` (an odd polkitd) |
| `contrib/gentoo/` | the ebuilds: `sys-auth/polkit-128_p9999`, `sys-libs/pam-1.7.4_p9999`, `sys-libs/libutempter-1.2.1_p9999` |
| `tools/` | the reference build, the VM checks, and portwatch's per-package state (`GENTOO_EBUILD.<port>`, `REFERENCE_TAG.<port>`) |

## Testing

Each test runs the C reference and the port side by side on the same input and
compares everything they do: exit status, stdout and stderr, syslog, the PAM calls
and their answers, the D-Bus requests to polkitd, and the files they leave.

- **Unprivileged, on the host,** in private user and mount namespaces, with the
  user's subordinate ids mapped, so a case can be root or any other user:
  - **`utempter`** writes `utmp` and `wtmp` files bound over the real ones, with a
    pty on the descriptor it expects.
  - **`unix_chkpwd`** checks passwords against a fake `/etc/shadow` (every hash
    method, locked, expired and empty passwords, malformed entries), called as root
    and as other users.
  - **PAM:** the namespace's own `/etc/pam.d`, with either a scripted test module
    (`tests/tools/pam_script.c`) or Gentoo's real stack against a test `shadow`,
    so no real password is involved.
  - **polkit:** a private system bus (`dbus-daemon`) with the reference `polkitd` on
    it and test rules and actions. The helper, installed setuid in the namespace,
    is driven by a real agent (`tests/tools/testagent.c`, on libpolkit-agent-1).
    `pkexec` runs from a shell on its own terminal (`tests/tools/ttyrun.c`), with
    its own text agent or the test agent serving the shell.
- **Hostile input:** oversized and malformed arguments, environment variables
  (`PATH`, `SHELL`, `XAUTHORITY`, `GCONV_PATH` and friends), closed or odd
  standard descriptors, conversation lines that are too long or never end, and a
  polkitd that answers oddly.
- **Root on a test VM:** the programs installed setuid and setgid, run as an
  unprivileged user: what they keep and drop, the real `polkitd`, PAM stack and
  `utmp` (`make vmcheck`), and the packaging rehearsal (`tools/vmcheck.sh rehearse`).

## Roadmap

1. **Groundwork and `utempter` (done, 2026-12-11):** the workspace, the harness
   (namespaces, a pty runner, a fake clock), FFI basics, then `utempter` complete.
2. **`unix_chkpwd` (done, 2026-12-11):** `/etc/shadow` lookup, the hash check through libcrypt, the
   caller checks, expiry, and its syslog messages.
3. **`polkit-agent-helper-1` (done, 2026-12-11):** the private bus with the reference `polkitd`, the
   PAM conversation over stdin and stdout, and the response to polkitd.
4. **`pkexec` (done, 2026-12-11):** argument and environment handling, the action lookup (with Gentoo's
   fallback), the authorization check, the text agent, the PAM session and the exec.
5. **Hostile input (done, 2026-12-11)** across all four, and the setuid tier on the test VM.
6. **Packaging (done, 2026-12-11):** `sys-auth/polkit-128_p9999`,
   `sys-libs/pam-1.7.4_p9999` and `sys-libs/libutempter-1.2.1_p9999` (`contrib/gentoo`,
   also in localrepo) build `polkit-128-r1`, `pam-1.7.4` and `libutempter-1.2.1` as
   Gentoo's ebuilds do and install the Rust programs over C's, with the same owners
   and modes (`pkexec` and the helper setuid root, `unix_chkpwd` setgid `shadow`,
   `utempter` setgid `utmp`, 2755 as Gentoo installs it), and README, QUIRKS and
   SECURITY under the docs. `pkexec` links the libpolkit this build makes, not any
   installed one. polkit requires `pam`; PAM refuses `audit` and `selinux`, which
   change what `unix_chkpwd` does; every other flag is left as Gentoo has it, since
   the ported programs don't depend on it. Rehearsed on the test VM
   (`hydra-openrc-rs-test`, snapshot `authhelpers-rs-rehearsed`) with
   `tools/vmcheck.sh rehearse`: the setuid tier with C as installed, with the three
   packages from localrepo, again after a reboot, and with C emerged back: all four
   identical. Installed on hydra on 2026-12-11, and watched by portwatch.

Not planned: the rest of polkit (`polkitd`, the libraries, `pkcheck`, `pkaction`,
`pkttyagent`), the rest of Linux-PAM (the library, the modules, the other helpers),
and libutempter's library, which only runs the helper.

## License

Each crate keeps its upstream's license (see [LICENSE](LICENSE)):

- `crates/polkit`: LGPL-2.0-or-later, as polkit
- `crates/pam`: BSD-3-Clause OR GPL-2.0-or-later, as `unix_chkpwd.c` and `passverify.c`
- `crates/utempter`: LGPL-2.1-or-later, as libutempter
