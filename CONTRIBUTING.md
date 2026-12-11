# Contributing

Thanks for stopping by. This is a personal project, Rust ports of `pkexec`,
`polkit-agent-helper-1`, `unix_chkpwd` and `utempter`, that I tinker with in my spare
time, but contributions are welcome. Here's how things work.

## What this project is

authhelpers-rs aims to be a **drop-in replacement** for those four programs. Given the
same command line, environment, descriptors and input, and the same answers from PAM,
polkitd and the system, each should make the same calls, print and log the same
messages, write the same records and exit the same way. It is not a redesign: if
upstream has an odd edge case, we copy the odd edge case and list it in QUIRKS.md.

The upstream releases we track are pinned in `tools/REFERENCES`, built the way Gentoo
builds them (see the README). Behavior is checked against builds of those releases,
not against the documentation or what seems sensible.

## What's useful to contribute

- **Behavior differences.** If a port does something different from C at the pinned
  release, that's a bug. Please send the command line, environment and input, and both
  results. A new differential test case is even better.
- **Quirk fixes, as separate changes.** Fixing something listed in QUIRKS.md is
  welcome, but as its own PR that says which quirk it fixes. Ideally it gets fixed
  upstream too.
- **Reference bumps.** Moving `tools/REFERENCES` to newer upstream releases, plus the
  fixes needed so the tests pass again.
- **Documentation.** Corrections or additions, especially install notes for other
  distros.

## What doesn't fit

- **"Improvements" that change behavior quietly.** New options, changed defaults and
  nicer messages belong upstream first. Once they ship in a release, we'll match them.
- **Reimplementing the libraries.** GLib, libpolkit, libpam and libcrypt stay C, through
  FFI: what they do is part of what the programs do.
- **New dependencies** without a strong reason. The only outside crate is `libc`.
- **`unsafe` outside the `sys` modules.** If you need a new C function or system call,
  add a safe wrapper there.
- **The rest of the upstream packages** (`polkitd`, `pkcheck`, PAM's modules and
  library, libutempter's library).

## Building and testing

You need Rust 1.88 or newer (edition 2024). For the tests you also need what the
references need to build (a C compiler, meson and ninja, make, and the development
files of GLib, expat, duktape or mozjs, libpam, libxcrypt and elogind), plus git,
`dbus-daemon` and `dbus-send`, `pkg-config` with polkit-agent-1's development files
(for the test agent), and unprivileged user namespaces with subordinate ids, on a
filesystem mounted without `nosuid` (the helpers run setuid inside the namespace).

```sh
make                # release build
make reference      # build the C references into ../polkit, ../Linux-PAM, ../libutempter
make check          # build them if needed and run the tests
make clippy         # cargo clippy --all-targets -D warnings
make fmt            # cargo fmt
```

**Before sending a PR, please make sure `make check`, `make clippy` and `make fmt` are
clean.** `make vmcheck` runs the setuid tier (`tools/vmcheck.sh`) and needs a test VM with
polkit, Linux-PAM, libutempter and dbus installed, Guest Additions, and a guest
login that may use sudo (`VM` and `VBOX_GUEST_PW` name them); it changes the VM
(a test user, a test action and rule), so use one you can throw away.
`tools/vmcheck.sh rehearse` installs the `contrib/gentoo` ebuilds there through its
localrepo and runs the setuid tier before, after, after a reboot and after going back
to C; it also needs network access and about 40 minutes.

### Differential tests

Each case runs the C reference and the port side by side in private namespaces, with
the same files, environment, descriptors and input, the same PAM stack (the namespace's own `/etc/pam.d`, with a scripted test module or
Gentoo's real modules) and the same polkitd on a private system bus. The comparison
covers everything they do: exit status, output, syslog, what PAM modules saw, the
verdict polkitd reached, and the files they write.

When you fix a difference or change behavior, add cases that cover it, including error
paths and hostile input.

## Code conventions

- **Port, don't paraphrase.** Each function's doc comment names the upstream function
  it ports. Keep the structure close enough to the C that someone can read the two side
  by side.
- **Bytes, not strings.** Paths, arguments, environment values and passwords are
  `Vec<u8>`/`&[u8]`, as they are in C.
- **Bounds before trust.** Every length from the caller, a file or a reply is checked
  against upstream's limits before it's used.
- **Secrets don't linger.** Passwords are cleared from memory where C clears them, and
  never logged or printed.
- **Mark quirks.** Reproduced upstream bugs get a `QUIRK:` comment in the code and an
  entry in QUIRKS.md.
- **Every `unsafe` block gets a `// SAFETY:` comment.** The lints enforce this.
- **US-English spelling** in comments, docs and identifiers, except where a name or
  string must match upstream.
- **Script headers.** Shell scripts, C helpers and the Makefile have a changelog comment
  at the top, one line per change: `YYYYMMDD - <description> - <author>`.

## How to submit changes

The repo lives at <https://github.com/scottfk/authhelpers-rs>.

1. Fork the repo and create a branch.
2. Make your change, with tests.
3. In the PR description, explain **what** changed and **why**.
4. If you bumped or tested against different upstream releases, say which.

There's no CLA. Contributions are accepted under the license of the crate they touch
(see [LICENSE](LICENSE)), the same as upstream's.

## Issues

You can open issues for questions, not just bugs. I can't promise a fast response, but
I do read them.

## Code of conduct

Be straightforward and respectful. That's the whole policy. See
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
