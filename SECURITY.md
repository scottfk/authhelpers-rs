# Security

authhelpers-rs reimplements four programs that any local user can run and that run
with privileges that user doesn't have: `pkexec` and `polkit-agent-helper-1` are
setuid root, `unix_chkpwd` is setgid `shadow` and `utempter` is setgid `utmp`. A bug
in them can hand a local user root, someone else's identity, password hashes, or the
login records. Security bugs here matter, even though this is a hobby project.

## Status and supported versions

authhelpers-rs is pre-release (0.x). There are no maintained release branches: only
the latest `main` gets fixes.

## What counts as a security issue

- **Authorization.** `pkexec` running a program that polkit didn't allow, as a user it
  didn't allow, or with the environment, descriptors or working directory C wouldn't
  give it; or the helper telling polkitd an authentication succeeded when PAM said
  it didn't, or for a cookie or user it wasn't given.
- **Authentication.** `unix_chkpwd` accepting a wrong password, checking a user other
  than the caller where C wouldn't, or answering in a way that tells a caller more
  than C does (timing aside, which C doesn't hide either).
- **Privileges.** Any of the four keeping its setuid or setgid privileges longer than
  C does, or using them for something C doesn't.
- **What the caller controls.** A crash, hang, memory growth or out-of-bounds access
  caused by the command line, the environment, file descriptors, stdin, or what
  polkitd or PAM answer.
- **Login records.** `utempter` writing a `utmp` or `wtmp` entry C wouldn't, for a
  terminal the caller doesn't own, or with fields the caller chose where C sets them.
- **Memory safety.** Unsoundness in the `unsafe` code, or anything reachable from safe
  code that causes undefined behavior.
- **Divergence from upstream that weakens security.** For example, a check C does and
  authhelpers-rs skips.

Upstream behavior reproduced on purpose is listed in QUIRKS.md. If the same bug is also
in **upstream** (polkit, Linux-PAM or libutempter), please report it to its maintainers
as well; upstream's fix is what authhelpers-rs will follow.

## How to report

For anything that could be exploited, **please don't put the details in a public issue.**
Email them to me instead:

    scone-void-baggage (at) duck (dot) com

(Replace `(at)` with `@` and `(dot)` with `.`, and remove the spaces.)

If you don't get a reply, open an issue on <https://github.com/scottfk/authhelpers-rs/issues>
that only says you've sent a security report, without any details.

Useful things to include: the commit you tested, the program and command line, the
environment and descriptors it ran with, what happened, and what C does at the pinned
release.

## What to expect

This is a spare-time project, so I can't promise a response time, but I'll acknowledge
security reports as soon as I can, fix confirmed bugs on `main`, and credit you in the
commit unless you'd rather I didn't.
