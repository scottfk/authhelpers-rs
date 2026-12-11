# Quirks

Upstream behavior that authhelpers-rs reproduces on purpose, because it's what
Gentoo's builds of polkit 128, Linux-PAM 1.7.4 and libutempter 1.2.1 do. Each entry
gives how much it matters (low, medium, high), the upstream function, and the test
that pins it down. Fixing one is a deliberate change of its own (see CONTRIBUTING.md).

## utempter (libutempter 1.2.1, utempter.c)

- **Errors are silent** (low; `fatal_error()`). Gentoo's build defines neither
  `UTEMPTER_LOG` nor `UTEMPTER_DEBUG`, so a usage error, a bad host name, a pty that
  isn't the caller's or a `utmp` it can't write all end in `exit(1)` with nothing on
  stderr or in syslog. Test: `usage`, `host_names`, `caller`, `descriptors`.
- **A `wtmp` that can't be written is ignored** (low; `write_uwtmp_record()`): the
  session goes into `utmp`, not into `wtmp`, and the helper exits 0. Test: `files`
  (`wtmp_readonly`, `wtmp_missing`).
- **`del` records keep the user's name** (low; `write_uwtmp_record()`): the
  `DEAD_PROCESS` record written at the end of a session has `ut_user` set to the
  caller, where `login` and most others clear it. Test: `add_and_del`
  (`del_root`, `del_alice`).

## Where the port differs

Nothing yet. Only differences nothing outside the program can observe belong here;
anything else is a bug.
