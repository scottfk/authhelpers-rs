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

## unix_chkpwd (Linux-PAM 1.7.4, unix_chkpwd.c and passverify.c)

- **A BSDi extended-DES hash never matches** (low; `verify_pwd_hash()`). A hash of
  13 bytes or more that doesn't start with `$` goes to `bigcrypt()`, and a BSDi
  hash (`_` and 19 more) is one: `bigcrypt()` keeps 13 bytes of libcrypt's 20-byte
  answer, so even the right password fails. Test: `hashes` (`hash_bsdi`).
- **An MD5 hash with a salt longer than 8 bytes never matches** (low;
  `crypt_md5()`): pam_unix's own MD5-crypt uses at most 8 bytes of salt, so the
  hash it makes never equals one stored with a longer salt, even one made right for
  it. Test: `hashes` (`hash_md5_salt9`, `hash_md5_longsalt`).
- **bigcrypt ignores everything past 128 bytes** (low; `bigcrypt()`): 16 segments
  of 8, so any password that starts with the right 128 bytes matches. Test:
  `hashes` (`big16_129`, `big16_200`).
- **What follows a DES hash decides whether it's dropped** (low;
  `strip_hpux_aging()`): past the 13th byte, a hash is cut at the first byte
  outside the crypt alphabet (HP-UX's `,` and aging), but bytes inside it are
  kept, so the hash never matches. Test: `odd_hashes_and_users` (`odd_hpux`,
  `odd_des_suffix`).
- **A password pam_unix didn't end with a NUL counts as blank** (low;
  `pam_read_passwords()`): with no NUL in the first 513 bytes (or none before end
  of file), the helper logs "no password supplied" and checks an empty password.
  With `nullok`, an account whose stored password is empty then accepts it. Test:
  `input` (`in_no_nul_nullok`, `in_513_no_nul_nullok`).
- **A 512-byte password matches only pam_unix's own hashes** (low;
  `verify_pwd_hash()`): the helper takes up to 512 bytes, but libcrypt refuses a
  passphrase that long, so against a SHA-512, yescrypt or other libcrypt hash it
  fails; against MD5-crypt or bigcrypt it works. Test: `hashes` (`sha512_512`),
  `input` (`in_512`).
- **A `warn` longer than `max` warns every day** (low; `check_shadow_expiry()`):
  the warning period then starts at day -1, so `chkexpiry` prints the days left
  from the first day on. Test: `expiry` (`expiry_e_warn_gt_max`).

## polkit-agent-helper-1 (polkit 128, polkitagenthelper-pam.c)

- **A PAM message with no text aborts the helper** (low; `send_to_helper()`): its
  `g_assert()` fails, GLib prints the assertion (with Gentoo's build path,
  `../polkit-128/src/...`) and the helper dies of SIGABRT; the agent sees the
  session fail. Only a broken PAM module sends one. Test: `agent_crashes`
  (`null_info`, `null_prompt`), `direct_crashes` (`crash_null_message`).
- **A PAM module that clears `PAM_USER` crashes the helper** (low; `main()`): the
  check that the right user was authenticated calls `strcmp()` on the NULL, and
  the helper dies of SIGSEGV. Test: `agent_crashes` (`null_user`),
  `direct_crashes` (`crash_null_user`).
- **An answer longer than 510 bytes runs into the next prompt** (low;
  `conversation_function()`): each answer is read with `fgets()` into 512 bytes,
  so the first 511 are the answer and the rest (with its newline) is taken as
  the answer to the next prompt, before the agent sends one. Test:
  `agent_scripted` (`long_answer`, `answer_511`, `answer_512`).
- **"Tried to auth user" has no newline** (low; `main()`): when a module
  authenticates someone other than the user asked for, the message on stderr
  doesn't end its line. Test: `agent_scripted` (`changed_user`).
- **`--socket-activated` on anything but a socket fails silently** (low;
  `main()`): only `ENOPROTOOPT`, `ENODATA` and `EINVAL` from `SO_PEERPIDFD` are
  reported; `ENOTSOCK` (a pipe, say) gives `FAILURE` and nothing else. Test:
  `direct_misuse` (`socket_on_pipe`).

## pkexec (polkit 128, pkexec.c, with Gentoo's restore-realpath-fallback patch)

- **The PAM session is never closed** (low; `open_session()`): pkexec opens the
  `polkit-1` session, takes its environment, and ends PAM before it runs the
  program, without `pam_close_session()`; modules never see the session end.
  Test: `sessions` (no `close` in any `session.script.trace`).
- **A session module that talks aborts pkexec** (low;
  `pam_conversation_function()`): the session's conversation is
  `g_assert_not_reached()`, so the module's first message kills pkexec with
  SIGABRT (status 134) after the user was authorized and before the program
  runs. Test: `sessions` (`session_talks`).
- **The session's environment wins** (low; `open_session()`): what PAM modules
  set (`pam_env`, say) is `putenv()`ed after pkexec's own `PATH`, `HOME`, `USER`
  and the rest, so it replaces them; only `XDG_RUNTIME_DIR` is checked (it must
  belong to the target user). Test: `sessions` (`session_env`, `xdg_*`).
- **`--` is not an option** (low; `main()`): option parsing stops at the first
  word it doesn't know, which is then the program: `pkexec -- prog` looks for a
  program called `--`, and `pkexec --frobnicate` for one called `--frobnicate`.
  Test: `misuse` (`dash_arg`, `unknown_option`).
- **One oversized `passwd` entry breaks user lookups** (low; `main()`): the entry
  is read into 8192 bytes, and glibc fails every lookup that reaches a longer
  line with `ERANGE`, so `--user` for any user listed after it (or not at all)
  fails with "Numerical result out of range". Test: `misuse` (`user_too_big`,
  `user_after_big`).
- **`XAUTHORITY` defaults to the caller's `$HOME`** (low; `main()`): with
  `XAUTHORITY` unset, a GUI program gets `$HOME/.Xauthority` from the caller's
  environment, unchecked (`HOME=/` gives `/.Xauthority`). Test: `environment`
  (`xauth_from_home`, `home_slash_only`).
- **No actions at all crash pkexec** (low; `find_action_for_path()`): when
  polkitd's `EnumerateActions` returns an empty list, libpolkit returns NULL
  without an error, and the warning reads `error->message` through the NULL:
  pkexec dies of SIGSEGV. Only a broken or impostor polkitd can do it. Test:
  `odd_polkitd` (`odd_enum_empty`).
- **A polkitd reply of the wrong type hangs pkexec** (low; libpolkit-gobject-1's
  synchronous calls): if `EnumerateActions` or `CheckAuthorization` answers with
  the wrong signature, pkexec waits for ever (the caller can still kill it, as
  its real uid). Only a broken or impostor polkitd, which would need the system
  bus name, can do it. Test: `odd_polkitd` (`odd_enum_wrongtype`,
  `odd_check_wrongtype`, killed after 5 seconds).

## Where the port differs

- **pkexec: a login shell found through `PATH`** (`main()`): when no program is
  given and the target user's shell is a relative name, C looks it up in `PATH`
  and frees the string it had already put in the shell's `argv`, so the shell's
  `argv[0]` is whatever the heap holds there (heap pointers, after glibc's
  tcache): a use after free. The same happens when the shell's real path names
  an action. The port passes the shell as `passwd` names it. Not tested: C's
  bytes differ from run to run.

Otherwise none. Only differences nothing outside the program can observe, or that
can't be reproduced (as above), belong here; anything else is a bug.
