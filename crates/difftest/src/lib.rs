//! authhelpers-rs's differential test harness.
//!
//! A [`Case`] runs the C reference and the port the same way, one after the other,
//! and [`check`] compares everything they did: exit status (or the signal that ended
//! the process), stdout, stderr, and the files the case names.
//!
//! Each run is in private user, mount and pid namespaces (`unshare`), with root and
//! the user's subordinate ids mapped (`--map-auto`: uids and gids 1 to 65536), so a
//! case can run its program as root or as any user. In the namespace:
//!
//! - the case's own directory, `target/difftest/<case>.<c|rust>`, is also `/tmp`, so
//!   the paths a program sees are the same on both sides;
//! - `/dev/pts` is a new devpts instance, so ptys are numbered from 0;
//! - the files the case gives are written to its directory first, and its setup
//!   script (with `/bin/sh -e`) binds them where they belong and sets their
//!   owners; if any of it fails, the run exits [`SETUP_FAILED`] and the case
//!   fails;
//! - `tests/tools/fakeclock.c` is preloaded: `gettimeofday()` is a fixed sequence,
//!   `time()` its second, and `sleep()` returns at once, noting the call in
//!   `/tmp/clock.log`.
//!   (Not where the program runs with an effective gid other than its real one, as
//!   it would setgid: the kernel marks that secure, and glibc ignores `LD_PRELOAD`.
//!   Such cases normalize what depends on the time; see [`Case::normalize`].)
//!
//! With [`Case::syslog`], what the program sends to syslog is captured through a
//! datagram socket bound over `/dev/log` (so none of it reaches the host's syslog)
//! and compared, with the timestamps blanked.
//!
//! The program runs as the shell's child (the shell is pid 1, and stays: bash would
//! otherwise `exec` the last command), with the case's
//! wrapper in front of it (`runpty` and its options, for one). The pid namespace
//! dies with `unshare`, so nothing a run starts outlives it. With
//! `DIFFTEST_KEEP=1`, the case directories are kept after a run; with
//! `DIFFTEST_SHOW=NAME,...`, those cases' output is printed.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a run may take before it's killed and the case fails.
const RUN_TIMEOUT: Duration = Duration::from_secs(60);

/// The status a run exits with when its setup script failed.
pub const SETUP_FAILED: i32 = 97;

/// The status the test tools (`ttyrun`, `runpty`, `rawexec`) exit with when they
/// themselves failed.
pub const TOOL_FAILED: i32 = 125;

/// Which implementation a run is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Imp {
    C,
    Rust,
}

impl Imp {
    /// The suffix of the case's directory.
    pub fn tag(self) -> &'static str {
        match self {
            Imp::C => "c",
            Imp::Rust => "rust",
        }
    }
}

/// The workspace's root.
pub fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// The directory the C references are in: `$AUTHHELPERS_REFERENCES`, or the
/// workspace's parent.
pub fn references() -> PathBuf {
    std::env::var_os("AUTHHELPERS_REFERENCES").map(PathBuf::from).unwrap_or_else(|| workspace().join(".."))
}

/// `target/`, for the tools and the case directories.
fn target() -> PathBuf {
    workspace().join("target")
}

/// A test tool from `tests/tools/`, compiled once per test process into
/// `target/difftest-tools/`: `name.c` as `name`, or as `name.so` with `shared`.
pub fn tool(name: &str, shared: bool) -> PathBuf {
    tool_with(name, shared, &[])
}

/// [`tool`], compiled with more arguments (libraries, `pkg-config` output); the
/// arguments must be the same at each call for a name.
pub fn tool_with(name: &str, shared: bool, extra: &[&str]) -> PathBuf {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap();
    let dir = target().join("difftest-tools");
    std::fs::create_dir_all(&dir).unwrap();
    let src = workspace().join("tests/tools").join(format!("{name}.c"));
    let out = dir.join(if shared { format!("{name}.so") } else { name.to_string() });
    let fresh = |o: &Path| {
        let (Ok(a), Ok(b)) = (std::fs::metadata(o), std::fs::metadata(&src)) else { return false };
        a.modified().unwrap() >= b.modified().unwrap()
    };
    if !fresh(&out) {
        let tmp = dir.join(format!(".{name}.{}", std::process::id()));
        let mut cc = Command::new("cc");
        cc.args(["-O2", "-Wall", "-Werror", "-o"]).arg(&tmp).arg(&src);
        if shared {
            cc.args(["-shared", "-fPIC", "-ldl"]);
        }
        cc.args(extra);
        let st = cc.status().expect("cc");
        assert!(st.success(), "compiling {}", src.display());
        std::fs::rename(&tmp, &out).unwrap();
    }
    out
}

/// One differential case.
#[derive(Debug, Clone)]
pub struct Case {
    pub name: String,
    /// The program, C's and the port's.
    pub progs: (PathBuf, PathBuf),
    /// What runs in front of the program (`runpty -m ro --`, `setpriv ...`).
    pub wrapper: Vec<OsString>,
    pub args: Vec<OsString>,
    pub env: Vec<(String, String)>,
    /// Written to the case's directory before the run: name, contents, mode.
    pub files: Vec<(String, Vec<u8>, u32)>,
    /// Shell commands run as root in the namespace before the program.
    pub setup: String,
    /// Files of the case's directory compared after the run.
    pub compare: Vec<String>,
    pub stdin: Vec<u8>,
    /// Applied to each compared file of both runs before they're compared, for
    /// what can't be the same (times where the fake clock can't be preloaded).
    pub normalize: Option<fn(&mut Vec<u8>)>,
    /// Applied to stdout, stderr and syslog of both runs before they're compared.
    pub normalize_output: Option<fn(&mut Vec<u8>)>,
    /// The program isn't run itself: the wrapper and arguments are, with the
    /// program's path in `$PROG` for the setup to put in place.
    pub prog_via_env: bool,
    /// Capture and compare syslog.
    pub syslog: bool,
}

impl Case {
    pub fn new(name: &str, progs: (PathBuf, PathBuf)) -> Case {
        Case {
            name: name.into(),
            progs,
            wrapper: Vec::new(),
            args: Vec::new(),
            env: Vec::new(),
            files: Vec::new(),
            setup: String::new(),
            compare: Vec::new(),
            stdin: Vec::new(),
            normalize: None,
            normalize_output: None,
            prog_via_env: false,
            syslog: false,
        }
    }

    pub fn wrapper<S: AsRef<std::ffi::OsStr>>(mut self, w: &[S]) -> Case {
        self.wrapper.extend(w.iter().map(|s| s.as_ref().to_owned()));
        self
    }

    pub fn args<S: AsRef<std::ffi::OsStr>>(mut self, a: &[S]) -> Case {
        self.args.extend(a.iter().map(|s| s.as_ref().to_owned()));
        self
    }

    pub fn env(mut self, k: &str, v: &str) -> Case {
        self.env.push((k.into(), v.into()));
        self
    }

    pub fn file(mut self, name: &str, data: &[u8], mode: u32) -> Case {
        self.files.retain(|f| f.0 != name);
        self.files.push((name.into(), data.to_vec(), mode));
        self
    }

    pub fn setup(mut self, s: &str) -> Case {
        self.setup.push_str(s);
        self.setup.push('\n');
        self
    }

    pub fn compare(mut self, names: &[&str]) -> Case {
        self.compare.extend(names.iter().map(|s| s.to_string()));
        self
    }

    pub fn normalize(mut self, f: fn(&mut Vec<u8>)) -> Case {
        self.normalize = Some(f);
        self
    }

    pub fn normalize_output(mut self, f: fn(&mut Vec<u8>)) -> Case {
        self.normalize_output = Some(f);
        self
    }

    pub fn prog_via_env(mut self) -> Case {
        self.prog_via_env = true;
        self
    }

    pub fn syslog(mut self) -> Case {
        self.syslog = true;
        self
    }

    pub fn stdin(mut self, data: &[u8]) -> Case {
        self.stdin = data.to_vec();
        self
    }
}

/// What one run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// `exit N` or `signal N`.
    pub status: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The syslog messages, one per line, timestamps replaced by `TIMESTAMP`.
    pub syslog: Vec<u8>,
    /// The compared files' contents (`None` if missing).
    pub files: Vec<(String, Option<Vec<u8>>)>,
}

impl Outcome {
    pub fn file(&self, name: &str) -> Option<&[u8]> {
        self.files.iter().find(|f| f.0 == name).and_then(|f| f.1.as_deref())
    }

    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn syslog_str(&self) -> String {
        String::from_utf8_lossy(&self.syslog).into_owned()
    }
}

fn case_dir(name: &str, imp: Imp) -> PathBuf {
    target().join("difftest").join(format!("{name}.{}", imp.tag()))
}

/// Runs one implementation of the case.
pub fn run(case: &Case, imp: Imp) -> Outcome {
    let dir = case_dir(&case.name, imp);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    for (name, data, mode) in &case.files {
        let p = dir.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*mode)).unwrap();
    }
    let prog = match imp {
        Imp::C => &case.progs.0,
        Imp::Rust => &case.progs.1,
    };
    assert!(prog.exists(), "{} missing (run tools/build-reference.sh?)", prog.display());

    let syslog_sock = case.syslog.then(|| {
        let p = dir.join("log");
        let s = std::os::unix::net::UnixDatagram::bind(&p).unwrap();
        // The program may run as any user.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        s
    });
    // The setup runs in a shell of its own, with -e: a command that fails ends
    // it, and the run (-e is ignored in a function or a subshell that's part of
    // an `||`, so the shell is a separate process).
    std::fs::write(dir.join(".difftest-setup"), &case.setup).unwrap();
    let script = format!(
        "mount --bind \"$CASE\" /tmp\n\
         mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts /dev/pts\n\
         mount --bind /dev/pts/ptmx /dev/ptmx\n\
         {}\
         /bin/sh -e /tmp/.difftest-setup || {{ echo \"difftest: setup failed ($?)\" >&2; exit {SETUP_FAILED}; }}\n\
         \"$@\"\n\
         exit $?\n",
        if case.syslog { "mount --bind /tmp/log /dev/log\n" } else { "" },
    );
    let mut cmd = Command::new("unshare");
    cmd.args([
        "--user",
        "--map-root-user",
        "--map-auto",
        "--mount",
        "--pid",
        "--fork",
        "--kill-child",
        "--mount-proc",
        "--",
        "/bin/sh",
        "-c",
    ]);
    cmd.arg(script).arg("sh").args(&case.wrapper);
    if !case.prog_via_env {
        cmd.arg(prog);
    }
    cmd.args(&case.args);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("CASE", &dir)
        .env("LD_PRELOAD", tool("fakeclock", true))
        .env("FAKECLOCK_LOG", "/tmp/clock.log")
        .env("PROG", prog);
    for (k, v) in &case.env {
        cmd.env(k, v);
    }
    cmd.current_dir(&dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("unshare");
    let mut stdin = child.stdin.take().unwrap();
    let input = case.stdin.clone();
    let feeder = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut out = child.stdout.take().unwrap();
    let out_reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let mut err = child.stderr.take().unwrap();
    let err_reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.read_to_end(&mut v);
        v
    });
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let syslog_reader = syslog_sock.map(|s| {
        let done = done.clone();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut buf = vec![0u8; 65536];
            let mut quiet = 0;
            loop {
                match s.recv(&mut buf) {
                    Ok(n) => {
                        let mut m = buf[..n].to_vec();
                        // "<pri>Mmm dd hh:mm:ss ident[pid]: msg": blank the timestamp.
                        if let Some(gt) = m.iter().position(|&c| c == b'>')
                            && m.len() >= gt + 16
                        {
                            m.splice(gt + 1..gt + 16, b"TIMESTAMP".iter().copied());
                        }
                        out.extend_from_slice(&m);
                        if !m.ends_with(b"\n") {
                            out.push(b'\n');
                        }
                    }
                    Err(_) if done.load(std::sync::atomic::Ordering::SeqCst) => {
                        quiet += 1;
                        if quiet > 2 {
                            break;
                        }
                    }
                    Err(_) => {}
                }
            }
            out
        })
    });
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if start.elapsed() > RUN_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{}: {} timed out", case.name, imp.tag());
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    feeder.join().unwrap();
    let mut outcome = Outcome {
        status: match (status.code(), status.signal()) {
            (Some(c), _) => format!("exit {c}"),
            (_, Some(s)) => format!("signal {s}"),
            _ => "unknown".into(),
        },
        stdout: out_reader.join().unwrap(),
        stderr: err_reader.join().unwrap(),
        syslog: {
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            syslog_reader.map(|t| t.join().unwrap()).unwrap_or_default()
        },
        files: case
            .compare
            .iter()
            .map(|f| {
                let mut data = std::fs::read(dir.join(f)).ok();
                if let (Some(d), Some(n)) = (data.as_mut(), case.normalize) {
                    n(d);
                }
                (f.clone(), data)
            })
            .collect(),
    };
    if let Some(f) = case.normalize_output {
        f(&mut outcome.stdout);
        f(&mut outcome.stderr);
        f(&mut outcome.syslog);
    }
    if std::env::var_os("DIFFTEST_KEEP").is_none() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    outcome
}

/// Where two byte strings first differ, with some context.
pub fn first_diff(a: &[u8], b: &[u8]) -> String {
    let i = a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
    let ctx = |v: &[u8]| {
        let s = i.saturating_sub(32);
        let e = (i + 32).min(v.len());
        format!("{:02x?}", &v[s..e])
    };
    format!(
        "first difference at byte {i} (lengths {} and {})\n--- C\n{}\n--- Rust\n{}",
        a.len(),
        b.len(),
        ctx(a),
        ctx(b)
    )
}

/// Runs both implementations and asserts they did the same; returns C's outcome.
pub fn check(case: Case) -> Outcome {
    let c = run(&case, Imp::C);
    let r = run(&case, Imp::Rust);
    // A broken setup or test tool fails both sides alike: that proves nothing.
    for (o, imp) in [(&c, Imp::C), (&r, Imp::Rust)] {
        for (code, what) in [(SETUP_FAILED, "the case's setup failed"), (TOOL_FAILED, "a test tool failed")] {
            assert!(
                o.status != format!("exit {code}"),
                "{} ({}): {what}\n--- stdout\n{}\n--- stderr\n{}",
                case.name,
                imp.tag(),
                String::from_utf8_lossy(&o.stdout),
                o.stderr_str()
            );
        }
    }
    assert_eq!(c.status, r.status, "{}: exit status (C stderr: {})", case.name, c.stderr_str());
    let both = |a: &[u8], b: &[u8]| {
        if a.len() + b.len() < 16384 {
            format!("\n--- C\n{}\n--- Rust\n{}", String::from_utf8_lossy(a), String::from_utf8_lossy(b))
        } else {
            String::new()
        }
    };
    assert!(
        c.stdout == r.stdout,
        "{}: stdout: {}{}",
        case.name,
        first_diff(&c.stdout, &r.stdout),
        both(&c.stdout, &r.stdout)
    );
    assert!(
        c.stderr == r.stderr,
        "{}: stderr: {}{}",
        case.name,
        first_diff(&c.stderr, &r.stderr),
        both(&c.stderr, &r.stderr)
    );
    assert!(c.syslog == r.syslog, "{}: syslog:\n--- C\n{}--- Rust\n{}", case.name, c.syslog_str(), r.syslog_str());
    for ((name, cf), (_, rf)) in c.files.iter().zip(&r.files) {
        match (cf, rf) {
            (Some(a), Some(b)) => assert!(a == b, "{}: {name}: {}", case.name, first_diff(a, b)),
            _ => assert_eq!(cf.is_some(), rf.is_some(), "{}: {name} exists on one side only", case.name),
        }
    }
    // DIFFTEST_SHOW=NAME,...: what those cases did (C's run, and its compared
    // files), on stderr.
    if std::env::var("DIFFTEST_SHOW").is_ok_and(|v| v.split(',').any(|n| n == case.name)) {
        eprintln!(
            "=== {} {}\n--- stdout\n{}--- stderr\n{}--- syslog\n{}",
            case.name,
            c.status,
            String::from_utf8_lossy(&c.stdout),
            c.stderr_str(),
            c.syslog_str()
        );
        for (name, data) in &c.files {
            eprintln!("--- {name}\n{}", data.as_deref().map_or("(none)".into(), String::from_utf8_lossy));
        }
    }
    // One line per case, for reviewing what the cases reach.
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(target().join("difftest/summary.txt"))
    {
        let sizes: Vec<String> =
            c.files.iter().map(|(n, d)| format!("{n}={}", d.as_ref().map_or(-1, |d| d.len() as i64))).collect();
        let line = format!(
            "{} {} out={} err={} log={} {}\n",
            case.name,
            c.status,
            c.stdout.len(),
            c.stderr.len(),
            c.syslog.len(),
            sizes.join(" ")
        );
        // One write, so lines from parallel tests don't interleave (O_APPEND).
        let _ = f.write_all(line.as_bytes());
    }
    c
}

/// One way of starting a program badly, for the hostile-input tests: its argv
/// and environment (written for `tests/tools/rawexec.c`, NUL-terminated), and the
/// standard descriptors closed first.
#[derive(Debug, Clone)]
pub struct Hostile {
    pub name: String,
    pub args: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub close: Vec<u8>,
}

impl Hostile {
    /// A start with these arguments (`argv[0]` included) and environment.
    pub fn with(name: &str, args: &[&[u8]], env: &[&str]) -> Hostile {
        Hostile {
            name: name.into(),
            args: args.iter().map(|a| a.to_vec()).collect(),
            env: env.iter().map(|e| e.as_bytes().to_vec()).collect(),
            close: vec![],
        }
    }

    /// The case's files (`h.args`, `h.env`) and the `rawexec` command line that
    /// runs `prog` with them.
    pub fn apply(&self, c: Case, prog: &str) -> (Case, Vec<String>) {
        let z = |l: &[Vec<u8>]| l.iter().flat_map(|s| s.iter().copied().chain([0])).collect::<Vec<u8>>();
        let c = c.file("h.args", &z(&self.args), 0o644).file("h.env", &z(&self.env), 0o644);
        let mut w = vec![tool("rawexec", false).to_str().unwrap().to_string()];
        for fd in &self.close {
            w.extend(["-c".to_string(), fd.to_string()]);
        }
        w.extend(["/tmp/h.args".into(), "/tmp/h.env".into(), prog.into()]);
        (c, w)
    }
}

/// The hostile starts for a program usually run as `argv0 usual...` with the
/// environment `env`:
/// - no arguments at all (`argc` 0), alone and with pwnkit's environment
/// - an empty or very long `argv[0]`
/// - no environment, entries without `=` or empty, every variable twice (a
///   hostile value first), thousands of variables, one huge value
/// - one argument of the kernel's largest size, tens of thousands of
///   arguments, arguments with a newline or invalid UTF-8
/// - stdin, stdout or stderr closed, or all three
pub fn hostile(argv0: &str, usual: &[&str], env: &[&str]) -> Vec<Hostile> {
    let b = |s: &str| s.as_bytes().to_vec();
    let usual_args: Vec<Vec<u8>> = std::iter::once(b(argv0)).chain(usual.iter().map(|s| b(s))).collect();
    let usual_env: Vec<Vec<u8>> = env.iter().map(|s| b(s)).collect();
    let h = |name: &str, args: Vec<Vec<u8>>, env: Vec<Vec<u8>>, close: &[u8]| Hostile {
        name: name.into(),
        args,
        env,
        close: close.to_vec(),
    };
    let with_args = |extra: Vec<Vec<u8>>| [usual_args.clone(), extra].concat();
    let with_env = |extra: Vec<Vec<u8>>| [usual_env.clone(), extra].concat();
    let mut dup = Vec::new();
    for e in &usual_env {
        if let Some(k) = e.split(|&c| c == b'=').next() {
            dup.push([k, b"=/tmp/../evil%n"].concat());
        }
        dup.push(e.clone());
    }
    vec![
        h("argc0", vec![], usual_env.clone(), &[]),
        h(
            "argc0_pwnkit",
            vec![],
            vec![b("GCONV_PATH=."), b("PATH=GCONV_PATH=."), b("CHARSET=PWNKIT"), b("SHELL=pwnkit")],
            &[],
        ),
        h("argv0_empty", [vec![vec![]], usual_args[1..].to_vec()].concat(), usual_env.clone(), &[]),
        h("argv0_long", [vec![vec![b'x'; 8192]], usual_args[1..].to_vec()].concat(), usual_env.clone(), &[]),
        h("env_none", usual_args.clone(), vec![], &[]),
        h("env_no_equals", usual_args.clone(), with_env(vec![b("FOO"), b("=bar"), vec![], b("LANG")]), &[]),
        h("env_twice", usual_args.clone(), dup, &[]),
        h(
            "env_many",
            usual_args.clone(),
            with_env((0..3000).map(|i| format!("V{i}={}", "v".repeat(60)).into_bytes()).collect()),
            &[],
        ),
        h("env_huge_value", usual_args.clone(), with_env(vec![[&b"LANG="[..], &[b'a'; 131000]].concat()]), &[]),
        h("arg_huge", with_args(vec![vec![b'a'; 131071]]), usual_env.clone(), &[]),
        h("args_many", with_args((0..20000).map(|i| format!("{i}").into_bytes()).collect()), usual_env.clone(), &[]),
        h("arg_newline", with_args(vec![b("a\nb"), b("\n")]), usual_env.clone(), &[]),
        h("arg_not_utf8", with_args(vec![vec![0xff, 0xfe, b'x'], vec![0xc3]]), usual_env.clone(), &[]),
        h("stdin_closed", usual_args.clone(), usual_env.clone(), &[0]),
        h("stdout_closed", usual_args.clone(), usual_env.clone(), &[1]),
        h("stderr_closed", usual_args.clone(), usual_env.clone(), &[2]),
        h("all_closed", usual_args, usual_env, &[0, 1, 2]),
    ]
}
