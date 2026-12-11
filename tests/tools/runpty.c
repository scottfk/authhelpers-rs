/*
 * runpty.c - run a program with a fresh pty master (or something else) on stdin,
 * as a terminal emulator runs utempter, for the differential tests
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261211 - Add -m keep and pipe:P, -K, -W, and an effective uid in -U - Claude - scottfk
 *
 * Usage: runpty [-m MODE] [-k N] [-c FD]... [-O UID] [-U U:G[:E[:EU]]] [-K SIGS] [-W] [-n]
 *        -- PROG ARGS...
 *
 * -m MODE  what goes on the program's stdin:
 *            rw      a pty master opened O_RDWR (default)
 *            ro, wo  a pty master opened O_RDONLY or O_WRONLY
 *            rwx     a pty master opened O_RDWR|O_NONBLOCK|O_APPEND
 *            slave   the pty's slave side, not the master
 *            file:P  the file P, opened O_RDWR
 *            null    /dev/null, opened O_RDWR
 *            none    nothing: stdin closed
 *            keep    runpty's own stdin
 *            pipe:P  a pipe, which runpty fills with the file P's contents and
 *                    closes (as pam_unix does for unix_chkpwd)
 * -k N     open N ptys first and keep them, so the program's is pts/N
 * -c FD    close FD (1 or 2) in the program
 * -O UID   chown the pty's slave to UID before running the program
 * -U U:G[:E[:EU]]  run the program as real uid U, effective uid EU (default U), real
 *          gid G and effective gid E (default G), with no supplementary groups,
 *          after the pty is made
 * -K SIGS  (with -m pipe:P) first wait for the program to block reading stdin, then
 *          send it each of the signal numbers SIGS (comma-separated), then fill
 *          the pipe
 * -W       write how the program ended to stderr: "exited N" or "signaled N"
 * -n       exec the program instead of forking it, so its parent is runpty's
 * The program's exit status is runpty's; a signal that killed it kills runpty.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	exit(125);
}

/* Waits (up to 5 s) for PID to block in read(0, ...): /proc/PID/syscall "0 0x0 ...". */
static void wait_reading(pid_t pid)
{
	char path[64], buf[64];
	snprintf(path, sizeof path, "/proc/%d/syscall", (int)pid);
	for (int i = 0; i < 500; i++) {
		int fd = open(path, O_RDONLY);
		if (fd >= 0) {
			ssize_t n = read(fd, buf, sizeof buf - 1);
			close(fd);
			if (n > 0) {
				buf[n] = 0;
				if (!strncmp(buf, "0 0x0 ", 6))
					break;
			}
		}
		usleep(10000);
	}
	usleep(20000);
}

int main(int argc, char **argv)
{
	const char *mode = "rw";
	int closefd[4], nclose = 0, nofork = 0, skip = 0, opt;
	long chown_uid = -1;
	long uid = -1, gid = -1, egid = -1, euid = -1;
	const char *sigs = NULL;
	int report = 0;
	char *pipe_data = NULL;
	size_t pipe_len = 0;
	int pipe_w = -1;

	while ((opt = getopt(argc, argv, "+m:k:c:O:U:K:Wn")) != -1) {
		switch (opt) {
		case 'm': mode = optarg; break;
		case 'c': if (nclose < 4) closefd[nclose++] = atoi(optarg); break;
		case 'O': chown_uid = atol(optarg); break;
		case 'U':
			if (sscanf(optarg, "%ld:%ld:%ld:%ld", &uid, &gid, &egid, &euid) < 2)
				die("-U");
			if (egid < 0)
				egid = gid;
			if (euid < 0)
				euid = uid;
			break;
		case 'K': sigs = optarg; break;
		case 'W': report = 1; break;
		case 'k': skip = atoi(optarg); break;
		case 'n': nofork = 1; break;
		default: exit(125);
		}
	}
	if (optind >= argc) {
		fprintf(stderr, "runpty: no program\n");
		exit(125);
	}

	for (int i = 0; i < skip; i++)
		if (posix_openpt(O_RDWR | O_NOCTTY) < 0)
			die("posix_openpt");

	int fd = -1;
	if (!strcmp(mode, "keep")) {
		fd = 0;
	} else if (!strncmp(mode, "pipe:", 5)) {
		FILE *f = fopen(mode + 5, "r");
		if (!f)
			die(mode + 5);
		char chunk[4096];
		size_t n;
		while ((n = fread(chunk, 1, sizeof chunk, f)) > 0) {
			pipe_data = realloc(pipe_data, pipe_len + n);
			if (!pipe_data)
				die("realloc");
			memcpy(pipe_data + pipe_len, chunk, n);
			pipe_len += n;
		}
		fclose(f);
		int p[2];
		if (pipe(p))
			die("pipe");
		fd = p[0];
		pipe_w = p[1];
		if (nofork) {
			fprintf(stderr, "runpty: -n with a pipe\n");
			exit(125);
		}
	} else if (!strncmp(mode, "file:", 5)) {
		fd = open(mode + 5, O_RDWR);
		if (fd < 0)
			die(mode + 5);
	} else if (!strcmp(mode, "null")) {
		fd = open("/dev/null", O_RDWR);
	} else if (strcmp(mode, "none")) {
		int flags = O_RDWR;
		if (!strcmp(mode, "ro")) flags = O_RDONLY;
		if (!strcmp(mode, "wo")) flags = O_WRONLY;
		if (!strcmp(mode, "rwx")) flags = O_RDWR | O_NONBLOCK | O_APPEND;
		int m = posix_openpt(flags | O_NOCTTY);
		if (m < 0 || grantpt(m) || unlockpt(m))
			die("posix_openpt");
		char *slave = ptsname(m);
		if (!slave)
			die("ptsname");
		if (chown_uid >= 0 && chown(slave, (uid_t)chown_uid, (gid_t)-1))
			die("chown");
		fd = m;
		if (!strcmp(mode, "slave")) {
			fd = open(slave, O_RDWR | O_NOCTTY);
			if (fd < 0)
				die(slave);
		}
	}

	pid_t pid = nofork ? 0 : fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		if (pipe_w >= 0)
			close(pipe_w);
		if (fd >= 0) {
			if (fd != 0 && (dup2(fd, 0) < 0 || close(fd)))
				die("dup2");
		} else {
			close(0);
		}
		for (int i = 0; i < nclose; i++)
			close(closefd[i]);
		if (uid >= 0) {
			if (setgroups(0, NULL) || setresgid(gid, egid, egid) || setresuid(uid, euid, euid))
				die("setuid");
		}
		execv(argv[optind], argv + optind);
		_exit(127);
	}
	if (pipe_w >= 0) {
		/* The program may exit without reading. */
		signal(SIGPIPE, SIG_IGN);
		close(fd);
		if (sigs) {
			wait_reading(pid);
			char *copy = strdup(sigs), *save = NULL;
			for (char *t = strtok_r(copy, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
				kill(pid, atoi(t));
				usleep(50000);
			}
			free(copy);
		}
		for (size_t off = 0; off < pipe_len;) {
			ssize_t n = write(pipe_w, pipe_data + off, pipe_len - off);
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				break;
			off += n;
		}
		close(pipe_w);
	}
	int st;
	if (waitpid(pid, &st, 0) < 0)
		die("waitpid");
	if (report) {
		if (WIFSIGNALED(st))
			fprintf(stderr, "signaled %d\n", WTERMSIG(st));
		else
			fprintf(stderr, "exited %d\n", WEXITSTATUS(st));
	}
	if (WIFSIGNALED(st)) {
		signal(WTERMSIG(st), SIG_DFL);
		raise(WTERMSIG(st));
	}
	return WEXITSTATUS(st);
}
