/*
 * runpty.c - run a program with a fresh pty master (or something else) on stdin,
 * as a terminal emulator runs utempter, for the differential tests
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * Usage: runpty [-m MODE] [-k N] [-c FD]... [-O UID] [-U UID:GID[:EGID]] [-n] -- PROG ARGS...
 *
 * -m MODE  what goes on the program's stdin:
 *            rw      a pty master opened O_RDWR (default)
 *            ro, wo  a pty master opened O_RDONLY or O_WRONLY
 *            rwx     a pty master opened O_RDWR|O_NONBLOCK|O_APPEND
 *            slave   the pty's slave side, not the master
 *            file:P  the file P, opened O_RDWR
 *            null    /dev/null, opened O_RDWR
 *            none    nothing: stdin closed
 * -k N     open N ptys first and keep them, so the program's is pts/N
 * -c FD    close FD (1 or 2) in the program
 * -O UID   chown the pty's slave to UID before running the program
 * -U U:G[:E]  run the program as uid U, real gid G and effective gid E (default G),
 *          with no supplementary groups, after the pty is made
 * -n       exec the program instead of forking it, so its parent is runpty's
 * The program's exit status is runpty's; a signal that killed it kills runpty.
 */
#define _GNU_SOURCE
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

int main(int argc, char **argv)
{
	const char *mode = "rw";
	int closefd[4], nclose = 0, nofork = 0, skip = 0, opt;
	long chown_uid = -1;
	long uid = -1, gid = -1, egid = -1;

	while ((opt = getopt(argc, argv, "+m:k:c:O:U:n")) != -1) {
		switch (opt) {
		case 'm': mode = optarg; break;
		case 'c': if (nclose < 4) closefd[nclose++] = atoi(optarg); break;
		case 'O': chown_uid = atol(optarg); break;
		case 'U':
			if (sscanf(optarg, "%ld:%ld:%ld", &uid, &gid, &egid) < 2)
				die("-U");
			if (egid < 0)
				egid = gid;
			break;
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
	if (!strncmp(mode, "file:", 5)) {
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
		if (fd >= 0) {
			if (fd != 0 && dup2(fd, 0) < 0)
				die("dup2");
		} else {
			close(0);
		}
		for (int i = 0; i < nclose; i++)
			close(closefd[i]);
		if (uid >= 0) {
			if (setgroups(0, NULL) || setresgid(gid, egid, egid) || setresuid(uid, uid, uid))
				die("setuid");
		}
		execv(argv[optind], argv + optind);
		_exit(127);
	}
	int st;
	if (waitpid(pid, &st, 0) < 0)
		die("waitpid");
	if (WIFSIGNALED(st)) {
		signal(WTERMSIG(st), SIG_DFL);
		raise(WTERMSIG(st));
	}
	return WEXITSTATUS(st);
}
