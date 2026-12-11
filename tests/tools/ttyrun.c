/*
 * ttyrun.c - run a program on a new controlling terminal and play a script at
 * it, as a user at a terminal would, for the differential tests
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261211 - Add noecho: wait for a hidden prompt to be reading - Claude - scottfk
 *
 * Usage: ttyrun [-U U:G] [-s SCRIPT] [-d] -- PROG ARGS...
 *
 * The program runs in a new session with a new pty's slave as its controlling
 * terminal and its stdin, stdout and stderr, as real and effective uid U and gid
 * G (with no supplementary groups) if -U is given. ttyrun copies everything the
 * terminal shows to its own stdout, and plays SCRIPT's lines in order:
 *   expect TEXT   wait (up to 10 s) until the output since the last expect
 *                 contains TEXT; if it never does, write "[ttyrun: timeout
 *                 waiting for TEXT]" and stop playing
 *   noecho        wait (up to 10 s) until the terminal's echo is off, as a
 *                 program turns it off to read a password; typing before then
 *                 is lost to its TCSAFLUSH
 *   send TEXT     type TEXT and Enter
 *   eof           type the terminal's EOF character (^D)
 *   intr          type ^C
 *   wait MS       wait MS milliseconds, copying output
 * Then it copies output until the terminal closes, and writes "[exit N]" or
 * "[signal N]" for how the program ended. -d: the program is orphaned before
 * it starts (its first parent exits), so its parent is pid 1 (in a pid
 * namespace, its init); ttyrun writes "[detached]" instead of how it ended.
 * ttyrun's own exit status is 0, or 125 if it failed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int master = -1;
static char seen[1 << 16];
static size_t nseen;

static void die(const char *what)
{
	perror(what);
	exit(125);
}

static long long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* Copies output for up to ms milliseconds (-1: until the terminal closes, or
 * until want shows up). Returns 1 if want was seen, 0 on timeout, -1 on close. */
static int pump(long long ms, const char *want)
{
	long long end = ms < 0 ? -1 : now_ms() + ms;
	for (;;) {
		if (want && memmem(seen, nseen, want, strlen(want)))
			return 1;
		long long left = end < 0 ? -1 : end - now_ms();
		if (end >= 0 && left <= 0)
			return 0;
		struct pollfd p = { master, POLLIN, 0 };
		int r = poll(&p, 1, left < 0 ? -1 : (int)left);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			die("poll");
		}
		if (r == 0)
			continue;
		char buf[4096];
		ssize_t n = read(master, buf, sizeof buf);
		if (n <= 0)
			return -1;
		fwrite(buf, 1, n, stdout);
		fflush(stdout);
		if (nseen + n > sizeof seen)
			nseen = 0;
		memcpy(seen + nseen, buf, n);
		nseen += n;
	}
}

static void type(const char *s, size_t n)
{
	while (n > 0) {
		ssize_t w = write(master, s, n);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			die("write");
		}
		s += w;
		n -= w;
	}
}

int main(int argc, char **argv)
{
	long uid = -1, gid = -1;
	const char *script = NULL;
	int detach = 0, opt;
	while ((opt = getopt(argc, argv, "+U:s:d")) != -1) {
		switch (opt) {
		case 'U':
			if (sscanf(optarg, "%ld:%ld", &uid, &gid) != 2)
				die("-U");
			break;
		case 's':
			script = optarg;
			break;
		case 'd':
			detach = 1;
			break;
		default:
			exit(125);
		}
	}
	if (optind >= argc) {
		fprintf(stderr, "usage: ttyrun [-U U:G] [-s SCRIPT] [-d] -- PROG ARGS...\n");
		exit(125);
	}
	int slave;
	if (openpty(&master, &slave, NULL, NULL, NULL) < 0)
		die("openpty");
	pid_t pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0) {
		close(master);
		if (detach) {
			/* Orphaned first: the program is its own session's leader,
			 * so its first parent's exit hangs nothing up. */
			pid_t prog = fork();
			if (prog < 0)
				die("fork");
			if (prog > 0)
				_exit(0);
			while (getppid() != 1)
				usleep(1000);
		}
		if (setsid() < 0)
			die("setsid");
		if (ioctl(slave, TIOCSCTTY, 0) < 0)
			die("TIOCSCTTY");
		dup2(slave, 0);
		dup2(slave, 1);
		dup2(slave, 2);
		if (slave > 2)
			close(slave);
		if (gid >= 0 && (setgroups(0, NULL) < 0 || setresgid(gid, gid, gid) < 0))
			die("setresgid");
		if (uid >= 0 && setresuid(uid, uid, uid) < 0)
			die("setresuid");
		execvp(argv[optind], argv + optind);
		die(argv[optind]);
	}
	close(slave);

	FILE *f = script ? fopen(script, "r") : NULL;
	if (script && !f)
		die(script);
	char line[4096];
	while (f && fgets(line, sizeof line, f)) {
		line[strcspn(line, "\n")] = 0;
		if (!strncmp(line, "expect ", 7)) {
			int r = pump(10000, line + 7);
			nseen = 0;
			if (r != 1) {
				printf("[ttyrun: %s waiting for %s]\n", r == 0 ? "timeout" : "closed", line + 7);
				break;
			}
		} else if (!strncmp(line, "send ", 5) || !strcmp(line, "send")) {
			const char *t = line[4] ? line + 5 : "";
			type(t, strlen(t));
			type("\r", 1);
		} else if (!strcmp(line, "noecho")) {
			struct termios t;
			int i;
			for (i = 0; i < 1000; i++) {
				if (tcgetattr(master, &t) == 0 && !(t.c_lflag & ECHO))
					break;
				pump(10, NULL);
			}
			if (i == 1000) {
				printf("[ttyrun: echo stayed on]\n");
				break;
			}
			/* The flush comes with the change: let it finish. */
			pump(20, NULL);
		} else if (!strcmp(line, "eof")) {
			type("\004", 1);
		} else if (!strcmp(line, "intr")) {
			type("\003", 1);
		} else if (!strncmp(line, "wait ", 5)) {
			pump(atol(line + 5), NULL);
		}
	}
	if (f)
		fclose(f);
	pump(-1, NULL);

	int st;
	if (waitpid(pid, &st, 0) < 0)
		die("waitpid");
	if (detach)
		printf("[detached]\n");
	else if (WIFEXITED(st))
		printf("[exit %d]\n", WEXITSTATUS(st));
	else
		printf("[signal %d]\n", WTERMSIG(st));
	return 0;
}
