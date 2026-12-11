/*
 * rawexec.c - exec a program with exactly the argument and environment lists
 * given, including ones no shell can make (no arguments at all, environment
 * entries without "=", the same variable twice), for the differential tests
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * Usage: rawexec [-c FD]... [-U U:G] ARGS ENV PROG
 *
 * ARGS and ENV are files of NUL-terminated strings: the program's argv and envp,
 * in order (an empty file: an empty list, so argc is 0). ENV "-": rawexec's own
 * environment. -c FD closes FD first (0, 1 or 2, say). -U U:G runs PROG as real
 * and effective uid U and gid G, with no supplementary groups. PROG is a path;
 * it is not looked up. If the exec fails, rawexec says why and exits 125.
 */
#define _GNU_SOURCE
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

/* The NUL-terminated strings of FILE, as a NULL-terminated list. */
static char **list_of(const char *file)
{
	FILE *f = fopen(file, "r");
	if (!f) {
		perror(file);
		exit(125);
	}
	char *data = NULL;
	size_t len = 0, cap = 0;
	int c;
	while ((c = getc(f)) != EOF) {
		if (len + 1 >= cap) {
			cap = cap ? cap * 2 : 4096;
			data = realloc(data, cap);
			if (!data)
				exit(125);
		}
		data[len++] = (char)c;
	}
	fclose(f);
	size_t n = 0;
	for (size_t i = 0; i < len; i++)
		n += data[i] == 0;
	char **list = calloc(n + 1, sizeof *list);
	if (!list)
		exit(125);
	size_t k = 0, start = 0;
	for (size_t i = 0; i < len; i++) {
		if (data[i] == 0) {
			list[k++] = data + start;
			start = i + 1;
		}
	}
	return list;
}

int main(int argc, char **argv)
{
	int closefd[8], nclose = 0, opt;
	long uid = -1, gid = -1;
	while ((opt = getopt(argc, argv, "+c:U:")) != -1) {
		if (opt == 'c' && nclose < 8)
			closefd[nclose++] = atoi(optarg);
		else if (opt == 'U' && sscanf(optarg, "%ld:%ld", &uid, &gid) == 2)
			continue;
		else {
			fprintf(stderr, "usage: rawexec [-c FD]... [-U U:G] ARGS ENV PROG\n");
			exit(125);
		}
	}
	if (argc - optind != 3) {
		fprintf(stderr, "usage: rawexec [-c FD]... [-U U:G] ARGS ENV PROG\n");
		exit(125);
	}
	char **args = list_of(argv[optind]);
	char **env = strcmp(argv[optind + 1], "-") ? list_of(argv[optind + 1]) : environ;
	const char *prog = argv[optind + 2];
	if (gid >= 0 && (setgroups(0, NULL) < 0 || setresgid(gid, gid, gid) < 0)) {
		perror("setresgid");
		exit(125);
	}
	if (uid >= 0 && setresuid(uid, uid, uid) < 0) {
		perror("setresuid");
		exit(125);
	}
	for (int i = 0; i < nclose; i++)
		close(closefd[i]);
	execve(prog, args, env);
	/* stderr may be closed; say it where it can be seen. */
	perror(prog);
	exit(125);
}
