/*
 * sockact.c - a minimal socket activator, as systemd's polkit-agent-helper.socket
 * (Accept=yes) runs the helper: listen on PATH, and for each connection run
 * PROG ARGS with the connection as stdin and stdout
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * Usage: sockact PATH PROG ARGS...
 * Returns once PATH is listening; a child serves connections, one at a time.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: sockact PATH PROG ARGS...\n");
		return 2;
	}
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	strncpy(a.sun_path, argv[1], sizeof a.sun_path - 1);
	unlink(argv[1]);
	if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8) || chmod(argv[1], 0666)) {
		perror("sockact");
		return 1;
	}
	if (fork() != 0)
		return 0;
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0)
			continue;
		pid_t p = fork();
		if (p == 0) {
			dup2(c, 0);
			dup2(c, 1);
			if (c > 1)
				close(c);
			execv(argv[2], argv + 2);
			_exit(127);
		}
		close(c);
		waitpid(p, NULL, 0);
	}
}
