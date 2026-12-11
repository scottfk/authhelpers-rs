/*
 * fakeclock.c - a preloaded clock: gettimeofday() advances by a fixed step per call,
 * so the C reference and the port record the same times
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261211 - Start 123456 microseconds into the second, so a lost tv_usec shows - Claude - scottfk
 * 20261211 - Add time() and sleep() (which returns at once and is logged) - Claude - scottfk
 *
 * FAKECLOCK_START: the first call's time, in seconds (default 1700000000), plus
 *   123456 microseconds.
 * FAKECLOCK_STEP: microseconds gettimeofday() adds at each later call (default 1234).
 * FAKECLOCK_LOG: a file each sleep() call is noted in ("sleep N"), if set.
 *
 * time() gives the current second without advancing; sleep(N) advances N seconds.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static long long now_us = -1;
static long long step = 1234;
static int started;

static long long env_ll(const char *name, long long def)
{
	const char *s = getenv(name);
	return s && *s ? strtoll(s, NULL, 10) : def;
}

static void start(void)
{
	if (!started) {
		started = 1;
		now_us = env_ll("FAKECLOCK_START", 1700000000) * 1000000LL + 123456;
		step = env_ll("FAKECLOCK_STEP", 1234);
	}
}

int gettimeofday(struct timeval *restrict tv, void *restrict tz)
{
	(void)tz;
	static int first = 1;
	start();
	if (!first)
		now_us += step;
	first = 0;
	tv->tv_sec = now_us / 1000000;
	tv->tv_usec = now_us % 1000000;
	return 0;
}

time_t time(time_t *t)
{
	start();
	time_t s = now_us / 1000000;
	if (t)
		*t = s;
	return s;
}

unsigned int sleep(unsigned int seconds)
{
	start();
	now_us += (long long)seconds * 1000000;
	const char *log = getenv("FAKECLOCK_LOG");
	if (log && *log) {
		char line[32];
		int n = snprintf(line, sizeof line, "sleep %u\n", seconds);
		int fd = open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
		if (fd >= 0) {
			if (write(fd, line, n) < 0) {
			}
			close(fd);
		}
	}
	return 0;
}
