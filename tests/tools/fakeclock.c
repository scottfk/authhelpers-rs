/*
 * fakeclock.c - a preloaded gettimeofday() that advances by a fixed step per call,
 * so the C reference and the port record the same times
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261211 - Start 123456 microseconds into the second, so a lost tv_usec shows - Claude - scottfk
 *
 * FAKECLOCK_START: the first call's time, in seconds (default 1700000000), plus
 *   123456 microseconds.
 * FAKECLOCK_STEP: microseconds added at each later call (default 1234).
 */
#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/time.h>

static long long now_us = -1;
static long long step = 1234;

static long long env_ll(const char *name, long long def)
{
	const char *s = getenv(name);
	return s && *s ? strtoll(s, NULL, 10) : def;
}

int gettimeofday(struct timeval *restrict tv, void *restrict tz)
{
	(void)tz;
	if (now_us < 0) {
		now_us = env_ll("FAKECLOCK_START", 1700000000) * 1000000LL + 123456;
		step = env_ll("FAKECLOCK_STEP", 1234);
	} else {
		now_us += step;
	}
	tv->tv_sec = now_us / 1000000;
	tv->tv_usec = now_us % 1000000;
	return 0;
}
