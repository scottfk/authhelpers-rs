/*
 * pam_script.c - a PAM module for the differential tests that plays a script:
 * conversations of every shape, changes to PAM_USER, and any return code
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261211 - Turn "\\n" in a message's text into a newline - Claude - scottfk
 * 20261211 - Add env: the process's environment, to the trace - Claude - scottfk
 * 20261211 - Add session (open and close) and putenv, for pkexec - Claude - scottfk
 *
 * In a pam.d line: "auth required /tmp/pam_script.so FILE" (or account, or
 * session: opening plays FILE, closing writes "close" to the trace). FILE's
 * lines, in order:
 *   off TEXT | on TEXT | error TEXT | info TEXT | style N TEXT | null N
 *               one message (null: style N with a NULL text) in its own
 *               conversation call
 *   multi       the messages up to "end" in one conversation call
 *   count N     a conversation call with N info messages "m0", "m1", ...
 *   expect TEXT the last answer must be TEXT, or the module fails (PAM_AUTH_ERR)
 *   user NAME   set PAM_USER (NAME "-": NULL)
 *   env         write the process's environment to the trace, in order
 *   putenv NAME=VALUE | putenv NAME
 *               pam_putenv(): set (or, without "=", unset) a variable in PAM's
 *               environment
 *   return N    return N (default PAM_SUCCESS)
 * In a message's TEXT, "\\n" is a newline. Each conversation's return code and answers go to FILE.trace.
 */
#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char **environ;

static FILE *trace;

static int converse(pam_handle_t *pamh, int n, struct pam_message *m, char **last)
{
	const struct pam_conv *conv;
	struct pam_response *resp = NULL;
	const struct pam_message **pm = calloc(n > 0 ? n : 1, sizeof *pm);
	for (int i = 0; i < n; i++)
		pm[i] = &m[i];
	if (pam_get_item(pamh, PAM_CONV, (const void **)&conv) != PAM_SUCCESS)
		return PAM_CONV_ERR;
	int rc = conv->conv(n, pm, &resp, conv->appdata_ptr);
	fprintf(trace, "conv n=%d rc=%d", n, rc);
	if (resp) {
		for (int i = 0; i < n; i++) {
			fprintf(trace, " [%d:%s]", resp[i].resp_retcode, resp[i].resp ? resp[i].resp : "(null)");
			if (resp[i].resp) {
				free(*last);
				*last = strdup(resp[i].resp);
				free(resp[i].resp);
			}
		}
		free(resp);
	} else {
		fprintf(trace, " (no responses)");
	}
	fputc('\n', trace);
	fflush(trace);
	free(pm);
	return rc;
}

/* A copy of TEXT with each "\\n" a newline. */
static char *text_of(const char *t)
{
	char *r = malloc(strlen(t) + 1), *o = r;
	while (*t) {
		if (t[0] == '\\' && t[1] == 'n') {
			*o++ = '\n';
			t += 2;
		} else {
			*o++ = *t++;
		}
	}
	*o = 0;
	return r;
}

static int msg_of(const char *line, struct pam_message *m)
{
	static const struct { const char *k; int style; } kinds[] = {
		{ "off ", PAM_PROMPT_ECHO_OFF }, { "on ", PAM_PROMPT_ECHO_ON },
		{ "error ", PAM_ERROR_MSG }, { "info ", PAM_TEXT_INFO },
	};
	for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++)
		if (!strncmp(line, kinds[i].k, strlen(kinds[i].k))) {
			m->msg_style = kinds[i].style;
			m->msg = text_of(line + strlen(kinds[i].k));
			return 1;
		}
	if (!strncmp(line, "style ", 6)) {
		char *rest;
		m->msg_style = strtol(line + 6, &rest, 10);
		m->msg = text_of(*rest ? rest + 1 : "");
		return 1;
	}
	if (!strncmp(line, "null ", 5)) {
		m->msg_style = atoi(line + 5);
		m->msg = NULL;
		return 1;
	}
	return 0;
}

static int play(pam_handle_t *pamh, int argc, const char **argv)
{
	if (argc < 1)
		return PAM_SERVICE_ERR;
	FILE *f = fopen(argv[0], "r");
	if (!f)
		return PAM_SERVICE_ERR;
	char tpath[4096];
	snprintf(tpath, sizeof tpath, "%s.trace", argv[0]);
	trace = fopen(tpath, "a");
	if (!trace)
		trace = stderr;
	char line[8192], *last = NULL;
	int ret = PAM_SUCCESS;
	struct pam_message batch[64];
	int nb = 0, in_multi = 0;
	while (fgets(line, sizeof line, f)) {
		line[strcspn(line, "\n")] = 0;
		struct pam_message m;
		if (in_multi) {
			if (!strcmp(line, "end")) {
				converse(pamh, nb, batch, &last);
				in_multi = 0;
			} else if (nb < 64 && msg_of(line, &m)) {
				batch[nb++] = m;
			}
		} else if (!strcmp(line, "multi")) {
			in_multi = 1;
			nb = 0;
		} else if (msg_of(line, &m)) {
			converse(pamh, 1, &m, &last);
		} else if (!strncmp(line, "count ", 6)) {
			int n = atoi(line + 6);
			struct pam_message *ms = calloc(n > 0 ? n : 1, sizeof *ms);
			for (int i = 0; i < n; i++) {
				ms[i].msg_style = PAM_TEXT_INFO;
				char *t;
				if (asprintf(&t, "m%d", i) < 0)
					return PAM_BUF_ERR;
				ms[i].msg = t;
			}
			converse(pamh, n, ms, &last);
		} else if (!strncmp(line, "expect ", 7)) {
			if (!last || strcmp(last, line + 7)) {
				fprintf(trace, "expect failed\n");
				ret = PAM_AUTH_ERR;
				break;
			}
		} else if (!strncmp(line, "user ", 5)) {
			pam_set_item(pamh, PAM_USER, strcmp(line + 5, "-") ? line + 5 : NULL);
		} else if (!strcmp(line, "env")) {
			for (char **e = environ; e && *e; e++)
				fprintf(trace, "env %s\n", *e);
		} else if (!strncmp(line, "putenv ", 7)) {
			fprintf(trace, "putenv %d\n", pam_putenv(pamh, line + 7));
		} else if (!strncmp(line, "return ", 7)) {
			ret = atoi(line + 7);
		}
	}
	fclose(f);
	if (trace != stderr)
		fclose(trace);
	free(last);
	return ret;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)flags;
	return play(pamh, argc, argv);
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
}

int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)flags;
	return play(pamh, argc, argv);
}

int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)flags;
	return play(pamh, argc, argv);
}

int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags;
	char tpath[4096];
	if (argc < 1)
		return PAM_SERVICE_ERR;
	snprintf(tpath, sizeof tpath, "%s.trace", argv[0]);
	FILE *t = fopen(tpath, "a");
	if (t) {
		fprintf(t, "close\n");
		fclose(t);
	}
	return PAM_SUCCESS;
}
