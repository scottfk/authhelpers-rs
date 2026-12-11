/*
 * testagent.c - a polkit authentication agent for the differential tests: it
 * registers for its own process, asks polkitd for an action, and answers the
 * helper's prompts from a script, through libpolkit-agent-1's PolkitAgentSession
 * (which runs /usr/lib/polkit-1/polkit-agent-helper-1, as KDE's agent does)
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 * 20261211 - Add --serve PID and dismiss, for pkexec - Claude - scottfk
 *
 * Usage: testagent ACTION SCRIPT
 *        testagent --serve PID SCRIPT
 *
 * With --serve, it registers for process PID (one of the caller's own) instead,
 * creates /tmp/agent.ready once registered, answers one authentication, and
 * exits.
 *
 * SCRIPT's lines:
 *   identity ID    authenticate as the identity ID (unix-user:NAME); else the first
 *   respond TEXT   the answer to the next prompt (the rest of the line, maybe empty)
 *   cancel         cancel the session at the next prompt instead
 *   attempts N     start up to N sessions while they fail (default 1)
 *   dismiss        answer the authentication with polkit's Cancelled error
 *                  at once, as an agent does when the user closes its dialog
 *
 * What happens is written to stdout, one line per event; the cookie never is.
 */
#define POLKIT_AGENT_I_KNOW_API_IS_SUBJECT_TO_CHANGE
#include <polkitagent/polkitagent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char **script;
static int script_len, script_pos;
static const char *want_identity;
static int attempts = 1;
static GMainLoop *loop;
static int serve, dismiss;

static gboolean quit(gpointer data)
{
	(void)data;
	g_main_loop_quit(loop);
	return G_SOURCE_REMOVE;
}

static void out(const char *fmt, ...) G_GNUC_PRINTF(1, 2);
static void out(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	fflush(stdout);
}

typedef struct {
	PolkitAgentListener parent;
} TestListener;
typedef struct {
	PolkitAgentListenerClass parent_class;
} TestListenerClass;
G_DEFINE_TYPE(TestListener, test_listener, POLKIT_AGENT_TYPE_LISTENER)

typedef struct {
	GTask *task;
	PolkitIdentity *identity;
	char *cookie;
	int tries;
} Auth;

static void start_session(Auth *a);

static void on_request(PolkitAgentSession *s, const gchar *prompt, gboolean echo_on, gpointer data)
{
	(void)data;
	out("request echo=%d '%s'", echo_on, prompt);
	const char *line = script_pos < script_len ? script[script_pos++] : NULL;
	if (line && !strcmp(line, "cancel")) {
		out("cancelling");
		polkit_agent_session_cancel(s);
	} else {
		polkit_agent_session_response(s, line ? line + 8 : "");
	}
}

static void on_error(PolkitAgentSession *s, const gchar *text, gpointer data)
{
	(void)s; (void)data;
	out("error '%s'", text);
}

static void on_info(PolkitAgentSession *s, const gchar *text, gpointer data)
{
	(void)s; (void)data;
	out("info '%s'", text);
}

static void on_completed(PolkitAgentSession *s, gboolean gained, gpointer data)
{
	Auth *a = data;
	out("completed gained=%d", gained);
	g_object_unref(s);
	if (!gained && ++a->tries < attempts) {
		start_session(a);
		return;
	}
	g_task_return_boolean(a->task, TRUE);
	if (serve)
		g_timeout_add(300, quit, NULL);
	g_object_unref(a->task);
	g_object_unref(a->identity);
	g_free(a->cookie);
	g_free(a);
}

static void start_session(Auth *a)
{
	PolkitAgentSession *s = polkit_agent_session_new(a->identity, a->cookie);
	g_signal_connect(s, "request", G_CALLBACK(on_request), a);
	g_signal_connect(s, "show-error", G_CALLBACK(on_error), a);
	g_signal_connect(s, "show-info", G_CALLBACK(on_info), a);
	g_signal_connect(s, "completed", G_CALLBACK(on_completed), a);
	out("session %d", a->tries + 1);
	polkit_agent_session_initiate(s);
}

static void initiate(PolkitAgentListener *l, const gchar *action_id, const gchar *message,
		     const gchar *icon_name, PolkitDetails *details, const gchar *cookie, GList *identities,
		     GCancellable *cancellable, GAsyncReadyCallback callback, gpointer user_data)
{
	(void)icon_name; (void)details;
	out("begin %s '%s'", action_id, message);
	PolkitIdentity *pick = identities ? identities->data : NULL;
	for (GList *i = identities; i; i = i->next) {
		gchar *s = polkit_identity_to_string(i->data);
		out("identity %s", s);
		if (want_identity && !strcmp(s, want_identity))
			pick = i->data;
		g_free(s);
	}
	if (dismiss) {
		GTask *t = g_task_new(l, cancellable, callback, user_data);
		out("dismissing");
		g_task_return_new_error(t, POLKIT_ERROR, POLKIT_ERROR_CANCELLED, "Dismissed by the test");
		g_object_unref(t);
		g_timeout_add(300, quit, NULL);
		return;
	}
	Auth *a = g_new0(Auth, 1);
	a->task = g_task_new(l, cancellable, callback, user_data);
	a->identity = g_object_ref(pick);
	a->cookie = g_strdup(cookie);
	start_session(a);
}

static gboolean initiate_finish(PolkitAgentListener *l, GAsyncResult *res, GError **error)
{
	(void)l;
	return g_task_propagate_boolean(G_TASK(res), error);
}

static void test_listener_init(TestListener *self)
{
	(void)self;
}

static void test_listener_class_init(TestListenerClass *k)
{
	PolkitAgentListenerClass *lk = POLKIT_AGENT_LISTENER_CLASS(k);
	lk->initiate_authentication = initiate;
	lk->initiate_authentication_finish = initiate_finish;
}

static void checked(GObject *src, GAsyncResult *res, gpointer data)
{
	(void)data;
	GError *error = NULL;
	PolkitAuthorizationResult *r = polkit_authority_check_authorization_finish(POLKIT_AUTHORITY(src), res, &error);
	if (!r) {
		out("check failed: %s", error->message);
		g_error_free(error);
	} else {
		out("result authorized=%d challenge=%d", polkit_authorization_result_get_is_authorized(r),
		    polkit_authorization_result_get_is_challenge(r));
		g_object_unref(r);
	}
	g_main_loop_quit(loop);
}

int main(int argc, char **argv)
{
	pid_t pid = getpid();
	if (argc == 4 && !strcmp(argv[1], "--serve")) {
		serve = 1;
		pid = atoi(argv[2]);
		argv++;
		argc--;
	}
	if (argc != 3) {
		fprintf(stderr, "usage: testagent ACTION SCRIPT | --serve PID SCRIPT\n");
		return 2;
	}
	gchar *text = NULL;
	if (!g_file_get_contents(argv[2], &text, NULL, NULL)) {
		fprintf(stderr, "testagent: can't read %s\n", argv[2]);
		return 2;
	}
	gchar **lines = g_strsplit(text, "\n", -1);
	script = g_new0(char *, g_strv_length(lines) + 1);
	for (gchar **l = lines; *l; l++) {
		if (g_str_has_prefix(*l, "identity "))
			want_identity = *l + 9;
		else if (!strcmp(*l, "dismiss"))
			dismiss = 1;
		else if (g_str_has_prefix(*l, "attempts "))
			attempts = atoi(*l + 9);
		else if (g_str_has_prefix(*l, "respond ") || !strcmp(*l, "respond") || !strcmp(*l, "cancel"))
			script[script_len++] = !strcmp(*l, "respond") ? "respond " : *l;
	}

	loop = g_main_loop_new(NULL, FALSE);
	GError *error = NULL;
	PolkitSubject *subject = polkit_unix_process_new_for_owner(pid, 0, getuid());
	PolkitAgentListener *listener = g_object_new(test_listener_get_type(), NULL);
	gpointer handle = polkit_agent_listener_register(listener, POLKIT_AGENT_REGISTER_FLAGS_NONE, subject,
							 "/org/authhelpers/TestAgent", NULL, &error);
	if (!handle) {
		out("register failed: %s", error->message);
		return 1;
	}
	if (serve) {
		out("registered");
		g_file_set_contents("/tmp/agent.ready", "", 0, NULL);
		g_main_loop_run(loop);
		polkit_agent_listener_unregister(handle);
		return 0;
	}
	PolkitAuthority *authority = polkit_authority_get_sync(NULL, &error);
	if (!authority) {
		out("authority: %s", error->message);
		return 1;
	}
	polkit_authority_check_authorization(authority, subject, argv[1], NULL,
					     POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION, NULL, checked,
					     NULL);
	g_main_loop_run(loop);
	polkit_agent_listener_unregister(handle);
	return 0;
}
