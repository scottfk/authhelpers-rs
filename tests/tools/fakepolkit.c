/*
 * fakepolkit.c - a polkitd that answers oddly, for the differential tests: it
 * owns org.freedesktop.PolicyKit1 on the system bus and answers what pkexec and
 * polkit-agent-helper-1 ask the way /tmp/fake.mode says, logging each call
 *
 * 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
 *
 * /tmp/fake.mode's lines, KEY VALUE (missing keys: the usual answer):
 *   enum    ok | error | empty | odd | wrongtype
 *             EnumerateActions: the usual test actions, a D-Bus error, none,
 *             odd ones (empty and huge annotations, two actions for one path,
 *             a path annotation on the generic action), or a reply of the wrong
 *             type
 *   check   yes | no | challenge | dismissed | both | dismissed_yes | error |
 *           wrongtype | odd_details | twice_challenge_then_yes
 *             CheckAuthorization's answer: (authorized, challenge, details)
 *   register  ok | error
 *             RegisterAuthenticationAgent(WithOptions)
 *   response  ok | error | wrongtype
 *             AuthenticationAgentResponse2/3
 * Each call is written to stdout as one line: the method and its arguments
 * (GVariant text, with the subject's pid and start time blanked).
 */
#include <gio/gio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *xml =
	"<node><interface name='org.freedesktop.PolicyKit1.Authority'>"
	"<method name='EnumerateActions'><arg type='s' direction='in'/>"
	"<arg type='a(ssssssuuua{ss})' direction='out'/></method>"
	"<method name='CheckAuthorization'><arg type='(sa{sv})' direction='in'/><arg type='s' direction='in'/>"
	"<arg type='a{ss}' direction='in'/><arg type='u' direction='in'/><arg type='s' direction='in'/>"
	"<arg type='(bba{ss})' direction='out'/></method>"
	"<method name='CancelCheckAuthorization'><arg type='s' direction='in'/></method>"
	"<method name='RegisterAuthenticationAgent'><arg type='(sa{sv})' direction='in'/>"
	"<arg type='s' direction='in'/><arg type='s' direction='in'/></method>"
	"<method name='RegisterAuthenticationAgentWithOptions'><arg type='(sa{sv})' direction='in'/>"
	"<arg type='s' direction='in'/><arg type='s' direction='in'/><arg type='a{sv}' direction='in'/></method>"
	"<method name='UnregisterAuthenticationAgent'><arg type='(sa{sv})' direction='in'/>"
	"<arg type='s' direction='in'/></method>"
	"<method name='AuthenticationAgentResponse2'><arg type='u' direction='in'/><arg type='s' direction='in'/>"
	"<arg type='(sa{sv})' direction='in'/></method>"
	"<method name='AuthenticationAgentResponse3'><arg type='u' direction='in'/><arg type='s' direction='in'/>"
	"<arg type='(sa{sv})' direction='in'/><arg type='(sa{sv})' direction='in'/></method>"
	"<property name='BackendName' type='s' access='read'/>"
	"<property name='BackendVersion' type='s' access='read'/>"
	"<property name='BackendFeatures' type='u' access='read'/>"
	"</interface></node>";

static GHashTable *mode;
static int checks;

static const char *mode_of(const char *key)
{
	const char *v = g_hash_table_lookup(mode, key);
	return v ? v : "ok";
}

static void load_mode(void)
{
	mode = g_hash_table_new(g_str_hash, g_str_equal);
	gchar *text = NULL;
	if (!g_file_get_contents("/tmp/fake.mode", &text, NULL, NULL))
		return;
	for (gchar **l = g_strsplit(text, "\n", -1); *l; l++) {
		gchar **kv = g_strsplit(*l, " ", 2);
		if (kv[0] && kv[1])
			g_hash_table_insert(mode, kv[0], kv[1]);
	}
}

/* The call, with "pid": <uint32 N> and "start-time": <uint64 N> blanked. */
static void log_call(const char *method, GVariant *params)
{
	gchar *s = g_variant_print(params, TRUE);
	GRegex *re = g_regex_new("('(pid|start-time|pidfd)': <(uint32|uint64|int32|handle) )[0-9]+>", 0, 0, NULL);
	gchar *t = g_regex_replace(re, s, -1, 0, "\\1N>", 0, NULL);
	printf("%s %s\n", method, t);
	fflush(stdout);
	g_free(t);
	g_free(s);
	g_regex_unref(re);
}

static GVariant *action(const char *id, const char *path, const char *argv1, const char *gui, const char *def)
{
	GVariantBuilder ann;
	g_variant_builder_init(&ann, G_VARIANT_TYPE("a{ss}"));
	if (path)
		g_variant_builder_add(&ann, "{ss}", "org.freedesktop.policykit.exec.path", path);
	if (argv1)
		g_variant_builder_add(&ann, "{ss}", "org.freedesktop.policykit.exec.argv1", argv1);
	if (gui)
		g_variant_builder_add(&ann, "{ss}", "org.freedesktop.policykit.exec.allow_gui", gui);
	(void)def;
	return g_variant_new("(ssssssuuua{ss})", id, "Description", "Message", "vendor", "https://example.org",
			     "icon", 2, 2, 2, &ann);
}

static GVariant *actions(void)
{
	const char *m = mode_of("enum");
	GVariantBuilder b;
	g_variant_builder_init(&b, G_VARIANT_TYPE("a(ssssssuuua{ss})"));
	if (!strcmp(m, "empty"))
		return g_variant_new("(@a(ssssssuuua{ss}))", g_variant_builder_end(&b));
	g_variant_builder_add_value(&b, action("org.freedesktop.policykit.exec", NULL, NULL, NULL, NULL));
	if (!strcmp(m, "odd")) {
		gchar *big = g_strnfill(70000, 'g');
		/* An empty path; one action for /tmp/free with an empty argv1, then
		 * the real one; a huge GUI annotation; the generic action again, now
		 * with a path. */
		g_variant_builder_add_value(&b, action("org.test.emptypath", "", NULL, NULL, NULL));
		g_variant_builder_add_value(&b, action("org.test.free.argv1empty", "/tmp/free", "", NULL, NULL));
		g_variant_builder_add_value(&b, action("org.test.free", "/tmp/free", NULL, big, NULL));
		g_variant_builder_add_value(&b, action("org.test.free.second", "/tmp/free", NULL, "", NULL));
		g_variant_builder_add_value(&b, action("org.freedesktop.policykit.exec", "/tmp/show", NULL, NULL, NULL));
		g_variant_builder_add_value(&b, action("", "/tmp/gui", NULL, "1", NULL));
		g_free(big);
	} else {
		g_variant_builder_add_value(&b, action("org.test.free", "/tmp/free", NULL, NULL, NULL));
		g_variant_builder_add_value(&b, action("org.test.gui", "/tmp/gui", NULL, "true", NULL));
	}
	return g_variant_new("(@a(ssssssuuua{ss}))", g_variant_builder_end(&b));
}

static GVariant *result(gboolean authorized, gboolean challenge, const char *k1, const char *v1)
{
	GVariantBuilder d;
	g_variant_builder_init(&d, G_VARIANT_TYPE("a{ss}"));
	if (k1)
		g_variant_builder_add(&d, "{ss}", k1, v1);
	return g_variant_new("((bba{ss}))", authorized, challenge, &d);
}

static void call(GDBusConnection *c, const gchar *sender, const gchar *path, const gchar *iface,
		 const gchar *method, GVariant *params, GDBusMethodInvocation *inv, gpointer data)
{
	(void)c; (void)sender; (void)path; (void)iface; (void)data;
	log_call(method, params);
	const char *m;
	if (!strcmp(method, "EnumerateActions")) {
		m = mode_of("enum");
		if (!strcmp(m, "error"))
			g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.PolicyKit1.Error.Failed",
								   "Enumeration refused by the test");
		else if (!strcmp(m, "wrongtype"))
			g_dbus_method_invocation_return_value(inv, g_variant_new("(s)", "nonsense"));
		else
			g_dbus_method_invocation_return_value(inv, actions());
	} else if (!strcmp(method, "CheckAuthorization")) {
		m = mode_of("check");
		checks++;
		if (!strcmp(m, "ok") || !strcmp(m, "yes"))
			g_dbus_method_invocation_return_value(inv, result(TRUE, FALSE, NULL, NULL));
		else if (!strcmp(m, "no"))
			g_dbus_method_invocation_return_value(inv, result(FALSE, FALSE, NULL, NULL));
		else if (!strcmp(m, "challenge"))
			g_dbus_method_invocation_return_value(inv, result(FALSE, TRUE, NULL, NULL));
		else if (!strcmp(m, "dismissed"))
			g_dbus_method_invocation_return_value(inv, result(FALSE, FALSE, "polkit.dismissed", "true"));
		else if (!strcmp(m, "dismissed_yes"))
			g_dbus_method_invocation_return_value(inv, result(TRUE, FALSE, "polkit.dismissed", "true"));
		else if (!strcmp(m, "both"))
			g_dbus_method_invocation_return_value(inv, result(TRUE, TRUE, NULL, NULL));
		else if (!strcmp(m, "odd_details"))
			g_dbus_method_invocation_return_value(inv, result(FALSE, FALSE, "polkit.dismissed", "false"));
		else if (!strcmp(m, "twice_challenge_then_yes"))
			g_dbus_method_invocation_return_value(inv, result(checks > 2, checks <= 2, NULL, NULL));
		else if (!strcmp(m, "wrongtype"))
			g_dbus_method_invocation_return_value(inv, g_variant_new("(b)", TRUE));
		else
			g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.PolicyKit1.Error.Failed",
								   "Check refused by the test");
	} else if (g_str_has_prefix(method, "RegisterAuthenticationAgent")) {
		if (!strcmp(mode_of("register"), "error"))
			g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.PolicyKit1.Error.Failed",
								   "Registration refused by the test");
		else
			g_dbus_method_invocation_return_value(inv, NULL);
	} else if (g_str_has_prefix(method, "AuthenticationAgentResponse")) {
		m = mode_of("response");
		if (!strcmp(m, "error"))
			g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.PolicyKit1.Error.Failed",
								   "Response refused by the test");
		else if (!strcmp(m, "wrongtype"))
			g_dbus_method_invocation_return_value(inv, g_variant_new("(s)", "nonsense"));
		else
			g_dbus_method_invocation_return_value(inv, NULL);
	} else {
		g_dbus_method_invocation_return_value(inv, NULL);
	}
}

static GVariant *get_property(GDBusConnection *c, const gchar *sender, const gchar *path, const gchar *iface,
			      const gchar *prop, GError **error, gpointer data)
{
	(void)c; (void)sender; (void)path; (void)iface; (void)error; (void)data;
	if (!strcmp(prop, "BackendFeatures"))
		return g_variant_new_uint32(1);
	return g_variant_new_string(!strcmp(prop, "BackendName") ? "fake" : "1");
}

static const GDBusInterfaceVTable vtable = { call, get_property, NULL, { 0 } };

static void on_bus(GDBusConnection *c, const gchar *name, gpointer data)
{
	(void)name;
	GDBusNodeInfo *info = data;
	g_dbus_connection_register_object(c, "/org/freedesktop/PolicyKit1/Authority", info->interfaces[0], &vtable,
					  NULL, NULL, NULL);
}

int main(void)
{
	load_mode();
	GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(xml, NULL);
	g_bus_own_name(G_BUS_TYPE_SYSTEM, "org.freedesktop.PolicyKit1", G_BUS_NAME_OWNER_FLAGS_NONE, on_bus, NULL,
		       NULL, info, NULL);
	g_main_loop_run(g_main_loop_new(NULL, FALSE));
	return 0;
}
