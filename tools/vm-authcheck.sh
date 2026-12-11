#!/bin/bash
# vm-authcheck.sh - the setuid tier, run as root on the test VM: the four programs
# installed setuid and setgid as Gentoo installs them, run by an unprivileged user
# against the real system bus, polkitd, PAM stack and utmp.
#
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# Usage (as root, from the directory holding this script and tests/tools/*.c):
#   vm-authcheck.sh setup          a test user (authtest, random password kept in
#                                  /root/authtest.pw), a test action and rule, the
#                                  test tools built, dbus started
#   vm-authcheck.sh run LABEL [DIR]
#                                  run every scenario into /root/authcheck-LABEL;
#                                  with DIR, its pkexec, polkit-agent-helper-1,
#                                  unix_chkpwd and utempter are bind-mounted over
#                                  the installed ones first (and unmounted after)
#   vm-authcheck.sh cleanup        undo setup
# Compare two runs with: diff -r /root/authcheck-c /root/authcheck-rust

set -u
here=$(cd "$(dirname "$0")/.." && pwd)
# Where the test user can run them (not under /root, which is 0700).
tools=/usr/local/libexec/authcheck
user=authtest
pwfile=/root/authtest.pw

PKEXEC=/usr/bin/pkexec
HELPER=/usr/lib/polkit-1/polkit-agent-helper-1
CHKPWD=/sbin/unix_chkpwd
UTEMPTER=/usr/lib64/misc/utempter/utempter

die() { echo "vm-authcheck: $*" >&2; exit 1; }

setup() {
	id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user" || die "useradd"
	if [ ! -s "$pwfile" ]; then
		(umask 077; head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$pwfile")
	fi
	# A hash, not the password: chpasswd would put it through PAM's quality check.
	echo "$user:$(openssl passwd -6 -stdin < "$pwfile")" | chpasswd -e || die "chpasswd"
	mkdir -p /usr/share/polkit-1/actions /etc/polkit-1/rules.d
	cat > /usr/share/polkit-1/actions/org.authhelpers.vmtest.policy <<'POLICY'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="org.authhelpers.vmtest.self">
    <description>Test as yourself</description>
    <message>Authentication is needed to test as yourself</message>
    <defaults><allow_any>auth_self</allow_any><allow_inactive>auth_self</allow_inactive><allow_active>auth_self</allow_active></defaults>
  </action>
  <action id="org.authhelpers.vmtest.admin">
    <description>Test as an administrator</description>
    <message>Authentication is needed to test as an administrator</message>
    <defaults><allow_any>auth_admin</allow_any><allow_inactive>auth_admin</allow_inactive><allow_active>auth_admin</allow_active></defaults>
  </action>
</policyconfig>
POLICY
	# authtest is an administrator, for these tests only.
	cat > /etc/polkit-1/rules.d/10-authtest.rules <<'RULES'
polkit.addAdminRule(function(action, subject) {
    if (subject.user == "authtest")
        return ["unix-user:authtest"];
    return null;
});
RULES
	mkdir -p "$tools"
	cc -O2 -o "$tools/runpty" "$here/tests/tools/runpty.c" || die "runpty"
	cc -O2 -o "$tools/ttyrun" "$here/tests/tools/ttyrun.c" || die "ttyrun"
	cc -O2 -o "$tools/testagent" "$here/tests/tools/testagent.c" \
		$(pkg-config --cflags --libs polkit-agent-1) || die "testagent"
	rc-service dbus start >/dev/null 2>&1 || rc-service dbus status >/dev/null || die "dbus"
	# Start polkitd now (D-Bus activation), not during the first run.
	dbus-send --system --print-reply --dest=org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority \
		org.freedesktop.DBus.Peer.Ping >/dev/null || die "polkitd"
	echo "setup done"
}

cleanup() {
	userdel -r "$user" 2>/dev/null
	rm -f "$pwfile" /usr/share/polkit-1/actions/org.authhelpers.vmtest.policy \
		/etc/polkit-1/rules.d/10-authtest.rules
	rm -rf "$tools"
	echo "cleanup done"
}

# The system log since line $1 of /var/log/everything/current (metalog), without
# times and pids, for lines about the programs.
syslog_since() {
	tail -n +"$(( $1 + 1 ))" /var/log/everything/current 2>/dev/null |
		grep -E 'pkexec|polkit|unix_chkpwd|pam_unix|utempter' |
		sed -E 's/^[A-Z][a-z]{2} [ 0-9]{2} [0-9:]{8} //; s/\[[0-9]+\]/[PID]/g; s/unix-process:[0-9]+:[0-9]+/unix-process:PID:T/g'
}
log_lines() { wc -l < /var/log/everything/current 2>/dev/null || echo 0; }

# Runs scenario NAME (a shell function) with its output and the syslog it caused
# into $out/NAME.
scenario() {
	local name=$1 before
	shift
	before=$(log_lines)
	"$@" > "$out/$name" 2>&1
	echo "[status $?]" >> "$out/$name"
	sleep 1
	echo "--- syslog" >> "$out/$name"
	syslog_since "$before" >> "$out/$name"
	sed -i -E 's#/dev/pts/[0-9]+#/dev/pts/N#g; s#pts/[0-9]+#pts/N#g; s#(pipe|socket):\[[0-9]+\]#\1:[N]#g; s#/proc/[0-9]+/#/proc/PID/#g' "$out/$name"
}

uid_of() { id -u "$user"; }
gid_of() { id -g "$user"; }
# Runs a command as the test user (no supplementary groups), with this stdin.
as_user() { "$tools/runpty" -m keep -U "$(uid_of):$(gid_of)" -- "$@"; }

# --- utempter: add and remove a record for the user's pty
ut_add_del() {
	local u g w0
	u=$(uid_of); g=$(gid_of)
	w0=$(utmpdump /var/log/wtmp 2>/dev/null | grep -c vmhost.example)
	"$tools/runpty" -O "$u" -U "$u:$g" -- /bin/sh -c "$UTEMPTER add vmhost.example; echo add=\$?; \
		utmpdump /run/utmp 2>/dev/null | grep -c vmhost.example; $UTEMPTER del; echo del=\$?; \
		utmpdump /run/utmp 2>/dev/null | grep vmhost.example | cut -c1-60 | sed -E 's/\\[[0-9]+\\]/[PID]/'"
	echo "wtmp records added: $(( $(utmpdump /var/log/wtmp 2>/dev/null | grep -c vmhost.example) - w0 ))"
}
ut_misuse() {
	local u g
	u=$(uid_of); g=$(gid_of)
	"$tools/runpty" -m null -U "$u:$g" -- "$UTEMPTER" add x; echo "not a pty: $?"
	"$tools/runpty" -U "$u:$g" -- "$UTEMPTER" add x; echo "someone else's pty: $?"
	"$tools/runpty" -O "$u" -U "$u:$g" -- "$UTEMPTER" frob; echo "bad op: $?"
}

# --- unix_chkpwd: as pam_unix runs it, for the user and for others
chk() { # USER PASSWORD [AS]
	local as=${3:-$user}
	printf '%s\0' "$2" | "$tools/runpty" -m keep -U "$(id -u "$as"):$(id -g "$as")" -- "$CHKPWD" "$1" nullok
	echo "chkpwd $1 as $as: $?"
}
chk_all() {
	local pw
	pw=$(cat "$pwfile")
	chk "$user" "$pw"
	chk "$user" "wrong-$pw"
	chk "$user" ""
	chk root "anything"
	printf '%s\0' "$pw" | "$CHKPWD" "$user" nullok; echo "as root: $?"
	as_user "$CHKPWD" "$user" chkexpiry; echo "chkexpiry: $?"
	as_user "$CHKPWD"; echo "no args: $?"
}

# --- polkit-agent-helper-1, through a real agent (as KDE's) and the real polkitd
agent() { # ACTION RESPONSE...
	local action=$1 s
	shift
	s=/tmp/authcheck-agent.script
	rm -f "$s"
	# Written before it's the user's: root may not write a file of another
	# user's in /tmp (fs.protected_regular).
	for r in "$@"; do echo "respond $r"; done > "$s"
	chown "$user" "$s"
	as_user "$tools/testagent" "org.authhelpers.vmtest.$action" "$s"
	rm -f "$s"
}
agent_all() {
	local pw
	pw=$(cat "$pwfile")
	agent self "$pw"
	agent self "wrong"
	agent admin "$pw"
	agent admin ""
}
helper_direct() {
	echo cookie | as_user "$HELPER" "$user"; echo "bad cookie: $?"
	as_user "$HELPER" </dev/null; echo "no user: $?"
}

# --- pkexec, by the user at a terminal, with its own text agent
pk() { # SCRIPT ARGS...
	local s=$1
	shift
	"$tools/ttyrun" -U "$(uid_of):$(gid_of)" -s "$s" -- /bin/sh -c 'cd /tmp; pkexec "$@"; echo "[pkexec $?]"' sh "$@" |
		tr -d '\r'
}
pk_all() {
	local s ok wrong pw
	pw=$(cat "$pwfile")
	ok=$(mktemp); wrong=$(mktemp)
	printf 'expect Password: \nnoecho\nsend %s\n' "$pw" > "$ok"
	printf 'expect Password: \nnoecho\nsend wrong\n' > "$wrong"
	echo "== id as root"; pk "$ok" /usr/bin/id
	echo "== wrong password"; pk "$wrong" /usr/bin/id
	echo "== as nobody"; pk "$ok" --user nobody /usr/bin/id
	echo "== what the program gets"
	pk "$ok" /bin/sh -c 'grep -E "^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp|Sig(Blk|Ign)):" /proc/self/status; env | grep -v "^PWD=\|^SHLVL=\|^_=" | sort; umask; ls -l /proc/self/fd | awk "NR>1 {print \$9, \$10, \$11}"'
	echo "== keep cwd"; pk "$ok" --keep-cwd /bin/pwd
	echo "== no terminal"
	as_user setsid -w "$PKEXEC" /usr/bin/id </dev/null 2>&1; echo "[pkexec $?]"
	echo "== disabled agent"
	as_user setsid -w "$PKEXEC" --disable-internal-agent /usr/bin/id </dev/null 2>&1; echo "[pkexec $?]"
	echo "== version"; as_user "$PKEXEC" --version
	rm -f "$ok" "$wrong"
}

mount_rust() {
	local dir=$1
	for f in pkexec polkit-agent-helper-1 unix_chkpwd utempter; do
		[ -f "$dir/$f" ] || die "$dir/$f missing"
	done
	chown root:root "$dir/pkexec" "$dir/polkit-agent-helper-1"
	chmod 4755 "$dir/pkexec" "$dir/polkit-agent-helper-1"
	chown root:shadow "$dir/unix_chkpwd"; chmod 2755 "$dir/unix_chkpwd"
	chown root:utmp "$dir/utempter"; chmod 2755 "$dir/utempter"
	mount --bind "$dir/pkexec" "$PKEXEC"
	mount --bind "$dir/polkit-agent-helper-1" "$HELPER"
	mount --bind "$dir/unix_chkpwd" "$CHKPWD"
	mount --bind "$dir/utempter" "$UTEMPTER"
}
umount_rust() {
	umount "$PKEXEC" "$HELPER" "$CHKPWD" "$UTEMPTER" 2>/dev/null
}

run() {
	local label=$1 dir=${2:-}
	[ -s "$pwfile" ] || die "run setup first"
	out=/root/authcheck-$label
	rm -rf "$out"
	mkdir -p "$out"
	if [ -n "$dir" ]; then
		mount_rust "$dir"
		trap umount_rust EXIT
	fi
	# What's installed, as the kernel sees it.
	for f in "$PKEXEC" "$HELPER" "$CHKPWD" "$UTEMPTER"; do
		stat -c '%A %U:%G %n' "$f"
	done > "$out/modes"
	scenario utempter ut_add_del
	scenario utempter_misuse ut_misuse
	scenario unix_chkpwd chk_all
	scenario agent agent_all
	scenario helper_direct helper_direct
	scenario pkexec pk_all
	# The password must never be in the results.
	if grep -rqF "$(cat "$pwfile")" "$out"; then
		echo "vm-authcheck: the password leaked into $out; removing it" >&2
		rm -rf "$out"
		exit 1
	fi
	echo "run $label done: $out"
}

case "${1:-}" in
setup) setup ;;
cleanup) cleanup ;;
run) shift; run "$@" ;;
*) die "usage: vm-authcheck.sh setup | run LABEL [DIR] | cleanup" ;;
esac
