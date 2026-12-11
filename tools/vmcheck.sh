#!/bin/bash
# vmcheck.sh - the setuid tier: copy the Rust programs, the test tools and
# vm-authcheck.sh to the test VM, run every scenario with the VM's own C
# programs and then with the Rust ones over them, and compare.
#
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261211 - Add the packaging rehearsal (rehearse) - Claude - scottfk
#
# Usage: tools/vmcheck.sh            C, then the Rust programs over C's, then C
#        tools/vmcheck.sh rehearse   the packaging rehearsal: C as installed;
#                                    the contrib/gentoo ebuilds installed through
#                                    the VM's localrepo; again after a reboot;
#                                    C emerged back
# (VM: the test VM's name, default hydra-openrc-rs-test; it needs polkit,
# Linux-PAM, libutempter and dbus installed, Guest Additions, and, to rehearse,
# a localrepo at /var/db/repos/localrepo and network access)
# The guest login's password file is passed to VBoxManage and sudo by path only.

set -eu
cd "$(dirname "$0")/.."
mode=${1:-compare}
case $mode in compare|rehearse) ;; *) echo "usage: $0 [rehearse]" >&2; exit 2 ;; esac
VM=${VM:-hydra-openrc-rs-test}
PW=${VBOX_GUEST_PW:-$HOME/.vbox-guest-pw}
G=(VBoxManage guestcontrol "$VM")
AUTH=(--username scottfk --passwordfile "$PW")

cargo build --release
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src/tools" "$work/src/tests/tools" "$work/src/bin"
cp tools/vm-authcheck.sh "$work/src/tools/"
cp tests/tools/*.c "$work/src/tests/tools/"
cp target/release/{pkexec,polkit-agent-helper-1,unix_chkpwd,utempter} "$work/src/bin/"
cp -r contrib "$work/src/"
tar -C "$work" -cf "$work/authcheck.tar" src

# Root on the guest: sudo reads the password file once from a tmpfs copy.
as_root() {
	"${G[@]}" copyto "${AUTH[@]}" --target-directory /dev/shm/ "$PW"
	local f=/dev/shm/$(basename "$PW")
	"${G[@]}" run "${AUTH[@]}" --timeout 3600000 --exe /bin/sh -- -c \
		"trap 'rm -f $f; sudo -k' EXIT; chmod 600 $f; sudo -S --prompt= -v < $f || exit 99; rm -f $f; sudo sh -c \"\$1\"" sh "$1"
}

"${G[@]}" copyto "${AUTH[@]}" --target-directory /dev/shm/ "$work/authcheck.tar"
as_root 'set -e; rm -rf /root/authcheck-src; mkdir -p /root/authcheck-src; tar -C /root/authcheck-src --strip-components=1 -xf /dev/shm/authcheck.tar; rm -f /dev/shm/authcheck.tar
cd /root/authcheck-src
tools/vm-authcheck.sh setup'

fetch() { # DIR...
	as_root "tar -C /root -cf /dev/shm/authcheck-results.tar $*; chmod 644 /dev/shm/authcheck-results.tar"
	mkdir -p target/vmcheck
	"${G[@]}" copyfrom "${AUTH[@]}" --target-directory target/vmcheck/ /dev/shm/authcheck-results.tar
	tar -C target/vmcheck -xf target/vmcheck/authcheck-results.tar
	echo "results in target/vmcheck/"
}

if [ "$mode" = compare ]; then
as_root 'set -e; cd /root/authcheck-src
tools/vm-authcheck.sh run c
tools/vm-authcheck.sh run rust /root/authcheck-src/bin
tools/vm-authcheck.sh run c2
echo "=== C against Rust"; diff -r /root/authcheck-c /root/authcheck-rust && echo "identical"
echo "=== C against C (what varies by itself)"; diff -r /root/authcheck-c /root/authcheck-c2 && echo "identical"'
fetch authcheck-c authcheck-rust authcheck-c2
exit 0
fi

# The rehearsal.  What each installed program is: its package, mode, NEEDED,
# and whether it is Rust.
files='for f in /usr/bin/pkexec /usr/lib/polkit-1/polkit-agent-helper-1 /sbin/unix_chkpwd /usr/lib64/misc/utempter/utempter; do
	printf "%s %s %s NEEDED=%s rust=%s\n" "$(stat -c "%A %U:%G" $f)" $f "$(qfile -qC $f)" "$(scanelf -qn $f | cut -d" " -f1)" "$(grep -qa /rustc/ $f && echo yes || echo no)"
done'
pkgs_rs="=sys-auth/polkit-128_p9999 =sys-libs/pam-1.7.4_p9999 =sys-libs/libutempter-1.2.1_p9999"
pkgs_c="=sys-auth/polkit-128-r1 =sys-libs/pam-1.7.4 =sys-libs/libutempter-1.2.1"

echo "=== C as installed, then the ebuilds"
as_root "set -e; cd /root/authcheck-src
tools/vm-authcheck.sh run c1
$files
for p in sys-auth/polkit sys-libs/pam sys-libs/libutempter; do
	rm -rf /var/db/repos/localrepo/\$p; mkdir -p /var/db/repos/localrepo/\$p; cp -r contrib/gentoo/\$p/. /var/db/repos/localrepo/\$p/
done
chown -R portage:portage /var/db/repos/localrepo
printf '%s **\\n' $pkgs_rs >> /etc/portage/package.accept_keywords/authhelpers-rs
sort -u -o /etc/portage/package.accept_keywords/authhelpers-rs /etc/portage/package.accept_keywords/authhelpers-rs
printf '%s\\n' sys-auth/polkit::gentoo sys-libs/pam::gentoo sys-libs/libutempter::gentoo > /etc/portage/package.mask/authhelpers-rs
emerge -1 --quiet-build $pkgs_rs > /var/tmp/authhelpers-rs-emerge.log 2>&1 || { tail -40 /var/tmp/authhelpers-rs-emerge.log; exit 1; }
grep -E '^>>> Installing' /var/tmp/authhelpers-rs-emerge.log
$files
tools/vm-authcheck.sh run p1
echo '--- c1 against p1'; diff -r /root/authcheck-c1 /root/authcheck-p1 && echo identical"

echo "=== reboot"
boot=$(as_root 'cat /proc/sys/kernel/random/boot_id')
as_root 'nohup sh -c "sleep 2; reboot" >/dev/null 2>&1 &' || true
for _ in $(seq 1 120); do
	now=$(as_root 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) || now=
	[ -n "$now" ] && [ "$now" != "$boot" ] && break
	timeout 5 tail -f /dev/null || true
done
[ -n "$now" ] && [ "$now" != "$boot" ] || { echo "the VM did not come back" >&2; exit 1; }
as_root "set -e; cd /root/authcheck-src
tools/vm-authcheck.sh setup
$files
tools/vm-authcheck.sh run p2
echo '--- c1 against p2 (after a reboot)'; diff -r /root/authcheck-c1 /root/authcheck-p2 && echo identical"

echo "=== back to C"
as_root "set -e; cd /root/authcheck-src
rm -f /etc/portage/package.mask/authhelpers-rs
emerge -1 --quiet-build $pkgs_c > /var/tmp/authhelpers-rs-emerge-c.log 2>&1 || { tail -40 /var/tmp/authhelpers-rs-emerge-c.log; exit 1; }
grep -E '^>>> (Emerging|Installing)' /var/tmp/authhelpers-rs-emerge-c.log
$files
tools/vm-authcheck.sh run c2
echo '--- c1 against c2'; diff -r /root/authcheck-c1 /root/authcheck-c2 && echo identical"
fetch authcheck-c1 authcheck-p1 authcheck-p2 authcheck-c2
