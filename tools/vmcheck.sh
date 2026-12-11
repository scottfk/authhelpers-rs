#!/bin/bash
# vmcheck.sh - the setuid tier: copy the Rust programs, the test tools and
# vm-authcheck.sh to the test VM, run every scenario with the VM's own C
# programs and then with the Rust ones over them, and compare.
#
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
#
# Usage: tools/vmcheck.sh   (VM: the test VM's name, default hydra-openrc-rs-test;
# it needs polkit, Linux-PAM and libutempter installed, and Guest Additions)
# The guest login's password file is passed to VBoxManage and sudo by path only.

set -eu
cd "$(dirname "$0")/.."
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
tools/vm-authcheck.sh setup
tools/vm-authcheck.sh run c
tools/vm-authcheck.sh run rust /root/authcheck-src/bin
tools/vm-authcheck.sh run c2
echo "=== C against Rust"; diff -r /root/authcheck-c /root/authcheck-rust && echo "identical"
echo "=== C against C (what varies by itself)"; diff -r /root/authcheck-c /root/authcheck-c2 && echo "identical"
tar -C /root -cf /dev/shm/authcheck-results.tar authcheck-c authcheck-rust authcheck-c2; chmod 644 /dev/shm/authcheck-results.tar'
mkdir -p target/vmcheck
"${G[@]}" copyfrom "${AUTH[@]}" --target-directory target/vmcheck/ /dev/shm/authcheck-results.tar
tar -C target/vmcheck -xf target/vmcheck/authcheck-results.tar
echo "results in target/vmcheck/"
