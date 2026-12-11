#!/bin/bash
# build-reference.sh - build the C references (polkit, Linux-PAM, libutempter) as Gentoo builds them, for the differential tests
#
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261211 - polkit: __FILE__ as in Gentoo's build (../polkit-128/src/...) - Claude - scottfk
#
# Usage: tools/build-reference.sh [polkit|Linux-PAM|libutempter]...
#
# Each reference lives next to this checkout (../polkit, ../Linux-PAM,
# ../libutempter; override the parent with AUTHHELPERS_REFERENCES=/path). Each is
# a git repository: the release tarball from DISTDIR imported unchanged (tagged
# with its name), then one commit with the ebuild's patches and src_prepare (tag
# gentoo-<pvr>). It's made that way if it doesn't exist. The build follows the
# ebuild with hydra's USE flags and CFLAGS/LDFLAGS (see tools/REFERENCES):
#   - polkit 128-r1:  meson, USE="elogind introspection pam" (no examples, nls, test)
#   - pam 1.7.4:      meson, USE="elogind" (no audit, berkdb, debug, nis, nls)
#   - libutempter 1.2.1: make, with the ebuild's Makefile edits
# Builds go to <dir>/build (meson) or the source tree (libutempter), kept out of
# git through .git/info/exclude.

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
parent=${AUTHHELPERS_REFERENCES:-$(cd "$here/.." && pwd)}
distdir=${DISTDIR:-/var/cache/distfiles}
git_id=(-c user.name="authhelpers-rs reference" -c user.email=reference@localhost)
export CFLAGS="${CFLAGS:--O3 -pipe -march=native}"
export LDFLAGS="${LDFLAGS:--Wl,-O1 -Wl,--as-needed -Wl,-z,pack-relative-relocs}"

# import NAME TARBALL PVR: make the repository with the release commit.
import() {
	local name=$1 tarball=$2 dir=$parent/$1
	[[ -d $dir/.git ]] && return 1
	mkdir -p "$dir"
	tar -xf "$distdir/$tarball" -C "$dir" --strip-components=1
	cd "$dir"
	git init -q -b main
	git add -A
	git "${git_id[@]}" commit -q -m "Import ${tarball%.tar.*} release tarball unchanged"
	git tag "${tarball%.tar.*}"
	return 0
}

# gentoo CATEGORY/PF TAG MESSAGE: commit the Gentoo changes and tag them.
gentoo() {
	git add -A
	git "${git_id[@]}" commit -q --allow-empty -m "Gentoo $1: $3"
	git "${git_id[@]}" tag -a "$2" -m "$1 sources"
}

build_polkit() {
	local dir=$parent/polkit
	if import polkit polkit-128.tar.gz; then
		patch -s -p1 < /var/db/repos/gentoo/sys-auth/polkit/files/polkit-128-restore-realpath-fallback.patch
		# bug #401513
		sed -i -e 's|unix-group:@PRIVILEGED_GROUP@|unix-user:@PRIVILEGED_GROUP@|' src/polkitbackend/*-default.rules.in
		gentoo sys-auth/polkit-128-r1 gentoo-128-r1 "restore-realpath-fallback patch; default rules unix-user (bug 401513)"
	fi
	cd "$dir"
	echo /build/ > .git/info/exclude
	# Gentoo builds in a sibling directory, so __FILE__ (in GLib's assertion
	# messages) is ../polkit-128/src/...; build/ here would make it ../src/...
	local prefix_map="-fmacro-prefix-map=../src/=../polkit-128/src/"
	if [[ -f build/build.ninja ]] && ! grep -q -- "$prefix_map" build/meson-info/intro-buildoptions.json; then
		rm -rf build
	fi
	[[ -f build/build.ninja ]] || CFLAGS="$CFLAGS $prefix_map" meson setup build \
		--prefix=/usr --libdir=lib64 --sysconfdir=/etc --localstatedir=/var \
		--buildtype=plain -Db_ndebug=if-release \
		-Dauthfw=pam -Dexamples=false -Dgtk_doc=false -Dman=false -Dos_type=gentoo \
		-Dpam_module_dir=/lib64/security -Dprivileged_group=0 -Dsession_tracking=elogind \
		-Dsystemdsystemunitdir=/usr/lib/systemd/system -Dlibs-only=false \
		-Dintrospection=false -Dgettext=false -Dtests=false >/dev/null
	ninja -C build >/dev/null
	ls -l build/src/programs/pkexec build/src/polkitagent/polkit-agent-helper-1
}

build_pam() {
	local dir=$parent/Linux-PAM
	if import Linux-PAM Linux-PAM-1.7.4.tar.xz; then
		gentoo sys-libs/pam-1.7.4 gentoo-1.7.4 "no patches or src_prepare changes"
	fi
	cd "$dir"
	echo /build/ > .git/info/exclude
	local native=$dir/build-native.ini
	if [[ ! -f build/build.ninja ]]; then
		printf '[binaries]\nxmlcatalog=%s\nxmllint=%s\nelinks=%s\nw3m=%s\n' "'true'" "'true'" "'true'" "'true'" > "$native"
		echo /build-native.ini >> .git/info/exclude
		LDFLAGS="$LDFLAGS -Wl,--undefined-version" meson setup build \
			--native-file "$native" \
			--prefix=/usr --libdir=lib64 --sysconfdir=/etc --localstatedir=/var \
			--buildtype=plain -Db_ndebug=if-release \
			-Daudit=disabled -Dexamples=false -Dpam-debug=false -Dnis=disabled -Di18n=disabled \
			-Dselinux=disabled -Disadir=. -Dxml-catalog=/etc/xml/catalog -Dsbindir=/sbin \
			-Dsecuredir=/lib64/security -Ddocdir=/usr/share/doc/pam-1.7.4 \
			-Dhtmldir=/usr/share/doc/pam-1.7.4/html -Dpdfdir=/usr/share/doc/pam-1.7.4/pdf \
			-Dvendordir=/usr/share/pam -Ddocs=disabled -Dpam_unix=enabled -Deconf=disabled \
			-Dlogind=disabled -Delogind=enabled -Dpam_lastlog=enabled -Ddb=gdbm >/dev/null
	fi
	ninja -C build >/dev/null
	ls -l build/modules/pam_unix/unix_chkpwd
}

build_utempter() {
	local dir=$parent/libutempter
	if import libutempter libutempter-1.2.1.tar.gz; then
		sed -i \
			-e "/^libdir /s:/usr/lib:/usr/lib64:" \
			-e '/^libexecdir /s:=.*:= $(libdir)/misc:' \
			-e '/^CFLAGS = $(RPM_OPT_FLAGS)/d' \
			-e 's:-Wl,-stats::' \
			-e "/^includedir /s:/usr/include:/usr/include:" \
			-e "/^mandir /s:=.*:= /usr/share/man:" \
			-e '/^STATICLIB/d' \
			-e '/INSTALL.*STATICLIB/d' \
			Makefile
		gentoo sys-libs/libutempter-1.2.1 gentoo-1.2.1 "src_prepare Makefile edits (USE=-static-libs)"
	fi
	cd "$dir"
	printf '*.o\n*.os\n*.so*\n/utempter\n' > .git/info/exclude
	make -s CC=gcc LDLIBS= >/dev/null
	ls -l utempter
}

targets=("$@")
[[ ${#targets[@]} -gt 0 ]] || targets=(polkit Linux-PAM libutempter)
for t in "${targets[@]}"; do
	case $t in
	polkit) build_polkit ;;
	Linux-PAM) build_pam ;;
	libutempter) build_utempter ;;
	*) echo "unknown reference: $t" >&2; exit 2 ;;
	esac
done
