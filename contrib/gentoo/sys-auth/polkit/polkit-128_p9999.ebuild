# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk

# sys-auth/polkit 128-r1 with pkexec and polkit-agent-helper-1 replaced by
# authhelpers-rs's (a strict-compatibility Rust port, built live from git).
# Everything else is sys-auth/polkit-128-r1, built and installed as that
# ebuild does it: polkitd, the libraries, the actions, rules and man pages.
# The known differences from C are in
# /usr/share/doc/${PF}/authhelpers-rs/{QUIRKS,SECURITY}.md.  authhelpers-rs
# ports 128-r1 only; keep Gentoo's builds out with a package.mask of
# sys-auth/polkit::gentoo.  To go back to C, remove that mask, then
# emerge -1 =sys-auth/polkit-128-r1, or from a binary package made with
# quickpkg: emerge -1K --getbinpkg=n =sys-auth/polkit-128-r1 (a quickpkg is
# unsigned: with FEATURES=binpkg-request-signature, add
# FEATURES=-binpkg-request-signature for this emerge).

EAPI=8

MY_PV="128"
MY_P="polkit-${MY_PV}"
# authhelpers-rs's Cargo.lock: update together.
CRATES="libc@0.2.191"
RUST_MIN_VER="1.88.0"

inherit cargo git-r3 meson optfeature pam systemd tmpfiles xdg-utils

DESCRIPTION="Policy framework for controlling privileges for system-wide services (authhelpers-rs)"
HOMEPAGE="https://github.com/scottfk/authhelpers-rs https://github.com/polkit-org/polkit"

EGIT_REPO_URI="https://github.com/scottfk/authhelpers-rs.git"
SRC_URI="
	https://github.com/polkit-org/polkit/archive/refs/tags/${MY_PV}.tar.gz -> ${MY_P}.tar.gz
	${CARGO_CRATE_URIS}
"
S="${WORKDIR}/${MY_P}"
# The authhelpers-rs checkout.
RS="${WORKDIR}/authhelpers-rs"
EGIT_CHECKOUT_DIR="${RS}"

LICENSE="LGPL-2"
# Dependent crate licenses.
LICENSE+=" || ( Apache-2.0 MIT )"
SLOT="0"
IUSE="elogind examples +introspection pam nls selinux systemd"
# The port is of pkexec and the helper as built for PAM (-Dauthfw=pam).
REQUIRED_USE="pam ?? ( elogind systemd )"
# The differential tests need the C build, user namespaces and the test tools.
RESTRICT="test"

BDEPEND="
	acct-user/polkitd
	app-text/docbook-xml-dtd:4.1.2
	app-text/docbook-xsl-stylesheets
	>=dev-build/meson-1.4.0
	dev-lang/perl
	>=dev-libs/glib-2.44
	dev-libs/libxslt
	dev-util/glib-utils
	virtual/pkgconfig
	introspection? ( >=dev-libs/gobject-introspection-1.82.0-r2 )
	nls? ( sys-devel/gettext )
"
DEPEND="
	>=dev-libs/glib-2.32:2
	dev-libs/expat
	dev-lang/duktape:=
	elogind? ( sys-auth/elogind )
	pam? (
		sys-auth/pambase
		sys-libs/pam
	)
	!pam? ( virtual/libcrypt:= )
	systemd? ( sys-apps/systemd:0=[policykit] )
"
RDEPEND="
	${DEPEND}
	acct-user/polkitd
	selinux? ( sec-policy/selinux-policykit )
"

DOCS=(
	AUTHORS
	NEWS.md
	README.md
	docs/ARCHITECTURE.md
	docs/BUILDING.md
	docs/HACKING.md
	docs/polkit-1-diagrams.svg
	docs/polkit-architecture.png
	docs/polkit-authentication-agent-example.png
	docs/polkit-authentication-agent-example-wheel.png
	docs/PORTING-GUIDE
	docs/TESTING.md
	docs/TODO
)

QA_MULTILIB_PATHS="
	usr/lib/polkit-1/polkit-agent-helper-1
	usr/lib/polkit-1/polkitd
"

PATCHES=(
	"${FILESDIR}"/${MY_P}-restore-realpath-fallback.patch
)

pkg_setup() {
	# This replaces cargo.eclass's pkg_setup.
	rust_pkg_setup

	if has_version "sys-auth/polkit[gtk]" || has_version "sys-auth/polkit[kde]"; then
		optfeature_header "${CATEGORY}/${PN} no longer pulls in some polkit-agent. Candidate(s):"
		if has_version "gui-apps/liquidshell"; then
			optfeature "KDE Plasma polkit-agent" "kde-plasma/polkit-kde-agent"
		fi
		if has_version "lxqt-base/lxqt-session"; then
			optfeature "LXQt polkit-agent" "lxqt-base/lxqt-policykit"
		fi
		if has_version "mate-base/mate-desktop"; then
			optfeature "MATE polkit-agent" "mate-extra/mate-polkit"
		fi
		if has_version "xfce-base/xfwm4"; then
			optfeature "polkit-agent selection for Xfce4" "xfce-base/xfce4-polkit"
		fi
		if has_version "x11-wm/openbox" || has_version "x11-wm/icewm" || has_version "x11-wm/fluxbox"; then
			optfeature "a polkit-agent via XDG autostart (manual setup required)" "gnome-extra/polkit-gnome"
		fi
	fi
}

src_unpack() {
	cargo_src_unpack
	git-r3_src_unpack
}

src_prepare() {
	default

	# bug #401513
	sed -i -e 's|unix-group:@PRIVILEGED_GROUP@|unix-user:@PRIVILEGED_GROUP@|' src/polkitbackend/*-default.rules.in || die
}

src_configure() {
	xdg_environment_reset

	# Use ConsoleKit as a fallback with no build-time dependencies, bug 973339
	local session_tracking=ConsoleKit
	use elogind && session_tracking=elogind
	use systemd && session_tracking=logind

	local emesonargs=(
		--localstatedir="${EPREFIX}"/var
		-Dauthfw="$(usex pam pam shadow)"
		-Dexamples=false
		-Dgtk_doc=false
		-Dman=true
		-Dos_type=gentoo
		-Dpam_module_dir=$(getpam_mod_dir)
		-Dprivileged_group=0
		-Dsession_tracking="${session_tracking}"
		-Dsystemdsystemunitdir="$(systemd_get_systemunitdir)"
		-Dlibs-only=false
		$(meson_use introspection)
		$(meson_use nls gettext)
		-Dtests=false
	)
	meson_src_configure

	pushd "${RS}" >/dev/null || die
	cargo_src_configure
	popd >/dev/null || die
}

src_compile() {
	meson_src_compile

	# pkexec links this build's libpolkit-gobject-1 and libpolkit-agent-1,
	# not those of any polkit already installed.
	local lib
	for lib in src/polkit/libpolkit-gobject-1.so src/polkitagent/libpolkit-agent-1.so; do
		[[ -e ${BUILD_DIR}/${lib} ]] || die "no ${lib} in ${BUILD_DIR}"
	done
	local -x RUSTFLAGS="${RUSTFLAGS} -L native=${BUILD_DIR}/src/polkit -L native=${BUILD_DIR}/src/polkitagent"

	pushd "${RS}" >/dev/null || die
	cargo_src_compile -p polkit --bin pkexec --bin polkit-agent-helper-1
	popd >/dev/null || die
}

src_install() {
	meson_src_install

	# authhelpers-rs's programs over C's, with the modes C's were installed with.
	local f
	for f in usr/bin/pkexec usr/lib/polkit-1/polkit-agent-helper-1; do
		[[ -u ${ED}/${f} ]] || die "no setuid C ${f} to replace"
		cp "${RS}/$(cargo_target_dir)/${f##*/}" "${ED}/${f}" || die
		fowners root:root "/${f}"
		fperms 4755 "/${f}"
	done

	# acct-user/polkitd installs its own (albeit with a different filename)
	rm -rf "${ED}"/usr/lib/sysusers.d || die

	if use examples ; then
		docinto examples
		dodoc src/examples/{*.c,*.policy*}
	fi

	if [[ ${EUID} == 0 ]]; then
		diropts -m 0700 -o polkitd
	fi
	keepdir /etc/polkit-1/rules.d

	docinto authhelpers-rs
	dodoc "${RS}"/{README,QUIRKS,SECURITY}.md
}

pkg_postinst() {
	tmpfiles_process polkit-tmpfiles.conf

	if [[ ${EUID} == 0 ]] && [[ -n ${REPLACING_VERSIONS} ]]; then
		local old

		for old in ${REPLACING_VERSIONS}; do
			if ver_test ${old} -lt '120-r1'; then
				chmod 0700 "${EROOT}"/{etc,usr/share}/polkit-1/rules.d
				chown polkitd "${EROOT}"/{etc,usr/share}/polkit-1/rules.d
				break
			fi
		done
	fi

	elog "pkexec and polkit-agent-helper-1 are now authhelpers-rs's. Their known"
	elog "differences from C are in"
	elog "${EROOT}/usr/share/doc/${PF}/authhelpers-rs/{QUIRKS,SECURITY}.md*."
	elog "To go back, remove any package.mask of sys-auth/polkit::gentoo and"
	elog "emerge the C release: emerge -1 =sys-auth/polkit-128-r1"
	elog "(or emerge -1K --getbinpkg=n =sys-auth/polkit-128-r1 from a quickpkg,"
	elog "with FEATURES=-binpkg-request-signature if binary packages must be signed)."
}
