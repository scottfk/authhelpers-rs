# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk

# sys-libs/libutempter 1.2.1 with its utempter helper replaced by
# authhelpers-rs's (a strict-compatibility Rust port, built live from git).
# Everything else is sys-libs/libutempter-1.2.1, built and installed as that
# ebuild does it (EAPI 8 here, as cargo.eclass needs; nothing in it changes):
# the library, its header and the man page.  The known differences from C
# are in /usr/share/doc/${PF}/authhelpers-rs/{QUIRKS,SECURITY}.md.
# authhelpers-rs ports 1.2.1 only; keep Gentoo's builds out with a
# package.mask of sys-libs/libutempter::gentoo.  To go back to C, remove that
# mask, then emerge -1 =sys-libs/libutempter-1.2.1, or from a binary package
# made with quickpkg: emerge -1K --getbinpkg=n =sys-libs/libutempter-1.2.1
# (a quickpkg is unsigned: with FEATURES=binpkg-request-signature, add
# FEATURES=-binpkg-request-signature for this emerge).

EAPI=8

MY_P="libutempter-1.2.1"
# authhelpers-rs's Cargo.lock: update together.
CRATES="libc@0.2.191"
RUST_MIN_VER="1.88.0"

inherit cargo git-r3 toolchain-funcs

DESCRIPTION="Library that allows non-privileged apps to write utmp (login) info (authhelpers-rs)"
HOMEPAGE="https://github.com/scottfk/authhelpers-rs https://github.com/altlinux/libutempter"

EGIT_REPO_URI="https://github.com/scottfk/authhelpers-rs.git"
SRC_URI="
	ftp://ftp.altlinux.org/pub/people/ldv/${PN}/${MY_P}.tar.gz
	${CARGO_CRATE_URIS}
"
S="${WORKDIR}/${MY_P}"
# The authhelpers-rs checkout.
RS="${WORKDIR}/authhelpers-rs"
EGIT_CHECKOUT_DIR="${RS}"

LICENSE="LGPL-2.1"
# Dependent crate licenses.
LICENSE+=" || ( Apache-2.0 MIT )"
SLOT="0"
IUSE="static-libs"
# The differential tests need the C build, user namespaces and the test tools.
RESTRICT="test"

RDEPEND="
	!sys-apps/utempter
	acct-group/utmp
"

pkg_setup() {
	# This replaces cargo.eclass's pkg_setup.
	rust_pkg_setup
}

src_unpack() {
	cargo_src_unpack
	git-r3_src_unpack
}

src_prepare() {
	default

	local args=(
		-e "/^libdir /s:/usr/lib:${EPREFIX}/usr/$(get_libdir):"
		-e '/^libexecdir /s:=.*:= $(libdir)/misc:'
		-e '/^CFLAGS = $(RPM_OPT_FLAGS)/d'
		-e 's:-Wl,-stats::'
		-e "/^includedir /s:/usr/include:${EPREFIX}/usr/include:"
		-e "/^mandir /s:=.*:= ${EPREFIX}/usr/share/man:"
	)

	if ! use static-libs ; then
		 args+=(
			-e '/^STATICLIB/d'
			-e '/INSTALL.*STATICLIB/d'
		)
	fi

	sed -i "${args[@]}" Makefile || die
}

src_configure() {
	tc-export AR CC

	pushd "${RS}" >/dev/null || die
	cargo_src_configure
	popd >/dev/null || die
}

src_compile() {
	emake LDLIBS="${LIBS}"

	pushd "${RS}" >/dev/null || die
	cargo_src_compile -p utempter --bin utempter
	popd >/dev/null || die
}

src_install() {
	default

	# authhelpers-rs's utempter over C's.
	local helper=/usr/$(get_libdir)/misc/utempter/utempter
	[[ -e ${ED}${helper} ]] || die "no C utempter to replace"
	rm "${ED}${helper}" || die
	exeinto "${helper%/*}"
	doexe "${RS}/$(cargo_target_dir)/utempter"

	if ! use prefix ; then
		fowners root:utmp ${helper}
		fperms 2755 ${helper}
	fi

	dodir /usr/sbin
	dosym ../$(get_libdir)/misc/utempter/utempter /usr/sbin/utempter

	docinto authhelpers-rs
	dodoc "${RS}"/{README,QUIRKS,SECURITY}.md
}

pkg_postinst() {
	local path
	for path in "${EROOT}"/var/log/{w,u}tmp; do
		chown root:utmp "${path}"
		chmod 664 "${path}"
	done

	elog "utempter is now authhelpers-rs's. Its known differences from C are in"
	elog "${EROOT}/usr/share/doc/${PF}/authhelpers-rs/{QUIRKS,SECURITY}.md*."
	elog "To go back, remove any package.mask of sys-libs/libutempter::gentoo and"
	elog "emerge the C release: emerge -1 =sys-libs/libutempter-1.2.1"
	elog "(or emerge -1K --getbinpkg=n =sys-libs/libutempter-1.2.1 from a quickpkg,"
	elog "with FEATURES=-binpkg-request-signature if binary packages must be signed)."
}
