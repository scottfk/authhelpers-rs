# Copyright 1999-2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk

# sys-libs/pam 1.7.4 with unix_chkpwd replaced by authhelpers-rs's (a
# strict-compatibility Rust port, built live from git).  Everything else is
# sys-libs/pam-1.7.4, built and installed as that ebuild does it: libpam,
# the modules (pam_unix included), the other helpers and the man pages.  The
# known differences from C are in
# /usr/share/doc/${PF}/authhelpers-rs/{QUIRKS,SECURITY}.md.  authhelpers-rs
# ports 1.7.4 only; keep Gentoo's builds out with a package.mask of
# sys-libs/pam::gentoo.  To go back to C, remove that mask, then
# emerge -1 =sys-libs/pam-1.7.4, or from a binary package made with
# quickpkg: emerge -1K --getbinpkg=n =sys-libs/pam-1.7.4 (a quickpkg is
# unsigned: with FEATURES=binpkg-request-signature, add
# FEATURES=-binpkg-request-signature for this emerge).

EAPI=8

MY_PV="1.7.4"
MY_P="Linux-${PN^^}-${MY_PV}"
# authhelpers-rs's Cargo.lock: update together.
CRATES="libc@0.2.191"
RUST_MIN_VER="1.88.0"

# Avoid QA warnings
# Can reconsider w/ EAPI 8 and IDEPEND, bug #810979
TMPFILES_OPTIONAL=1

VERIFY_SIG_OPENPGP_KEY_PATH=/usr/share/openpgp-keys/pam.asc
inherit cargo db-use flag-o-matic git-r3 meson-multilib user-info verify-sig

DESCRIPTION="Linux-PAM (Pluggable Authentication Modules) (authhelpers-rs unix_chkpwd)"
HOMEPAGE="https://github.com/scottfk/authhelpers-rs https://github.com/linux-pam/linux-pam"

EGIT_REPO_URI="https://github.com/scottfk/authhelpers-rs.git"
SRC_URI="
	https://github.com/linux-pam/linux-pam/releases/download/v${MY_PV}/${MY_P}.tar.xz
	verify-sig? ( https://github.com/linux-pam/linux-pam/releases/download/v${MY_PV}/${MY_P}.tar.xz.asc )
	${CARGO_CRATE_URIS}
"
S="${WORKDIR}/${MY_P}"
# The authhelpers-rs checkout.
RS="${WORKDIR}/authhelpers-rs"
EGIT_CHECKOUT_DIR="${RS}"

LICENSE="|| ( BSD GPL-2 )"
# Dependent crate licenses.
LICENSE+=" || ( Apache-2.0 MIT )"
SLOT="0"
IUSE="audit berkdb elogind examples debug nis nls selinux systemd"
# unix_chkpwd reports to the audit log with audit, and asks SELinux with
# selinux; the port is of the build without either.
REQUIRED_USE="!audit !selinux ?? ( elogind systemd )"
# The differential tests need the C build, user namespaces and the test tools.
RESTRICT="test"

# meson.build specifically checks for bison and then byacc
# also requires xsltproc
BDEPEND="
	verify-sig? ( >=sec-keys/openpgp-keys-pam-20260122 )
	acct-group/shadow
	|| ( sys-devel/bison dev-util/byacc )
	app-text/docbook-xsl-ns-stylesheets
	dev-libs/libxslt
	sys-devel/flex
	virtual/pkgconfig
	nls? ( sys-devel/gettext )
"
DEPEND="
	virtual/libcrypt:=[${MULTILIB_USEDEP}]
	>=virtual/libintl-0-r1[${MULTILIB_USEDEP}]
	audit? ( >=sys-process/audit-2.2.2[${MULTILIB_USEDEP}] )
	berkdb? ( >=sys-libs/db-4.8.30-r1:=[${MULTILIB_USEDEP}] )
	!berkdb? ( sys-libs/gdbm:=[${MULTILIB_USEDEP}] )
	elogind? ( >=sys-auth/elogind-254 )
	selinux? ( >=sys-libs/libselinux-2.2.2-r4[${MULTILIB_USEDEP}] )
	systemd? ( >=sys-apps/systemd-254:= )
	nis? (
		net-libs/libnsl:=[${MULTILIB_USEDEP}]
		>=net-libs/libtirpc-0.2.4-r2:=[${MULTILIB_USEDEP}]
	)
"
RDEPEND="${DEPEND}
	acct-group/shadow
"
PDEPEND=">=sys-auth/pambase-20200616"

pkg_setup() {
	# This replaces cargo.eclass's pkg_setup.
	rust_pkg_setup
}

src_unpack() {
	# What verify-sig_src_unpack would check, before cargo's unpack.
	if use verify-sig; then
		verify-sig_verify_detached "${DISTDIR}/${MY_P}.tar.xz"{,.asc}
	fi
	cargo_src_unpack
	git-r3_src_unpack
}

src_configure() {
	# meson.build sets -Wl,--fatal-warnings and with e.g. mold, we get:
	#  cannot assign version `global` to symbol `pam_sm_open_session`: symbol not found
	append-ldflags $(test-flags-CCLD -Wl,--undefined-version)

	# Do not let user's BROWSER setting mess us up, bug #549684
	unset BROWSER

	meson-multilib_src_configure

	pushd "${RS}" >/dev/null || die
	cargo_src_configure
	popd >/dev/null || die
}

multilib_src_configure() {
	local machine_file="${T}/meson.${CHOST}.${ABI}.ini.local"
	# Workaround for docbook5 not being packaged (bug #913087#c4)
	# It's only used for validation of output, so stub it out.
	# Also, stub out elinks+w3m which are only used for an index.
	cat >> "${machine_file}" <<-EOF || die
	[binaries]
	xmlcatalog='true'
	xmllint='true'
	elinks='true'
	w3m='true'
	EOF

	local emesonargs=(
		--native-file "${machine_file}"
		--localstatedir "${EPREFIX}"/var

		$(meson_feature audit)
		$(meson_native_use_bool examples)
		$(meson_use debug pam-debug)
		$(meson_feature nis)
		$(meson_feature nls i18n)
		$(meson_feature selinux)

		-Disadir='.'
		-Dxml-catalog="${BROOT}"/etc/xml/catalog
		-Dsbindir="${EPREFIX}"/sbin
		-Dsecuredir="${EPREFIX}"/$(get_libdir)/security
		-Ddocdir="${EPREFIX}"/usr/share/doc/${PF}
		-Dhtmldir="${EPREFIX}"/usr/share/doc/${PF}/html
		-Dpdfdir="${EPREFIX}"/usr/share/doc/${PF}/pdf
		-Dvendordir="${EPREFIX}"/usr/share/pam

		$(meson_native_enabled docs)

		-Dpam_unix=enabled

		# TODO: wire this up now it's more useful as of 1.5.3 (bug #931117)
		-Deconf=disabled

		# TODO: lastlog is enabled again for now by us as elogind support
		# wasn't available at first. Even then, disabling lastlog will
		# probably need a news item.
		$(meson_native_use_feature systemd logind)
		$(meson_native_use_feature elogind)
		$(meson_feature !elibc_musl pam_lastlog)
	)

	if use berkdb; then
		local dbver
		dbver="$(db_findver sys-libs/db)" || die "could not find db version"
		local -x CPPFLAGS="${CPPFLAGS} -I$(db_includedir "${dbver}")"
		emesonargs+=(
			-Ddb=db
			-Ddb-uniquename="-${dbver}"
		)
	else
		emesonargs+=(
			-Ddb=gdbm
		)
	fi

	meson_src_configure
}

src_compile() {
	meson-multilib_src_compile

	pushd "${RS}" >/dev/null || die
	cargo_src_compile -p pam --bin unix_chkpwd
	popd >/dev/null || die
}

multilib_src_install_all() {
	find "${ED}" -type f -name '*.la' -delete || die

	# authhelpers-rs's unix_chkpwd over C's.
	[[ -e ${ED}/sbin/unix_chkpwd ]] || die "no C unix_chkpwd to replace"
	rm "${ED}/sbin/unix_chkpwd" || die
	exeinto /sbin
	doexe "${RS}/$(cargo_target_dir)/unix_chkpwd"

	fowners :shadow /sbin/unix_chkpwd
	fperms g+s /sbin/unix_chkpwd

	# tmpfiles.eclass is impossible to use because
	# there is the pam -> tmpfiles -> systemd -> pam dependency loop
	dodir /usr/lib/tmpfiles.d

	cat ->> "${ED}"/usr/lib/tmpfiles.d/${CATEGORY}-${PN}.conf <<-_EOF_
		d /run/faillock 0755 root root
	_EOF_

	if use selinux; then
		cat ->> "${ED}"/usr/lib/tmpfiles.d/${CATEGORY}-${PN}-selinux.conf <<-_EOF_
			d /run/sepermit 0755 root root
		_EOF_
	fi

	docinto authhelpers-rs
	dodoc "${RS}"/{README,QUIRKS,SECURITY}.md
}

pkg_postinst() {
	if [[ -n ${ROOT} ]]; then
		# Portage does not currently update the gid on installed files
		# based on ${EROOT}/etc/group.
		local gid=$(egetent group shadow | cut -d: -f3)
		if [[ -n ${gid} ]]; then
			chgrp "${gid}" "${EROOT}/sbin/unix_chkpwd" &&
			chmod g+s "${EROOT}/sbin/unix_chkpwd"
		fi
	fi
	ewarn "Some software with pre-loaded PAM libraries might experience"
	ewarn "warnings or failures related to missing symbols and/or versions"
	ewarn "after any update. While unfortunate this is a limit of the"
	ewarn "implementation of PAM and the software, and it requires you to"
	ewarn "restart the software manually after the update."
	ewarn ""
	ewarn "You can get a list of such software running a command like"
	ewarn "  lsof / | grep -E -i 'del.*libpam\\.so'"
	ewarn ""
	ewarn "Alternatively, simply reboot your system."

	elog "unix_chkpwd is now authhelpers-rs's. Its known differences from C are in"
	elog "${EROOT}/usr/share/doc/${PF}/authhelpers-rs/{QUIRKS,SECURITY}.md*."
	elog "To go back, remove any package.mask of sys-libs/pam::gentoo and"
	elog "emerge the C release: emerge -1 =sys-libs/pam-1.7.4"
	elog "(or emerge -1K --getbinpkg=n =sys-libs/pam-1.7.4 from a quickpkg,"
	elog "with FEATURES=-binpkg-request-signature if binary packages must be signed)."
}
