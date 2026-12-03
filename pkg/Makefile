# Variables required for this Makefile
PKG_DIR = $(shell dirname $(realpath $(firstword $(MAKEFILE_LIST))))
TOP_DIR = $(PKG_DIR)/../build/bin
BUILD_DIR = $(PKG_DIR)/build
TARGET_DIR = $(PKG_DIR)/target
CONFIG_DIR = /etc/aerospike
DOC_DIR = /opt/aerospike/doc/$(PACKAGE_NAME)
MAC_DOC_DIR = /usr/local/aerospike/doc/$(PACKAGE_NAME)
# Package variables
PACKAGE_NAME = asadm
# Source of truth for the version, in precedence order:
#   1. $VERSION env (CI sets this from VERSION file via build_package.sh)
#   2. VERSION file at repo root
#   3. git describe (legacy clones without VERSION file)
ifeq ($(wildcard $(PKG_DIR)/../VERSION),)
VERSION ?= $(shell git describe --tags --always --abbrev=9)
else
VERSION ?= $(shell tr -d '[:space:]' < $(PKG_DIR)/../VERSION)
endif
# Package names never carry the "rcN" pre-release tag: rcN becomes the package
# iteration, so 5.0.3-rc2 packages as version 5.0.3 iteration 2. VERSION itself
# is untouched — it is what asadm --version reports.
PKG_RELEASE_SH = $(PKG_DIR)/../.github/bin/pkg_release.sh
PKG_VERSION := $(shell $(PKG_RELEASE_SH) '$(VERSION)' version)
ITERATION := $(or $(ITERATION),$(shell $(PKG_RELEASE_SH) '$(VERSION)' iteration))
# For names with no iteration field of their own (.tar, macOS .pkg).
RELEASE := $(PKG_VERSION)-$(ITERATION)
RPM_VERSION := $(subst -,_,$(PKG_VERSION))
# rpm Release / deb revision. The deb revision embeds the distro per Debian
# convention (e.g. 5.0.3-1debian12), like the rpm dist tag.
DEB_ITERATION := $(ITERATION)$(BUILD_DISTRO)
# pkgbuild --version rejects hyphens and underscores; collapse both to dots
# (5.0.3-1 -> 5.0.3.1, 5.0.3-master.abc-1 -> 5.0.3.master.abc.1), and
# defensively normalize any underscore-form inputs (env overrides) too. This is
# the CFBundleShortVersionString-style version *inside* the pkg only; the file
# name below keeps the canonical hyphenated RELEASE.
MAC_VERSION := $(subst _,.,$(subst -,.,$(RELEASE)))
MAC_ROOT = $(BUILD_DIR)/mac-root
PKG_ID = com.aerospike.asadm
# macOS artifact file name, lower case and '-' separated so a Homebrew cask can
# interpolate it (<arch> is `uname -m`, the token a cask's `arch` stanza emits;
# #{version} is the full <version>-<iteration> release string):
#
#     aerospike-asadm-<version>-<iteration>-macos-<arch>.pkg
#
# A dev build's <version> carries a hyphen of its own (5.0.3-abc123def), so match
# those with a glob rather than positionally. The bare .pkg is the shipping
# artifact; there is deliberately no .dmg (a CLI under /usr/local has nothing to
# drag, and a disk image would be a second container to sign, notarize and
# staple).
#
# One pkg per architecture, not per macOS generation: macOS is forward
# compatible, so the oldest-runner build serves every supported release.
MAC_PKG = $(TARGET_DIR)/$(NAME)-$(RELEASE)-macos-$(ARCH).pkg
# Support floor, asserted by check_min_os.sh over the whole PyInstaller bundle,
# so anything vendored off the build runner has to honour it too.
MACOS_MIN_VERSION = 14.0
BUILD_DISTRO ?= $(shell $(PKG_DIR)/../.github/bin/os_version.sh)
NAME = aerospike-$(PACKAGE_NAME)
MAINTAINER = "Aerospike"
DESCRIPTION = "asadm and asinfo, tools for managing Aerospike database."
LICENSE = "Apache License 2.0"
URL = "https://github.com/aerospike/$(PACKAGE_NAME)"
VENDOR = "Aerospike, Inc."
ARCH = $(shell uname -m)
# dpkg and rpm spell architectures differently: dpkg wants amd64/arm64/all
# where uname and rpm say x86_64/aarch64/noarch. macOS uname -m already
# reports arm64 -- the dpkg spelling, but not rpm's.
DEB_ARCH = $(patsubst noarch,all,$(patsubst aarch64,arm64,$(patsubst x86_64,amd64,$(ARCH))))
RPM_ARCH = $(patsubst arm64,aarch64,$(ARCH))
# The oldest OpenSSL each distro's bundle may import symbols from, which is the
# OpenSSL of the image the workflows build it in; scripts read these through
# openssl_floor.sh. amzn2023 stays on 3.0 because an AL2023 host installs only
# its own release's OpenSSL, and releases before 2023.7.20250331 ship 3.0.8.
# Keep the 1: epoch in RPM_OPENSSL_DEPENDS, because without it any 1:3.x
# openssl-libs satisfies the version.
OPENSSL_FLOOR_el9 = 3.2.2
OPENSSL_FLOOR_el10 = 3.2.2
OPENSSL_FLOOR_amzn2023 = 3.0.8
RPM_OPENSSL_DEPENDS = $(if $(OPENSSL_FLOOR_$(BUILD_DISTRO)),openssl-libs >= 1:$(OPENSSL_FLOOR_$(BUILD_DISTRO)),openssl-libs)
# Focal's Python links libssl.so.1.1, and it has no libssl3.
DEB_OPENSSL_DEPENDS = $(if $(filter ubuntu20 ubuntu20.04,$(BUILD_DISTRO)),libssl1.1,libssl3 | libssl3t64)


.PHONY: all
all: deb rpm tar

.PHONY: deb
deb: prep
	fpm --force \
		--config-files $(CONFIG_DIR) \
		--input-type dir \
		--output-type deb \
		--architecture $(DEB_ARCH) \
		--chdir $(BUILD_DIR)/ \
		--name $(NAME) \
		--version $(PKG_VERSION) \
		--iteration $(DEB_ITERATION) \
		--maintainer $(MAINTAINER) \
		--depends "$(DEB_OPENSSL_DEPENDS)" \
		--description $(DESCRIPTION) \
		--license $(LICENSE) \
		--url $(URL) \
		--vendor $(VENDOR) \
		--after-install $(PKG_DIR)/postinst.sh \
		--after-upgrade $(PKG_DIR)/postinst.sh \
		--package $(TARGET_DIR)/$(NAME)_$(PKG_VERSION)-$(DEB_ITERATION)_$(DEB_ARCH).deb

# fpm's default MD5 file digests fail to install on a FIPS host, where rpm
# reports "cpio: Digest mismatch" because it cannot compute MD5.
.PHONY: rpm
rpm: prep
	fpm --force \
		--rpm-digest sha256 \
		--rpm-rpmbuild-define '_build_id_links none' \
		--exclude 'usr/lib/.build-id/*' \
		--exclude 'usr/lib64/*' \
		--config-files $(CONFIG_DIR) \
		--input-type dir \
		--output-type rpm \
		--chdir $(BUILD_DIR)/ \
		--name $(NAME) \
		--version $(RPM_VERSION) \
		--iteration $(ITERATION) \
		--maintainer $(MAINTAINER) \
		--depends "$(RPM_OPENSSL_DEPENDS)" \
		--description $(DESCRIPTION) \
		--license $(LICENSE) \
		--url $(URL) \
		--vendor $(VENDOR) \
		--after-install $(PKG_DIR)/postinst.sh \
		--after-upgrade $(PKG_DIR)/postinst.sh \
		--package $(TARGET_DIR)/$(NAME)-$(RPM_VERSION)-$(ITERATION).$(BUILD_DISTRO).$(RPM_ARCH).rpm

.PHONY: tar
tar: prep
	fpm --force \
		--config-files $(CONFIG_DIR) \
		--input-type dir \
		--output-type tar \
		--chdir $(BUILD_DIR)/ \
		--name $(NAME) \
		--version $(PKG_VERSION) \
		--iteration $(ITERATION) \
		--maintainer $(MAINTAINER) \
		--description $(DESCRIPTION) \
		--license $(LICENSE) \
		--url $(URL) \
		--vendor $(VENDOR) \
		--package $(TARGET_DIR)/$(NAME)-$(RELEASE)-$(BUILD_DISTRO)-$(ARCH).tar

.PHONY: prep
prep:
	install -d $(TARGET_DIR)
	install -d $(BUILD_DIR)/$(CONFIG_DIR)
	install -d $(BUILD_DIR)/usr/bin
	install -d $(BUILD_DIR)/opt/aerospike/bin/asadm
	cp -a $(TOP_DIR)/asadm/. $(BUILD_DIR)/opt/aerospike/bin/asadm/
	ln -sf /opt/aerospike/bin/asadm/asadm $(BUILD_DIR)/usr/bin/asadm
	ln -sf /opt/aerospike/bin/asadm/asinfo $(BUILD_DIR)/usr/bin/asinfo
	install -d $(BUILD_DIR)$(DOC_DIR)
	install -pm 644 $(PKG_DIR)/astools.conf.sample $(BUILD_DIR)$(DOC_DIR)/astools.conf.sample

# Staging for macOS installer: matches root makefile Darwin INSTALL_ROOT and symlinks.
.PHONY: prep-mac
prep-mac:
	@test -n "$(PKG_VERSION)" && test -n "$(ITERATION)" || { echo "ERROR: empty version/iteration -- .github/bin/pkg_release.sh failed for VERSION='$(VERSION)'; refusing to build an unnamed pkg" >&2; exit 1; }
	@echo '$(ARCH)' | grep -qE '^(arm64|x86_64)$$' \
		|| { echo "ERROR: architecture token is '$(ARCH)', not arm64 or x86_64 -- uname -m failed; refusing to build a misnamed pkg" >&2; exit 1; }
	install -d $(TARGET_DIR)
	rm -rf $(MAC_ROOT)
	install -d $(MAC_ROOT)/usr/local/aerospike/bin/asadm
	install -d $(MAC_ROOT)/usr/local/bin
	cp -a $(TOP_DIR)/asadm/. $(MAC_ROOT)/usr/local/aerospike/bin/asadm/
	ln -sf ../aerospike/bin/asadm/asadm $(MAC_ROOT)/usr/local/bin/asadm
	ln -sf ../aerospike/bin/asadm/asinfo $(MAC_ROOT)/usr/local/bin/asinfo
	install -d $(MAC_ROOT)$(MAC_DOC_DIR)
	install -pm 644 $(PKG_DIR)/astools.conf.sample $(MAC_ROOT)$(MAC_DOC_DIR)/astools.conf.sample
	$(PKG_DIR)/strip-foreign-signatures.sh $(MAC_ROOT)

.PHONY: osx-pkg
osx-pkg: prep-mac
	$(PKG_DIR)/../.github/bin/check_min_os.sh $(MACOS_MIN_VERSION) $(MAC_ROOT)
	pkgbuild \
		--root $(MAC_ROOT) \
		--identifier $(PKG_ID) \
		--version $(MAC_VERSION) \
		--install-location / \
		--scripts $(PKG_DIR)/mac-scripts \
		$(MAC_PKG)

.PHONY: clean
clean:
	rm -rf $(TARGET_DIR)
	rm -rf $(BUILD_DIR)/opt
	rm -rf $(BUILD_DIR)/var
	rm -rf $(MAC_ROOT)
