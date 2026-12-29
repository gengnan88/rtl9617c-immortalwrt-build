include $(TOPDIR)/rules.mk

# Official Lucky LuCI package from https://release.66666.host/v3.8.1/
PKG_NAME:=luci-app-lucky
PKG_VERSION:=3.0.0
PKG_RELEASE:=31
PKG_SOURCE:=luci-app-lucky_3.0.0-31_all.ipk
PKG_SOURCE_URL:=https://release.66666.host/v3.8.1/ipk/
PKG_HASH:=6bd56fc6e759760f3f4900912791b3ce023c0063a868292d1e88d20c2e01e9a1
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)-r$(PKG_RELEASE)

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-lucky
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for Lucky
  DEPENDS:=+lucky +rpcd-mod-file +lua +libubus-lua +libuci-lua +luci-lib-nixio +luci-lib-jsonc +luci-lib-ip +luci-compat
  URL:=https://lucky666.cn/
endef

define Package/luci-app-lucky/description
  Manage the Lucky service and its basic web settings.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	tar -xzf $(DL_DIR)/$(PKG_SOURCE) -C $(PKG_BUILD_DIR)
	tar -xzf $(PKG_BUILD_DIR)/data.tar.gz -C $(PKG_BUILD_DIR)
	rm -f $(PKG_BUILD_DIR)/data.tar.gz $(PKG_BUILD_DIR)/control.tar.gz $(PKG_BUILD_DIR)/debian-binary
endef

define Build/Compile
endef

define Package/luci-app-lucky/install
	$(INSTALL_DIR) $(1)/usr $(1)/www
	$(CP) $(PKG_BUILD_DIR)/usr $(1)/
	$(CP) $(PKG_BUILD_DIR)/www $(1)/
endef

$(eval $(call BuildPackage,luci-app-lucky))
