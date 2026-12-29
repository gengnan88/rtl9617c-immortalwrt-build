include $(TOPDIR)/rules.mk

# Official Lucky Simplified Chinese LuCI translation from https://release.66666.host/v3.8.1/
PKG_NAME:=luci-i18n-lucky-zh-cn
PKG_VERSION:=3.0.0
PKG_RELEASE:=31
PKG_SOURCE:=luci-i18n-lucky-zh-cn_3.0.0-31_all.ipk
PKG_SOURCE_URL:=https://release.66666.host/v3.8.1/ipk/
PKG_HASH:=b2dfc82d38dcb1663da5eb9c511fa867522c1201cbf934f35d94f0233839a2cf
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)-r$(PKG_RELEASE)

include $(INCLUDE_DIR)/package.mk

define Package/luci-i18n-lucky-zh-cn
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Chinese (Simplified) translation for Lucky
  DEPENDS:=+luci-app-lucky
  URL:=https://lucky666.cn/
endef

define Package/luci-i18n-lucky-zh-cn/description
  Chinese (Simplified) translation for LuCI Lucky app.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	tar -xzf $(DL_DIR)/$(PKG_SOURCE) -C $(PKG_BUILD_DIR)
	tar -xzf $(PKG_BUILD_DIR)/data.tar.gz -C $(PKG_BUILD_DIR)
	rm -f $(PKG_BUILD_DIR)/data.tar.gz $(PKG_BUILD_DIR)/control.tar.gz $(PKG_BUILD_DIR)/debian-binary
endef

define Build/Compile
endef

define Package/luci-i18n-lucky-zh-cn/install
	$(CP) $(PKG_BUILD_DIR)/usr $(1)/
	$(CP) $(PKG_BUILD_DIR)/etc $(1)/
endef

$(eval $(call BuildPackage,luci-i18n-lucky-zh-cn))
