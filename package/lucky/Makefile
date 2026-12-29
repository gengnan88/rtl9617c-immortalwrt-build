include $(TOPDIR)/rules.mk

# Official Lucky package from https://release.66666.host/v3.8.1/
PKG_NAME:=lucky
PKG_VERSION:=3.8.1
PKG_RELEASE:=1
PKG_SOURCE:=lucky_3.8.1-1_aarch64_cortex-a53.ipk
PKG_SOURCE_URL:=https://release.66666.host/v3.8.1/ipk/lucky/aarch64_cortex-a53/
PKG_HASH:=fafcdba04e7fa8a2754ab168fb4ddaa08042066c95fad75143c5be912bdeb75e
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/lucky
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Lucky (DDNS, reverse proxy, port forwarding)
  DEPENDS:=@aarch64
  URL:=https://lucky666.cn/
endef

define Package/lucky/description
  Lucky provides IPv4/IPv6 port forwarding, DDNS, Wake-on-LAN,
  reverse proxy, ACME automation and related network services.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	tar -xzf $(DL_DIR)/$(PKG_SOURCE) -C $(PKG_BUILD_DIR)
	tar -xzf $(PKG_BUILD_DIR)/data.tar.gz -C $(PKG_BUILD_DIR)
	rm -f $(PKG_BUILD_DIR)/data.tar.gz $(PKG_BUILD_DIR)/control.tar.gz $(PKG_BUILD_DIR)/debian-binary
endef

define Build/Compile
endef

define Package/lucky/conffiles
/etc/config/lucky
endef

define Package/lucky/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/usr/bin $(1)/usr/libexec $(1)/usr/share/lucky
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/etc/config/lucky $(1)/etc/config/lucky
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/etc/init.d/lucky $(1)/etc/init.d/lucky
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/usr/bin/lucky $(1)/usr/bin/lucky
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/usr/libexec/lucky-call $(1)/usr/libexec/lucky-call
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/usr/libexec/lucky-watchdog $(1)/usr/libexec/lucky-watchdog
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/usr/share/lucky/arch $(1)/usr/share/lucky/arch
endef

$(eval $(call BuildPackage,lucky))
