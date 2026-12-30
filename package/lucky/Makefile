include $(TOPDIR)/rules.mk

# Official Lucky (standard) package from https://release.66666.host/v2.27.2/
PKG_NAME:=lucky
PKG_VERSION:=2.27.2
PKG_RELEASE:=1
PKG_SOURCE:=lucky_2.27.2-1_aarch64_cortex-a53.ipk
PKG_SOURCE_URL:=https://release.66666.host/v2.27.2/ipk/lucky/aarch64_cortex-a53/
PKG_HASH:=dca23a98d01bb5ee2b743763360e0d41d450bdd78b4d31b0626ee09e9b34696d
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
