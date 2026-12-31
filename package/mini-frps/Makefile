include $(TOPDIR)/rules.mk

# mini-frps: 自研极简 C 版 frp 服务端（TCP + token 鉴权，AES-256-GCM 控制通道，
# 兼容 mini-frpc / frp 0.72 wire protocol v2）。源码随仓库自带，无需下载。
PKG_NAME:=mini-frps
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/mini-frps
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Mini frp server (C, frp wire protocol v2, compatible with mini-frpc)
  DEPENDS:=@aarch64
  URL:=https://github.com/gengnan88/rtl9617c-immortalwrt-build
endef

define Package/mini-frps/description
  Tiny single-file C implementation of an frp server (TCP proxy only) that
  speaks the frp 0.72 wire protocol v2 (AES-256-GCM control channel, token
  auth, privilege key) and is compatible with the mini-frpc client.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) -O2 -w -o $(PKG_BUILD_DIR)/mini-frps $(PKG_BUILD_DIR)/mini-frps.c $(TARGET_LDFLAGS)
endef

define Package/mini-frps/conffiles
/etc/config/mini-frps
endef

define Package/mini-frps/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mini-frps $(1)/usr/bin/mini-frps
	$(INSTALL_BIN) ./files/mini-frps.init $(1)/etc/init.d/mini-frps
	$(INSTALL_CONF) ./files/mini-frps.config $(1)/etc/config/mini-frps
endef

$(eval $(call BuildPackage,mini-frps))
