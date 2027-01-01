include $(TOPDIR)/rules.mk

# mini-frps: 自研极简 C 版 frp 服务端（TCP + token 鉴权）。同时支持：
#   - frp wire protocol v2（AES-256-GCM 控制通道，兼容 mini-frpc / frp 0.72）
#   - frp wire protocol v1（TLS + yamux + 传统 AES-128-CFB 控制流，兼容官方 frpc 0.70 与 Lucky 内置 frpc 默认配置）
# 源码随仓库自带，无需下载。
PKG_NAME:=mini-frps
PKG_VERSION:=0.3.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/mini-frps
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Mini frp server (C, frp wire protocol v1 + v2, compatible with frpc 0.70 / Lucky / mini-frpc)
  DEPENDS:=@aarch64 +libmbedtls
  URL:=https://github.com/gengnan88/rtl9617c-immortalwrt-build
endef

define Package/mini-frps/description
  Tiny single-file C implementation of an frp server (TCP proxy only) that
  speaks frp wire protocol v1 (TLS + yamux + AES-128-CFB control channel, as
  used by official frpc 0.70 / Lucky built-in frpc defaults) as well as frp
  0.72 wire protocol v2 (AES-256-GCM control channel) compatible with mini-frpc.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) -O2 -w -DUSE_MBEDTLS -o $(PKG_BUILD_DIR)/mini-frps $(PKG_BUILD_DIR)/mini-frps.c $(TARGET_LDFLAGS) -lmbedtls -lmbedx509 -lmbedcrypto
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
