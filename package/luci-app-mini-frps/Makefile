include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI mini-frps server control
LUCI_DESCRIPTION:=LuCI page to manage the built-in mini-frps (tiny C frp server, frp wire v2)
LUCI_DEPENDS:=+luci-base +mini-frps
LUCI_PKGARCH:=all
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
