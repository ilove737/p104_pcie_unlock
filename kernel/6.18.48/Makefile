# SPDX-License-Identifier: GPL-2.0-only
# 只编译 p104_pcie_unlock（一个 ko 搞定：kprobe 拦降速 + 推送 + 守卫）
obj-m := p104_pcie_unlock.o

# 默认拿【本机运行内核】的 build 目录 —— 产物本来就该在这台机器上跑。
# 想在别的内核的 headers 下「试编」（跨内核验证源码兼容性）：
#   make KDIR=/lib/modules/<别的内核>/build
#   （从工程根：make module KDIR=...，会自动传下来）
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all clean
