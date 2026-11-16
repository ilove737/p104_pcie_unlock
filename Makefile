# SPDX-License-Identifier: GPL-2.0-only
# ============================================================
# p104_pcie_unlock 工程的顶层 Makefile
#
# 它只做一件事：按【本机内核】挑 kernel/<版本> 目录，再交给那个目录里的 Makefile。
# 内核模块必须在【跑 P104 的那台机器】上编（要匹配 /lib/modules/$(uname -r)/build）。
#
#   make            = module + tools（默认）
#   make module     只编 p104_pcie_unlock.ko
#   make tools      只编 tools/ 里的用户态探针（任何 x86_64 机器都能编）
#   make clean      清 kbuild 中间件和 build/
#   make check      跑只读自检（看 LnkSta 那段需要 sudo）
#   make help       打印挑到的内核目录与可用目录
#
# 跨版本旋钮（build.sh 不认，得直接 make）：
#   make module KMOD_DIR=kernel/6.18.48                指定用哪套内核源码目录
#   make module KDIR=/lib/modules/<别的内核>/build     换一套内核 headers 试编
#
# ★ 不要用 sudo —— root 编出来的产物之后改不动（本仓库专门为此修过一次 issue）。
# ============================================================

KVER       := $(shell uname -r)
# 6.12.113+deb13-amd64 → 6.12.113 ；6.18.48-amd64-desktop-rolling → 6.18.48
KVER_SHORT := $(firstword $(subst +, ,$(subst -, ,$(KVER))))
BUILD_DIR  := $(CURDIR)/build
CC         ?= gcc

# 首选「与本机内核短号同名」的目录；没有就退到工程里唯一的那一套
KMOD_DIR := kernel/$(KVER_SHORT)
ifeq ($(wildcard $(KMOD_DIR)/Makefile),)
KMOD_DIR := $(patsubst %/,%,$(dir $(firstword $(wildcard kernel/*/Makefile))))
endif
KMOD_AVAILABLE := $(strip $(foreach d,$(wildcard kernel/*),$(if $(wildcard $(d)/Makefile),$(notdir $(d)) )))

# KDIR 可覆盖：make module KDIR=/lib/modules/<别的内核>/build （只用于跨内核「试编」，产物必须在目标机上跑）
KDIR ?=

ifdef KDIR
KMOD_ARGS := KDIR=$(KDIR)
else
KMOD_ARGS :=
endif

.PHONY: all module tools clean check help

all: module tools

module:
	@if [ ! -f "$(KMOD_DIR)/Makefile" ]; then \
	    echo "✗ kernel/ 下没有能配对本机内核 $(KVER) 的源码目录"; \
	    echo "  工程里已有: $(KMOD_AVAILABLE)"; \
	    echo "  要么新建 kernel/$(KVER_SHORT)/（拷 p104_pcie_unlock.c 与 Makefile，见 README 的「内核特有的坑」）"; \
	    echo "  要么手动指定: make module KMOD_DIR=kernel/<某个已有目录>"; \
	    exit 1; fi
	@echo "本机内核: $(KVER)   源码目录: $(KMOD_DIR)"
	@$(MAKE) --no-print-directory -C $(CURDIR)/$(KMOD_DIR) all $(KMOD_ARGS)
	@if ! ls $(CURDIR)/$(KMOD_DIR)/*.ko >/dev/null 2>&1; then \
	    echo "✗ 编译报成功但没有 .ko 产物，检查 $(KMOD_DIR)/Makefile 里的 obj-m"; exit 1; fi
	@mkdir -p $(BUILD_DIR)
	@cp -f $(CURDIR)/$(KMOD_DIR)/*.ko $(BUILD_DIR)/
	@for f in $(CURDIR)/$(KMOD_DIR)/*.ko; do \
	    echo "  $$(basename $$f) ✓  ($$(stat -c%s $$f) 字节)  →  build/"; done

tools:
	@mkdir -p $(BUILD_DIR)
	@$(CC) -O2 -Wall -o $(BUILD_DIR)/minictx tools/minictx.c -ldl
	@$(CC) -O2 -Wall -o $(BUILD_DIR)/bwtest2 tools/bwtest2.c -ldl
	@echo "  minictx ✓  bwtest2 ✓  →  build/"

clean:
	@for d in kernel/*; do \
	    [ -f "$$d/Makefile" ] && $(MAKE) --no-print-directory -C "$(CURDIR)/$$d" clean >/dev/null 2>&1; \
	done
	@rm -rf $(BUILD_DIR)
	@echo "已清理（kernel/* 的 kbuild 中间件 + build/）"

check:
	@bash tools/check.sh

help:
	@echo "目标: all(默认) / module / tools / clean / check / help"
	@echo "本机内核: $(KVER)   选中的源码目录: $(KMOD_DIR)   可用: $(KMOD_AVAILABLE)"
