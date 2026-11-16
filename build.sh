#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ============================================================
# p104_pcie_unlock 工程的编译入口
#
#   bash build.sh            编译内核模块 + 用户态探针，产物进 build/
#   bash build.sh --user-only   只编 tools/ 里的探针（可以在没有目标内核的机器上跑）
#   bash build.sh --clean      先 make clean 再编
#
# ★ 内核模块必须在【跑 P104 的那台机器】上编：它要匹配本机 /lib/modules/$(uname -r)/build。
# ★ 不要用 sudo 跑这个脚本。以 root 跑时会自动降回调用者的身份（root 产物之后改不动）。
# 本脚本只按 uname -r 挑目录；要换内核 headers 试编请直接 make（KMOD_DIR= / KDIR=）。
# ============================================================

set -u

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${PKG_DIR}" || exit 1

USER_ONLY=0
DO_CLEAN=0
for a in "$@"; do
    case "$a" in
        --user-only)  USER_ONLY=1 ;;
        --clean)      DO_CLEAN=1 ;;
        -h|--help)    sed -n '2,14p' "$0"; exit 0 ;;
        *)            echo "未知参数: $a（可用 --user-only / --clean）"; exit 1 ;;
    esac
done

# ---- 以 root 跑时降权：编译产物必须属于真实用户 ----------------------
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    echo "⚠ 当前是 root，改用 ${SUDO_USER} 的身份重新执行（避免产物归 root）"
    exec sudo -u "${SUDO_USER}" bash "${PKG_DIR}/build.sh" "$@"
fi

KVER="$(uname -r)"
section() { echo; echo "── $* ──────────────────────────────"; }

echo "工程: ${PKG_DIR}"
echo "版本: $(cat VERSION 2>/dev/null || echo '?')"
echo "本机内核: ${KVER}"

[ "${DO_CLEAN}" -eq 1 ] && { section "0. 清理"; make clean; }

# ---- 1. 内核模块 -----------------------------------------------------
if [ "${USER_ONLY}" -eq 0 ]; then
    section "1. 内核模块 p104_pcie_unlock.ko"
    if ! make module; then
        echo
        echo "编译失败的常见原因："
        echo "  · kernel/ 里没有与本机内核匹配的目录 —— 看上面列出的「已有」清单"
        echo "  · 缺内核头:  ls /lib/modules/${KVER}/build"
        echo "  · 编译器与内核构建用的不是同一个 —— 只是警告，不是错误"
        echo "  · 内核开了 CONFIG_MODULE_SIG_FORCE：自编译的 .ko 签不了名，加载会被拒"
        exit 1
    fi
else
    echo "（--user-only：跳过内核模块）"
fi

# ---- 2. 用户态探针 ---------------------------------------------------
section "2. 用户态探针"
make tools || { echo "✗ 探针编译失败（需要 gcc）"; exit 1; }

# ---- 3. 加载前提（只提示，编译不需要它们）---------------------------
section "3. 加载前提（insmod 之前必须满足）"
CFG_OK=1
if [ -e /proc/config.gz ]; then
    for c in CONFIG_KPROBES CONFIG_KALLSYMS CONFIG_KALLSYMS_ALL; do
        if zcat /proc/config.gz | grep -q "^${c}=y"; then
            echo "  ✓ ${c}=y"
        else
            echo "  ✗ ${c} 没开 —— 挂不上 kprobe"
            CFG_OK=0
        fi
    done
    zcat /proc/config.gz | grep -q '^CONFIG_KALLSYMS_ALL=y' || \
        echo "    （★ KALLSYMS_ALL 是最关键的一条：门所在的函数是模块内部符号）"
    if zcat /proc/config.gz | grep -q '^CONFIG_MODULE_SIG_FORCE=y'; then
        echo "  ✗ CONFIG_MODULE_SIG_FORCE=y —— 自编译的 .ko 加载不了"
        CFG_OK=0
    fi
else
    echo "  （/proc/config.gz 不存在，跳过；加载前用 tools/check.sh 核对）"
fi
if [ -e /sys/kernel/security/lockdown ]; then
    echo "  lockdown: $(cat /sys/kernel/security/lockdown)"
fi
[ "${CFG_OK}" -eq 0 ] && echo "  ⇒ 前提不齐，insmod 大概率失败"

# ---- 4. 下一步 -------------------------------------------------------
section "完成"
ls -l build/ | tail -n +2 | sed 's/^/  /'
cat <<'EOF'

下一步（顺序别乱，细节在 README.md）：
  1) python3 tools/locate-gate.py        —— 不带参数就会自动找本机的 nvidia.ko / *.ko.zst
     确认这道门在你这台机器的驱动里能【唯一】命中
  2) fuser -v /dev/nvidia*      —— GPU 被占用时不要推送/重训（allow_busy_retrain）
  3) sudo bash tools/check.sh   —— 只读自检（含运行时挂点是否对上）
  4) sudo insmod build/p104_pcie_unlock.ko && sudo dmesg | tail -40
  5) ./build/minictx  →  /sys/module/p104_pcie_unlock/parameters/cnt_calls 必须增长
     cat /sys/module/p104_pcie_unlock/parameters/cnt_blocked   ← 唯一能证明「拦下了」的数字
  6) ./build/bwtest2 512 15 | grep pinned            ← Gen2 判据（不是 nvidia-smi）
  7) sudo rmmod p104_pcie_unlock

状态：580.119.02 + 6.18.48 上已经跑通过一次（拦截生效、LNKSTA 1041→1042）；
      pinned 带宽、长跑、COMING 路径还没测 —— 见 README.md 的「实测记录」与「还没验证的东西」。
      换驱动或换内核先读 README.md 的「跨版本适用性」。
EOF
