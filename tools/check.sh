#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ============================================================
# p104_pcie_unlock 只读自检
#
#   sudo bash tools/check.sh          完整（LnkSta 与运行时挂点都要 root）
#   bash tools/check.sh               不 root 也能跑，读不到的段会明确说「需要 sudo」
#
# ★ 这个脚本纯只读：不写任何寄存器、不 insmod、不 unbind、不 rmmod。
#   想改动状态请用 insmod/rmmod 自己按 README 的顺序做。
#
# 判据口径（与仓库其余部分一致）：
#   · 是否 Gen2 只看 LNKSTA[3:0] == 2
#   · nvidia-smi 的 PCIe 字段是驱动缓存，不可信
#   · /sys/.../current_speed 在本机这类内核上是空值，也不可用
# ============================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "${0}")" && pwd)"
ROOT=0
[ "$(id -u)" -eq 0 ] && ROOT=1

# 580.119.02 的静态预测（.text 内偏移）。换驱动版本必须用 tools/locate-gate.py 重算。
EXP_LEA_OFF=0x12a686        # 签名起点 lea eax,[rdx-0x1]
EXP_CMP_OFF=0x12a6a1        # cmp eax,0x2   ← kprobe 挂这里
EXP_RET_OFF=0x12a9e8        # 该函数唯一的 return 点（ja 的 bail 目标）
EXP_ANCHOR_OFF=0x8340       # 锚点符号 nv_pci_probe
EXP_LEA2CMP=27              # cmp 距签名起点
EXP_CMP2RET=$(( 0x347 ))    # cmp 距 return 点（0x347 = 839）
EXP_ANCHOR2LEA=$(( EXP_LEA_OFF - EXP_ANCHOR_OFF ))   # 签名起点 − 锚点 = 0x122346

P='── '
say()  { echo "${P}$*"; }
hd()   { echo; echo "══ $*"; }
priv() { echo "  （读不到：$1 需要 root，请用 sudo bash tools/check.sh）"; }

sys() { cat "/sys/module/p104_pcie_unlock/parameters/$1" 2>/dev/null; }

# ── 1. 内核与 kprobe 前提 ────────────────────────────────────────────
hd "1. 内核与 kprobe 前提"
echo "  本机内核: $(uname -r)"
if [ -r /proc/config.gz ]; then
    for c in CONFIG_KPROBES CONFIG_KALLSYMS CONFIG_KALLSYMS_ALL CONFIG_KPROBES_ON_FTRACE; do
        v=$(zcat /proc/config.gz | grep -E "^${c}=" | head -1)
        [ -n "${v}" ] && echo "  ${v}" || echo "  ${c} 未开 / 未设"
    done
    zcat /proc/config.gz | grep -q '^CONFIG_KALLSYMS_ALL=y' || \
        echo "  ⚠ KALLSYMS_ALL 没开 ⇒ 门所在函数（模块内部符号）不进 kallsyms ⇒ can_probe() 会拒绝挂点"
    zcat /proc/config.gz | grep -q '^CONFIG_MODULE_SIG_FORCE=y' && \
        echo "  ⚠ CONFIG_MODULE_SIG_FORCE=y ⇒ 自编译的 .ko 加载不了"
else
    echo "  /proc/config.gz 不可读 ⇒ 用 uname -a 与发行版配置自己核对"
fi
if [ -r /sys/kernel/security/lockdown ]; then
    echo "  lockdown: $(cat /sys/kernel/security/lockdown)"
    grep -q '\[none\]' /sys/kernel/security/lockdown || \
        echo "  ⚠ lockdown 不是 [none] ⇒ int3 类 kprobe 会被拒"
else
    echo "  lockdown: 读不到（可能内核没开 LOCKDOWN）"
fi

# ── 2. 目标设备 ──────────────────────────────────────────────────────
hd "2. 目标设备"
IDS=$(sys device_ids); IDS=${IDS:-1b87}
PAT=$(echo "${IDS}" | tr ' ' '|')
mapfile -t BDFS < <(lspci -Dnn 2>/dev/null | grep -Eio '^[0-9a-f:.]+.*\[10de:('"${PAT}"')\]' | cut -d' ' -f1)
if [ "${#BDFS[@]}" -eq 0 ]; then
    echo "  ✗ 没找到 device id 在 (${IDS}) 的 NVIDIA 卡 ⇒ 先确认卡的 device id，再改 insmod 的 device_ids"
else
    for b in "${BDFS[@]}"; do
        echo "  ${b}  $(lspci -Dnn -s "${b}" | cut -d' ' -f2-)"
        p=$(readlink -f "/sys/bus/pci/devices/${b}" 2>/dev/null)
        [ -n "${p}" ] && echo "     上游端口: $(basename "$(dirname "${p}")")"
    done
fi

# ── 3. 链路状态（唯一判据）──────────────────────────────────────────
hd "3. 链路状态（判据只看 LNKSTA[3:0]）"
read_link() {   # $1=BDF  —— 优先 setpci，退回 lspci -vv
    local b=$1 w
    if command -v setpci >/dev/null 2>&1 && w=$(setpci -s "${b}" CAP_EXP+0x12.w 2>/dev/null) && [ -n "${w}" ]; then
        local sp width
        sp=$(( 0x${w} & 0xf )); width=$(( (0x${w} >> 4) & 0x3f ))
        case ${sp} in
            1) echo "LnkSta=0x${w}  Speed=1 (2.5GT/s, Gen1)  Width=x${width}" ;;
            2) echo "LnkSta=0x${w}  Speed=2 (5GT/s, Gen2)  Width=x${width}" ;;
            3) echo "LnkSta=0x${w}  Speed=3 (8GT/s, Gen3)  Width=x${width}" ;;
            *) echo "LnkSta=0x${w}  Speed=${sp}（异常值）" ;;
        esac
        local c; c=$(setpci -s "${b}" CAP_EXP+0x06.w 2>/dev/null)
        [ -n "${c}" ] && echo "LnkCap=0x${c}  MaxSpeed=$(( 0x${c} & 0xf )) MaxWidth=$(( (0x${c} >> 4) & 0x3f ))"
    elif w=$(lspci -vv -s "${b}" 2>/dev/null | grep -oE 'Lnk(Cap|Sta):[^,]*' | tr '\n' ' '); [ -n "${w}" ]; then
        echo "${w}"
    else
        priv "读 PCIe 配置空间（setpci / lspci -vv）"
    fi
}
for b in "${BDFS[@]:-}"; do
    [ -z "${b}" ] && continue
    echo "  GPU ${b}:"; read_link "${b}" | sed 's/^/    /'
    p=$(readlink -f "/sys/bus/pci/devices/${b}" 2>/dev/null)
    if [ -n "${p}" ]; then
        rp=$(basename "$(dirname "${p}")")
        echo "  上游 ${rp}:"; read_link "${rp}" | sed 's/^/    /'
    fi
done
if [ "${ROOT}" -eq 1 ]; then
    echo "  （sysfs 的 /sys/bus/pci/devices/*/current_speed 在本机是空值，别用它当判据）"
fi

# ── 4. p104_pcie_unlock 模块状态 ───────────────────────────────────────────────
hd "4. p104_pcie_unlock 模块"
if [ ! -d /sys/module/p104_pcie_unlock ]; then
    echo "  未加载。加载：sudo insmod build/p104_pcie_unlock.ko   （先 fuser -v /dev/nvidia*）"
    # 改名前的旧名（这个工程原来叫 gen2hk）—— 还挂着就提醒，避免新旧同时在跑
    if [ -n "$(ls -d /sys/module/gen2hk/parameters/cnt_calls 2>/dev/null)" ]; then
        echo "  ⚠ 内核里还挂着【旧名】的模块 gen2hk（blocked=$(cat /sys/module/gen2hk/parameters/cnt_blocked 2>/dev/null)）"
        echo "    换名后的新模块要先卸旧的：sudo rmmod gen2hk && sudo insmod build/p104_pcie_unlock.ko"
    fi
else
    echo "  已加载   srcversion=$(cat /sys/module/p104_pcie_unlock/srcversion 2>/dev/null)   refcnt=$(cat /sys/module/p104_pcie_unlock/refcnt 2>/dev/null)"
    echo "  参数: gate_mode=$(sys gate_mode) guard_enabled=$(sys guard_enabled) guard_rounds=$(sys guard_rounds)(0=常驻)"
    echo "        push_at_load=$(sys push_at_load) push_at_probe=$(sys push_at_probe) allow_busy_retrain=$(sys allow_busy_retrain)"
    echo "        stats_every_secs=$(sys stats_every_secs)(0=不打周期统计) log_first=$(sys log_first)"
    echo "  定位: res_lea=$(sys res_lea)  res_cmp=$(sys res_cmp)  res_ret=$(sys res_ret)"
    echo "  计数: calls=$(sys cnt_calls) blocked=$(sys cnt_blocked) upgraded=$(sys cnt_upgraded)"
    echo "        pushes=$(sys cnt_pushes) retrains=$(sys cnt_retrains) speed_backs=$(sys cnt_speed_backs) scan_faults=$(sys cnt_scan_faults)"

    c=$(sys cnt_calls); blk=$(sys cnt_blocked)
    if [ "${c:-0}" -gt 0 ] && [ "${blk:-0}" -eq 0 ]; then
        echo "  ⚠ calls 在涨但 blocked=0 ⇒ 门没拦住（挂点不对或没走到那条路）"
    elif [ "${c:-0}" -eq 0 ]; then
        echo "  ⚠ calls=0 ⇒ 还没有 cuInit 走过这条路（build/minictx 可以造一次）"
    else
        echo "  ✓ 拦到了 ${blk}/${c}"
    fi

    # 相对位移核对（不需要 root）
    lea=$(sys res_lea); cmp_=$(sys res_cmp); ret=$(sys res_ret)
    if [ -n "${lea}" ] && [ -n "${cmp_}" ] && [ -n "${ret}" ]; then
        d1=$(( cmp_ - lea )); d2=$(( ret - cmp_ ))
        printf '  位移: cmp-lea=%s（期望 %s）  ret-cmp=%s（期望 %s）\n' \
            "${d1}" "${EXP_LEA2CMP}" "$(printf 0x%x "${d2}")" "$(printf 0x%x "${EXP_CMP2RET}")"
        if [ "${d1}" -eq "${EXP_LEA2CMP}" ] && [ "${d2}" -eq "${EXP_CMP2RET}" ]; then
            echo "  ✓ 位移与 580.119.02 的静态分析一致（这一段不需要 root）"
        else
            echo "  ⚠ 位移对不上 ⇒ 挂的不是那道门，或驱动版本不是 580.119.02"
        fi
    fi

    # 绝对偏移核对（要 root：kptr_restrict 让非 root 看不到地址）
    if [ "${ROOT}" -eq 1 ] && [ -n "${lea}" ]; then
        anchor=$(awk '$3=="nv_pci_probe"{print "0x" $1; exit}' /proc/kallsyms 2>/dev/null)
        if [ -n "${anchor}" ]; then
            off=$(( lea - anchor ))
            printf '  锚点 nv_pci_probe = %s，签名起点(res_lea) − 锚点 = %s（期望 %s）\n' \
                "${anchor}" "$(printf 0x%x "${off}")" "$(printf 0x%x "${EXP_ANCHOR2LEA}")"
            if [ "${off}" -eq "${EXP_ANCHOR2LEA}" ]; then
                printf '  ✓ 运行时挂点与静态预测一致（签名起点在 .text+%s）\n' "$(printf 0x%x "${EXP_LEA_OFF}")"
            else
                echo "  ⚠ 与静态预测不符 ⇒ 已安装的 nvidia.ko 与 tools/locate-gate.py 分析的那份不是同一份"
            fi
        else
            echo "  （/proc/kallsyms 里找不到 nv_pci_probe ⇒ 这份驱动的锚点符号名不同）"
        fi
    else
        priv "读 /proc/kallsyms 里的真实地址（kptr_restrict）"
        echo "  手动核对：sudo awk '\$3==\"nv_pci_probe\"{print \$1}' /proc/kallsyms"
        printf '            锚点 + %s 应该等于 res_lea（当前 %s）\n' \
            "$(printf 0x%x "${EXP_ANCHOR2LEA}")" "${lea:-未定位}"
    fi
fi

# ── 5. 驱动占用情况 ──────────────────────────────────────────────────
hd "5. GPU 是否被占用（推送/重训前必看）"
echo "  nvidia refcnt=$(cat /sys/module/nvidia/refcnt 2>/dev/null)"
h=$(cat /sys/module/nvidia/holders 2>/dev/null); [ -n "${h}" ] && echo "  holders: ${h}"
if command -v fuser >/dev/null 2>&1; then
    out=$(fuser -v /dev/nvidia* 2>&1)
    if [ -n "${out}" ]; then echo "${out}" | sed 's/^/  /'
    else echo "  fuser 没有输出（非 root 只能看到自己的进程，root 跑才完全可靠）"; fi
fi

echo
if [ "${ROOT}" -eq 0 ]; then
    echo "结论：非 root 运行，链路状态与运行时挂点没能核对。完整自检：sudo bash tools/check.sh"
else
    echo "结论：判据只看第 3 段的 LNKSTA[3:0]。第 4 段的计数只证明 hook 的行为，不证明链路。"
fi
