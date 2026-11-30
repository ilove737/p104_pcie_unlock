// SPDX-License-Identifier: GPL-2.0-only
/*
 * p104_pcie_unlock.c —— 一个 ko 完成解锁：用 kprobe 拦下驱动自己的「降速决策」，
 *             不改 nvidia.ko 一个字节，不需要重载驱动。
 *
 * ── 和 01-gen2-patch.sh（2 字节补丁）的关系 ────────────────────────────────
 * 补丁改的是【磁盘上的 nvidia.ko】：必须重载驱动才生效；DKMS 重编或驱动升级
 * 会让它静默丢失（某天带宽突然腰斩）；换驱动版本要重新找偏移。
 *
 * 本模块改的是【运行中内核里的行为】：
 *   · 不碰磁盘文件，insmod 就生效
 *   · 靠【32 字节指令签名】在运行时定位，不写死偏移
 *   · 找不到签名就报错退出，绝不做猜测性写入
 *   · nvidia 卸载/重载后自动重新挂上（模块通知器）
 *
 * ── 拦在哪、为什么这样跳是安全的 ──────────────────────────────────────────
 * 驱动每次 cuInit 都会主动把链路降回 Gen1：
 *   rm_init_adapter → set_link_speed(mode=1) → 写 0x8C040.SPEED=2 → 2.5GT/s
 * 那个函数入口有一条 mode 白名单（580.119.02 实测，函数名 _nv017089rm）：
 *
 *   12a680  endbr64
 *   12a684  push r15
 *   12a686  lea  eax,[rdx-0x1]        ; eax = mode - 1      ← 签名起点
 *   12a689  push r14 / push r13 / mov r13,rdi / push r12
 *   12a692  xor  r12d,r12d            ; 返回值先清 0
 *   12a695  push rbx / sub rbp,0x40
 *   12a69a  mov  [rbp+0x10],rsi
 *   12a69e  mov  [rbp+0xc],edx        ; mode 存到栈上
 *   12a6a1  cmp  eax,0x2              ; (mode-1) > 2 ?      ← kprobe 挂这条
 *   12a6a4  ja   0x12a9e8             ; bail
 *
 *   12a9e8  pop rbx / mov eax,r12d / pop r12,r13,r14,r15 / add rbp,0x40 / ret
 *           → 返回 0 = NV_OK / CUDA_SUCCESS，驱动认为设置成功，不报错不重试
 *
 * handler 里：eax == 0（即 mode == 1）时把 regs->ip 改成 0x12a9e8，并返回非 0。
 * 内核语义（arch/x86/kernel/kprobes/core.c）：
 *   "If we have a pre-handler and it returned non-zero, that means user handler
 *    setup registers to exit to another instruction, we must skip the single stepping."
 * 也就是：被探的 cmp 不执行，直接用改过的寄存器从 return 点继续。
 *
 * 与 2 字节补丁等价：跳的是 ja 自己的目标；此时 prologue 已执行完（rbx/r12~r15 已压栈、
 * rbp 已减 0x40、r12d 已 xor 清零），栈与寄存器状态和驱动自己走到 bail 时完全一致。
 * 跳过的只有 cmp 和 ja 两条，它们只影响标志位，而 return 点不读标志位。
 * mode=2/3/≥4 的判据与分支一行都不动。
 *
 * ── 为什么不能按函数名 hook ───────────────────────────────────────────────
 * 同一个功能在不同驱动版本里内部函数名不同：580.178.04 是 _nv017105rm，
 * 580.119.02 是 _nv017089rm。按名字挂会挂到完全无关的函数上。只认指令签名。
 *
 * ── 定位顺序 ─────────────────────────────────────────────────────────────
 *   1) 参数 gate_addr：人工指定签名起点（= lea 的运行时地址），仍会逐字节核对
 *   2) nvidia 已加载：以 nv_pci_probe 的运行时地址为锚点，前后各扫 coresize
 *      （/sys/module/nvidia/coresize；要手工指定就 scan_back_mb / scan_fwd_mb）。
 *      分块 copy_from_kernel_nofault：碰到不可读页只跳过并计数，不会 oops
 *   3) nvidia 还没加载（通知器 MODULE_STATE_COMING）：直接用 mod->mem[MOD_TEXT]
 *      的精确边界，只扫代码段
 *   4) 命中必须唯一：0 处 → 报错并说明如何重新定位；≥2 处 → 打印全部候选后拒绝
 *   5) 附加校验：ja 的 disp32 幅度 < 0x20000；return 点起 24 字节内必须出现 0xc3(ret)；
 *      签名前 4..12 字节里应有 endbr64（缺了只告警，非 CET 构建也可能命中）
 *   6) 命中「已打过 2 字节补丁」的形态（imm 变 fe / 01）→ 说明补丁已在内存里生效，
 *      不再重复挂 hook，只做推送与守卫
 *
 * ── gate_mode ─────────────────────────────────────────────────────────────
 *   1（默认）：hook 挂在 cmp 上，eax==0（即 mode==1）时跳到该函数自己的 return 点。
 *              等价于 2 字节补丁里「mode==1 不进降 Gen1 那段」，而且更干净：整段都不执行。
 *   0：不挂 hook，只靠守卫把 SPEED 按回 1（用来对照、或 hook 位置不确定时兜底）。
 *   2（实验）：hook 挂在 lea 上，把 dx 从 1 改成 2 后返回 0，让驱动自己走 mode=2 那条路。
 *              驱动在 mode2 分支前会查它自己的 Gen2 能力位，能力位为 0 时它自己 bail，
 *              所以最坏情况是「什么也没发生」。★ 未实测，只用于定位能力位。
 *
 * ── 推送与守卫（时序沿用 6.12.113 版 gen2kr 的全部结论）─────────────────────
 *   ① 解锁端点声明 0x8E110/0x8E11C/0x8E120/0x8E12C、0x8841C、0x8C2C0 清 DIS_G2
 *   ② 0x8C040 SPEED=1（★ Pascal 编码 1=5GT/s）—— 绝不写 bit0(COMMIT)
 *   ③ 0x8872C=6 触发 LTSSM 训练 → 等 stage_gap_ms → 两端 LNKCTL2 TLS=2 → 根端口 Retrain
 *   守卫：连续 debounce_cnt 次读到 Gen1 才重训；写 SPEED 后等 speed_settle_ms；
 *         两次完整重训之间至少 retrain_min_ms；两段之间 stage_gap_ms。
 *   读-改-写前双校验：值 != 0xffffffff 且 bit0(COMMIT)==0（漏掉 COMMIT 那条曾打挂过卡）。
 *   本模块【绝不自动 unbind】：GPU 被占用时 unbind 会让进程卡在
 *   device_release_driver_internal 里（D 态、kill -9 无效、只能整机重启）。
 *
 * ── 已知的未验证点（诚实标注）──────────────────────────────────────────────
 * 上游仓库 docs/原理-驱动为什么降Gen1.md 说「rm_init_adapter 是分界线，在那之后推只改寄存器，
 * RM 内部数据面仍按 Gen1（SKP OS 顺序集、credits、MPSS）」。本模块保证
 * 「insmod 推一次 + 每次 probe 都推 + 驱动不再降回去」；但若 insmod 时 GPU 已被占用，
 * 可能得到「LNKSTA=2 而带宽还是 0.78」—— 要下次 probe（重启，或 GPU 空闲时 unbind/bind）
 * 才拿满带宽。唯一判据：跑 bwtest2 512 15 看数字。
 *
 * ── 目前这个文件的验证状态 ─────────────────────────────────────────────────
 *   ✅ 6.18.48 编译通过、无警告；用的外部符号全部是内核 EXPORT 的
 *      （__module_text_address / find_kallsyms_symbol_value 没有导出，用了会被 modpost 拒）
 *   ✅ 门的位置对着 580.119.02 的 .text 逐字节核过：32 字节签名全文件【唯一】命中
 *      0x12a686；ja 目标 0x12a9e8 处确是 pop rbx / mov eax,r12d / … / ret
 *   ✅ 「pre_handler 返回非 0 ⇒ 跳过单步、直接用改过的 regs 继续」在 6.18 的
 *      arch/x86/kernel/kprobes/core.c:kprobe_int3_handler() 里确实如此
 *   ✅ 真机加载过（2026-11-11，6.18.48-amd64-desktop-rolling + 580.119.02）：
 *      扫描命中 lea=0xffffffffc212a686 / cmp=0xffffffffc212a6a1 / ret=0xffffffffc212a9e8，
 *      与上面的静态偏移只差模块基址 0xffffffffc2000000；cnt_calls 与 cnt_blocked 同步增长
 *      （每一次 mode==1 都被拦下），一次完整重训后 LNKSTA 从 1041 变 1042（Gen2）
 *   ⬜ 还没测：pinned 带宽（bwtest2 512 15 的数字）、长跑稳定性、
 *      COMING 路径（先 insmod 本模块、后加载 nvidia）
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/pci.h>
#include <linux/pci_regs.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/workqueue.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/elf.h>
#include <linux/notifier.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <linux/sizes.h>
#include <linux/types.h>

#define NV_VENDOR	0x10de

/*
 * ---------- BAR0 链路寄存器 ----------
 * 配方来自参考项目 p104-unlock-v3（skbskhud）v1.1/v1.2 的 ApplyLiveGroup()，
 * 是在同一张 P104-100 上实测「秒级把 PCIe 声明从 Gen1 翻到 Gen2、无需复位」的一组。
 * ★ 旧的 XP3G(0x8E11x) + 置 0x8841C bit11/13/15 那套是复位前置路径的写法，
 *   live 路径用它永远锁不上（参考项目明确点名：v1.0 把 bit13 写反、从不写 0x2241C）。
 */
#define OFF_LTSSM	0x8872C	/* NV_XVE_FUSE_OVERRIDE：写 6 = CHANGE_SPEED_WIDTH */
#define OFF_PTOP_FS4	0x2241C	/* NV_PTOP_FS4：bit0,7=1 —— live 声明开关（关键） */
#define OFF_PRIV_MISC1	0x8841C	/* NV_XVE_PRIV_MISC_1：清 bit14:13 = GEN2_DIS */
#define OFF_CYA0	0x8C2C0	/* NV_XP_PL_CYA_0：清 bit2 */
#define OFF_CYA1	0x8C300	/* NV_XP_PL_CYA_1：清 bit4 */
#define OFF_LINKCFG0	0x8C040	/* NV_XP_PL_LINK_CONFIG_0：SPEED[19:18]；bit31/29 宽度 arm */
#define OFF_LCTRL2	0x8C1C0	/* NV_XP_PL_LCTRL_2：[19:16]=2 目标速率 Gen2 */
#define OFF_VSEC_HIER	0x88610	/* NV_XVE_VSEC_HIERARCHY：置 bit0、清 bit12 */
#define BAR0_MAP_LEN	0x100000	/* 要碰的寄存器都在 0x90000 以内 */

/* ---------- 宽度声明 x16（0x8C040 bit31）----------
 * 配方来自参考项目 p104-unlock-v3 的 width_arm()。★ 只在 Gen2 已达成后调用。
 *   LINKCFG0_SAFE = 0x8C040 工厂安全整字（bit31=0, bit29=1, SPEED=2.5GT）—— 回退用
 *   WIDTH_ARM     = bit31 —— arm/commit 位
 * 铁律：撤销宽度【绝不用掩码单 bit 清 bit31】（会写出 bit31=0 & bit29=0 → 掉卡），
 *       必须整字写回 LINKCFG0_SAFE。 */
#define LINKCFG0_SAFE	0x20085800u
#define WIDTH_ARM	0x80000000u

/*
 * 32 字节指令签名：从 lea 起，到 ja 的 opcode 止（disp32 紧随签名之后）。
 * 580.178.04 与 580.119.02 实测一致，且各自在 .text 内唯一命中。
 */
static const u8 sig_orig[32] = {
	0x8d, 0x42, 0xff,			/* lea  eax,[rdx-0x1]  */
	0x41, 0x56, 0x41, 0x55,			/* push r14 / r13    */
	0x49, 0x89, 0xfd,			/* mov  r13,rdi      */
	0x41, 0x54,				/* push r12          */
	0x45, 0x31, 0xe4,			/* xor  r12d,r12d    */
	0x53,					/* push rbx          */
	0x48, 0x83, 0xed, 0x40,			/* sub  rbp,0x40     */
	0x48, 0x89, 0x75, 0x10,			/* mov  [rbp+0x10],rsi */
	0x89, 0x55, 0x0c,			/* mov  [rbp+0xc],edx */
	0x83, 0xf8, 0x02,			/* cmp  eax,0x2      */
	0x0f, 0x87,				/* ja   rel32        */
};

/* 01-gen2-patch.sh 打过的形态（0xff→0xfe、0x02→0x01）：用来识别「补丁已在内存里」 */
static const u8 sig_patched[32] = {
	0x8d, 0x42, 0xfe,
	0x41, 0x56, 0x41, 0x55,
	0x49, 0x89, 0xfd,
	0x41, 0x54,
	0x45, 0x31, 0xe4,
	0x53,
	0x48, 0x83, 0xed, 0x40,
	0x48, 0x89, 0x75, 0x10,
	0x89, 0x55, 0x0c,
	0x83, 0xf8, 0x01,
	0x0f, 0x87,
};

#define SIG_LEN		32
#define SIG_OFF_CMP	27	/* cmp eax,0x2 —— kprobe 落点 */
#define SIG_OFF_DISP	32	/* ja 的 disp32（签名之后） */
#define SIG_DISP_TOTAL	36	/* 签名起点 + 36 + disp32 = return 点 */
#define HIT_CAP		4

/*
 * ---------- live 写组 ----------
 * 与参考项目 p104-unlock-v3 v1.1/v1.2 的 LIVE_GROUP 逐字一致（★ 顺序不能改）。
 * 每项：(偏移, 掩码, 目标值, 名字)；按 (old & ~mask) | (value & mask) 读-改-写。
 * 这 8 步会把 PCIe 声明实时从 Gen1(0x02) 翻到 Gen2(0x06)，无需复位。
 */
static const struct reg_op {
	u32 off;
	u32 mask;
	u32 val;
	const char *name;
} live_group[] = {
	{ 0x8872C, 0x0000000Fu, 0x00000006u, "FUSE_OVERRIDE=6 (CHANGE_SPEED_WIDTH)" },
	{ 0x2241C, 0x00000081u, 0x00000081u, "PTOP_FS4 bits0,7=1（live 声明开关）" },
	{ 0x8841C, 0x00006000u, 0x00000000u, "清 PRIV_MISC_1 bits14:13 (GEN2_DIS=0)" },
	{ 0x8C2C0, 0x00000004u, 0x00000000u, "CYA_0 bit2=0" },
	{ 0x8C300, 0x00000010u, 0x00000000u, "CYA_1 bit4=0" },
	{ 0x8C040, 0x000C0000u, 0x00040000u, "LINK_CONFIG_0 SPEED[19:18]=1 (5GT/s)" },
	{ 0x8C1C0, 0x000F0000u, 0x00020000u, "LCTRL_2[19:16]=2 (5GT/s)" },
	{ 0x88610, 0x00001001u, 0x00000001u, "VSEC_HIER bit0=1, bit12=0" },
};
#define LIVE_GROUP_N	ARRAY_SIZE(live_group)

/* ============================================================
 * 1. 变量
 * ============================================================ */

/* 行为 */
static int gate_mode = 1;		/* 0=不拦只守卫；1=拦掉 mode=1（默认）；2=把 mode=1 改成 2（实验） */
MODULE_PARM_DESC(gate_mode, "0=不挂 hook 只靠守卫；1=拦掉驱动 mode=1 的降速分支（默认）；2=实验：把送进白名单的 mode 1 改成 2");
static int push_at_load = 1;		/* insmod 时链路仍是 Gen1 就立刻推一次 */
MODULE_PARM_DESC(push_at_load, "1=insmod 时若仍是 Gen2 以下就立刻推一次（默认）");
static int push_at_probe = 1;		/* 每次 nv_pci_probe 返回都推一次 */
MODULE_PARM_DESC(push_at_probe, "1=每次 nv_pci_probe 返回都推一次（默认）");
static bool guard_enabled = true;	/* 守卫兜底；hook 正常时它应当零动作 */
MODULE_PARM_DESC(guard_enabled, "守卫兜底开关，默认开；hook 正常时它应当一次都不动手");
static int log_first = 5;		/* 前 N 次拦截打日志，其余只计数 */
MODULE_PARM_DESC(log_first, "前 N 次拦截/升级打日志，其余只累加计数，默认 5");

/* 定位 */
static unsigned long gate_addr;		/* 人工指定的签名起点运行时地址；0 = 自动定位 */
MODULE_PARM_DESC(gate_addr, "人工指定「lea eax,[rdx-0x1]」的运行时地址（0=自动扫描）；自动定位失败时用 locate-gate.py 算出来再传");
static int scan_back_mb;		/* 0 = 用 /sys/module/nvidia/coresize 兜底 */
MODULE_PARM_DESC(scan_back_mb, "锚点 nv_pci_probe 往前扫多少 MB，0=用 coresize（默认）");
static int scan_fwd_mb;		/* 0 = 用 /sys/module/nvidia/coresize 兜底 */
MODULE_PARM_DESC(scan_fwd_mb, "锚点往后扫多少 MB，0=用 coresize（默认）");

/* 目标卡 */
static char device_ids_buf[64] = "1b87";	/* 1b87=P104-100 1c07=P106-100 1b07=P102-100 */
MODULE_PARM_DESC(device_ids, "逗号/空格分隔的 PCI device id（16 进制），默认 1b87=P104-100");
static char target_bdf_buf[64] = "";		/* 例 0000:05:00.0；多卡时必须给 */
MODULE_PARM_DESC(target_bdf, "只对这一个新的 BDF 动手，例 0000:05:00.0；同型多卡时必须给");

/* 守卫时序（参数名与 6.12.113 版 gen2kr 保持一致） */
static int guard_rounds;		/* 0 = 常驻 */
MODULE_PARM_DESC(guard_rounds, "守卫轮数，0=常驻（默认）");
static int guard_period_ms = 200;
MODULE_PARM_DESC(guard_period_ms, "守卫周期 ms，默认 200");
static int debounce_cnt = 3;
MODULE_PARM_DESC(debounce_cnt, "连续多少次读到 Gen1 才重训，默认 3");
static int retrain_min_ms = 2000;
MODULE_PARM_DESC(retrain_min_ms, "两次完整重训尝试最小间隔 ms，默认 2000；0=不限（危险）");
static int stage_gap_ms = 150;
MODULE_PARM_DESC(stage_gap_ms, "stage0→stage1（根端口 Retrain）间隔 ms，默认 150");
static int speed_settle_ms = 800;
MODULE_PARM_DESC(speed_settle_ms, "按回 SPEED 后等待多少 ms 才允许重训，默认 800");
static int allow_busy_retrain = 1;
MODULE_PARM_DESC(allow_busy_retrain, "1=GPU 被占用时也允许重训（默认）；0=忙时只按回 SPEED");
static int stats_every_secs;		/* 0 = 不打周期统计（默认安静） */
MODULE_PARM_DESC(stats_every_secs,
		 "每 N 秒打一行 [统计]，默认 0=不打；运行时写这个参数下一轮守卫即生效");
static bool width_x16;			/* Gen2 达成后 arm 宽度声明 x16（默认关） */
MODULE_PARM_DESC(width_x16,
		 "1=Gen2 达成后 arm 0x8C040 bit31 宽度声明 x16，并对两端做物理宽度 retrain（默认 0=不动宽度）；物理能否到 x16 取决于是否确有 16 lane/已补耦合电容");

/* 定位结果（insmod 后可从 /sys/module/p104_pcie_unlock/parameters/ 读出来核对） */
static unsigned long res_lea, res_cmp, res_ret;

/* 计数器 */
static unsigned int cnt_calls, cnt_blocked, cnt_upgraded;
static unsigned int cnt_pushes, cnt_retrains, cnt_scan_faults;
static unsigned int cnt_decl_replays;		/* 守卫检测到声明丢失后重放 live 写组的次数 */
static unsigned int cnt_width_arm_ok, cnt_width_arm_fail;	/* 宽度声明 x16 成功/回退次数 */
static unsigned int cnt_width_retrain_ok, cnt_width_retrain_fail;	/* 物理宽度 retrain 成功/失败次数 */
/* 仿 v1.2 的 MAX_PHYSICAL_RETRAIN_FAILS：连续这么多次 retrain 未达 x16，
 * 判定本机未补 AC 耦合电容（物理就是 x4），本次加载内停止物理宽度 retrain，
 * 避免对无电容卡做无意义且带风险的反复重训。成功一次则清零。 */
static int width_retrain_max_fail = 2;
static unsigned int width_retrain_streak;	/* 当前连续失败次数 */
static bool width_retrain_giveup;		/* 已达阈值 → 放弃物理 retrain */
static unsigned long jif_width_retrain_last;	/* 上次 retrain 的时刻（≥3s 防抖） */

module_param(gate_mode, int, 0444);
module_param(push_at_load, int, 0444);
module_param(push_at_probe, int, 0444);
module_param(guard_enabled, bool, 0644);
module_param(log_first, int, 0644);
module_param(gate_addr, ulong, 0444);
module_param(scan_back_mb, int, 0444);
module_param(scan_fwd_mb, int, 0444);
module_param_string(device_ids, device_ids_buf, sizeof(device_ids_buf), 0444);
module_param_string(target_bdf, target_bdf_buf, sizeof(target_bdf_buf), 0444);
module_param(guard_rounds, int, 0644);
module_param(guard_period_ms, int, 0644);
module_param(debounce_cnt, int, 0644);
module_param(retrain_min_ms, int, 0644);
module_param(stage_gap_ms, int, 0644);
module_param(speed_settle_ms, int, 0644);
module_param(allow_busy_retrain, int, 0644);
module_param(stats_every_secs, int, 0644);
module_param(width_x16, bool, 0644);
module_param(res_lea, ulong, 0444);
module_param(res_cmp, ulong, 0444);
module_param(res_ret, ulong, 0444);
module_param(cnt_calls, uint, 0444);
module_param(cnt_blocked, uint, 0444);
module_param(cnt_upgraded, uint, 0444);
module_param(cnt_pushes, uint, 0444);
module_param(cnt_retrains, uint, 0444);
module_param(cnt_scan_faults, uint, 0444);
module_param(cnt_decl_replays, uint, 0444);
module_param(cnt_width_arm_ok, uint, 0444);
module_param(cnt_width_arm_fail, uint, 0444);
module_param(cnt_width_retrain_ok, uint, 0444);
module_param(cnt_width_retrain_fail, uint, 0444);
module_param(width_retrain_max_fail, int, 0644);
MODULE_PARM_DESC(width_retrain_max_fail,
		 "物理宽度 retrain 连续失败达此数即判定本机未补电容、本次加载内停止 retrain（默认 2；0=永不放弃，一直重训）");
static int width_retrain_streak_show_set(const char *val, const struct kernel_param *kp);
module_param_call(width_retrain_streak, width_retrain_streak_show_set, param_get_uint, &width_retrain_streak, 0644);
MODULE_PARM_DESC(width_retrain_streak, "当前物理 retrain 连续失败数；写 0 可手动重置放弃状态重试");

/* 内部状态 */
static unsigned int tgt_ids[8];
static int n_tgt_ids;
static int bdf_domain, bdf_bus, bdf_slot;
static bool bdf_given;

static u16 target_device_id;			/* 活体检查用：目标卡的 device id */
static struct pci_dev *target_dev;		/* 模块存活期间一直持有一份引用 */

static struct kprobe kp_gate;
static struct kretprobe kr_probe;
static bool hook_on, probe_kp_on;
static bool driver_patched;			/* 内存里的驱动已带 2 字节补丁 */
static bool stopping;				/* nvidia 正在卸载 / 模块正在卸载 */

static struct work_struct work_push;
static struct delayed_work work_guard;
static bool push_pending;

static int guard_left, guard_ticks, guard_stats_rounds;
static int retrain_stage, low_streak;
static unsigned long jif_last_try, jif_last_speed, jif_stage_start;
static int ref_baseline = -1;

/* ============================================================
 * 2. 函数
 * ============================================================ */

/* ---------- 参数解析 ---------- */

static int parse_params(void)
{
	char buf[64], *p, *tok;
	unsigned long parts[4];
	unsigned int v;
	int i, np;

	n_tgt_ids = 0;
	strscpy(buf, device_ids_buf, sizeof(buf));
	p = buf;
	while ((tok = strsep(&p, " ,")) != NULL) {
		if (!*tok)
			continue;
		if (kstrtouint(tok, 16, &v)) {
			pr_err("p104_pcie_unlock: device_ids 里有一项解析不了：%s（要 16 进制 device id，如 1b87）\n",
			       tok);
			return -EINVAL;
		}
		if (n_tgt_ids == ARRAY_SIZE(tgt_ids)) {
			pr_err("p104_pcie_unlock: device_ids 超过 %zu 个\n", ARRAY_SIZE(tgt_ids));
			return -EINVAL;
		}
		tgt_ids[n_tgt_ids++] = v;
	}
	if (!n_tgt_ids) {
		pr_err("p104_pcie_unlock: device_ids 为空\n");
		return -EINVAL;
	}

	bdf_given = false;
	if (*target_bdf_buf) {
		strscpy(buf, target_bdf_buf, sizeof(buf));
		for (p = buf; *p; p++)
			if (*p == ':' || *p == '.')
				*p = ' ';
		p = buf;
		np = 0;
		while ((tok = strsep(&p, " ")) != NULL) {
			if (!*tok)
				continue;
			if (np == ARRAY_SIZE(parts) || kstrtoul(tok, 16, &parts[np])) {
				pr_err("p104_pcie_unlock: target_bdf=\"%s\" 解析失败（例 0000:05:00.0 或 05:00.0）\n",
				       target_bdf_buf);
				return -EINVAL;
			}
			np++;
		}
		if (np == 4) {
			bdf_domain = (int)parts[0];
			bdf_bus = (int)parts[1];
			bdf_slot = (int)parts[2];
			if (parts[3] >= 8) {
				pr_err("p104_pcie_unlock: target_bdf 只支持 function 0-7\n");
				return -EINVAL;
			}
		} else if (np == 3) {
			bdf_domain = 0;
			bdf_bus = (int)parts[0];
			bdf_slot = (int)parts[1];
			if (parts[2] >= 8) {
				pr_err("p104_pcie_unlock: target_bdf 只支持 function 0-7\n");
				return -EINVAL;
			}
		} else {
			pr_err("p104_pcie_unlock: target_bdf=\"%s\" 字段数不对（要 domain:bus:slot.fn 或 bus:slot.fn）\n",
			       target_bdf_buf);
			return -EINVAL;
		}
		bdf_given = true;
	}

	if (gate_mode < 0 || gate_mode > 2) {
		pr_err("p104_pcie_unlock: gate_mode 只能是 0/1/2（当前 %d）\n", gate_mode);
		return -EINVAL;
	}
	if (guard_period_ms < 20)
		guard_period_ms = 20;
	if (scan_back_mb < 0)
		scan_back_mb = 0;
	if (scan_fwd_mb < 0)
		scan_fwd_mb = 0;

	for (i = 0; i < n_tgt_ids; i++)
		pr_info("p104_pcie_unlock: 目标 device id = %04x:%04x\n", NV_VENDOR, tgt_ids[i]);
	if (bdf_given)
		pr_info("p104_pcie_unlock: 只认 BDF %04x:%02x:%02x.%d\n",
			bdf_domain, bdf_bus, bdf_slot, 0);
	return 0;
}

/* ---------- 目标卡 ---------- */

static bool bdf_matches(const struct pci_dev *dev)
{
	return pci_domain_nr(dev->bus) == bdf_domain &&
	       dev->bus->number == bdf_bus &&
	       PCI_SLOT(dev->devfn) == bdf_slot;
}

/*
 * 找目标卡。★ 只有一张才返回：多卡必须 target_bdf 指定。
 * 6.12 版踩过：硬编码 01:00.0 时对着另一张卡（已满速的 P100）解锁，
 * 读出「CAP2=0x0006 而 LNKSTA 恒 1041」的假锁死。
 */
static struct pci_dev *find_target(bool noisy)
{
	struct pci_dev *found = NULL, *d = NULL;
	int total = 0;
	unsigned int i;

	for (i = 0; i < n_tgt_ids; i++) {
		while ((d = pci_get_device(NV_VENDOR, tgt_ids[i], d)) != NULL) {
			if (bdf_given && !bdf_matches(d))
				continue;
			total++;
			if (!found)
				found = pci_dev_get(d);
		}
	}
	if (total == 1)
		return found;

	if (noisy) {
		if (total == 0) {
			pr_err("p104_pcie_unlock: 找不到 device id 匹配的卡（device_ids=%s）\n", device_ids_buf);
			pr_err("p104_pcie_unlock: 先看本机有什么卡：lspci -Dn | grep ' 10de:'\n");
		} else {
			pr_err("p104_pcie_unlock: 找到 %d 张目标卡，不能自动决定动哪一张\n", total);
			pr_err("p104_pcie_unlock: 必须传 target_bdf=0000:BB:DD.F，否则可能改到别的卡的链路\n");
		}
	}
	if (found)
		pci_dev_put(found);
	return NULL;
}

/* ---------- nvidia 是否在、是否忙 ---------- */

static int read_sysfs_int(const char *path, unsigned long *out)
{
	struct file *f;
	char buf[24] = { 0 };
	loff_t pos = 0;
	ssize_t n;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return -1;
	n = kernel_read(f, buf, sizeof(buf) - 1, &pos);
	filp_close(f, NULL);
	if (n <= 0)
		return -1;
	if (kstrtoul(buf, 10, out))
		return -1;
	return 0;
}

static int read_nvidia_refcnt(void)
{
	unsigned long v;

	if (read_sysfs_int("/sys/module/nvidia/refcnt", &v))
		return -1;
	return (int)v;
}

static bool nvidia_present(void)
{
	return read_nvidia_refcnt() >= 0;
}

static unsigned long read_nvidia_coresize(void)
{
	unsigned long v = 0;

	read_sysfs_int("/sys/module/nvidia/coresize", &v);
	return v;
}

/* 忙判据：init 时采样基线，高于基线才算忙（nvidia_uvm/modeset 常驻会占引用） */
static bool gpu_busy(void)
{
	int refs = read_nvidia_refcnt();

	if (refs < 0)
		return true;			/* 读不到 → 保守当作忙 */
	if (ref_baseline < 0) {
		ref_baseline = refs;
		return false;
	}
	return refs > ref_baseline;
}

/* ---------- BAR0 读写：统一安全入口 ---------- */

/*
 * 活体检查：卡还在总线上吗？
 * 参考项目的铁律（2026-10-29 教训）：必须先确认「卡还在不在」再去读 BAR0 ——
 * 掉卡后读 BAR0 会挂死。内核里等价做法是读配置空间的 vendor/device。
 */
static bool dev_alive(void)
{
	u16 vid = 0, did = 0;

	if (!target_dev)
		return false;
	if (pci_read_config_word(target_dev, PCI_VENDOR_ID, &vid))
		return false;
	if (pci_read_config_word(target_dev, PCI_DEVICE_ID, &did))
		return false;
	return vid == NV_VENDOR && did == target_device_id;
}

/*
 * 0x8C040 写值合法性：bit31 与 bit29 必须【恰好一个】为 1。
 * 参考项目实测：bit31=0 且 bit29=0 掉卡 2/2；bit31=1 且 bit29=1 掉卡 1/1。
 * 普通速度更新只会动 SPEED[19:18]、保留 bit31/bit29，所以天然合法；
 * 这道闸是拦住未来可能的误写（尤其宽度 arm 路径）。
 */
static bool linkcfg0_legal(u32 v)
{
	return !!(v & 0x80000000u) != !!(v & 0x20000000u);
}

/*
 * BAR0 读-改-写：统一安全入口。
 *   · 写前活体检查（掉卡后读 BAR0 会挂死，必须先确认卡在）
 *   · 白名单：只允许写 live_group 里那 8 个偏移，其它一律拒绝
 *   · 0x8C040 过 linkcfg0_legal 闸（bit31/bit29 不能同时为 0 或同时为 1）
 *   · 写后 20ms 回读校验，不一致只告警不重试（避免和驱动打架）
 * 返回 true = 已是目标状态或写入并回读一致。
 */
static bool rmw_reg(void __iomem *bar, u32 off, u32 mask, u32 val, const char *who)
{
	u32 old, nv, rb;
	int i;
	bool whitelisted = false;

	for (i = 0; i < (int)LIVE_GROUP_N; i++)
		if (live_group[i].off == off)
			whitelisted = true;
	if (!whitelisted) {
		pr_warn("p104_pcie_unlock: [%s] 拒绝写非白名单寄存器 0x%06x\n", who, off);
		return false;
	}

	if (!dev_alive()) {
		pr_warn("p104_pcie_unlock: [%s] 写 0x%06x 前活体检查失败（卡不在总线上）—— 中止\n",
			who, off);
		return false;
	}

	old = readl(bar + off);
	if (old == 0xFFFFFFFFu) {
		pr_warn("p104_pcie_unlock: [%s] 0x%06x 读到 0xffffffff（链路可能已断）—— 中止\n",
			who, off);
		return false;
	}

	nv = (old & ~mask) | (val & mask);
	if (off == OFF_LINKCFG0 && !linkcfg0_legal(nv)) {
		pr_warn("p104_pcie_unlock: [%s] 拒绝写非法 0x8C040 值 %08x"
			"（bit31=0&bit29=0 实测掉卡 2/2；bit31=1&bit29=1 掉卡 1/1）\n", who, nv);
		return false;
	}
	if (nv == old)
		return true;

	writel(nv, bar + off);
	msleep(20);			/* 参考项目：写后等 20ms 再回读校验 */
	rb = readl(bar + off);
	if (rb != nv) {
		pr_warn("p104_pcie_unlock: [%s] 0x%06x 回读不一致：期望 %08x 实际 %08x"
			"（可能被硬件忽略）\n", who, off, nv, rb);
		return false;
	}
	return true;
}

/* 施加完整 live 写组（8 步，顺序固定）。返回是否全部成功。 */
static bool apply_live_group(void __iomem *bar, const char *who)
{
	bool ok = true;
	unsigned int i;

	for (i = 0; i < LIVE_GROUP_N; i++)
		ok &= rmw_reg(bar, live_group[i].off, live_group[i].mask,
			      live_group[i].val, who);
	return ok;
}

/* 读 LnkCap 的 maxwidth（PCIe 能力 +0x0C 的 bits[9:4]）。失败返回 -1。 */
static int lncap_maxwidth(struct pci_dev *gpu)
{
	u32 lc = 0;

	if (pcie_capability_read_dword(gpu, 0x0C, &lc))
		return -1;
	return (int)((lc >> 4) & 0x3Fu);
}

/* 前向声明：width_arm 成功后会调用 width_retrain（定义在其后） */
static void width_retrain(struct pci_dev *gpu);

/*
 * 宽度声明 x16：arm 0x8C040 bit31，等 LnkCap maxwidth 变 16。
 * ★ 只在 Gen2 已达成后调用（参考项目 width_arm 的前置）。失败则整字回退安全值。
 * 返回 true = 声明已生效（maxwidth=16）。
 */
static bool width_arm(struct pci_dev *gpu, void __iomem *bar)
{
	int mw;
	int i;

	/*
	 * ★ 活体检查必须最先做：push_fn 从 ioremap 到这里隔了多处 msleep（速度轮询
	 *   20×100ms、写组每步 20ms），期间链路可能掉过、BAR0 页可能已被撤销。
	 *   卡不在了还去 readl(bar+0x8C040) 会 page fault → Oops（实测踩过）。
	 *   参考项目铁律：掉卡后读 BAR0 会挂死，读之前必须先确认卡还在。
	 */
	if (!dev_alive()) {
		pr_warn("p104_pcie_unlock: [width] arm 前活体检查失败（卡不在总线上）—— 跳过宽度 arm\n");
		return false;
	}

	/* 已 arm 且已生效就不重复写（此时 bar 已由活体检查保证可读） */
	mw = lncap_maxwidth(gpu);
	if (mw == 16 && (readl(bar + OFF_LINKCFG0) & WIDTH_ARM)) {
		pr_info("p104_pcie_unlock: [width] 宽度声明 x16 已是生效状态（LnkCap maxwidth=x16）\n");
		return true;
	}

	/* arm：清 bits31:27 再置 bit31（mask=0xF8000000, val=WIDTH_ARM）。
	 * rmw_reg 内部会过 linkcfg0_legal 闸 + 活体检查 + 回读校验。 */
	if (!rmw_reg(bar, OFF_LINKCFG0, 0xF8000000u, WIDTH_ARM, "width-arm"))
		goto fail;

	/* 等 LnkCap maxwidth 变 16（参考项目 observe 1.5s） */
	for (i = 0; i < 15; i++) {
		msleep(100);
		mw = lncap_maxwidth(gpu);
		if (mw == 16) {
			cnt_width_arm_ok++;
			pr_info("p104_pcie_unlock: [width] ★ 宽度声明 x16 已生效（LnkCap maxwidth=x16，第 %d 次轮询）\n",
				i + 1);
			/* 声明已 x16 → 两端 retrain，尝试让物理宽度也到 x16（长 shot） */
			width_retrain(gpu);
			return true;
		}
	}

fail:
	/* 整字回退安全值（★ 绝不用掩码单 bit 清 bit31 —— 会掉卡） */
	cnt_width_arm_fail++;
	pr_warn("p104_pcie_unlock: [width] 宽度声明未生效（LnkCap maxwidth=x%d）—— 整字回退 0x8C040=%08x（不影响 Gen2）\n",
		mw < 0 ? 0 : mw, LINKCFG0_SAFE);
	rmw_reg(bar, OFF_LINKCFG0, 0xFFFFFFFFu, LINKCFG0_SAFE, "width-回退");
	return false;
}

/*
 * 物理宽度 retrain 的"连续失败到阈值即放弃"开关的写处理：
 *   读 = 显示当前连续失败次数；写 0 = 清零并解除放弃（允许重新尝试物理 retrain）。
 *   （仿 v1.2「本进程内停止 retrain，重启进程/手动重置可重试」的语义）
 */
static int width_retrain_streak_show_set(const char *val, const struct kernel_param *kp)
{
	int ret = param_set_uint(val, kp);	/* 写入 &width_retrain_streak */

	if (ret)
		return ret;
	if (width_retrain_streak == 0)
		width_retrain_giveup = false;	/* 重置 → 重新允许物理 retrain */
	return 0;
}

/*
 * 物理宽度 retrain（仿 v1.2 的 WidthRetrainOnce）：宽度声明 arm 成 x16 之后，
 * 对【两端】先写 LNKCTL2 目标速率=5GT/s，再写 LNKCTL.bit5 触发 retrain，然后
 * 轮询 LNKSTA 的【当前宽度】是否变 x16。
 *
 * 为什么需要它：arm 只改「声明的最大宽度」(LnkCap)，链路不会自己重新协商 lane ——
 *   补了 AC 耦合电容（物理真有 16 lane）的机器，也要靠这一次 retrain 才可能训到 x16。
 *
 * 判据只看 LNKSTA 当前宽度 bits[9:4]==16（铁律：声明、nvidia-smi、GPU-Z 都不可信）。
 *
 * 安全语义（与 v1.2 对齐）：
 *   - 只有当前确实是 Gen2 才做；retrain 途中掉回 Gen1 → 立即停止本轮、交守卫恢复；
 *   - 连续 width_retrain_max_fail 次训不到 x16 → 判定本机无物理 16 lane（未补电容），
 *     本次加载内放弃物理 retrain，不再反复做（省得对 x4 卡无意义地反复重训）；
 *     成功一次自动清零、解除放弃；也可 echo 0 > .../width_retrain_streak 手动重试。
 *   - ≥3s 防抖：back-to-back 的 arm 不叠加多次 retrain。
 *   - 物理没训到 x16 绝不影响 Gen2（retrain 只动 LNKCTL/LNKCTL2，不碰 0x8C040）。
 *
 * ★ 诚实预期：PCIe 的 lane 数只在 LTSSM 的 Detect 态协商，而标准 retrain(bit5) 只进
 *   Recovery 不回 Detect —— 所以【无电容】的卡 retrain 后仍回 x4（参考项目 v1 报告
 *   第 6 节：宽度声明就是 4、且对主机只读，x16 只是声明层）。这是长 shot，但无害。
 */
static void width_retrain(struct pci_dev *gpu)
{
	struct pci_dev *up;
	u16 st = 0;
	int i;

	/* 已放弃（连续失败到阈值）就不再动，除非手动重置 */
	if (width_retrain_giveup)
		return;

	/* 只有当前真是 Gen2 才做：读一次 LNKSTA，既判速度也复用宽度 */
	if (pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &st))
		return;
	if ((st & PCI_EXP_LNKSTA_CLS) < PCI_EXP_LNKSTA_CLS_5_0GB)
		return;

	/* ≥3s 防抖 */
	if (jif_width_retrain_last &&
	    time_before(jiffies, jif_width_retrain_last + msecs_to_jiffies(3000)))
		return;
	jif_width_retrain_last = jiffies;

	pr_info("p104_pcie_unlock: [width] 物理宽度 retrain：两端 TLS=5GT/s + retrain（已连续失败 %u/%d），看物理能否训到 x16\n",
		width_retrain_streak,
		width_retrain_max_fail > 0 ? width_retrain_max_fail : -1);

	/* 两端 LNKCTL2 目标速率=5GT/s（已是则不重复写）*/
	{
		u16 want = (st & ~PCI_EXP_LNKCTL2_TLS) | PCI_EXP_LNKCTL2_TLS_5_0GT;

		if (want != st)
			pcie_capability_write_word(gpu, PCI_EXP_LNKCTL2, want);
	}
	up = pci_upstream_bridge(gpu);
	if (up && !pcie_capability_read_word(up, PCI_EXP_LNKCTL2, &st)) {
		u16 want = (st & ~PCI_EXP_LNKCTL2_TLS) | PCI_EXP_LNKCTL2_TLS_5_0GT;

		if (want != st)
			pcie_capability_write_word(up, PCI_EXP_LNKCTL2, want);
	}

	/* 两端 retrain */
	if (!pcie_capability_read_word(gpu, PCI_EXP_LNKCTL, &st))
		pcie_capability_write_word(gpu, PCI_EXP_LNKCTL, st | PCI_EXP_LNKCTL_RL);
	if (up && !pcie_capability_read_word(up, PCI_EXP_LNKCTL, &st))
		pcie_capability_write_word(up, PCI_EXP_LNKCTL, st | PCI_EXP_LNKCTL_RL);

	/* 轮询最多 2s：判据 = LNKSTA 当前宽度 [9:4]==16；掉回 Gen1 则停止本轮 */
	for (i = 0; i < 20; i++) {
		msleep(100);
		if (pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &st)) {
			pr_warn("p104_pcie_unlock: [width] retrain 后读 LNKSTA 失败（链路可能已掉）—— 停止本轮，交守卫处理\n");
			goto retrain_failed;
		}
		if ((st & PCI_EXP_LNKSTA_CLS) < PCI_EXP_LNKSTA_CLS_5_0GB) {
			pr_info("p104_pcie_unlock: [width] retrain 期间速度掉回 Gen1（LNKSTA=%04x）—— 停止本轮，交守卫恢复 Gen2\n",
				st);
			goto retrain_failed;
		}
		if (((st >> 4) & 0x3F) == 16) {
			cnt_width_retrain_ok++;
			width_retrain_streak = 0;
			width_retrain_giveup = false;
			pr_info("p104_pcie_unlock: [width] ★★ 物理宽度已训到 x16！（LNKSTA=%04x，第 %d 次轮询）—— 本机确有 16 lane，带宽应≈6 GB/s\n",
				st, i + 1);
			return;
		}
	}

	/* 2s 到仍未到 x16 */
	pr_info("p104_pcie_unlock: [width] retrain 后物理宽度仍未到 x16（LNKSTA=%04x，宽度 x%d）—— 无电容的卡回到 x4 属正常，Gen2 不受影响\n",
		st, (st >> 4) & 0x3F);

retrain_failed:
	cnt_width_retrain_fail++;
	width_retrain_streak++;
	if (width_retrain_max_fail > 0 &&
	    width_retrain_streak >= (unsigned int)width_retrain_max_fail) {
		width_retrain_giveup = true;
		pr_info("p104_pcie_unlock: [width] 连续 %u 次未训到 x16 → 判定本机无物理 16 lane（未补电容），本次加载内停止物理 retrain（重试：echo 0 > /sys/module/%s/parameters/width_retrain_streak）\n",
			width_retrain_streak, THIS_MODULE->name);
	}
}

/* 只看 LNKSTA[3:0]。铁律 1：nvidia-smi 的 PCIe 字段是驱动缓存，不可信 */
static int cur_speed(struct pci_dev *gpu)
{
	u16 st = 0;

	if (pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &st))
		return -1;
	return st & PCI_EXP_LNKSTA_CLS;
}

/* ============================================================
 * 2.1 定位：签名扫描 + 三重校验
 * ============================================================ */

/* 定义在后面（2.3 节），locate_and_hook 要先用到 */
static int gate_pre_handler(struct kprobe *p, struct pt_regs *regs);

struct gate_hit {
	unsigned long lea;
	unsigned long cmp;
	unsigned long ret;
	bool patched;
	bool ok;
};

/* 校验一次命中：位移幅度合理、return 点附近确有 ret、入口附近应有 endbr64 */
static bool verify_hit(struct gate_hit *h, const u8 *at, size_t avail)
{
	u8 tail[24], head[16];
	int i, saw_ret = -1, disp;

	if (avail < SIG_DISP_TOTAL) {
		pr_warn("p104_pcie_unlock: 命中 %lx 之后不足 36 字节，读不到 ja 的位移\n", h->lea);
		return false;
	}
	disp = (int)(u32)at[SIG_OFF_DISP] |
	       ((int)at[SIG_OFF_DISP + 1] << 8) |
	       ((int)at[SIG_OFF_DISP + 2] << 16) |
	       ((int)at[SIG_OFF_DISP + 3] << 24);
	h->ret = h->lea + SIG_DISP_TOTAL + disp;

	if (disp >= 0x20000 || disp <= -0x20000) {
		pr_warn("p104_pcie_unlock: 命中 %lx 的 ja 位移 %d 不合理，判为假命中\n", h->lea, disp);
		return false;
	}
	if (copy_from_kernel_nofault(tail, (const void *)h->ret, sizeof(tail))) {
		pr_warn("p104_pcie_unlock: 命中 %lx 的 return 点 %lx 不可读，判为假命中\n", h->lea, h->ret);
		return false;
	}
	for (i = 0; i < (int)sizeof(tail); i++) {
		if (tail[i] == 0xc3) {
			saw_ret = i;
			break;
		}
	}
	if (saw_ret < 0) {
		pr_warn("p104_pcie_unlock: 命中 %lx 的 return 点 %lx 前 24 字节没有 ret，判为假命中\n",
			h->lea, h->ret);
		return false;
	}

	/*
	 * 580.119.02 实测：endbr64 在 lea 前 6 字节（f3 0f 1e fa，紧接 push r15）。
	 * 允许起点在 lea-12 .. lea-4 之间任意位置；没有也不致命（非 CET 构建），只警告。
	 *
	 * head 覆盖 [lea-16, lea)，所以「距 lea 为 d 的 4 字节」落在 head[16-d]，
	 * d 取 4..12 ⇒ head[12] .. head[4]。写成 head[16-d-4] 会把窗口整个挪到
	 * lea-16..lea-8（实测就是这样漏掉了 d=6 的那个 endbr64，白报一条警）。
	 */
	if (copy_from_kernel_nofault(head, (const void *)(h->lea - 16), sizeof(head)) == 0) {
		bool found = false;
		int d;

		for (d = 4; d <= 12; d++)
			if (!memcmp(head + 16 - d, "\xf3\x0f\x1e\xfa", 4))
				found = true;
		if (!found)
			pr_warn("p104_pcie_unlock: 命中 %lx 前 4..12 字节里没有 endbr64 —— 继续，但请人工核对\n",
				h->lea);
	}

	pr_info("p104_pcie_unlock:   命中 lea=%lx cmp=%lx ret=%lx（ret@+%d）%s\n",
		h->lea, h->cmp, h->ret, saw_ret, h->patched ? "［已是打过补丁的形态］" : "");
	return true;
}

/* 在 [base, base+len) 里找签名；命中详情写 hits[]，返回命中数（含被上限截断的） */
static int scan_for_gate(unsigned long base, size_t len, struct gate_hit *hits, int cap)
{
	const size_t CHUNK = 128 * 1024;
	const size_t EXTRA = SIG_DISP_TOTAL + 8;
	u8 *buf;
	size_t off;
	int nhit = 0, extra = 0;

	buf = vmalloc(CHUNK + EXTRA);
	if (!buf) {
		pr_err("p104_pcie_unlock: 扫描缓冲 vmalloc 失败\n");
		return -ENOMEM;
	}

	pr_info("p104_pcie_unlock: 扫描 %lx 起 %lu MB（分块 %zu KB）\n", base, len / SZ_1M, CHUNK / 1024);
	for (off = 0; off < len; off += CHUNK) {
		size_t n = min(CHUNK, len - off);
		size_t rd = min(EXTRA, len - off);
		size_t i;

		memset(buf, 0, n + rd);
		if (copy_from_kernel_nofault(buf, (const void *)(base + off), n + rd)) {
			cnt_scan_faults++;	/* 不可读页 → 当 0，签名匹配不上，继续 */
			if (cnt_scan_faults == 1)
				pr_warn("p104_pcie_unlock: %lx 处读不进去（继续扫，只是计数）\n", base + off);
		}

		for (i = 0; i < n && i + SIG_DISP_TOTAL <= n + rd; i++) {
			bool patched;

			if (!memcmp(buf + i, sig_orig, SIG_LEN))
				patched = false;
			else if (!memcmp(buf + i, sig_patched, SIG_LEN))
				patched = true;
			else
				continue;

			if (nhit >= cap) {
				extra++;
				pr_warn("p104_pcie_unlock: 又一处命中 %lx（超出展示上限 %d）\n",
					base + off + i, cap);
				continue;
			}
			hits[nhit].lea = base + off + i;
			hits[nhit].cmp = hits[nhit].lea + SIG_OFF_CMP;
			hits[nhit].ret = 0;
			hits[nhit].patched = patched;
			hits[nhit].ok = verify_hit(&hits[nhit], buf + i, n + rd - i);
			if (hits[nhit].ok)
				nhit++;
		}
	}

	vfree(buf);
	return nhit + extra;
}

/* 唯一命中才继续；命中「已打补丁」形态则只记录、不重复挂 hook */
static int adopt_hits(struct gate_hit *hits, int n)
{
	int i, good = 0, patched = 0;

	for (i = 0; i < n && i < HIT_CAP; i++) {
		if (!hits[i].ok)
			continue;
		good++;
		if (hits[i].patched)
			patched++;
	}
	if (good == 0)
		return -ENOENT;
	if (good > 1) {
		pr_err("p104_pcie_unlock: 找到 %d 处签名，不能猜 —— 不挂 hook\n", good);
		for (i = 0; i < good; i++)
			pr_err("p104_pcie_unlock:   候选 lea=%lx cmp=%lx ret=%lx%s\n",
			       hits[i].lea, hits[i].cmp, hits[i].ret,
			       hits[i].patched ? "（已打补丁形态）" : "");
		pr_err("p104_pcie_unlock: 选定后传 gate_addr=<候选的 lea> 再加载\n");
		return -EADDRNOTAVAIL;
	}

	res_lea = hits[0].lea;
	res_cmp = hits[0].cmp;
	res_ret = hits[0].ret;
	if (hits[0].patched) {
		driver_patched = true;
		pr_info("p104_pcie_unlock: 内存里的驱动已带 2 字节补丁（imm 是 fe/01）→ 本模块不再挂 hook\n");
		return 0;
	}
	return 1;
}

/*
 * 定位 + 挂 hook。
 * base!=0 → 在指定范围扫（COMING 时用 mod->mem[MOD_TEXT] 的精确边界）；
 * base==0 → 以 nv_pci_probe 的运行时地址为锚点扫。
 */
static int locate_and_hook(unsigned long base, size_t len)
{
	struct gate_hit hits[HIT_CAP];
	int n = 0, ret;

	if (gate_mode == 0) {
		pr_info("p104_pcie_unlock: gate_mode=0 —— 不挂 hook，只靠守卫按回 SPEED\n");
		return 0;
	}

	memset(hits, 0, sizeof(hits));

	if (gate_addr) {
		u8 at[SIG_DISP_TOTAL];
		unsigned long lea = gate_addr;

		if (copy_from_kernel_nofault(at, (const void *)lea, sizeof(at))) {
			pr_err("p104_pcie_unlock: gate_addr=%lx 不可读\n", lea);
			return -EFAULT;
		}
		if (memcmp(at, sig_orig, SIG_LEN) && memcmp(at, sig_patched, SIG_LEN)) {
			pr_err("p104_pcie_unlock: gate_addr=%lx 的字节与签名不符 —— 拒绝挂 hook\n", lea);
			pr_err("p104_pcie_unlock: 期望签名起点是 lea eax,[rdx-0x1]（8d 42 ff），或打过补丁的 8d 42 fe\n");
			return -EBADMSG;
		}
		hits[0].lea = lea;
		hits[0].cmp = lea + SIG_OFF_CMP;
		hits[0].patched = memcmp(at, sig_orig, SIG_LEN) != 0;
		if (!verify_hit(&hits[0], at, sizeof(at)))
			return -EBADMSG;
		n = 1;
		pr_info("p104_pcie_unlock: 用人工指定的 gate_addr=%lx\n", lea);
	} else {
		if (base && len) {
			n = scan_for_gate(base, len, hits, HIT_CAP);
		} else if (probe_kp_on) {
			unsigned long anchor = (unsigned long)kr_probe.kp.addr;
			unsigned long coresize = read_nvidia_coresize();
			unsigned long back, fwd;

			/*
			 * 不知道 nvidia 文本段的起止，但它总共就 coresize 这么大，
			 * 锚点一定在里面 —— 所以前后各铺一个 coresize 就必然覆盖整段。
			 * 读不到的页由 copy_from_kernel_nofault 安全跳过。
			 */
			if (coresize < SZ_1M)
				coresize = SZ_8M;	/* sysfs 读不到：兜底 */
			if (coresize > SZ_64M)
				coresize = SZ_64M;

			back = scan_back_mb > 0 ? (unsigned long)scan_back_mb * SZ_1M : coresize;
			fwd = scan_fwd_mb > 0 ? (unsigned long)scan_fwd_mb * SZ_1M : coresize;
			base = anchor - back;
			len = back + fwd;

			pr_info("p104_pcie_unlock: 以 nv_pci_probe=%lx 为锚点，扫 %lx..%lx（文本 %lu MB，锚点前 %lu MB / 后 %lu MB）\n",
				anchor, base, base + len, coresize / SZ_1M,
				back / SZ_1M, fwd / SZ_1M);
			n = scan_for_gate(base, len, hits, HIT_CAP);
		} else {
			pr_err("p104_pcie_unlock: 既没挂上 nv_pci_probe（没有锚点），也没给 gate_addr\n");
			return -ENOENT;
		}
	}

	ret = adopt_hits(hits, n);
	if (ret < 0) {
		if (ret == -ENOENT) {
			pr_err("p104_pcie_unlock: 没找到那段 mode 白名单 —— 这个驱动版本需要重新定位\n");
			pr_err("p104_pcie_unlock: 用本工程 tools/locate-gate.py 在这版本的 .ko 里找签名，"
			       "再用 gate_addr= 指定运行时地址\n");
		}
		return ret;
	}
	if (ret == 0)		/* 补丁已在内存里 */
		return 0;

	memset(&kp_gate, 0, sizeof(kp_gate));
	kp_gate.addr = (kprobe_opcode_t *)(gate_mode == 2 ? res_lea : res_cmp);
	kp_gate.pre_handler = gate_pre_handler;
	kp_gate.post_handler = NULL;

	ret = register_kprobe(&kp_gate);
	if (ret) {
		pr_err("p104_pcie_unlock: 在 %lx 挂 kprobe 失败：%d\n",
		       (unsigned long)kp_gate.addr, ret);
		pr_err("p104_pcie_unlock: 常见原因：内核处于 lockdown=integrity（Secure Boot）会禁用 kprobe；"
		       "或该地址不可探\n");
		return ret;
	}
	hook_on = true;
	pr_info("p104_pcie_unlock: hook 已挂在 %s=%lx，跳到 return=%lx（gate_mode=%d）\n",
		gate_mode == 2 ? "lea" : "cmp", (unsigned long)kp_gate.addr, res_ret, gate_mode);
	return 0;
}

/* ============================================================
 * 2.2 推送与守卫
 * ============================================================ */

static void push_fn(struct work_struct *w)
{
	struct pci_dev *gpu, *up;
	void __iomem *bar;
	u16 st = 0, before = 0;
	u32 cap2;
	bool latched;
	int i, sp;

	push_pending = false;

	if (stopping)
		return;

	gpu = find_target(true);
	if (!gpu)
		return;

	bar = ioremap(pci_resource_start(gpu, 0), BAR0_MAP_LEN);
	if (!bar) {
		pr_err("p104_pcie_unlock: ioremap BAR0 失败\n");
		goto out;
	}

	sp = cur_speed(gpu);
	if (pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &before))
		before = 0;
	pr_info("p104_pcie_unlock: [push] 起始 LNKSTA=%04x（%s）\n",
		before, sp >= PCI_EXP_LNKSTA_CLS_5_0GB ? "Gen2" : "Gen1");

	/*
	 * ① 施加 live 写组（8 步，顺序固定）—— 把端点声明实时从 Gen1 翻到 Gen2。
	 *    这是参考项目实测「秒级生效、无需复位」的主路径。
	 *    旧的 XP3G(0x8E11x) + 置 0x8841C bit11/13/15 那套是复位前置写法，live 路径锁不上。
	 */
	if (!apply_live_group(bar, "push"))
		pr_warn("p104_pcie_unlock: [push] live 写组有一步未落地（见上方回读告警），继续观察\n");

	/* ② 等 live 声明锁存：LNKCAP2[2:1] 应变成 bits{1,2}=0x6（Gen2 声明） */
	latched = false;
	for (i = 0; i < 20; i++) {
		msleep(100);
		/* LNKCAP2 在 PCIe 能力结构 +0x2C；pcie_capability_read_* 的 off 就是相对能力结构 */
		if (pcie_capability_read_dword(gpu, 0x2C, &cap2))
			cap2 = 0;
		if ((cap2 & 0x6u) == 0x6u) {
			latched = true;
			pr_info("p104_pcie_unlock: [push] live 声明已锁存为 Gen2（LNKCAP2=%08x，第 %d 次轮询）\n",
				cap2, i + 1);
			break;
		}
	}
	if (!latched)
		pr_warn("p104_pcie_unlock: [push] live 声明 2s 内未锁存为 Gen2（LNKCAP2 不含 Gen2 位）\n");

	/* ③ 触发 LTSSM 训练（写组第 1 步已写过 0x8872C=6，这里按参考项目再确认一次） */
	writel(0x00000006, bar + OFF_LTSSM);
	iounmap(bar);

	msleep(50);		/* 训练启动需要一点时间；立刻 Retrain 会打断它 */

	/* ④ 两端 TLS=5GT/s，从根端口 Retrain */
	if (!pcie_capability_read_word(gpu, PCI_EXP_LNKCTL2, &st)) {
		u16 want = (st & ~PCI_EXP_LNKCTL2_TLS) | PCI_EXP_LNKCTL2_TLS_5_0GT;

		pcie_capability_write_word(gpu, PCI_EXP_LNKCTL2, want);
		pr_info("p104_pcie_unlock: 端点 LNKCTL2 %04x -> %04x\n", st, want);
	}

	up = pci_upstream_bridge(gpu);
	if (up) {
		if (!pcie_capability_read_word(up, PCI_EXP_LNKCTL2, &st)) {
			u16 want = (st & ~PCI_EXP_LNKCTL2_TLS) | PCI_EXP_LNKCTL2_TLS_5_0GT;

			pcie_capability_write_word(up, PCI_EXP_LNKCTL2, want);
			pr_info("p104_pcie_unlock: 根端口 LNKCTL2 %04x -> %04x\n", st, want);
		}
		if (!pcie_capability_read_word(up, PCI_EXP_LNKCTL, &st)) {
			pcie_capability_write_word(up, PCI_EXP_LNKCTL, st | PCI_EXP_LNKCTL_RL);
			pr_info("p104_pcie_unlock: 根端口 LNKCTL %04x -> %04x（Retrain）\n",
				st, st | PCI_EXP_LNKCTL_RL);
		}
	} else {
		pr_warn("p104_pcie_unlock: 找不到上游根端口，只能靠 0x8872C 自己训练\n");
	}

	/* ⑤ 轮询判 LNKSTA */
	for (i = 0; i < 20; i++) {
		msleep(100);
		sp = cur_speed(gpu);
		if (sp >= PCI_EXP_LNKSTA_CLS_5_0GB) {
			(void)pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &before);
			pr_info("p104_pcie_unlock: 成功 LNKSTA=%04x（第 %d 次轮询）\n", before, i + 1);
			break;
		}
	}
	if (i == 20) {
		(void)pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &before);
		pr_warn("p104_pcie_unlock: 未升速 LNKSTA=%04x；若反复失败，按铁律 4 直接整机重启再试\n",
			before);
	}
	cnt_pushes++;

	/* ⑤b Gen2 已达成 → 按需 arm 宽度声明 x16（★ 必须在 Gen2 之后；失败自动整字回退） */
	if (width_x16 && sp >= PCI_EXP_LNKSTA_CLS_5_0GB)
		(void)width_arm(gpu, bar);

	/* ⑥ 起守卫 */
	retrain_stage = 0;
	low_streak = 0;
	jif_last_try = jiffies;
	jif_stage_start = jiffies;
	guard_left = (guard_rounds > 0) ? guard_rounds : 1;
	if (guard_enabled)
		schedule_delayed_work(&work_guard, msecs_to_jiffies(guard_period_ms));

out:
	pci_dev_put(gpu);
}

static void schedule_push(const char *why)
{
	if (stopping)
		return;
	if (push_pending) {
		pr_info("p104_pcie_unlock: 推送已在队列里（%s）\n", why);
		return;
	}
	push_pending = true;
	schedule_work(&work_push);
	pr_info("p104_pcie_unlock: 已安排推送：%s\n", why);
}

static void guard_fn(struct work_struct *w)
{
	struct pci_dev *gpu;
	void __iomem *bar;
	u32 cap2 = 0;
	u16 st = 0;
	bool low, decl_ok;

	if (stopping || !guard_enabled)
		return;
	if (guard_rounds > 0 && guard_left <= 0)
		return;
	if (guard_left > 0)
		guard_left--;

	/* 每轮现算：运行时改 stats_every_secs / guard_period_ms 下一轮就生效 */
	guard_stats_rounds = (stats_every_secs > 0 && guard_period_ms > 0) ?
		(stats_every_secs * 1000) / guard_period_ms : 0;
	guard_ticks++;
	if (guard_stats_rounds > 0 && (guard_ticks % guard_stats_rounds) == 0)
		pr_info("p104_pcie_unlock: [统计] 白名单调用 %u / 拦下 %u / 推送 %u / 重训 %u / 重放声明 %u / 宽度x16 声明 成功 %u 失败 %u / 物理retrain 成功 %u 失败 %u%s\n",
			cnt_calls, cnt_blocked, cnt_pushes, cnt_retrains, cnt_decl_replays,
			cnt_width_arm_ok, cnt_width_arm_fail,
			cnt_width_retrain_ok, cnt_width_retrain_fail,
			width_retrain_giveup ? "（物理 retrain 已放弃：疑似未补电容）" : "");

	gpu = find_target(false);
	if (!gpu)
		return;

	bar = ioremap(pci_resource_start(gpu, 0), BAR0_MAP_LEN);
	if (!bar)
		goto out;

	/*
	 * ① 先看【声明】还在不在 —— 这是根。参考项目机理：声明（LNKCAP2 含 Gen2）
	 *    一丢，单写 SPEED 是无效的，必须重放整个 live 写组把声明重新翻到 Gen2。
	 *    旧版守卫只按回 SPEED，声明没解锁时怎么按都上不去（锁不上的根因之一）。
	 */
	decl_ok = true;
	if (!pcie_capability_read_dword(gpu, 0x2C, &cap2))
		decl_ok = ((cap2 & 0x6u) == 0x6u);
	if (!decl_ok) {
		if (apply_live_group(bar, "guard-声明丢失")) {
			cnt_decl_replays++;
			pr_info_ratelimited("p104_pcie_unlock: [guard] 声明丢失（LNKCAP2=%08x）→ 重放 live 写组（第 %u 次）\n",
					    cap2, cnt_decl_replays);
			jif_last_speed = jiffies;	/* 写组含 SPEED，重置 settle 计时 */
		}
	}

	/* ①b 声明在、开了 width_x16、但宽度声明 bit31 被驱动改回 → 重新 arm。
	 * ★ 只在链路已是 Gen2 时做（width_arm 的前置）。硬件原生支持 16 lane 时
	 *   这里会把物理宽度重新训回 x16。
	 * ★ 读 bar 前先活体检查（掉卡后读 BAR0 会 page fault → Oops，实测踩过）。 */
	if (width_x16 && decl_ok && dev_alive()) {
		u16 wst = 0;

		if (!pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &wst) &&
		    (wst & PCI_EXP_LNKSTA_CLS) >= PCI_EXP_LNKSTA_CLS_5_0GB &&
		    !(readl(bar + OFF_LINKCFG0) & WIDTH_ARM))
			(void)width_arm(gpu, bar);
	}

	/* ② 只有「稳态低」才考虑重训 */
	if (pcie_capability_read_word(gpu, PCI_EXP_LNKSTA, &st))
		goto unmap;
	low = (st & PCI_EXP_LNKSTA_CLS) < PCI_EXP_LNKSTA_CLS_5_0GB;
	if (!low) {
		low_streak = 0;
		retrain_stage = 0;
		goto unmap;
	}
	low_streak++;

	/* stage 1：同一次尝试的第二步，不再重新防抖 */
	if (retrain_stage == 1) {
		struct pci_dev *up;

		if (time_before(jiffies, jif_stage_start + msecs_to_jiffies(stage_gap_ms)))
			goto unmap;
		up = pci_upstream_bridge(gpu);
		if (up && !pcie_capability_read_word(up, PCI_EXP_LNKCTL, &st)) {
			pcie_capability_write_word(up, PCI_EXP_LNKCTL, st | PCI_EXP_LNKCTL_RL);
			pr_info("p104_pcie_unlock: [guard] 根端口 Retrain（LNKCTL=%04x，间隔 %dms）\n",
				st, stage_gap_ms);
		}
		retrain_stage = 0;
		low_streak = 0;
		goto unmap;
	}

	/* stage 0：三重闸门 */
	if (low_streak < debounce_cnt)
		goto unmap;
	if (time_before(jiffies, jif_last_try + msecs_to_jiffies(retrain_min_ms)))
		goto unmap;
	if (time_before(jiffies, jif_last_speed + msecs_to_jiffies(speed_settle_ms)))
		goto unmap;
	if (!allow_busy_retrain && gpu_busy()) {
		pr_info_ratelimited("p104_pcie_unlock: [guard] GPU 忙，本轮不重训\n");
		goto unmap;
	}

	writel(0x00000006, bar + OFF_LTSSM);
	retrain_stage = 1;
	jif_stage_start = jiffies;
	jif_last_try = jiffies;
	low_streak = 0;
	cnt_retrains++;
	pr_info("p104_pcie_unlock: [guard] 触发训练 0x8872C=6（总第 %u 次，LNKSTA=%04x）\n",
		cnt_retrains, st);

unmap:
	iounmap(bar);
out:
	pci_dev_put(gpu);

	if (stopping)
		return;
	if (guard_rounds > 0 && guard_left <= 0) {
		pr_info("p104_pcie_unlock: 守卫结束（%d 轮）：重训 %u 次，重放声明 %u 次\n",
			guard_rounds, cnt_retrains, cnt_decl_replays);
		return;
	}
	schedule_delayed_work(&work_guard, msecs_to_jiffies(guard_period_ms));
}

/* ============================================================
 * 2.3 kprobe / kretprobe 处理器
 * ============================================================ */

/*
 * 挂在 mode 白名单上。
 * mode=1（默认）：eax = mode-1 == 0 → 把 ip 改成该函数自己的 return 点，返回非 0。
 *   内核语义（arch/x86/kernel/kprobes/core.c）：pre_handler 返回非 0 表示
 *   「handler 已经安排好寄存器要去别的指令，必须跳过单步」→ 被探的 cmp 不执行。
 *   等价于 2 字节补丁的 bail，且返回 0（r12d 在入口被 xor 清零）。
 * mode=2（实验）：挂在 lea 上，把 dx 从 1 改成 2 并返回 0 → 让 lea 用改过的 dx 执行，
 *   后面 mov [rbp+0xc],edx 存的也是 2 → 驱动按 mode=2 走。
 *   驱动在 mode>=2 时会先查 obj[0x954] 的 Gen2 能力位（580.119.02 的 12a9f9），
 *   为 0 就自己 bail —— 所以最坏情况是「什么都不做」。未实测。
 */
static int gate_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	cnt_calls++;

	if (gate_mode == 2) {
		if ((u32)regs->dx == 1u) {
			regs->dx = 2;
			cnt_upgraded++;
			if (cnt_upgraded <= log_first)
				pr_info("p104_pcie_unlock: [实验] 把 mode 1 改成 2\n");
		}
		return 0;	/* 让被探的 lea 用改过的 dx 正常执行 */
	}

	if ((u32)regs->ax == 0u) {
		cnt_blocked++;
		if (cnt_blocked <= log_first)
			pr_info("p104_pcie_unlock: 拦下 mode=1 → 跳到 return %lx（累计 %u 次）\n",
				res_ret, cnt_blocked);
		regs->ip = res_ret;
		return 1;	/* 跳过单步，用改过的 regs 继续 */
	}
	return 0;
}

/* nv_pci_probe(struct pci_dev *dev, const struct pci_device_id *id) */
static int probe_entry_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pci_dev *dev = (struct pci_dev *)regs->di;

	/* 只处理我们那张卡：同机有别的 NVIDIA 卡时不要顺手推它 */
	if (dev != target_dev) {
		pr_info("p104_pcie_unlock: 这次 probe 的不是目标卡，跳过推送\n");
		return 1;	/* 非 0：不给这次建 instance，return handler 也就不跑 */
	}
	return 0;
}

static int probe_return_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	/*
	 * probe 返回时只负责「调度」一次完整推送，绝不在原子上下文写寄存器。
	 *
	 * 原因（参考项目机理）：旧版在这里只写 SPEED=1 + LTSSM=6，但【声明没解锁】
	 * （PTOP_FS4 / GEN2_DIS 没动）时单写 SPEED 是无效的 —— 这正是旧模块锁不上的
	 * 原因之一。真正的解锁靠 live 写组（8 步声明开关），而 rmw_reg 要做活体检查
	 * + 写后 20ms 回读，绝不能在原子上下文（会 scheduling while atomic）。
	 * 所以这里统一交给 workqueue 跑完整 live 写组（push_fn 每次现 ioremap，
	 * 用当下读到的 pci_resource_start()，天然规避 BAR 被移动的问题）。
	 */
	(void)ri;
	(void)regs;

	if (push_at_probe)
		schedule_push("nv_pci_probe 返回");
	return 0;
}

static int arm_probe_kretprobe(unsigned long addr)
{
	int ret;

	if (probe_kp_on)
		return 0;

	memset(&kr_probe, 0, sizeof(kr_probe));
	kr_probe.entry_handler = probe_entry_handler;
	kr_probe.handler = probe_return_handler;
	kr_probe.maxactive = 4;	/* 并发 nv_pci_probe 时允许几个实例（递归安全网） */
	if (addr)
		kr_probe.kp.addr = (kprobe_opcode_t *)addr;
	else
		kr_probe.kp.symbol_name = "nv_pci_probe";

	ret = register_kretprobe(&kr_probe);
	if (ret) {
		pr_warn("p104_pcie_unlock: 挂 nv_pci_probe 失败（%s %lx）：%d\n",
			addr ? "按地址" : "按符号名", addr, ret);
		return ret;
	}
	probe_kp_on = true;
	pr_info("p104_pcie_unlock: 已挂 nv_pci_probe @ %px（probe 返回时推送）\n", kr_probe.kp.addr);
	return 0;
}

/*
 * 撤掉自己挂在 nvidia 上的一切，并停掉守卫/推送。
 * 守卫 handler 会在结尾把自己重新排队，所以先立 stopping 标志，再 cancel_sync；
 * 否则「运行中的 handler 重新排队」可能让 cancel_work_sync 白等一轮。
 */
static void disarm_all(void)
{
	stopping = true;
	cancel_delayed_work_sync(&work_guard);
	cancel_work_sync(&work_push);
	push_pending = false;

	if (hook_on) {
		unregister_kprobe(&kp_gate);
		hook_on = false;
	}
	if (probe_kp_on) {
		unregister_kretprobe(&kr_probe);
		probe_kp_on = false;
	}
}

/*
 * 取 nvidia 里某个符号的运行时地址。
 * __module_text_address / find_kallsyms_symbol_value 都没有 EXPORT_SYMBOL，
 * 外部模块用不了（modpost 直接报 undefined），所以只能自己走 mod->kallsyms。
 * 需要 CONFIG_KALLSYMS；没有它就只能靠 gate_addr 人工指定。
 */
#ifdef CONFIG_KALLSYMS
static unsigned long mod_sym_value(struct module *mod, const char *name)
{
	const struct mod_kallsyms *ks;
	unsigned long val = 0;
	unsigned int i;

	rcu_read_lock();
	ks = rcu_dereference(mod->kallsyms);
	if (!ks)
		ks = &mod->core_kallsyms;
	if (ks->symtab && ks->strtab) {
		for (i = 0; i < ks->num_symtab; i++) {
			const Elf_Sym *s = &ks->symtab[i];

			if (s->st_name == 0 || s->st_shndx == SHN_UNDEF)
				continue;
			if (strcmp(ks->strtab + s->st_name, name) != 0)
				continue;
			val = kallsyms_symbol_value(s);
			break;
		}
	}
	rcu_read_unlock();
	return val;
}
#else
static unsigned long mod_sym_value(struct module *mod, const char *name)
{
	pr_warn("p104_pcie_unlock: 内核没开 CONFIG_KALLSYMS，查不到 %s 的地址\n", name);
	return 0;
}
#endif

/*
 * nvidia 正在加载（MODULE_STATE_COMING = 已成形、还没跑 module_init）。
 * 这是唯一能「在 probe 之前」挂好 hook 与 kretprobe 的机会：
 *   ① 用 mod->mem[MOD_TEXT] 的精确边界扫签名 → 挂 hook
 *   ② 找到 nv_pci_probe 的地址 → 挂 kretprobe（之后驱动 init 里真跑 probe 时推送）
 */
static void hook_module_coming(struct module *mod)
{
	void *text = mod->mem[MOD_TEXT].base;
	unsigned int tsize = mod->mem[MOD_TEXT].size;
	unsigned long sym;

	stopping = false;
	pr_info("p104_pcie_unlock: 检测到 nvidia 正在加载（COMING）—— 文本 %px + %u 字节\n", text, tsize);

	sym = mod_sym_value(mod, "nv_pci_probe");
	if (sym && text) {
		/* st_value 可能是绝对地址，也可能是节内偏移：按是否落在文本范围内自动判定 */
		if (sym < tsize)
			sym += (unsigned long)text;
		else if (sym < (unsigned long)text || sym >= (unsigned long)text + tsize) {
			pr_warn("p104_pcie_unlock: nv_pci_probe 的符号值 %lx 不在文本范围内，忽略\n", sym);
			sym = 0;
		}
	}
	if (!sym)
		arm_probe_kretprobe(0);		/* 退试试按符号名 */
	else
		arm_probe_kretprobe(sym);

	if (text)
		(void)locate_and_hook((unsigned long)text, tsize);
	else if (!hook_on)
		(void)locate_and_hook(0, 0);

	if (push_at_load && target_dev && cur_speed(target_dev) < PCI_EXP_LNKSTA_CLS_5_0GB)
		pr_info("p104_pcie_unlock: 推送会在 nv_pci_probe 返回时自动进行（时机正好）\n");

	/* 守卫顺手起起来：万一 kretprobe 没挂上、推送没发生，守卫还在 */
	if (guard_enabled)
		schedule_delayed_work(&work_guard, msecs_to_jiffies(guard_period_ms));
}

static int p104_pcie_unlock_notify(struct notifier_block *nb, unsigned long action, void *user_info)
{
	struct module *mod = user_info;

	if (strcmp(mod->name, "nvidia") != 0)
		return NOTIFY_DONE;

	switch (action) {
	case MODULE_STATE_COMING:
		hook_module_coming(mod);
		break;
	case MODULE_STATE_LIVE:
		if (!hook_on || !probe_kp_on) {
			stopping = false;
			pr_warn("p104_pcie_unlock: nvidia 已经上线但 hook 不全 —— 补挂一次（"
				"本次 probe 已经过去，推送只能直接写寄存器）\n");
			(void)arm_probe_kretprobe(0);
			(void)locate_and_hook(0, 0);
			if (push_at_load)
				schedule_push("nvidia 已加载（错过 probe 时机）");
		}
		break;
	case MODULE_STATE_GOING:
		/*
		 * GOING = module_exit 之前，文本还在。必须在这里把自己的 int3 撤掉：
		 * 带 int3 的页被释放，内核会炸。
		 * （6.18.48 的 enum 只有 LIVE/COMING/GOING/UNFORMED，没有 GOING_FREE。）
		 * 顺序：先停守卫/推送（它们要 ioremap、要睡眠），再撤 kprobe。
		 */
		pr_info("p104_pcie_unlock: nvidia 正在卸载 —— 撤 hook、停守卫\n");
		disarm_all();
		break;
	default:
		break;
	}
	return NOTIFY_OK;
}

static struct notifier_block p104_pcie_unlock_nb = {
	.notifier_call = p104_pcie_unlock_notify,
};

/* ============================================================
 * 3. 装载 / 卸载
 * ============================================================ */

static int __init p104_pcie_unlock_init(void)
{
	u64 bar0_start = 0, bar0_len = 0;
	int ret;

	pr_info("p104_pcie_unlock: 加载开始（gate_mode=%d，device_ids=%s，target_bdf=%s）\n",
		gate_mode, device_ids_buf, *target_bdf_buf ? target_bdf_buf : "自动");

	ret = parse_params();
	if (ret)
		return ret;

	target_dev = find_target(true);
	if (!target_dev)
		return -ENODEV;

	target_device_id = target_dev->device;	/* 活体检查（dev_alive）比对用 */

	/* 6.18 的 struct resource 只有 start/end，没有 len；用 end-start+1 */
	bar0_start = (u64)target_dev->resource[0].start;
	bar0_len = bar0_start ? (u64)target_dev->resource[0].end - bar0_start + 1 : 0;

	pr_info("p104_pcie_unlock: 目标卡 %04x:%02x:%02x.%d  device=%04x:%04x  BAR0=0x%llx len=0x%llx\n",
		pci_domain_nr(target_dev->bus), target_dev->bus->number,
		PCI_SLOT(target_dev->devfn), PCI_FUNC(target_dev->devfn),
		target_dev->vendor, target_dev->device, bar0_start, bar0_len);
	if (!bar0_start || bar0_len < 0x90000) {
		pr_err("p104_pcie_unlock: BAR0 不像话（start=0x%llx len=0x%llx）—— 拒绝继续\n",
		       bar0_start, bar0_len);
		pci_dev_put(target_dev);
		target_dev = NULL;
		return -ENODEV;
	}

	INIT_WORK(&work_push, push_fn);
	INIT_DELAYED_WORK(&work_guard, guard_fn);

	/* guard_stats_rounds 由 guard_fn 每轮现算，所以运行时改参数有用 */

	ret = read_nvidia_refcnt();
	if (ret >= 0) {
		ref_baseline = ret;
		pr_info("p104_pcie_unlock: nvidia refcnt 基线 = %d\n", ref_baseline);
	} else {
		pr_info("p104_pcie_unlock: nvidia 还没加载 —— 等它加载时由通知器在 probe 之前挂好一切\n");
	}

	ret = register_module_notifier(&p104_pcie_unlock_nb);
	if (ret)
		pr_warn("p104_pcie_unlock: 注册模块通知失败：%d（nvidia 之后加载时不会自动 hook）\n", ret);

	if (nvidia_present()) {
		(void)arm_probe_kretprobe(0);
		ret = locate_and_hook(0, 0);
		if (ret)
			pr_warn("p104_pcie_unlock: hook 没装上（%d）—— 驱动仍会在每次 cuInit 降回 Gen1，"
				"这时只有守卫能把它拉回来\n", ret);
		if (push_at_load && cur_speed(target_dev) < PCI_EXP_LNKSTA_CLS_5_0GB)
			schedule_push("insmod 时链路仍是 Gen1");
	}

	/*
	 * 守卫常驻：只要 nvidia 在、守卫开着，就一直盯着 LNKSTA ——
	 * 不依赖「有没有推成功」。push_fn 那边也会起守卫，重复排队无害
	 * （已排队时 schedule_delayed_work 直接返回 false）。
	 */
	if (nvidia_present() && guard_enabled)
		schedule_delayed_work(&work_guard, msecs_to_jiffies(guard_period_ms));

	pr_info("p104_pcie_unlock: 状态 gate_mode=%d hook=%s 扫描=%s lea=%lx cmp=%lx ret=%lx（nvidia %s）\n",
		gate_mode,
		hook_on ? "已挂"
		     : (driver_patched ? "不用挂（内存里的驱动已带 2 字节补丁）" : "未挂"),
		res_lea ? "命中" : "未命中/未扫",
		res_lea, res_cmp, res_ret,
		nvidia_present() ? "已加载" : "还没加载，加载时会自动挂");

	pr_info("p104_pcie_unlock: 就绪。判据只看 LNKSTA —— nvidia-smi 的 PCIe 字段是驱动缓存\n");
	pr_info("p104_pcie_unlock: 运行时数字：cat /sys/module/%s/parameters/{res_lea,res_cmp,res_ret,cnt_calls,cnt_blocked,cnt_pushes,cnt_retrains,cnt_decl_replays,cnt_width_arm_ok,cnt_width_arm_fail,cnt_width_retrain_ok,cnt_width_retrain_fail,width_retrain_streak}\n",
		KBUILD_MODNAME);
	pr_info("p104_pcie_unlock: 带宽判据：./build/bwtest2 512 15 | grep pinned"
		"（Gen2 应约 1.56 / 1.71 GB/s；没编过就先 bash build.sh）\n");
	return 0;
}

static void __exit p104_pcie_unlock_exit(void)
{
	/* 先摘掉通知器：rmmod 之后不会再有任何地方重新挂 hook */
	unregister_module_notifier(&p104_pcie_unlock_nb);
	disarm_all();

	if (target_dev) {
		pci_dev_put(target_dev);
		target_dev = NULL;
	}
	pr_info("p104_pcie_unlock: 已卸载：白名单调用 %u / 拦下 %u / 推送 %u / 重训 %u / 重放声明 %u / 宽度x16 声明 成功 %u 失败 %u / 物理retrain 成功 %u 失败 %u%s\n",
		cnt_calls, cnt_blocked, cnt_pushes, cnt_retrains, cnt_decl_replays,
		cnt_width_arm_ok, cnt_width_arm_fail,
		cnt_width_retrain_ok, cnt_width_retrain_fail,
		width_retrain_giveup ? "（物理 retrain 已放弃：疑似未补电容）" : "");
	pr_info("p104_pcie_unlock: 卸载后驱动会重新在每次 cuInit 把链路降回 Gen1（文件里的 2 字节补丁不受影响）\n");
}

module_init(p104_pcie_unlock_init);
module_exit(p104_pcie_unlock_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("P104-100 Gen2 课题");
MODULE_DESCRIPTION("用 kprobe 拦下 NVIDIA 驱动把 PCIe 降回 Gen1 的决策（不改 nvidia.ko），并完成 Gen2 推送与守卫");
