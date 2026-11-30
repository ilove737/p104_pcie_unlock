# p104_pcie_unlock —— 一个 `.ko` 拦住 P104 那次「降回 Gen1」

> ## ✅ 先看清状态
>
> | 项目 | 状态 |
> |---|---|
> | 编译 | ✅ 6.18.48 与 6.18.38 两套内核 headers 都编过，无警告 |
> | 门（那条降 Gen1 的白名单）在 580.119.02 里的位置 | ✅ 静态核实（下面「静态事实」），并且与运行时命中逐字节对上 |
> | insmod 后拦住降级、并把链路推到 Gen2 | ✅ 本机实测：`LNKSTA` 从 `1041` 变 **`1042`**，拦截计数与调用计数同步增长（见「实测记录」） |
> | 跨版本适用性 | ⚠️ 见「跨版本适用性」：签名在 580.178.04 里也是唯一命中（同一道门），但本模块只在上表那套组合上跑过；内核侧要求 **6.4+** |
> | pinned 带宽真的到 1.5 GB/s 量级 | ⬜ 待补：`bwtest2 512 15` 的数字还没记进文档 |
> | 长跑稳定性、重启后的行为 | ⬜ 没做过长跑 |
> | 你这种情况在不在适用范围内 | ⬜ 见「适用范围」：只覆盖 Gen1→Gen2；Gen3、x4→x16、NVENC 都不在其中 |
> | 自动加载（systemd / initramfs） | ❌ 故意不提供，见「为什么不提供自动加载」 |

> **出处**：本工程从 `nvidia-p104-unlock-gen2-for-linux`（下称**上游仓库**）拆出来独立维护：
> <https://github.com/WJNKAC/nvidia-p104-unlock-gen2-for-linux>
> 上游那条路线是「改磁盘上 `nvidia.ko` 的 2 个字节 + `gen2kr.ko` 推送」，另有 `580.178.04` 的完整
> 验证数据、寄存器参考、安全纪律、失败实验归档。下文凡是写「上游 …」都指那个仓库；
> 本工程只带这条路线自己需要的东西。
>
> **改名说明**：本工程原来叫 `gen2hk`（目录、模块名、`.c` 文件、日志前缀全都叫这个），
> 现在整体改名成 `p104_pcie_unlock`。内核里的模块名、sysfs 目录、`insmod`/`rmmod` 用的名字
> 都跟着变了。旧名只保留在「实测记录」里引用的那批历史 `dmesg` 文本里。
> 如果这台机器上还挂着旧的 `gen2hk`，先 `sudo rmmod gen2hk` 再挂新的（见「安全纪律」）。

**本工程换的是路线，不是版本**：上游那条路（`drivers/580.178.04/`）改 `nvidia.ko` 里 2 个字节；
这里用 `p104_pcie_unlock.ko` 在**运行中的内核里**拦住驱动那次「把链路降回 Gen1」的调用。

好处：不碰磁盘文件、不需要重载驱动、DKMS 重建或驱动升级都不会让它静默失效。
代价：它挂的是内核 kprobe，对内核配置有硬前提（见「前提」），而且判据只能看 `LNKSTA`。

---

## 目录里有什么

```
p104_pcie_unlock/
├── README.md                    ← 本文件
├── VERSION                      ← 本工程自己的版本（与上游仓库的版本无关）
├── Makefile                     ← 顶层：自动挑 kernel/<当前内核>
├── build.sh                     ← 一次编完模块 + 探针，产物收进 build/
├── kernel/
│   └── 6.18.48/
│       ├── p104_pcie_unlock.c   ← 定位 + 拦截 + 推送 + 守卫，全在一个文件
│       ├── Makefile             ← obj-m := p104_pcie_unlock.o
│       └── README.md            ← 6.18.48 特有的前提与坑
└── tools/
    ├── locate-gate.py           ← 在 .ko 里静态定位那道门（纯 stdlib，不依赖 objdump）
    ├── check.sh                 ← 只读自检：内核前提、LnkSta、计数器、运行时挂点是否对上
    ├── minictx.c                ← 只建/销毁 CUDA 上下文，用来触发驱动那次调用
    └── bwtest2.c                ← H2D/D2H 带宽（pageable vs pinned 对照）
```

上游那套里的 `00-whitelist.sh`、`offsets.sh`、DKMS 集成，这里一个都没有 —— 这条路线不需要它们。

---

## 前提（缺一条就挂不上 hook）

| 条件 | 本机实测值 | 为什么必须 |
|---|---|---|
| `CONFIG_KPROBES` | y | 没开就没有 kprobe |
| `CONFIG_KALLSYMS` | y | 同上 |
| **`CONFIG_KALLSYMS_ALL`** | **y** | ★ 最关键。kprobe 挂点前内核跑 `can_probe()`，它用 `kallsyms_lookup_size_offset()` 找到**所在符号的起点**，从函数头逐条解码指令才能确认「这里正好是一条指令的边界」。门所在的 `_nv017089rm` 与锚点 `nv_pci_probe` 都是**模块内部符号**，`KALLSYMS_ALL` 不开就不在模块 kallsyms 里 → `register_kprobe` 直接 `-EILSEQ` |
| `CONFIG_KPROBES_ON_FTRACE` | y | 只影响 `nv_pci_probe` 那条 kretprobe（函数入口走 ftrace）。门在函数**中间**（+27），不是 ftrace 点位 → 走 int3，`pre_handler` 的返回值语义才有效 |
| `CONFIG_MODULE_SIG_FORCE` | 未开 | 开了的话自编译的 `.ko` 加载不了（本机 `MODULE_SIG=y` 但非强制） |
| lockdown | `[none]` | `integrity` / `confidentiality` 会掐掉 kprobe 这条路 |

`bash tools/check.sh` 会自动读这些并给结论。手工确认：

```bash
zcat /proc/config.gz | grep -E '^CONFIG_KPROBES=|^CONFIG_KALLSYMS_ALL=|^CONFIG_KPROBES_ON_FTRACE=|^CONFIG_MODULE_SIG_FORCE='
cat /sys/kernel/security/lockdown        # 应该是 [none]
```

> 内核 6.18 的 `enum module_state` 只有 `LIVE / COMING / GOING / UNFORMED`，**没有** `GOING_FREE`
> —— 所以撤 hook 只能挂在 `GOING` 上（那时文本段还在，够用）。

---

## 已核实的静态事实（580.119.02 的 `nvidia.ko`）

跑一遍就能重新得到下面全部数字（`.ko`、`.ko.zst`、纯 `.text` 转储都吃）：

```bash
python3 tools/locate-gate.py /lib/modules/$(uname -r)/updates/dkms/nvidia-current.ko.zst
```

| 项 | 值（`.text` 内偏移） |
|---|---|
| 门所在函数 | `_nv017089rm` @ `0x12a680`，大小 `0x49e` |
| 签名起点 `lea eax,[rdx-0x1]` | `0x12a686`（函数内 `+0x6`，前面是 `endbr64` + `push r15`） |
| `cmp eax,0x2` | `0x12a6a1`（签名起点 `+27`）← **kprobe 挂这里** |
| `ja`（`0f 87 3e 03 00 00`） | `0x12a6a4`（`+30`），`disp32 = 0x33e` |
| bail 目标 / 函数唯一 return 点 | `0x12a9e8`：`pop rbx; mov eax,r12d; pop r12~r15; add rbp,0x40; ret` |
| 锚点符号 `nv_pci_probe` | `0x8340`（大小 `0x9a2`） |
| 门 − 锚点 | `0x122346` |

**32 字节签名**（原始形态与已打补丁形态都认）：

```
原始：      8d42ff415641554989fd41544531e4534883ed404889751089550c83f8020f87
已打补丁：  8d42fe415641554989fd41544531e4534883ed404889751089550c83f8010f87
            ↑ 0xff→0xfe                        ↑ 0x02→0x01
```

⇒ 全 `.text`（14 MB）里**只命中一处**，所以模块内部的自动扫描可以安全选定它。

> **函数名不能当判据**：580.178.04 里同一个功能叫 `_nv017105rm`。
> 只有指令签名是跨版本可复用的判据。换驱动版本时先跑 `locate-gate.py`，
> 拿到新数字再决定 —— 别照搬。

---

## 跨版本适用性（换驱动 / 换内核之前先看这节）

一句话：**版本换了不算意外，但必须先重新定位**。判据只有两条——
① 驱动侧：`tools/locate-gate.py` 在你那个 `.ko` 里能不能**唯一**命中签名；
② 内核侧：`bash build.sh` 编不编得过，以及 `insmod` 后 `cnt_calls` 会不会涨。

### 驱动版本

| 驱动 | 签名 | 函数名 | `lea` | `cmp` | return | `nv_pci_probe` |
|---|---|---|---|---|---|---|
| 580.119.02 | 原始形态命中 1 处 | `_nv017089rm` | `0x12a686` | `0x12a6a1` | `0x12a9e8` | `0x8340` |
| 580.178.04 | **同一串 32 字节**，也是唯一命中 | `_nv017105rm` | `0x127d66` | `0x127d81` | `0x1280c8` | 未记录 |

两个版本的**绝对偏移完全不同**，但**相对位移一字不差**：
`cmp − lea = 27`、`return − cmp = 0x33e`、指令编码完全相同 —— 同一个函数在不同版本里被搬了个位置。
这就是本工程只认签名、不认偏移、不认函数名的原因。

- 580.178.04 那一行不是猜的：上游仓库的 `bin/patch_no_gen1.py` 用的就是同一串签名，
  `drivers/580.178.04/offsets.sh` 记的入口 `0x127d60` / bail 返回点 `0x1280c8` 与上表对得上。
  **但那只是静态层面的对应 —— `p104_pcie_unlock.ko` 本身还没在 580.178.04 上跑过一次。**
- 别的驱动分支（570 / 550 / 535 / 470 之类）**本工程完全没有数据**。
  能不能用只取决于签名在不在、且是不是唯一。跑这条（纯只读，不需要 root）：

  ```bash
  python3 tools/locate-gate.py <你的 nvidia.ko 或 nvidia.ko.zst>
  # 不带参数 = 自动找本机的；命中数必须是 1
  ```

  命中 0 处 → 那道门的形状在这个版本里不一样，别硬来；
  命中 ≥2 处 → 模块会打印全部候选并**拒绝挂 hook**（这是设计，不是 bug）。

### 内核版本

本机 `p104_pcie_unlock.c` 实测**在 6.18.38 与 6.18.48 两套 headers 下都编译通过、`W=1` 无警告**
（同一份源码，6.18.38 那次是把源码拷到临时目录后用它的 build 目录编的）。

| 内核 | 这份源码 | 依据（逐个内核版本的 `include/` 里查过） |
|---|---|---|
| 6.4 → 6.18.x | ✅ 预期直接编过 | `mod->mem[MOD_TEXT]` 6.4 起有（6.1 及更早是 `core_layout`）；`kallsyms_symbol_value()`、`mod_kallsyms`、`core_kallsyms` 6.1 起就有；`struct kretprobe` 用的字段只有 `maxactive`（6.1 起名字没变，6.12 起才有 `CONFIG_KRETPROBE_ON_RETHOOK`）；`copy_from_kernel_nofault` 5.18 起（更早叫 `probe_kernel_read`） |
| 5.18 → 6.3 | ⚠️ 要改一行 | COMING 路径里的 `mod->mem[MOD_TEXT]` 不存在 → 换成 `mod->core_layout.base` / `text_size`。这条改法**本工程没写过也没测过** |
| ≤ 5.15 | ⚠️ 还要改名 | `copy_from_kernel_nofault` → `probe_kernel_read`（5.10 的头文件里没有前者） |

kprobe 语义这一层跨版本是稳的：`v6.1`、`v6.17`、`v6.18` 的 `arch/x86/kernel/kprobes/core.c` 里
`can_probe()`（从符号头逐条解码指令，判 `-EILSEQ`）和「`pre_handler` 返回非 0 ⇒ 不单步、
直接用改好的 regs 继续」这段逻辑**逐字一致**（6.1 里 `can_probe` 在 254 行、判断在 737 行；
6.18 里对应 288 / 769 行，返回值从 `int` 变 `bool`，不影响外部）。

所以真正的硬门槛只有一条：**内核 6.4 以上**（6.4 以下只是 COMING 那条路径要改，
`insmod` 时 nvidia 已在内存的常规路径不依赖 `mod->mem`）。

### 内核配置（这条比内核版本更容易踩）

| 配置 | 必须 | 不满足会怎样 |
|---|---|---|
| `CONFIG_KALLSYMS_ALL=y` | ★ 必须 | `can_probe()` 找不到「所在符号的起点」→ `register_kprobe` 直接 `-EILSEQ` |
| `CONFIG_KPROBES=y`、`CONFIG_KALLSYMS=y` | 必须 | 没有 kprobe / 没有锚点 |
| lockdown `[none]` | 必须 | `lockdown` 下不允许给模块文本打补丁 → 挂不上 |
| `CONFIG_MODULE_SIG_FORCE` 未开 | 必须 | 开了就加载不了自编译的 `.ko` |

发行版内核这几项通常都满足（Arch / Deepin rolling / Debian 主线）；
精简型或云内核常见 `KALLSYMS_ALL` 缺失。**换内核第一件事就是核对这一列，不是先编译。**

> 顺带一句：上游那套里的 `gen2kr.ko`（`drivers/580.178.04/kernel/6.12.113/`）和 `p104_pcie_unlock.ko`
> 都做推送与守卫，**别同时挂** —— 两套守卫会互相踩。

---

## 实测记录（2026-11-11，本机 580.119.02 + 6.18.48）

> 这批数据是**改名之前**采的：当时模块叫 `gen2hk`，所以那次的 `dmesg` 前缀是 `gen2hk:`、
> sysfs 路径是 `/sys/module/gen2hk/`。下面照原样引用，不改写历史数据。

默认参数 `gate_mode=1`，GPU 当时**正被桌面与浏览器占用**。insmod 当时的 `dmesg`：

| 阶段 | 观测 |
|---|---|
| 锚点 | `nv_pci_probe @ 0xffffffffc2008344` |
| 扫描 | 锚点前后各 64 MB（`coresize` 被上限截到 64 MB），共 128 MB，约 0.15 s，`cnt_scan_faults=323` |
| 命中 | `lea=0xffffffffc212a686`、`cmp=0xffffffffc212a6a1`、`ret=0xffffffffc212a9e8` |
| hook | 挂在 `cmp`，eax==0 时跳 return |
| 起始状态 | `LNKSTA=1041`（Gen1）、`LINKCFG0(0x8C040)=0x20585800`（SPEED=2） |
| 推送 | SPEED 按回 1：`0x20585800 → 0x20545800`；`CONFIG=0xc0b4ad00`、`CYA=0x068711b3` 保持不变 |
| 训练 | `0x8872C=6` → 等 150 ms → 两端 `LNKCTL2 0002 → 0002` → 根端口 `LNKCTL 0c40 → 0c60`（Retrain 位） |
| 结果 | **第 8 次轮询成功，`LNKSTA=1042`（Gen2）** —— 从 insmod 起约 0.4 s |
| 之后 | 统计行一直是「白名单调用 N / 拦下 N」两者相等，`cnt_speed_backs=0` ⇒ 驱动没有再自己降速，守卫一次都没出手 |

几点要从这次记录里读出来的东西：

- **运行时命中与静态预测逐字节一致**：若文本基址是 `0xffffffffc2000000`，
  那么 `lea` 落在 `.text+0x12a686`、`cmp` 在 `+0x12a6a1` —— 与上面「静态事实」那张表完全相同。
  用这条命令可以独立核对符号起点：
  `sudo awk '$3=="nv_pci_probe"||$3=="_nv017089rm"{print $1, $3}' /proc/kallsyms`
- 打印出来的锚点比符号起点大 4 字节是**正常现象**：`nv_pci_probe` 的入口是 4 字节的 `endbr64`，
  kprobe 的断点不能落在它上面，会被挪到它后面（差值正好是 4）。这不影响挂载点，
  因为门挂在 `cmp` 上（首字节 `0x83`，不是 `endbr64`）。
- 一次 `insmod` 只推了一次（`cnt_pushes=1`、`cnt_retrains=1`），之后全靠拦截维持 Gen2。
- 上面那些「每 30 秒一行 `[统计]`」是**当时**默认的 `stats_every_secs=30` 打出来的。
  现在默认改成 `0`（安静），要看统计行自己写一个正数进去（见参数表）。

顺带修掉的一处 bug：`verify_hit()` 里 `endbr64` 的搜索窗口写错了 —— 注释说的是 `lea-12 .. lea-4`，
实码搜的是 `lea-16 .. lea-8`，于是那条「前 4..12 字节里没有 endbr64」的警是**窗口 bug**，
不是定位算错（`endbr64` 其实在 `lea-6`）。已修正并重编；重挂后这条警不再出现。

> **上面那批数字是在哪份源码上采的**：拆成独立工程之前那份（在上游仓库里）。本工程与它的差异
> **全是注释与字符串，功能代码一行没动** —— `.c` 只有三处：`SPDX-License-Identifier` 从 `GPL-2.0`
> 写成 `GPL-2.0-only`、文件头注释里「仓库根的 docs/…」改成「上游仓库 docs/…」、`pr_info` 里那句
> 带宽判据从 `bash bin/build.sh && build/bwtest2 …`（上游的构建入口）换成本工程真实存在的
> `./build/bwtest2 …`。其余文件只多了 SPDX 行。`diff -u` 就是这三块，可以自己核对。
> 所以上面那些数字对这份源码同样成立。代价是 `srcversion` 不同（采数据时那份
> `477832FB889EA87BFDE4878`，这份 `BF1DA8C9860AB06A88EB479`）——
> 内存里跑的是哪一份，`cat /sys/module/p104_pcie_unlock/srcversion` 一对就知道。

---

## 适用范围（先看清自己在不在里面）

三个「只有」：**实测过的卡只有 P104-100**；**能做的只有一档 Gen1 → Gen2**；
**编过并跑过的只有 x86_64 + 6.18 这一类内核**。剩下的都在下面两张表里划清了。

### 在范围内

| 维度 | 条件 / 实测值 | 怎么自查（不用 root） |
|---|---|---|
| 卡 | `device_ids` 默认只有 **`1b87` = P104-100**（本机这颗）。驱动那张「按回 Gen1」的表在 580.178.04 里查过是 5 项 —— P102-100 `1b07`、P104-100 `1b87`、P104-101 `1bc7`、P106-100 `1c07`、P106-090 `1c09` —— 所以那几型**同样会被驱动按回 Gen1**，但**本模块只在这颗 P104-100 上跑过**，别的型号换 `device_ids` 之后一切数字都要自己重测 | `lspci -nn -d 10de:` |
| 能改的代际 | **Gen1 → Gen2，封顶**。Gen3 不是「还没试」：参考项目在 P104-100 上实测「写端点 `LNKCTL2.TLS=3` → 读回立刻是 2」（复位后每 5 ms 写一次、25 秒共 4527 次全部被钳），且熔丝 `GEN3_DIS=1`（`0x021580`）。**这两条本仓库没有复现过** | 见「判据」 |
| 链路宽度 | **x4 就是 x4**。本机 sysfs 的对照很说明问题：端点 `max_link_width=4`、`current_link_width=4` —— 声明与实际一致，**没有东西被限制**（对比速率那一栏：`max_link_speed=2.5 GT/s` 而 `current_link_speed=5.0 GT/s`，这种「声明被压低、实际已经跑上去」才是有东西被拦的特征）。参考项目的结论也一样：宽度声明由硬连线产生，为它补电容收益为 0 | `cat /sys/bus/pci/devices/0000:05:00.0/{max,current}_link_{speed,width}` |
| 上游端口 / 插槽 | 根端口不是瓶颈：本机 `0000:00:02.0`（Intel Xeon E5/Core i7 IIO Root Port 2a）声明 `max_link_speed=8.0 GT/s`、`max_link_width=16`，而这条链路实际跑 `5.0 GT/s ×4` ⇒ 限制全在卡这一侧。但物理路径要够格：上游 `reports/181` 在 x1 物理槽里协商成 Gen2 之后承载不了流量（Xid 79 掉线）⇒ 至少要 x4 电气直连，别拿延长线/转接卡的结果下结论 | `cat /sys/bus/pci/devices/0000:00:02.0/{max,current}_link_speed` |
| 卡的数量 | **一次只认一张**：匹配到 ≥2 张就直接报错、什么都不动，必须 `target_bdf=0000:BB:DD.F`。上游踩过的坑正是「BDF 写死 → 去动另一张已满速的卡，读出假锁死」 | `dmesg` 里找「找到 N 张目标卡」 |
| 内核 / 架构 | x86_64；**6.4 以上**（COMING 路径要用 `mod->mem[MOD_TEXT]`）；`CONFIG_KALLSYMS_ALL=y`；lockdown `none`/`integrity`；带内核头。6.18.48 实测、6.18.38 只编过 | `bash tools/check.sh` |

### 不在范围内（这些它管不了，别绕圈）

- **Gen3（8.0 GT/s）**：见上一表第二行。要 ~3.1 GB/s 以上只能换卡 —— 同核心 GP104 的
  GTX 1070/1080 出厂就是 Gen3 x16 ≈ 12 GB/s。
- **x4 → x16**：**本工程当前的 retrain 做不到**。PCIe 规范里 `LNKCTL2` 只有 TLS（目标速率），
  **没有「目标宽度」字段**；宽度是 LTSSM 按两端声明训练出来的，允许自主降宽、**从不允许升过声明上限**。
  而且关键：**lane 数只在 LTSSM 的 `Detect` 态协商**，本工程的 retrain（写 `LnkCtl.bit5`）
  **只进 `Recovery`、不进 `Detect`** —— 所以补了电容也数不到那 16 条 lane。
  v1 项目当年判「补电容收益为 0」的前提是**板子 lane4–15 物理不存在**（`0x8C080` 恒 `0x0404`），
  **而本机这张卡已经把耦合电容补上了**（lane4–15 电气接通），前提变了 ⇒
  能不能真到物理 x16，取决于**有没有办法让链路重走一次 `Detect`**。具体做法见
  下面「物理 x16：补电容后用 reset 让链路重走 Detect」。⚠️ 该路径**尚未在本机验证成功**。
- **NVENC / NVDEC**：主机侧没有入口（参考项目排查结论）。
- **频率、功耗、显存时序**：这个工程一概不碰。P1XX「帧率卡 ~40fps、功耗上不去」是
  **另一个问题**（驱动每批次写 `method 0x3998 = 0xF0`，约 218 µs 空转），见「相关项目」。
- **混合机器（P104 + GeForce / Quadro / Tesla）**：kprobe 挂的是驱动里那**一个**函数，
  本机所有 nvidia 卡经过它都会经过这个 hook（`eax==0` 才跳）。`device_ids` / `target_bdf`
  只圈得住「推送与守卫」动哪颗卡，**圈不住 hook 本身**。非受限卡会不会以 `mode==1` 走进这个
  函数、跳掉之后它落到什么状态 —— **本仓库没有实测数据** ⇒ 别在别人正在用的机器上试。
- **6.4 以下的内核（5.15 / 5.10 / 4.19 这类）**：这一份源码**编不过** —— COMING 路径里的
  `mod->mem[MOD_TEXT]` 是 6.4 才有的结构（6.1 叫 `core_layout`），5.18 以下连
  `copy_from_kernel_nofault` 这个名字都没有（那时叫 `probe_kernel_read`）。移植要改哪几行
  写在 `kernel/6.18.48/README.md` 坑 5，但**本仓库没有写、也没有测过那些改法**。
- **别的 Linux 发行版 / 别的架构**：只在 x86_64 + Debian 系（Deepin 23）的内核头上跑过；
  `kernel/` 下目前**只有 `6.18.48` 一个目录**，换内核要么它自己带 `kernel/<新版本>/`，
  要么按 `kernel/6.18.48/README.md` 那份核对清单新建一份。ARM64 / 32 位没测过。

---

## 上手三步

### 1) 先静态确认这道门在你这台机器的驱动里长什么样

```bash
python3 tools/locate-gate.py            # 不带参数：自动找本机的 nvidia.ko / nvidia-current.ko.zst
python3 tools/locate-gate.py <路径>      # 也可显式给（.ko、.ko.zst、纯 .text 转储都吃）
python3 tools/locate-gate.py --full      # 顺带 hexdump 命中点周围 128 字节
```

命中数必须是 **1**（原始形态或已补丁形态）。0 处或多处 → 先别往下走，
把输出贴出来重新定位。纯只读，不需要 root。

### 2) 编译

```bash
# ★ 用普通用户，不要 sudo（root 产物之后改不动；NFS root_squash 下更糟）
bash build.sh            # 或：make
```

产物：`build/p104_pcie_unlock.ko`、`build/minictx`、`build/bwtest2`。
`build.sh` 会按 `uname -r` 挑 `kernel/<内核版本>`，挑不到会明确报错并列出可用的内核目录。

两个手工旋钮（跨版本时用，`build.sh` 不认，得直接 `make`）：

```bash
make module KMOD_DIR=kernel/6.18.48          # 指定用哪一套内核源码目录
make module KDIR=/lib/modules/<别的内核>/build   # 换一套内核 headers 试编（只验证能不能编）
```

### 3) 加载并验证（照顺序，别跳步）

```bash
fuser -v /dev/nvidia*            # 有输出 = GPU 正被占用 → 先决定要不要继续，见「安全纪律」
sudo insmod build/p104_pcie_unlock.ko
sudo dmesg | tail -40            # 找：命中 .text+0x12a686 / hook 已挂 / 以 nv_pci_probe 为锚点

sudo bash tools/check.sh         # 只读自检：前提 / LnkSta / 计数器 / 挂点是否对上（root 才能看 LnkSta）
./build/minictx                  # 造一次 CUDA 上下文 → cnt_calls 必须 +1
./build/bwtest2 512 15 | grep pinned      # Gen2 应 ~1.56 / 1.71 GB/s

sudo rmmod p104_pcie_unlock
```

`cnt_calls` 涨、`cnt_blocked` 一直是 0 ⇒ 门没拦住（挂点不对，或驱动没走到那条路）。
两个都是 0 ⇒ hook 没挂上，看 `dmesg` 的报错。

---

## 判据（只有这个可信）

- 是否 Gen2：只看 **`LNKSTA[3:0] == 2`**（`lspci -vv` 的 `Speed 5GT/s`，或 `tools/check.sh` 的寄存器段）
- `nvidia-smi` 的 PCIe 字段是**驱动自己缓存**的值，不可信
- `grep 'Speed 5GT/s'` 会误匹配 `Speed 2.5GT/s`（这个坑踩过三次）
- 带宽必须 **512MB × 15**：`128MB × 3` 落在链路恢复窗口里，只会测到 0.78 GB/s
- 必须看 **pinned** 那一行：pageable 走 bounce buffer，上限本来就在 0.7–0.8 GB/s，
  跟 Gen1 的数字撞上，用它会误判

---

## 物理 x16：补电容后用 reset 让链路重走 Detect（实验，⚠️ 尚未验证成功）

> 适用前提：**本机这张卡已经把 PCIe 耦合电容补上了**（lane4–15 电气接通）。
> 没补电容的卡本节无效 —— 那种情况 `0x8C080`（PHY 看到的当前宽度）恒 `0x0404`，
> 重走多少次 Detect 都还是 x4（v1 项目「补电容收益为 0」的实测前提就是板级没有那 12 条 lane）。

### 为什么要这一步

PCIe 的**lane 数只在 LTSSM 的 `Detect` 态协商**。本工程（和 v3 参考）的 retrain 写的是
`LnkCtl.bit5`（Retrain 位），**只让链路进 `Recovery`、不进 `Detect`** —— 所以即使
`LNKCAP` 声明已经 arm 成 x16、电容也补好了，标准 retrain 也**不会去重新数那 16 条 lane**，
`LnkSta` 仍停在 `Width x4 (downgraded)`。要物理 x16，必须让链路**真正重走一次 Detect**。

### Linux 上怎么强制重走 Detect = 对端点做一次 bus reset

bus reset（= 对端点的**父桥**发 **Secondary Bus Reset / 热复位**）会把下游链路拉掉再回来，
重新进 Detect 协商速率与宽度。本机 sysfs 实测的 reset 能力：

| 设备 | `reset_method` | 是不是要的 |
|---|---|---|
| 端点 `0000:05:00.0` | **`bus`** | ✅ 对端点写 `reset` → 经父根端口 `00:02.0` 发 SBR → 触发下游重走 Detect |
| 根端口 `00:02.0` | `pm`（D3hot→D0） | ❌ 只复位根端口自己，不是我们要的下游重训 |

⇒ **要 reset 的是端点 `0000:05:00.0`，不是根端口。**

### 步骤

```bash
# 0) GPU 必须空闲（reset 会瞬时断链，CUDA 进程在跑会炸）
fuser -v /dev/nvidia*            # 应无输出

# 1) 先加载模块把【声明】arm 成 x16（width_x16=1 会写 0x8C040 bit31 → LNKCAP maxwidth=16）
sudo insmod build/p104_pcie_unlock.ko width_x16=1
sudo dmesg | grep p104_pcie_unlock | grep -i width     # 应见「宽度声明 x16 已生效」

# 2) ★ 触发一次 bus reset = 强制重走 Detect（会短暂掉链，模块的 probe hook 会重新 arm Gen2+宽度）
echo 1 | sudo tee /sys/bus/pci/devices/0000:05:00.0/reset

# 3) 看物理宽度到底变没变 x16（判据只看 LNKSTA 宽度，不看声明）
sudo lspci -s 05:00.0 -vv | grep -i 'LnkSta'
```

**判据（铁律，同「判据」节：声明、`nvidia-smi`、GPU-Z 都不可信）**：

- `LnkSta: ... Width x16` → **物理 x16 达成**（补电容 + 重走 Detect 这条路成立）。最硬的证据是
  跑 `./build/bwtest2 512 15` 的 `pinned`：真 x16 Gen2 应 ≈ **6 GB/s**（x4 Gen2 只有 ≈1.55 GB/s）。
- `LnkSta: ... Width x4 (downgraded)` → 还是 x4。说明这次没触发到 Detect、或补的电容还没让
  PHY 检到 lane4–15（`0x8C080` 仍 `0x0404`，可能还得撕金手指胶带把那几条 lane 露出来）。

### 安全警告（这一条比模块本身的纪律更硬）

- **NVIDIA 驱动还挂在 GPU 上时做 bus reset，驱动很可能报错 / 链路重连失败**，恢复手段是把
  nvidia `unbind`/`bind` 一遍，或**整机重启**才能恢复正常。所以：**留一个能登录的控制台/TTY**，
  别在远程、别人在用的机器上盲做。
- 万一 reset 后卡从总线消失（掉卡）：按参考项目的恢复法 —— **关机、拔供电等 30 秒（AC 断电）再开机**，
  不要反复软复位。
- 想降低驱动纠缠：可先把 nvidia 从设备上解绑再 reset（`echo 0000:05:00.0 | sudo tee
  /sys/bus/pci/drivers/nvidia/unbind`，reset，再 `.../bind`）—— 但这是更激进的路线，自己权衡。

### 还没做 / 风险

- **这条 bus-reset 路径本仓库没有实测成功过**，只核实了「端点 reset_method=bus、能发 SBR」这一层。
- 模块**不在内核态主动发 SBR**：驱动挂着的 GPU 上从内核发 SBR 风险最高（可能只能硬重启恢复），
  所以这一步放在 user space 手做。若实测有效，再考虑做成模块的可选 `width_sbr`（默认 0）自动化。

---


| 参数 | 默认 | 说明 |
|---|---|---|
| `gate_mode` | 1 | 0=只守卫不拦；1=拦掉 `mode==1`（改 `regs->ip` 跳到该函数自己的 return 点）；2=实验（把 `mode` 1 改成 2，让驱动自己走 Gen2 分支） |
| `gate_addr` | 0 | 人工指定门的运行时地址（自动扫描失败时用，见下） |
| `scan_back_mb` / `scan_fwd_mb` | 0 | 锚点前后各扫多少 MB，0 = 用 `/sys/module/nvidia/coresize` |
| `device_ids` | `1b87` | PCI device id（16 进制，可多个） |
| `target_bdf` | 空 | 同型多卡时必须指定，例 `0000:05:00.0` |
| `push_at_load` | 1 | insmod 时链路还不是 Gen2 就立刻推一次 |
| `push_at_probe` | 1 | 每次 `nv_pci_probe` 返回都推一次 |
| `guard_enabled` | 1 | 守卫兜底开关（0=不读寄存器，只留拦截） |
| `guard_rounds` | 0 | 守卫跑几轮，0=常驻。想「只推一次就收手」就填个小数字 |
| `guard_period_ms` | 200 | 守卫周期 |
| `debounce_cnt` | 3 | 连续几次读到 Gen1 才重训 |
| `retrain_min_ms` | 2000 | 两次完整重训的最小间隔 |
| `stage_gap_ms` | 150 | 写 `0x8872C=6` → 根端口 Retrain 之间的间隔 |
| `speed_settle_ms` | 800 | 把 SPEED 按回 1（声明 5GT/s）之后多久才允许重训 |
| `fast_write_at_probe` | 1 | 在 probe 返回的原子上下文里直接写 SPEED |
| `allow_busy_retrain` | 1 | ★ GPU 正被占用时是否也允许重训 —— 见「占用时的重训」 |
| `log_first` | 5 | 前 N 次拦截打日志 |
| `stats_every_secs` | **0** | 默认**不**打周期统计（只留事件日志）。想每 N 秒看一行 `[统计]` 就写个正数：`echo 30 | sudo tee /sys/module/p104_pcie_unlock/parameters/stats_every_secs`，下一轮守卫即生效（运行中改也有效） |
| `width_x16` | **0** | 1=Gen2 达成后 arm `0x8C040` bit31 把**声明**改成 x16，并对两端做一次**物理宽度 retrain**。⚠️ 声明 arm 会成，但物理宽度还受「只在 Detect 协商」限制（bit5 retrain 只进 Recovery）—— 见「物理 x16」节。失败会**整字回退** `0x8C040=0x20085800`，不影响 Gen2 |
| `width_retrain_max_fail` | 2 | 物理宽度 retrain 连续几次训不到 x16 就**本次加载内放弃**（判定板级没有 16 lane、停止无谓重训）。`0`=永不放弃。手动重试：`echo 0 \| sudo tee /sys/module/p104_pcie_unlock/parameters/width_retrain_streak` |

只读计数器：`cnt_calls` `cnt_blocked` `cnt_upgraded` `cnt_pushes` `cnt_retrains`
`cnt_speed_backs` `cnt_scan_faults` `cnt_decl_replays`
`cnt_width_arm_ok` `cnt_width_arm_fail` `cnt_width_retrain_ok` `cnt_width_retrain_fail`；
定位结果：`res_lea` `res_cmp` `res_ret`。（`cnt_width_retrain_fail` 涨到 `width_retrain_max_fail`
后 `width_retrain_streak` 会触发放弃 —— 这**只**表示物理 retrain 停了，Gen2 与 x16 声明不受影响。）

`cnt_blocked` 是唯一能证明「拦下了」的数字。**判据是寄存器，不是计数器。**

### `/sys/module/p104_pcie_unlock/` 这个目录

模块一 `insmod` 成功，内核就建出这个目录；`rmmod` 之后整个目录消失。
它同时是**读运行状态的唯一入口**和**改运行参数的唯一入口**（除了 `insmod` 那一刻，只能经这里改）。

```bash
ls /sys/module/p104_pcie_unlock/parameters/          # 模块在不在，先看这里
cat /sys/module/p104_pcie_unlock/parameters/cnt_calls /sys/module/p104_pcie_unlock/parameters/cnt_blocked
```

| 路径 | 内容 |
|---|---|
| `parameters/` | 参数 + 计数器 + 定位结果，一个名字一个文件（就是上面那张表） |
| `srcversion` | 内存里这个模块的源指纹。与 `modinfo -F srcversion build/p104_pcie_unlock.ko` 不一致 ⇒ **跑的是旧编译产物**，改了源码也没换上去 |
| `holders` | 有没有别的模块依赖 p104_pcie_unlock（正常为空） |
| `refcnt` | 谁在引用 p104_pcie_unlock。本机实测 `0` —— `0` 不代表它没在工作，kprobe 的记账不走 module 引用 |
| `coresize` / `initsize` | 常驻代码尺寸 / 只在 init 期间存在的尺寸（本机 `36864` / `0`） |
| `initstate` | `live` / `coming` / `going` |
| `taint` | 本机是 `OE`：`O`=out-of-tree（自编译）、`E`=unsigned（未签名）。这是内核给模块本身打的标记，**不是**它挂进 nvidia 的那个 hook |
| `notes/`、`sections/` | 段的地址与长度，排查用 |

`parameters/` 里文件的权限决定它能不能运行时改（本机实测，不是推的）：

- **`0644`（`-rw-r--r--`）运行时可写**：`guard_enabled` `guard_rounds` `guard_period_ms`
  `debounce_cnt` `retrain_min_ms` `stage_gap_ms` `speed_settle_ms` `fast_write_at_probe`
  `allow_busy_retrain` `log_first` `stats_every_secs`
- **`0444`（`-r--r--r--`）加载后只读**：`gate_mode` `gate_addr` `push_at_load` `push_at_probe`
  `scan_back_mb` `scan_fwd_mb` `device_ids` `target_bdf`，以及全部 `cnt_*` 与 `res_*`
  —— 只能在 `insmod` 时给；想换值就 `rmmod` 再 `insmod`，计数器也只能靠重加载清零

```bash
# 改可写的（需要 root）
echo 30 | sudo tee /sys/module/p104_pcie_unlock/parameters/stats_every_secs   # 开始每 30s 一行 [统计]
echo 0  | sudo tee /sys/module/p104_pcie_unlock/parameters/guard_enabled      # 关守卫（拦截照旧）
# 只读的那些写不进去，只能重载：
sudo rmmod p104_pcie_unlock && sudo insmod build/p104_pcie_unlock.ko gate_mode=0
```

★ 往 `0644` 那几个文件里写东西，是**当场改变它对链路的动作** —— `guard_enabled`、
`debounce_cnt`、`allow_busy_retrain` 直接决定它会不会去重训。所以写之前和 `insmod` 之前一样：
先 `fuser -v /dev/nvidia*` 看一眼。

`/sys/module/nvidia/` 那侧是同一套机制，p104_pcie_unlock 自己就在读它：

| 路径 | 本工程怎么用它 |
|---|---|
| `coresize` | 扫描窗口的基准：以 `nv_pci_probe` 为锚点、前后各铺一份 coresize（夹到 ≤64 MB，本机那次共扫 128 MB） |
| `refcnt` | 忙判据。注意它是**跟 insmod 时采的基线比**（`refs > 基线` 才算忙，dmesg 里那行「nvidia refcnt 基线 = 106」就是这个基线），不是「非 0 就忙」；而且只有 `allow_busy_retrain=0` 时这个判据才起作用 |
| `holders` | 谁挂在 nvidia 上（`nvidia_uvm` / `nvidia_modeset` / `nvidia_drm`），比 `refcnt` 更直观 |
| `srcversion` | 核对「内存里跑的 nvidia」是不是就是磁盘上那个 `.ko`（DKMS 重建过之后要靠它确认补丁还在不在） |

### 自动扫描失败时（用 `gate_addr`）

模块自己算不出 nvidia 文本段的精确起止（`__module_text_address` 没有 `EXPORT_SYMBOL`），
只能以 `nv_pci_probe` 为锚点、前后各扫一份 `coresize`。真没命中时：

```bash
sudo awk '$3=="nv_pci_probe"{print $1}' /proc/kallsyms      # 例 ffffffffc2008340
# 门（签名起点 lea） = 锚点 + 0x122346   来自上面的「静态事实」，换版本要重新算
sudo insmod build/p104_pcie_unlock.ko gate_addr=$((0xffffffffc2008340 + 0x122346))
```

注意：`/proc/kallsyms` 给的是**符号真实起点**，而模块自己取锚点时用的是 kprobe 的地址，
会比它大 4（内核把断点挪到 `endbr64` 之后）。这两套数字别混用。

模块会先核对 `gate_addr` 处的 32 字节签名，**对不上就拒绝加载**，不会乱挂。

---

## 为什么不提供自动加载

基本路径确实跑通过一次（见「实测记录」），但 **COMING 路径（先 insmod 本模块、后加载 nvidia）、
长跑、pinned 带宽都还没测**。开机就把一个还没测全的 kprobe 挂进驱动的热路径、
并且允许它写链路控制寄存器 —— 不是现在该有的状态。

跑通上面第 3 步、`cnt_blocked` 与 `LnkSTA` 都对上了，再自己决定要不要常驻
（例如 systemd `insmod` 单元）。本工程故意不放这个单元。

`rmmod p104_pcie_unlock` 之后驱动恢复原样（它自己会继续按白名单降 Gen1），
模块内部不留任何状态：hook 全撤、workqueue 取消、BAR 映射释放。

---

## 与上游那条改字节路线的关系

| | 上游 `drivers/580.178.04/` | 本工程 |
|---|---|---|
| 让驱动不再降级 | 改 `nvidia.ko` 2 字节（DKMS 重建/驱动升级就**静默失效**） | kprobe 拦运行时决策（不碰文件） |
| 推送 + 守卫 | `gen2kr.ko` | 同一个 `p104_pcie_unlock.ko` 里带（同一套寄存器时序） |
| 生效时机 | 必须重载驱动（`unbind`/`bind`） | `insmod` 就生效，不 unbind |
| 对内核的要求 | 几乎没有 | `KALLSYMS_ALL`、lockdown 关闭等硬前提 |
| 验证状态 | ✅ 上游数据：353 轮零降级 | ✅ 本机首次实测：挂点命中、`LNKSTA 1041→1042`；⬜ pinned 带宽、长跑待补 |

**两条只选一条。** 如果磁盘上的 `nvidia.ko` 已经被 2 字节补丁打过，
`p104_pcie_unlock` 扫描时会认出「已打补丁的形态」，打印一句说明然后**只推送不挂 hook**（不会重复拦）。

反过来也成立：本工程不写磁盘，上游 `drivers/580.178.04/` 那套 check 脚本看到的仍是「未打补丁」。

---

## 安全纪律（动手前必读）

- **本工程绝不自动 `unbind`/`bind`**。任何情况下要 unbind 必须先 `fuser -v /dev/nvidia*`
  确认没有进程在用 GPU —— 上游记录的那次卡死就是这一步没做，最后整机重启。
- `insmod` 本身不 unbind，但 `push_at_load=1` 会写 `0x8C040.SPEED` 并触发 LTSSM 重训：
  **GPU 正被占用时重训同样有风险**（`allow_busy_retrain` 控制这件事）。
  所以先 `fuser -v /dev/nvidia*`。
- 改 BAR0 的链路控制寄存器必须走内核路径（模块内部就是这么做的）。
  用户态 `mmap` 写 BAR0 在链路状态动态时 **2/2 必挂**。
- 出现「LNKSTA=2 但带宽还是 0.78」的半锁死状态：不要反复重训，按工程的纪律等下次 probe
  或重启（上游 README 里那节「状态锁死：只能重启」写的是同一个结论：
  <https://github.com/WJNKAC/nvidia-p104-unlock-gen2-for-linux>）。

### 占用时的重训（`allow_busy_retrain`）

上面那条实测记录就是在 GPU 被浏览器占用的情况下跑的：`allow_busy_retrain=1` 让模块照样做了
一次 SPEED 写入 + 一次完整重训，结果是好的（`LNKSTA` 到 1042，占用它的进程没有报错）。
**但这是运气好，不是安全保证**：重训那几百毫秒里链路会 renegotiate，
正在跑 CUDA 的进程可能踩到短暂不可用甚至 Xid。想稳妥：

```bash
# GPU 被占用时只想让它「拦住降级」，不想此刻重训：
sudo insmod build/p104_pcie_unlock.ko allow_busy_retrain=0        # 只按回 SPEED，不做重训
# 或者干脆先关掉用卡的东西再 insmod（fuser -v /dev/nvidia* 应该没有输出）
sudo rmmod p104_pcie_unlock
```

`allow_busy_retrain=0` 时守卫的实际行为（代码里的顺序是：先按回 SPEED，再过三重闸门）：
拦截照做，守卫照样把 `0x8C040.SPEED` 按回 1（`cnt_speed_backs` 会涨），但**不写** `0x8872C=6`、
也不动根端口的 Retrain 位。于是已经停在 Gen1 的链路会一直停在 Gen1，
直到出现一次自然的训练机会（重载 nvidia、卡被拆下重绑、或重启）。
`cnt_speed_backs` 一直涨而 `cnt_retrains` 不动，就是「声明了 5GT/s 但没人去训练」的信号。

---

## ⬜ 还没验证的东西（别当结论用）

**已经验过一次的**（见「实测记录」）：签名定位、挂在 `cmp` 上跳 return、驱动不再自己降速、
一次完整重训把 `LNKSTA` 从 1041 推到 1042。这些都在这台 580.119.02 + 6.18.48 的机器上看见过。

**还没验的**：

1. **pinned 带宽**：`LNKSTA=2` 之后的 `bwtest2 512 15` 数字还没记进来 —— 这才是最终判据。
2. **长跑**：拦了几十万次之后会不会在别的驱动路径上引出副作用，没有数据。
   拦掉 `mode==1` 之后驱动会不会在别处再写一次 SPEED —— 那次 `cnt_speed_backs=0`，样本太小。
3. `gate_mode=2`（把 `mode` 改成 2 让驱动自己走 Gen2 分支）：驱动自己的 Gen2 能力位
   （`obj[0x954]`）在这块卡上是 0 还是 1 **不知道**；最坏情况是它自己 bail，等于没做。
   **默认别用。**
4. **COMING 路径**（先 insmod 本模块、再加载 nvidia，靠模块通知器在 probe 之前挂好 hook）：
   一次都没试过，它走的是另一条代码分支。
5. 多卡、`target_bdf`、`gate_mode=0`（只守卫不拦）、`guard_rounds` 非 0 这些组合还没实测。
6. **别的驱动版本**：签名在 580.178.04 里同样唯一命中（见「跨版本适用性」），但 `p104_pcie_unlock.ko`
   没在那儿跑过，更没在 570/550/535/470 上跑过 —— 那些分支连签名在不在都还没查。
7. **别的内核版本**：只在本机 6.18.48 加载运行过。6.18.38 编过（同一份源码），
   6.4~6.17 只是从内核头文件推出「应当能编」，**没有真编过、更没真跑过**。

---

## 内核特有的坑

`kernel/6.18.48/README.md` 记的是这一版内核独有的事：
未导出的 kallsyms helper（`__module_text_address` / `find_kallsyms_symbol_value` 会让
`modpost` 报 `undefined`）、COMING 阶段只能自己走 `mod->kallsyms`、
`pre_handler` 返回值只在 int3 路径有效（所以门必须挂在函数中间而不是入口）。

换内核时：新建 `kernel/<新版本>/`，把 `p104_pcie_unlock.c` 与 `Makefile` 拷进去，
按那份文档核对前提，再 `bash build.sh`。

---

## 相关项目（不属于本工程）

P1XX 还有一个**独立**问题：帧率卡 ~40fps、功耗上不去
（驱动每批次写 `method 0x3998 = 0xF0(240)`，约 218µs 空转）。本工程不处理它。

- clear-delay 项目（用户态）：<https://github.com/WJNKAC/nvidia-p106-clear-delay>
- 上游分析（内核白名单思路）：<https://github.com/dartraiden/NVIDIA-patcher/issues/3>
- 上游的 `drivers/580.178.04/00-whitelist.sh` 能从源头解决（打了之后延迟命令根本不生成），
  但**那个补丁的偏移只在 580.178.04 上核过**，不要套到 580.119.02 上。

驱动原理与另一条路线的完整数据：上游仓库
<https://github.com/WJNKAC/nvidia-p104-unlock-gen2-for-linux>（`README.md` 与 `docs/`，
含「原理-驱动为什么降Gen1」「寄存器参考」「安全纪律」）。本工程只带这条路线需要的那部分。

---

## 许可证

GPL-2.0-only（见 `LICENSE`），每个源文件头上都有对应的 SPDX 行
（`GPL-2.0-only`；内核 `.c` 原来是 `GPL-2.0`，这里改成不含歧义的写法）。

选 GPL 不是风格问题，是**编译层面被强制的**：本模块引用的内核符号里有一批是
`EXPORT_SYMBOL_GPL`，`MODULE_LICENSE` 写成非 GPL 时 `modpost` 直接报错、连 `.ko` 都出不来
（本机 6.18.48 实测，把 `MODULE_LICENSE` 临时改成 `Dual MIT` 之后）：

```
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol 'register_kprobe'
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol 'register_kretprobe'
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol 'unregister_kprobe'
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol 'unregister_kretprobe'
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol 'cancel_work_sync'
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol 'copy_from_kernel_nofault'
ERROR: modpost: GPL-incompatible module p104_pcie_unlock.ko uses GPL-only symbol '__rcu_read_lock'
…
```

顺带对齐一件事：上游仓库里没有 LICENSE 文件（GitHub 上默认＝保留所有权利），
但模块自己写着 `MODULE_LICENSE("GPL")` —— 这两处本来就矛盾，这里统一成 GPL-2.0-only。

两点要说清楚，我不给法律意见：

- `tools/bwtest2.c`、`tools/minictx.c` 要链接**专有**的 `libcuda`。「GPL 代码 + 专有运行时」
  这种组合在分发时是有争议的（自己在本机编译自用无碍）。如果要正式分发这两个探针，
  建议把它们单独标成 `GPL-2.0-only OR MIT` —— 我没这么做，因为它们现在只是本机自测用的脚手架。
- 本模块不含、不链接、也不修改任何 NVIDIA 代码：它只在**运行时**读 `nvidia.ko` 的 `.text`
  找那道门。**这算不算 NVIDIA 专有代码的衍生作品，我没有答案。**
  上游仓库那句提醒在这里同样适用：这不是 NVIDIA 官方支持的做法，可能违反其许可条款 ——
  风险自负（技术侧的风险见「安全纪律」）。
