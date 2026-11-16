# kernel / 6.18.48 —— `p104_pcie_unlock.ko`（一个 ko 干完两件事）

`p104_pcie_unlock.c` = **拦下驱动那次「降回 Gen1」的调用** + **推送与守卫**。
上游 `drivers/580.178.04/` 那套里的「改 `nvidia.ko` 2 字节 + `gen2kr.ko`」两件事，在这里由一个模块顶掉。

```
内核     6.18.48-amd64-desktop-rolling   （Deepin 23，PREEMPT=y）
编译器   gcc 12.3.0（内核也是 gcc 12.3.0 构建的；make 那句 "compiler differs" 是发行版小版本差异，可忽略）
驱动     nvidia-current 580.119.02
GPU      P104-100 (10de:1b87)
状态     ✅ 编译通过（无警告）；✅ 已加载实测过一次（挂点命中 + LNKSTA 1041→1042）
         ⬜ pinned 带宽、长跑、COMING 路径 还没测
```

门在哪、签名是什么、参数含义、参数表、完整实测记录 —— 都在工程根的 `../../README.md`。
本文件只讲**这一版内核**特有的事。下面所有命令都在**工程根 `p104_pcie_unlock/`** 里跑。

---

## 这一版内核必须满足的条件（缺一条就挂不上 hook）

本机 `/proc/config.gz` 实测：

| 配置 | 本机值 | 为什么必须 |
|---|---|---|
| `CONFIG_KPROBES` | y | 没开就没有 kprobe |
| `CONFIG_KALLSYMS` | y | 同上 |
| **`CONFIG_KALLSYMS_ALL`** | **y** | ★ 最关键。kprobe 挂点前内核会跑 `can_probe()`，它用 `kallsyms_lookup_size_offset()` 找到**所在符号的起点**，从函数头逐条解码指令才能确认「这里正好是一条指令的边界」。门所在的 `_nv017089rm` 与锚点 `nv_pci_probe` **都是模块内部符号**；`KALLSYMS_ALL` 不开就不在模块 kallsyms 里 → `register_kprobe` 直接 `-EILSEQ` |
| `CONFIG_KPROBES_ON_FTRACE` | y | 只影响 `nv_pci_probe` 那条 kretprobe（函数入口，走 ftrace，开销小）。门在函数**中间**（+27），不是 ftrace 点位 → 走 int3，`pre_handler` 的返回值语义才有效 |
| `CONFIG_STRICT_MODULE_RWX` | 隐含 y | 不影响：kprobes 自己用 `text_poke` 处理只读代码页 |
| `CONFIG_MODULE_SIG_FORCE` | 未开 | 开了的话自编译的 `.ko` 无法加载（本机 `MODULE_SIG=y` 但非强制） |
| lockdown | `[none]` | `integrity` / `confidentiality` 会掐掉 kprobe 与 `/dev/mem` 那条路 |

`insmod` 之前先确认：

```bash
zcat /proc/config.gz | grep -E '^CONFIG_KPROBES=|^CONFIG_KALLSYMS_ALL=|^CONFIG_KPROBES_ON_FTRACE='
cat /sys/kernel/security/lockdown        # 应该是 [none]
```

> 内核 6.18 的 `enum module_state` 只有 `LIVE / COMING / GOING / UNFORMED`，
> **没有** `GOING_FREE`。所以撤 hook 只能挂在 `GOING` 上（文本还在，够用）。

---

## 6.18 上几个非显而易见的坑（代码里已按这些事实写）

1. **`__module_text_address()` 和 `find_kallsyms_symbol_value()` 没有 `EXPORT_SYMBOL`。**
   编译能过，`modpost` 直接报 `undefined`（本目录试过，报的就是这两条）。后果：
   - **拿不到 nvidia 文本段的精确起止** → 只能以 `nv_pci_probe` 为锚点，
     前后各扫一份 `/sys/module/nvidia/coresize`（`scan_back_mb` / `scan_fwd_mb` 可覆盖）；
     扫描用 `copy_from_kernel_nofault`，扫到不相干的页只是跳过并计数（`cnt_scan_faults`）。
   - **COMING 阶段查 `nv_pci_probe` 的地址只能自己走 `mod->kallsyms`**
     （`rcu_dereference()` + `core_kallsyms` 兜底，外面套 `#ifdef CONFIG_KALLSYMS`）。

2. **`pre_handler` 返回非 0 的含义**在 `arch/x86/kernel/kprobes/core.c:kprobe_int3_handler()` 里写得很明确：

   ```c
   if (!p->pre_handler || !p->pre_handler(p, regs))
           setup_singlestep(p, regs, kcb, 0);
   else
           reset_current_kprobe();   /* 不单步：直接用 handler 改好的 regs 继续 */
   ```

   `gate_mode=1` 就是靠这条把 `regs->ip` 改成函数自己的 return 点。
   ★ 只有 **int3 路径**有效；ftrace 路径（函数入口挂点）会**忽略返回值**。
   这就是为什么门必须挂在 `cmp`（函数中间）而不是函数入口。

3. **kprobe 断点不能落在 `endbr64` 上。** 挂在 `nv_pci_probe` 入口的那条 kretprobe，
   内核把断点放到了 `endbr64` 之后：`dmesg` 打出来的锚点是 `0xffffffffc2008344`，
   而符号真正的入口是 `0xffffffffc2008340`（`.text+0x8340`），差 4 字节 = `endbr64` 的长度。
   扫描窗口因此从 `+4` 处起算，但窗口足够宽，不影响命中。
   **别拿这个地址去算 `gate_addr`**：`gate_addr` 要的是签名起点 `lea`，
   应该用 `符号起点 + 0x122346`。

4. 内核 6.18 的 `struct kretprobe` 字段是 **`maxactive`**（不是某些老资料里的 `maxaddr`）；
   `struct resource` 也只有 `start`/`end`，没有 `len` —— 取长度要 `end - start + 1`。

5. **`mod->mem[MOD_TEXT]` 只存在于 6.4 及以后**（查过 6.1 / 6.4 两套 `include/linux/module.h`：
   6.1 用的是 `core_layout`，6.4 才有 `struct module_memory` + `MOD_TEXT`）。
   COMING 路径靠它拿文本段的精确起止，所以：
   - **本目录这份源码对应 6.4+ 内核**（`kernel/<版本>` 这个分层就是这个意思）；
   - 想在 5.18 ~ 6.3 上编：把 `mod->mem[MOD_TEXT].base/.size` 换成 `mod->core_layout.base` /
     `core_layout.text_size`（这条改法本工程没写过、没测过）；
   - 5.15 及更早还得再加一刀：`copy_from_kernel_nofault` 那时叫 `probe_kernel_read`。
   其余用到的接口（`kallsyms_symbol_value`、`mod_kallsyms`、`core_kallsyms`、
   `register_module_notifier`、`enum module_state` 的四个状态、`maxactive`）
   在 6.1 / 6.4 / 6.12 / 6.17 的头文件里逐字相同，不用动。

---

## 本机跑出来的运行时数字（2026-11-11，这套内核 + 580.119.02）

```
nvidia 文本基址        0xffffffffc2000000        （由 res_lea − 0x12a686 反推）
签名起点 lea           0xffffffffc212a686        = 基址 + .text+0x12a686   ✅ 与静态一致
kprobe 挂的 cmp        0xffffffffc212a6a1        = lea + 27
跳去的 return          0xffffffffc212a9e8        = cmp + 0x347
锚点（kretprobe）      0xffffffffc2008344        比符号入口大 4（见上面第 3 条）
扫描                   128 MB，约 0.15 s，cnt_scan_faults=323
LNKSTA                 1041（Gen1）→ 1042（Gen2），第 8 次轮询、insmod 后约 0.4 s
cnt_calls / cnt_blocked                          两者同步增长（每次 mode==1 都被拦下）
cnt_pushes / cnt_retrains / cnt_speed_backs      1 / 1 / 0
```

> `gate_mode=1` 的跳转与「2 字节补丁让 mode==1 直接 bail」在效果上等价的这件事，
> 现在有实测支撑了（拦下后驱动返回 0、链路不再掉回 Gen1）；
> 但**这只验证了 mode==1 这一条路径**，别的调用场景没有覆盖。

### 顺带修掉的一个 bug（记录，避免再踩）

`verify_hit()` 里找 `endbr64` 的搜索窗口写反了：注释说找 `lea-12 .. lea-4`，
代码却搜了 `lea-16 .. lea-8`（`head[16-d-4]` 应为 `head[16-d]`），
于是每次真命中都会误报「前 4..12 字节里没有 endbr64」。已修正，重编后这条警不再出现。

---

## 文件

| 文件 | 说明 |
|---|---|
| `p104_pcie_unlock.c` | 定位（签名扫描）+ 拦截（改 `ip`）+ 推送 + 守卫，全在一个文件 |
| `Makefile` | `obj-m := p104_pcie_unlock.o`，`KDIR` 用 `$(uname -r)` 自动取 |

没有 `p104_pcie_unlock.service`：**故意不提供自动加载**。真机只跑通过一次，
开机就挂进内核去改链路寄存器不是现在该有的状态。要常驻，先自己把上面那串验证跑完。

---

## 编译

```bash
# ★ 不要用 sudo：root 编出来的产物普通用户改不动（NFS root_squash 下更糟）
cd p104_pcie_unlock                 # 工程根
bash build.sh             # 自动挑 kernel/6.18.48，产物收进 build/

# 等价做法（在当前内核目录里直接编）：
make -C kernel/6.18.48            # 产物 kernel/6.18.48/p104_pcie_unlock.ko
make -C kernel/6.18.48 clean
```

本工程的入口就是上面这两条。上游仓库里那个 `bin/build.sh` 属于另一条路线（它只找
`drivers/<驱动>/kernel/<内核>/`），产物是 `gen2kr.ko` —— **两个模块不要同时挂**。

## 加载与验证顺序（照这个顺序做，别跳步）

```bash
fuser -v /dev/nvidia*          # 有输出 → 先决定要不要继续（见仓库根 docs/安全纪律.md）
sudo insmod build/p104_pcie_unlock.ko
sudo dmesg | tail -40          # 找：命中 .text+0x12a686 / 以 nv_pci_probe 为锚点 / hook 已挂
cat /sys/module/p104_pcie_unlock/srcversion; modinfo -F srcversion build/p104_pcie_unlock.ko   # 两个必须一样

sudo bash tools/check.sh       # 只读自检：内核前提、LnkSta、计数器、运行时挂点是否对上
./build/minictx                # 造一次 CUDA 上下文 → cnt_calls 必须 +1
cat /sys/module/p104_pcie_unlock/parameters/cnt_calls
cat /sys/module/p104_pcie_unlock/parameters/cnt_blocked   # ★ 拦截是否真的发生
./build/bwtest2 512 15 | grep pinned            # Gen2 应 ~1.56 / 1.71 GB/s（还没测过一次）

sudo rmmod p104_pcie_unlock
```

`/sys/module/p104_pcie_unlock/` 与 `/sys/module/nvidia/` 里各文件是什么意思、
哪些能运行时改（`0644`）哪些只能在 insmod 时给（`0444`） —— 见 `../../README.md`
的「`/sys/module/p104_pcie_unlock/` 这个目录」。

`cnt_calls` 涨、`cnt_blocked` 一直是 0 ⇒ 门没拦住（挂点错了或者驱动根本没走到）；
两个都是 0 ⇒ 驱动没调用那条路径（或 hook 没挂上，看 `dmesg`）。

**判据只有 `LNKSTA[3:0]`。** `nvidia-smi` 的 PCIe 字段是驱动缓存出来的，不可信。

---

## 未验证清单（别当结论用）

1. **pinned 带宽**：`LNKSTA` 确实到了 1042，但 `bwtest2 512 15` 的 pinned 数字还没测过一次。
   「链路是 Gen2」和「拿得到 Gen2 的带宽」不是一回事（RM 内部数据面可能仍按 Gen1）。
2. **长跑**：拦了几十万次 mode==1 之后有没有别的副作用，不知道。
   拦掉 `mode==1` 之后驱动会不会在别的路径上再写一次 SPEED —— 那次 `cnt_speed_backs=0`，样本太小。
3. `gate_mode=2`（把 `mode` 1 改成 2 让驱动自己走 Gen2 分支）：驱动自己的 Gen2 能力位
   （`obj[0x954]`）在这块卡上是 0 还是 1 **不知道**；最坏情况是它自己 bail，等于没做。
   **默认别用。**
4. **COMING 路径**（先 insmod 本模块、再加载 nvidia，靠模块通知器在 probe 之前挂好 hook）：
   一次都没试过。
5. GPU 被占用时推送/重训：本机那次就是在占用状态下做的（`allow_busy_retrain=1`），
   结果没事，但**一次成功不等于安全** —— 重训那几百毫秒里链路会 renegotiate。
