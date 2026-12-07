[← 返回总目录](../../CONTENTS.md) · **Part I: Welcome** · [下一章：A Map of the Territory →](./02-a-map-of-the-territory.md)

---

# 第 1 章　Introduction（引言：屠龙之术）

> *“Fairy tales are more than true: not because they tell us that dragons exist, but because they tell us that dragons can be beaten.”*  
> *“童话之所以比现实更真实，不是因为它告诉我们恶龙存在，而是因为它告诉我们恶龙可以被击败。”*  
> — G. K. Chesterton

　　在计算机科学里，有两个领域向来被笼罩在神秘的迷雾中：一个是**编译器**（教科书封面上干脆画着一条喷火的恶龙），另一个则是**操作系统内核**。

　　而 **Linux eBPF**，偏偏站在了这两头巨龙交汇的峡谷正中央。

　　如果你曾经怀着好奇心点开过 Linux 内核源码树里的 `kernel/bpf/` 目录，你大概率经历过那种扑面而来的窒息感：单单一个 `verifier.c` 就有两万五千多行高密度的内核 C 代码，里面交织着抽象解释（Abstract Interpretation）、三态数（Tristate Numbers）、控制流图遍历、指针血统追踪、RCU 并发宽限期，以及针对 CPU 乱序投机执行（Spectre）的指针掩码改写；旁边还躺着各架构手写机器码字节的 JIT 编译器 `bpf_jit_comp.c` 和自描述类型系统 `btf.c`。

　　绝大多数入门教程会温柔地拍拍你的肩膀说：*“别往幕布后面看！装好 `libbpf-bootstrap` 或 `bpftrace`，包含一个魔法头文件 `vmlinux.h`，写上 `SEC("kprobe/do_sys_openat2")`，剩下的交给框架就好。”*

　　直到某一天，你稍微改动了一行循环或指针偏移，内核验证器（Verifier）突然劈头盖脸吐出一百行天书般的寄存器状态转储：

```text
math between pkt pointer and register with unbounded min value is not allowed
R1_w=pkt(id=0,off=0,r=14) R2_w=scalar(smin=-9223372036854775808,smax=9223372036854775807)
```

　　那一刻，那层原本为了保护你而存在的“高级封装”，瞬间变成了一堵不透明的高墙。对于只想写个监控脚本的使用者，把报错贴进搜索引擎碰碰运气或许够用；但如果你真正想做的是**像读小说一样读懂 `kernel/bpf/` 的源代码**，甚至想**发现现有机制的缺陷、在 OSDI / SOSP / SIGCOMM / PLDI / CAV 上发表属于自己的研究工作**，把内核当成不可知的神谕（Oracle）就是一条死胡同。

　　我写这本教程的目标只有一个：**带你走到神坛后面，亲手把这台内核虚拟机的每一颗齿轮拆下来、造一遍，再放回真实的 Linux 内核源码里一一印证。** 当我们走完全程时，那两万五千行的 `verifier.c` 在你眼里将不再是喷火的恶龙，而是一群你叫得出名字、摸得透脾气的老朋友。

---

## 1.1 为什么要深入到这个地步？（Why Learn This Stuff?）

　　市面上教你怎么“使用” eBPF 写网络过滤或性能追踪的资料已经汗牛充栋。为什么我们要大费周章，从手搓原始 64 位字节码一路写到自己的验证器与 x86-64 JIT 编译器？我有三个理由。

### 1.1.1 内核里到处都长出了小沙盒（In-kernel sandboxes are reshaping OSes）

　　过去四十年里，操作系统教科书一直在讲述宏内核（Monolithic Kernel）与微内核（Microkernel）的宿命对决：宏内核快，但僵化且一处崩溃全盘皆输（任何内核模块 `.ko` 的空指针解引用都会直接引发 Kernel Panic）；微内核安全模块化，但跨地址空间 IPC 的上下文切换代价高昂。

　　eBPF 悄无声息地开辟了**第三条道路**：不切换地址空间、不放弃宏内核的极致性能，而是在内核态内部嵌入一台**经过静态安全证明的沙盒虚拟机**，允许用户态按需向内核热注入自定义逻辑。

　　今天，这台最初只用来过滤网络报文的小机器，已经演变成了 Linux 内核的“可编程神经系统”：

* **网络数据面（XDP & TC）**：在网卡驱动刚收到 DMA 数据帧、连内核 `sk_buff` 结构体都还没分配的瞬间，直接以每秒数千万包的速度完成负载均衡、DDoS 清洗或云原生容器路由（如 Cilium）。
* **零侵入可观测性（Tracing）**：在无需重启服务、无需修改一行应用或内核源码的前提下，以纳秒级开销在任意内核函数入口（`fentry`）、系统调用或用户态探针（`uprobe`）提取遥测流。
* **细粒度安全（BPF LSM）**：在内核安全钩子上动态执行可编程审计与访问控制策略。
* **可编程内核子系统（`sched_ext` & 存储旁路）**：从 Linux 6.12 开始，`sched_ext` 允许你用 eBPF 编写完整的 CPU 进程调度器并动态替换 CFS/EEVDF——哪怕调度逻辑写出了死循环倾向，内核看门狗也能一键安全回退而绝不死机；而在存储领域，像 *XRP*（OSDI '22）这样的研究工作直接在 NVMe 中断处理层用 eBPF 穿透 B+ 树索引，彻底绕过了厚重的内核文件系统栈。

　　读懂 eBPF 的内部实现，意味着你握住了现代操作系统架构演进最活跃的一条主脉搏。

### 1.1.2 编程语言与系统底层最华丽的交汇点（The ultimate PL × Systems workout）

　　计算机科学的课程体系常常把**编程语言理论（PL / 编译原理）**和**计算机系统（OS / 体系结构）**割裂成两个平行宇宙：学抽象解释和形式化方法的人很少操心 RCU 锁与网卡 DMA；写内核驱动的人也很少去推导格论（Lattice）上的不动点与关系抽象域。

　　但在 `kernel/bpf/` 里，这两个宇宙正面相撞了：

* 要看懂 `verifier.c` 如何证明指针绝不越界，你会亲手用上**抽象解释**、**约简乘积域（Reduced Product，`tnum` × 多位宽区间）**、**线性资源生命周期追踪**以及**反向活跃性分析（Backward Liveness）**；
* 要看懂为什么一段合法的 C 循环经过 Clang `-O2` 优化后突然被内核拒绝，你会直面**编译器优化与验证器可追踪性之间的深刻张力**；
* 要看懂字节码如何变成零开销的原生指令，你会深入 **x86-64 JIT 代码生成**、**多趟跳转偏移收敛**与**动态二进制蹦床（BPF Trampoline）**；
* 要看懂为什么静态证明绝对不会越界的分支仍然可能泄露内核机密，你会撞上现代微架构里的幽灵——**CPU 投机执行与 Spectre v1 侧信道防护**。

　　很难再找到第二个真实工业级系统，能把编译原理、程序分析、操作系统与计算机体系结构如此紧凑地浓缩在几万行代码里。它是锤炼底层内功的绝佳道场。

### 1.1.3 还有一个原因：它依然年轻，且遍地是裂缝（One more reason）

　　像 POSIX 进程模型或虚拟内存页表这样的经典内核子系统已经打磨了半个世纪，严丝合缝，初学者很难找到创新的切口。

　　但 eBPF 完全不同。它正处于剧烈的生长痛之中：每个 Linux 大版本，`kernel/bpf/` 都会涌入成千上万行新补丁（从有界循环、开源迭代器、`kfuncs`、`struct_ops`，到 4GB 共享稀疏地址空间 `bpf_arena` 与内核态异常机制 `bpf_throw`）。

　　更重要的是，**剧烈的演进必然伴随着裂缝**——而每一道裂缝，都是绝佳的研究课题：
* 内核验证器为了在毫秒内完成检查，采用了大量启发式的非关系抽象域与状态剪枝，这既导致了**误杀**（明明安全的程序被无情拒绝，催生了编译器-验证器协同设计与超优化研究），也屡屡导致**漏报**（抽象算子不健全引发内核本地提权 CVE，催生了用 SMT 形式化验证 Verifier 的研究）；
* 当 eBPF 的能力边界越来越接近图灵完备，社区与学术界也正在激烈辩论：我们究竟应该继续把内核里的字节码验证器堆到五万行，还是转向安全语言编译器（如基于安全 Rust 的内核扩展）或携带证明代码（Proof-Carrying Code）？

　　当你真正看懂了它的源码，你就不再只是论文的读者——你会开始在字里行间看到属于你自己的 paper idea。

---

## 1.2 本书是如何组织的？（How the Book Is Organized）

　　如果你读过 Robert Nystrom 的《Crafting Interpreters》，你会对本书的节奏感到无比亲切。全书分为三大部分、共 30 章（完整蓝图见 [`CONTENTS.md`](../../CONTENTS.md)），严格遵守以下几条契约。

### 1.2.1 代码不藏私，拒绝黑盒（The code）

　　在学习底层系统时，“一行宏帮你搞定一切”是理解力的毒药。本书所有的配套代码都存放在仓库的 [`code/`](../../code/) 目录下，全部采用**零外部黑盒框架依赖的标准 C 语言**编写——只需要你机器上现成的 `gcc`（第 10 章以后加上 `clang`）和 Linux 内核自带的 UAPI 头文件 `/usr/include/linux/bpf.h`，一秒钟即可编译运行。

　　我们每一章都会给出一份完整、可编译、可在你的终端里立刻跑出结果的程序。没有省略号遮掩的关键逻辑，没有“此处留给读者自行配置复杂的 CMake 依赖”。

### 1.2.2 渐进代码片段与「内核源码镜像」（Snippets & Kernel Mirrors）

　　在正文中，我们会像搭积木一样逐块展示并解释核心 C 代码。同时，因为我们的终极目标是**读懂真实 Linux 内核源码**，每当我们亲手实现或走通一个机制，正文里都会紧跟着一块专门的对照框：

> [!NOTE]
> **🔍 Kernel Mirror（Linux 内核源码镜像）**
>
> 　　在真实的 Linux 6.x 内核树中，对应逻辑位于 `kernel/bpf/xxx.c` 的 `some_function()`。这里会为你指明真实内核函数与我们精简代码之间的精确映射关系，并拆解内核为了处理多核并发、向后兼容或硬件侧信道而额外增加的工业级细节。

　　这样一来，当我们造完自己的轮子再推开 Linux 源码的大门时，你永远不会迷失在三千万行内核代码的森林里——你手里始终攥着一张精准到函数名的寻宝图。

### 1.2.3 旁白（Asides）

> [!TIP]
> **💡 像这样的提示框用于穿插历史八卦、ABI 冷知识与避坑指南。**
>
> 　　Linux 内核里充满了初看莫名其妙、背后却藏着精彩历史包袱的设计（比如为什么某个结构体字段名叫 `imm` 却塞进了一个文件描述符）。知道“为什么长这样”，比死记硬背字段名有用得多。

### 1.2.4 课后挑战（Challenges）

　　每一章正文结束后，我都会留下 2～3 道动手挑战题。它们有时是让你修改几行代码去触发一个微妙的内核边界行为，有时是引导你去翻阅某个特定内核函数的十行源码，有时则是一道没有标准答案的小型研究思考题。强烈建议你亲自动手试一试——手指敲过键盘留下的记忆，比眼睛扫过屏幕深刻十倍。

### 1.2.5 设计与研究笔记（Design & Research Notes）

　　在每一章的最末尾，我们会从“它怎么工作”退后一步，进入 **`Design & Research Note`**。在这里，我们会像系统架构师和顶会审稿人一样审视刚刚学到的设计：
* Linux 当年为什么要做这个工程妥协？
* 这个妥协付出了什么代价，又引爆过哪些著名的漏洞或性能瓶颈？
* 近年的 OSDI、SOSP、SIGCOMM、ASPLOS、PLDI、CAV 论文（如 *PREVAIL*、*Agni*、*K2*、*Merlin*、*Jitterbug*、*XRP*、*Rex*）是如何挑战、形式化或改进它的？还有哪些开放问题尚未解决？

---

## 1.3 第一段旅程：裸说 eBPF（Part II: Speaking Raw eBPF）

　　在《Crafting Interpreters》中，作者没有一上来就写极致复杂的字节码虚拟机，而是先用一门直观的实现带你把语言的每一个语义角落摸清。

　　在我们的 **第二部分（第 4～13 章）**，我们同样先走一趟**“去魔法化”的裸金属之旅**。在这一部分的前半程，我们干脆**禁用 Clang，也禁用 `libbpf`**：

1. 我们直接用 C 语言里的位域结构体 `struct bpf_insn`，像早期黑客拨动纸带开关一样，亲手拼出第一段 64 位 eBPF 字节码，并写一个自己的迷你反汇编器；
2. 我们不依赖任何第三方库，直接填好 `union bpf_attr`，通过 `syscall(__NR_bpf, BPF_PROG_LOAD, ...)` 赤手空拳叩开真实 Linux 内核的大门；
3. 我们主动编写各种“坏字节码”去挑衅内核验证器，学会逐字阅读验证器的寄存器抽象状态推理日志；
4. 我们亲手用裸系统调用创建 Map、操作无锁 Ring Buffer，最后在 **第 10～12 章** 用短短几百行 C **自己写出一个支持 ELF 解析、BTF 类型读取和 CO-RE 字段重定位的加载器**！

　　走完这一程，当你日后再看到 `libbpf` 或 Cilium 的用户态加载代码时，它们在你眼中将彻底变成透明玻璃。

### 立刻动手：第一次敲响 `sys_bpf()` 的大门

　　光说不练不是我们的风格。在进入下一章的全景地图之前，让我们今天就写下本书的第一段 C 程序，亲自去敲一敲你机器上正在运行的 Linux 内核的 `bpf()` 系统调用大门！

　　下面这段代码完整保存在 [`code/ch01/knock_bpf.c`](../../code/ch01/knock_bpf.c) 中。它没有引用任何第三方库，只用了内核暴露给用户态的标准头文件 `<linux/bpf.h>`。我们在内存里手工摆出**仅仅两条** eBPF 机器指令（共 16 个字节）：

1. 把整数 `42` 放进返回值寄存器 `R0`（`r0 = 42`）；
2. 退出程序（`exit`）。

　　然后我们直接向内核发起 `BPF_PROG_LOAD` 请求，如果加载成功，还顺手用 `BPF_PROG_TEST_RUN` 让内核在 Ring 0 里把这两条指令真正跑一遍，把返回值带回用户态！

```c
// code/ch01/knock_bpf.c
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* 直接封装裸系统调用：不依赖 libbpf，也不依赖 glibc 包装 */
static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

int main(void) {
    printf("=== Crafting eBPF Ch01: Knocking on sys_bpf() ===\n");
    printf("[1] ABI Sanity Check:\n");
    printf("    sizeof(struct bpf_insn) = %zu bytes (64-bit fixed slot)\n",
           sizeof(struct bpf_insn));
    printf("    sizeof(union bpf_attr)  = %zu bytes\n",
           sizeof(union bpf_attr));

    /*
     * 手工构造世界上最小的合法 eBPF 程序（2 条指令 = 16 字节）：
     *   insn[0]: r0 = 42   (BPF_ALU64 | BPF_MOV | BPF_K, dst=R0, imm=42)
     *   insn[1]: exit      (BPF_JMP   | BPF_EXIT)
     * 别担心这些位掩码——第 3、4 章我们会把它们的每一个比特拆开细看。
     */
    struct bpf_insn prog[] = {
        {
            .code = BPF_ALU64 | BPF_MOV | BPF_K, /* 0xb7 */
            .dst_reg = BPF_REG_0,
            .src_reg = 0,
            .off = 0,
            .imm = 42,
        },
        {
            .code = BPF_JMP | BPF_EXIT,          /* 0x95 */
            .dst_reg = 0,
            .src_reg = 0,
            .off = 0,
            .imm = 0,
        },
    };

    printf("\n[2] Raw Bytecode (%zu instructions, %zu bytes):\n",
           sizeof(prog) / sizeof(prog[0]), sizeof(prog));
    const uint8_t *bytes = (const uint8_t *)prog;
    for (size_t i = 0; i < sizeof(prog); i++) {
        if (i % 8 == 0) printf("    insn[%zu]: ", i / 8);
        printf("%02x ", bytes[i]);
        if (i % 8 == 7) printf("\n");
    }

    /* 准备验证器日志缓冲区，偷听内核验证器的内心独白 */
    char log_buf[4096];
    memset(log_buf, 0, sizeof(log_buf));

    union bpf_attr load_attr;
    memset(&load_attr, 0, sizeof(load_attr));
    load_attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    load_attr.insn_cnt  = (uint32_t)(sizeof(prog) / sizeof(prog[0]));
    load_attr.insns     = (uint64_t)(uintptr_t)prog;
    load_attr.license   = (uint64_t)(uintptr_t)"GPL";
    load_attr.log_level = 2;
    load_attr.log_size  = sizeof(log_buf);
    load_attr.log_buf   = (uint64_t)(uintptr_t)log_buf;

    printf("\n[3] Calling syscall(__NR_bpf, BPF_PROG_LOAD, ...)...\n");
    int prog_fd = sys_bpf(BPF_PROG_LOAD, &load_attr, sizeof(load_attr));
    if (prog_fd < 0) {
        int err = errno;
        printf("    Result: rejected with errno = %d (%s)\n", err, strerror(err));
        if (err == EPERM) {
            printf("    -> 门卫拦住了我们！当前内核禁用了非特权 eBPF (CAP_BPF/CAP_NET_ADMIN required)。\n");
            printf("    -> 提示：试着运行 `sudo ./knock_bpf`，看看大门打开后的世界！\n");
        }
        if (log_buf[0] != '\0') {
            printf("\n--- Verifier Log ---\n%s--------------------\n", log_buf);
        }
        return 0;
    }

    printf("    Success! Kernel verified our bytecode and returned prog_fd = %d\n", prog_fd);
    printf("\n--- Kernel Verifier Log (log_level=2) ---\n%s-----------------------------------------\n",
           log_buf);

    /* 用 BPF_PROG_TEST_RUN 在内核态真正执行这段程序！ */
    uint8_t dummy_pkt[14] = {0}; /* 最小以太网帧占位 */
    union bpf_attr run_attr;
    memset(&run_attr, 0, sizeof(run_attr));
    run_attr.test.prog_fd = (uint32_t)prog_fd;
    run_attr.test.data_in = (uint64_t)(uintptr_t)dummy_pkt;
    run_attr.test.data_size_in = sizeof(dummy_pkt);

    if (sys_bpf(BPF_PROG_TEST_RUN, &run_attr, sizeof(run_attr)) == 0) {
        printf("\n[4] Executed inside Linux Kernel! Return value (R0) = %u\n",
               run_attr.test.retval);
    } else {
        printf("\n[4] BPF_PROG_TEST_RUN failed: %s\n", strerror(errno));
    }

    close(prog_fd);
    return 0;
}
```

　　现在，只需在终端敲下 `make -C code/ch01 run`，你就能看到这 16 个字节躺在内存里的真实模样：

```text
    insn[0]: b7 00 00 00 2a 00 00 00 
    insn[1]: 95 00 00 00 00 00 00 00 
```

　　`0x2a` 就是十进制的 `42`！如果你以普通用户运行它，现代 Linux 内核（`kernel.unprivileged_bpf_disabled = 2`）会礼貌地返回 `EPERM (Operation not permitted)`——这恰恰把我们引向了内核 `kernel/bpf/syscall.c` 的第一道安检门；而如果你用 `sudo ./code/ch01/knock_bpf` 运行它，内核验证器就会打印出它对这两条指令的推理过程，并在内核态执行它，把 `R0 = 42` 稳稳地交还到你手上。

> [!NOTE]
> **🔍 Kernel Mirror（Linux 内核源码镜像）**
>
> 　　当 `knock_bpf.c` 执行 `syscall(__NR_bpf, ...)` 时，CPU 通过 `SYSCALL` 指令陷入内核态，直接降落在 `kernel/bpf/syscall.c` 中的 `SYSCALL_DEFINE3(bpf, int, cmd, union bpf_attr __user *, uattr, unsigned int, size)`。它会调用 `__sys_bpf()`：先通过 `capable(CAP_BPF)` 检查非特权开关 `sysctl_unprivileged_bpf_disabled`（这就是普通用户收到 `EPERM` 的确切代码行！），随后分发到 `bpf_prog_load()`，再把我们的 16 字节数组交给 `kernel/bpf/verifier.c` 里的总入口 `bpf_check()`。

　　你看，不需要三千行脚手架，短短几十行 C 代码，我们已经和内核的 eBPF 子系统握上手了。

---

## 1.4 第二段旅程：手搓 `minibpf` 与解剖 `kernel/bpf/`（Part III）

　　走完第二部分，你已经精通了从用户态向内核发送指令的全部技艺。但如果我们止步于此，内核边界另一侧的验证器与运行时对你而言依然只是“别人写好的黑盒”。

　　为什么直接硬啃 `kernel/bpf/verifier.c` 对绝大多数人来说如此痛苦？因为真实的生产级内核必须同时应付五件正交的大事，而且它们全被揉进了同一批几百行的大函数里：
1. 控制流图（CFG）合法性与子程序帧管理；
2. 标量抽象域运算（`tnum` 按位追踪与 64/32 位有符号/无符号四重区间同步）；
3. 指针血统、栈槽按字节溢出追踪与线性引用计数生命周期；
4. 路径爆炸剪枝（反向寄存器活跃性传播 + 精确度回溯 `mark_chain_precision`）；
5. CPU 投机执行安全改写与指令内联修补（Instruction Patching）。

　　如果你一上来就同时面对这五件事，大脑的调用栈瞬间就会溢出。

　　因此，在 **第三部分（第 14～30 章）**，我们将效仿《Crafting Interpreters》编写 `clox` 的做法，在用户态用干净、模块化、随时可以用 `gdb` 单步调试的标准 C 语言，从零打造一个属于我们自己的迷你 eBPF 内核子系统——**`minibpf`**：

* 我们先花两章写出 `minibpf` 的程序对象与**字节码解释器**（对照 `kernel/bpf/core.c`）；
* 再一层一层给它的**静态验证器**添砖加瓦：先写 CFG 检查，再写独立的 `tnum` 三态数模块（对照 `kernel/bpf/tnum.c`），再叠加区间域与交叉约简，接着实现分支条件精化、栈与指针安全、锁与引用泄漏检测，最后加上**基于活跃性的状态等价剪枝**与**验证后指令改写**（逐块击破 `kernel/bpf/verifier.c`）；
* 接着实现**内核 Map 存储引擎**与现代共享地址空间思想（对照 `hashtab.c`、`arena.c`）；
* 最过瘾的是，在第 26 章，我们会用大约 400 行 C 为 `minibpf` 亲手写一个真正的 **x86-64 JIT 编译器**，把验证通过的 eBPF 字节码直接翻译成原生 x86-64 机器码写进可执行内存页并全速运行（对照 `arch/x86/net/bpf_jit_comp.c`）！
* 最后四章（第 27～30 章），我们带着已经彻底打通的任督二脉回到真实 Linux 内核最前沿，解剖 **BPF Trampoline**、**`kfuncs`**、**`struct_ops`**、**`sched_ext`**，并系统梳理通往顶会论文的开放研究版图。

　　当你亲手写出过 150 行的 `mbpf_tnum_add()` 和 `mbpf_regsafe()` 之后，再打开 Linux 内核里的 `tnum.c` 和 `verifier.c`，你会有一种奇妙的错觉——**仿佛那段内核源码就是你上周二自己写的一样**。

---

## Challenges（课后挑战）

1. **跑通第一次敲门**：编译并运行 [`code/ch01/knock_bpf.c`](../../code/ch01/knock_bpf.c)（`make -C code/ch01 run`）。如果你拥有当前环境的 `sudo` 权限，再试一次 `sudo ./code/ch01/knock_bpf`，仔细观察内核验证器在 `log_level = 2` 下吐出的每一行日志：找一找日志里的 `R0_w=42` 是什么意思？（猜一猜那个 `_w` 后缀代表什么？）
2. **故意惹怒验证器**：在 `knock_bpf.c` 中，如果把第一条指令 `insn[0]` 删掉，只留下孤零零的一条 `BPF_JMP | BPF_EXIT` 指令（即还没给返回值寄存器 `R0` 赋任何值就直接退出），用 `sudo` 运行会发生什么？内核验证器给出的拒绝理由是什么？为什么内核绝不允许这种程序通过？
3. **内核考古热身**：打开你系统上的 `/usr/include/linux/bpf.h`，搜索 `enum bpf_cmd` 和 `enum bpf_prog_type`。数一数今天的 Linux 内核一共支持多少种 `bpf_cmd` 子命令和多少种 `bpf_prog_type` 程序类型？挑三个名字最让你意外的程序类型（比如和包过滤八竿子打不着的那些），猜猜它们是干什么用的。

---

## Design & Research Note: What’s in a Name?（名字里的历史与四十年博弈）

　　初学者接触 eBPF 时，几乎都会冒出同一个荒诞感十足的疑问：

> *一个能调度全系统 CPU 线程（`sched_ext`）、能拦截文件打开做安全审计（BPF LSM）、能在 NVMe 驱动中断里遍历 B+ 树（XRP）的通用内核虚拟机，凭什么叫 **Extended Berkeley Packet Filter（扩展伯克利报文过滤器）**？！*

　　这就好比你走进一家造洲际火箭的工厂，发现它的招牌居然叫“老张自行车修理铺（扩展版）”。但如果你顺着这个名字往回追查三十年，你会撞见操作系统研究史上最精彩的一场“特洛伊木马奇袭”。

### 1993：为了少拷贝几个字节而诞生的寄存器小机器

　　1992 年底（发表于 USENIX Winter 1993），劳伦斯伯克利国家实验室的 Steven McCanne 和 Van Jacobson 发表了经典论文 *《The BSD Packet Filter: A New Architecture for User-level Packet Capture》*。当时管理员想用 `tcpdump` 抓包，如果把网卡收到的每一个包都从内核态拷贝到用户态再判断“是不是我要的 TCP 80 端口”，99% 的内存带宽和切换开销都浪费在了无用报文上。

　　他们的解法非常优雅：让用户态上传一小段字节码到内核里，就地做布尔过滤。更妙的是，当时主流学术界做解释器都偏爱**栈式虚拟机**（Stack Machine，如早期的各种报文过滤器），McCanne 和 Jacobson 却敏锐地指出：在现代 RISC 流水线 CPU 上，栈式虚拟机频繁的内存 `push`/`pop` 是性能杀手，于是他们设计了一台只有两个寄存器（累加器 `A` 和索引寄存器 `X`）且**控制流图必须是无环有向图（DAG，只允许向前跳转）**的极简寄存器机——这就是 **cBPF（Classic BPF）**。因为只允许向前跳转，任何程序在有限步内必定停机，连停机问题都顺手消解了。

### 1995：学术界的“可扩展操作系统黄金时代”与它的沉寂

　　几乎在 cBPF 诞生的同一时期，操作系统顶会 SOSP 1995 迎来了历史上最璀璨的一次神仙打架——三篇奠基性论文在同一年试图回答同一个终极问题：**如何让应用程序安全、高效地定制操作系统内核？**

1. **SPIN**（Bershad et al., SOSP '95）：用类型安全的编程语言 **Modula-3** 编写内核扩展，依靠**受信编译器与语言级类型安全**保证扩展绝不破坏内核内存；
2. **Exokernel**（Engler et al., SOSP '95）：把内核抽空到只做硬件资源安全复用，把所有抽象下放到用户态库操作系统（LibOS）；
3. **VINO**（Seltzer et al., SOSP '96）：通过**软件故障隔离（Software Fault Isolation, SFI）**加内核事务回滚来兜住不受信任的 C++ 内核扩展。

　　在随后二十年的教科书叙事里，人们普遍认为这场运动“在商业上失败了”：Linux 和 Windows 这样的传统 C 语言宏内核统治了世界，没人愿意为了写个扩展去学 Modula-3，也没人愿意重写整个操作系统。

### 2014：特洛伊木马进城

　　时间快进到 2014 年（Linux 3.15 ~ 3.18）。Alexei Starovoitov 等内核开发者需要为软件定义网络和内核追踪提供更强大的可编程引擎。如果当时有人向 Linus Torvalds 提议：*“嘿，让我们按 SOSP '95 的路子，往 Linux 内核里塞一个全新的通用安全扩展运行时吧！”*——这提案十有八九会在邮件列表里被喷得体无完肤。

　　但作为“**对内核里已经稳定存在了二十年的 BPF 报文过滤器做一点内部架构升级**”（把 2 个 32 位寄存器扩充到 10+1 个与硬件寄存器一一对应的 64 位寄存器，加入通用键值存储 Map，以及一个在加载期做路径敏感抽象解释的 Verifier），补丁顺利合入了主线。

　　等所有人回过神来时，这匹名叫“升级版报文过滤器”的特洛伊木马，已经在宏内核 Linux 的心脏里重建了当年 SPIN 和 VINO 梦寐以求的**通用安全内核扩展架构**——甚至缩写 `eBPF` 如今都已经不再是缩写，而成了专有名词本身。

### 2025+ 的前沿研究之问：历史钟摆正在荡回 SPIN 吗？

　　站在今天的研究视角回望这段历史，最迷人的地方在于：**这场博弈远未结束，甚至正在进入第二回合。**

　　当年 eBPF 之所以能击败 SPIN 的路线，是因为 eBPF 选择在**字节码层（ISA Level）**做内核内验证（In-Kernel Verification），不绑定任何高级语言编译器——无论用户态用什么古怪版本的 Clang 编译，内核只信自己的 `verifier.c`。

　　但随着 `sched_ext`、`bpf_arena` 等现代场景把 eBPF 推向复杂的通用系统编程，高级语言的语义信息在编译成低级字节码时大量丢失，迫使内核的 `verifier.c` 不得不通过极其昂贵且脆弱的抽象解释去“逆向猜出”程序原本的安全不变式：
* 一方面，合法的程序经常因为编译器的一次寄存器重排而无法通过验证（催生了 *K2*、*Merlin* 等字节码重合成研究，以及编译器保留验证元数据的探索）；
* 另一方面，两万五千行手写 C 代码的 `verifier.c` 本身成了新的高危攻击面（催生了 *PREVAIL*、*Agni* 等验证器形式化工作）；
* 更激进的是，以 **Rex**（近年 ATC / OSDI 等社区热议的基于 Safe Rust 的内核扩展框架）为代表的新一代系统研究直接抛出了灵魂拷问：**既然 Linux 内核已经正式引入了 Rust 编译器基础设施，为什么还要在低级字节码里痛苦地重新发明借用检查器？像 1995 年的 SPIN 一样，直接用经过裁剪的安全 Rust 编译器 + 极简运行时检查来写内核扩展，会不会比 eBPF 更快、表达力更强、且不用维护两万五千行的 `verifier.c`？**

　　你看，仅仅从“为什么它叫 Packet Filter”这一个名字出发，我们就已经摸到了当今操作系统与编程语言交叉领域最滚烫的一条研究主线。

　　在下一章，我们将升到万米高空，为你绘制整座 eBPF 大陆与 Linux 内核源码树的**全景地形图**。

---

[← 返回总目录](../../CONTENTS.md) · **Part I: Welcome** · [下一章：A Map of the Territory →](./02-a-map-of-the-territory.md)
