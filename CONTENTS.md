# Table of Contents · Crafting eBPF

> 　　全书共分三大部分、30 章与 2 篇附录，致敬《Crafting Interpreters》的三幕式递进结构。  
> 　　每一章均包含：**逐行可运行 C 代码**、**Linux 6.x 内核源码镜像对照（Kernel Mirror）**、**课后挑战（Challenges）** 与 **设计与前沿研究笔记（Design & Research Note）**。

---

## ❧ Frontmatter（卷首）
- [README & 使用指南](./README.md)

---

## I. Welcome（导论：踏入内核沙盒）

1. **[Introduction（引言：屠龙之术）](./book/part1-welcome/01-introduction.md)**
   - 为什么操作系统内核里会长出一台虚拟机？本书的“双程造轮子 + 源码解剖”方法论。
   - *配套实验*：[`code/ch01/knock_bpf.c`](./code/ch01/knock_bpf.c) —— 零依赖敲响 `sys_bpf()` 的大门。
   - *Design & Research Note*: **What’s in a Name?**（从 1993 年报文过滤器到通用安全内核扩展：SPIN、Exokernel、eBPF 与语言级扩展 *Rex* 的四十年博弈）

2. **[A Map of the Territory（全景地形图：跨越系统调用深渊）](./book/part1-welcome/02-a-map-of-the-territory.md)**
   - 一段 eBPF 程序跨越用户态与内核态的八个生命阶段，以及每一站在 Linux 内核源码树中的精确坐标。
   - *配套实验*：[`code/ch02/peek_vmlinux_btf.c`](./code/ch02/peek_vmlinux_btf.c) —— 亲手解析 `0xeB9F` 魔数，在运行中的内核里检索 `bpf_prog` 与 `tnum`。
   - *Design & Research Note*: **Where Should Trust Live?**（信任基该放在哪里？Linux 路径枚举验证器 vs. *PREVAIL* 形式化抽象域 vs. *Agni* 验证器自验证 vs. 携带证明代码 PCC）

3. **The eBPF Architecture（eBPF 指令集与机器模型）** *(待写)*
   - 11 个 64 位寄存器（`R0`–`R10`）、512 字节定长栈、8 字节 `struct bpf_insn` 位域编码、16 字节宽指令 `LD_IMM64` 与调用约定。
   - *Kernel Mirror*: `include/uapi/linux/bpf.h`, `include/linux/filter.h`, `Documentation/bpf/standardization/instruction-set.rst`
   - *Design & Research Note*: **Register-Based vs. Stack-Based Bytecode**（为什么 JVM/Wasm 选择了栈式字节码，而 eBPF 把自己设计成了“披着字节码外衣的 x86-64/ARM64 交集”？）

---

## II. Speaking Raw eBPF（裸说 eBPF：从手搓字节码到现代加载全链路）

> 　　在这一部分，我们故意**不使用** `libbpf`、`bcc` 或 `bpftrace`。我们用最朴素的 C 语言手工构造指令字节、直接发起 `bpf()` 系统调用、亲手编写迷你重定位加载器——直到“现代 eBPF 工具链”在你眼中不再有任何魔法。

4. **Hand-Crafting Bytecode（手搓第一段字节码）**
   - 编写 C 指令构造宏（`BPF_MOV64_IMM`、`BPF_ALU64_REG`、`BPF_JMP_IMM`、`BPF_EXIT_INSN`），并手写一个 150 行的 eBPF 反汇编器来检验自己的字节码。
   - *Kernel Mirror*: `include/linux/filter.h`
   - *Design & Research Note*: **Fixed-Width vs. Variable-Length ISA Encoding**（定长编码如何简化验证器 CFG 重建与 JIT 跳转计算）

5. **Crossing the Syscall Border（跨越 `bpf()` 系统调用）**
   - 构造 `union bpf_attr`，直接调用 `syscall(__NR_bpf, BPF_PROG_LOAD, ...)` 将手搓字节码送入真实内核，并用 `BPF_PROG_TEST_RUN` 在内核态执行它。
   - *Kernel Mirror*: `kernel/bpf/syscall.c` (`__sys_bpf` → `bpf_prog_load`)
   - *Design & Research Note*: **Capabilities and the Unprivileged eBPF Tragedy**（为什么非特权 eBPF 曾被寄予厚望，最终却因 Spectre 侧信道退守 `CAP_BPF`？）

6. **Arguing with the Verifier（与验证器的第一次交锋）**
   - 开启 `log_level = 2` 捕获内核验证器的完整推理日志；故意构造未初始化读、除零、栈越界、无界循环，观察内核如何一步步推导并拒绝它们。
   - *Kernel Mirror*: `kernel/bpf/verifier.c` (`bpf_check`, `print_verifier_state`)
   - *Design & Research Note*: **Why Compilers Fight Verifiers**（当 LLVM 的合法等价变换破坏了 Verifier 的区间不变式：编译与验证协同设计的痛点）

7. **State Across Events: Maps（跨事件状态：手搓 Map 交互）**
   - 用 `BPF_MAP_CREATE` 创建 Array 与 Hash Map，揭秘 `BPF_PSEUDO_MAP_FD` 如何把用户态文件描述符偷渡成内核态 `struct bpf_map *` 指针。
   - *Kernel Mirror*: `kernel/bpf/syscall.c` (`map_create`), `kernel/bpf/verifier.c` (`resolve_pseudo_ldimm64`)
   - *Design & Research Note*: **Shared State Concurrency Without Locks**（Per-CPU Map、RCU 宽限期与内核无死锁保证）

8. **Pointers, Contexts, and Helpers（指针、上下文与辅助函数）**
   - `R1` 上下文指针的秘密、受限指针算术、`PTR_TO_MAP_VALUE_OR_NULL` 的判空类型精化（Null-Check Refinement）与辅助函数原型契约 `struct bpf_func_proto`。
   - *Kernel Mirror*: `kernel/bpf/helpers.c`, `net/core/filter.c`
   - *Design & Research Note*: **Pointer Provenance as a Type System**（字节码层面的指针血统追踪如何替代高级语言类型系统）

9. **Streaming Events: Ring Buffers（事件流：高性能环形缓冲区）**
   - 不用 `libbpf`，直接用 `mmap()` 映射 `BPF_MAP_TYPE_RINGBUF` 的消费者页与生产者页，手写内存屏障消费循环，实现零拷贝内核态遥测流。
   - *Kernel Mirror*: `kernel/bpf/ringbuf.c`
   - *Design & Research Note*: **Lock-Free Ring Buffer Ordering & Reservation Semantics**（`reserve`/`submit` 两阶段提交为何能击败 Perf Buffer？）

10. **From Clang to ELF（从受限 C 到手写 ELF 加载器）**
    - 告别纯手拼数组：用 `clang -target bpf` 编译受限 C，并用 300 行标准 C **自己动手写一个迷你 ELF 加载器**，完成节解析、Map 自动创建与指令重定位。
    - *Kernel Mirror*: 对标 `tools/lib/bpf/libbpf.c` 核心加载流水线
    - *Design & Research Note*: **Bytecode Superoptimization**（*K2* [SIGCOMM '21] 与 *Merlin* [ASPLOS '24]：在满足验证器约束的前提下用程序合成压缩字节码）

11. **BTF and Self-Describing Kernels（BTF 与自描述内核）**
    - 深入解析 `.BTF` 二进制格式与 `/sys/kernel/btf/vmlinux`，编写类型图遍历器，看 Linux 如何把数万个内核 C 结构体压缩进几兆字节。
    - *Kernel Mirror*: `include/uapi/linux/btf.h`, `kernel/bpf/btf.c`
    - *Design & Research Note*: **Type Metadata Beyond Debugging**（从臃肿的 DWARF 到参与内核运行时安全验证的一等公民 BTF）

12. **Compile Once – Run Everywhere（CO-RE 重定位揭秘）**
    - 亲手实现字段偏移量的 `.BTF.ext` 重定位算法：即使不同版本内核的 `struct task_struct` 布局千差万别，同一份字节码如何精准修正偏移。
    - *Kernel Mirror*: `tools/lib/bpf/relo_core.c`, `kernel/bpf/btf.c` (`bpf_core_apply`)
    - *Design & Research Note*: **Portable Kernel Extensions Without a Stable Internal ABI**（Linux 拒绝稳定内核内部 ABI 的哲学与 CO-RE 的破局）

13. **Hooking the Live Kernel（挂载真实内核：kprobe、Tracepoint 与 XDP）**
    - 打通最后一公里：将我们的手写加载器接入 `perf_event_open`、`bpf_link_create` 与网卡 XDP 钩子，测量不同挂载机制的真实纳秒级开销。
    - *Kernel Mirror*: `kernel/bpf/syscall.c` (`link_create`), `kernel/trace/bpf_trace.c`
    - *Design & Research Note*: **Dynamic Instrumentation Costs**（`int3` 陷阱、`ftrace` 动态打桩与 BPF Trampoline 的性能代差）

---

## III. Crafting `minibpf` & Dissecting `kernel/bpf/`（手搓 eBPF 引擎并解剖 Linux 内核源码）

> 　　现在我们跨过系统调用边界，进入内核的腹地。效仿《Crafting Interpreters》用 C 从零编写 `clox`，我们在用户态用干净、可单步调试的标准 C 从零实现一个完整的迷你 eBPF 子系统 **`minibpf`**，并在每一章将我们亲手写的几百行核心代码与真实 Linux 6.x 内核中上万行的工业级实现逐函数对照。

14. **Anatomy of `bpf_prog`（程序对象与指令块表示）**
    - 搭建 `minibpf` 工程骨架：定义 `mbpf_insn`、`mbpf_prog`、`mbpf_aux`，对照解剖 Linux 内核中 `struct bpf_prog` 的内存布局与生命周期管理。
    - *Kernel Mirror*: `include/linux/filter.h`, `kernel/bpf/core.c` (`bpf_prog_alloc`)
    - *Design & Research Note*: **Differential & Metamorphic Testing for eBPF Runtimes**（如何用模糊测试与差分测试猎杀内核 eBPF 漏洞）

15. **The Virtual Machine Interpreter（解释器引擎与分发循环）**
    - 实现 `minibpf` 的寄存器文件、512 字节栈、ALU64/ALU32 零扩展/符号扩展细节与 Computed-Goto 线程化分发循环。
    - *Kernel Mirror*: `kernel/bpf/core.c` (`___bpf_prog_run`)
    - *Design & Research Note*: **Indirect Branch Prediction & Retpoline Costs**（为什么现代发行版纷纷默认关闭内核解释器、强制开启 `CONFIG_BPF_JIT_ALWAYS_ON`？）

16. **Control Flow Graphs and Subprograms（控制流图、有界循环与子程序调用）**
    - 为 `minibpf` 构建基本块与 CFG 分析器，检查不可达指令、调用栈深度与 BPF-to-BPF 伪调用帧（Frame）。
    - *Kernel Mirror*: `kernel/bpf/verifier.c` (`check_cfg`, `check_subprogs`, `check_max_stack_depth`)
    - *Design & Research Note*: **From DAG-Only to Bounded Loops and Open-Coded Iterators**（从禁止一切后向边，到有界循环、回调函数与 `bpf_for` 迭代器的演进）

17. **Tristate Numbers: `tnum`（三态数抽象域：`tnum`）**
    - 从零实现内核最精妙的按位抽象域 `struct tnum { uint64_t value; uint64_t mask; }`：带进位不确定传播的加法、按位与/或/异或与移位。
    - *Kernel Mirror*: `include/linux/tnum.h`, `kernel/bpf/tnum.c`
    - *Design & Research Note*: **Formalizing `tnum` Soundness and Optimality**（*Vishwanathan et al.* [CAV '22/'23 *Agni*]：用 SMT 自动验证并改进内核 `tnum` 乘法/加法算子）

18. **Intervals and Register States（区间抽象域与寄存器状态机）**
    - 为 `minibpf` 构建 `mbpf_reg_state`：同时追踪 64 位与 32 位有符号/无符号四重区间边界（`smin`/`smax`/`umin`/`umax`），并实现 `tnum` 与区间域的交叉约简（Reduced Product）！
    - *Kernel Mirror*: `include/linux/bpf_verifier.h` (`struct bpf_reg_state`), `kernel/bpf/verifier.c` (`__reg_deduce_bounds`, `reg_bounds_sync`)
    - *Design & Research Note*: **Why 32-bit Subregister Bounds Caused So Many Kernel CVEs**（多抽象域乘积约简中的边界同步陷阱与提权漏洞剖析）

19. **Abstract Interpretation Walk（路径敏感抽象解释引擎）**
    - 实现验证器的核心工作栈 `mbpf_do_check()`：抽象执行 ALU 指令，并在条件跳转（`BPF_JGT`/`BPF_JSGE`/`BPF_JEQ`）处同时精化真假两条分支的寄存器边界与相等标量 ID（Scalar ID Propagation）。
    - *Kernel Mirror*: `kernel/bpf/verifier.c` (`do_check`, `check_alu_op`, `check_cond_jmp_op`, `find_equal_scalars`)
    - *Design & Research Note*: **Non-Relational vs. Relational Abstract Domains**（Linux 的路径枚举 + ID 传播 vs. *PREVAIL* [PLDI '19] 的 Zone 关系抽象域）

20. **Pointer Types, Stack Slots, and Memory Safety（指针类型系统、栈槽追踪与内存安全）**
    - 实现按字节粒度的 512 字节栈槽状态追踪（`STACK_SPILL` 寄存器溢出恢复、`STACK_MISC`、`STACK_ZERO`）、指针偏移边界校验与判空类型精化。
    - *Kernel Mirror*: `kernel/bpf/verifier.c` (`check_mem_access`, `check_stack_write_fixed_off`, `check_packet_access`)
    - *Design & Research Note*: **Verification Under Speculative Execution**（当静态安全的分支在 CPU 乱序预测下越界：Spectre v1 指针掩码 `sanitize_ptr_alu` 的原理与代价）

21. **Reference Lifetimes and Locks（引用生命周期与自旋锁验证）**
    - 在 `minibpf` 中加入线性资源追踪：追踪 `ref_obj_id` 的获取（Acquire）与释放（Release），以及自旋锁 / RCU 读锁持有状态，静态杜绝内核内存泄漏与死锁。
    - *Kernel Mirror*: `kernel/bpf/verifier.c` (`acquire_reference_state`, `release_reference`, `check_resource_leak`)
    - *Design & Research Note*: **Affine Ownership in Bytecode vs. Rust’s Borrow Checker**（*Rex* 等研究的核心追问：既然要在字节码里重新发明借用检查器，为什么不直接用安全 Rust 写内核扩展？）

22. **State Equivalence and Pruning（状态等价性与路径剪枝）**
    - 没有剪枝，一个 100 次条件分支的程序就有 $2^{100}$ 条路径！实现寄存器活跃性分析（Backward Liveness）与状态包涵判定 `regsafe()` / `states_equal()`，让验证复杂度从指数级坍缩到可接受范围。
    - *Kernel Mirror*: `kernel/bpf/verifier.c` (`is_state_visited`, `states_equal`, `regsafe`, `mark_reg_read`, `mark_chain_precision`)
    - *Design & Research Note*: **Precision Tracking (`precise`) and the Soundness–Scalability Razor’s Edge**（不活跃与非精确标量放宽如何引发最隐蔽的验证器健全性 Bug）

23. **Verifier Rewrites and Patching（验证器指令改写与内联优化）**
    - 验证器绝不只是“只读裁判”！在 `minibpf` 中实现验证后指令改写（Instruction Patching）：上下文访问展开、32 位零扩展插入、除零保护注入与 Map 查找内联。
    - *Kernel Mirror*: `kernel/bpf/verifier.c` (`convert_ctx_accesses`, `do_misc_fixups`, `bpf_patch_insn_data`)
    - *Design & Research Note*: **Who Verifies the Post-Verifier Rewrites?**（验证通过之后的字节码变形为何是形式化验证的盲区？）

24. **Hash Maps, Arrays, and Per-CPU Storage（内核态 Map 引擎实现）**
    - 为 `minibpf` 实现 Array Map 与分桶锁/无锁 Hash Map，并深入 `kernel/bpf/hashtab.c` 剖析预分配策略与 NMI 中断安全的内存分配器 `bpf_mem_alloc`。
    - *Kernel Mirror*: `kernel/bpf/arraymap.c`, `kernel/bpf/hashtab.c`, `kernel/bpf/memalloc.c`
    - *Design & Research Note*: **Memory Allocation Inside Any Context**（当你的代码可能在关中断、持自旋锁甚至 NMI 中运行时，动态内存分配如何生存？）

25. **Shared Address Spaces: `bpf_arena`（共享地址空间与自定义数据结构：`bpf_arena`）**
    - 突破固定 Map 的藩篱：剖析 Linux 6.9+ 引入的 `bpf_arena` 4GB 稀疏共享虚拟内存、缺页按需分配、`__arena` 地址空间指针转换，以及在 eBPF 中直接构建红黑树/跳表/链表。
    - *Kernel Mirror*: `kernel/bpf/arena.c`, `kernel/bpf/verifier.c` (`addr_space_cast`)
    - *Design & Research Note*: **Turing-Complete Kernel Extensions**（`bpf_arena` + `bpf_throw` 异常机制如何让 eBPF 逼近完整通用编程语言能力）

26. **A Just-in-Time Compiler for x86-64（手搓 x86-64 JIT 编译器）**
    - 最激动人心的时刻：用 400 行 C 为 `minibpf` 编写一个真正的 **x86-64 JIT 编译器**！将验证通过的字节码直接编码为原生 x86-64 机器码写入可执行内存页并作为 C 函数指针直接调用，同步对照内核 x86-64 JIT 源码。
    - *Kernel Mirror*: `arch/x86/net/bpf_jit_comp.c` (`do_jit`, `bpf_int_jit_compile`)
    - *Design & Research Note*: **Verified JIT Compilation & Spraying Defenses**（*Jitterbug* [OSDI '20]：用符号执行证明内核 JIT 逐位正确性，以及 `bpf_prog_pack` 大页共享防抖动设计）

27. **BPF Trampolines and Zero-Overhead Hooks（BPF 蹦床与零开销动态挂载）**
    - 为什么 `fentry`/`fexit` 比传统 `kprobe` 快一个数量级？剖析内核如何在运行时动态生成一段专属 x86-64 蹦床机器码，将内核函数的 C 参数直接桥接成 BPF `R1` 上下文数组。
    - *Kernel Mirror*: `kernel/bpf/trampoline.c`, `arch/x86/net/bpf_jit_comp.c` (`arch_prepare_bpf_trampoline`)
    - *Design & Research Note*: **Live Binary Patching in Concurrent Multi-Core Kernels**（在数百核同时执行目标函数时安全替换机器指令的艺术）

28. **kfuncs and `struct_ops`: Extending Kernel Subsystems（`kfuncs` 与 `struct_ops`：把内核接口变成插件槽）**
    - 为什么内核冻结了传统 `BPF_FUNC_*` 辅助函数，全面转向基于 BTF 的 `kfuncs`（`KF_ACQUIRE`/`KF_RELEASE`/`KF_TRUSTED_ARGS`）？以及 `struct_ops` 如何允许 eBPF 直接接管内核子系统的函数指针虚表（如自定义 TCP 拥塞控制）。
    - *Kernel Mirror*: `kernel/bpf/btf.c`, `kernel/bpf/bpf_struct_ops.c`, `net/ipv4/bpf_tcp_ca.c`
    - *Design & Research Note*: **API Stability vs. Evolution Velocity**（`kfuncs` 如何让内核开发者在不背负永久 UAPI 包袱的前提下大胆开放内核能力）

29. **Programmable Subsystems: `sched_ext`, XDP, and Storage（可编程内核子系统：`sched_ext`、XDP 与存储旁路）**
    - 三大改变现代系统格局的旗舰案例解剖：用 eBPF 接管全系统 CPU 调度的 `sched_ext`（Linux 6.12 主线合入）、网卡驱动层极速数据面 `XDP`，以及在 NVMe 中断层直穿 B+ 树旁路文件系统栈的 *XRP* [OSDI '22]。
    - *Kernel Mirror*: `kernel/sched/ext.c`, `net/core/dev.c`, `drivers/nvme/`
    - *Design & Research Note*: **Policy–Mechanism Separation Reimagined**（从 Hydra、Mach 微内核到 `sched_ext`：操作系统策略与机制分离梦想的当代回响）

30. **Research Frontiers & Open Problems（前沿研究全景与开放课题指南）**
    - 面向未来的研究选题地图：
      1. **验证器健全性、可扩展性与自动化循环不变式合成**
      2. **编译器–验证器协同优化（Verifier-Aware Compilation & Superoptimization）**
      3. **多核共享内存模型与并发安全性验证（Concurrency Verification over `bpf_arena`）**
      4. **异构加速器与用户态/跨边界 eBPF（GPU / SmartNIC / CXL / `bpftime`）**
      5. **字节码验证 vs. 安全语言扩展（eBPF vs. Safe Rust / *Rex* / Proof-Carrying Code）**

---

## ❧ Backmatter（附录）

- **A1. Appendix I: eBPF Instruction Set Quick Reference（eBPF 指令编码与寄存器约定速查手册）**
- **A2. Appendix II: Linux `kernel/bpf/` Source File Map（Linux 6.x `kernel/bpf/` 核心源码文件与关键数据结构索引）**
