[← 上一章：Introduction](./01-introduction.md) · [返回总目录](../../CONTENTS.md) · **Part I: Welcome** · *下一章：The eBPF Architecture（待连载） →*

---

# 第 2 章　A Map of the Territory（全景地形图：跨越系统调用深渊）

> *“You must have a map, no matter how rough. Otherwise you wander all over the place.”*  
> *“你手里必须有一张地图，哪怕再粗糙也行。否则你只会在原地四处乱撞。”*  
> — J. R. R. Tolkien

　　很多满怀热情去读 Linux eBPF 内核源码的人，都会在半小时内遭遇同一种迷失：你打开 Linux 源码树里的 `kernel/bpf/` 目录，发现里面整整齐齐躺着 60 多个 `.c` 文件、超过二十万行代码；还没算上散落在 `net/core/filter.c`、`kernel/trace/bpf_trace.c`、`kernel/sched/ext.c` 和 `arch/x86/net/bpf_jit_comp.c` 里的另一半拼图。

　　如果你没有一张全景地图就一头扎进 `verifier.c` 的第 18,400 行，你很快就会分不清自己看到的究竟是前端重定位留下的伪指令、抽象解释器的区间收窄、还是验证通过之后为 JIT 准备的指令改写。

　　所以，在我们动手拆解第一个比特位之前，让我们先爬到山顶，俯瞰**一段 eBPF 程序从诞生到在 CPU 硅片上全速奔跑的完整一生**，并把沿途的每一座营地在 Linux 内核源码树里的精确坐标标出来。

---

## 2.1 eBPF 登山图：八座营地与一道深渊（The Eight Camps of eBPF）

　　在《Crafting Interpreters》里，一门编程语言的实现就像翻越一座大山：从山脚的源代码文本出发，一路向上攀爬经过词法扫描、语法解析、静态分析、中间表示（IR），到达顶峰后再向下经由代码生成滑向底层的虚拟机或原生 CPU。

　　eBPF 的地形比普通语言更刺激——**它是两座被一道万丈深渊隔开的山峰**。左边是**用户态（User Space）**，右边是**内核态（Kernel Space, Ring 0）**，横亘在中间的唯一吊桥，就是我们在第 1 章刚刚敲响过的 **`bpf()` 系统调用**。

```mermaid
flowchart TD
    subgraph UserSpace["用户态山麓 (User Space)"]
        C1["1. 受限源码与前端编译<br/>Restricted C / Rust ──(Clang -target bpf)──▶ ELF (.o + .BTF)"]
        C2["2. 加载与 CO-RE 重定位<br/>解析 ELF · 读取 vmlinux BTF 修正偏移 · 创建 Map 注入伪 FD"]
        C1 --> C2
    end

    C2 ==>|"3. 跨越深渊：syscall(__NR_bpf, BPF_PROG_LOAD, ...)<br/>[kernel/bpf/syscall.c]"| C4

    subgraph KernelSpace["内核态主峰 (Kernel Space / Ring 0)"]
        C4["4. 顶峰审判：静态验证器与指令改写<br/>CFG 检查 · tnum + 区间抽象解释 · 指针/锁验证 · 状态剪枝 · 指令内联改写<br/>[kernel/bpf/verifier.c & tnum.c]"]
        C5A["5A. 字节码解释器<br/>Computed-Goto 分发循环<br/>[kernel/bpf/core.c]"]
        C5B["5B. JIT 即时编译器<br/>1:1 寄存器映射生成原生 x86-64/ARM64 机器码<br/>[arch/x86/net/bpf_jit_comp.c]"]
        C6["6. 内核运行时基础设施<br/>Maps · RingBuf · bpf_arena · Helpers · BTF kfuncs<br/>[hashtab.c / ringbuf.c / arena.c / helpers.c]"]
        C7["7. 事件挂载与动态蹦床<br/>BPF Trampoline (fentry) · kprobe · XDP · LSM · struct_ops (sched_ext)<br/>[trampoline.c / bpf_struct_ops.c / sched/ext.c]"]

        C4 -->|"默认生产路径 (JIT Always On)"| C5B
        C4 -.->|"回退路径"| C5A
        C5B --> C7
        C5A -.-> C7
        C7 <-->|"读写状态 / 调用内核能力"| C6
    end
```

　　让我们沿着登山绳，逐一拜访沿途的每一个站点，看看数据在每一站长什么样，以及它对应内核里的哪一个源文件。

---

### 2.1.1 第一站：受限源码与前端编译（Frontend Compilation）

　　在现代日常开发中，绝大多数 eBPF 程序始于一份**受限 C 语言（Restricted C）**源文件（或者在 Rust 生态中通过 `aya` 编译）。

　　为什么叫“受限”C？因为你的代码最终要跑在不能随意崩溃、不能长时间阻塞的内核上下文里：你不能随意链接 glibc 的 `printf` 或 `malloc`，不能使用任意无界的指针算术，也不能写无法证明终止的死循环。

　　当你运行 `clang -O2 -g -target bpf -c prog.c -o prog.o` 时，LLVM 的 BPF 后端会把你的 C 代码翻译成标准的 **ELF 目标文件（`.o`）**。但请注意，这个 `.o` 文件还**远远不能直接执行**，它里面装着四样关键半成品：

1. **字节码节（如 `kprobe/do_sys_openat2` 或 `xdp`）**：存放一串串 8 字节对齐的 `struct bpf_insn` 指令；
2. **Map 定义节（`.maps`）**：声明程序需要哪些键值表或环形缓冲区；
3. **`.BTF` 节（BPF Type Format）**：将程序里用到的所有 C 结构体、函数签名和行号信息压缩成一张紧凑的二进制类型图；
4. **`.BTF.ext` 与 ELF 重定位表**：记录了所有“编译时还不知道答案”的空洞——比如某个 Map 的运行时文件描述符是多少？宿主机内核的 `struct task_struct` 里 `pid` 字段究竟偏在多少字节处？

---

### 2.1.2 第二站：用户态加载器与 CO-RE 重定位（Loading & Relocation）

　　这是用户态加载器（如工业界的 `libbpf`、`cilium/ebpf`，以及我们在 **第 10～12 章将亲手编写的迷你 C 加载器**）登场的时刻。在真正把字节码送进内核之前，加载器要在用户态忙活三件大事：

1. **先建仓库，再装代码**：解析 `.maps` 节，提前多次调用 `bpf(BPF_MAP_CREATE)` 让内核把所有 Map 创建好，拿到一串普通的文件描述符（比如 `map_fd = 4`）。
2. **偷梁换柱注入伪指令（`BPF_PSEUDO_MAP_FD`）**：找到字节码里所有引用了该 Map 的 16 字节宽加载指令 `LD_IMM64`，给它的源寄存器打上特殊标记 `BPF_PSEUDO_MAP_FD`，再把刚才拿到的整数 `4` 塞进立即数字段 `imm` 里。
3. **一次编译，到处运行（CO-RE 重定位）**：不同版本的 Linux 内核，内部结构体字段顺序随时在变。加载器会直接打开当前正在运行的内核暴露出来的自描述类型文件 **`/sys/kernel/btf/vmlinux`**，对比程序编译时的 `.BTF` 与宿主机内核的 `vmlinux` BTF，自动把字节码里读取结构体成员的偏移量修正为当前内核的真实偏移！

　　等到这一步完成，原本满是空洞的 ELF 半成品，终于变成了一块干干净净、严丝合缝的 `struct bpf_insn` 字节码数组。

---

### 2.1.3 第三站：跨越深渊——`bpf()` 系统调用（The Syscall Border）

　　现在，加载器填好一个庞大的联合体 `union bpf_attr`，调用 `syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr))`。

　　CPU 从用户态陷入内核态，控制流落入 **`kernel/bpf/syscall.c`**。这里是整个 eBPF 王国的海关边检站：

* **权限安检**：`__sys_bpf()` 首先核查调用者是否持有 `CAP_BPF`（以及追踪所需的 `CAP_PERFMON` 或网络所需的 `CAP_NET_ADMIN`）。
* **分配内核外壳**：`bpf_prog_load()` 调用 `kernel/bpf/core.c` 里的 `bpf_prog_alloc()`，在内核态分配核心对象 **`struct bpf_prog`** 及其附属元数据 **`struct bpf_prog_aux`**，并用 `copy_from_user()` 把用户态传来的字节码数组安全拷贝到内核内存中（防止用户态另一个线程在验证期间偷偷篡改指令——即经典的 TOCTOU 竞态攻击！）。
* **移交审判庭**：一切就绪后，`bpf_prog_load()` 调用 `bpf_check(&prog, attr, uattr, ...)`，把程序正式押送进整座大山的最高峰。

---

### 2.1.4 第四站：顶峰审判——验证器（The Verifier: Analysis & Lowering）

　　欢迎来到 **`kernel/bpf/verifier.c`**——全书最核心的主角，也是无数研究论文围猎的圣杯。

　　为什么内核不能像执行普通程序一样直接跳过去跑这段字节码？因为在 Ring 0 里没有硬件 MMU 页表替你把“eBPF 程序”和“内核其余部分”隔开！eBPF 程序与 Linux 内核共享同一个特权地址空间，一旦有一条指令能向任意地址写一个字节，整个操作系统的安全防线就瞬间归零。

　　因此，`bpf_check()` 必须在**不实际运行程序**的前提下，在静态加载期为所有可能的执行路径开具一份数学级的安全证明。它在内部大致分四幕推进：

```text
  原始字节码 ──▶ [1. CFG 与子程序检查] ──▶ [2. 路径敏感抽象解释]
                                                    │
  最终字节码 ◀── [4. 指令改写与内联]   ◀── [3. 投机执行硬化 (Spectre)]
```

1. **第一幕：骨架体检（CFG & Subprograms）**  
   `check_subprogs()` 与 `check_cfg()` 先做深度优先遍历，划分函数帧，确保没有任何跳出指令边界的野跳转，确保总调用栈深度绝不超过 512 字节限制。
2. **第二幕：路径敏感抽象解释（Path-Sensitive Abstract Interpretation）**  
   这是 `do_check()` 的核心循环。验证器为每一条路径维护一套完整的虚拟机抽象快照（`struct bpf_verifier_state`），其中每个寄存器 `R0`–`R10` 都对应一个极其精细的抽象状态 **`struct bpf_reg_state`**：
   * 如果它是指针，记录它的**血统类型**（指向上下文 `PTR_TO_CTX`？指向栈 `PTR_TO_STACK`？还是指向可能为空的 Map 值 `PTR_TO_MAP_VALUE | PTR_MAYBE_NULL`？）以及精确偏移与可用范围；
   * 如果它是标量整数，同时用两套数学工具夹逼它的取值集合：**三态数 `struct tnum`**（精确追踪每一个比特位是 `0`、`1` 还是未知 `?`，实现于 **`kernel/bpf/tnum.c`**）以及 **64 位/32 位有符号与无符号四重区间边界**（`smin`/`smax`/`umin`/`umax`）。
   * 每逢条件分支（如 `if (r1 < 64)`），验证器把世界一分为二：在真分支里把 `r1.umax` 收窄为 `63`，在假分支里把 `r1.umin` 收窄为 `64`，分别压入探索栈继续推导！
   * 为了防止 100 个 `if` 炸出 $2^{100}$ 条路径，每到关键汇合点，`is_state_visited()` 会结合**寄存器反向活跃性（Liveness）**与**精确度标记（Precision）**检查当前状态是否已被历史状态“包涵（Subsumed）”——如果是，当场剪枝！
   * 同时，所有持有的自旋锁、RCU 读锁和通过 `KF_ACQUIRE` 获取的内核对象引用，都必须在每条通往 `EXIT` 的路径上清零归还。
3. **第三幕：幽灵驱魔（Speculative Execution Hardening）**  
   即便程序在逻辑上 100% 不会越界，现代 CPU 的分支预测器在猜错分支时依然会“投机执行”越界访存并污染缓存（Spectre v1）。对于高风险路径，验证器会通过 `sanitize_ptr_alu()` 自动计算并插入无分支的算术掩码指令，把投机窗口里的指针死死锁在合法边界内。
4. **第四幕：验证后指令改写（Post-Verification Rewriting）**  
   绝大多数初学者不知道：**验证器其实还是半个编译器后端！** 在证明安全之后，`convert_ctx_accesses()` 和 `do_misc_fixups()` 会大刀阔斧地改写你的字节码——比如把你写的“读取虚拟结构体 ` __sk_buff->len`”悄悄替换成几条读取真实内核 `struct sk_buff` 内部嵌套字段的指令，把 `BPF_PSEUDO_MAP_FD` 替换成真实的 64 位内核 `struct bpf_map *` 内存地址，甚至直接把 `array_map_lookup_elem()` 函数调用内联展开成两条指针偏移指令！

---

### 2.1.5 第五站（路线 A）：字节码解释器（The In-Kernel Interpreter）

　　通过验证与改写后，指令去哪儿执行？第一条路是位于 **`kernel/bpf/core.c`** 里的软件解释器 `___bpf_prog_run(u64 *regs, const struct bpf_insn *insn)`。

　　它利用 GCC/Clang 的扩展特性 **标签地址（Computed Goto, `&&ALU64_ADD_X`）** 构造了一张 256 项的跳转表，用不到一千行极度精炼的 C 代码实现了整套 eBPF ISA。我们在 **第 15 章** 编写 `minibpf` 解释器时，就会完整复刻这一经典设计。

> [!TIP]
> **💡 为什么你的内核可能根本没编译这个解释器？**
>
> 　　自从 Spectre v2（分支目标注入）问世后，安全研究人员发现攻击者可以利用内核里的 eBPF 解释器跳转表作为完美的通用 ROP/Spectre Gadget。因此，现代主流发行版内核几乎全都默认开启了 `CONFIG_BPF_JIT_ALWAYS_ON=y` 并关闭非 JIT 回退——字节码进内核后**必须**被编译成原生机器码，软件解释器反而退居到了特殊架构和教学参考的位置。

---

### 2.1.6 第五站（路线 B）：即时编译器（Just-in-Time Compiler）

　　第二条路——也是今天 99.9% 生产流量的真实去向——是位于各体系结构目录下的 **JIT 编译器**（在 x86-64 上即 **`arch/x86/net/bpf_jit_comp.c`** 中的 `bpf_int_jit_compile()`）。

　　这就是 eBPF 指令集设计最狡猾的地方：eBPF 的 11 个 64 位虚拟寄存器（`R0`–`R10`）和调用约定，打从娘胎里就是照着 x86-64 和 ARM64 的硬件寄存器设计的！
* `R0` 直接映射到 x86-64 的 `%rax`（返回值）；
* `R1`–`R5` 直接映射到 `%rdi`, `%rsi`, `%rdx`, `%rcx`, `%r8`（恰好就是 System V AMD64 ABI 的前五个函数参数寄存器！调用内核 C 函数几乎零寄存器搬运！）；
* `R10` 直接映射到 `%rbp`（只读栈帧基址）。

　　因此，x86-64 JIT 根本不需要做复杂的图着色寄存器分配，只需做几次线性扫描（收缩短跳转指令偏移），就能把每条 eBPF 指令直接翻译成一两条原生 x86-64 机器码，装进通过 `bpf_prog_pack` 聚合分配的只读可执行（`RO+X`）内核大页中。此时的 eBPF 程序，和用 C 直接编译进内核的原生函数在执行速度上几乎没有区别。

---

### 2.1.7 第六站：运行时基础设施（Maps, `bpf_arena`, Helpers & `kfuncs`）

　　光有纯计算解决不了系统问题。eBPF 程序在执行期间，通过两类桥梁与内核其余部分及用户态交换能量：

1. **受控函数调用**：
   * **传统辅助函数（Helpers）**：定义在 UAPI `bpf.h` 里的稳定编号函数（如 `bpf_map_lookup_elem`、`bpf_get_current_pid_tgid`），每个程序类型有严格的白名单；
   * **现代内核函数（`kfuncs`）**：直接通过 BTF 类型暴露给 eBPF 调用的内核原生 C 函数（带有 `KF_ACQUIRE`、`KF_TRUSTED_ARGS` 等所有权契约标记），是目前内核扩展诸如 `sched_ext` 等新子系统的主力机制。
2. **状态存储**：
   * **Maps**（`kernel/bpf/arraymap.c`, `hashtab.c`, `ringbuf.c`）：驻留在内核态的并发数据结构，既能在多次事件触发之间持久化状态，也能通过系统调用或 `mmap()` 与用户态高效共享数据；
   * **`bpf_arena`**（`kernel/bpf/arena.c`）：Linux 6.9+ 引入的革命性机制——一块最高 4GB、在用户态与 eBPF 程序之间共享指针语义的稀疏虚拟内存区域，让开发者终于能在 eBPF 里用普通指针自由构建红黑树、跳表与图结构。

---

### 2.1.8 第七站：事件挂载与动态蹦床（Attachment & Trampolines）

　　最后，这段编译好的机器码静静躺在内存里，直到内核事件将它唤醒（通过 `bpf_link_create` 或挂载子命令绑定）：

* **动态追踪（`kprobe` / `tracepoint` / `fentry`）**：特别是现代的 **`fentry`/`fexit`**，内核利用 **`kernel/bpf/trampoline.c`** 在运行时动态生成一小段专属机器码（BPF Trampoline），直接把目标内核函数开头的 `nop` 指令热替换成 `call trampoline`，耗时仅十几个时钟周期；
* **网络与安全钩子（XDP / TC / Socket / LSM）**：嵌入在网卡驱动收包循环、协议栈和安全模块的关键路径上；
* **子系统虚表接管（`struct_ops`）**：如 TCP 拥塞控制（`bpf_tcp_ca.c`）与可编程调度器 **`sched_ext`**（`kernel/sched/ext.c`），直接把内核 C 结构体里的整张函数指针表（如 `struct sched_ext_ops`）替换成你的 eBPF 程序！

---

## 2.2 地形图上的捷径、岔路与前沿新航线（Shortcuts & Alternate Routes）

　　就像《Crafting Interpreters》指出的那样，并非所有人都老老实实沿着标准盘山公路走完全程。在这张地图上，有四条极其重要（且盛产顶会论文！）的特殊路线：

```text
  [捷径 1: 裸字节码生成] ──────────────────────┐
                                              ▼
  源码 ──▶ Clang ──▶ ELF ──▶ [岔路 2: 超优化器 K2/Merlin] ──▶ sys_bpf() ──▶ Verifier
                              │                                                │
                              ▼                                                ▼
                     [岔路 3: 用户态运行时 bpftime/ubpf]            [岔路 4: SmartNIC 硬件卸载]
```

### 2.2.1 裸字节码直通车（Hand-Assembled & Dynamic Codegen）

　　谁规定 eBPF 一定得从 Clang 编译 C 语言开始？内核的 `sys_bpf()` 根本不认识 Clang，它只认 `struct bpf_insn` 数组！`systemd` 的防火墙沙盒、Go/Rust 里动态生成的包过滤器，以及我们在 **第 1 章（`knock_bpf.c`）和第 4～9 章** 编写的程序，全部直接空降在第三站门前，跳过整个前端编译工具链。

### 2.2.2 字节码超优化营地（Bytecode Superoptimization: *K2* & *Merlin*）

　　这是一条令系统与 PL 研究者拍案叫绝的岔路。LLVM 的通用优化器是为真实硬件设计的，它根本不懂 Linux `verifier.c` 的怪癖——有时 LLVM 做了一次非常聪明的代数化简或寄存器合并，反而弄丢了验证器赖以证明边界的区间关系，导致合法程序被拒；有时为了迁就验证器，生成的字节码又显得冗长低效。

　　于是，像 **K2**（SIGCOMM '21）和 **Merlin**（ASPLOS '24）这样的研究工作在 Clang 与 `sys_bpf()` 之间插入了一道**字节码到字节码的超优化器（Superoptimizer）**：利用随机搜索/SMT 求解与抽象解释约束，在严格保证“语义等价且能通过内核验证器”的前提下合成更短、更快的字节码序列，硬生生在 `clang -O2` 的基础上又榨出了 6%～20% 以上的性能提升！

### 2.2.3 逃离内核态：用户态 eBPF 运行时（User-Space eBPF: `ubpf` / `bpftime`）

　　既然 eBPF 是一套干净、可验证的沙盒指令集，为什么只能在内核里跑？`ubpf`（C）和 `rbpf`（Rust，甚至被 Solana 区块链拿去做智能合约虚拟机！）把它搬到了纯用户态。而像 **`bpftime`**（OSDI/系统社区热门项目）则更进一步：传统内核 `uprobe` 每次触发用户态函数探针都要经历两次昂贵的软中断陷入内核，耗时上千纳秒；`bpftime` 直接在用户态进程内部动态改写二进制并运行用户态 eBPF JIT + 共享内存 Map，把用户态可观测性开销砍掉了一个数量级！我们的 **第三部分 `minibpf`** 本质上也是在用户态复现一整套内核级 eBPF 引擎。

### 2.2.4 硬化到硅片：智能网卡硬件卸载（SmartNIC Offload）

　　在 `kernel/bpf/offload.c` 与网卡驱动（如 Netronome NFP）的配合下，通过内核验证器检查后的字节码甚至不会留在主机 CPU 上，而是被直接交叉编译并下发到网卡板载的可编程微核阵列上——数据包还没通过 PCIe 总线进入主机内存，就已经在网卡硅片上被你的 eBPF 程序处理完毕了。

---

## 2.3 为什么不直接加载内核模块？（LKM vs. eBPF vs. Safe Languages）

　　看到这里，你可能会像当年质疑解释器的人一样发问：*“Linux 明明早就支持可加载内核模块（LKM, `.ko`），直接写 C 编译成机器码塞进内核，既没有 512 字节栈限制，也不用看验证器脸色，干嘛非得折腾 eBPF？”*

　　把传统的 **Linux 内核模块（LKM）**、**eBPF**，以及近年兴起的 **基于安全语言的内核扩展（如 SPIN / Safe-Rust *Rex*）** 放在同一张桌子上对比，整幅操作系统可扩展性的演进图景就一目了然了：

| 维度 | 传统内核模块 (LKM `.ko`) | Linux eBPF | 安全语言扩展 (SPIN / *Rex*) |
| :--- | :--- | :--- | :--- |
| **安全保证来源** | 无（完全信任开发者不犯错） | **内核内字节码静态验证器** + 极少量运行时检查 | **受信高级语言编译器类型/借用检查** + 轻量运行时兜底 |
| **崩溃爆炸半径** | 空指针/死锁直接导致整机 Kernel Panic | 静态拒绝危险代码；辅助看门狗可安全卸载 | 编译期拦截内存错误；运行时异常可局部回滚/栈展开 |
| **跨内核版本移植** | 极差（内部 ABI 一变就得针对特定内核头文件重编） | **极强（BTF + CO-RE 一次编译到处运行）** | 依赖编译器与内核绑定层的符号/ABI 适配 |
| **信任基（TCB）位置** | 模块作者本人 | 内核里的 `verifier.c` + JIT（约 4～5 万行 C） | 外部语言编译器（如 `rustc` + LLVM，数百万行）+ 绑定规则 |
| **编程表达力** | 无限制的任意内核 C | 受限于验证器可证明范围（随 `bpf_arena`/`kfuncs` 持续扩张） | 完整的安全高级语言表达力（循环、复杂数据结构天然支持） |

　　理解了这张表，你就理解了 eBPF 称霸工业界的原因（**无需信任外部编译器 + 绝不搞崩生产宿主机 + CO-RE 二进制可移植**），同时也看清了它的阿喀琉斯之踵（**所有安全压力全部压在了内核那几万行 C 写的 `verifier.c` 肩上**）。

---

## 2.4 Linux 内核源码寻宝速查表与动手探秘

　　为了让你从今天起就能随时去真实 Linux 内核源码树里散步，下面把我们刚才走过的八座营地与 Linux 6.x 源码树的核心文件做一次精确锚定：

| 架构模块 | Linux 内核源码路径 | 核心职责与标志性符号 |
| :--- | :--- | :--- |
| **UAPI 契约** | `include/uapi/linux/bpf.h`<br/>`include/uapi/linux/btf.h` | 指令编码 `struct bpf_insn`、系统调用参数 `union bpf_attr`、BTF 二进制格式定义 |
| **系统调用入口** | `kernel/bpf/syscall.c` | `SYSCALL_DEFINE3(bpf)`、`bpf_prog_load()`、`map_create()`、`link_create()` |
| **解释器与核心对象** | `include/linux/filter.h`<br/>`kernel/bpf/core.c` | `struct bpf_prog` 分配销毁、软件解释器 `___bpf_prog_run()` |
| **静态验证器** | `include/linux/bpf_verifier.h`<br/>`kernel/bpf/verifier.c`<br/>`kernel/bpf/tnum.c` | `bpf_check()`、`do_check()`、`struct bpf_reg_state`、三态数 `struct tnum`、状态剪枝 `states_equal()` |
| **自描述类型系统** | `kernel/bpf/btf.c` | 内核/模块 BTF 解析、CO-RE 应用、`kfuncs` 原型校验 |
| **Map 与共享内存** | `kernel/bpf/arraymap.c`<br/>`kernel/bpf/hashtab.c`<br/>`kernel/bpf/ringbuf.c`<br/>`kernel/bpf/arena.c` | 数组、并发哈希表、零拷贝环形缓冲区、4GB 用户/内核共享稀疏地址空间 `bpf_arena` |
| **x86-64 JIT 与蹦床** | `arch/x86/net/bpf_jit_comp.c`<br/>`kernel/bpf/trampoline.c` | `bpf_int_jit_compile()` 原生机器码生成、`arch_prepare_bpf_trampoline()` 动态蹦床 |
| **子系统钩子代表** | `net/core/filter.c` · `kernel/trace/bpf_trace.c` · `kernel/sched/ext.c` | 网络过滤/XDP 辅助函数、kprobe/tracepoint、`sched_ext` 可编程调度器 |

### 立刻动手：亲手打开运行中内核的“自描述活地图”

　　在这张寻宝表里，有一个最神奇的存在：甚至不需要你去下载几百兆的 Linux 内核源码包，**你脚下正在运行的这台 Linux 内核，此刻就把上述所有核心数据结构（`bpf_prog`、`bpf_verifier_env`、`bpf_reg_state`、`tnum`）的完整定义装在内存里，并通过 `/sys/kernel/btf/vmlinux` 向所有普通用户敞开！**

> [!TIP]
> **💡 藏在十六进制里的浪漫彩蛋：`0xeB9F`**
>
> 　　打开 `/usr/include/linux/btf.h` 的第 8 行，你会看到 BTF 文件头的魔数定义：`#define BTF_MAGIC 0xeB9F`。眯起眼睛看那个数字 `9`——设计者用十六进制字母拼出了 **`eBPF`**！

　　让我们写一段 120 行的零依赖标准 C 程序 [`code/ch02/peek_vmlinux_btf.c`](../../code/ch02/peek_vmlinux_btf.c)，**不需要 `sudo`、不需要 `libbpf`、也不需要 `bpftool`**，直接用 `mmap()` 映射 `/sys/kernel/btf/vmlinux`，亲手校验 `0xeB9F` 魔数，遍历你当前运行内核里的数万个类型节点，把本书后续要解剖的五大内核主角当场揪出来！

```c
// code/ch02/peek_vmlinux_btf.c
// 第 2 章配套实验：无需 root、零第三方依赖，直接解析当前运行内核的 /sys/kernel/btf/vmlinux，
// 在真实内核的自描述类型图中定位 bpf_prog、bpf_verifier_env、bpf_reg_state 与 tnum！
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/btf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* 计算每一种 BTF_KIND 紧跟在 struct btf_type 后面的变长负载字节数 */
static size_t btf_type_payload_size(const struct btf_type *t) {
    uint32_t kind = BTF_INFO_KIND(t->info);
    uint32_t vlen = BTF_INFO_VLEN(t->info);
    switch (kind) {
    case BTF_KIND_INT:        return sizeof(uint32_t);
    case BTF_KIND_ARRAY:      return sizeof(struct btf_array);
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:      return (size_t)vlen * sizeof(struct btf_member);
    case BTF_KIND_ENUM:       return (size_t)vlen * sizeof(struct btf_enum);
    case BTF_KIND_FUNC_PROTO: return (size_t)vlen * sizeof(struct btf_param);
    case BTF_KIND_VAR:        return sizeof(struct btf_var);
    case BTF_KIND_DATASEC:    return (size_t)vlen * sizeof(struct btf_var_secinfo);
    case BTF_KIND_DECL_TAG:   return sizeof(struct btf_decl_tag);
    case BTF_KIND_ENUM64:     return (size_t)vlen * sizeof(struct btf_enum64);
    default:                  return 0;
    }
}

static int is_protagonist(const char *name) {
    static const char *targets[] = {
        "bpf_prog", "bpf_map", "bpf_verifier_env", "bpf_reg_state", "tnum"
    };
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (strcmp(name, targets[i]) == 0) return 1;
    }
    return 0;
}

int main(void) {
    const char *path = "/sys/kernel/btf/vmlinux";
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror("open /sys/kernel/btf/vmlinux");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("fstat");
        close(fd);
        return 1;
    }

    const uint8_t *base = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return 1;
    }

    const struct btf_header *hdr = (const struct btf_header *)base;
    printf("=== Crafting eBPF Ch02: Exploring Live Kernel BTF (%s) ===\n", path);
    printf("[1] BTF Header:\n");
    printf("    file size = %.2f MB (%lld bytes)\n",
           (double)st.st_size / (1024.0 * 1024.0), (long long)st.st_size);
    printf("    magic     = 0x%04x (expected 0x%04x -> spells 'eBPF'!)\n",
           hdr->magic, BTF_MAGIC);
    printf("    version   = %u, hdr_len = %u, type_len = %u, str_len = %u\n",
           hdr->version, hdr->hdr_len, hdr->type_len, hdr->str_len);

    if (hdr->magic != BTF_MAGIC) {
        fprintf(stderr, "Unexpected BTF magic (endianness mismatch or corrupt BTF)\n");
        munmap((void *)base, (size_t)st.st_size);
        close(fd);
        return 1;
    }

    const uint8_t *type_sec = base + hdr->hdr_len + hdr->type_off;
    const char    *str_sec  = (const char *)(base + hdr->hdr_len + hdr->str_off);

    uint32_t type_id = 1; /* BTF type_id 从 1 开始，0 代表 void */
    uint32_t struct_cnt = 0, func_cnt = 0;
    size_t offset = 0;

    printf("\n[2] Locating eBPF Subsystem Protagonists Inside Your Running Kernel:\n");
    while (offset + sizeof(struct btf_type) <= hdr->type_len) {
        const struct btf_type *t = (const struct btf_type *)(type_sec + offset);
        uint32_t kind = BTF_INFO_KIND(t->info);
        uint32_t vlen = BTF_INFO_VLEN(t->info);
        uint32_t kflag = BTF_INFO_KFLAG(t->info);
        const char *name = (t->name_off < hdr->str_len) ? (str_sec + t->name_off) : "";

        if (kind == BTF_KIND_STRUCT) struct_cnt++;
        if (kind == BTF_KIND_FUNC)   func_cnt++;

        if (kind == BTF_KIND_STRUCT && is_protagonist(name)) {
            printf("    -> [type_id=%6u] struct %-18s | size = %5u bytes | members = %3u\n",
                   type_id, name, t->size, vlen);

            /* 顺手把三态数 struct tnum 的内部字段打印出来先睹为快！ */
            if (strcmp(name, "tnum") == 0) {
                const struct btf_member *m = (const struct btf_member *)(t + 1);
                for (uint32_t i = 0; i < vlen; i++) {
                    const char *mname = str_sec + m[i].name_off;
                    uint32_t bit_off = kflag ? BTF_MEMBER_BIT_OFFSET(m[i].offset) : m[i].offset;
                    printf("         .%-8s (bit_offset = %2u, byte_offset = %2u, member_type_id = %u)\n",
                           mname, bit_off, bit_off / 8, m[i].type);
                }
            }
        }

        size_t step = sizeof(struct btf_type) + btf_type_payload_size(t);
        offset += step;
        type_id++;
    }

    printf("\n[3] Territory Summary of Your Running Kernel:\n");
    printf("    Total BTF Type Nodes : %u\n", type_id - 1);
    printf("    Total C Structs      : %u\n", struct_cnt);
    printf("    Total Kernel Funcs   : %u\n", func_cnt);

    munmap((void *)base, (size_t)st.st_size);
    close(fd);
    return 0;
}
```

　　只需运行 `make -C code/ch02 run`，你就会亲眼看到：你当前正在运行的内核里装了多少万个类型节点、`struct bpf_verifier_env` 和 `struct bpf_reg_state` 在你当前内核里究竟占多少字节，以及第 17 章我们将亲手复刻的 `struct tnum` 里面那两个 64 位字段 `value`（偏移 0 字节）和 `mask`（偏移 8 字节）静静躺在那里的模样！

---

## Challenges（课后挑战）

1. **解剖 `bpf_reg_state` 的身材**：修改 [`code/ch02/peek_vmlinux_btf.c`](../../code/ch02/peek_vmlinux_btf.c)，让它像打印 `struct tnum` 成员一样，把你当前内核里 **`struct bpf_reg_state`** 的所有顶层字段名和字节偏移量打印出来。找一找里面有没有 `smin_value`、`umax_value`、`var_off`（这就是内嵌的 `tnum`！）以及 `id`、`ref_obj_id`？看着这些字段名，对照本章 2.1.4 节，猜猜为什么光表示**一个**虚拟寄存器的抽象状态就要占掉上百个字节？
2. **寻找内核里的验证器入口**：继续扩展 `peek_vmlinux_btf.c`，扫描 `kind == BTF_KIND_FUNC` 的类型节点，检索是否存在名为 `bpf_check`、`bpf_prog_load` 或 `bpf_int_jit_compile` 的内核函数节点，并追踪它指向的 `BTF_KIND_FUNC_PROTO` 参数个数。
3. **地图路线推演（思考题）**：回顾 2.1.4 节第四幕“验证后指令改写”。假设有人在 `verifier.c` 的安全证明全部通过**之后**，在 `do_misc_fixups()` 改写某条指令时不小心写出了一个计算偏移量的 Bug（比如少算了 1 条指令导致后面的相对跳转偏移错位了 8 个字节）。这个 Bug 会被验证器拦住吗？为什么这让内核安全研究员夜不能寐？

---

## Design & Research Note: Where Should Trust Live?（信任基该放在哪里？）

　　在这张全景地形图上，最值得每一个系统与编程语言研究者驻足沉思的地标，莫过于第四站——**内核验证器（`kernel/bpf/verifier.c`）**。

　　让我们问一个直击灵魂的架构问题：**为什么验证一段 eBPF 程序这么难？以及，把一个两万五千行的复杂静态分析器塞进操作系统内核的信任基（Trusted Computing Base, TCB）里，真的是唯一正确的答案吗？**

### 当静态分析器里的一个小算术 Bug 变成 Root 提权漏洞

　　在普通编译器（如 GCC 或 Clang）里，如果静态分析某处算错了变量的值域，最坏的结果不过是编译出来的用户程序跑崩了。

　　但在 Linux eBPF 里，**验证器的抽象推导直接充当了内存隔离的唯一防线**。想象一下经典的内核验证器漏洞利用范式（过去几年里数十个高危 CVE 如 CVE-2020-8835、CVE-2021-3490、CVE-2022-23222 都遵循同一个剧本）：

1. 攻击者精心构造一段复杂的位运算与 32/64 位截断字节码；
2. 由于 `tnum` 或区间交叉约简里的一个边界推导瑕疵，**验证器在静态推导时错误地相信**寄存器 `R6` 的值**恒等于 `0`**（而实际上在真实运行时，`R6` 的值是 **`1`**！）；
3. 接下来，攻击者写下指针算术：`R1_map_value_ptr += R6 * 4096`。
   * 在验证器眼里：`R6 == 0`，所以指针偏移增加了 `0 * 4096 = 0`，完全没有超出 Map 值缓冲区边界，**绿灯放行**！
   * 在 JIT 生成的真实机器码运行时：`R6 == 1`，指针瞬间跳出了缓冲区整整 `4096` 个字节，实现了**无需任何运行时检查的任意内核内存越界读写**！

　　这就是内核验证器面临的残酷现实：**它必须绝对健全（Sound，绝不能把坏程序放进来），必须足够精确（Precise，不能把正常开发者的合法代码全拒之门外），还必须在内核态仅仅几毫秒、几兆字节内存的预算内跑完！**

　　围绕这“不可能三角”，学术界与工业界演化出了四条截然不同的技术路线——这也是当前 eBPF 顶会研究最肥沃的土壤：

### 路线一：Linux 主线的路径敏感非关系枚举（`kernel/bpf/verifier.c`）

　　Linux 内核没有采用教科书上经典的“在控制流图汇合点做抽象状态合并（Join / Widening）”的标准不动点迭代，而是选择了**逐路径状态枚举 + 启发式状态剪枝**。
* **优势**：对 C 编译器生成的刁钻代码模式极有弹性（比如路径相关的判空与局部指针精化），需要修补某个误报时，内核开发者可以直接在 `verifier.c` 里打个针对性的启发式补丁（例如传播相等标量的 `id`）。
* **代价**：最坏情况下路径数量呈指数爆炸（内核不得不硬设“最多模拟一百万条指令”的上限，复杂程序如大型追踪器或调度器经常撞墙）；更致命的是，手工编写几百个抽象传递函数极易出现疏漏。

### 路线二：基于关系抽象域的标准抽象解释（*PREVAIL*, PLDI '19）

　　Elazar Gershuni 等人在 PLDI 2019 发表的经典论文 ***PREVAIL***（*Simple and Precise Static Analysis of Untrusted Linux Kernel Extensions*）走出了一条优雅的学院派道路（并且随后被微软正式采纳进 **eBPF-for-Windows** 的生产架构中！）。

　　PREVAIL 指出了一个核心洞察：证明数组或数据包不越界，经常需要知道**两个寄存器之间的相对差值关系**（例如循环变量 `i <= packet_len - 4`）。非关系区间域（只孤立记录 `i ∈ [0, 1500]` 和 `packet_len ∈ [0, 1500]`）在路径合并时立刻丢失 `i < packet_len` 的关系；而全量的凸多面体域（Polyhedra）又是超指数复杂度。

　　PREVAIL 选用了恰到好处的甜点——**Zone 关系抽象域**（追踪形如 $x - y \le c$ 的差分约束矩阵 DBM），在每个基本块汇合点执行标准的抽象 Join 与 Widening/Narrowing 不动点迭代。
* **优势**：拥有坚实的格论健全性数学证明，天然以多项式复杂度支持**任意嵌套循环**，不会发生指数级路径爆炸！
* **开放张力**：为什么 Linux 内核没有直接把 `verifier.c` 换成 PREVAIL？因为差分约束矩阵（大小与变量数的平方 $O(N^2)$ 成正比）在内核态的内存开销不容小觑，且 Linux 内核如今积累了大量高度特化的指针生命周期（RCU、自旋锁、`kfuncs` 引用、`bpf_arena`）与指令改写耦合逻辑。如何在低内存开销下融合关系抽象域与现代 Linux 语义，依然大有可为。

### 路线三：验证那个验证器（Verifying the Verifier — *Agni* & *Jitterbug*）

　　既然短期内换不掉 Linux 内核里手写的 C 代码，能不能**用形式化方法去证明内核现有 C 代码的正确性**？
* 在验证器一侧，Harishankar Vishwanathan 等人（CAV '22, CAV '23 ***Agni***）直接针对 Linux 内核真实的 `tnum.c` 与 `verifier.c` 范围推导 C 代码，自动提取其一阶逻辑/位向量验证条件交给 SMT 求解器（Z3），不仅严格检验了三态数与区间约简算子的健全性（Soundness）和最优精确度（Optimality），还在真实的 Linux 内核主线里揪出了潜伏的边界同步 Bug，并反哺了更精确的 `tnum` 乘法实现！
* 在 JIT 编译器一侧，Nelson 等人的 ***Jitterbug***（OSDI '20）用符号执行与形式化规约逐指令证明了内核各架构 BPF JIT 编译器的翻译等价性，清除了多个真实的 JIT 代码生成漏洞（正是解决本章 Challenge 3 那类“验证后盲区”的利器！）。

### 路线四：把沉重的推理踢回用户态——携带证明代码（Proof-Carrying Code, PCC）

　　最后，让我们把目光投向一条尚未被彻底征服的未来地平线。

　　早在 1997 年，George Necula（POPL '97）就提出了震撼计算机界的 **携带证明代码（Proof-Carrying Code, PCC）** 思想：**寻找一份安全证明（比如推导循环不变式、计算关系抽象域不动点）是非常昂贵的；但核验一份现成的证明（Proof Checking）却极其便宜且代码极短！**

　　仔细想想今天 Linux eBPF 的怪现状：我们在拥有无限内存和时间的**用户态**编译程序，然后把光秃秃的字节码扔进**内核态**，逼着内核在几毫秒预算和极高的安全风险下，用两万五千行复杂的 `verifier.c` 从零把所有不变式重新猜一遍！

　　如果在用户态编译/加载阶段就计算出每个循环切点（Cut-point）和基本块入口的不变式证书（Certificate），随 `.BTF.ext` 一起递交给内核，内核只需要一段两千行、经过机器形式化证明（如 Coq/Lean）的极简 **Proof Checker** 在一次线性扫描中核对“前件 + 单步指令语义 $\implies$ 后件”即可放行——那不仅路径爆炸上限将彻底成为历史，内核的 TCB 攻击面也将缩减一个数量级！

　　带着这些波澜壮阔的工程与研究问题，我们已经看清了整片大陆的山川脉络。在下一章（第 3 章 *The eBPF Architecture*），我们将正式下到山谷营地，把 eBPF 虚拟机的 11 个寄存器、512 字节栈和 64 位指令编码逐比特拆开！

---

[← 上一章：Introduction](./01-introduction.md) · [返回总目录](../../CONTENTS.md) · **Part I: Welcome** · *下一章：The eBPF Architecture（待连载） →*
