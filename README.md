# Crafting eBPF · 手搓 eBPF

> **从裸字节码到 Linux 内核源码与前沿研究**
> *致敬 Robert Nystrom《[Crafting Interpreters](https://craftinginterpreters.com/)》的叙事与造轮子精神*

　　绝大多数 eBPF 教程会让你在第一页就安装 `libbpf-bootstrap` 或 `bpftrace`，复制一段带 `SEC("kprobe/...")` 宏的“魔法 C 代码”，然后敲下 `make`。程序跑起来了，终端打印出了 `Hello World`——但当你想打开 Linux 内核源码里的 `kernel/bpf/verifier.c`（一个超过两万五千行的 C 文件），或者想读懂一篇 OSDI / SOSP / PLDI / CAV 上的 eBPF 论文时，那层“好用”的封装反而变成了一堵不透明的墙。

　　本书采取截然相反的路线。如同《Crafting Interpreters》先后用两套实现把解释器从头拆到尾，我们将分三步彻底征服 Linux eBPF：

1. **Part I — Welcome（全景与机器模型）**：绘制从用户态受限 C 到内核态 JIT 蹦床的完整地形图，摸清 eBPF 虚拟机的 11 个寄存器与 64 位指令编码。
2. **Part II — Speaking Raw eBPF（裸说 eBPF）**：抛开 Clang、`libbpf` 与一切黑盒框架，直接用 C 手工拼装 `struct bpf_insn` 字节码、裸调 `syscall(__NR_bpf, ...)`、亲手与内核 Verifier 交锋、手写迷你 ELF/BTF/CO-RE 加载器，把用户态到内核态的每一块砖摸透。
3. **Part III — Crafting `minibpf` & Dissecting `kernel/bpf/`（手搓引擎与内核源码镜像解剖）**：在用户态用标准 C 从零逐行手搓一个五脏俱全的迷你 eBPF 子系统 **`minibpf`**（解释器、Map、带 `tnum` 三态数与区间抽象解释及状态剪枝的 Verifier、x86-64 JIT 编译器），并且**在每一章同步对照解剖真实 Linux 6.x `kernel/bpf/` 核心源码**。

　　每一章末尾都配有一篇 **Design & Research Note（设计与研究笔记）**，把内核工程权衡直接连接到操作系统、程序分析与编译优化领域的顶会研究（如 *PREVAIL*、*Agni*、*K2*、*Merlin*、*Jitterbug*、*XRP*、*Rex*、`sched_ext`、`bpf_arena`）以及尚未解决的开放课题。

---

## 阅读导航

- **[完整目录（Table of Contents）](./CONTENTS.md)**
- **第一部分：Welcome**
  - **[第 1 章：Introduction（引言：屠龙之术）](./book/part1-welcome/01-introduction.md)** — [配套代码 `code/ch01/`](./code/ch01/)
  - **[第 2 章：A Map of the Territory（全景地形图：跨越系统调用深渊）](./book/part1-welcome/02-a-map-of-the-territory.md)** — [配套代码 `code/ch02/`](./code/ch02/)
  - *第 3 章：The eBPF Architecture（待连载）*

---

## 目录结构

```text
ebpf_learning/
├── README.md                          # 项目说明与快速开始
├── CONTENTS.md                        # 全书 30 章 + 2 附录完整目录与内核源码映射表
├── book/
│   ├── part1-welcome/                 # Part I: 导论与架构全景 (Ch 1 - 3)
│   ├── part2-raw-ebpf/                # Part II: 裸字节码、裸 syscall 与加载器全链路 (Ch 4 - 13)
│   ├── part3-minibpf-and-kernel/      # Part III: 手搓 minibpf 与 kernel/bpf/ 源码解剖 (Ch 14 - 30)
│   └── appendix/                      # 附录：ISA 速查表与 kernel/bpf/ 源码导览索引
└── code/
    ├── ch01/                          # 第 1 章实验：探测本地 eBPF ABI 与系统调用大门
    └── ch02/                          # 第 2 章实验：直读运行中内核的 /sys/kernel/btf/vmlinux
```

## 快速运行配套代码

　　每个章节的配套代码都是零外部黑盒依赖、可独立编译的标准 C 程序：

```bash
make -C code/ch01 run
make -C code/ch02 run
```
