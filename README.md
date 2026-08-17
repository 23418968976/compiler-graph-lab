# Compiler Graph Lab

[中文](#中文) · [English](#english) · [Benchmark v0.1.0](BENCHMARK-v0.1.0.md) · [Apache-2.0](LICENSE)

## 中文

### 这是什么

Compiler Graph Lab 最初只是一个**随手用 AI 写出来的实验项目**：我想从编译器实际看到的内容出发，读取一个 C/C++ 项目，而不是只扫描文件或文本。后来随着真实用例、失败分析和人工真值测试不断加入，它逐渐扩大成了一个研究型工具，用来：

- 读取并检查 `compile_commands.json`；
- 发现编译器可见的项目源文件和头文件；
- 提取依赖、预处理、AST、诊断、CFG 和数据流事实；
- 求解跨函数摘要、部分间接/虚调用和返回指针传播；
- 构建 Program Graph 和可查询的 Trace Graph；
- 用人工真值 C/C++ benchmark 测量 precision、recall、误报和漏报。

它目前仍是一个**编译器图与数据流分析实验室**，不是对任意 C++ 程序都完整、sound 或 complete 的生产级分析器。

> **目前没有预编译二进制、安装器或直接下载版本。请克隆源码后自行构建。crate 也尚未发布到 crates.io。**

### 主要功能

| 功能 | 说明 |
|---|---|
| Compile DB | 发现、读取并规范化 `compile_commands.json` |
| Source snapshot | 记录编译器确认的项目文件、哈希和所属 TU，不复制源码内容 |
| Compiler facts | 输出依赖、预处理、AST declaration 和诊断事实 |
| SCIP comparison | 检查 SCIP 的文件与定义覆盖情况 |
| Compile verification | 清理编译命令并逐 TU 做语法/语义验证 |
| Flow facts | 输出真实 CFG、symbol occurrence、abstract location、def-use 和 flow edges |
| Interprocedural analysis | 求解递归 SCC、函数摘要、调用绑定、返回依赖、写副作用和返回 points-to |
| Program/Trace Graph | 构建规范化程序图、紧凑 trace graph，并进行前向或后向查询 |
| Ground-truth benchmark | 对人工审查的 required / allowed / forbidden 真值进行 strict 与 adjusted 评分 |

### 两种 Flow Collector

仓库中有两种不同定位的 collector，请不要混用它们的保证：

1. **Rust/libclang collector**：Cargo 会构建 `clang-flow-dump`。它容易启动，但 CFG 是 synthetic scaffolding，只输出保守的函数内 seed facts，**不能通过 verified true-CFG gate**。
2. **C++ Clang LibTooling collector**：位于 `tools/clang-flow-dump-clang-tooling`。它使用 `clang::CFG::buildCFG`，支持当前的 true-CFG、def-use、摘要和调用解析链路。它需要单独用 CMake 构建，并且 LLVM/Clang major 必须与待分析 compile database 对应的编译器 major 匹配。

当前真实 benchmark 验证环境为 **WSL/Linux + LLVM/Clang 15**。Clang 15 是已验证配置，不是永久固定要求；例如 LLVM 15 sidecar 不应分析由 Clang 23 产生的编译命令。

### 从源码构建

基础要求：

- Rust/Cargo（Rust 2021 edition）；
- 一个包含 `compile_commands.json` 的 C/C++ 项目；
- 需要 compiler facts 时安装 Clang/libclang；
- 需要 true CFG 时安装 CMake 3.20+、Ninja 和同一 major 的 LLVM/Clang development packages。

构建 Rust CLI 和 bundled collector：

```bash
cargo build --release --locked --bin compiler-graph-lab --bin clang-flow-dump
```

仓库包含两个 Rust binary，因此文档中的 `cargo run` 都显式指定 `--bin compiler-graph-lab`。

在安装了 LLVM/Clang 15 development packages 的 WSL/Linux 中构建 true-CFG sidecar：

```bash
cmake -S tools/clang-flow-dump-clang-tooling \
  -B target/wsl/clang-flow-dump-clang-tooling-build \
  -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DLLVM_DIR=/usr/lib/llvm-15/cmake \
  -DClang_DIR=/usr/lib/llvm-15/lib/cmake/clang \
  -DCLANG_FLOW_EXPECTED_LLVM_MAJOR=15
```

```bash
cmake --build target/wsl/clang-flow-dump-clang-tooling-build \
  --target clang-flow-dump-clang-tooling
```

按当前 CMake 配置，输出位于：

```text
target/wsl/clang-flow-dump-clang-tooling
```

### CLI 快速使用

先确认 compile database：

```bash
cargo run --release --bin compiler-graph-lab -- \
  discover \
  --project-root /path/to/project \
  --compdb /path/to/project/build/compile_commands.json
```

生成 source snapshot：

```bash
cargo run --release --bin compiler-graph-lab -- \
  snapshot \
  --project-root /path/to/project \
  --compdb /path/to/project/build/compile_commands.json \
  --out /path/to/output
```

推荐的 high-assurance 流程是 `verified-dump-flow-facts`。下面是从 Windows 调用已在 WSL 中构建的 sidecar 的示例：

```bash
cargo run --release --bin compiler-graph-lab -- \
  verified-dump-flow-facts \
  --project-root C:/path/to/project \
  --compdb C:/path/to/project/build/compile_commands.json \
  --out C:/path/to/output \
  --runner wsl \
  --wsl-tool-path /mnt/c/path/to/compiler-graph-lab/target/wsl/clang-flow-dump-clang-tooling
```

该命令先验证并清理每个 TU 的编译命令，再运行 flow collector，最后拒绝 synthetic CFG、缺失 CFG 绑定或失败 TU。compile database 中的路径必须对所选 runner 有意义。

| 命令 | 用途 |
|---|---|
| `discover` | 定位或检查 compilation database |
| `snapshot` | 生成 compiler-visible source snapshot |
| `dump-facts` | 输出 source、dependency、preprocessor、AST 和 diagnostic facts |
| `compare-scip` / `compare-facts-scip` | 检查 SCIP 覆盖情况 |
| `verify-compile-graph` | 验证并清理 compile commands |
| `dump-flow-facts` | 直接运行 flow collector |
| `verified-dump-flow-facts` | 组合 compile verification 与 flow quality gate |
| `build-program-graph` | 从 verified pipeline 输出构建规范化 Program Graph |
| `build-trace-graph` | 构建紧凑 Trace Graph |
| `trace-graph` | 对 Trace Graph 做受限前向/后向查询 |
| `validate-flow-benchmark` | 验证 benchmark schema、marker 和 oracle |
| `run-flow-benchmark` | 运行并评分人工真值 benchmark |

完整参数可查看：

```bash
cargo run --bin compiler-graph-lab -- --help
```

### 作为 Rust API 使用

当前 crate 没有发布到 crates.io。另一个 Rust 项目可以在本地使用 path dependency：

```toml
[dependencies]
compiler-graph-lab = { path = "../compiler-graph-lab" }
```

推荐入口是 verified flow pipeline：

```rust
use compiler_graph_lab::{
    run_verified_dump_flow_facts, VerifiedFlowRequest,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let request = VerifiedFlowRequest::for_wsl(
        "C:/path/to/project",
        "C:/path/to/project/build/compile_commands.json",
        "C:/path/to/output",
        "/mnt/c/path/to/compiler-graph-lab/target/wsl/clang-flow-dump-clang-tooling",
    );

    let output = run_verified_dump_flow_facts(&request)?;
    println!("{}", output.outputs.pipeline_manifest.display());
    Ok(())
}
```

这个 API 简化了 verified WSL 配置，但不会下载、内嵌或自动构建 LLVM/Clang sidecar。调用者仍需先构建匹配 compiler major 的 true-CFG collector。更底层的模块仍保持公开，供需要 source snapshot、raw facts、Program Graph 或 Trace Graph 的调用者使用。

审查结论：当前项目已经达到“开发者可 clone、按文档从源码构建、作为 path dependency 调用”的标准；尚未达到“一键安装、直接下载或无需外部工具链即可运行 true-CFG 分析”的发行产品标准。

### Benchmark v0.1.0

详见 [Flow Correctness Benchmark v0.1.0](BENCHMARK-v0.1.0.md)。当前结果：

- 26 / 26 case 可评分；
- strict case：23 / 26（88.46%）；
- adjusted case：26 / 26（100%）；
- summary checks：100%；
- call checks：100%；
- strict edge：37 TP / 5 FP / 0 FN；
- 两次完整运行的规范化语义差异：0。

Adjusted 100% 只表示当前 26-case oracle 的 adjusted 规则全部满足，不表示任意 C++ 程序已经完全解决。5 个 strict FP 仍作为明确的保守 parent/control/unknown-index 投影单独报告。

### 当前边界

- 分析是 may-flow，不是 path-sensitive；
- 默认是 open-world；`closed_program` 的目标闭包依赖完整 compile database/TU/DSO 假设；
- sidecar 与 compile database 的 compiler major 必须匹配；
- pointer arithmetic、placement `new`、`realloc`、union overlap、type-punning、escaped heap objects 等仍保守；
- member pointers、异常/析构以及更多 lambda/coroutine/template variants 尚未得到充分证明；
- 动态插件、DSO 和缺失 TU 会破坏 closed-program 假设；
- 当前虚调用候选尚未按 receiver 的精确动态类型完全裁剪。

### 开发与测试

不依赖 true-CFG sidecar 的 Rust 检查：

```bash
cargo fmt --all -- --check
```

```bash
cargo check --all-targets
```

```bash
cargo test
```

```bash
cargo clippy --all-targets --all-features
```

完整 true-CFG benchmark 默认标记为 ignored，需要先构建 sidecar 后显式运行：

```bash
cargo test --test true_cfg_accuracy \
  flow_correctness_suite_runs_with_true_cfg -- --ignored --exact
```

### 许可证

本项目自身源码采用 [Apache License 2.0](LICENSE)。Rust 依赖继续受各自许可证约束。LLVM/Clang 使用 **Apache-2.0 WITH LLVM-exception**；如果以后分发预编译 sidecar、LLVM/Clang libraries 或其他第三方二进制，需要同时遵守并随发行物提供对应的第三方许可证和 notices。

---

## English

### What this is

Compiler Graph Lab started as an **AI-written scratch experiment**: the goal was to inspect a C/C++ project from the compiler's actual view rather than by scanning files or text alone. Real use cases, failure analysis, and human-reviewed ground truth gradually expanded it into a research tool that can:

- read and verify `compile_commands.json`;
- discover compiler-visible project sources and headers;
- extract dependency, preprocessor, AST, diagnostic, CFG, and dataflow facts;
- solve interprocedural summaries, selected indirect/virtual calls, and returned-pointer propagation;
- build Program Graph and queryable Trace Graph artifacts;
- measure precision, recall, false positives, and false negatives against a human-reviewed C/C++ benchmark.

It remains a **compiler-graph and dataflow analysis laboratory**, not a claim of complete, sound, or production-grade analysis for arbitrary C++.

> **There are currently no prebuilt binaries, installers, or direct downloads. Clone the repository and build it from source. The crate is not published on crates.io.**

### Features

| Area | What it provides |
|---|---|
| Compile DB | Discovery, parsing, and normalization of `compile_commands.json` |
| Source snapshot | Compiler-confirmed project files, hashes, and owning TUs without copying source contents |
| Compiler facts | Dependency, preprocessor, AST declaration, and diagnostic facts |
| SCIP comparison | Source and definition coverage checks against SCIP |
| Compile verification | Sanitized compile commands and per-TU syntax/semantic verification |
| Flow facts | Real CFG, symbol occurrences, abstract locations, def-use, and flow edges |
| Interprocedural analysis | Recursive SCC solving, function summaries, call bindings, return dependencies, write effects, and returned points-to |
| Program/Trace Graph | Normalized program graphs, compact trace graphs, and bounded forward/backward queries |
| Ground-truth benchmark | Strict and adjusted scoring against reviewed required / allowed / forbidden truth |

### Two flow collectors

The repository contains two collectors with different guarantees:

1. **Rust/libclang collector**: Cargo builds `clang-flow-dump`. It is easy to start, but emits synthetic CFG scaffolding and conservative intraprocedural seed facts. It **cannot pass the verified true-CFG gate**.
2. **C++ Clang LibTooling collector**: located in `tools/clang-flow-dump-clang-tooling`. It uses `clang::CFG::buildCFG` and powers the current true-CFG, def-use, summary, and call-resolution pipeline. Build it separately with CMake, using an LLVM/Clang major that matches the compiler represented by the compilation database.

The currently verified benchmark environment is **WSL/Linux with LLVM/Clang 15**. Clang 15 is a tested configuration, not a permanent universal requirement. An LLVM 15 sidecar must not analyze a Clang 23 compilation database.

### Build from source

Base requirements:

- Rust/Cargo with Rust 2021 edition support;
- a C/C++ project with `compile_commands.json`;
- Clang/libclang for compiler fact collection;
- for true CFG: CMake 3.20+, Ninja, and matching LLVM/Clang development packages.

Build the Rust CLI and bundled collector:

```bash
cargo build --release --locked --bin compiler-graph-lab --bin clang-flow-dump
```

This repository contains two Rust binaries, so examples explicitly select `--bin compiler-graph-lab`.

Build the true-CFG sidecar in WSL/Linux with LLVM/Clang 15 development packages:

```bash
cmake -S tools/clang-flow-dump-clang-tooling \
  -B target/wsl/clang-flow-dump-clang-tooling-build \
  -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DLLVM_DIR=/usr/lib/llvm-15/cmake \
  -DClang_DIR=/usr/lib/llvm-15/lib/cmake/clang \
  -DCLANG_FLOW_EXPECTED_LLVM_MAJOR=15
```

```bash
cmake --build target/wsl/clang-flow-dump-clang-tooling-build \
  --target clang-flow-dump-clang-tooling
```

With the current CMake output setting, the executable is written to:

```text
target/wsl/clang-flow-dump-clang-tooling
```

### CLI quick start

Inspect a compilation database:

```bash
cargo run --release --bin compiler-graph-lab -- \
  discover \
  --project-root /path/to/project \
  --compdb /path/to/project/build/compile_commands.json
```

Create a source snapshot:

```bash
cargo run --release --bin compiler-graph-lab -- \
  snapshot \
  --project-root /path/to/project \
  --compdb /path/to/project/build/compile_commands.json \
  --out /path/to/output
```

The recommended high-assurance flow is `verified-dump-flow-facts`. This example invokes a sidecar built inside WSL from the Windows CLI:

```bash
cargo run --release --bin compiler-graph-lab -- \
  verified-dump-flow-facts \
  --project-root C:/path/to/project \
  --compdb C:/path/to/project/build/compile_commands.json \
  --out C:/path/to/output \
  --runner wsl \
  --wsl-tool-path /mnt/c/path/to/compiler-graph-lab/target/wsl/clang-flow-dump-clang-tooling
```

The command first verifies and sanitizes every TU command, then runs flow collection and rejects synthetic CFG, missing CFG bindings, or failed TUs. Paths embedded in the compilation database must be meaningful to the selected runner.

| Command | Purpose |
|---|---|
| `discover` | Locate or inspect a compilation database |
| `snapshot` | Build a compiler-visible source snapshot |
| `dump-facts` | Emit source, dependency, preprocessor, AST, and diagnostic facts |
| `compare-scip` / `compare-facts-scip` | Audit SCIP coverage |
| `verify-compile-graph` | Verify and sanitize compile commands |
| `dump-flow-facts` | Invoke a flow collector directly |
| `verified-dump-flow-facts` | Combine compile verification with the flow quality gate |
| `build-program-graph` | Build a normalized Program Graph from verified output |
| `build-trace-graph` | Build a compact Trace Graph |
| `trace-graph` | Run bounded forward or backward trace queries |
| `validate-flow-benchmark` | Validate benchmark schema, markers, and oracle |
| `run-flow-benchmark` | Execute and score the human-reviewed benchmark |

Show the complete CLI usage with:

```bash
cargo run --bin compiler-graph-lab -- --help
```

### Rust API

The crate is not published on crates.io. Another local Rust project can use a path dependency:

```toml
[dependencies]
compiler-graph-lab = { path = "../compiler-graph-lab" }
```

The recommended entry point is the verified flow pipeline:

```rust
use compiler_graph_lab::{
    run_verified_dump_flow_facts, VerifiedFlowRequest,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let request = VerifiedFlowRequest::for_wsl(
        "C:/path/to/project",
        "C:/path/to/project/build/compile_commands.json",
        "C:/path/to/output",
        "/mnt/c/path/to/compiler-graph-lab/target/wsl/clang-flow-dump-clang-tooling",
    );

    let output = run_verified_dump_flow_facts(&request)?;
    println!("{}", output.outputs.pipeline_manifest.display());
    Ok(())
}
```

This API simplifies verified WSL configuration. It does not download, embed, or build LLVM/Clang tooling. The caller must first build a true-CFG collector matching the compiler major. Lower-level modules remain public for callers that need source snapshots, raw facts, Program Graphs, or Trace Graphs.

Readiness verdict: the project now meets the standard of “clone, build from documented source, and call as a path dependency.” It is not yet a one-command installation or a true-CFG product that works without an external compiler toolchain.

### Benchmark v0.1.0

See [Flow Correctness Benchmark v0.1.0](BENCHMARK-v0.1.0.md). Current headline results:

- 26 / 26 cases scorable;
- strict cases: 23 / 26 (88.46%);
- adjusted cases: 26 / 26 (100%);
- summary checks: 100%;
- call checks: 100%;
- strict edges: 37 TP / 5 FP / 0 FN;
- normalized semantic differences across two complete runs: 0.

Adjusted 100% means that the current 26-case oracle is satisfied under its adjusted rules. It does not mean arbitrary C++ is fully solved. Five strict false positives remain explicitly reported as conservative parent/control/unknown-index projections.

### Current boundaries

- The analysis is may-flow, not path-sensitive.
- Open-world is the default; `closed_program` target closure depends on complete compile database/TU/DSO assumptions.
- The sidecar compiler major must match the compilation database compiler major.
- Pointer arithmetic, placement `new`, `realloc`, union overlap, type-punning, and escaped heap objects remain conservative.
- Member pointers, exception/destructor-sensitive flow, and more lambda/coroutine/template variants are not yet sufficiently proven.
- Dynamic plugins, DSOs, and missing TUs invalidate closed-program assumptions.
- Virtual candidates are not yet fully pruned using exact receiver dynamic types.

### Development and tests

Rust checks that do not require the true-CFG sidecar:

```bash
cargo fmt --all -- --check
```

```bash
cargo check --all-targets
```

```bash
cargo test
```

```bash
cargo clippy --all-targets --all-features
```

The full true-CFG benchmark is ignored by default and must be run explicitly after building the sidecar:

```bash
cargo test --test true_cfg_accuracy \
  flow_correctness_suite_runs_with_true_cfg -- --ignored --exact
```

### License

This project's own source is licensed under the [Apache License 2.0](LICENSE). Rust dependencies remain under their respective licenses. LLVM/Clang is licensed under **Apache-2.0 WITH LLVM-exception**. A future distribution containing prebuilt sidecars, LLVM/Clang libraries, or other third-party binaries must also include and comply with the corresponding third-party licenses and notices.
