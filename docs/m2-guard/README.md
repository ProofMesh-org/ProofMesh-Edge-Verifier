# 文本守卫与中心可信编译：复现与交接

代码在 `crates/pmev-arbiter/src/guard_v2/` 和 `crates/pmev-server/src/statement_compiler/`，
攻击样本和反例都写在各自的 `tests` 目录里。文本守卫只是前置过滤，不作为健全性依据。

## 注释与标识符

两种注释读取器必须对 `--` 和嵌套 `/- … -/` 的范围达成一致。检查标识符、百分号、
迟到的 `import` 和 `@[simp]` 时，注释替换为空格并保留换行，提交给 Lean 的源码仍保留原注释。
因此 `-- native 100%` 与 `alternative` 可以使用，正文中的 `native_decide`、`decide +native`、
`ofReduce*`、字符串、`include_str` 等仍受限。按 ASCII 标识符分段，点号后另起一个名称。
数字起头时先按 Lean 4.36 的进制、分隔符和科学计数法读取数值，再检查其后的名称。
例如 `0x1unsafe` 中的 `unsafe` 是独立关键字，`x1unsafe` 则是普通标识符。
草稿仅允许独立的 `sorry` 占位符。控制字符、不可见字符和保留名检查仍覆盖注释。
以上变更限于 `guard_v2`，不改变 Mode-M DAG 入口的独立扫描。
对照旧执行器时，注释和合法名称引起的判定差异须单独核对。

## 测试所需的外部工具

需要真实 Lean 的测试标了 `#[ignore]`，工具位置由环境变量给出。

| 变量 | 内容 | 获取方式 |
| --- | --- | --- |
| `PMEV_LEAN_BIN` | Lean 4.36.0 的 `lean` 可执行文件 | `elan toolchain install leanprover/lean4:v4.36.0` |
| `PMEV_LEAN_TOOLCHAIN` | 同一工具链的根目录，须含 `bin` 和 `lib` | 同上 |
| `PMEV_KPROOF_EXPORT` | `kproof-export` 可执行文件 | 在 `tools/kproof-export` 里运行 `lake build` |
| `PMEV_MATHLIB_PATH` | Mathlib 及其依赖的 `lib/lean` 目录，用系统的路径分隔符连接 | 在 Mathlib 里运行 `lake exe cache get` |

```
cargo test -p pmev-arbiter --lib guard_v2 -- --include-ignored
cargo test -p pmev-server --lib statement_compiler -- --include-ignored
```

第二条会把一份约 600 MB 的精简工具链复制到临时目录，用完删除。
Linux 上测试程序须在有 cgroup 委派的范围里运行：

```
cargo test -p pmev-server --lib --no-run
systemd-run --user --scope -p Delegate=yes --quiet <上一步输出的测试程序> statement_compiler --include-ignored --test-threads=1
```

## 实测记录（2026-12-25）

- 守卫：26 项全过，含真实 Lean 和 Mathlib，133.86 秒。
- 中心编译：Windows 13 项全过，145.09 秒；Linux（WSL）13 项全过，另有 2 项真实 Lean 全过，64.56 秒。
- 枚举 Mathlib 提交 `fc4f59e577feb1a4956671bc04ac18aaaf8cd842`（11125 个模块，1650 个 token）：
  会改变注释界限的 token 是 `/-!`、`/--`、`//`、`<-`、`</`、`D-`、`D/`、`\/`，守卫都已处理。
- 中心编译的变异测试：环境 ID、安装身份、参数移出缓存键，跳过 `.ir` 哈希或未列出 `.ir` 的检查，
  跳过导出工具目录、`.olean`、退出码检查，以及不归还并行名额，都有测试失败。
  大小上限、LRU、导出工具多读库、`LEAN_ABORT_ON_PANIC`、`lib/lean` 必须在清单里这 5 处没有得到结论。

## 守卫拦不住、必须靠内核和题面锁的样本

`guard_v2/lean_tests.rs` 的 `accepted_by_guard_and_lean_but_unsound` 收录了以下情形，守卫和 Lean 编译都会放行：
导入的模块跳过内核检查写入假定理、用宏改写等号、重定义 notation、劫持 `#print axioms`。
第一种由内核重放拒绝；改变题面含义的由中心自己编译题面、再经题面锁比较来发现。

## 与旧守卫的差分

`guard-diff` 用随机源码比较新旧守卫的裁决、类别、`detail`、组装文本和公理审计。
旧仓须放在本仓的同级目录，名字固定；放在本仓里面时 cargo 会误用本仓的工作区清单。

```
git clone https://github.com/ProofMesh-org/ProofMesh-Verifier.git ../pm-verifier-42d4ff0
git -C ../pm-verifier-42d4ff0 checkout 42d4ff0bc7aa659b01c1444ac1635a3ee281e582
git -C ../pm-verifier-42d4ff0 apply "$PWD/docs/m2-guard/guard-diff/old-pm-executor.patch"
cd docs/m2-guard/guard-diff && cargo run --release -- 1000000 77
```

补丁只改非 Linux 分支，让旧执行器记录要编译的文本并返回预设诊断，所以只能在 Windows 上运行。
输出里 `hardened` 是有意加固造成的差异，`old compiled=true` 表示旧版会放去编译；出现 `MISMATCH` 就是未解释的差异。
加入 `</`、`D-`、`D/` 之后，10 万例（种子 2026）没有 `MISMATCH`，加固 1176 例，其中旧版会放去编译的 377 例。
这些源码是随机拼出来的，比例不代表真实流量。

## 未启用的草稿：编译指定名字的模块

`compile_module.patch` 给 `CenterCompiler` 增加从文件编译任意模块、导入上游模块的能力，供 DAG 封口模块使用。
它只通过了 `cargo check`，没有测试，也没有合入。合入前要补测试，并核对产出的 `.olean` 与 worker 自编的是否逐字节一致。
