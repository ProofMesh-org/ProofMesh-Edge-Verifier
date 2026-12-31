# 发布 pmev-worker

worker 只安装满足以下条件的新版本：清单由足够多的发布密钥签名、未过期、序号递增、版本不降级，
全部文件的大小和 SHA-256 与清单一致。签名工具是 `cargo run -p xtask -- release`，与 worker 共用同一份
格式和验签代码（`crates/pmev-worker/src/self_updater/signed.rs`），自身不会进入 worker。

下文把 `cargo run -q -p xtask -- release` 简写为 `rel`。所有输出文件必须事先不存在。

## 密钥

| 密钥 | 数量与门限 | 用途 | 存放 |
|---|---|---|---|
| 根密钥 | 3 把，门限 2 | 只签信任根：首版、轮换、续期 | 三个人或三处离线介质，平时不用 |
| 发布密钥 | 至少 2 把，门限 2 | 签每次发布和续签的清单 | 各签名人的离线机器 |

- 每把密钥由持有人在自己的离线机器上生成。不要集中生成再分发。
- 私钥不得进入仓库、CI、聊天或 agent 会话。工具会拒绝写进 Git 工作区，但拦不住事后复制。
- 私钥文件没有口令保护，请放在加密的介质上，并各留一份离线备份。
- 丢失的根密钥多于 1 把就无法再轮换，已安装的 worker 只能重装。

### 用 OpenSSL 离线生成密钥

从仓库根目录执行，使用支持 Ed25519 的 OpenSSL 3。以下以根密钥 A 为例，请将输出路径换成自己独占的加密目录（须已存在且位于 Git 工作区外）。发布密钥持有人另选文件名，例如 `release-p.key`。根密钥、发布密钥和基座包密钥须分别生成。

Linux / WSL（Bash、GNU coreutils）：

```bash
bash deploy/scripts/pmev-keygen.sh /media/key/root-a.key
```

Windows（PowerShell 7.4+、NTFS，openssl.exe 在 PATH 中）：

```powershell
./deploy/scripts/pmev-keygen.ps1 'E:\keys\root-a.key'
```

只把标准输出的 64 位十六进制公钥交给负责人。后续 `rel sign --key` 使用本机实际私钥路径。

## 首版信任根（只做一次）

```sh
rel root --root-key A --root-key B --root-key C --root-threshold 2 \
         --release-key P --release-key Q --release-threshold 2 --valid-days 730 --out root.draft
rel sign --key root-a.key --in root.draft --out root.a     # 在 A 的机器上
rel sign --key root-b.key --in root.draft --out root.b     # 在 B 的机器上
rel merge --in root.a --in root.b --out root1.json
```

签名前工具会显示全部内容和内容 SHA-256。签名人要另走一条渠道（电话、当面）核对公钥和该哈希，再输入 `yes`。
`root1.json` 不含秘密，但以后每次发布都要用，应妥善保存。

## 发布一个版本

1. 构建时写入首版信任根。没有写入的构建会拒绝自动升级，签名工具也会拒收这样的制品。

   ```sh
   export PMEV_UPDATE_ROOT_JSON="$(rel embed --root root1.json)"
   cargo build --release --locked -p pmev-worker --target x86_64-unknown-linux-musl
   ```

2. 把制品上传到带版本号、以后不再改动的 HTTPS 地址，再生成清单。首次发布用 `--first`，
   以后用 `--previous` 指向线上当前的更新源，序号会自动加一。

   ```sh
   rel manifest --embedded root1.json --previous feed.json --version 0.2.0 \
       --artifact x86_64-unknown-linux-musl=本地文件=https://…/v0.2.0/pmev-worker \
       --component x86_64-unknown-linux-musl=kproof-export=4.36.0=本地文件=https://…/v0.2.0/kproof-export \
       --out m.draft
   ```

   `--component` 是随 worker 一起安装的附件，见下节。没有 `kproof-export` 的平台只能接草稿任务。

3. 发布密钥持有人各自 `sign`，再 `merge`。签名前应自行构建，或用其他途径核对制品的 SHA-256。

4. 组装并检查，然后替换线上的 `feed.json`。

   ```sh
   rel assemble --embedded root1.json --previous feed.json --manifest m.signed --out feed.new.json
   rel check --embedded root1.json --feed feed.new.json
   ```

   先上传制品，后替换更新源。更新源应设短缓存或 `Cache-Control: no-cache`。

5. 生成填好版本、地址和 SHA-256 的安装脚本。仓库里的模板保持空值，模板本身不会安装任何东西。

   ```sh
   rel installer --embedded root1.json --feed feed.new.json \
       --template deploy/scripts/install_home_worker.sh --out install_home_worker.sh
   ```

   **Linux x86-64 试点**。先用 `readelf --version-info` 分别查验 worker 与导出器。0.4.0 对应的两个制品中最高的 glibc 符号版本是 2.39。为这一组使用带版本检查的模板，替换上面的生成步骤。

   ```sh
   sed 's/^readonly MIN_GLIBC_X86_64=""$/readonly MIN_GLIBC_X86_64="2.39"/' \
       deploy/scripts/install_home_worker.sh >pilot-template.sh
   grep -Fx 'readonly MIN_GLIBC_X86_64="2.39"' pilot-template.sh || exit 1
   rel installer --embedded root1.json --feed feed.new.json \
       --template pilot-template.sh --out install_home_worker.sh
   bash -n install_home_worker.sh
   ```

   试点保持 0.3.0 的 `--proxy http://127.0.0.1:7890` 用法。安装过程使用该代理，安装用户服务时另写 `~/.config/systemd/user/pmev-worker.service.d/proxy.conf`。服务默认对回环地址和 `proofmesh.goldbach.tech` 直连。重装时省略参数会保留已有代理，`--no-service` 不写服务配置。不要通过参数传入代理口令。通用模板、其他架构和手工指定的制品不继承本次试点的 glibc 要求。

   只发布自愿升级版时，将制品、安装脚本、配置样例、签名清单和校验和上传至独立的 GitHub 预发布版本，保持现有自动更新源和 Latest 不变。发布后逐个下载核对校验和，再次验证清单签名并检查原自动更新源的摘要。

   脚本没有签名，用户对它的信任来自下载它的 HTTPS 站点。

   如本次提供 WSL2 恢复工具，把同一源码版本的 `deploy/scripts/Repair-PmevWslSession.ps1` 单独列入预发布附件，保留 UTF-8 BOM。用 `sha256sum deploy/scripts/Repair-PmevWslSession.ps1` 计算实际交付文件的 SHA-256，在可信发布页给出完整摘要和[检查步骤](../../docs/worker/wsl-session.md)。发布前用 Windows PowerShell 5.1 和 pwsh 分别运行 `crates/pmev-worker/tests/repair_wsl_session.ps1`，并复核下载文件摘要。此附件不进自动更新源，安装器不会下载或自动执行它。

## 随附的 kproof-export

正式档任务需要 `tools/kproof-export` 构建出的导出程序（约 120 MB）。它与 worker 写在同一份签名清单里，
任何一个文件的哈希不符，整次升级都放弃。

- 每个目标平台要用对应平台构建的程序。Linux 上它依赖 glibc，即使 worker 是 musl 静态链接的。
- 清单里的 Lean 版本必须是构建它的版本。工具只核对文件是不是该平台的程序，核对不了 Lean 版本。
- worker 把它装在 `<程序目录>/pmev-worker.components/<worker 的 SHA-256>/kproof-export/`，启动时按自己的
  哈希查找，所以换掉或换回 worker 时附件同步切换。用户不需要填写 `kproof_export` 配置；填了则以配置为准，
  只用于开发。
- 同一版本不能只换附件，请发布新版本号。已经带附件的平台，后续版本不能去掉它。
- 换用新的 Lean 版本时，还没装好对应工具链的节点会暂时只接草稿任务，不会退回旧版。请提前通知。
- 附件丢失或损坏时，worker 在下次检查更新时自动补装。
- 预加载钩子已编译进 worker，不需要单独打包。若以后有新的附件，在 `xtask/src/release.rs` 的
  `COMPONENT_ROLES` 中登记角色名即可，清单格式和自升级器不用改。

下载可以续传，服务器应支持 `Range`；不支持时每次都要从头下载。磁盘空间不足时不会开始下载。

清单格式是 v2。只含单个文件的 v1 从未正式发布过，worker 读到时会明确拒绝。

`bash deploy/release/e2e.sh` 用临时密钥走一遍全部流程，改动签名工具、清单格式或安装脚本后应运行。


## 到期与续签

清单默认 30 天有效，最长 90 天。过期后 worker 照常工作，但不再升级；这样可以避免有人用旧清单把节点
长期扣在有漏洞的版本上。没有新版本时也要续签：

```sh
rel renew --embedded root1.json --previous feed.json --out m.draft     # 内容不变，序号加一
```

每天运行一次 `rel check --embedded root1.json --feed feed.json`，它不需要私钥，可以放在 CI。
退出码 0 为正常；3 为即将到期（清单 14 天内，信任根 60 天内，可用 `--warn-days`、`--root-warn-days` 调整）；
1 为已失效或不合格。

## 轮换密钥

```sh
rel root --previous root1.json --root-key … --release-key … … --out root2.draft
```

版本号自动加一。新根要同时达到旧根和新根各自的根密钥门限，所以新旧持有人都要签。之后用
`rel manifest` 或 `rel renew` 重新生成清单，并在该命令和 `assemble` 中加 `--root root2.json`。

- 更新源要一直带着首版之后的全部信任根，旧 worker 才能逐版跟上。最多 32 个。
- 发布密钥泄露：立即轮换，去掉该公钥。已跟上新根的 worker 不再接受旧密钥。
- 一把根密钥泄露：用另外两把轮换掉它。
- 不要让信任根过期。安装包内置的首版根可以过期，但更新源里的最新根必须有效。

## 出错的版本

worker 在新版自检失败、没有确认正常，或做不了旧版能做的事时会自动退回，并且不再尝试该版本。已经发出的坏版本不能用旧版本号覆盖，
也不能降级；请修复后发布更高的版本号。

## 混合版本验收

在 Linux 或 WSL2 上以具备用户级 systemd 和委派 cgroup 的普通用户运行。按[试点手册](../../docs/PRIVATE_R2.md)配置 `PMEV_TEST_LEAN`、`PMEV_KPROOF_EXPORT` 和 `PMEV_REPLAY`。传入已校验的程序绝对路径。最后一项可选，也可追加多版旧 worker。

```bash
bash deploy/release/compat.sh \
  /path/previous/pmev-server /path/previous/pmev-worker \
  /path/candidate/pmev-server /path/candidate/pmev-worker \
  /path/older/pmev-worker
```

脚本用临时状态目录和回环身份服务分别检查旧版基线、两种升级顺序、新版同跑、私有对象传输及数据库来回切换。依赖包和提交结果均经过实际进程。对象存储由测试服务模拟。丢失用例、测试过滤后未执行、误用同一版程序均视为失败。正式发布前另跑 [Host 联调](../../docs/HOST_E2E.md) 和真实目标桶的隔离验收，再决定是否启用 R2。
