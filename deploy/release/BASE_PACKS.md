# 发布基座包

worker 只使用由足够多的密钥签名、且与信任根相符的 `.ltoc` 清单。正式发布由各持钥人在自己的离线机器上分别签名，
任何一台机器都不会同时拿到两把私钥。工具是 `pmev-pack`，它不进入 worker：

```sh
cargo build --release --locked -p pmev-cas --features publisher --bin pmev-pack --bin pmev-relocate
```

基座包与 [worker 自动升级](README.md#密钥) 使用独立的密钥和信任根。请按下节生成基座密钥，勿跨用途复用。已有私钥可用 `pmev-pack public 私钥文件` 查看公钥。

所有输出文件必须事先不存在。同一份文档有三个阶段：`NAME.draft`（未签名）、`NAME.part`（含一把密钥的签名）、`NAME`（成品）。
前两种都通不过 worker 的验签，不能发布。

## 用 OpenSSL 离线生成基座密钥

在仓库根目录执行，输出目录须位于 Git 工作区外且仅自己可写。使用支持 Ed25519 的 OpenSSL 3。成功时标准输出只有 64 位十六进制公钥。私钥是明文，勿上传或开启调试跟踪。每位持钥人独立生成并保管，脚本不修改信任根。

Linux / WSL（Bash、GNU coreutils，建议使用 Linux 家目录）：

```bash
mkdir -p ~/.pmev/keys
chmod 700 ~/.pmev/keys
bash deploy/scripts/pmev-keygen.sh ~/.pmev/keys/base.key
```

Windows（PowerShell 7.4+、NTFS，openssl.exe 在 PATH 中）：

```powershell
New-Item -ItemType Directory -Force "$HOME/.pmev/keys" | Out-Null
./deploy/scripts/pmev-keygen.ps1 "$HOME/.pmev/keys/base.key"
```

脚本拒绝覆盖。Windows 版为新文件设置仅当前用户的 ACL，非 Windows 的 pwsh 调用 Bash 版。签包仍使用上面的 pmev-pack。可运行 `bash deploy/scripts/test-keygen.sh`（另需 Python 3）或 `pwsh -File deploy/scripts/test-keygen.ps1`，PATH 中有 pmev-pack 时还会交叉检查公钥。

## 信任根

建议用 3 把基座密钥，门限 2。

```sh
pmev-pack root root1.draft 1 2 2 base=公钥A base=公钥B base=公钥C
pmev-pack sign root-a.key from-a root1.draft     # 在 A 的机器上，得到 from-a/root1.part
pmev-pack sign root-b.key from-b root1.draft     # 在 B 的机器上
pmev-pack merge roots - from-a from-b            # 得到 roots/root1；- 表示首版，没有上一版
```

- 三个数字依次是版本、基座门限、扩展门限。扩展密钥用 `extension=公钥` 加入，只能签不含保留命名空间的包。
- 基座密钥也计入扩展门限。扩展门限设为 1 时，任何一把基座密钥都能单独签发扩展包；没有扩展密钥时，工具要求两个门限相等。
- 输出中的 JSON 就是 worker 与中心配置里的 `pack_trust_root`。它不含秘密，但必须经可信途径写入配置。
- 轮转：版本号加 1 重新生成草稿，新旧持钥人都签，再运行 `pmev-pack merge roots roots/root1 from-…`。
  结果要同时达到旧根和新根的基座门限。

## 发布一批包

1. 打包。不带 `--key` 时只生成草稿，放在 `OUT/packs.draft`：

   ```sh
   python deploy/scripts/cook_base_pack.py --lib …/lib/lean --out OUT \
       --relocator pmev-relocate --packer pmev-pack --epoch 7
   ```

   **只打包 Mathlib、由矿机另行加载 Lean 标准库时**，用 `--reserve-lib` 指定目标矿机对应的工具链库目录。
   普通编译可能在地址重叠时仍能通过，但读取编译快照时会失败。打包器从库文件头和长度取得要避开的地址，
   不会把工具链文件或它们的地址表写进新包。以下示例假设本机 Lean 和目标矿机使用同一套工具链。

   ```sh
   python deploy/scripts/cook_base_pack.py --lib …/mathlib/lib/lean --out MATH_OUT \
       --reserve-lib "$(lean --print-prefix)/lib/lean" \
       --relocator pmev-relocate --packer pmev-pack --epoch 8
   ```

   每次打包都要覆盖该制品的所有目标平台，为每套单独加载的工具链各传一次 `--reserve-lib`，使用完整、固定的本地副本。
   各库与打包输入的 Lean 版本、提交和格式标志须一致。省略此参数时沿用旧的分配方式。

   新建或迁移时，用 `--reserve` 逐一传入所有共存包对应版本的输出目录或 `slots.txt`。同批分出的多个包共用一张表，只传一次。
   这些地址不能移动。若已与工具链重叠，先重建有冲突的包，再用更新后的表做扩展。

   ```sh
   python deploy/scripts/cook_base_pack.py --lib …/ext/lib/lean --out EXT_OUT \
       --reserve MATH_OUT/slots.txt --reserve-lib "$(lean --print-prefix)/lib/lean" \
       --pack-prefix ext-e1 \
       --relocator pmev-relocate --packer pmev-pack --epoch 1
   ```

   例如，将上面的扩展包迁移到同时支持 Linux 和 Windows 的布局，并保留基座和另一个兄弟包。
   用 `--previous` 指定本包上次的输出目录或槽位表。仍放得下的组可沿用旧地址，若只与工具链冲突则换地址。

   ```sh
   python deploy/scripts/cook_base_pack.py --lib …/ext/lib/lean --out EXT_NEW \
       --previous EXT_OUT --reserve MATH_OUT/slots.txt --reserve SIBLING_OUT \
       --reserve-lib linux/lib/lean --reserve-lib windows/lib/lean \
       --pack-prefix ext-e2 --relocator pmev-relocate --packer pmev-pack --epoch 2
   ```

   在发布记录中列出各目标平台、架构、Lean 版本、提交、工具链制品摘要和库目录，保存本包及所有共存包的版本与
   `slots.txt` 的 SHA-256。槽位表和清单无法还原预留目录集合。升级或回滚时按版本核对整套表，重建的包须重新签名、核验。

2. 把 `*.ltoc.draft` 交给各持钥人。每人在离线机器上签名：

   ```sh
   pmev-pack sign base-a.key from-a drafts
   ```

   工具会列出每个包的 toolchain、epoch、模块数、`.lcas` 的大小与 bao root、内容哈希，最后一行是全部文档的合并哈希。
   签名人经另一条渠道（电话、当面）核对合并哈希，再输入 `yes`。哈希只能证明大家签的是同一份内容；
   要确认内容本身正确，至少一位签名人应自行从源码重做第 1 步并比较合并哈希。

3. 合并。任何一份签名不足、重复、来自信任根以外的密钥或内容不同，都不会写出文件：

   ```sh
   pmev-pack merge release roots/root1 from-a from-b
   ```

   输出最后一行的合并哈希应与签名时相同。

4. 把 `release/*.ltoc` 与 `OUT/packs.draft` 中的 `.lcas`、`.obao`、`packs.tsv` 放到同一目录，发布前按 worker 的步骤完整检查一遍：

   ```sh
   pmev-pack unpack 目录 临时输出目录 2 公钥A 公钥B 公钥C
   ```

   对同一份解包结果，逐套核对目标工具链和共存包，确认新包与它们的地址重叠数均为零。

## 硬件密钥

私钥不能导出时，用 `pmev-pack message 消息文件 草稿` 取出待签字节，由设备做普通 Ed25519 签名（不预先哈希），
再运行 `pmev-pack attach 输出目录 草稿 公钥 签名`，得到同样的 `.part` 文件。公钥和签名都是十六进制。
没有用真实的硬件密钥试过。

## 本地测试

`cook_base_pack.py --key 种子文件` 会当场签名并写入 `OUT/packs`，只供本地测试，不得用于正式发布。
测试密钥应临时生成，不放进仓库。
