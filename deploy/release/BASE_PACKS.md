# 发布基座包

worker 只使用由足够多的密钥签名、且与信任根相符的 `.ltoc` 清单。正式发布由各持钥人在自己的离线机器上分别签名，
任何一台机器都不会同时拿到两把私钥。工具是 `pmev-pack`，它不进入 worker：

```sh
cargo build --release --locked -p pmev-cas --features publisher --bin pmev-pack --bin pmev-relocate
```

这里的密钥和信任根与 [worker 自动升级](README.md)用的是两套，不要共用同一把私钥。两者的私钥文件格式相同，
可以用同一个命令生成：`cargo run -q -p xtask -- release keygen --out 私钥文件`，再用 `pmev-pack public 私钥文件` 查看公钥。
密钥的保管要求见该文档的“密钥”一节。

所有输出文件必须事先不存在。同一份文档有三个阶段：`NAME.draft`（未签名）、`NAME.part`（含一把密钥的签名）、`NAME`（成品）。
前两种都通不过 worker 的验签，不能发布。

### 不编译 Rust，用 OpenSSL 离线生成基座密钥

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

   如果要在已发布的基座包（或其它兄弟包）之上单独打包扩展包，用 `--reserve` 传入已有包的输出目录或 `slots.txt`（可重复），
   底层会向 `pmev-relocate` 传递 `--reserve-slots` 锁定已有地址段而不写入扩展包自己的 `slots.txt`，保证 39-bit 地址池零碰撞：

   ```sh
   python deploy/scripts/cook_base_pack.py --lib …/ext/lib/lean --out EXT_OUT \
       --reserve BASE_OUT/slots.txt --pack-prefix ext-e1 \
       --relocator pmev-relocate --packer pmev-pack --epoch 1
   ```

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

## 硬件密钥

私钥不能导出时，用 `pmev-pack message 消息文件 草稿` 取出待签字节，由设备做普通 Ed25519 签名（不预先哈希），
再运行 `pmev-pack attach 输出目录 草稿 公钥 签名`，得到同样的 `.part` 文件。公钥和签名都是十六进制。
没有用真实的硬件密钥试过。

## 本地测试

`cook_base_pack.py --key 种子文件` 会当场签名并写入 `OUT/packs`，只供本地测试，不得用于正式发布。
测试密钥应临时生成，不放进仓库。
