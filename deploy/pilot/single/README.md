# 单题试点

Linux，在仓库根目录运行。实例只监听 127.0.0.1。约定一个受信任的小组共用一个 Bearer 令牌。示例是连续三个自然数乘积被 6 整除。

## 构建与本地验收

```sh
cd deploy/pilot
tar -cf - single/Dockerfile single/service.py consecutive/run.py |
  docker build -f single/Dockerfile -t pm-single:pilot -
cd ../..
export PMEV_TOOLCHAIN=/path/to/lean-4.36.0-linux
(cd tools/kproof-export && PATH="$PMEV_TOOLCHAIN/bin:$PATH" lake build)
TEST_IMAGE=pm-single:pilot bash deploy/pilot/single/check.sh
```

需要 Python 3.11+、Rust 1.88+、Git 和空闲端口 18725。省略 TEST_IMAGE 时直接运行 Python。测试将临时副本中的 PMEV FinalReviewer 接到回环测试队列，只接受仓内固定示例。使用真实 Lean 编译、冻结题面、官方内核重放和测试密钥签名。不会启动正式调度器和沙箱 worker。成功时输出四行 passed、请求编号、回执摘要。仅在可信源码上运行。

## 接入已授权的 PMEV 试点中心

在能访问中心的 Linux 机器上准备权限为 0600 的 /etc/pm-single.env，每行一个不带引号的 KEY=value。只放 PM_VERIFY_BIND（私网 IP:端口）、PM_VERIFY_ENVIRONMENT、PM_VERIFY_SUBMIT_TOKEN、PM_VERIFY_RECEIPT_KEY、可选 PM_VERIFY_RECEIPT_KEY_ID，以及独立随机 SERVICE_TOKEN（至少 24 位）。不要把中心环境文件整份挂入容器。

```sh
mkdir -p single-data
python3 -B deploy/pilot/single/example.py root >single-data/root.json
chmod 444 single-data/root.json
docker run -d --name pm-single-demo --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --env-file /etc/pm-single.env -e INSTANCE=demo -e PORT=8725 \
  -e STATE=/data/state.json -e PROBLEM=/data/root.json \
  -v "$PWD/single-data:/data" pm-single:pilot
export SERVICE_TOKEN="$(sed -n 's/^SERVICE_TOKEN=//p' /etc/pm-single.env)"
python3 -B deploy/pilot/single/example.py
unset SERVICE_TOKEN
```

用普通用户启动。每个实例使用独立目录、端口和 INSTANCE。替换 root.json 的 name 和 statement 即可换题。示例客户端只提交原样题。移除容器用 `docker rm -f pm-single-demo`，保留目录可恢复进度。

所有请求带 Authorization: Bearer 与令牌。POST 使用 JSON。按顺序调用以下接口。

- POST /split 提交 `{"parts":[{"name":"step","statement":"(n : Nat) : n = n","parents":[]}],"parents":["step"]}`。按依赖顺序列出子题，外层 parents 指根题依赖。一次锁定。
- POST /publish 提交 `{}`，一次发布全部题面。
- POST /solve 提交 `{"name":"step","proof":"rfl"}`，proof 只写 by 后面的策略。父题全部 passed 才能提交。失败可重新提交。
- GET /status 轮询并验签，goals 中根题为 passed 才算完成。503 时重试，服务不会用无效回执解锁后继。
