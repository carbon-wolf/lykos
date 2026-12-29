# lykos（利控）

**lykos** 是一个单二进制、终端优先的机群运维工具，面向 NAT 后的 Windows / Linux 机器：提供远程命令执行与交互 Shell、支持断点续传与差量同步的文件传输（P2P UDP 直连 + 中继兜底）、SSH 风格端口转发（`-L`/`-R`/`-D`）、按需浏览器屏幕查看，以及内置三层确定性安全门禁与脱敏 JSONL 审计日志。

## 组件架构

| 二进制 | 目录 | 说明 |
|---|---|---|
| `lykohub` | `./lykohub` | 轻量控制面与 STUN/UDP 中继（~6MB，分角色 HMAC 鉴权、集中 JSONL 审计） |
| `lykod` | `./lykod` | 节点端 daemon（运行时 JSON 配置、标准启停、支持 `-read-only` 硬只读开关） |
| `lyko` | `./lyko` | 控制端 CLI 与交互式 REPL（三层安全门禁、`lyko.v1` JSON 契约、本地 JSONL 审计） |

## 快速构建

```bash
go build -trimpath -ldflags "-s -w" -o lykohub ./lykohub
go build -trimpath -ldflags "-s -w" -o lyko ./lyko
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o lykod.exe ./lykod
```

## 快速配置

源码中不包含任何硬编码凭据或服务器地址，全部通过配置文件、环境变量或命令行参数注入。

### 1. 启动 `lykohub`

```bash
./lykohub \
  -addr 0.0.0.0:8082 \
  -tls-cert /etc/lykohub/hub.crt \
  -tls-key /etc/lykohub/hub.key \
  -auth "<64位十六进制控制端密钥>" \
  -keysfile /etc/lykohub/keys \
  -allowfile /etc/lykohub/ctrl-allow \
  -stun 0.0.0.0:3478 \
  -audit /var/log/lykohub/audit.jsonl
```

内网无证书时可先用自签证书启动：

```bash
./lykohub -addr 0.0.0.0:8082 -tls-selfsign -tls-selfsign-out /etc/lykohub/hub.pem \
  -tls-host hub.example.com -keysfile /etc/lykohub/keys -stun 0.0.0.0:3478
```

控制面使用标准 TLS 1.3。`-tls-selfsign-out` 指定的证书（及同目录 `<path>.key` 私钥）会持久化并在重启后复用；省略该参数则只在内存中生成临时证书。未配置任何 TLS 参数时，`lykohub` 仅在回环地址允许明文 ws（并打印警告），非回环地址必须显式 `-allow-plaintext` 才会启动。`lyko` 与 `lykod` 默认用系统根证书校验 `wss://` 服务端，拒绝明文 `ws://`；私有 CA 或自签证书通过 `--ca-cert` 指定（`lyko generate` 会把当前 `--ca-cert` 写入生成的节点配置）；`--insecure` 仅用于显式调试（同时允许明文 ws，且不能与 `--ca-cert` 同时使用）。若前置 nginx/CDN，必须使用 L4 TCP 透传，不要在前置代理上终结 TLS。

`keysfile` 每行格式为 `<hexkey> <role> <label>`，支持的角色：
- `agent`：节点端（`lykod`）
- `ctrl`：完整权限控制端（`lyko`）
- `ctrl-ro`：只读控制端（`lykohub` 服务端直接拒绝一切变更操作）
- `both`：同时允许节点与控制端

### 2. 配置 `lyko`

创建 `~/.lykos/config.json`（或通过 `--config` / `LYKO_*` 环境变量 / 命令行参数覆盖）：

```json
{
  "urls": ["wss://hub.example.com:8082/ws"],
  "token": "<64位十六进制控制端密钥>",
  "stun": "hub.example.com:3478",
  "auditLog": "",
  "caCert": "/etc/lykos/hub.pem"
}
```

### 3. 接入 `lykod` 节点

在 `lykohub` 注册独立节点凭据并生成配置文件 `lykod-<label>.json`：

```bash
lyko generate --label lab-win-01 -a lab-win-01
```

在目标主机上启动：

```bash
lykod.exe -config lykod-lab-win-01.json

# 可选：启用节点端硬只读模式（拒绝 exec/shell/put/update/elevate）
lykod.exe -config lykod-lab-win-01.json -read-only
```

## 安全门禁与审计

所有 `exec` 命令（CLI、REPL、`watch --exec`）及高危维护操作（`update`、`stop`、`elevate`、`revoke`、`get --sync --delete`）均通过确定性三层词法门禁：

- **Tier 0（`allow`）**：仅限无重定向、无命令串联、无命令替换的严格只读命令（及纯只读管道），且不访问敏感凭据路径（如 `~/.ssh/*`、`.env`、`*.pem`、`/etc/shadow` 等），自动放行。
- **Tier 1（`confirm`，默认 Fail-Closed）**：写入操作、壳元字符（`&&`、`;`、`>`、`$()`）、解释器（`cmd`、`powershell`、`bash`、`python`）、敏感路径读取。交互终端会提示 `[y/N]` 确认；非交互或 `--json` 模式默认拒绝并返回退出码 `5`（`errorCode: "confirm_required"`），需人工复核后显式传入 `-y` / `--yes`。
- **Tier 2（`deny`）**：不可逆灾难性命令（`format`、`diskpart`、`rm -rf /`、`del /f /s /q`、`vssadmin delete shadows`、`shutdown`/`reboot` 等）永久拒绝，**即使传入 `--yes` 也不可绕过**，固定返回退出码 `5`（`errorCode: "denied"`）。

本地预检（不连接服务端）：

```bash
lyko gate-check "netstat -ano | findstr 443"
lyko gate-check --json "rm -rf /"
lyko exec --dry-run --json "systemctl restart nginx"
```

审计日志默认以自动脱敏的 JSONL 格式写入 `~/.lykos/audit.jsonl`（可用 `--audit-log off` 关闭），服务端通过 `-audit <path>` 集中落盘。

## `--json` 输出契约与退出码

所有 `--json` 输出顶层均包含 `"schema":"lyko.v1"` 与 `"ok":true|false`。

| 退出码 | 含义 | `errorCode` |
|---|---|---|
| `0` | 成功 | — |
| `1` | 远端或运行时失败 | `failed` |
| `2` | 参数用法或配置错误 | `usage` |
| `3` | 超时 | `timeout` |
| `4` | 无法连接 `lykohub` 或目标节点不在线 | `offline` |
| `5` | 安全门禁拒绝或未确认 | `denied` / `confirm_required` |

## 常用命令

```bash
lyko                                  # 进入交互式 REPL
lyko nodes                            # 列出在线节点
lyko exec -a node1 "ipconfig /all"    # Tier 0 自动放行
lyko exec -a node1 -y "net start svc" # Tier 1 显式确认
lyko ls -a node1 -r C:\logs
lyko get -a node1 --resume -z C:\data.bin ./
lyko put -a node1 -r --sync ./dist C:\app
lyko pf -a node1 -L 8080:127.0.0.1:80
lyko vnc -a node1 --view
lyko keys
lyko revoke -y node1
lyko stop -a node1 -y
```

## 许可

基于 **Apache-2.0** 协议开源，详见 [LICENSE](LICENSE)。
