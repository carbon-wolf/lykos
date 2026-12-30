# lykos（利控）

[![Go](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CGO](https://img.shields.io/badge/CGO-free-success.svg)](#快速构建)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20OpenWrt-0078D6)](#组件架构)
[![Docs](https://img.shields.io/badge/Docs-Security%20Model-informational)](docs/SECURITY_MODEL.md)

**lykos** 是一个单二进制、终端优先的机群运维工具，面向处于 NAT 之后的 Windows / Linux 机器：提供远程命令执行与交互 Shell、支持断点续传与差量同步的文件传输（P2P UDP 直连 + WSS 中继回退）、SSH 风格端口转发（`-L`/`-R`/`-D`）、按需浏览器屏幕查看，并内置三层安全门禁与脱敏 JSONL 审计日志。

## 特性一览

| 特性 | 说明 |
|---|---|
| 🤖 **AI 友好** | 所有命令支持 `--json` 输出与固定退出码；提供纯只读 MCP 接口，可接入 DeepSeek Harness 等 AI 助手执行安全排障 |
| 🖥️ **多端支持** | 单个 `lykohub` 统一管理 Windows、Linux 服务器、OpenWrt 软路由与工控机/边缘设备；`lyko` 支持 Windows / Linux / macOS |
| 🪶 **轻量部署** | 纯 Go、零 CGO，单二进制分发；`lykohub` 约 6MB，无数据库、无 Web 后台 |
| 🌐 **免组网访问** | 不依赖公网 IP 或虚拟网卡；UDP 打洞优先直连，失败自动回退 UDP / WSS 中继 |
| 📁 **文件传输** | P2P 直连优先，支持断点续传、压缩与差量同步，大文件流式读写不整文件载入内存 |
| 🔀 **端口转发** | 支持 `-L` / `-R` / `-D`（SOCKS5），一台路由接入即可访问其所在内网 |
| 🖼️ **看屏** | 在浏览器中查看 Windows 桌面并操作鼠标键盘 |
| 🛡️ **三层安全门禁** | 只读命令自动放行；写操作与不确定命令默认拦截并请求确认；当前命令行直接命中的高危命令永久拒绝，`--yes` 不可绕过（词法护栏，非持久 Shell 沙箱） |
| 🧾 **审计日志** | 控制端与 `lykohub` 分别记录脱敏 JSONL 审计日志 |
| 🔑 **分角色凭据** | `agent` / `ctrl` / `ctrl-ro` / `both`，支持按节点独立密钥与单条吊销 |

## 目录

- [组件架构](#组件架构)
- [快速构建](#快速构建)
- [快速配置](#快速配置)
- [安全门禁与审计](#安全门禁与审计)
- [JSON 输出与退出码](#json-输出与退出码)
- [常用命令](#常用命令)
- [文档与社区](#文档与社区)
- [许可](#许可)

## 组件架构

```mermaid
flowchart LR
    lyko["lyko · 控制端 CLI / REPL"]
    hub["lykohub · 控制面 / STUN / UDP 中继"]
    lykod["lykod · 节点端（Windows / Linux / OpenWrt）"]
    lyko <-->|"WSS · TLS 1.3"| hub
    lykod <-->|"WSS · TLS 1.3"| hub
    lyko <-.->|"P2P UDP · X25519 / HKDF / AES-GCM"| lykod
```

| 二进制 | 目录 | 说明 |
|---|---|---|
| `lykohub` | `./lykohub` | 轻量控制面与 STUN/UDP 中继：凭据管理、消息路由、集中审计 |
| `lykod` | `./lykod` | 节点端 daemon：读取运行时 JSON 配置，支持 `-read-only` 硬只读开关 |
| `lyko` | `./lyko` | 控制端 CLI 与交互式 REPL：三层安全门禁、统一 JSON 输出、本地审计 |

## 快速构建

```bash
go build -trimpath -ldflags "-s -w" -o lykohub ./lykohub
go build -trimpath -ldflags "-s -w" -o lyko ./lyko
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o lykod.exe ./lykod
```

> 纯 Go、零 CGO，支持向各目标平台交叉编译，产物为单个可执行文件。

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

内网暂无证书时，可先用自签证书启动：

```bash
./lykohub -addr 0.0.0.0:8082 -tls-selfsign -tls-selfsign-out /etc/lykohub/hub.pem \
  -tls-host hub.example.com -keysfile /etc/lykohub/keys -stun 0.0.0.0:3478
```

UDP 中继 `JOIN` 需要携带由 hub 经控制面签发的 2 分钟 HMAC 票据；签名密钥默认每次启动随机生成，也可用 `-relay-secret <hex>`（或环境变量 `LYKOHUB_RELAY_SECRET`，至少 16 字节）显式指定，单机部署无需配置。

控制面使用标准 TLS 1.3。`-tls-selfsign-out` 指定的证书（及同目录 `<path>.key` 私钥）会持久化并在重启后复用；省略该参数则仅在内存中生成临时证书。未配置任何 TLS 参数时，`lykohub` 仅允许在回环地址上以明文 ws 监听（并打印警告），监听其他地址必须显式传入 `-allow-plaintext`。

`lykohub -disable-shell` 会在服务端全局拒绝交互 Shell 消息（`shell_start`/`sin`/`shell_stop`），不影响受控 `exec`、文件传输与只读操作。

`lykohub` 通过 `-max-agents`（默认 1000）与 `-max-ctrls`（默认 128）限制并发节点/控制端连接（0 表示不限制），超限返回 HTTP 503；`GET /healthz` 返回最小存活状态（含停机中返回 503）；新连接鉴权和密钥列表均读取经校验的 `keysfile` 快照，不复用旧结果；外部轮换仍建议原子替换；收到 `SIGINT`/`SIGTERM` 时优雅停机，拒绝新连接并关闭在途连接。

`lyko` 与 `lykod` 默认使用系统根证书校验 `wss://` 服务端，拒绝明文 `ws://`；私有 CA 或自签证书通过 `--ca-cert` 指定（`lyko generate` 会把当前 `--ca-cert` 写入生成的节点配置）；`--insecure` 仅用于显式调试（同时允许明文 ws，且不能与 `--ca-cert` 同时使用）。若前置 nginx / CDN，必须使用 L4 TCP 透传，不要在前置代理上终结 TLS。

UDP 中继控制帧自 0.5.3 起升级：`JOIN` 为 54 字节（22 字节头 + 32 字节短期 HMAC 票据），旧版 22 字节 `JOIN` 会被新 hub 丢弃。
升级时请先升级 `lykohub`，再升级 `lyko`/`lykod`；混合版本下旧客户端走中继会等待约 3×5 秒超时后回退到 WSS，新客户端连旧 hub 约 5 秒后回退。

`keysfile` 每行格式为 `<hexkey> <role> <label>`，支持的角色：

| 角色 | 说明 |
|---|---|
| `agent` | 节点端（`lykod`）凭据 |
| `ctrl` | 完整权限控制端（`lyko`）凭据 |
| `ctrl-ro` | 只读控制端凭据：`lykohub` 直接拒绝所有变更操作 |
| `both` | 同时允许节点与控制端 |

### 2. 配置 `lyko`

创建 `~/.lykos/config.json`（或通过 `--config` / `LYKO_*` 环境变量 / 命令行参数覆盖）：

```json
{
  "urls": ["wss://hub.example.com:8082/ws"],
  "token": "<64位十六进制控制端密钥>",
  "stun": "hub.example.com:3478",
  "auditLog": "",
  "shellRecordDir": "",
  "caCert": "/etc/lykos/hub.pem"
}
```

`shellRecordDir` 是不安全 raw Shell 的本地会话录制目录（默认 `~/.lykos/sessions`），也可用 `--shell-record-dir` / `LYKO_SHELL_RECORD_DIR` 覆盖；无法确定用户目录且未显式配置时拒绝进入 raw Shell。

### 3. 接入 `lykod` 节点

在 `lykohub` 为节点注册独立凭据并生成配置文件 `lykod-<label>.json`：

```bash
lyko generate --label lab-win-01 -a lab-win-01
```

将配置与 `lykod` 部署到目标主机并启动：

```bash
lykod.exe -config lykod-lab-win-01.json

# 可选：节点端硬只读模式（拒绝 exec/shell/put/update/elevate）
lykod.exe -config lykod-lab-win-01.json -read-only

# 可选：只禁用 raw shell（拒绝 shell_start/sin，不影响受控 exec）
lykod.exe -config lykod-lab-win-01.json -no-shell
```

节点端 `-no-shell` 也可由配置项 `"allowShell": false` 或环境变量 `LYKOD_ALLOW_SHELL=false` 启用，仅拒绝 `shell_start`/`sin`，不影响受控 `exec` 与原生只读操作；`-read-only` 与 hub 的 `ctrl-ro` 仍然全禁。

## 安全门禁与审计

所有一次性 `exec` 命令（CLI、REPL、`watch --exec`）以及高危维护操作（`update`、`stop`、`elevate`、`revoke`、`get --sync --delete`）均经过三层安全门禁。REPL 的原始交互 Shell 不适用逐行门禁，另有独立准入边界，见下文。

| 层级 | 判定范围 | 处理方式 |
|---|---|---|
| **Tier 0 · `allow`** | 无重定向、无命令串联、无命令替换/`%` 展开的严格只读命令（含纯只读管道），且不访问敏感凭据路径（如 `~/.ssh/*`、`.env`、`*.pem`、`/etc/shadow` 等） | 自动放行 |
| **Tier 1 · `confirm`**（默认 Fail-Closed） | 写操作、壳元字符（`&&`、`;`、`>`、`$()`、`%VAR%`、cmd 语义下单引号内的运算符）、解释器调用（`cmd`、`powershell`、`bash`、`python`）、读取敏感路径等 | 交互终端提示 `[y/N]` 确认；非交互或 `--json` 模式默认拒绝（退出码 `5`，`confirm_required`），人工复核后需显式传入 `-y` / `--yes` |
| **Tier 2 · `deny`** | 当前被评估命令行直接命中的不可逆高危命令（`format`、`diskpart`、`rm -rf /`、`del /f /s /q`、`vssadmin delete shadows`、`shutdown`/`reboot` 等） | 永久拒绝，**即使传入 `--yes` 也不可绕过**（退出码 `5`，`denied`）；这是词法护栏，不是持久 Shell 状态/脚本的沙箱保证 |

`git` 与 `rg` 已整体移出 Tier 0；`uniq` 的输出文件参数，以及 `sort`/`more`/`findstr`/`find` 无显式文件且无管道输入的 stdin 消费形式，都会转 Tier 1。`netsh` 仅首个子命令为 `show` 才可能自动放行，并拒绝脚本开关。`ipconfig` 仅无参或 `/all`、`/allcompartments`、`/displaydns`、`/showclassid` 只读开关可自动放行（其他开关如 `/release6`、`/renew6`、`/setclassid` 转确认）；`ifconfig` 已移出 Tier 0，`file` 的选项与 `arp` 的非列表形式都需确认。

本地预检（不连接服务端）：

```bash
lyko gate-check "netstat -ano | findstr 443"
lyko gate-check --json "rm -rf /"
lyko exec --dry-run --json "systemctl restart nginx"
```

审计日志默认以自动脱敏的 JSONL 格式写入 `~/.lykos/audit.jsonl`（可用 `--audit-log off` 关闭），服务端通过 `-audit <path>` 集中落盘。

REPL 原始交互 Shell 默认禁用，只有真实交互 TTY（非管道、非机器输出）才能进入：必须显式执行 `shell --unsafe`（不再额外弹出 `Proceed? [y/N]` 确认，`--yes` 不能替代显式命令）。入场提示会明示“会话内没有逐行门禁、也没有续行/解释器沙箱、除本地 :quit/:clear 等控制命令外，输入按原始空白（含空行）直接发送并强制录制”。`--json` 与非交互调用永远不能触发 `shell_start`/`sin`；TTY 只证明连接到终端，不能区分人类与 PTY 驱动的自动化，硬禁需使用上述开关。会话内的逐行 Tier 1 确认以及续行/解释器正则拦截均已撤销；`raw shell` 不是安全沙箱，需要硬禁时请使用 `lykod -no-shell`、配置文件 `allowShell: false`、`lykohub -disable-shell` 或 `lykod -read-only`。控制端在进入前强制创建本地 JSONL 会话录制（默认 `~/.lykos/sessions`，可用 `--shell-record-dir` / `LYKO_SHELL_RECORD_DIR` / 配置项 `shellRecordDir` 指定），录制内容在落盘前按审计脱敏规则处理；无法确定用户目录且未显式配置、录制不可用则拒绝进入，录制失败立即终止会话并尝试发送 shell_stop；发送失败时也会尽力补发 shell_stop 以停止远端 Shell，发送/停止失败都会记入审计错误。类 Unix 上新建录制目录为 0700、文件为 0600，已有录制目录若对组/其他用户开放则拒绝进入；Windows 上 Go 不设置或校验 DACL，录制继承目标目录 ACL，自定义目录必须由部署者确认仅授权账户可访问。录制事件为 `session_start`/`input`/`output`/`session_end`，包含触发密钥与令牌脱敏规则的输入输出片段，仍应按敏感数据保护。成功进入写 `action=shell_open`/`decision=unsafe_flag` 审计；逐行下发以 `repl-shell` 来源、`gateTier=raw`、`gateRule=unsafe-raw`、`decision=unsafe_send` 记录，并带 `session` 与 `recording`；正常或异常关闭写 `shell_close`，关闭失败写 `shell_close`/`error`；与当前 `shellID` 匹配的 `err` 会关闭会话与录制器，旧会话消息丢弃。

## JSON 输出与退出码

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

## 文档与社区

- [安全模型](docs/SECURITY_MODEL.md) — 信任边界、传输加密、门禁、已知限制
- [安全策略](SECURITY.md) — 漏洞报告渠道与范围
- [贡献指南](CONTRIBUTING.md) — 开发环境、约定与 PR 流程
- 问题反馈：[Issue 模板](https://github.com/carbon-wolf/lykos/issues/new/choose) · [Pull Request 模板](.github/PULL_REQUEST_TEMPLATE.md)

## 许可

基于 **Apache-2.0** 协议开源，详见 [LICENSE](LICENSE)。
