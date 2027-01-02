# lykos（利控）

[![Go](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CGO](https://img.shields.io/badge/CGO-free-success.svg)](#快速构建)
[![Platform](https://img.shields.io/badge/Agent-Windows-0078D6)](#组件架构)
[![Docs](https://img.shields.io/badge/Docs-Security%20Model-informational)](docs/SECURITY_MODEL.md)

**lykos** 是一个单二进制、终端优先的机群运维工具，面向处于 NAT 之后的 Windows 节点：提供远程命令执行与交互 Shell、支持断点续传与差量同步的文件传输（P2P UDP 直连 + WSS 中继回退）、SSH 风格端口转发（`-L`/`-R`/`-D`）、按需浏览器屏幕查看，并内置三层安全门禁与脱敏 JSONL 审计日志。

## 特性一览

| 特性 | 说明 |
|---|---|
| **脚本集成** | 控制端提供 `--json` 和固定退出码。当前版本不提供 MCP 服务。 |
| **平台支持** | `lykod` 节点支持 Windows，`lykohub` 支持 Windows / Linux，`lyko` 支持 Windows / Linux / macOS。 |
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
    lykod["lykod · 节点端（Windows）"]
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

需要独立设备凭据、静态分组、按节点授权和在线吊销时，请先看[严格注册表 v1](docs/REGISTRY.md)。该模式需显式配置，支持受限的诊断、单文件读取和同步命令。下文使用兼容模式。两种凭据配置不能混用。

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

`-allowfile` 仅按实际 TCP 对端地址判定控制端来源，不信任未经受信入口核实的 `X-Real-IP`/`X-Forwarded-For`；显式传入 `-allowfile` 但文件缺失、不可读、为空或全为非法规则时拒绝启动，未显式配置时的缺省缺失保持兼容。`keysfile` 的增删在同一进程内串行原子提交（同目录唯一临时文件、写后同步/关闭/替换，失败清理并保留原文件）；外部轮换仍需原子替换。`addkey` 拒绝与静态 `-auth` 或文件内 `ctrl`/`ctrl-ro`/`both` 管理凭据重合的节点密钥。

`lyko` 与 `lykod` 默认使用系统根证书校验 `wss://` 服务端，拒绝明文 `ws://`；私有 CA 或自签证书通过 `--ca-cert` 指定（`lyko generate` 会把当前 `--ca-cert` 写入生成的节点配置）；`--insecure` 仅用于显式调试（同时允许明文 ws，且不能与 `--ca-cert` 同时使用）。若前置 nginx / CDN，必须使用 L4 TCP 透传，不要在前置代理上终结 TLS。

UDP 中继控制帧自 0.5.3 起升级：`JOIN` 为 54 字节（22 字节头 + 32 字节短期 HMAC 票据），旧版 22 字节 `JOIN` 会被新 hub 丢弃。
升级时请先升级 `lykohub`，再升级 `lyko`/`lykod`；混合版本下旧客户端走中继会等待约 3×5 秒超时后回退到 WSS，新客户端连旧 hub 约 5 秒后回退。

N1 的 WSS 上传/同步契约同样要求**先升级 `lykohub`**，再升级节点与控制端：旧 hub 不识别上传流的后续 `fchunk`/`fend`，会导致 WSS 上传失败。新控制端连接旧节点时，续传缺少可信前缀摘要、`get -r --sync --delete` 缺少完整清单证明，均按 fail-closed 拒绝；普通非续传上传/下载仍兼容。旧控制端连接新节点时，续传缺少期望整文件摘要会被拒绝，普通上传可完成后由节点返回真实摘要供旧端比对。混合版本窗口内请勿执行会删除本地文件的同步操作。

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

`generate` 为节点独立随机生成 agent key，不复用控制端 `--tok`、环境变量或配置中的 token，也不会把控制端 `--user`/`--pass` 写入节点配置；若节点接入确需独立 HTTP Basic，可显式传 `--node-user`/`--node-pass`（仅写入节点配置）。默认配置文件名由本地 `--label` 清洗后生成，不信任 hub 回传标签中的路径分隔符。注册回执超时/断线或注册后写盘失败会报告可能残留的登记 label/前缀与人工核查撤销步骤，不自动按模糊前缀撤销。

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

CLI 的 `--dry-run` 仅支持 `exec`/`run`（`gate-check` 本身即本地预检，可直接使用或显式加 `--dry-run`）；其它子命令和别名传入返回用法错误 `2`，在配置加载、拨号、写文件或创建审计前拒绝。`exec --dry-run` 的 Tier 1 仍返回 `ok=true`、退出 `0` 与 `gate.tier=confirm` 供人工复核，不等同于授权；真实非交互未确认仍返回 `confirm_required`、退出 `5`。已进入 REPL 后，本地 `--dry-run` 由统一命令 intent 校验在分发前拒绝并提示改用独立 CLI（不退出 REPL 进程，不产生业务帧、文件变更、后台任务或成功审计）；REPL 同样拒绝未知/不支持的本地选项与缺值、非法值。`exec` 首个位置参数或 `--` 之后整体原样属于远端命令正文，不按本地选项扫描；raw shell 保持既定独立边界，不叠加逐行门禁。

**PowerShell 多行预检**。含 JSON、引号或 `$` 的内容可以用单引号 here-string 传给 `--stdin`。下面两次调用都只做本地预检，示例中的 JSON 是命令正文的一部分。

```powershell
& {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $payload = @'
echo {"text":"你好 'A B'"}
  echo $value
'@
    $check = $payload | .\lyko.exe --json gate-check --stdin | ConvertFrom-Json
    $dry = $payload | .\lyko.exe --json exec --dry-run --stdin | ConvertFrom-Json
    $check.gate.tier
    $check.gate.cmd -ceq $payload
    $dry.gate.cmd -ceq $payload
}
```

预期依次为 `confirm`、`True`、`True`。先检查本地 `$payload` 中的引号和变量，再比较 `ConvertFrom-Json` 解码后的 `gate.cmd`（命中脱敏规则的字段会被遮盖）。预检只检查门禁，无法验证目标端解释器是否接受这段语法。不要把未脱敏的凭据放进样例。

`exec`、`run` 和 `gate-check` 的 `--stdin` 最多读取 1 MiB UTF-8 文本，按原始字节计算，含 BOM 和管道换行。去掉开头一个 UTF-8 BOM 和末尾一个 LF 或 CRLF，保留正文缩进、引号和内部换行。超限、空白、无效 UTF-8、NUL 或同时提供命令参数均在本地返回用法错误（退出码 `2`），不会执行截断的命令。


REPL 与 CLI 共用命令名/选项别名与规范名，但 REPL 本地选项解析有以下可观察变化：非 `exec` 命令的本地选项在首个位置参数之后仍会被识别，直到 `--` 截断为止（例如 `get remote local --resume` 会启用续传，`ls . --recursive` 会递归列出，`--relay/--urelay/--timeout` 等命令表内选项同样生效）；以 `-` 开头的路径或文本必须放在 `--` 之后（如 `get -- -remote-file local`），否则会被当作本地选项拒绝。`--relay` 与 `--urelay` 同时传入会在拨号前以用法错误拒绝；`--relay` 全程只走 WSS 中继，不进入 UDP/STUN、不复用已有 P2P 链路；`--urelay` 跳过直连并仅复用/建立 `udp-relay` 链路：新链路先用只读 `ping`/`pong` 确认节点是否具备“仅中继”能力（旧节点缺该能力时在派发业务前明确失败，不静默换路）；能力确认后握手只完成身份确认，不收集/交换候选、不查询 STUN、不执行直连打洞，仅等待中继票据并 JoinRelay。限速、`--tar` 等只支持 WSS 的组合会在结果 `mode`、`p2pNote` 或 `pathNote` 中明确实际 WSS 路径，不借此扩大数据可见范围。REPL 的 `get`/`put`（含 `--bg`、`get --sync --delete` 与 `put -r`）在启动前创建批准对象，冻结实际节点、连接实例/代次、动作、源目标、选项与同步删除计划；后台任务使用冻结目标且不读取变化后的当前目标，切换节点（`use`/自动切换）、重连或计划/选项变化会使原批准失效，并阻止任何新的文件派发（含首个 P2P/WSS 派发）、后续只读 `stat`/baseline snapshot 与 P2P→WSS fallback（已进入飞行中的单次尝试可按冻结旧目标结束）。`put -r` 的树级批准在远端枚举/派发前校验，并为每个文件派生共享冻结连接/目标 epoch/节点的子批准；`put -r` 目录上传拒绝以符号链接/重解析点作为本地根或遍历条目、拒绝非普通文件，遍历/元数据错误在派发前整体失败（零业务帧，较旧行为收紧）；`put -r --tar` 的 `tarPut` 当前只做派发前树级校验，流内尚无分块批准钩子，作为后续统一项保留。

执行与任务结果区分请求是否发出、取消是否被确认及远端终态：排队/写权等待/发送/回执共享同一有限截止，耗尽后不再发新请求；未知任务状态不视为终态、也不确认取消。节点 `lykod` 新实现只在进程真正终止后回报终态；但旧版 `3374274` 节点的 `job_kill` 会先写 `killed` 再尝试结束进程。新控制端对 `job_kill` 的首个非 “already …” `killed` 弱回执保守处理为未确认并在剩余预算内轮询，预算耗尽返回退出码 `3` + 结果未知；`job_poll`/`jobLog` 的 `killed` 仍只能按协议终态展示，新旧节点线上无法区分，混跑时可能提前显示 `killed`，需升级节点或人工核对，不能仅据此声称进程树已停止。

`get -r --sync --delete` 必须显式指定非当前目录的本地根，先读取带完整性证明的递归清单、核对每个远端文件长度与摘要并生成跨进程确定的变更计划，再由门禁确认绑定远端根、实际本地根与计划摘要（计划摘要只覆盖版本/根/远端快照/条目，连接代次与目标 epoch 作为独立绑定字段在入口、首次删除屏障与每项删除前复核）。计划保留全部应存在文件（含原本一致的跳过项）。首次删除前会用新取得的完整远端清单复核计划覆盖全集，并逐项核对本地所有应保留文件（跳过项与本次已下载项）的存在、类型、长度与摘要；清单漏项/多项、保留项缺失或变化、绑定失效、无法核对或清单不完整都会整批拒删并要求重新规划；本地计划外新文件不纳入删除且原样保留。下载并校验任一文件失败、路径大小写冲突、符号链接/重解析点、计划后两端内容变化、旧节点缺少清单证明，也都不会删除；只有传输与复查通过后才逐项删除计划内且本地大小/摘要/mtime 未变化的文件。删除任一项失败、文件变化、取消或绑定失效会立即停止后续删除，准确报告 planned/deleted/failed/notDone 与停止项（已不存在项计 notDone 且不调用删除，重跑幂等），不自动重跑；`--tar` 不与删除联用。

审计日志默认以自动脱敏的 JSONL 格式写入 `~/.lykos/audit.jsonl`（可用 `--audit-log off` 关闭），服务端通过 `-audit <path>` 集中落盘。`lyko`、`lykohub`、错误 JSON/stderr 与会话录制共用同一组脱敏规则（覆盖 Basic、URL userinfo、PEM 私钥块、带引号口令及常见 token；流式录制对有界跨 chunk 内容做缓冲脱敏）；审计写盘/短写/关闭失败会输出可观测告警。撤销目标按操作类型生成展示副本：纯 hex 或含长 hex 段的完整/前缀密钥只显示短前缀或在展示中遮盖，实际 `revoke` 请求仍向 hub 发送精确原文以保留匹配语义；`hub` 审计独立执行同样保护，不依赖客户端预处理。raw shell、含长 hex 的撤销命令与普通敏感行不进入持久化历史；加载历史时不改写旧文件，只过滤敏感/raw 项以免重放。既有 1000 行历史上限的轮转在超限时会重写文件并只保留最近 1000 条原始行，窗口内的旧敏感行仍保留在磁盘上但不会进入内存历史或 Ctrl-R 回放。

**交互终端模式**　`shell --unsafe` 在本机终端支持原始输入且节点声明兼容时自动选择 PTY。Windows 节点通过系统 ConPTY（Windows 10 1809 / Server 2019 起）支持终端缩放和 UTF-8 输出，旧版节点保留逐行模式。Linux 控制端兼容 `litenode/0.5.0` 及以上的终端协议，Linux 节点仍属本地原型。版本声明仅用于选择交互方式。

- `shell --unsafe --line` 固定使用逐行模式，可用 `:quit` 返回。
- `shell --unsafe --pty` 强制请求 PTY，条件不足时拒绝。Ctrl-] 在本地退出并请求远端停止。Ctrl-C、Tab 和方向键交给远端，窗口尺寸随本地变化更新。PTY 下 `:quit` 也会发往远端。
- PTY 录制和审计只保存输入事件及固定占位符。输出仍按共享规则脱敏，远端回显和屏幕内容可能含敏感数据。仅连接可信节点，远端终端控制序列会直接作用于本机终端。

REPL 原始交互 Shell 默认禁用，只有真实交互 TTY（非管道、非机器输出）才能进入：必须显式执行 `shell --unsafe`（不再额外弹出 `Proceed? [y/N]` 确认，`--yes` 不能替代显式命令）。入场提示会明示“会话内没有逐行门禁、也没有续行/解释器沙箱、逐行模式中除本地 :quit/:clear 等控制命令外，输入按原始空白（含空行）直接发送并强制录制”。`--json` 与非交互调用永远不能触发 `shell_start`/`sin`；TTY 只证明连接到终端，不能区分人类与 PTY 驱动的自动化，硬禁需使用上述开关。会话内的逐行 Tier 1 确认以及续行/解释器正则拦截均已撤销；`raw shell` 不是安全沙箱，需要硬禁时请使用 `lykod -no-shell`、配置文件 `allowShell: false`、`lykohub -disable-shell` 或 `lykod -read-only`。控制端在进入前强制创建本地 JSONL 会话录制（默认 `~/.lykos/sessions`，可用 `--shell-record-dir` / `LYKO_SHELL_RECORD_DIR` / 配置项 `shellRecordDir` 指定），录制内容在落盘前按审计脱敏规则处理；无法确定用户目录且未显式配置、录制不可用则拒绝进入，录制失败立即终止会话并尝试发送 shell_stop；发送失败时也会尽力补发 shell_stop 以停止远端 Shell，发送/停止失败都会记入审计错误。类 Unix 上新建录制目录为 0700、文件为 0600，已有录制目录若对组/其他用户开放则拒绝进入；Windows 上 Go 不设置或校验 DACL，录制继承目标目录 ACL，自定义目录必须由部署者确认仅授权账户可访问。录制事件为 `session_start`/`input`/`output`/`session_end`，包含触发密钥与令牌脱敏规则的输入输出片段，仍应按敏感数据保护。成功进入写 `action=shell_open`/`decision=unsafe_flag` 审计；逐行下发以 `repl-shell` 来源、`gateTier=raw`、`gateRule=unsafe-raw`、`decision=unsafe_send` 记录，并带 `session` 与 `recording`；正常或异常关闭写 `shell_close`，关闭失败写 `shell_close`/`error`；与当前 `shellID` 匹配的 `err` 会关闭会话与录制器，旧会话消息丢弃。

REPL 的流式 `exec` 对标准输出与标准错误各自保留最多 1 MiB（与 CLI 默认上限一致）：超过上限的输出不会继续展示，且 REPL 当前没有 `truncated` 字段或首次截断提示；需要机器可读的 `truncated` 标志或落盘结果时，请使用独立 CLI 的 `--json` 输出或 `joblog`。REPL 与原 CLI 文档中列出的全局连接/输出/审计选项（如 `--config`、`--url`/`--tok`、`--ca-cert`、`--audit-log`、`--json`/`--text`、`--timeout`、`--max`、`--yes` 等）对所有命令保持兼容，命令专属选项仍只在其对应命令生效。`--relay`/`--urelay` 是 `get`/`put`（含 `download`/`upload` 别名）等传输命令专属选项：旧版 CLI 的 `takeFlag` 对任意命令接受它们（仅设置全局传输开关，对非传输命令无效），现在对 `nodes`/`stat`/`exec` 等非传输命令传入会按不支持的选项以用法错误 `2` 拒绝；脚本与自动化请仅对传输命令传入，不要把它们当作全局标志。

## 文件和任务的异常处理

- 仅开放 TCP 443 时，可将 Hub 的 WSS 入口设在该端口，控制端和节点主动出站连接。文件传输使用 `--relay` 走 WSS，数据经过 Hub。无需开放节点入站端口。前置代理只做四层透传，由 Hub 终结 TLS。UDP 直连和 UDP 中继需要另行验证网络可达性。
- Windows 节点的 `ls` 结果超过单帧上限（2 MiB）时，请分目录列出。该请求会明确失败，不会把截断的清单作为完整结果。
- raw shell 会话输出队列上限为 4096 条或 32 MiB，达到任一上限后无法入队会报告输出不完整、退出状态未知。请先核对远端状态，避免重复执行。

递归传输的清单、分文件传输、远端时间戳写入和 Tar 提交共享本次执行的超时预算。超时不会回滚已提交文件。`sync --delete` 在每项删除前复核文件哈希，并再次核对剩余时间、连接和目标是否仍与批准时一致。断线或切换目标后应重新生成计划并确认。

控制端断开时，Hub 会尝试通知原节点停止交互终端。Windows 行模式收到停止通知后会尝试终止整个进程树，失败时记录警告。清理通知不代表已收到进程退出回执，重连不会恢复该终端或重放旧输入。

- 单文件下载从预查到最终替换共享截止时间。只有明确的瞬时网络失败允许自动换路。上传结果为 `unknown` 时先核实目标状态，不要直接重试。
- 节点下线、观察到同名节点重新上线或切换 REPL 目标后，请重新确认原操作。同一秒内发生且控制端未观察到下线的重连，仍可能无法区分。
- `joblog` 按两个输出流的独立偏移读取，节点每流只保留前 1 MiB。检查 `truncated` 判断输出是否完整。先更新 Hub，再更新控制端和节点。旧控制端不会读取第二页。

## N1.1 底层一致性

N1.1 将影响数据与安全的决定收敛到单一实现：CLI/REPL 共用 `intent.go` 的命令/选项/路径策略校验并冻结批准对象；控制连接所有写者统一经 `operation.go` 的写权令牌与显式预算（持有连接代次/写失败通知），订阅先登记再发送、满队列显式失败、迟到帧不复活；同步/异步命令共用 `exec_state.go` 事件归并与取消/终态规则；WSS/P2P 文件上传只由 `transfer.go` + `put_orchestrator.go` 判断事实、是否唯一换路与提交结论，未知/校验失败/目标冲突/已派发后一律不盲重放；两端普通文件接收统一使用 `common/file_commit.go` 的独占暂存、全量 SHA 与起始/提交前快照校验、按目标串行提交与不先删目标；目录删除只经 `getTreeSyncDelete`，先完成保留集复核再逐项删除、失败即停。由于现有 P2P `file` 信令没有独立回执序号，生产 UDP 连接池的跨操作复用默认禁用（每传新握手/打洞，损失交 N1.5 评估）；交互流使用独立有界订阅，`watch` 在节点快照出现缺口时报告失败。CLI 保留全局 `takeFlag` 兼容解析。

## JSON 输出与退出码

所有 `--json` 输出顶层均包含 `"schema":"lyko.v1"` 与 `"ok":true|false`。

| 退出码 | 含义 | `errorCode` |
|---|---|---|
| `0` | 成功 | — |
| `1` | 远端或运行时失败 | `failed` |
| `2` | 参数用法或配置错误 | `usage` |
| `3` | 超时（取消是否确认见结果字段；未确认时禁止自动重试未知变更） | `timeout` |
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
