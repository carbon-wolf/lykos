# lykos 安全模型

本文说明 lykos 各组件的信任边界、已实现的防护措施以及当前版本尚未覆盖的范围。

## 组件与信任边界

```
lyko（控制端）  ──TLS 1.3 (WSS)──  lykohub（控制面）  ──TLS 1.3 (WSS)──  lykod（节点端）
       │                                  │                                   │
       └────────── P2P UDP（打洞 / UDP 中继），仅使用 Go 标准库加密算法（X25519 / HKDF / AES-GCM） ──────────┘
```

- **控制面（`lykohub`）**：负责鉴权、路由、STUN/UDP 中继与集中审计。hub 能看到经它转发的全部控制信令（含 P2P 握手消息，但看不到 P2P 媒体/文件数据的明文）。
- **控制端（`lyko`）**：本地执行三层安全门禁并写本地审计日志。控制端凭据（`ctrl`）权限较大，应妥善保管。
- **节点端（`lykod`）**：在目标主机上执行命令与文件操作。`-read-only` 提供节点侧硬只读限制。
- **部署者**：负责主机安全、密钥分发、TLS 证书管理、防火墙与反向代理配置。

## 传输安全

### 控制面（WSS）

- 仅支持 TLS 1.3（Go 标准库 `crypto/tls`）
- 客户端默认使用系统根证书校验服务端证书；`--ca-cert` 用指定的 PEM（私有 CA 或自签证书）替换根池；`--insecure` 仅用于显式调试，且与 `--ca-cert` 互斥。
- 客户端默认拒绝明文 `ws://`；只有显式 `--insecure` 才允许。
- `lykohub` 未配置 TLS 时：回环地址允许明文 ws（打印警告）；非回环地址必须显式 `-allow-plaintext`，否则拒绝启动。
- 自签模式（`-tls-selfsign`）生成“私有 CA + 服务器叶证书”（叶证书 1 年、CA 5 年）；`-tls-selfsign-out` 持久化证书与 `<path>.key` 私钥并在重启时复用，加载时校验有效期与 SAN 覆盖。
- **反向代理**：若前置 nginx/CDN，必须使用 L4 TCP 透传；在代理层终结 TLS 会使代理到 hub 的流量失去加密保护。
- `http.Server` 设置 `ReadHeaderTimeout=10s`、`IdleTimeout=60s`、`MaxHeaderBytes=64KB`；WebSocket 升级后 `SetReadLimit(2MB)`。

### 路由隔离

- **操作代际隔离**：控制端请求 ID 与节点侧操作 ID 分离。hub 为每次操作分配永不复用的内部 ID 转发给节点，节点回包按内部 ID 定向投递并恢复控制端原始 ID；控制端同名 ID 被另一控制端复用时仍直接拒绝。路由释放（超时、淘汰、断线）后，旧操作迟到的数据/终态帧携带旧内部 ID，只会被丢弃，不会投递给复用同名 ID 的新控制端，也不会释放新路由。
- 节点回包（`out`/`eout`/`fchunk`/`vframe`/`pfdata` 等）只定向投递给发起方，不会广播给其他在线控制端；仅 `agents` 节点列表等 hub 自身生成的全局消息会广播给所有控制端。
- `shell`、`pf`（含反向监听派生的子连接）、`vnc`、`p2p`、`exec` 与文件传输等长生命周期会话单独登记，普通请求使用较短闲置 TTL；子连接路由随父路由级联释放，子连接流量续期父路由。
- 会话内后续消息（`sin`/`shell_stop`、`vin`、`pfdata`/`pfend`/`pf ack`/`pf rstop`、`vnc stop/refresh`、`p2p` 握手后续、`kill` 等）必须命中已登记、属于自己且路由类型匹配的活动路由（shell / VNC / pf / p2p / exec），不能凭猜测的 ID 新建归属；这类消息携带空 ID 一律拒绝。VNC 输入（`vin`）必须携带当前会话 ID，旧客户端省略 ID 时由 hub 仅在其名下存在唯一活动 VNC 会话时补全（同一控制端发起新的 `vnc start` 时会先释放其旧 VNC 路由，使旧会话不再可达）；`vnc stop/refresh` 同样要求命中自己的 VNC 会话路由；`lykod` 对 `vin`/`stop` 校验会话 ID，并在同一临界区内比较并摘除当前 VNC 会话，旧会话的 `stop` 不影响之后 `start` 的新会话。
- `pf` 反向监听派生的子连接由 hub 分配子连接令牌。正向 `pf rstop` 之外，父监听路由因 TTL 过期、配额淘汰、控制端断线被隐式移除时，hub 同样在锁外排队向节点发送 `pf rstop` 关闭监听 socket；子路由被删除（父路由 `rstop`/TTL/配额淘汰/控制端断线级联，或子路由自身过期）时发送 `pfend rst` 关闭节点侧已接受的子连接。通知按批发送（每批 256 条，剩余由后续 flush/定时器继续），避免一次级联数千子连接打满节点 out 队列触发慢消费者断开；只有成功绑定且父路由确为有效反向监听时，才把 `rconn` 转发给控制端并把 `Path` 替换为令牌；节点侧子连接 ID 不出现在控制端。绑定失败（重复、超长、父路由失效、空 `Path` 等）时不转发 `rconn`，并向节点发送 `pfend rst` 关闭未绑定的子连接；向控制端投递 `rconn` 时若属主连接发送失败，同样删除子路由并向节点发送 `pfend rst`。节点回发的子连接 `open`/`ack`/`pfdata`/`pfend` 按令牌定向投递，控制端后续消息再翻译回节点侧子连接 ID。`lykod` 的 `handle` 同时分发 `T="pf"` 与 `T="pfend"` 到 `handlePf`，两者携带 `Cmd="rst"`/`"eof"` 都会关闭对应子连接。
- 控制端消息的节点在线确认与路由登记在同一锁区间内完成，消息编码与写队列投递在锁外执行（避免慢连接阻塞全局路由表）；节点发送失败时重新加锁，仅回滚本次新建且仍为当前映射的路由并向发起方返回明确错误，不留下悬空路由；复用既有路由的类型升级与 `pfListen` 标记在投递前生效（节点快速回包能按升级后的类型正确判定终态），发送失败时按快照恢复原类型/标记/TTL；新 `vnc start` 释放旧 VNC 路由的破坏性副作用仍延迟到发送成功后执行。复用已有路由 ID 时校验路由类型兼容（普通请求可升级为流，但不同类型如 shell 与 PF、VNC 与 PF 之间冲突拒绝），只有 PF 路由能设置反向监听标记。
- 终态消息（`exit`/`fend`/`shell_exit`/`pfend`/`pf rstop`/`vnc stop`/`p2p stop` 等）以及单次请求终态应答（`ls`/`stat`/`jobs`/`job`/`job_data`/`sysinfo`/`clip`/`pong`/`p2p diag`、`msg ok`、`err`、`pf open` 失败）会立即释放对应路由；`chtimes` 等无回包消息不携带 ID，不建路由。超过单控制端路由上限（4096）时按创建顺序淘汰该控制端最早创建的条目（而非按 TTL 或永久拒绝新请求）；控制端/节点断开清理其全部相关路由。
- 路由键的 Agent ID（256 字节）、请求 ID（128 字节）与 pf 子连接 ID（256 字节）均有长度上限，防止只读凭据用超长 ID 消耗内存。

### 鉴权

- 请求头 `X-CT-Token` 为一次性 HMAC-SHA256 令牌：`<unix 秒>-<随机 nonce>-<HMAC(key, "ts-nonce")>`，300 秒有效窗口，hub 侧维护 nonce 防重放缓存。
- `X-CT-Role` 声明角色（`agent` / `ctrl`）；服务端使用 `-keysfile` 中对应角色的密钥校验（`agent` / `ctrl` / `ctrl-ro` / `both`），`-auth` 为仅限 ctrl 的静态密钥。
- `lykohub` 在 WebSocket 升级前按角色预占并发连接名额（`-max-agents` 默认 1000、`-max-ctrls` 默认 128，0 表示不限制），超限返回 HTTP 503 并写 `conn_reject` 审计；`/healthz` 仅返回最小存活状态，不暴露节点数量或凭据信息，停机期间返回 503；密钥列表和新连接鉴权分别读取当前 `keysfile` 快照，不复用旧结果；加载时核对打开的文件与当前路径，不一致时有限重试，仍无法确认则拒绝文件凭据；收到 `SIGINT`/`SIGTERM` 时拒绝新连接、关闭在途连接并最多等待两秒完成 WebSocket 清理；清理完成后同步当前审计文件，超时或同步失败会写入 stderr。审计写入失败也写入 stderr，不会阻断请求处理。
- `ctrl-ro` 密钥与节点端 `-read-only` 共用 `common.ReadOnlyAllowed` 的 **fail-closed 只读白名单**：仅放行 `list`/`keys`/`ctrl`、`ping`/`hello_ack`、`get`/`ls`/`stat`/`tar`、`jobs`/`job_poll`/`job_data`/`sysinfo`、剪贴板**读取**（`clip` 的操作类型在 `D` 字段，仅 `D="get"` 放行，`D="set"` 及其他值拒绝）、`p2p` 诊断/停止/下载（`init`/`file` 仅 `Msg="get"`，`confirm`/`cand`/`relay` 只推进已有会话）。所有未列入的类型（含未知消息）一律视为变更并被拒绝：`exec`/`shell`、`put`/`fchunk`/`fend`/`chtimes`、`pf` 全部命令、`pfdata`、`pfend`、`vnc`/`vin`、`screenshot`、`kill`/`job_kill`、`update`/`elevate`/`bye`、`addkey`/`revoke` 等；`ctrl-ro` 被拒消息不转发给节点并回 `err`，`lykod -read-only` 在调用任何处理器前同步回 `err`（不发起 `net.Dial`/`net.Listen`/截屏/pf 入队）。
- `-allowfile` 可用 CIDR 限制控制端来源地址。

### P2P 数据面

- 两端各生成临时 X25519 密钥对，公钥经已认证的 TLS 控制面交换。
- 握手消息带版本字节（当前 `0x02`），旧版对端会被拒绝，不会静默派生出不同密钥。
- 密钥派生使用 `crypto/hkdf`（HKDF-SHA256），salt 为由固定前缀与两端公钥算出的握手摘要，产出双向 AES-256-GCM 密钥、打洞探测 HMAC 密钥以及双向密钥确认 MAC。
- 发起方收到响应方消息时立即校验确认 MAC，响应方收到发起方确认后握手才就绪；`HandshakeReady()` 之前拒绝收发加密帧。
- 每个 UDP 帧使用由 `(tid, seq, type)` 决定的独立 nonce；`tid` 与 ACK 计数器到上限后永久锁死，不会回绕复用 nonce。
- UDP 中继服务器只转发密文，不参与密钥派生。
- UDP 中继 `JOIN` 必须携带由 `lykohub` 用 `relaySecret`（`-relay-secret` / `LYKOHUB_RELAY_SECRET`，未配置时启动随机生成）签发的短期 HMAC 票据（有效期 2 分钟，绑定 room 与 side，经已认证 TLS 控制面的 `p2p` 信令下发）；伪造、过期、篡改或错绑 room/side 的 `JOIN` 直接丢弃。中继另有限制：最多 512 个房间、按来源 IP 控制报文限速、单房间与全局带宽令牌桶（超限丢弃）。

## 安全门禁（`lyko`）

所有一次性 `exec`（CLI、REPL、`watch --exec`）以及高危维护操作（`update`、`stop`、`elevate`、`revoke`、`get --sync --delete`）均经过三层安全门禁。REPL 的原始交互 Shell 不适用逐行门禁，另有独立准入边界，见“原始交互 Shell（raw shell）边界”。

- **Tier 0 `allow`**：严格只读命令或纯只读管道，无重定向、命令串联、命令替换、`%` 展开，且不访问敏感凭据路径。
- **Tier 1 `confirm`**（默认 Fail-Closed）：写操作、壳元字符（`&&`、`;`、`>`、`$()`、`%VAR%`、cmd 语义下单引号内的运算符）、解释器调用、敏感路径读取等。交互终端提示确认；非交互或 `--json` 默认拒绝（退出码 5，`confirm_required`），需人工复核后显式 `-y`。
- **Tier 2 `deny`**：当前被评估命令行直接命中灾难性命令模式（格式化/清盘、删除根目录、破坏引导或卷影副本、关机重启等）时永久拒绝，`--yes` 不可绕过。这是词法护栏，不是对持久 Shell 状态/脚本的沙箱保证。

`git` 与 `rg` 整体移出 Tier 0（选项面过宽，存在写文件/执行外部程序路径）；需要时由 Tier 1 确认。Tier 0 中 `uniq` 拒绝输出文件参数；`sort`/`more`/`findstr`/`find` 在没有显式文件且没有管道输入时转确认；`netsh` 仅首个子命令为 `show` 且拒绝脚本开关；`ipconfig` 只允许无参或只读开关 `/all`、`/allcompartments`、`/displaydns`、`/showclassid`（可带适配器名），其他以 `/` 开头的开关（包括 `/release6`、`/renew6`、`/setclassid`）一律转确认；`ifconfig` 整体移出 Tier 0；`file` 任何 `-` 选项转确认；`arp` 只允许 `-a`/`-n`/`-an` 且至多一个目标 IP。`echo`/`grep` 等其他只读项继续由既有守卫约束。

敏感路径匹配（如 `~/.ssh/*`、`.env`、`*.pem`、`/etc/shadow` 等）会至少降级为 Tier 1。

门禁在控制端本地执行；hub 不解析任意 shell 命令，只按消息类型校验角色（如 `ctrl-ro`）。因此控制端凭据与节点端 `-read-only` 是配套的纵深防线。

## 原始交互 Shell（raw shell）边界

REPL 原始交互 Shell 是显式标为不安全的有状态入口，**不纳入逐行三层门禁**；三层门禁只用于上述一次性 `exec` 等入口。其安全边界与配套审计如下：

- **限制为真实交互 TTY**：只有 stdin 与 stdout 都是真实交互 TTY（`term.IsTerminal`）且非 `--json` 时才能进入；管道、重定向、非交互调用与机器输出不能触发 `shell_start`/`sin`。TTY 只证明连接到终端设备，不代表操作者是人类；PTY 驱动的自动化仍可能满足该检查，硬禁必须依赖 `-no-shell`/`-disable-shell`/`-read-only`。
- **显式入场**：必须执行 `shell --unsafe` 才能进入，不再额外弹出 `Proceed? [y/N]` 确认，`--yes` 不能替代显式命令。入场警告明示无逐行门禁、无续行/解释器沙箱、会话强制录制。提示符为 `unsafe-sh>`。
- **入场后无逐行拦截**：撤销 Tier 1 逐行弹窗、单引号/`%` 的 Shell 专用拦截、续行/未闭合结构扫描与解释器硬拒绝；除本地 `:quit`/`:clear` 等控制命令外，输入按原始空白（含空行）直接下发远端 Shell，不执行 `TrimSpace`。逐行审计改用 `gateTier=raw`、`gateRule=unsafe-raw`、`decision=unsafe_send` 标识“原始 Shell 直接下发”，不再伪装成门禁放行或用户确认。
- **强制 Fail-Closed 脱敏录制**：进入前创建 JSONL 录制；所有 `Data`/`Error` 在落盘前使用与审计相同的密钥/口令/令牌正则脱敏（不做 1024 字节审计截断，避免破坏会话流），并覆盖 PEM 私钥块（含跨输出分片的有限缓冲匹配）、`Authorization: Basic`、URL 内嵌凭据、`mysql -p`/`sshpass -p` 等模式。录制不可用则拒绝进入；录制失败或发送失败都会终止会话并尽力补发 `shell_stop`，停止失败与读取/写入失败都会记入 `error` 审计。
- **三端独立硬禁**：`lykod -no-shell`（配置 `allowShell: false`，环境变量 `LYKOD_ALLOW_SHELL=false`）只拒绝 `shell_start`/`sin`，不影响受控 `exec`、文件与只读原语；`lykohub -disable-shell` 全局拒绝 `shell_start`/`sin`/`shell_stop` 并返回错误；`lykod -read-only` 与 hub `ctrl-ro` 继续维持全禁。
- **生命周期审计**：成功进入写 `action=shell_open`、`decision=unsafe_flag`；正常或异常关闭（含录制/发送失败中止路径）写 `action=shell_close`、`decision=关闭原因`、`ok=true`；`:quit` 的 `shell_stop` 发送失败标记 `ok=false`/`error`，录制关闭失败写 `action=shell_close`、`decision=error`。与当前 `shellID` 匹配的 `err` 关闭会话与录制器；旧会话 `sout`/`shell_exit` 丢弃，非 raw Shell 等待流不打印迟到消息。

录制目录默认 `~/.lykos/sessions`（`--shell-record-dir` / `LYKO_SHELL_RECORD_DIR` / 配置项 `shellRecordDir`）。无法确定用户目录且未显式配置时拒绝进入 raw Shell，不再回退到相对当前目录。类 Unix 上新建目录为 0700、文件显式设为 0600；已存在的 Unix 录制目录若对组/其他用户开放则拒绝进入。**Windows 上 Go 标准库的 `Chmod` 只切换只读属性，不设置或校验 DACL，文件和目录继承目标目录 ACL，不能保证“仅当前用户可读写”**；默认用户配置目录通常继承仅本用户/系统/管理员的 ACL，通过 `--shell-record-dir` 指向自定义目录时必须由部署者确保仅授权账户可访问。录制事件为 `session_start`/`input`/`output`/`session_end`（发送失败时 `input` 后跟带错误原因的结束事件）；脱敏仅按固定模式匹配，不能保证覆盖未匹配格式的敏感内容，仍需保护录制文件。

## 审计与脱敏

- `lyko` 在 `~/.lykos/audit.jsonl`（可通过 `--audit-log` / `LYKO_AUDIT_LOG` 配置，`off` 关闭）记录门禁决策与操作结果（含 REPL Shell 的 `source=repl-shell` 生命周期与逐行 raw 下发记录及关联的会话录制路径），写入前对密钥、口令、令牌、私钥等模式做正则脱敏。会话录制在落盘前使用同一组脱敏模式处理 `Data`/`Error`，但只能覆盖已知模式，仍需通过目录/文件权限和存储位置保护。
- `lykohub` 通过 `-audit` 记录连接、鉴权失败、命令分发、拒绝等事件的集中 JSONL 日志，同样在写入前脱敏，不记录原始密钥与文件内容。

## 构建与供应链

- 纯 Go、零 CGO（`CGO_ENABLED=0`），发布流程通过 `go build -trimpath -ldflags "-s -w"` 交叉编译并生成 `SHA256SUMS.txt`。
- 当前版本尚未提供制品签名（如 cosign）与可复现构建验证。

## 已知限制（当前版本）

- 外部轮换 `keysfile` 建议原子替换文件，避免与正在读取凭据的请求交错。已完成的原地更新即使保留原 mtime 和大小，也会被后续鉴权读取，密钥列表也会读取更新后的快照。轮换不会主动断开已经建立的连接。

- `lykohub` 自身被攻陷时，攻击者可观察并篡改经过它的控制面流量（TLS 在 hub 终结）。
- `--insecure` / `-allow-plaintext` 模式下不存在传输加密，仅应用于受控调试环境。
- 控制端断开时 hub 会清理其全部路由；pf 监听与子连接会收到 `rstop`/`rst` 通知，但不会主动通知节点终止该控制端发起的 shell 进程、VNC 采集或 P2P 会话；节点侧依赖自身空闲超时（如 VNC 约 10 分钟无输入）回收，必要时可用 `vnc start` 顶替或由同一节点重连后的新会话清理。
- 三层门禁是词法级控制，只用于一次性 `exec` 等入口，不是 Shell 沙箱；raw Shell 入场后没有逐行门禁，其状态、环境变量、解释器与脚本可执行任意命令。需要硬写保护时应启用 `lykod -read-only`，需要禁用交互 Shell 时应启用 `lykod -no-shell` / `allowShell: false` 或 `lykohub -disable-shell`。
- raw Shell 会话录制目前仅保存在本机：脱敏依赖固定正则模式，不能保证覆盖所有敏感信息；类 Unix 依靠目录/文件权限保护，Windows 依赖录制目录继承 ACL 且不设置/校验 DACL；尚未实现静态加密、哈希链或远端防篡改托管，能读取该账户文件或主机的攻击者仍可读取或篡改录制。
