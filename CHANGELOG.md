# 更新日志

本文件格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

### Changed

- 控制面传输改用 Go 标准库 TLS 1.3（`crypto/tls`），移除自研应用层 X25519 信封；客户端默认校验服务端证书，新增 `--ca-cert`、`--insecure` 及对应环境变量/配置项，`lyko generate` 会写入 `caCert` 的绝对路径。
- `lykohub` 新增 `-tls-cert`/`-tls-key`、`-tls-selfsign`（私有 CA + 叶证书，可持久化复用）与 `-allow-plaintext`；未配置 TLS 时仅回环地址允许明文，否则拒绝启动；补充 HTTP 超时与 WebSocket 读限制。
- P2P 握手与帧加密仅使用 Go 标准库加密算法（X25519 ECDH + HKDF-SHA256 + AES-256-GCM），握手带版本号、绑定双方公钥并做双向确认，计数器耗尽后永久拒绝。
- 客户端拒绝明文 `ws://`（除非显式 `--insecure`）；`--ca-cert` 与 `--insecure` 同时配置会报错。
- P2P UDP 中继回归测试改用确定性丢包序列，避免随机丢包序列导致 CI 偶发停滞。
- `lykohub` 控制面改为按请求/会话定向路由：节点回包只投递给发起方控制端，不再广播；同一请求 ID 被其他控制端复用时拒绝；长生命周期会话（shell/pf/vnc/p2p/exec/文件传输）与终态消息、控制端/节点断线均有路由清理，超配额时淘汰最旧路由；`lyko` REPL `shell` 使用唯一会话 ID。
- 定向路由加固：hub 为每次操作分配永不复用的内部 ID，控制端 ID 与节点侧操作 ID 分离、回包恢复控制端 ID，路由释放后旧操作的迟到回包/终态帧不会投递给复用同名 ID 的新控制端或删除新路由；控制端消息的节点确认、路由登记与投递在同一锁内完成，发送失败回滚新建路由并返回错误；`pf` 反向子连接获得 hub 令牌，只有成功绑定且父路由为有效反向监听时才向控制端转发 `rconn`（`Path` 替换为令牌），失败时向节点发 `pfend rst` 关闭子连接，子连接路由随父路由级联释放；`vin` 与 `vnc stop/refresh` 绑定并校验 VNC 会话 ID 与路由类型（`lykod` 对 `vin`/`stop` 校验会话 ID，`stop` 在同一临界区比较并摘除当前会话，旧会话 stop 不影响新会话；旧客户端无 ID 时由 hub 仅为其名下活动会话补全，新 `vnc start` 会先释放旧 VNC 路由）；`ctrl-ro` 与 `lykod -read-only` 改为共用 `common.ReadOnlyAllowed` 的 fail-closed 只读白名单（封堵只读凭据/只读节点发起 `pf` 隧道、`pfdata`/`pfend`、`vnc` 看屏、`screenshot`、`p2p put` 及 `clip` 写入；`clip` 按真实线上字段 `D` 区分 get/set，未知消息一律拒绝）；反向监听父路由被 TTL/配额淘汰/控制端断线隐式移除时 hub 在锁外补发 `pf rstop` 关闭节点监听，子路由删除（`rstop`/TTL/淘汰/断线级联/过期）时发 `pfend rst` 关闭已接受子连接；pf 通知按每批 256 条分批发送，避免大规模级联打满节点 out 队列触发慢消费者断开；复用路由的类型升级/`pfListen` 标记在投递前生效（快速失败回包按新类型立即释放），发送失败按快照回滚，新 `vnc start` 释放旧 VNC 路由延迟到发送成功后；`lykod` 统一分发 `T="pf"`/`T="pfend"`，真实节点能响应 hub 的 `rst`；`rconn` 空 `Path` 或属主投递失败时清理子路由并通知节点关闭；复用路由 ID 校验类型兼容，只有 PF 路由可标记反向监听；控制端转发与 `rconn` 投递把消息编码/入队移出全局路由锁；会话后续消息必须命中自己且类型匹配的已有路由，空 ID 携带此类消息一律拒绝；失败/终态与单次请求应答（含 `err`、`pf open` 失败、`finish` 各终态、`ls`/`stat`/`jobs`/`sysinfo`/`clip`/`pong` 等）立即释放对应路由，`chtimes` 不带 ID 不建路由；路由上限 4096 时按创建顺序淘汰最旧条目；路由键限制 Agent ID（256B）/请求 ID（128B）/子连接 ID（256B）长度；`shell_exit` 仅能释放 shell 会话路由。
- 一次性 `exec` 门禁按 `cmd.exe` 语义 fail-closed：单引号内的 `&`/`|`/`<`/`>`/`;`/`^` 与任意 `%`（含双引号内）转 Tier 1；`date` 仅允许 `/t`，`hostname`/`dmesg`/`journalctl`/`chcp` 仅无参，`nslookup` 仅带参；`ipconfig` 改为只读开关白名单（`/all`、`/allcompartments`、`/displaydns`、`/showclassid`）；`git`/`rg` 移出 Tier 0，`ifconfig` 移出 Tier 0，`uniq` 禁止输出文件参数，`sort`/`more`/`findstr`/`find` 无显式文件且无管道输入时转确认，`netsh` 仅首子命令 `show` 且拒绝脚本开关，`file` 选项与 `arp` 非列表形式转确认。
- raw Shell 定位裁决落地：要求 stdin/stdout 均为真实交互 TTY 且非 `--json`（TTY 仅证明连接到终端，不证明操作者是人类，PTY 自动化仍可能满足）；必须显式执行 `shell --unsafe`（不再额外弹出 `Proceed? [y/N]` 提示，`--yes` 不能替代显式命令）；入场后撤除逐行 Tier 1 弹窗及 `cmd.exe` 续行/解释器正则拦截，除本地 `:quit`/`:clear` 等控制命令外，输入按原始空白（含空行）直接下发，不执行 `TrimSpace`；审计标记 `gateTier=raw`/`gateRule=unsafe-raw`/`decision=unsafe_send`。强制本地 JSONL 脱敏录制（落盘前按审计模式脱敏；录制失败立即中止会话并尝试发送 `shell_stop`，发送失败也尽力补发 `shell_stop`（失败信息记入审计）），保留 `shell_open`/`shell_close` 生命周期审计——包括录制/发送失败中止路径；远端 `err` 关闭会话与录制器，旧会话 `sout`/`shell_exit` 丢弃，引导进入后立即返回；录制目录无 Home 时拒绝进入、不回退 CWD，Unix 拒绝组/其他用户可访问的已有目录，Windows 明确继承目标目录 ACL 且不设置/校验 DACL。
- 新增硬禁开关：`lykod -no-shell` / 配置 `allowShell: false`（环境变量 `LYKOD_ALLOW_SHELL=false`）只拒绝 `shell_start`/`sin`，不影响受控 `exec`；`lykohub -disable-shell` 全局拒绝 `shell_start`/`sin`/`shell_stop` 并返回错误；`lykod -read-only` 与 hub `ctrl-ro` 维持全禁。
- UDP 中继控制帧升级：`JOIN` 从 22 字节扩展为 54 字节（附 32 字节票据），旧客户端走中继会在约 3×5 秒超时后回退 WSS，新客户端连旧 hub 约 5 秒后回退；升级顺序建议先 hub 后客户端。
- UDP 中继 `JOIN` 强制短期 HMAC 票据鉴权：票据由 `lykohub` 用 `relaySecret`（`-relay-secret` / `LYKOHUB_RELAY_SECRET`，未配置则每次启动随机生成）签发，有效期 2 分钟并绑定 room 与 side，经控制面 `p2p relay` 信令下发（控制端收到 `p2p relay_ticket`，节点随 `relay` 原文字段 `State` 下发）；`JOIN` 扩展为 54 字节（22 + 32 字节票据），伪造/过期/篡改/错绑的 `JOIN` 直接丢弃。中继数据面新增单房间与全局字节令牌桶（默认 8 MiB/s、32 MiB/s），继续保留 512 房间上限与控制报文 IP 限速。

### Added

- `docs/SECURITY_MODEL.md`、`SECURITY.md`、`CONTRIBUTING.md`、issue / PR 模板与 Dependabot 配置。
- TLS 校验、P2P 握手篡改、nonce 计数器、回环判定、hub 定向路由隔离（串流、迟到回包跨代隔离、pf 子连接令牌与 open/ack、rconn 绑定失败关闭、rconn 属主投递失败清理、空 Path 复位、Path 遮蔽、rlisten 复用非 PF 路由拒绝、子连接命名空间隔离、失败路径释放、vin 跨端注入、多 VNC start 后旧会话隔离与旧版无 ID vin 解析、空 ID 会话消息拒绝、vnc stop/refresh 归属与类型、p2p 后续消息归属、重复 ID、按创建顺序配额淘汰、单次应答释放、超长 ID/Agent、断线清理、慢消费者、并发分块传输、TTL、转发失败回滚与离线错误）、ctrl-ro 只读白名单拦截与只读放行（`common.ReadOnlyAllowed` 包级单测）、父 PF 隐式移除 rstop 与 TTL 过期/断线级联复位、批量通知不触发慢消费者、复用路由快速失败回包释放与发送失败回滚、`lykod` VNC 输入/停止会话校验、只读节点 `pf`/`pfdata`/`vnc`/`clip` 无副作用拒绝、`pf`/`pfend` 复位关闭子连接等回归测试。
- UDP 中继票据/限流回归测试：伪造、篡改、过期、错绑 room/side、旧 22 字节 `JOIN`、空密钥与超长/截断票据均被拒；单房间与全局限流、房间上限；hub `p2p relay` 会话向控制端/节点签发并下发可校验票据。
