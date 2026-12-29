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

### 鉴权

- 请求头 `X-CT-Token` 为一次性 HMAC-SHA256 令牌：`<unix 秒>-<随机 nonce>-<HMAC(key, "ts-nonce")>`，300 秒有效窗口，hub 侧维护 nonce 防重放缓存。
- `X-CT-Role` 声明角色（`agent` / `ctrl`）；服务端使用 `-keysfile` 中对应角色的密钥校验（`agent` / `ctrl` / `ctrl-ro` / `both`），`-auth` 为仅限 ctrl 的静态密钥。
- `ctrl-ro` 密钥发起的变更类消息被 hub 直接拒绝。
- `-allowfile` 可用 CIDR 限制控制端来源地址。
- 节点端 `-read-only` 拒绝 `exec` / `shell` / `put` / `tarput` / `update` / `elevate` 等变更类消息。

### P2P 数据面

- 两端各生成临时 X25519 密钥对，公钥经已认证的 TLS 控制面交换。
- 握手消息带版本字节（当前 `0x02`），旧版对端会被拒绝，不会静默派生出不同密钥。
- 密钥派生使用 `crypto/hkdf`（HKDF-SHA256），salt 为由固定前缀与两端公钥算出的握手摘要，产出双向 AES-256-GCM 密钥、打洞探测 HMAC 密钥以及双向密钥确认 MAC。
- 发起方收到响应方消息时立即校验确认 MAC，响应方收到发起方确认后握手才就绪；`HandshakeReady()` 之前拒绝收发加密帧。
- 每个 UDP 帧使用由 `(tid, seq, type)` 决定的独立 nonce；`tid` 与 ACK 计数器到上限后永久锁死，不会回绕复用 nonce。
- UDP 中继服务器只转发密文，不参与密钥派生。

## 安全门禁（`lyko`）

所有 `exec`（CLI、REPL、`watch --exec`）以及高危维护操作（`update`、`stop`、`elevate`、`revoke`、`get --sync --delete`）均经过三层安全门禁：

- **Tier 0 `allow`**：严格只读命令或纯只读管道，无重定向、命令串联、命令替换，且不访问敏感凭据路径。
- **Tier 1 `confirm`**（默认 Fail-Closed）：写操作、壳元字符（`&&`、`;`、`>`、`$()`）、解释器调用、敏感路径读取等。交互终端提示确认；非交互或 `--json` 默认拒绝（退出码 5，`confirm_required`），需人工复核后显式 `-y`。
- **Tier 2 `deny`**：灾难性命令（格式化/清盘、删除根目录、破坏引导或卷影副本、关机重启等）永久拒绝，`--yes` 不可绕过。

敏感路径匹配（如 `~/.ssh/*`、`.env`、`*.pem`、`/etc/shadow` 等）会至少降级为 Tier 1。

门禁在控制端本地执行；hub 不解析任意 shell 命令，只按消息类型校验角色（如 `ctrl-ro`）。因此控制端凭据与节点端 `-read-only` 是配套的纵深防线。

## 审计与脱敏

- `lyko` 在 `~/.lykos/audit.jsonl`（可通过 `--audit-log` / `LYKO_AUDIT_LOG` 配置，`off` 关闭）记录门禁决策与操作结果，写入前对密钥、口令、令牌、私钥等模式做正则脱敏。
- `lykohub` 通过 `-audit` 记录连接、鉴权失败、命令分发、拒绝等事件的集中 JSONL 日志，同样在写入前脱敏，不记录原始密钥与文件内容。

## 构建与供应链

- 纯 Go、零 CGO（`CGO_ENABLED=0`），发布流程通过 `go build -trimpath -ldflags "-s -w"` 交叉编译并生成 `SHA256SUMS.txt`。
- 当前版本尚未提供制品签名（如 cosign）与可复现构建验证。

## 已知限制（当前版本）

- `lykohub` 目前将节点端回包广播给所有在线控制端，尚未实现按请求/会话的定向路由；多控制端并发使用时需信任所有持有 `ctrl` 凭据的成员。
- UDP 中继 `JOIN` 尚未强制短期 HMAC 票据鉴权，仅依赖随机 128 位房间号与房间/带宽上限。
- `lykohub` 自身被攻陷时，攻击者可观察并篡改经过它的控制面流量（TLS 在 hub 终结）。
- `--insecure` / `-allow-plaintext` 模式下不存在传输加密，仅应用于受控调试环境。
