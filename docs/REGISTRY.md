# Hub 严格注册表 v1

适合需要区分控制设备、限制节点可见范围、在线撤权的单 Hub 部署。使用本地加密文件和现有令牌握手。启用后不接受 `-auth`、`-keysfile`，不自动导入旧密钥。未配置注册表时仍走原有兼容路径，旧模式的撤销仅约束后续认证。

## 部署前

准备两个不同的受保护存储位置，分别存放注册表和密钥文件。运行 Hub 的专用账户需要在两个目录中创建和替换文件。Unix 使用私有目录和 0600 文件。Windows 新建文件仅给创建者及 SYSTEM 完全访问权限，建议始终使用同一服务身份执行本机管理。另备独立的审计路径和带外恢复入口。

一个注册表只供一个 Hub 实例使用。不要让其他服务同时写入、同步或轮换这些文件。采用本地文件系统，避免跨主机共享盘。生产环境启用 WSS，控制端和节点继续校验 CA。

## 首次发证

下面使用 PowerShell。先将 `$Reg`、`$Pin`、`$Log`、`$NodeOut`、`$CtrlOut`、`$AdminOut`、`$Policy` 设成各不相同的文件路径，目录须已存在。后三个身份的凭据交付文件必须是新文件。每次发证后核对退出码和返回的公开 ID。

```powershell
$store = @('-registry', $Reg, '-registry-key', $Pin, '-audit', $Log)
function Invoke-LykosRegistry {
    $result = & lykohub @store @args
    if ($LASTEXITCODE -ne 0) { throw '注册表操作失败，先核对现场状态' }
    return ($result | ConvertFrom-Json)
}
Invoke-LykosRegistry -registry-op init -confirm
$node = Invoke-LykosRegistry -registry-op issue -purpose agent -label lab-node -ttl 720h -credential-out $NodeOut -confirm
$ctrl = Invoke-LykosRegistry -registry-op issue -purpose ctrl -label daily -ttl 24h -credential-out $CtrlOut -confirm
$admin = Invoke-LykosRegistry -registry-op issue -purpose ctrl -label recovery -ttl 1h -credential-out $AdminOut -confirm
$snap = Invoke-LykosRegistry -registry-op show
```

- `s_…` 为主体 ID，节点用它作为固定节点 ID。`k_…` 为完整公开凭据 ID。显示标签可重复，无授权作用。
- 密钥只写入 `-credential-out`。将该 JSON 中的 `token` 和节点的 `id` 安全交付到对应设备的私有配置，另填 `urls` 和必要的 `caCert`。不要把交付文件放入仓库、终端输出或日志。`show` 和 `keys` 都无法取回密钥。
- 控制凭据必须指定有效期。长期节点可显式用 `-permanent-agent` 替代 `-ttl`。用 `-subject` 指定现有同用途主体可再发证，授权仍需按新凭据独立授予。一个节点主体同时只接受一个在线连接，不会自动添加重名后缀。轮换需显式交接并撤销旧证。
- 旧 `ctrl-ro` 的权限大于 observer。迁移时逐条核对用途，拆分 `both`，从空范围起步。先在隔离实例验证，再切换正式服务。切换前核查旧入口已关闭。

## 授权和变更

`apply` 替换整个分组和授权集合。先取最新 `revision`，保留仍需要的旧授权。下例仅适用于空白实验注册表。示例管理员仅管理 lab 组的节点凭据。

```powershell
$policyData = @{
    revision = $snap.revision
    groups = @{ lab = @($node.subject) }
    grants = @(
        @{ credential = $ctrl.id; role = 'observer'; groups = @('lab') }
        @{ credential = $admin.id; role = 'admin'; groups = @('lab') }
    )
}
[IO.File]::WriteAllText($Policy, ($policyData | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
Invoke-LykosRegistry -registry-op check -policy $Policy
# 人工核对上一步输出后再提交
Invoke-LykosRegistry -registry-op apply -policy $Policy -confirm
```

启动时沿用部署原有的地址、TLS 和来源限制，仅替换凭据参数。`$Listen`、`$Cert`、`$TLSKey` 取自当前部署。`$TLSKey` 是 TLS 私钥，与注册表密钥文件不同。

```powershell
lykohub @store -addr $Listen -tls-cert $Cert -tls-key $TLSKey
```

| 角色 | 默认允许 | 限制 |
| --- | --- | --- |
| observer | 范围内节点摘要、ping、sysinfo | 无文件、剪贴板和任务输出权限 |
| reader | observer 加非递归 ls、stat、单文件 WSS get | 下载指定 `--relay`，要求节点支持下载取消。读取权限覆盖节点账户可读文件 |
| operator | observer 加同步 exec 和本人当前连接的在途取消 | 任意命令具有节点进程的系统权限。角色不能限制命令内部的文件访问，请同时隔离系统账户 |
| admin | 范围内节点凭据的 keys 和 revoke | 不隐含节点可见性或操作权。管理其他控制主体须明确全局范围，不能在线撤销自己的主体 |

- 每条 grant 通过 `nodes` 指定节点主体 ID，或通过 `groups` 引用静态组。二者取并集。省略范围不授权。`all: true` 单独使用，显式表示全局。一个匹配的授权必须同时满足节点、操作和有效期。
- `actions` 可缩小角色权限，如 `["ping"]`。可选 `expires` 是 Unix 秒，不能超过凭据有效期。组、角色、节点、操作和版本不符都会拒绝提交。`check` 只校验和回显待提交策略，不修改注册表。
- v1 拒绝未列出的操作，包括后台任务、交互 Shell、上传、递归导出、独立 UDP 数据面、端口转发、VNC、更新和远程发证。现有节点只读策略和控制端安全门禁继续生效。文件读取授权不能防止获授权的读取者多次逐文件下载。

## 吊销和恢复

- 本机按完整凭据 ID 执行 `Invoke-LykosRegistry -registry-op revoke -target $ctrl.id -confirm`。离职或设备整体停用时用 `-registry-op disable -target $ctrl.subject -confirm`，该主体的全部凭据随之永久失效。
- 在线管理员用 `lyko keys` 查看完整 ID，再用 `lyko revoke <完整公开凭据ID>`。CLI 及 REPL 保留原有确认门禁。旧 JSON 字段 `prefix` 在严格模式下返回完整公开 ID，`where` 为主体 ID。远端不接受前缀、标签或原始密钥。
- 本机修改成功只确认持久化。Hub 定时检查文件和过期状态，并在认证和控制请求时复核。外部修改与 Hub 观察到修改之间有时间差。核对审计及重新鉴权后再认定已执行。授权变化会断开受影响的控制连接，重新连接即可取得剩余权限。
- 在线吊销成功的 JSON 含 `registry.persisted=true`、`registry.hubDenied=true`、`registry.nodeCleanup="unknown"`。已送入网络的字节、已执行的命令和写入的数据无法收回。Hub 尝试取消活动下载和同步命令，节点资源释放仍需现场核对。管理请求超时后先查当前状态。
- 注册表使用标准库 AES-256-GCM 和随机 nonce。独立密钥文件同时记录当前密文摘要。提交期间有 `.pending` 标志，两个文件分别以私有临时文件写入、同步、替换。两个替换并非一个文件系统事务。中断残留、密文不匹配、读取失败会拒绝加载，运行中的 Hub 发现异常后封锁会话直至人工恢复和重启。不要直接删除标志继续运行。
- 遇到故障先隔离入口并保存现场，确认最后一次变更，恢复一对已核对的文件并离线复查 `show`、审计和所有撤销记录。若无法证明最新状态，使用新文件路径重新初始化、发证和最小授权。**同时回滚两份文件可恢复旧授权**，须独立保留受保护审计及备份版本，禁止直接回滚旧凭据库后对外开放。

## 回归入口

```sh
go test -race -count=1 -run '^TestN2a' ./lykohub
# Windows，真实 WSS、只读节点、CLI 和重启复验
go test -race -tags integration -count=1 -run '^TestN2aRegistryWSS$' ./lykohub
```
