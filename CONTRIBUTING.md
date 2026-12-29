# 贡献指南

感谢参与 lykos。提交 issue 或 PR 前请先阅读 [README](README.md) 和 [SECURITY.md](SECURITY.md)。

## 开发环境

- Go（版本以 `go.mod` 为准），纯 Go 零 CGO。
- 推荐在编辑器外直接使用命令行构建与测试：

```bash
go build ./...
go vet ./...
go test -race -count=1 ./...          # Windows 全量
go test -race -count=1 ./common ./lyko ./lykohub   # Linux
```

单个测试：

```bash
go test -race -count=1 -run TestEvaluateExec ./lyko
```

## 仓库结构

| 目录 | 说明 |
|---|---|
| `common/` | 协议结构、二进制编解码、鉴权令牌、TLS 配置、P2P 传输与加密 |
| `lykohub/` | 控制面：WebSocket 路由、凭据注册表、STUN + UDP 中继、审计 |
| `lykod/` | 节点端：命令、文件、端口转发、VNC、升级 |
| `lyko/` | 控制端 CLI 与交互式 REPL、三层安全门禁、`lyko.v1` JSON 输出 |
| `docs/` | 安全模型等文档 |

## 开发约定

- 保持单二进制、零 CGO；不引入无必要的第三方依赖。
- 协议字段改动需兼容旧版本（`common/codec.go` 遇到未知字段序号会报错，必要时先用已有字段承载新语义）。
- 涉及安全、鉴权、门禁、审计、协议的改动请先补可复现问题的失败测试，再实现修复；不要关闭校验让测试通过。
- 新增的变更类操作必须经过安全门禁并写入审计日志。
- 不提交真实密钥、域名、IP、令牌或本机路径；示例统一使用占位符。
- 一次 PR 聚焦一个主题，避免混入无关的格式化或重构。
- 提交信息建议采用 `feat:` / `fix:` / `docs:` / `test:` / `chore:` 前缀，简要说明改动。

## 报告问题

- 普通缺陷与功能建议请走 [issue 模板](https://github.com/carbon-wolf/lykos/issues/new/choose)。
- 安全漏洞请**不要**公开提 issue，按 [SECURITY.md](SECURITY.md) 使用 GitHub 的私密漏洞报告。

## 许可

提交贡献即表示你同意以 [Apache-2.0](LICENSE) 协议授权你的改动。
