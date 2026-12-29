# 安全策略

## 支持的版本

项目尚未发布 1.0，仅对 `main` 分支的最新提交提供安全修复。

## 报告漏洞

**请勿通过公开 issue 披露安全漏洞。**

请使用 GitHub 的私密漏洞报告：
<https://github.com/carbon-wolf/lykos/security/advisories/new>

报告中请尽量包含：

- 受影响的组件（`lyko` / `lykod` / `lykohub` / `common`）与提交或版本；
- 复现步骤或概念验证（请使用测试环境与一次性密钥）；
- 影响评估（例如密钥泄露、越权执行、绕过安全门禁、拒绝服务等）。

我们会在确认收到后尽快给出初步判断，并在修复发布后公开致谢（如你愿意）。

## 范围

在范围内的典型问题：

- 绕过 `lyko` 三层安全门禁（Tier 0/1/2）或 `lykod -read-only` 硬只读限制；
- 绕过 `lykohub` 角色鉴权（`agent` / `ctrl` / `ctrl-ro`）或控制端来源白名单；
- 伪造/重放鉴权令牌、破坏控制面 TLS 校验或 P2P 会话加密；
- 审计日志脱敏遗漏导致密钥/口令落盘；
- 越权读取/写入远端文件、端口转发或 VNC 会话中的数据泄露。

不在范围内的典型问题：

- 需要已持有 `ctrl` 凭据或已控制 hub 主机才能实施的问题（见 [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) 的信任边界）；
- 仅在显式 `--insecure` / `-allow-plaintext` 调试模式下成立的问题；
- 第三方依赖自身已知问题（请同时反馈给上游）。

## 安全模型

架构、信任边界与已知限制见 [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)。
