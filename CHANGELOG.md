# 更新日志

本文件格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

### Changed

- 控制面传输改用 Go 标准库 TLS 1.3（`crypto/tls`），移除自研应用层 X25519 信封；客户端默认校验服务端证书，新增 `--ca-cert`、`--insecure` 及对应环境变量/配置项，`lyko generate` 会写入 `caCert` 的绝对路径。
- `lykohub` 新增 `-tls-cert`/`-tls-key`、`-tls-selfsign`（私有 CA + 叶证书，可持久化复用）与 `-allow-plaintext`；未配置 TLS 时仅回环地址允许明文，否则拒绝启动；补充 HTTP 超时与 WebSocket 读限制。
- P2P 握手与帧加密仅使用 Go 标准库加密算法（X25519 ECDH + HKDF-SHA256 + AES-256-GCM），握手带版本号、绑定双方公钥并做双向确认，计数器耗尽后永久拒绝。
- 客户端拒绝明文 `ws://`（除非显式 `--insecure`）；`--ca-cert` 与 `--insecure` 同时配置会报错。

### Added

- `docs/SECURITY_MODEL.md`、`SECURITY.md`、`CONTRIBUTING.md`、`CODE_OF_CONDUCT.md`、issue / PR 模板与 Dependabot 配置。
- TLS 校验、P2P 握手篡改、nonce 计数器、回环判定等回归测试。
