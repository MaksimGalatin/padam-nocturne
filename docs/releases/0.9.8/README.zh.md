# PADAM NOCTURNE 0.9.8：更新内容

[English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · **中文**

发布于 2026年12月31日。

我们再次逐行检查了 PADAM，并修复了自己发现的薄弱之处。这一版几乎没有新界面，重点是安全。如果您使用 0.9.7 或更早的版本，请更新。

更新：`pip install -U padam-nocturne`

## 对您有什么变化

- **调用工具前的检查现在会读取命令本身。** `padam hooks install` 会在 Claude Code、Codex 和 Gemini CLI 的每条命令之前加入检查。以前它只看提问的文字，危险命令会被放行。
- **检查失败不再等于允许。** 如果数据库正忙或无法读取调用，Claude Code 会询问您，Codex 和 Gemini CLI 会停止命令。
- **日常工作不受影响。** 在一次工作会话的 1,757 次真实调用中，新检查只拦下 13 次。
- **每位用户的记忆只属于该用户。** 官方图谱工具、记忆分支、睡眠、压缩和反思都会核对用户与角色。
- **持有 OAuth 令牌的外部程序不再获得所有者角色。** 它只能做您允许的事。
- **已删除的内容不会从备份中恢复。** 恢复时会保留删除标记，并清理缓存和索引。

## 安全

- 无论内部地址怎样书写，包括缩写和数字形式，都能识别。每一步重定向都会检查。
- 换了名字的密钥文件也能识别，还包括 Google Cloud、Azure、GitHub CLI 和 Solana 的密钥。
- 新增识别五种窃取密码的表单。被标签拆开或被样式隐藏的指令也能发现。
- 先遮盖密钥，再截短文本，因此半个密钥也不会漏出。
- 旧格式的签名不能冒充新签名。更改密钥库口令时需要输入当前口令。
- 解除紧急停止的两把钥匙现在必须来自两个不同的人，请求有效期为 24 小时。
- 本地记忆的访问密钥不会经过系统代理。
- 在更多位置检查代理规则：Windsurf、Cline、Roo、Kiro、Copilot 以及 Claude Code 的个人文件。
- 特意构造的页面不再使 HTML 检查卡住：清理器现在以线性时间运行，无回溯。
- 重复“遗忘”收据会准确记录 `already_erased_ids`，远程代理的租约也不会仅仅因为本地没有对应 PID 而被释放。
- `padam_wake_up` 每五分钟最多同步一次聊天记录，避免每次调用都重读长对话。
- 启用 `PADAM_MASK_PII` 后，IBAN、SSN、未标注的银行卡号和本地电话号码也会被隐藏。
- 编码文本中的密钥无论位于何处都能被发现；操作日志的封印被移除后，重启也能察觉。
- 代理不能以所有者的名义向家庭发送消息；近乎无限额的代币授权会被拦截。
- 向客户退款会相应减少未结的佣金账单。伪造的退信不再把陌生地址加入停发名单。

感谢 AliceLabs LLC 的 Edison Flores 审查 0.9.7 的 `receipt_proof.py`。这些意见使本版本的删除回执更加严格。

## 可靠性

- 使用 `--auto-daemon` 时，即使共享进程被关闭，助手也不会失去记忆：它会启动新进程并继续工作。
- 半个 Unicode 字符不再中断检查。
- `wrap_tool` 检查所有参数和回答中的所有字符串，并支持 `async` 函数。
- 向家庭添加 AI 助手时可以不指定角色。
- `padam web-checklist` 能多发现六类错误，误报更少。

## 面向开发者：凤凰有丝分裂与自主家庭（22/22 全链路接入）

`padam.phoenix_autonomy` 的全部 22 条自主模块链路已完整接入 MCP（`padam_phoenix_family`）、REST API（`POST /api/v2/ark/succession`，其中受限令牌发送的 `peer_envelope` 会落入未校验隔离箱 `peer_inbox`）、Studio 界面以及命令行（`padam phoenix family-os`、`padam phoenix live-readiness`），并附带持久化 VPS 与 Caddy 自动 TLS 部署模板（`deploy/docker-compose.vps.yml`、`deploy/Caddyfile.phoenix`）。仅在独立主机的分布式签名共识下接纳新姐妹，以 X25519+Ed25519 封装出生包，在带 HMAC 签名的 SQLite 表（`PersistentAutonomyBlobStore`）中持久化状态，由服务端校验外部时钟与防回滚磁盘锚点，通过 `GuardianBackgroundScheduler` 运行守护巡检（第 7 天起预警、满 30 天激活），默认将自主预算设为零，所有者任何确认操作均立即重置计时器，支持指定真人守护者及 `guardian_stop`，并提供 Solana v2 联邦分片合约（`FederatedShardRegistry`）。日常个人记忆使用不需要此模块。

## 我们不承诺什么

检查由我们自己以及向我们提交意见的外部人士完成，没有进行过独立审计。两台独立云服务器 VPS（`us-central1-a` 与 `europe-west3-a`）之间的真实跨洲 `https://`/`wss://` 通信（加密增量同步、防重放拒绝、受限节点令牌的 `403` 隔离以及 X25519+Ed25519+FeldmanVSS 出生包投递）已通过实机验证。本构建环境中仍有一项**尚未在真实环境实测**：Solana Rust 合约编译（`programs/phoenix_registry/src/lib.rs`，构建机未安装 `cargo`/`rustc`）。没有任何检查能发现一切，因此重要操作请由您亲自决定。

## 许可证

PADAM 许可证 1.3，与 0.9.7 相同。个人使用、学习、教学、非商业研究和安全研究免费；商业使用需付费。[许可证问答](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md)。
