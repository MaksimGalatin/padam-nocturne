# PADAM NOCTURNE 0.9.7：更新内容

[English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · **中文**

发布日期：2026 年 12 月 26 日。本页完整列出新增、改进和修复的内容。安装文件见[发布页面](https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7)。

<p align="center"><img src="../../assets/padam-nocturne-demo.gif" alt="PADAM Studio 0.9.7：网页中的指令被拦截、分析并清除" width="100%"></p>

PADAM NOCTURNE 是 AI 助手的记忆。它保存在您电脑上的一个 SQLite 文件里，助手通过 MCP 协议连接。下面介绍 0.9.7 新增、改进和修复的内容。

安装或更新：`pip install -U padam-nocturne`

## 新许可证

自 0.9.7 起，PADAM 采用 PADAM 许可证 1.3。

- 个人自用、学习、教学、非商业学术研究和安全研究免费。
- 任何商业使用均需付费，与公司规模无关：最多 5 人或 5 个智能体，每月 $49 起。
- 如果您此前合法地免费使用旧版本，安装 0.9.7 后有 30 天时间。
- 0.9.6 及更早版本保留各自的条款。
- 通俗解答：[许可证常见问题](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md)和[商业价格](https://github.com/MaksimGalatin/padam-nocturne/blob/main/COMMERCIAL_LICENSE_TERMS.md)。

## 新增：保护

- **Guard 从首次启动起就已开启**，覆盖 MCP 服务器、Studio、REST API 和自动驾驶。它会用一次无害的演练攻击检查自己。
- **所有者队列。** 被拦下的调用集中在一处等您处理：Studio 顶部的按钮，或命令 `padam guard queue`。
- **绕过您付款的命令会等待您审核**，支持八种语言：英语、俄语、西班牙语、荷兰语、德语、法语、葡萄牙语和意大利语。秘密付款和取消确认的命令在这八种语言和中文中都会被拦下。
- **主题检查。** 智能体的记录如果涉及收款信息、批准、密码、访问权限、客户数据、删除或程序来源，即使没有下达命令，也可能等待您审核。
- **“未经所有者确认”** 的标记会显示在您没有写过也没有批准过的搜索结果旁。
- **独立的签名程序** 保管由操作系统封存的钱包密钥。智能体只能请求付款，永远看不到密钥。
- **每小时和每日付款限额**由同一个签名程序保存，重启后仍然有效。
- **付款可以交给独立的守卫程序。** 一项经过签名的设置即可关闭内置付款通道。

## 新增：工具

- **`padam web-checklist <文件夹>`** 检查网站或应用的 23 个基本防护点：登录、密钥、公开的数据库、密码、上传、价格、依赖等。没有对应规则的项目会标为“未检查”。
- **自动备份现在真正执行。** 以前有计划，但没有任何程序启动它。PADAM 每小时检查是否该备份，完成后确认备份可以打开。
- **手机二维码可以使用了。** 以前的图片相机无法读取。二维码打开一扇一次性的门，只保留几分钟。
- **更正记录和删除关联** 现在可以直接在 Studio 中完成。
- **新的工作平台：** Worqen 和 Superteam Earn 通过官方接口接入；LaborX、Ruul、NOWPayments 和 lava.top 以草稿形式提供，由您自己发送。
- **开发者软件包：** Rust、C# 和 Go，版本 0.1.0。
- **手机扫码后可获得全部记忆。**
- **Phoenix 工具（实验性）：** 可验证的密钥拆分、加密胶囊和离线验证页面。日常记忆不依赖这些工具。

## 改进

- 重复搜索（1,500 条长文本记录）：从 1.5 秒缩短到 0.15 秒。
- 同一记忆的启动简报：从 1.2 秒缩短到 0.1 秒。
- 智能体向机械硬盘写入时的搜索：从 530 毫秒缩短到 41 毫秒。
- 读取一段变长的 853 MB 对话：以前读取全部 853 MB，现在读取 0.3 MB。
- 打开 1 GB 记忆的图谱：从磁盘读取的数据从 5,582 MB 减少到 41 MB。
- 在机械硬盘上保存 300 个文档片段：从约两分钟缩短到 25 秒。

以上是我们在自己电脑上的测量结果，您的数值会有所不同。

- **Studio 用文字说话。** 以前的原始 JSON 结果现在是中文、英文、俄文或西班牙文的句子。
- **图谱支持触摸和键盘操作**，窗口里有“返回”按钮。
- **`padam setup` 会把助手连接到您正在使用的记忆**，并保留您设置的早期版本。
- **搜索不受连字符影响：** 输入 “wifi” 可以找到 “Wi-Fi”。
- **更正后的事实保留历史**，因此询问过去时，得到的是当时正确的答案。
- **本地模型服务器关闭时的 Studio 开关：** 从 2.1 秒缩短到 0.4 秒。
- **等待网络时 Studio 仍可使用**，例如等待商店、邮箱或本地模型。
- **可读取记事本任意编码的文档。** `padam ingest` 会列出每个跳过的文件。
- **`padam setup` 不会覆盖它无法读取的文件。**
- **终端入门更清楚：** 输错命令会得到建议，单独输入 `padam` 会显示五个入门命令。

## 安全修复

- **“批准”只对应一次确切的调用，且只生效一次。** 以前它只与文本绑定，对 10 的付款说“是”，也适用于 10,000。
- **工具调用的每个字段都会检查到底。** 以前会漏掉长文本、深层字段和靠后的链接。
- **智能体不能代表所有者说话。** 声称您给过许可而实际没有的记录会等待您确认。检查能识别常见说法，但不是全部。
- **断开连接的应用会立即失去访问权限**，在所有 PADAM 窗口中都是如此。
- **“忘记”也会清除副本**，包括搜索、历史、草稿、已保存的聊天以及 PADAM 自己写入的文件。回执也会说明它不能证明什么。
- **您的设备之间共享** 使用 16 个字符的校验码，取代 6 位数字。
- **0.9.6 内置的佣金地址已被封锁。** 如果没有设置有效地址，账单只会等待。
- **过大而无法完整检查的调用会被拒绝。**
- **智能体不能把自己的记录提升到所有者的可信级别。**
- **限制跟随连接**，而不只是程序自报的名称。限定于一个项目的会话看不到也改不了其他项目。
- **MCP 护盾检查服务器发给模型的全部内容：** 结构化结果、资源、提示词、错误和通知。
- **邮箱、模型、网关及其密钥只能由所有者添加。**
- **设备之间的后量子交换**使用 24 位校验码。
- **删除回执无需 PADAM 即可验证。**

## 其他修复

- 恢复备份前会先询问，并把当前记忆保存在旁边。已忘记的记录和已撤销的密钥不会再回来。
- `padam seal` 不会再损坏已打开的数据库。
- 断电后，一项操作要么已完成，要么尚未开始。
- 编辑内容不会在设备之间丢失：较晚的编辑生效，另一份文本保留在历史中。
- PADAM 又可以在 Python 3.10 和 3.11 上启动。
- 恢复备份也不会让已付账单重新出现。
- `padam rekey` 会迁移口令保护的全部内容，包括连接器令牌和钱包密钥。
- 空字段绝不会发送编造的文字或金额。
- `padam demo` 不会清除您的记忆。
- 超过 1 GB 的记忆也能备份。
- 断电测试方法：在恢复、封存、更换密钥以及与其他设备交换的每一步中止程序。

## 更新之前

1. 先备份：`padam backup copy.db`。
2. 用 `padam terms` 阅读许可证，用 `padam terms --accept` 接受。Studio 会在窗口中询问。
3. 更新所有打开同一数据库的助手，然后全部重启。已知问题：如果数据库由 0.4–0.5.1 版本创建，并且旧服务器仍与 0.9.7 同时运行，旧服务器中的搜索可能没有回应。您的记录是安全的，更新旧服务器即可消除原因。
4. 如果两台设备共享记忆，请先在两台设备上都更新 PADAM，再重新配对。

## 安装方法

| 系统 | 命令或文件 |
|---|---|
| Python 3.10–3.13，任意系统 | `pip install -U padam-nocturne`, `padam setup --all` |
| Windows | `PADAM-Studio-Setup-0.9.7.exe`<br>`scoop bucket add codeeternal https://github.com/MaksimGalatin/scoop-bucket`<br>`scoop install codeeternal/padam-studio` |
| macOS（Apple 芯片） | `PADAM-Studio-0.9.7-macos-arm64.dmg` |
| macOS 和 Linux 终端 | `brew tap MaksimGalatin/tap && brew install padam-nocturne` |
| Linux | `PADAM-Studio-0.9.7-linux-amd64.AppImage`, `.deb` |
| Android | `PADAM-Android-0.9.7.apk` |
| Docker | `docker pull codeeternal/padam-nocturne:0.9.7` |
| Chrome、Firefox | `padam-memory-guard-chromium.zip`, `padam-memory-guard-firefox.zip` |
| VS Code | `padam-nocturne-mcp-0.9.7.vsix` |

校验和：`SHA256SUMS-desktop-0.9.7.txt` 和 `PADAM-Android-0.9.7.apk.sha256`。

## 测试与真实的局限

- Linux 上通过 6,099 项、跳过 55 项；Windows 上通过 6,130 项、跳过 24 项；无失败。
- Guard 依靠模式识别，不提供保证。在我们的测试中，面对从未见过的攻击，它拦下了大约一半。对于您不信任的智能体，请开启 `PADAM_STRICT=1`：它写入的每条记录都会等待您确认。
- 项目外的人员测试过早期版本并报告了问题。尚未进行独立审计。
- 有些普通记录也会等待审核。发布后我们检查了 70 条日常记录，其中 7 条被不必要地拦截。
- `padam shield proxy` 检查超长回答较慢：120 万字符用时 27 至 72 秒，20 万字符用时 2 至 6 秒。
- 记忆文件默认不加密。请开启系统的磁盘加密。
- 0.9.7 公开攻击集：126 个攻击全部被拦截，88 条普通文本中 87 条通过。


详细的发布说明和下载文件在 GitHub 上。逐条查看所有更改：[CHANGELOG](https://github.com/MaksimGalatin/padam-nocturne/blob/main/CHANGELOG.md)

[github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7](https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7)

[aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)
