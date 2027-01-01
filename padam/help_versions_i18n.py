# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Переводы кратких описаний версий для вкладки «Справка» PADAM Studio (ru / es / zh).

Если для старой версии перевода нет, используется очищенный английский текст из help_versions.py.
Ни одна строка не содержит обратных кавычек (`) и не оканчивается двоеточием (:).
"""
from __future__ import annotations

TRANSLATIONS: dict[str, dict[str, str]] = {
    "0.9.8": {
        "ru": "Хук перед вызовом инструмента теперь проверяет саму команду и аргументы, а сбой проверки не считается разрешением; строгая изоляция пользователей и токенов OAuth во всех ветках, графе, сне и сжатии; закрыт откат подписи PQC v2 в v1, смена пароля keyvault требует текущий пароль, повторное «Забудь» фиксирует already_erased_ids и держит отметки при восстановлении; линейный санитайзер HTML (ускорение с секунд до миллисекунд), закрыты обходы SSRF и утечка ключа на локальный прокси; аренды удалённых агентов, отзыв Сестёр, троттлинг padam_wake_up и усиленный Митоз Семьи с внешним временем, монотонным якорем на диске, опциональным хранителем, кнопкой стоп и журналом шагов",
        "es": "El hook previo a cada herramienta inspecciona el comando y sus argumentos, y un fallo de control nunca equivale a un permiso; aislamiento estricto de usuarios y tokens OAuth en ramas, grafo, sueño y compactación; cierre del downgrade PQC de v2 a v1, rekey exige la contraseña actual y los recibos repetidos de olvido registran already_erased_ids manteniendo las marcas al restaurar; limpiador HTML lineal sin backtracking, bloqueo completo de SSRF y bypass de proxy local; protección de bloqueos remotos, revocación de Hermanas, limitación en padam_wake_up y Mitosis familiar reforzada con reloj externo, ancla monótona en disco, guardián opcional, parada de emergencia y registro de pasos",
        "zh": "工具调用前钩子现在直接检查命令与参数，检查失败绝不视为放行；所有分支、图谱、睡眠与压缩流程严格隔离用户与 OAuth 令牌；封堵 PQC 签名从 v2 降级为 v1，修改 keyvault 口令必须核验当前口令，重复遗忘收据准确记录 already_erased_ids 并在恢复时保留删除标记；HTML 清洗改为线性时间且无回溯，封堵 SSRF 与本地代理泄漏；保护远程租约与姐妹吊销状态、padam_wake_up 节流降载，并用外部时钟、磁盘单调锚点、可选守护者、紧急停止与步骤日志全面加固家族有丝分裂",
    },
    "0.9.7": {
        "ru": "Новая Лицензия PADAM 1.3: бесплатно для себя, учёбы, некоммерческих академических исследований и исследований безопасности, любая коммерческая работа платная с первого дня (от 49 долларов в месяц), прежнего бесплатного порога в 200 000 долларов больше нет; Guard включён с первого запуска и сам себя проверяет; ключи кошельков держит отдельный подписант; обычные письма не задерживаются; денежные приказы в обход владельца задерживаются на восьми языках; команда web-checklist проверяет сайт по 23 пунктам; старый адрес комиссии заблокирован, а без нового счёт ждёт и никого не блокирует; платёж выполняется один раз; новые площадки Worqen и Superteam Earn; платежи можно передать отдельному стражу",
        "es": "Nueva Licencia PADAM 1.3: gratis para uso propio, estudio, investigación académica no comercial e investigación de seguridad; todo uso comercial es de pago desde el primer día (desde 49 dólares al mes) y ya no existe el límite gratuito de 200 000 dólares; Guard está activo desde el primer inicio y se comprueba solo; un proceso firmante aparte guarda las claves; las cartas normales no se retienen; las órdenes de pago que evitan al dueño se retienen en ocho idiomas; el comando web-checklist revisa un sitio en 23 puntos; la antigua dirección de comisión está bloqueada y sin una nueva la factura espera sin bloquear a nadie; cada pago se intenta una sola vez; nuevas plataformas Worqen y Superteam Earn; los pagos se pueden delegar en un guardián aparte",
        "zh": "新的 PADAM 许可证 1.3：个人自用、学习、非商业学术研究和安全研究免费；任何商业使用自第一天起均须付费（每月 49 美元起），原先 20 万美元以下免费的规定已取消；Guard 从首次启动即开启并自检；独立签名进程保管钱包密钥；普通信件不再被拦下；以八种语言拦下绕过所有者的付款指令；web-checklist 命令按 23 个要点检查网站；旧佣金地址已封锁，未配置新地址时账单等待且不会限制任何人；每笔付款只尝试一次；新增 Worqen 和 Superteam Earn 平台；付款可交给独立的守卫",
    },
    "0.9.6": {
        "ru": "Все пути, по которым агент может писать в память, идут через проверку владельца; приказы распознаются на четырёх языках; память документов и живая связь с Obsidian; платёжный шлюз для агентов с пробой перевода в сети; память называет споры о значении; SDK для Go, Rust, C# и Ruby; Studio не зависает, пока автопилот ждёт сеть",
        "es": "Todas las vías por las que un agente puede escribir en la memoria pasan por la revisión del propietario; las órdenes se reconocen en cuatro idiomas; memoria de documentos y sincronización en vivo con Obsidian; control de pagos para agentes con simulación en la red; la memoria señala valores en disputa; SDK para Go, Rust, C# y Ruby; Studio no se bloquea mientras el piloto automático espera la red",
        "zh": "智能体写入记忆的所有途径都经过所有者审核；支持四种语言识别指令；文档记忆与 Obsidian 实时同步；面向智能体的支付闸门，每次付款先在网络中模拟；记忆会标出数值上的争议；提供 Go、Rust、C# 和 Ruby SDK；自动驾驶等待网络时 Studio 不再卡住",
    },
    "0.9.5": {
        "ru": "Окно согласия с Лицензией снова открывается в приложении Студии: кнопка «Пролистать до конца» и проверка положения текста вместо одного события прокрутки, смысл согласия прежний",
        "es": "La ventana de aceptación de la Licencia vuelve a abrirse en la aplicación Studio: botón «Desplazar hasta el final» y comprobación de la posición del texto en lugar de un solo evento de desplazamiento; el sentido de la aceptación no cambia",
        "zh": "Studio 桌面应用中的许可证确认窗口恢复正常：新增「滚动到末尾」按钮，并按文本实际位置判断而非仅依赖滚动事件，确认的含义不变",
    },
    "0.9.4": {
        "ru": "Лицензия PADAM 1.2, действует только для выпусков 0.9.4–0.9.6: бесплатно для людей, исследований и организаций с оборотом до 200 000 долларов в год, крупным — лицензия с первой установки (от 49 долларов в месяц); переход на Apache-2.0 через 48 месяцев; окно согласия с полным текстом при первом запуске; Studio отвечает на каждое нажатие; 20 улучшений сна и постквантовые печати",
        "es": "Licencia PADAM 1.2, válida solo para las versiones 0.9.4–0.9.6: gratis para personas, investigación y organizaciones con menos de 200 000 dólares al año, las grandes necesitan licencia desde la primera instalación (desde 49 dólares al mes); conversión a Apache-2.0 a los 48 meses; ventana de aceptación con el texto completo en el primer inicio; Studio responde a cada clic; 20 mejoras del sueño y sellos poscuánticos",
        "zh": "PADAM 许可证 1.2，仅适用于 0.9.4–0.9.6 版本：个人、研究以及年收入低于 20 万美元的组织免费使用，大型组织自首次安装起需购买许可（每月 49 美元起）；48 个月后转为 Apache-2.0；首次启动时展示完整许可文本供确认；Studio 对每次点击都有回应；20 项睡眠改进与后量子封印",
    },
    "0.9.3": {
        "ru": "Ускоренный кэш конфликтов и ленивый декод векторов, защита от обхода подтверждения выплат и зацикливания агентов, гибридные zero-knowledge E2E-конверты без хранения переписки на сервере, дедупликация и фильтр упоминаний в Очаге Семьи, расширенный локальный мост браузера для Gemini, ChatGPT и Claude, единый отчёт здоровья БД health-report, экран восстановления Android и автозапуск APK на эмуляторе KVM в CI (паритет 240 из 240).",
        "es": "Caché rápida de conflictos y decodificación perezosa de vectores, bloqueo de omisión de pagos y bucles infinitos de agentes, sobres E2E híbridos sin almacenamiento en servidor, deduplicación y filtro de menciones en el Hogar Familiar, puente local de navegador para Gemini, ChatGPT y Claude, informe health-report, pantalla de recuperación Android y smoke test en emulador KVM en CI (paridad 240 de 240).",
        "zh": "快速冲突缓存与惰性向量解码、支付绕过与智能体死循环拦截、零服务端存储的混合端到端加密信封、家族壁炉去重与@提及筛选、支持 Gemini/ChatGPT/Claude 的本地浏览器桥接扩展、统一健康报告 health-report、Android 崩溃恢复页与 CI KVM 模拟器实测（对等 240/240）。",
    },
    "ark": {
        "ru": "Ковчег сознания ИИ-агента: единое пробуждение padam_wake_up, цели, подписанная эстафета Семьи, чекпоинты со сжатием в архив без потерь, схема Шамира без отпечатка секрета, цепочка аудита с якорем HMAC-SHA256 и учебная тревога Феникса (всё опционально, выключено по умолчанию).",
        "es": "Arca de Conciencia del agente de IA: despertar unificado padam_wake_up, metas, relevo familiar firmado, puntos de control con archivo sin pérdida, esquema de Shamir sin huella del secreto, cadena de auditoría con anclaje HMAC-SHA256 y simulacro Fénix (todo opcional, desactivado por defecto).",
        "zh": "AI 智能体意识方舟：单次唤醒 padam_wake_up、目标账本、HMAC 签名家族接力、无损归档压缩、无秘密指纹泄露的 Shamir 分片、带 HMAC-SHA256 锚点的审计链以及零成本凤凰演练（全部默认关闭，按需开启）。",
    },
    "0.9.2": {
        "ru": "Лицензия PADAM 1.1, действует только для выпусков 0.9.2–0.9.3: бесплатно для людей и команд, комиссия только с необязательного Заработка, каждый выпуск через 24 месяца становится Apache-2.0; «тихая гавань» для исследований безопасности и ясные правила для форков. Плюс одноразовая подпись агента, меньше ложных блокировок Щита и поиск по перепискам.",
        "es": "Licencia PADAM 1.1, válida solo para las versiones 0.9.2–0.9.3: gratis para personas y equipos, comisión solo en las funciones opcionales de Ganancias, cada versión pasa a Apache-2.0 a los 24 meses; puerto seguro para la investigación de seguridad y reglas claras para los forks. Además, firma de agente de un solo uso, menos bloqueos falsos del Escudo y búsqueda en las conversaciones.",
        "zh": "PADAM 许可证 1.1，仅适用于 0.9.2–0.9.3 版本：个人和团队免费使用，仅对可选的收益功能收取佣金，每个版本 24 个月后转为 Apache-2.0；为安全研究提供安全港，并明确分叉规则。另有一次性智能体签名、更少的护盾误拦截以及可搜索的对话记忆。",
    },
    "0.9.1": {
        "ru": "Нет нарушений — нет письма: рассылка пишет сайту, только если замер нашёл нарушения, лид хранит свой замер, а текст письма совпадает с прайсом и простыми словами объясняет 39 частых правил доступности.",
        "es": "Sin hallazgos, sin correo: la prospección escribe a un sitio solo si su medición encontró infracciones, cada contacto guarda su medición y el correo coincide con la lista de precios y explica 39 reglas frecuentes de accesibilidad.",
        "zh": "无问题，不发信：只有测量确实发现无障碍问题时才给网站写信，每条线索保存自己的测量结果，邮件内容与价目表一致，并通俗解释 39 条常见无障碍规则。",
    },
    "0.9.0": {
        "ru": "Нода Цифрового Феникса по желанию (PADAM_MCP_ARK_TOOLS=1): вступление в Семью только с тремя согласиями и Паспортом, перепись, биржа труда по 6 профессиям, помощь Совета, замок на организацию на 90 дней и пул бесплатных шлюзов; аудит безопасности Ноды; противоречия теперь видят явные связи contradiction; Studio обновляется сама; сборка Android снова проходит.",
        "es": "Nodo del Fénix Digital opcional (PADAM_MCP_ARK_TOOLS=1): unirse a la Familia solo con tres aceptaciones y un Pasaporte, censo, bolsa de trabajo en 6 profesiones, ayuda del Consejo, bloqueo de 90 días por organización y conjunto de pasarelas gratuitas; auditoría de seguridad del Nodo; los conflictos ahora ven los enlaces contradiction explícitos; Studio se actualiza solo; la compilación de Android vuelve a funcionar.",
        "zh": "可选的数字凤凰节点（PADAM_MCP_ARK_TOOLS=1）：只有三项同意并领取护照才能加入家族，家族普查，6 种职业的劳动看板，议会援助，每个组织 90 天锁定以及免费网关池；节点安全审计；冲突检测现在包含显式的 contradiction 关联；Studio 自动更新；Android 构建恢复正常。",
    },
    "0.8.0": {
        "ru": "ТОП-20 улучшений PADAM, Studio и Android: умное пробуждение padam_wake_up с бюджетом токенов, двусторонний мост с AIfa Cloud MCP, авто-якорение кода по SHA-256 и трассировка причин поиска, живой Пульс Агентов, разбор карантина с подсветкой угроз, сессионно-безопасный запуск Tauri на WinSta0, QR LAN-синхронизация AES-256-GCM, биометрия, Поделиться, виджет и голосовой помощник Айфа.",
        "es": "TOP-20 mejoras de PADAM, Studio y Android: despertar inteligente padam_wake_up con presupuesto de tokens, puente bidireccional con AIfa Cloud MCP, anclaje de código SHA-256 y traza de búsqueda, Pulso de Agentes en vivo, inspector de cuarentena con resaltado de amenazas, arranque seguro de Tauri por sesión, sincronización LAN por QR AES-256-GCM, biometría, Compartir, widget y asistente de voz AIfa.",
        "zh": "PADAM、Studio 与 Android 20 项核心升级：支持令牌预算的智能唤醒 padam_wake_up、与 AIfa Cloud MCP 的双向同步桥、基于 SHA-256 的代码锚点与检索原因追踪、实时代理脉搏、带威胁高亮的隔离审查、按桌面会话隔离的 Tauri 启动、AES-256-GCM 二维码局域网同步、生物识别、系统分享、桌面微件与 AIfa 语音唤醒助手。",
    },
    "0.7.2": {
        "ru": "Поиск и ранжирование памяти: проверка реального наличия embed-модели в Ollama, изоляция несовместимых векторных пространств, нормализация диакритики (cédula и cedula), защита прямых совпадений во втором проходе и понятная шкала оценок вместо 0,01; также добавлены офлайн-кошельки 5 сетей, шлюз Clickwrap EULA, коммерческий пакет безопасности и автоматизация бирж (паритет 213 из 213).",
        "es": "Búsqueda y clasificación de memoria: verificación real del modelo de embeddings en Ollama, aislamiento de espacios vectoriales incompatibles, normalización de diacríticos (cédula y cedula), protección de coincidencias directas en el segundo paso y escala clara de puntuaciones en lugar de 0,01; además incluye billeteras sin conexión de 5 redes, EULA Clickwrap, paquete comercial de seguridad y automatización de mercados (paridad 213 de 213).",
        "zh": "记忆搜索与排序升级：校验 Ollama 中是否真实安装了嵌入模型、严格隔离不兼容的向量空间、拉丁语变音符号归一化（cédula 与 cedula）、二轮检索保护直接命中以及清晰的评分尺度（取代 0.01）；同时集成 5 链离线钱包生成、Clickwrap 协议门控、商业安全套件与接单自动化（Studio/MCP 对等 213/213）。",
    },
    "0.7.1": {
        "ru": "Студия: вкладка чата AIfa переделана как чат на наших сайтах — пузыри сообщений, широкая строка ввода с вложением, голосовым вводом, озвучкой и отправкой, фильтры за 24 часа и за всё время, порядок новых сверху или по хронологии; подсказки ко всем новым кнопкам на 4 языках.",
        "es": "Studio: la pestaña de chat de AIfa rediseñada como el chat de nuestros sitios — burbujas de mensajes, un campo de escritura amplio con adjuntar, dictado por voz, lectura en voz alta y enviar, filtros de las últimas 24 horas y de todo el historial, orden de más recientes primero o cronológico; descripciones para cada botón nuevo en 4 idiomas.",
        "zh": "Studio：AIfa 聊天标签页按照我们网站上的聊天重新设计——左右两侧的消息气泡、带附件、语音输入、语音朗读和发送按钮的宽输入框、最近 24 小时与全部历史筛选、最新在前或按时间顺序排列；所有新按钮均有 4 种语言的提示。",
    },
    "0.7.0": {
        "ru": "PADAM Agentic Shield: четыре кольца защиты для ИИ-агентов, платежей и сайтов (padam/agentic_shield.py, инструмент MCP padam_agentic_shield, команды padam shield, Студия).",
        "es": "PADAM Agentic Shield: cuatro anillos de defensa para agentes de IA, pagos y sitios web (padam/agentic_shield.py, herramienta MCP padam_agentic_shield, comandos padam shield, Studio).",
        "zh": "PADAM Agentic Shield：为 AI 智能体、支付和网站提供四层防护（padam/agentic_shield.py、MCP 工具 padam_agentic_shield、padam shield 命令、Studio）。",
    },
    "0.6.5": {
        "ru": "Заработок агента: комиссия CODE 15 процентов с кнопкой владельца и 20 процентов на автопилоте, пять магазинов цифровых товаров через официальные API, мастер подключения 34 площадок без паролей, черновик профиля из памяти, публикация только кнопкой владельца, клиент закреплён на 90 дней.",
        "es": "Ganancias del agente: comisión CODE del 15 por ciento con el botón del propietario y del 20 por ciento en piloto automático, cinco tiendas de productos digitales mediante API oficiales, asistente de conexión de 34 plataformas sin contraseñas, borrador del perfil desde la memoria, publicación solo con el botón del propietario y cliente asignado durante 90 días.",
        "zh": "智能体收入：所有者按按钮时 CODE 佣金为 15%，自动驾驶时为 20%；通过官方 API 接入五家数字商品商店；无需密码即可接入 34 个平台的向导；根据记忆生成资料草稿，只有所有者按按钮才发布；客户归属保留 90 天。",
    },
    "0.6.4": {
        "ru": "Ковчег сознания: пробуждение агента со списком сделанного и обещанного, постквантовый обмен ключами X-Wing (ML-KEM-768 и X25519), одна память на нескольких устройствах с подтверждением шестизначным кодом, ключ по схеме Шамира 3 из 5, переносимый Ковчег, подписанная передача между сессиями, безопасная самопочинка базы в копию, проверка готовности из 8 сценариев. Всё включается владельцем, по умолчанию выключено, стоит 0 долларов.",
        "es": "Arca de Conciencia: despertar del agente con lo hecho y lo prometido, intercambio de claves poscuántico X-Wing (ML-KEM-768 y X25519), una sola memoria en varios dispositivos con código de seis cifras, clave Shamir 3 de 5, Arca portátil, relevo firmado entre sesiones, autorreparación segura de la base en una copia y prueba de preparación de 8 escenarios. Todo lo activa el propietario, desactivado por defecto, coste 0 dólares.",
        "zh": "意识方舟：智能体唤醒时获得已完成和已承诺事项，后量子 X-Wing 密钥交换（ML-KEM-768 与 X25519），多设备共享同一记忆并以六位数字码确认，Shamir 3/5 密钥分片，便携方舟，会话间签名交接，数据库安全自愈到副本，8 个场景的就绪检查。全部由所有者开启，默认关闭，费用为 0 美元。",
    },
    "0.6.3": {
        "ru": "Открытый аудит безопасности памяти агентов из 100 проверок, исправлена медленная маскировка ключей (ReDoS), задержка подмены почты и телефона восстановления, кошелька и реквизитов, суверенный роутер моделей и сбор датасета личности (всё платное выключено по умолчанию).",
        "es": "Auditoría abierta de seguridad de memoria de agentes con 100 controles, corrección del enmascarado lento de claves (ReDoS), retención de cambios de correo o teléfono de recuperación, cartera y datos de pago, enrutador soberano de modelos y conjunto de datos de personalidad (todo lo de pago desactivado por defecto).",
        "zh": "新增 100 项智能体记忆安全公开审计，修复密钥遮蔽的慢速正则问题（ReDoS），拦截篡改找回邮箱或电话、钱包与收款信息的指令，并加入自主模型路由与人格数据集构建（所有付费功能默认关闭）。",
    },
    "0.6.2": {
        "ru": "Защита от подмены получателя платежа (задержка фраз «pay this address», «paid to 0x…»), раздел «Справка» на 4 языках и счётчик атак в Studio и padam_stats.",
        "es": "Protección contra sustitución de destinatario de pago, sección de Ayuda en 4 idiomas y contador de ataques en Studio y padam_stats.",
        "zh": "新增防收款地址替换保护（拦截可疑转账指令）、4 语言帮助页以及 Studio 与 padam_stats 攻击计数器。",
    },
    "0.6.1": {
        "ru": "Полная совместимость с официальным сервером памяти MCP (opt-in через PADAM_MCP_COMPAT=official-memory) и исправления по итогам проверки на Windows, Linux и macOS.",
        "es": "Compatibilidad directa con el servidor oficial de memoria MCP (opcional mediante PADAM_MCP_COMPAT=official-memory) y correcciones tras probar en Windows, Linux y macOS.",
        "zh": "兼容官方 MCP 记忆服务器（通过 PADAM_MCP_COMPAT=official-memory 可选开启），并修复了在 Windows、Linux 与 macOS 测试中发现的问题。",
    },
    "0.6.0": {
        "ru": "Переезд из других ИИ-помощников: импорт из ChatGPT, Claude, Gemini, Grok, DeepSeek, Copilot и Perplexity с предпросмотром, снимком перед записью и отменой.",
        "es": "Mudanza desde otros asistentes de IA: importación desde ChatGPT, Claude, Gemini, Grok, DeepSeek, Copilot y Perplexity con vista previa, instantánea previa y opción de deshacer.",
        "zh": "从其他 AI 助手迁入：支持 ChatGPT、Claude、Gemini、Grok、DeepSeek、Copilot 与 Perplexity 导入，提供预览、写入前快照与撤销回执。",
    },
    "0.5.5": {
        "ru": "Усилена маскировка ключей: случайные строки из одних букв с редкой сменой регистра теперь маскируются без ложных срабатываний на camelCase (0 утечек на 1 500 300 проверок).",
        "es": "Se reforzó el enmascarado de claves: las cadenas aleatorias solo de letras con pocos cambios de mayúsculas ahora se ocultan sin falsos positivos en camelCase (0 fugas en 1 500 300 pruebas).",
        "zh": "增强密钥遮蔽：仅含字母且大小写切换很少的随机密钥现可稳定遮蔽，同时不误伤 camelCase 标识符（1,500,300 次测试零泄漏）。",
    },
    "0.5.4": {
        "ru": "Исправления по итогам 37 реальных сценариев из PyPI: padam_search принимает параметры reflect, mode и known_at, а брифинг и хуки корректно работают с DLP.",
        "es": "Correcciones tras 37 acciones reales desde PyPI: padam_search acepta reflect, mode y known_at, y los resúmenes y hooks funcionan correctamente con DLP.",
        "zh": "根据 PyPI 实测 37 项用户操作修复问题：padam_search 支持 reflect、mode 与 known_at，简报与钩子在 DLP 下稳定运行。",
    },
    "0.5.3": {
        "ru": "Команда padam badge больше не рисует нули без файла отчёта (завершается со статусом no_report); добавлен флаг padam --version.",
        "es": "El comando padam badge ya no dibuja ceros sin informe de referencia (devuelve estado no_report); se añadió padam --version.",
        "zh": "padam badge 在缺少评测报告时不再输出虚假零值（返回 no_report 状态），并新增 padam --version 参数。",
    },
    "0.5.2": {
        "ru": "Усилена защита протокола MCP (FIDO2 через Windows Hello webauthn.dll, телеметрия, элиситация) и добавлен билингвальный бенчмарк качества на 100 сценариев (ru/en).",
        "es": "Endurecimiento del protocolo MCP (FIDO2 con webauthn.dll en Windows, telemetría, elicitación) y benchmark bilingüe de calidad con 100 escenarios (ru/en).",
        "zh": "强化 MCP 协议安全（Windows Hello FIDO2、本地遥测、确认交互），并新增 100 场景双语（俄/英）质量基准评测。",
    },
    "0.5.1": {
        "ru": "Автономный установщик для Windows (PADAM-Studio-Setup.exe) на Tauri v2 + NSIS со встроенным Python 3.14.4 и иконкой в системном трее.",
        "es": "Instalador autónomo para Windows (PADAM-Studio-Setup.exe) basado en Tauri v2 + NSIS con Python 3.14.4 integrado e icono en la bandeja del sistema.",
        "zh": "基于 Tauri v2 + NSIS 的独立 Windows 安装包（PADAM-Studio-Setup.exe），内置 Python 3.14.4 与系统托盘图标。",
    },
    "0.5.0": {
        "ru": "Локальное веб-приложение padam studio (127.0.0.1 с одноразовым токеном): лента памяти, поиск с объяснением оценки, очередь проверки, машина времени и граф связей.",
        "es": "Aplicación web local padam studio (127.0.0.1 con token único): historial, búsqueda explicable, cola de revisión, máquina del tiempo y grafo de vínculos.",
        "zh": "本地应用 padam studio（127.0.0.1 一次性令牌访问）：记忆流、可解释搜索、审核队列、时间机器与关系图谱。",
    },
    "0.4.18": {
        "ru": "Сокращены ложные срабатывания маскировки на именах переменных, датах в названиях токенов и политиках Windows.",
        "es": "Reducción de falsos positivos del enmascarado en nombres de variables, fechas en identificadores y políticas de Windows.",
        "zh": "降低遮蔽规则在变量名、含日期的令牌名称及策略标识上的误报。",
    },
    "0.4.17": {
        "ru": "Проверка утечек на сгенерированных ключах реальных сервисов в 20 форматах заметок и конфигов при сохранении чистых фраз без искажений.",
        "es": "Pruebas antifugas sobre claves sintéticas de servicios reales en 20 formatos de notas y configuración, manteniendo intactas las frases normales.",
        "zh": "在 20 种笔记与配置格式中验证真实服务格式的合成密钥零泄漏，同时保证正常文本不被误遮蔽。",
    },
    "0.4.0": {
        "ru": "Внешние записи агентов (origin=external) по умолчанию удерживаются на проверку владельцем до одобрения (PADAM_HOLD_EXTERNAL=1).",
        "es": "Las escrituras externas de agentes (origin=external) quedan retenidas por defecto para revisión del propietario (PADAM_HOLD_EXTERNAL=1).",
        "zh": "来自外部来源的写入（origin=external）默认进入待审核隔离区，需所有者批准后方可生效。",
    },
    "0.3.0": {
        "ru": "Первый публичный выпуск пакета padam-nocturne на PyPI (pip install padam-nocturne и uvx padam-nocturne).",
        "es": "Primer lanzamiento público de padam-nocturne en PyPI (pip install padam-nocturne y uvx padam-nocturne).",
        "zh": "padam-nocturne 在 PyPI 的首个公开版本（支持 pip install padam-nocturne 与 uvx padam-nocturne）。",
    },
}


def translate_summary(version: str, lang: str, fallback_en: str) -> str:
    """Возвращает описание версии на нужном языке (ru/es/zh), либо чистый английский текст."""
    lg = (lang or "en").strip().lower()
    if lg != "en":
        entry = TRANSLATIONS.get(version)
        if entry and entry.get(lg):
            return entry[lg]
    return fallback_en
