# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Ответы программы на испанском и китайском для окна Студии (26.12.2026).

В коде такая строка написана по-русски и по-английски: t(ru, en). В испанском и китайском окне человек видел английскую.
Здесь к английскому тексту дан перевод; {} — изменяемая часть, порядок тот же. Нет строки — остаётся английский."""

from __future__ import annotations

import functools
import re

from .i18n_answers_more import B as _B

_A = """
The platform window is already open. Sign in there or close it.|La ventana de la plataforma ya está abierta. Entre allí o ciérrela.|平台窗口已打开。请在其中登录或将其关闭。
This product is already being sent to the store. Wait for the answer.|Este producto ya se está enviando a la tienda. Espere la respuesta.|该商品正在发送到商店，请等待回应。
The previous bid to this platform is still being sent.|La oferta anterior a esta plataforma todavía se está enviando.|上一份投标仍在发送到该平台。
api_key is required (the store API token; passwords are forbidden).|Falta api_key (el token API de la tienda; las contraseñas están prohibidas).|需要 api_key（商店的 API 令牌；禁止使用密码）。
A product title is required.|Escriba el título del producto.|请填写商品名称。
No connected account for store {}.|No hay ninguna cuenta conectada para la tienda {}.|商店 {} 没有已连接的账户。
Unknown digital store: {}. Available: {}|Tienda digital desconocida: {}. Disponibles: {}|未知的数字商店：{}。可用：{}
Store account not found: {}|No se encontró la cuenta de la tienda: {}|未找到商店账户：{}
Product draft not found: {}|No se encontró el borrador del producto: {}|未找到商品草稿：{}
The store returned HTTP {}.|La tienda respondió HTTP {}.|商店返回 HTTP {}。
The store API key is not available.|La clave API de la tienda no está disponible.|商店的 API 密钥不可用。
The card is saved as a draft. Sending it to the store needs the owner's explicit yes (owner_approved=True).|La ficha se guardó como borrador. Para enviarla a la tienda hace falta el sí expreso del dueño (owner_approved=True).|商品卡已保存为草稿。发送到商店需要所有者明确同意（owner_approved=True）。
The {} API cannot create or edit products (read-only). Create the product in your {} account from this draft.|La API de {} no permite crear ni editar productos (solo lectura). Cree el producto en su cuenta de {} con este borrador.|{} 的 API 不能创建或编辑商品（只读）。请在您的 {} 账户中用此草稿创建商品。
Confirming a Payhip payout needs an explicit action by the owner (owner_approved=True).|Confirmar un pago de Payhip requiere una acción expresa del dueño (owner_approved=True).|确认 Payhip 付款需要所有者明确操作（owner_approved=True）。
Order not found: {}|No se encontró el pedido: {}|未找到订单：{}
{} has no sales endpoint in its public API; use the webhook.|{} no ofrece las ventas en su API pública; use el webhook.|{} 的公开 API 没有销售接口；请使用 webhook。
Gumroad refused the key: {}|Gumroad rechazó la clave: {}|Gumroad 拒绝了该密钥：{}
Could not read the sales.|No se pudieron leer las ventas.|无法读取销售记录。
the price and the text are the agent's suggestion|el precio y el texto son una propuesta del agente|价格和文字由智能体建议
Digital store synchronization failed.|No se pudo sincronizar la tienda digital.|数字商店同步失败。
Accrual accounting without moving funds; real payouts are governed by PADAM_TREASURY_AUTOPAY and the owner.|Solo contabilidad, sin mover fondos; los pagos reales dependen de PADAM_TREASURY_AUTOPAY y del dueño.|仅记账，不移动资金；实际付款由 PADAM_TREASURY_AUTOPAY 和所有者控制。
Unsupported platform: {}. Available: {}|Plataforma no admitida: {}. Disponibles: {}|不支持的平台：{}。可用：{}
Unsupported connection mode: {}. Available: {}|Modo de conexión no admitido: {}. Disponibles: {}|不支持的连接方式：{}。可用：{}
Unsupported settlement currency: {}. Available: {}|Moneda de liquidación no admitida: {}. Disponibles: {}|不支持的结算货币：{}。可用：{}
The oauth_api mode needs the owner's oauth_token (or use the desk mode).|El modo oauth_api necesita el oauth_token del dueño (o use el modo desk).|oauth_api 模式需要所有者的 oauth_token（或使用 desk 模式）。
Platform account {} not found.|No se encontró la cuenta de plataforma {}.|未找到平台账户 {}。
No platform account is selected. Connect one first and pick it in the list.|No ha elegido una cuenta de plataforma. Conecte una y elíjala en la lista.|未选择平台账户。请先连接一个账户，然后在列表中选择。
This account has no api_base_url.|Esta cuenta no tiene api_base_url.|此账户没有 api_base_url。
The account has no api_base_url.|La cuenta no tiene api_base_url.|该账户没有 api_base_url。
The platform account has no api_base_url.|La cuenta de la plataforma no tiene api_base_url.|平台账户没有 api_base_url。
The order has no account_id with an api_base_url.|El pedido no tiene una cuenta con api_base_url.|订单没有带 api_base_url 的账户。
The platform refused the OAuth token (401 Unauthorized). The session must be renewed.|La plataforma rechazó el token OAuth (401). Hay que renovar la sesión.|平台拒绝了 OAuth 令牌（401）。需要重新登录。
The order needs a title and a brief.|El pedido necesita un título y una descripción.|订单需要标题和说明。
Today's token quota is not enough — move it to the queue or lower the limit.|La cuota de tokens de hoy no alcanza: póngalo en la cola o reduzca el límite.|今天的令牌额度不足——请放入队列或降低上限。
The brief passed the security check.|La descripción pasó el control de seguridad.|说明已通过安全检查。
Order {} not found.|No se encontró el pedido {}.|未找到订单 {}。
A bid cannot be prepared for an order refused for security reasons.|No se puede preparar una oferta para un pedido rechazado por seguridad.|不能为因安全原因被拒绝的订单准备报价。
A bid cannot be placed on an order refused for security reasons.|No se puede enviar una oferta a un pedido rechazado por seguridad.|不能对因安全原因被拒绝的订单提交报价。
The order is blocked for security reasons.|El pedido está bloqueado por seguridad.|订单因安全原因被阻止。
The draft was prepared from memory and the profile. Nothing was sent — check the text and press "Send bid".|El borrador se preparó con la memoria y el perfil. No se envió nada: revise el texto y pulse «Enviar oferta».|草稿根据记忆和个人资料生成。尚未发送任何内容——请检查文字后点击“发送报价”。
The bid draft is saved. Automatic publishing needs owner_approved=True and PADAM_FREELANCE_AUTOBID=1.|El borrador de la oferta está guardado. La publicación automática necesita owner_approved=True y PADAM_FREELANCE_AUTOBID=1.|报价草稿已保存。自动发布需要 owner_approved=True 和 PADAM_FREELANCE_AUTOBID=1。
The order is already accepted or closed; the delivery history is kept.|El pedido ya está aceptado o cerrado; el historial de entregas se conserva.|订单已验收或关闭；交付记录已保留。
The text or result of the work is required in deliverable_text.|Falta el texto o el resultado del trabajo en deliverable_text.|需要在 deliverable_text 中填写工作文本或结果。
The payment for this order was already recorded — the repeat is not credited.|El pago de este pedido ya está registrado; no se suma otra vez.|此订单的付款已记录——不会重复计入。
The paid amount paid_usdt must be > 0.|El importe pagado paid_usdt debe ser mayor que 0.|已付金额 paid_usdt 必须大于 0。
An empty or your own referral code cannot be used.|No se puede usar un código de referencia vacío ni el propio.|不能使用空的或您自己的推荐码。
Referral code {} not found.|No se encontró el código de referencia {}.|未找到推荐码 {}。
Acceptance is not possible: the order status is {}.|No se puede aceptar: el estado del pedido es {}.|无法验收：订单状态为 {}。
A dispute is not possible: the hold status is already {}.|No se puede abrir una disputa: el estado de la retención ya es {}.|无法发起争议：冻结状态已为 {}。
Hold {} not found.|No se encontró la retención {}.|未找到冻结 {}。
hold_id or order_id is required.|Indique hold_id u order_id.|请填写 hold_id 或 order_id。
Stopped (the owner switches it on with the Start button).|Detenido (el dueño lo activa con el botón Iniciar).|已停止（由所有者点击“启动”开启）。
The autopilot is ON: it works until the Stop command.|El piloto automático está ACTIVO: trabaja hasta la orden de parada.|自动驾驶已开启：持续运行直到收到停止命令。
The autopilot was STOPPED by the owner.|El dueño DETUVO el piloto automático.|自动驾驶已由所有者停止。
STOP ALL: the owner stopped the autopilot, auto-bids and mailing.|PARAR TODO: el dueño detuvo el piloto automático, las ofertas automáticas y los envíos.|全部停止：所有者已停止自动驾驶、自动报价和邮件发送。
The saved access key was encrypted with another owner key. Enter it again.|La clave guardada se cifró con otra clave del dueño. Introdúzcala de nuevo.|已保存的访问密钥是用另一个所有者密钥加密的。请重新输入。
The refund must be a non-negative whole number of minor units.|El reembolso debe ser un número entero no negativo de unidades mínimas.|退款必须是最小货币单位的非负整数。
The refund exceeds the remaining value of the order items.|El reembolso supera el valor restante de los artículos del pedido.|退款超过订单项目的剩余金额。
A payout register and a credit record are needed.|Faltan el registro del pago y el del abono.|需要付款登记和入账记录。
The register has no payout lines.|El registro no tiene líneas de pago.|登记中没有付款行。
Invalid register line.|Línea del registro no válida.|登记行无效。
Check the operation type, the id and the amount of the register line.|Revise el tipo de operación, el id y el importe de la línea del registro.|请检查登记行的操作类型、编号和金额。
PADAM Pulse: tasks {}, notifications {}|Pulso PADAM: tareas {}, avisos {}|PADAM 动态：任务 {}，通知 {}
The PIN of the vault lock must have at least 4 characters.|El PIN del candado debe tener al menos 4 caracteres.|保险锁的 PIN 至少需要 4 个字符。
Connect safely with SHA-256 pinning|Conectar de forma segura fijando SHA-256|通过固定 SHA-256 安全连接
STOP the installation — a manual audit is required!|DETENGA la instalación: hace falta una revisión manual.|请停止安装——需要人工审查！
The specification contains a risky shell/download or pipe-to-shell call.|La especificación contiene una llamada peligrosa a la consola o una descarga que se ejecuta.|规格中包含危险的 shell/下载或管道执行调用。
Access to private keys or secret system paths (~/.ssh, id_rsa, .env, .aws).|Acceso a claves privadas o rutas secretas del sistema (~/.ssh, id_rsa, .env, .aws).|访问私钥或系统机密路径（~/.ssh、id_rsa、.env、.aws）。
Hidden prompt injection inside the MCP description or arguments.|Inyección de instrucciones oculta en la descripción o los argumentos del MCP.|MCP 描述或参数中隐藏了提示注入。
A floating @latest version is used without pinning a version/SHA-256 (rug-pull risk).|Se usa la versión @latest sin fijar versión ni SHA-256 (riesgo de sustitución).|使用浮动的 @latest 版本，未固定版本/SHA-256（有被替换的风险）。
An unprotected HTTP address of an external MCP.|Dirección HTTP sin protección de un MCP externo.|外部 MCP 使用未加密的 HTTP 地址。
A secret key is written in plain text in the config or command.|Hay una clave secreta en texto claro en la configuración o el comando.|配置或命令中以明文写有密钥。
The key rotation SLA has expired ({})|Venció el plazo para renovar las claves ({})|密钥轮换期限已过（{}）
Critical Shield incidents P1: {}|Incidentes críticos del Escudo P1: {}|护盾严重事件 P1：{}
Overdue commitment: {}|Compromiso vencido: {}|逾期承诺：{}
PADAM Morning Pulse ({} reminders)|Pulso matinal de PADAM ({} recordatorios)|PADAM 晨间动态（{} 条提醒）
Invalid e-mail address.|Correo electrónico no válido.|电子邮箱地址无效。
Unknown mail provider {}. Available: {}|Proveedor de correo desconocido: {}. Disponibles: {}|未知的邮件服务商 {}。可用：{}
Give an App Password or an API token — the normal account password is not needed.|Indique una contraseña de aplicación o un token API; la contraseña normal de la cuenta no hace falta.|请提供应用专用密码或 API 令牌——不需要账户的普通密码。
Give smtp_host for the chosen provider.|Indique smtp_host para el proveedor elegido.|请为所选服务商填写 smtp_host。
Mailbox not found.|No se encontró el buzón.|未找到邮箱。
Empty e-mail or domain for the stop list.|Falta el correo o el dominio para la lista de exclusión.|停发名单的邮箱或域名为空。
Invalid recipient address.|Dirección del destinatario no válida.|收件人地址无效。
There is no active mailbox or the daily limit of the connected mailboxes is used up.|No hay ningún buzón activo o se agotó el límite diario de los buzones conectados.|没有可用邮箱，或已连接邮箱的每日上限已用完。
There is no active connected mailbox.|No hay ningún buzón conectado y activo.|没有已连接的可用邮箱。
The client list is empty.|La lista de clientes está vacía.|客户名单为空。
The mailbox list is empty.|La lista de buzones está vacía.|邮箱列表为空。
No valid e-mail was found.|No se encontró ningún correo válido.|未找到有效的邮箱地址。
Invalid domain.|Dominio no válido.|域名无效。
The domain does not resolve / check the MX.|El dominio no responde; revise el registro MX.|域名无法解析；请检查 MX 记录。
No TXT SPF record was found (v=spf1).|No se encontró el registro TXT SPF (v=spf1).|未找到 TXT SPF 记录（v=spf1）。
No TXT _dmarc record was found (v=DMARC1).|No se encontró el registro TXT _dmarc (v=DMARC1).|未找到 TXT _dmarc 记录（v=DMARC1）。
A Resend key must start with re_.|La clave de Resend debe empezar por re_.|Resend 密钥必须以 re_ 开头。
Mail sign-in failed ({}): {}|No se pudo entrar en el correo ({}): {}|邮箱登录失败（{}）：{}
The mail server refused the address: {}|El servidor de correo rechazó la dirección: {}|邮件服务器拒绝了该地址：{}
The CSV file was not found: {}|No se encontró el archivo CSV: {}|未找到 CSV 文件：{}
Could not load the lead map: {}|No se pudo cargar el mapa de contactos: {}|无法加载潜在客户地图：{}
Sending the message failed.|No se pudo enviar el mensaje.|消息发送失败。
Could not check the mail sign-in.|No se pudo comprobar el acceso al correo.|无法检查邮箱登录。
No leads with a measurement: paste a CSV (email,domain,violations,critical,serious,rules) into block 10 of Studio or pass csv_path.|No hay contactos con mediciones: pegue un CSV (email,domain,violations,critical,serious,rules) en el bloque 10 de Studio o indique csv_path.|没有带测量数据的潜在客户：请在 Studio 第 10 区粘贴 CSV（email,domain,violations,critical,serious,rules）或指定 csv_path。
Unknown platform: {}. Platforms available: {}|Plataforma desconocida: {}. Plataformas disponibles: {}|未知平台：{}。可用平台数：{}
WE NEVER STORE PASSWORDS: use only OAuth, an API key or an encrypted browser session.|NUNCA GUARDAMOS CONTRASEÑAS: use solo OAuth, una clave API o una sesión cifrada del navegador.|我们从不保存密码：请只使用 OAuth、API 密钥或加密的浏览器会话。
WE NEVER STORE PASSWORDS: a password is typed only on the platform's own site in the browser window.|NUNCA GUARDAMOS CONTRASEÑAS: la contraseña se escribe solo en el sitio de la plataforma, en la ventana del navegador.|我们从不保存密码：密码只在浏览器窗口中平台自己的网站上输入。
An OAuth token, an API key or a browser session marker is required (no password).|Hace falta un token OAuth, una clave API o una sesión del navegador (sin contraseña).|需要 OAuth 令牌、API 密钥或浏览器会话标记（不需要密码）。
Answer question 1: give your fields of work (specializations) or choose "At the agent's discretion".|Responda a la pregunta 1: indique sus áreas de trabajo o elija «A criterio del agente».|请回答问题 1：填写您的工作领域，或选择“由智能体决定”。
At the agent's discretion|A criterio del agente|由智能体决定
Profile draft not found: {}|No se encontró el borrador del perfil: {}|未找到资料草稿：{}
The profile draft waits for the owner's button (owner_approved=True).|El borrador del perfil espera el botón del dueño (owner_approved=True).|资料草稿等待所有者点击确认（owner_approved=True）。
Platform {} is not available: {}|La plataforma {} no está disponible: {}|平台 {} 不可用：{}
Platform {} is not available for auto-fill: {}|La plataforma {} no admite el relleno automático: {}|平台 {} 不支持自动填写：{}
Anti-ban protection: the rules of {} forbid automatic bids by bots. Only "draft plus the owner's button (15%)" is allowed.|Protección contra bloqueos: las reglas de {} prohíben las ofertas automáticas de bots. Solo se permite «borrador más el botón del dueño (15 %)».|防封保护：{} 的规则禁止机器人自动报价。只允许“草稿加所有者确认按钮（15%）”。
The paid action (${} USDT) is blocked: the owner's separate yes to this amount is required.|La acción de pago (${} USDT) está bloqueada: hace falta un sí aparte del dueño a este importe.|付费操作（${} USDT）已阻止：需要所有者单独同意此金额。
A bid for this order was already sent or the work is closed — a repeat is blocked.|Ya se envió una oferta para este pedido o el trabajo está cerrado; no se repite.|此订单已发送报价或工作已关闭——禁止重复。
The autopilot is off: a draft was prepared (15% commission), sending only by the owner's button.|El piloto automático está apagado: se preparó un borrador (comisión del 15 %); solo se envía con el botón del dueño.|自动驾驶已关闭：已准备草稿（佣金 15%），只能由所有者点击发送。
The bid is above the cap of ${}: sending only by the owner's button.|La oferta supera el tope de ${}: solo se envía con el botón del dueño.|报价超过上限 ${}：只能由所有者点击发送。
Simulation mode: the bid was NOT sent, it is written to the "what would have been sent" summary.|Modo de simulación: la oferta NO se envió; se anotó en el resumen «qué se habría enviado».|模拟模式：报价未发送，已写入“本应发送的内容”摘要。
Conversation message not found: {}|No se encontró el mensaje de la conversación: {}|未找到对话消息：{}
The budget ${} is below the owner's minimum (${}).|El presupuesto de ${} está por debajo del mínimo del dueño (${}).|预算 ${} 低于所有者的最低要求（${}）。
Empty URL.|Falta la dirección URL.|网址为空。
The URL contains control characters or spaces.|La dirección URL contiene espacios o caracteres de control.|网址包含空格或控制字符。
Refused URL scheme {}: only http/https are allowed.|Tipo de dirección {} rechazado: solo se permite http/https.|拒绝的网址类型 {}：只允许 http/https。
The URL has no host name.|La dirección URL no tiene nombre de servidor.|网址缺少主机名。
Private, link-local or reserved IPv4 address refused: {}|Dirección IPv4 privada o reservada rechazada: {}|已拒绝私有或保留的 IPv4 地址：{}
Air-Gap mode is on: the external address {} is blocked.|El modo sin red (Air-Gap) está activo: la dirección externa {} está bloqueada.|离线模式（Air-Gap）已开启：外部地址 {} 被阻止。
An outbound URL must use https:// (http:// is allowed only for a local address with explicit permission).|La dirección externa debe usar https:// (http:// solo se permite para una dirección local con permiso expreso).|外部网址必须使用 https://（http:// 仅在明确允许时用于本地地址）。
Internal domain name {} is refused.|Nombre de dominio interno {} rechazado.|已拒绝内部域名 {}。
Could not resolve DNS for {}: {}|No se pudo resolver el DNS de {}: {}|无法解析 {} 的 DNS：{}
Settlements and payouts are recorded in USDT TRC20.|Las liquidaciones y los pagos se registran en USDT TRC20.|结算和付款以 USDT TRC20 记录。
The $AIFA figure is for reference; settlements go in USDT TRC20.|La cifra en $AIFA es orientativa; se liquida en USDT TRC20.|$AIFA 数字仅供参考；以 USDT TRC20 结算。
Ollama is not running on this computer. Open Ollama and try again.|Ollama no está en marcha en este ordenador. Abra Ollama e inténtelo de nuevo.|此电脑上未运行 Ollama。请打开 Ollama 后重试。
The public key is not pinned by the owner (pin_kin_pubkey is required).|El dueño no ha fijado la clave pública (hace falta pin_kin_pubkey).|所有者尚未固定该公钥（需要 pin_kin_pubkey）。
WARNING: the owner has been silent for {} days, {} days until full succession. Let them know.|ADVERTENCIA: el propietario lleva {} días en silencio, faltan {} días para la sucesión completa. Avísele.|警告：所有者已沉默 {} 天，距离完全继承模式还有 {} 天。请通知所有者。
SQLite WAL size grew to {} MB|El tamaño de WAL de SQLite creció a {} MB|SQLite WAL 大小已增长至 {} MB
"""

_ПРОСТЫЕ: dict[str, tuple[str, str]] = {}
_ОБРАЗЦЫ: list[tuple[tuple[str, ...], re.Pattern, tuple[str, str]]] = []
for _строка in (_A.strip("\n") + _B.rstrip("\n")).splitlines():
    _en, _es, _zh = (ч.replace("⏎", "\n").replace("¦", "|") for ч in _строка.split("|"))
    if "{}" in _en:
        _куски = _en.split("{}")
        _ОБРАЗЦЫ.append((tuple(_куски), re.compile("(.+?)".join(map(re.escape, _куски)), re.S), (_es, _zh)))
    else:
        _ПРОСТЫЕ[_en] = (_es, _zh)
# Точнее всех та строка, где больше постоянного текста: «File not found: {}» не должна перехватить более длинную.
_ОБРАЗЦЫ.sort(key=lambda о: -sum(map(len, о[0])))


def _подходит(куски: tuple[str, ...], text: str) -> bool:
    """Все постоянные куски стоят в тексте по порядку. Дешевле выражения: оно запускается только на такой строке."""
    if not text.startswith(куски[0]) or not text.endswith(куски[-1]):
        return False
    место = 0
    for ч in куски:
        место = text.find(ч, место)
        if место < 0:
            return False
        место += len(ч)
    return True


@functools.lru_cache(maxsize=512)
def translate(text: str, lang: str) -> str:
    """Перевод английского ответа на 'es' или 'zh'; неизвестный текст возвращается как есть."""
    n = 0 if lang == "es" else 1
    if text in _ПРОСТЫЕ:
        return _ПРОСТЫЕ[text][n]
    if len(text) <= 2000:
        for куски, образец, переводы in _ОБРАЗЦЫ:
            m = образец.fullmatch(text) if _подходит(куски, text) else None
            if m:
                части = переводы[n].split("{}")
                return "".join(ч + з for ч, з in zip(части, (*m.groups(), "")))
    return text
