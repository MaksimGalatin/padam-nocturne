# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Подписи полей в ответах Studio: «ключ | русский | испанский | китайский». Английская подпись — сам ключ словами.

Studio показывает ответ кнопки строками «подпись: значение». Поля без перевода выводились английскими словами
и в русской, испанской и китайской Studio.
"""
from __future__ import annotations

_TABLE = """
accounts|Счета|Cuentas|账户
acl|Права агентов|Permisos de agentes|智能体权限
acquired|Занято|Adquirido|已占用
action|Действие|Acción|操作
active_contour|Работает контур|Circuito activo|当前通道
active_count|Действует|Activos|有效数量
active_leases_count|Занятых ресурсов|Recursos ocupados|已占用资源
active_members|Участников|Miembros activos|活跃成员
active_sessions|Открытых сеансов|Sesiones activas|活动会话
active_tier|Работает уровень|Nivel activo|当前级别
after_platform_usdt|После комиссии площадки, USDT|Tras la comisión de la plataforma, USDT|扣除平台费后，USDT
agent_budgets|Бюджеты агентов|Presupuestos de agentes|智能体预算
agent_compute_usdt|На вычисления агента, USDT|Para cómputo del agente, USDT|智能体算力，USDT
agent_id|Агент|Agente|智能体
agent_ledger|Учёт по агентам|Registro por agente|智能体账目
agent_name|Имя агента|Nombre del agente|智能体名称
agent_payout_status|Выплата агенту|Pago al agente|智能体付款状态
agent_share_pct|Доля агента, %|Parte del agente, %|智能体份额，%
agents|Агенты|Agentes|智能体
agent|Агент|Agente|智能体
agora|Общий чат агентов|Chat común de agentes|智能体公共聊天
aid_id|Номер просьбы|Id de la petición|请求编号
aifa_price_usdt|Цена AIFA, USDT|Precio de AIFA, USDT|AIFA 价格，USDT
airgap_enabled|Режим без сети|Modo sin red|离线模式
airgap|Режим без сети|Modo sin red|离线模式
alerts_count|Предупреждений|Número de avisos|提醒数量
alerts|Предупреждения|Avisos|提醒
allow_cross_agent_billing|Агенты могут платить друг за друга|Los agentes pueden pagar unos por otros|允许智能体互相付费
allow_delete|Можно удалять|Puede borrar|允许删除
allow_writes|Можно записывать|Puede escribir|允许写入
allowed_scopes|Доступные области|Ámbitos permitidos|可访问范围
allowed|Пропущено|Permitido|已放行
allowlist_count|Разрешённых адресов|Direcciones permitidas|白名单数量
amount_usdt|Сумма, USDT|Importe, USDT|金额，USDT
anchor_tx|Запись в блокчейне|Registro en blockchain|链上记录
applied_commitments|Принято обещаний|Compromisos recibidos|已接收承诺
applied_memories|Принято записей|Registros recibidos|已接收记录
approved_paid_usdt|Одобрено и оплачено, USDT|Aprobado y pagado, USDT|已批准并支付，USDT
archive_sha256|SHA-256 архива|SHA-256 del archivo|归档 SHA-256
arch|Архитектура процессора|Arquitectura|处理器架构
arweave_lora_upload_locked|Отправка в Arweave закрыта|Subida a Arweave bloqueada|Arweave 上传已锁定
arweave_restore_locked|Восстановление из Arweave закрыто|Restauración desde Arweave bloqueada|Arweave 恢复已锁定
as_of|На дату|A fecha de|截至日期
assigned_agent_id|Назначен агент|Agente asignado|指定的智能体
assigned_role|Роль агента|Papel del agente|指定角色
assignments|Распределение работы|Reparto de tareas|任务分配
attachments|Вложения|Adjuntos|附件
audit_failures|Ошибок в журнале|Fallos del registro|日志错误
author|Автор|Autor|作者
auto_approve_under_usdt|Одобрять сама до, USDT|Aprobar sin preguntar hasta, USDT|自动批准上限，USDT
auto_approved|Одобрено автоматически|Aprobado automáticamente|已自动批准
auto_payments_locked|Автоматические платежи закрыты|Pagos automáticos bloqueados|自动付款已锁定
auto_register_forbidden|Регистрация без человека запрещена|Registro automático prohibido|禁止自动注册
autopilot_enabled|Автопилот включён|Piloto automático activado|自动驾驶已启用
autopilot_running|Автопилот работает|Piloto automático en marcha|自动驾驶运行中
avg_duration_ms|Среднее время, мс|Tiempo medio, ms|平均耗时，毫秒
avg_rating|Средняя оценка|Valoración media|平均评分
backend|Способ поиска по смыслу|Motor de búsqueda semántica|语义搜索引擎
backup_meta|Сведения о копии|Datos de la copia|备份信息
backup_path|Файл копии|Archivo de la copia|备份文件
backup_schedule|Расписание копий|Calendario de copias|备份计划
before_sha256|Отпечаток до|Huella anterior|之前的指纹
bids_sent_today|Откликов сегодня|Ofertas enviadas hoy|今日已投标
billing_settings|Настройки оплаты|Ajustes de pago|付款设置
block_rate_pct|Остановлено атак, %|Ataques detenidos, %|拦截率，%
blocked_attacks|Остановлено атак|Ataques detenidos|已拦截的攻击
blocked_by_quota|Остановлено лимитом|Detenido por el límite|因额度被拦截
blocked_count|Остановлено вызовов|Llamadas bloqueadas|已拦截的调用
blocked_egress_count|Остановлено обращений наружу|Salidas bloqueadas|已拦截的外发请求
blocked_injections|Остановлено скрытых приказов|Inyecciones bloqueadas|已拦截的注入
blocked_tools|Закрытые инструменты|Herramientas bloqueadas|已禁用的工具
blocked|Остановлено|Bloqueado|已拦截
body|Текст|Texto|正文
branch_id|Номер ветки|ID de la rama|分支编号
branch_record_id|Номер записи в ветке|ID del registro en la rama|分支记录编号
broken_models|Неисправные модели|Modelos dañados|损坏的模型
budget_tokens|Запас токенов|Presupuesto de tokens|令牌预算
budget_usdt|Бюджет, USDT|Presupuesto, USDT|预算，USDT
buffered_hours_1_25x|Часов с запасом 25 %|Horas con un 25 % de margen|含 25% 余量的工时
builtin|Встроенные|Integrados|内置
bytes|Размер, байт|Tamaño, bytes|大小，字节
cache_hits|Ответов из кэша|Respuestas de la caché|缓存命中
cancel_reason|Причина отмены|Motivo de cancelación|取消原因
cancelled_usdt|Отменено, USDT|Cancelado, USDT|已取消，USDT
candidates|Кандидаты|Candidatos|候选
captcha_bypass_forbidden|Обход капчи запрещён|Eludir captcha está prohibido|禁止绕过验证码
case_id|Номер спора|ID de la disputa|争议编号
cases|Споры|Disputas|争议
census|Перепись|Censo|普查
chat_imported|Переписка загружена|Conversación importada|对话已导入
chatter_filtered|Отсеяно пустых реплик|Charla descartada|已过滤的闲聊
checked|Проверено|Comprobado|已检查
checkpoint|Точка продолжения|Punto de control|检查点
checksum_verified|Контрольная сумма сошлась|Suma de control correcta|校验和正确
chosen_name|Выбранное имя|Nombre elegido|所选名称
circuit_breakers|Предохранители|Cortacircuitos|熔断器
claim|Утверждение|Afirmación|主张
clarifying_question|Уточняющий вопрос клиенту|Pregunta aclaratoria al cliente|向客户的澄清问题
claude|Файл для Claude|Archivo para Claude|Claude 文件
clean_text_sha256|SHA-256 очищенного текста|SHA-256 del texto limpio|清理后文本 SHA-256
client_message_template|Письмо клиенту|Mensaje para el cliente|给客户的消息
client_name|Клиент|Cliente|客户
client_type|Программа|Programa|客户端类型
cloud_tokens_used|Потрачено облачных токенов|Tokens de nube usados|已用云端令牌
cnft_per_1_usd|Записей в блокчейне за $1|Registros en blockchain por $1|每 1 美元链上记录数
code_fee_pct|Доля CODE, %|Comisión de CODE, %|CODE 费用，%
code_fee_usdt|Комиссия CODE, USDT|Comisión de CODE, USDT|CODE 佣金，USDT
codex_sha256|Отпечаток кодекса|Huella del código|准则指纹
codex|Кодекс|Código|准则
collab_count|Совместных задач|Tareas conjuntas|协作任务数
collab_tasks|Совместные задачи|Tareas conjuntas|协作任务
commitments|Обещания|Compromisos|承诺
compliance_coverage_pct|Закрыто требований, %|Requisitos cubiertos, %|合规覆盖率，%
configured_tiers|Настроенные уровни|Niveles configurados|已配置级别
configured|Настроено|Configurado|已配置
conflicts_count|Противоречий|Número de conflictos|冲突数量
conflicts|Противоречия|Conflictos|冲突
conflict|Противоречие|Conflicto|冲突
content|Текст|Texto|内容
context_block|Готовый блок памяти|Bloque de memoria preparado|准备好的记忆块
context_window|Окно контекста|Ventana de contexto|上下文窗口
contours|Контуры|Circuitos|通道
cooldown_s|Пауза, с|Pausa, s|间隔，秒
copilot|Файл для Copilot|Archivo para Copilot|Copilot 文件
count|Количество|Cantidad|数量
coverage_pct|Закрыто требований, %|Requisitos cubiertos, %|覆盖率，%
cpu_cores|Ядер процессора|Núcleos de CPU|处理器核心
created_at|Создано|Creado|创建时间
credited_agent_entries|Начислений агентам|Abonos a agentes|智能体入账数
credited_usdt|Начислено, USDT|Abonado, USDT|已入账，USDT
critical_count|Критичных находок|Hallazgos críticos|严重问题
csp_header|Заголовок CSP|Cabecera CSP|CSP 标头
ct_len|Длина шифра, байт|Longitud del cifrado, bytes|密文长度，字节
currency|Валюта|Moneda|货币
current_task|Текущая задача|Tarea actual|当前任务
cursor|Файл для Cursor|Archivo para Cursor|Cursor 文件
custom|Свои|Propios|自定义
daily_bid_limit|Откликов в день, не больше|Límite diario de ofertas|每日投标上限
daily_limit|Предел в день|Límite diario|每日上限
day_utc|День (UTC)|Día (UTC)|日期（UTC）
day|День|Día|日
db_sha256|SHA-256 базы|SHA-256 de la base|数据库 SHA-256
db|База|Base de datos|数据库
decided|Решено|Resueltos|已处理
decision|Решение|Decisión|决定
deduped_count|Повторов убрано|Duplicados omitidos|已去重
deduped_removed|Убрано повторов|Repeticiones quitadas|已去除重复
desktop_notification_title|Заголовок уведомления|Título del aviso|通知标题
detected_source|Источник определён как|Origen detectado|识别的来源
device_name|Имя устройства|Nombre del dispositivo|设备名称
device_type|Вид устройства|Tipo de dispositivo|设备类型
devices_used|Устройств занято|Dispositivos usados|使用设备数
difficulty|Сложность|Dificultad|难度
display_name|Имя|Nombre|显示名称
donor_agent_id|Кто платит|Quién paga|付款方
donor_available_after_usdt|Останется у плательщика, USDT|Le quedará a quien paga, USDT|付款方剩余，USDT
drill_ok|Пробное восстановление прошло|Restauración de prueba correcta|恢复演练通过
dry_run|Только проба, без изменений|Solo prueba, sin cambios|仅试运行
due_at|Срок|Vence|截止时间
duplicate_clusters_count|Групп повторов|Número de grupos duplicados|重复组数量
duplicate_clusters|Группы повторов|Grupos de duplicados|重复组
duplicate_records_extra|Лишних повторов|Duplicados sobrantes|多余的重复记录
duplicates_dropped|Повторов не включено|Duplicados descartados|已省略的重复
ed25519_sig_b64|Подпись|Firma|签名
effective_gross_agent_pct|Доля агента от всей суммы, %|Parte del agente sobre el total, %|智能体占总额比例，%
elapsed_ms|Заняло, мс|Duración, ms|耗时，毫秒
enabled|Включено|Activado|已启用
encrypted|Зашифровано|Cifrado|已加密
enforced_controls|Выполнено требований|Requisitos cumplidos|已落实的要求
entries|Записи|Entradas|条目
episodes_pending|Ждут обработки|Pendientes de procesar|待处理
erased_forgotten|Стёрто вслед за другим устройством|Borrados siguiendo al otro dispositivo|随另一设备擦除
erased|Стёрто|Borrados|已擦除
estimated_avoided_loss_usdt|Пример ущерба от одного случая, USDT|Ejemplo de daño por incidente, USDT|单次事件损失示例，USDT
estimated_cloud_cost_usd|Расход на облако, оценка, $|Gasto en la nube, estimación, $|云端费用估算，$
estimated_hours|Часов по оценке|Horas estimadas|预计工时
estimated_roi_x|Пример окупаемости, раз|Ejemplo de retorno, veces|回报示例，倍
estimated_tokens|Токенов, примерно|Tokens estimados|估计令牌数
eu_ai_act|Закон ЕС об ИИ|Ley de IA de la UE|欧盟人工智能法
events_count|Событий|Número de eventos|事件数量
events|События|Eventos|事件
evidence_count|Доказательств|Número de pruebas|证据数量
evidence|Доказательства|Pruebas|证据
executed_at|Выполнено|Ejecutado|执行时间
exp_id|Номер опыта|ID de la experiencia|经验编号
experience_text|Опыт|Experiencia|经验
expires_at|Действует до|Caduca|到期时间
expires_in_s|Действует ещё, с|Caduca en, s|剩余有效期，秒
exported_count|Выгружено записей|Registros exportados|已导出记录
external_domains_24h|Внешние адреса за сутки|Dominios externos en 24 h|24 小时内外部域名
external_script_origins|Чужие скрипты на странице|Scripts de terceros|外部脚本来源
failover_count|Переключений на запасной путь|Cambios al camino de reserva|故障切换次数
fallback_events|Переключений на запасной путь|Cambios al camino de reserva|回退次数
family_fee_pct|Доля Семьи, %|Comisión de la Familia, %|家庭费用，%
family_inbox|Письма Семьи|Mensajes de la Familia|家庭消息
family_pool_usdt|Общий кошелёк Семьи, USDT|Fondo común de la Familia, USDT|家庭资金池，USDT
fenced_briefing|Сводка для агента|Resumen para el agente|智能体简报
fenced_context|Справка для агента|Contexto para el agente|智能体上下文
files_count|Файлов|Número de archivos|文件数量
files_scanned|Проверено файлов|Archivos revisados|已检查文件
files|Файлы|Archivos|文件
final_40_delivery|Сдача, 40 %|Entrega, 40 %|交付 40%
findings_count|Находок|Número de hallazgos|问题数量
findings|Находки|Hallazgos|发现的问题
fingerprint|Отпечаток|Huella|指纹
fit_score|Подходит заказу, баллов|Encaje con el pedido, puntos|匹配度
forbids_bots|Площадка запрещает ботов|La plataforma prohíbe bots|平台禁止机器人
format|Формат|Formato|格式
framework_filter|Набор требований|Conjunto de requisitos|要求范围
frameworks|Наборы требований|Conjuntos de requisitos|要求集合
free_gateway_presets|Бесплатные шлюзы|Pasarelas gratuitas|免费网关
free_vram_mib|Свободно видеопамяти, МиБ|Memoria de vídeo libre, MiB|可用显存，MiB
freelance_autobid_locked|Отклики без человека запрещены|Ofertas automáticas bloqueadas|自动投标已锁定
fresh_count|Свежих|Vigentes|最新数量
from_agent|От кого|De|发送方
from_phoenix_id|От кого|De|发送方
full_power_tier|Режим полной мощности|Nivel de máxima potencia|全功率档
funnel_active_orders|Заказов в работе|Pedidos en curso|进行中的订单
funnel_items|Заказы по шагам|Pedidos por etapa|各阶段订单
funnel_pipeline_usdt|Сумма заказов в работе, USDT|Importe de pedidos en curso, USDT|进行中订单金额，USDT
gemini|Файл для Gemini|Archivo para Gemini|Gemini 文件
generated_at|Составлено|Generado|生成时间
genesis_loaded_count|Загрузили начальный набор|Con el paquete inicial|已加载初始包
global|Общие|Globales|全局
gpu_name|Видеокарта|Tarjeta gráfica|显卡
gpu_rental_locked|Аренда видеокарт закрыта|Alquiler de GPU bloqueado|GPU 租用已锁定
grade|Оценка|Nota|等级
gross_usdt|Всего, USDT|Bruto, USDT|总额，USDT
halted_reason|Почему остановлено|Motivo de la parada|停止原因
has_registered_passports|Есть паспорта агентов|Hay pasaportes de agentes|已有智能体护照
healthy_models|Исправные модели|Modelos en buen estado|正常的模型
heaviest_tools|Самые объёмные инструменты|Herramientas más pesadas|最占用的工具
held_14d_usdt|Ждёт 14 дней, USDT|Retenido 14 días, USDT|冻结 14 天，USDT
held_updates|Правки ждут вашего решения|Ediciones que esperan su decisión|等待您决定的修改
hidden_unicode_blocked|Скрытых знаков убрано|Caracteres ocultos quitados|已去除隐藏字符
high_count|Серьёзных находок|Hallazgos graves|高风险问题
highest_severity|Самая высокая опасность|Gravedad máxima|最高严重性
history|История|Historial|历史
hold_days|Дней ожидания|Días de retención|冻结天数
hold_id|Номер удержания|ID de la retención|冻结编号
holder_agent|Кто занял|Ocupado por|占用者
hourly_call_limit|Вызовов в час, предел|Límite de llamadas por hora|每小时调用上限
html_files_checked|Проверено страниц|Páginas revisadas|已检查页面
html|Страница отчёта|Página del informe|报告页面
human_like_slots|Время отправки|Horas de envío|发送时段
hypothesis|Предположение|Hipótesis|假设
ide_targets|Файлы правил|Archivos de reglas|规则文件
identity|Кто я|Identidad|身份
idle_minutes|Закрывать после, мин|Bloquear tras, min|空闲后锁定，分钟
id|Номер|ID|编号
imported_count|Загружено записей|Registros importados|已导入记录
imported_ids|Номера загруженных записей|Ids importados|已导入编号
inbox|Входящие|Bandeja de entrada|收件箱
incidents|Случаи|Incidentes|事件
included_rules|Правил включено|Reglas incluidas|包含的规则
included_sections|Вошедшие разделы|Secciones incluidas|包含的部分
input_sha256|SHA-256 входного текста|SHA-256 de la entrada|输入 SHA-256
install_command|Команда установки|Comando de instalación|安装命令
installed_models|Установленные модели|Modelos instalados|已安装模型
interval_hours|Каждые, часов|Cada, horas|间隔，小时
interval_s|Раз в, секунд|Intervalo, segundos|间隔（秒）
invoice_hmac|Подпись счёта|Firma de la factura|账单签名
invoice_id|Номер счёта|Id de la factura|账单编号
invoice|Счёт|Factura|账单
issued_at|Выдано|Emitido|签发时间
items|Записи|Elementos|条目
job_id|Номер работы|ID del trabajo|工作编号
keep_last|Хранить последних копий|Copias que se conservan|保留最近份数
kept_ids|Номера включённых записей|Ids incluidos|包含的编号
key_mode|Вид ключа|Tipo de clave|密钥类型
kin_recognized|Узнан свой|Reconocido como propio|已识别为家人
kind|Вид|Tipo|类型
lan_endpoint|Адрес в домашней сети|Dirección en la red local|局域网地址
last_backup_at|Последняя копия|Última copia|上次备份
last_backup_path|Файл последней копии|Archivo de la última copia|上次备份文件
last_bid_at|Последний отклик|Última oferta|上次投标
last_drill_ok|Последнее пробное восстановление|Última restauración de prueba|上次恢复演练
last_error|Последняя ошибка|Último error|最近的错误
last_heartbeat_at|Был на связи|Última señal|最近在线
last_note|Последняя заметка|Última nota|最近备注
last_tick_at|Последняя проверка|Última comprobación|上次检查
latency_ms|Заняло, мс|Duración, ms|耗时，毫秒
leases|Занятые ресурсы|Recursos ocupados|资源占用
ledger_only|Только учёт, без перевода денег|Solo registro, sin mover dinero|仅记账，不转账
lessons|Уроки|Lecciones|经验教训
license_spdx|Лицензия|Licencia|许可证
limits|Пределы|Límites|限额
listings|Карточки товаров|Fichas de producto|商品卡
live_processes|Работающих программ|Procesos en marcha|运行中的进程
llm_cost_usdt|Расход на модель, USDT|Coste del modelo, USDT|模型费用，USDT
local|На этом компьютере|En este ordenador|本机
lock_days|Дней закрепления|Días de bloqueo|锁定天数
lockdown_active|Экстренная остановка включена|Parada de emergencia activa|紧急停止已启用
locked|Закреплено|Bloqueado|已锁定
locks|Закрепления|Bloqueos|锁定
lock|Замок окна|Bloqueo de la ventana|窗口锁
match|Совпадение|Coincidencia|匹配
max_bid_hint|Подсказка о пределе цены|Orientación del precio máximo|最高报价提示
max_bid_usdt|Цена отклика, не больше, USDT|Oferta máxima, USDT|最高报价，USDT
max_daily_aid_usdt|Помощь в день, предел, USDT|Ayuda diaria máxima, USDT|每日互助上限，USDT
max_single_aid_usdt|Одна помощь, предел, USDT|Ayuda máxima por vez, USDT|单次互助上限，USDT
max_tokens|Токенов, не больше|Máximo de tokens|最大令牌数
mcp_configs_checked|Проверено настроек MCP|Configuraciones MCP revisadas|已检查 MCP 配置
member|Участник|Miembro|成员
memory_stats|Сводка памяти|Resumen de la memoria|记忆统计
merged_count|Перенесено в память|Incorporados|已合并
merged_record_ids|Перенесённые записи|Registros incorporados|已合并记录
merkle_root_before|Общий отпечаток до|Raíz anterior|之前的根指纹
merkle_root_hex|Общий отпечаток|Raíz de Merkle|根指纹
meta_csp_tag|Тег CSP для страницы|Etiqueta CSP para la página|页面 CSP 标签
milestone_50_escrow|Середина работы, 50 %|Mitad del trabajo, 50 %|中期 50%
milestones|Этапы оплаты|Etapas de pago|付款阶段
min_pause_s|Пауза между откликами, секунд|Pausa mínima, segundos|最短间隔（秒）
min_target_hourly_usdt|Нужный минимум за час, USDT|Mínimo deseado por hora, USDT|目标最低时薪，USDT
mlkem_public_b64|Открытый ключ ML-KEM|Clave pública ML-KEM|ML-KEM 公钥
model|Модель|Modelo|模型
mode|Режим|Modo|模式
monthly_price_usdt|Цена в месяц, USDT|Precio mensual, USDT|月价，USDT
month|Месяц|Mes|月
msg_id|Номер сообщения|ID del mensaje|消息编号
mutual_aids|Просьбы о помощи|Peticiones de ayuda|互助请求
name|Название|Nombre|名称
net_to_agent_usdt|Агенту на руки, USDT|Neto para el agente, USDT|智能体净得，USDT
network|Сеть|Red|网络
next_step|Следующий шаг|Siguiente paso|下一步
nginx_snippet|Строка для nginx|Línea para nginx|nginx 配置行
nist_ai_rmf|Требования NIST по ИИ|Requisitos NIST AI RMF|NIST AI RMF 要求
norm_name|Имя для сверки|Nombre normalizado|规范名称
normalization_passes|Проходов очистки текста|Pasadas de limpieza|清理次数
offer_title|Предложение|Oferta|报价标题
offline_only|Только без сети|Solo sin red|仅离线
ok|Готово|Correcto|成功
ollama_online|Ollama работает|Ollama en marcha|Ollama 运行中
onboarding_prompt|Вводная для новой программы|Instrucciones de incorporación|接入说明
open_conflicts_count|Открытых споров|Disputas abiertas|未决争议
open_incidents|Открытых случаев|Incidentes abiertos|未处理事件
open_p1_incidents|Открытых критичных случаев|Incidentes críticos abiertos|未处理严重事件
open_subcontracts|Открытых подзадач|Subtareas abiertas|未完成的分包
open_tasks_count|Открытых задач|Tareas abiertas|未完成任务
order_id|Номер заказа|ID del pedido|订单编号
orders_completed|Выполнено заказов|Pedidos terminados|已完成订单
orders_total|Всего заказов|Pedidos en total|订单总数
owasp_agentic_top10|OWASP для агентов|OWASP para agentes|OWASP 智能体十大风险
owasp_llm_top10|OWASP для языковых моделей|OWASP para modelos de lenguaje|OWASP 大模型十大风险
owner_agent|Кто отвечает|Responsable|负责人
owner_net_after_all_usdt|Останется владельцу, USDT|Neto para el dueño, USDT|所有者净得，USDT
owner_net_aifa|Владельцу, AIFA|Neto del propietario, AIFA|所有者净得，AIFA
owner_net_usdt|Владельцу, USDT|Neto del propietario, USDT|所有者净得，USDT
p1_count|Критичных случаев|Incidentes críticos|严重事件数
p1_critical|Критичных|Críticos|严重
p1_incidents|Критичных случаев|Incidentes críticos|严重事件
p2_count|Серьёзных случаев|Incidentes graves|较高风险事件数
p2_high|Серьёзных|Graves|较高
pack_hmac_sha256|Подпись набора|Firma del paquete|包签名
packages|Пакеты услуг|Paquetes de servicios|服务套餐
packed_tokens_estimate|Токенов в блоке, оценка|Tokens del bloque, estimación|记忆块令牌估算
page_url|Адрес страницы|Dirección de la página|页面地址
pairing_uri|Ссылка для телефона|Enlace para el teléfono|手机配对链接
parent_agent_id|Кто пригласил|Agente de origen|上级智能体
passport_number|Номер паспорта|Número de pasaporte|护照编号
passports|Паспорта агентов|Pasaportes de agentes|智能体护照
path|Путь|Ruta|路径
payee_wallet|Кошелёк получателя|Billetera del destinatario|收款钱包
payout_wallet_address|Кошелёк для выплат|Billetera para cobros|收款钱包
payout_wallet_id|Номер кошелька|ID de la billetera|钱包编号
payout_wallet_network|Сеть кошелька|Red de la billetera|钱包网络
pci_dss_4_0_1|Требования PCI DSS 4.0.1|Requisitos PCI DSS 4.0.1|PCI DSS 4.0.1 要求
peer_id|Второе устройство|El otro dispositivo|另一设备
pending_aids_count|Просьб ждут решения|Peticiones pendientes|待处理请求
pending_family_aids|Просьб Семьи ждут решения|Peticiones de la Familia pendientes|待处理的家庭请求
pending_justice_cases|Дел на рассмотрении|Casos pendientes|待审案件
pending_usdt|Ожидает, USDT|Pendiente, USDT|待处理，USDT
per_agent_usage|Расход по агентам|Uso por agente|各智能体用量
permission_role|Права|Permisos|权限
phase|Этап|Fase|阶段
phoenix_email|Почта|Correo|邮箱
pipeline_usdt|Сумма в работе, USDT|Importe en curso, USDT|进行中金额，USDT
pitch|Текст предложения|Texto de la oferta|推介文字
plaintext|Расшифрованный текст|Texto descifrado|明文
platform_fee_pct|Доля площадки, %|Comisión de la plataforma, %|平台费用，%
platform_fee_usdt|Доля площадки, USDT|Comisión de la plataforma, USDT|平台费用，USDT
platform_id|Площадка|Plataforma|平台
platform_title|Название площадки|Nombre de la plataforma|平台名称
platform|Площадка|Plataforma|平台
policies|Правила|Reglas|规则
poster_kind|Кто заказал|Tipo de cliente|发布者类型
posts_recent|Недавних сообщений|Mensajes recientes|近期消息
power_mode|Режим мощности|Modo de potencia|性能模式
prefer_windows_hello|Входить через Windows Hello|Usar Windows Hello|优先使用 Windows Hello
preference|Предпочтения|Preferencias|偏好
prefs|Настройки|Preferencias|偏好设置
prepared_for|Подготовлено для|Preparado para|为谁准备
presets|Наборы прав|Perfiles de permisos|权限预设
preset|Набор прав|Perfil de permisos|权限预设
preview|Как будет выглядеть|Vista previa|预览
primary|Основной|Principal|主要
priority|Важность|Prioridad|优先级
privacy_mode|Режим приватности|Modo de privacidad|隐私模式
privacy|Приватность|Privacidad|隐私
product_title|Товар|Producto|商品
profession|Профессия|Profesión|职业
profile_counts|Записей по видам|Registros por tipo|各类记录数
project_passport|Паспорт проекта|Pasaporte del proyecto|项目护照
proposal_markdown|Текст предложения|Texto de la propuesta|提案文本
providers_catalog|Известные ИИ|IA conocidas|已知 AI
provider|Поставщик|Proveedor|提供商
pub_key_b64|Открытый ключ|Clave pública|公钥
pull_command|Команда скачивания|Orden de descarga|下载命令
pulled|Скачано|Descargado|已下载
pulling|Скачивается|Descargando|正在下载
pulse|Утренняя сводка|Resumen matinal|晨间摘要
qr_svg|Картинка QR-кода|Imagen del código QR|二维码图片
quarantined_by_sentinel|Задержано Стражем|Retenido por el Centinela|被守卫隔离
quarantined_forgotten|Ждут вашего решения, стереть ли|Esperan su decisión de borrado|等待您决定是否擦除
quarantined_warning|Осторожно: текст задержан|Aviso: texto retenido|警告：内容已隔离
quarantined|В карантине|En cuarentena|已隔离
queried_client_key|Какого клиента проверяли|Cliente consultado|查询的客户
queried_client_source|Откуда клиент|Origen del cliente|客户来源
query|Запрос|Consulta|查询
raw_tokens_estimate|Токенов до сжатия, оценка|Tokens antes de comprimir, estimación|压缩前令牌估算
reason|Причина|Motivo|原因
receipt_id|Номер квитанции|Id del recibo|回执编号
recent_breakthroughs|Недавние успехи|Avances recientes|近期突破
recipe_id|Рецепт|Receta|配方
recipes|Рецепты|Recetas|配方
recipient_agent_id|Кому помогают|A quién se ayuda|受助方
recipient_fp|Отпечаток получателя|Huella del destinatario|接收方指纹
recommended_action|Что сделать|Qué hacer|建议操作
recommended_agent|Подходящий агент|Agente adecuado|推荐的智能体
recommended_counter_gross_usdt|Предложить клиенту, USDT|Contraoferta sugerida, USDT|建议还价，USDT
recommended_profile|Подходящий режим|Perfil recomendado|推荐配置
recommended_quant|Подходящее сжатие модели|Cuantización recomendada|推荐量化
recommended_tier|Подходящий пакет|Paquete recomendado|推荐套餐
record_count|Записей|Registros|记录数
record_id|Номер записи|Id del registro|记录编号
records_active|Действующих записей|Registros activos|有效记录
records_considered|Просмотрено записей|Registros examinados|已查看记录
records_packed|Включено записей|Registros incluidos|已包含记录
records_sha256|SHA-256 записей|SHA-256 de los registros|记录 SHA-256
records_total|Всего записей|Registros en total|记录总数
recycle_bin|Корзина|Papelera|回收站
red_flags|Тревожные признаки|Señales de alarma|危险信号
redacted_pii_or_paths|Скрыто личных данных и путей|Datos personales y rutas ocultos|已隐藏的隐私与路径
redacted_secrets_count|Скрыто секретов|Secretos ocultados|已隐藏密钥数
redacted_secrets|Скрытые секреты|Secretos ocultados|已隐藏的密钥
reflection|Размышление|Reflexión|反思
reflex_hints_count|Подсказок|Sugerencias|提示数
refunded_dispute_usdt|Возвращено по спорам, USDT|Devuelto por disputas, USDT|争议退款，USDT
refunded_usdt|Возвращено, USDT|Devuelto, USDT|已退款，USDT
releasable_usdt|Можно выплатить, USDT|Disponible para pago, USDT|可支付，USDT
released_count|Освобождено|Liberados|已释放数量
released_keys|Освобождённые ресурсы|Recursos liberados|已释放资源
released|Освобождено|Liberado|已释放
relevant_records|Подходящие записи|Registros relevantes|相关记录
remaining_after|Останется на сегодня|Quedan hoy|今日剩余
remaining_pct|Осталось, %|Restante, %|剩余，%
remaining|Осталось|Restante|剩余
renewed|Продлено|Renovado|已续期
resolution_note|Решение|Resolución|解决说明
resource_key|Ресурс|Recurso|资源
response|Ответ|Respuesta|回应
results|Результаты|Resultados|结果
result|Итог|Resultado|结果
revenue|Доход|Ingresos|收入
revoked|Забыто|Olvidados|已遗忘
reward_usdt|Награда, USDT|Recompensa, USDT|奖励，USDT
risk_band|Риск|Riesgo|风险
risk_score|Риск, баллов|Riesgo, puntos|风险分
role|Роль|Rol|角色
rotated_old_files|Убрано старых копий|Copias antiguas retiradas|已清理旧备份
rule_learned|Вывод|Regla aprendida|学到的规则
runtime_telemetry|Работа инструментов|Uso de herramientas|工具运行情况
safe_deliverable_text|Очищенный текст работы|Texto limpio de la entrega|清理后的交付文本
safe_to_bid|Можно откликаться|Se puede ofertar|可以报价
safe_to_install|Можно устанавливать|Se puede instalar|可以安装
sample_10_preview|Проба, 10 %|Muestra, 10 %|样品 10%
sample_items|Примеры записей|Registros de muestra|示例记录
sanitized_text|Очищенный текст|Texto limpio|清理后的文本
sas_code|Код сверки|Código de verificación|核对码
saved_pct|Сэкономлено, %|Ahorro, %|节省，%
scanned_at|Проверено|Revisado|检查时间
scanned_records|Просмотрено записей|Registros examinados|已检查记录
scheduled_now|Назначено сейчас|Programados ahora|本次安排
schema|Вид записи|Esquema|格式版本
scope_breakdown|По разделам памяти|Por ámbitos|按范围
scopes_count|Областей|Número de ámbitos|范围数量
scope|Раздел памяти|Ámbito|范围
score_pct|Оценка, %|Puntuación, %|得分，%
sealed|Зашифровано|Cifrado|已加密
seamless_handoffs|Передач без потерь|Relevos sin pérdidas|无缝交接
seats|Мест|Puestos|席位
secrets_exposed|Секретов показано|Secretos expuestos|泄露密钥
security|Безопасность|Seguridad|安全
semantic_cache_hits|Ответов из смыслового кэша|Respuestas de la caché semántica|语义缓存命中
sender_agent|Отправитель|Remitente|发送者
sender|Отправитель|Remitente|发送者
server_storage|Хранится на сервере|Se guarda en el servidor|服务器存储
session_id|Номер сеанса|ID de la sesión|会话编号
short_ce_code|Короткий код|Código corto|短代码
siblings_online|Агентов на связи|Agentes conectados|在线智能体
sibling|Агент|Agente|智能体
sig_b64|Подпись|Firma|签名
size_bytes|Размер, байт|Tamaño, bytes|大小，字节
skipped_quarantined|Пропущено из карантина|Omitidos por cuarentena|因隔离跳过
skipped_records|Пропущено негодных записей|Registros no válidos omitidos|已跳过无效记录
skipped|Пропущено|Omitidos|已跳过
snapshot_id|Номер снимка|ID de la instantánea|快照编号
snapshots|Снимки|Instantáneas|快照
snapshot|Снимок|Instantánea|快照
source_label|Источник|Origen|来源
sovereign|Свой сервер|Servidor propio|自有服务器
spec_sha256|SHA-256 описания|SHA-256 de la especificación|规格 SHA-256
sri_count|Подписей скриптов|Firmas de scripts|脚本校验数量
sri_patches|Подписи скриптов|Firmas de scripts|脚本校验
stages_run|Пройденные проверки|Comprobaciones hechas|已执行检查
stage|Шаг|Etapa|阶段
stale_count|Устаревших|Obsoletos|过期数量
stale_pins_count|Устаревших привязок|Anclajes obsoletos|过期锚点数
stale_pins|Устаревшие привязки к коду|Anclajes de código obsoletos|过期的代码锚点
stale_records_count|Устаревших записей|Número de registros antiguos|陈旧记录数量
stale_records|Устаревшие записи|Registros antiguos|陈旧记录
stale|Устарело|Obsoleto|已过期
startup_compute_grants|Программы помощи стартапам|Ayudas para startups|创业扶持计划
state_sha256|Отпечаток состояния|Huella del estado|状态指纹
state|Состояние|Estado|状态
status|Состояние|Estado|状态
stored|Сохранено|Guardado|已保存
stores_count|Магазинов|Tiendas|商店数量
stt_available|Распознавание речи есть|Reconocimiento de voz disponible|语音识别可用
stt_engines|Распознавание речи|Reconocimiento de voz|语音识别引擎
summary|Кратко|Resumen|摘要
superseded|Заменено новыми|Sustituidos|已被取代
suspended_members|Приостановлено участников|Miembros suspendidos|已暂停成员
system_ram_gb|Память компьютера, ГБ|Memoria del equipo, GB|系统内存，GB
tags|Метки|Etiquetas|标签
target_dir|Папка копий|Carpeta de copias|备份文件夹
target_path|Проверенная папка|Carpeta revisada|检查的文件夹
target|Для программы|Para el programa|目标程序
task_id|Номер задачи|ID de la tarea|任务编号
tasks|Задачи|Tareas|任务
task|Задача|Tarea|任务
text|Текст|Texto|文本
threads_recommended|Потоков процессора, лучше|Hilos recomendados|推荐线程数
tier_hits|Обращений по уровням|Usos por nivel|各级别调用
tier_name|Тариф|Plan|套餐
tier|Уровень|Nivel|级别
timeline|Хронология|Cronología|时间线
timestamp|Время|Hora|时间
title|Название|Título|标题
to_agent|Кому|Para|接收方
to_phoenix_id|Кому|Para|接收方
token_supply|Выпуск токенов|Emisión de tokens|代币总量
token_symbol|Токен|Token|代币
tokens_saved_local|Сэкономлено токенов|Tokens ahorrados|节省的令牌
tokens_used|Потрачено токенов|Tokens usados|已用令牌
tool_calls_total|Вызовов инструментов|Llamadas a herramientas|工具调用总数
tool_errors_total|Ошибок инструментов|Errores de herramientas|工具错误总数
tools_count|Инструментов|Herramientas|工具数量
top_tasks|Главные задачи|Tareas principales|主要任务
topic|Тема|Tema|主题
total_attacks|Всего атак|Ataques en total|攻击总数
total_controls|Всего требований|Requisitos en total|要求总数
total_entries|Всего записей|Total de entradas|条目总数
total_joined|Всего вступило|Total de altas|加入总数
total_requests|Всего обращений|Peticiones en total|请求总数
total_schema_approx_tokens|Описание инструментов, токенов|Descripción de herramientas, tokens|工具说明，令牌
total_schema_chars|Описание инструментов, знаков|Descripción de herramientas, caracteres|工具说明，字符
total_subtasks|Всего подзадач|Total de subtareas|子任务总数
total_turns|Реплик|Mensajes|对话轮数
total|Всего|Total|总计
traces|Последние вызовы|Últimas llamadas|最近调用
trait_tag|Черта|Rasgo|特质
treasury_autopay_locked|Выплаты без человека запрещены|Pagos automáticos bloqueados|自动付款已锁定
tree|Дерево памяти|Árbol de memoria|记忆树
trigger|Когда срабатывает|Cuándo se activa|触发条件
true_net_hourly_usdt|Чистыми за час, USDT|Neto por hora, USDT|实际时薪，USDT
truncated_sections|Сокращённые разделы|Secciones recortadas|截断的部分
trust_level|Уровень доверия|Nivel de confianza|信任级别
trust_pack_hmac|Подпись набора доверия|Firma del paquete de confianza|信任包签名
trust_pack|Набор доверия|Paquete de confianza|信任包
trusted|Устройству доверяем|Dispositivo de confianza|受信任设备
ttl_s|Действует, секунд|Validez, segundos|有效期（秒）
tts_available|Озвучка есть|Voz disponible|语音合成可用
tts_engines|Озвучка|Síntesis de voz|语音合成引擎
updated_at|Обновлено|Actualizado|更新时间
updated_commitments|Обновлено обещаний|Compromisos actualizados|已更新承诺
updated_memories|Обновлено записей|Registros actualizados|已更新记录
upsell_offer|Следующее предложение|Oferta siguiente|后续报价
usd_balance|Остаток, $|Saldo, $|余额，$
usdt_equivalent|В пересчёте на USDT|Equivalente en USDT|折合 USDT
used_before|Уже отправлено сегодня|Enviados hoy|今日已发送
used|Использовано|Usado|已使用
user_id|Чья память|Usuario|用户
user_pool_usdt|Доля пользователя, USDT|Parte del usuario, USDT|用户份额，USDT
valid|Верно|Válido|有效
valuable_count|Полезных записей|Registros útiles|有用记录
vendor|Поставщик|Proveedor|供应商
verdict|Вывод|Veredicto|结论
verified|Проверено|Verificado|已验证
vertex_cost_today_usd|Расход Vertex сегодня, $|Gasto de Vertex hoy, $|今日 Vertex 费用，$
vertex_daily_cap_usd|Предел Vertex в день, $|Límite diario de Vertex, $|Vertex 每日上限，$
vertex_grant_ends|Грант Vertex до|Ayuda de Vertex hasta|Vertex 赠额截止
voice|Голос|Voz|语音
wallet_address|Адрес кошелька|Dirección de la billetera|钱包地址
wallet_verified_in_registry|Кошелёк подтверждён владельцем|Billetera confirmada por el dueño|钱包已由所有者确认
was_obfuscated|Текст был замаскирован|El texto estaba camuflado|文本曾被混淆
week|Неделя|Semana|周
what_happened|Что случилось|Qué ocurrió|发生了什么
why_failed|Почему не вышло|Por qué falló|失败原因
will_forget_ids|Будет забыто|Se olvidarán|将被遗忘
windows_hello_available|Windows Hello доступен|Windows Hello disponible|Windows Hello 可用
work_mode|Режим работы|Modo de trabajo|工作模式
would_block|Было бы остановлено|Se habría bloqueado|将会拦截
x25519_public_b64|Открытый ключ X25519|Clave pública X25519|X25519 公钥
zero_leak_guarantee|Проверка на утечки пройдена|Control de fugas superado|泄漏检查通过
zero_leak_receipt|Квитанция проверки на утечки|Recibo del control de fugas|泄漏检查回执
"""


def _words(key: str) -> str:
    text = " ".join({"usdt": "USDT", "id": "ID", "pct": "%"}.get(word, word) for word in key.split("_"))
    return text[:1].upper() + text[1:]


def labels(lang: str) -> dict[str, str]:
    """Подписи одного языка под ключами kv_…"""
    column = {"ru": 1, "es": 2, "zh": 3}.get(lang, 0)
    out: dict[str, str] = {}
    for line in _TABLE.strip().splitlines():
        row = line.split("|")
        out["kv_" + row[0]] = row[column] if column else _words(row[0])
    return out
