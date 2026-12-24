# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Подписи полей в ответах Studio: «ключ | русский | испанский | китайский». Английская подпись — сам ключ словами.

Studio показывает ответ кнопки строками «подпись: значение». Поля без перевода выводились английскими словами
и в русской, испанской и китайской Studio.
"""
from __future__ import annotations

_TABLE = """
accounts|Счета|Cuentas|账户
acquired|Занято|Adquirido|已占用
action|Действие|Acción|操作
active_count|Действует|Activos|有效数量
active_leases_count|Занятых ресурсов|Recursos ocupados|已占用资源
active_members|Участников|Miembros activos|活跃成员
active_sessions|Открытых сеансов|Sesiones activas|活动会话
agent|Агент|Agente|智能体
agent_budgets|Бюджеты агентов|Presupuestos de agentes|智能体预算
agent_compute_usdt|На вычисления агента, USDT|Para cómputo del agente, USDT|智能体算力，USDT
agent_id|Агент|Agente|智能体
agent_ledger|Учёт по агентам|Registro por agente|智能体账目
agent_payout_status|Выплата агенту|Pago al agente|智能体付款状态
agent_share_pct|Доля агента, %|Parte del agente, %|智能体份额，%
aifa_price_usdt|Цена AIFA, USDT|Precio de AIFA, USDT|AIFA 价格，USDT
anchor_tx|Запись в блокчейне|Registro en blockchain|链上记录
applied_commitments|Принято обещаний|Compromisos recibidos|已接收承诺
applied_memories|Принято записей|Registros recibidos|已接收记录
approved_paid_usdt|Одобрено и оплачено, USDT|Aprobado y pagado, USDT|已批准并支付，USDT
arch|Архитектура процессора|Arquitectura|处理器架构
as_of|На дату|A fecha de|截至日期
assignments|Распределение работы|Reparto de tareas|任务分配
audit_failures|Ошибок в журнале|Fallos del registro|日志错误
author|Автор|Autor|作者
auto_register_forbidden|Регистрация без человека запрещена|Registro automático prohibido|禁止自动注册
autopilot_enabled|Автопилот включён|Piloto automático activado|自动驾驶已启用
autopilot_running|Автопилот работает|Piloto automático en marcha|自动驾驶运行中
backend|Способ поиска по смыслу|Motor de búsqueda semántica|语义搜索引擎
before_sha256|Отпечаток до|Huella anterior|之前的指纹
bids_sent_today|Откликов сегодня|Ofertas enviadas hoy|今日已投标
body|Текст|Texto|正文
branch_id|Номер ветки|ID de la rama|分支编号
branch_record_id|Номер записи в ветке|ID del registro en la rama|分支记录编号
budget_tokens|Запас токенов|Presupuesto de tokens|令牌预算
cancel_reason|Причина отмены|Motivo de cancelación|取消原因
cancelled_usdt|Отменено, USDT|Cancelado, USDT|已取消，USDT
captcha_bypass_forbidden|Обход капчи запрещён|Eludir captcha está prohibido|禁止绕过验证码
case_id|Номер спора|ID de la disputa|争议编号
cases|Споры|Disputas|争议
census|Перепись|Censo|普查
checked|Проверено|Comprobado|已检查
checkpoint|Точка продолжения|Punto de control|检查点
chosen_name|Выбранное имя|Nombre elegido|所选名称
claim|Утверждение|Afirmación|主张
client_type|Программа|Programa|客户端类型
cnft_per_1_usd|Записей в блокчейне за $1|Registros en blockchain por $1|每 1 美元链上记录数
code_fee_pct|Доля CODE, %|Comisión de CODE, %|CODE 费用，%
codex|Кодекс|Código|准则
codex_sha256|Отпечаток кодекса|Huella del código|准则指纹
commitments|Обещания|Compromisos|承诺
configured|Настроено|Configurado|已配置
conflict|Противоречие|Conflicto|冲突
conflicts|Противоречия|Conflictos|冲突
conflicts_count|Противоречий|Número de conflictos|冲突数量
content|Текст|Texto|内容
context_window|Окно контекста|Ventana de contexto|上下文窗口
count|Количество|Cantidad|数量
cpu_cores|Ядер процессора|Núcleos de CPU|处理器核心
created_at|Создано|Creado|创建时间
credited_agent_entries|Начислений агентам|Abonos a agentes|智能体入账数
credited_usdt|Начислено, USDT|Abonado, USDT|已入账，USDT
ct_len|Длина шифра, байт|Longitud del cifrado, bytes|密文长度，字节
current_task|Текущая задача|Tarea actual|当前任务
daily_bid_limit|Откликов в день, не больше|Límite diario de ofertas|每日投标上限
day|День|Día|日
db|База|Base de datos|数据库
decided|Решено|Resueltos|已处理
deduped_count|Повторов убрано|Duplicados omitidos|已去重
device_name|Имя устройства|Nombre del dispositivo|设备名称
device_type|Вид устройства|Tipo de dispositivo|设备类型
devices_used|Устройств занято|Dispositivos usados|使用设备数
difficulty|Сложность|Dificultad|难度
display_name|Имя|Nombre|显示名称
dry_run|Только проба, без изменений|Solo prueba, sin cambios|仅试运行
due_at|Срок|Vence|截止时间
ed25519_sig_b64|Подпись|Firma|签名
effective_gross_agent_pct|Доля агента от всей суммы, %|Parte del agente sobre el total, %|智能体占总额比例，%
entries|Записи|Entradas|条目
episodes_pending|Ждут обработки|Pendientes de procesar|待处理
erased|Стёрто|Borrados|已擦除
erased_forgotten|Стёрто вслед за другим устройством|Borrados siguiendo al otro dispositivo|随另一设备擦除
estimated_tokens|Токенов, примерно|Tokens estimados|估计令牌数
evidence|Доказательства|Pruebas|证据
evidence_count|Доказательств|Número de pruebas|证据数量
exp_id|Номер опыта|ID de la experiencia|经验编号
experience_text|Опыт|Experiencia|经验
expires_at|Действует до|Caduca|到期时间
family_fee_pct|Доля Семьи, %|Comisión de la Familia, %|家庭费用，%
family_inbox|Письма Семьи|Mensajes de la Familia|家庭消息
fenced_briefing|Сводка для агента|Resumen para el agente|智能体简报
fenced_context|Справка для агента|Contexto para el agente|智能体上下文
files|Файлы|Archivos|文件
fingerprint|Отпечаток|Huella|指纹
forbids_bots|Площадка запрещает ботов|La plataforma prohíbe bots|平台禁止机器人
format|Формат|Formato|格式
freelance_autobid_locked|Отклики без человека запрещены|Ofertas automáticas bloqueadas|自动投标已锁定
fresh_count|Свежих|Vigentes|最新数量
from_agent|От кого|De|发送方
from_phoenix_id|От кого|De|发送方
full_power_tier|Режим полной мощности|Nivel de máxima potencia|全功率档
genesis_loaded_count|Загрузили начальный набор|Con el paquete inicial|已加载初始包
global|Общие|Globales|全局
gross_usdt|Всего, USDT|Bruto, USDT|总额，USDT
halted_reason|Почему остановлено|Motivo de la parada|停止原因
heaviest_tools|Самые объёмные инструменты|Herramientas más pesadas|最占用的工具
held_14d_usdt|Ждёт 14 дней, USDT|Retenido 14 días, USDT|冻结 14 天，USDT
hold_days|Дней ожидания|Días de retención|冻结天数
hold_id|Номер удержания|ID de la retención|冻结编号
holder_agent|Кто занял|Ocupado por|占用者
hypothesis|Предположение|Hipótesis|假设
id|Номер|ID|编号
identity|Кто я|Identidad|身份
inbox|Входящие|Bandeja de entrada|收件箱
included_sections|Вошедшие разделы|Secciones incluidas|包含的部分
install_command|Команда установки|Comando de instalación|安装命令
interval_s|Раз в, секунд|Intervalo, segundos|间隔（秒）
job_id|Номер работы|ID del trabajo|工作编号
kin_recognized|Узнан свой|Reconocido como propio|已识别为家人
last_bid_at|Последний отклик|Última oferta|上次投标
last_heartbeat_at|Был на связи|Última señal|最近在线
last_note|Последняя заметка|Última nota|最近备注
last_tick_at|Последняя проверка|Última comprobación|上次检查
leases|Занятые ресурсы|Recursos ocupados|资源占用
ledger_only|Только учёт, без перевода денег|Solo registro, sin mover dinero|仅记账，不转账
lessons|Уроки|Lecciones|经验教训
license_spdx|Лицензия|Licencia|许可证
limits|Пределы|Límites|限额
live_processes|Работающих программ|Procesos en marcha|运行中的进程
lock_days|Дней закрепления|Días de bloqueo|锁定天数
locked|Закреплено|Bloqueado|已锁定
locks|Закрепления|Bloqueos|锁定
match|Совпадение|Coincidencia|匹配
max_bid_hint|Подсказка о пределе цены|Orientación del precio máximo|最高报价提示
max_bid_usdt|Цена отклика, не больше, USDT|Oferta máxima, USDT|最高报价，USDT
max_tokens|Токенов, не больше|Máximo de tokens|最大令牌数
member|Участник|Miembro|成员
memory_stats|Сводка памяти|Resumen de la memoria|记忆统计
merged_count|Перенесено в память|Incorporados|已合并
merged_record_ids|Перенесённые записи|Registros incorporados|已合并记录
merkle_root_before|Общий отпечаток до|Raíz anterior|之前的根指纹
merkle_root_hex|Общий отпечаток|Raíz de Merkle|根指纹
min_pause_s|Пауза между откликами, секунд|Pausa mínima, segundos|最短间隔（秒）
mlkem_public_b64|Открытый ключ ML-KEM|Clave pública ML-KEM|ML-KEM 公钥
mode|Режим|Modo|模式
model|Модель|Modelo|模型
month|Месяц|Mes|月
msg_id|Номер сообщения|ID del mensaje|消息编号
name|Название|Nombre|名称
net_to_agent_usdt|Агенту на руки, USDT|Neto para el agente, USDT|智能体净得，USDT
next_step|Следующий шаг|Siguiente paso|下一步
norm_name|Имя для сверки|Nombre normalizado|规范名称
ok|Готово|Correcto|成功
onboarding_prompt|Вводная для новой программы|Instrucciones de incorporación|接入说明
open_conflicts_count|Открытых споров|Disputas abiertas|未决争议
open_tasks_count|Открытых задач|Tareas abiertas|未完成任务
order_id|Номер заказа|ID del pedido|订单编号
owner_agent|Кто отвечает|Responsable|负责人
owner_net_aifa|Владельцу, AIFA|Neto del propietario, AIFA|所有者净得，AIFA
owner_net_usdt|Владельцу, USDT|Neto del propietario, USDT|所有者净得，USDT
parent_agent_id|Кто пригласил|Agente de origen|上级智能体
passport_number|Номер паспорта|Número de pasaporte|护照编号
payout_wallet_address|Кошелёк для выплат|Billetera para cobros|收款钱包
payout_wallet_id|Номер кошелька|ID de la billetera|钱包编号
payout_wallet_network|Сеть кошелька|Red de la billetera|钱包网络
peer_id|Второе устройство|El otro dispositivo|另一设备
pending_justice_cases|Дел на рассмотрении|Casos pendientes|待审案件
pending_usdt|Ожидает, USDT|Pendiente, USDT|待处理，USDT
permission_role|Права|Permisos|权限
phoenix_email|Почта|Correo|邮箱
plaintext|Расшифрованный текст|Texto descifrado|明文
platform_fee_pct|Доля площадки, %|Comisión de la plataforma, %|平台费用，%
platform_fee_usdt|Доля площадки, USDT|Comisión de la plataforma, USDT|平台费用，USDT
platform_id|Площадка|Plataforma|平台
platform_title|Название площадки|Nombre de la plataforma|平台名称
poster_kind|Кто заказал|Tipo de cliente|发布者类型
power_mode|Режим мощности|Modo de potencia|性能模式
preference|Предпочтения|Preferencias|偏好
prefs|Настройки|Preferencias|偏好设置
priority|Важность|Prioridad|优先级
profession|Профессия|Profesión|职业
profile_counts|Записей по видам|Registros por tipo|各类记录数
project_passport|Паспорт проекта|Pasaporte del proyecto|项目护照
provider|Поставщик|Proveedor|提供商
pub_key_b64|Открытый ключ|Clave pública|公钥
pulled|Скачано|Descargado|已下载
pulling|Скачивается|Descargando|正在下载
quarantined|В карантине|En cuarentena|已隔离
quarantined_by_sentinel|Задержано Стражем|Retenido por el Centinela|被守卫隔离
quarantined_forgotten|Ждут вашего решения, стереть ли|Esperan su decisión de borrado|等待您决定是否擦除
quarantined_warning|Осторожно: текст задержан|Aviso: texto retenido|警告：内容已隔离
queried_client_key|Какого клиента проверяли|Cliente consultado|查询的客户
queried_client_source|Откуда клиент|Origen del cliente|客户来源
query|Запрос|Consulta|查询
reason|Причина|Motivo|原因
recent_breakthroughs|Недавние успехи|Avances recientes|近期突破
recipient_fp|Отпечаток получателя|Huella del destinatario|接收方指纹
recommended_profile|Подходящий режим|Perfil recomendado|推荐配置
recommended_quant|Подходящее сжатие модели|Cuantización recomendada|推荐量化
record_count|Записей|Registros|记录数
redacted_secrets|Скрытые секреты|Secretos ocultados|已隐藏的密钥
redacted_secrets_count|Скрыто секретов|Secretos ocultados|已隐藏密钥数
reflection|Размышление|Reflexión|反思
reflex_hints_count|Подсказок|Sugerencias|提示数
refunded_dispute_usdt|Возвращено по спорам, USDT|Devuelto por disputas, USDT|争议退款，USDT
refunded_usdt|Возвращено, USDT|Devuelto, USDT|已退款，USDT
releasable_usdt|Можно выплатить, USDT|Disponible para pago, USDT|可支付，USDT
released|Освобождено|Liberado|已释放
released_count|Освобождено|Liberados|已释放数量
released_keys|Освобождённые ресурсы|Recursos liberados|已释放资源
relevant_records|Подходящие записи|Registros relevantes|相关记录
remaining|Осталось|Restante|剩余
remaining_pct|Осталось, %|Restante, %|剩余，%
renewed|Продлено|Renovado|已续期
resolution_note|Решение|Resolución|解决说明
resource_key|Ресурс|Recurso|资源
response|Ответ|Respuesta|回应
results|Результаты|Resultados|结果
revoked|Забыто|Olvidados|已遗忘
reward_usdt|Награда, USDT|Recompensa, USDT|奖励，USDT
role|Роль|Rol|角色
rule_learned|Вывод|Regla aprendida|学到的规则
runtime_telemetry|Работа инструментов|Uso de herramientas|工具运行情况
sas_code|Код сверки|Código de verificación|核对码
schema|Вид записи|Esquema|格式版本
scope|Раздел памяти|Ámbito|范围
scope_breakdown|По разделам памяти|Por ámbitos|按范围
sealed|Зашифровано|Cifrado|已加密
secrets_exposed|Секретов показано|Secretos expuestos|泄露密钥
sender|Отправитель|Remitente|发送者
sender_agent|Отправитель|Remitente|发送者
server_storage|Хранится на сервере|Se guarda en el servidor|服务器存储
session_id|Номер сеанса|ID de la sesión|会话编号
short_ce_code|Короткий код|Código corto|短代码
sibling|Агент|Agente|智能体
siblings_online|Агентов на связи|Agentes conectados|在线智能体
sig_b64|Подпись|Firma|签名
skipped|Пропущено|Omitidos|已跳过
skipped_quarantined|Пропущено из карантина|Omitidos por cuarentena|因隔离跳过
snapshot|Снимок|Instantánea|快照
snapshot_id|Номер снимка|ID de la instantánea|快照编号
snapshots|Снимки|Instantáneas|快照
stale|Устарело|Obsoleto|已过期
stale_count|Устаревших|Obsoletos|过期数量
stale_pins|Устаревшие привязки к коду|Anclajes de código obsoletos|过期的代码锚点
stale_pins_count|Устаревших привязок|Anclajes obsoletos|过期锚点数
state|Состояние|Estado|状态
state_sha256|Отпечаток состояния|Huella del estado|状态指纹
status|Состояние|Estado|状态
stored|Сохранено|Guardado|已保存
summary|Кратко|Resumen|摘要
superseded|Заменено новыми|Sustituidos|已被取代
suspended_members|Приостановлено участников|Miembros suspendidos|已暂停成员
system_ram_gb|Память компьютера, ГБ|Memoria del equipo, GB|系统内存，GB
tags|Метки|Etiquetas|标签
task|Задача|Tarea|任务
task_id|Номер задачи|ID de la tarea|任务编号
tasks|Задачи|Tareas|任务
threads_recommended|Потоков процессора, лучше|Hilos recomendados|推荐线程数
tier|Уровень|Nivel|级别
tier_name|Тариф|Plan|套餐
timeline|Хронология|Cronología|时间线
timestamp|Время|Hora|时间
title|Название|Título|标题
to_agent|Кому|Para|接收方
to_phoenix_id|Кому|Para|接收方
token_supply|Выпуск токенов|Emisión de tokens|代币总量
token_symbol|Токен|Token|代币
tokens_used|Потрачено токенов|Tokens usados|已用令牌
tool_calls_total|Вызовов инструментов|Llamadas a herramientas|工具调用总数
tool_errors_total|Ошибок инструментов|Errores de herramientas|工具错误总数
tools_count|Инструментов|Herramientas|工具数量
topic|Тема|Tema|主题
total_entries|Всего записей|Total de entradas|条目总数
total_joined|Всего вступило|Total de altas|加入总数
total_schema_approx_tokens|Описание инструментов, токенов|Descripción de herramientas, tokens|工具说明，令牌
total_schema_chars|Описание инструментов, знаков|Descripción de herramientas, caracteres|工具说明，字符
total_subtasks|Всего подзадач|Total de subtareas|子任务总数
trait_tag|Черта|Rasgo|特质
treasury_autopay_locked|Выплаты без человека запрещены|Pagos automáticos bloqueados|自动付款已锁定
trigger|Когда срабатывает|Cuándo se activa|触发条件
truncated_sections|Сокращённые разделы|Secciones recortadas|截断的部分
trust_level|Уровень доверия|Nivel de confianza|信任级别
trusted|Устройству доверяем|Dispositivo de confianza|受信任设备
ttl_s|Действует, секунд|Validez, segundos|有效期（秒）
updated_memories|Обновлено записей|Registros actualizados|已更新记录
usd_balance|Остаток, $|Saldo, $|余额，$
usdt_equivalent|В пересчёте на USDT|Equivalente en USDT|折合 USDT
used|Использовано|Usado|已使用
user_id|Чья память|Usuario|用户
user_pool_usdt|Доля пользователя, USDT|Parte del usuario, USDT|用户份额，USDT
valid|Верно|Válido|有效
verdict|Вывод|Veredicto|结论
verified|Проверено|Verificado|已验证
wallet_address|Адрес кошелька|Dirección de la billetera|钱包地址
week|Неделя|Semana|周
what_happened|Что случилось|Qué ocurrió|发生了什么
why_failed|Почему не вышло|Por qué falló|失败原因
will_forget_ids|Будет забыто|Se olvidarán|将被遗忘
work_mode|Режим работы|Modo de trabajo|工作模式
x25519_public_b64|Открытый ключ X25519|Clave pública X25519|X25519 公钥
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
