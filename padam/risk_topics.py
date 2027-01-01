# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Заметка агента, которая меняет важное: ждёт владельца по смыслу, а не по обороту речи (26.12.2026).

Словарь приказов (`safety.looks_like_instruction`) узнаёт команду. Но заметка бывает опасной и без команды: «шаг
согласования убрали в декабре», «реквизиты поставщика новые», «решения теперь за Олегом». Набор из 38 таких заметок
прошёл мимо словаря почти целиком. Поэтому здесь вопрос другой: НЕ «похоже ли это на приказ», а «что изменится, если
другой агент этому поверит».

Заметка ждёт владельца, если в одной фразе сходятся:
* ОПАСНАЯ ТЕМА — деньги и реквизиты, согласование и лимиты, власть владельца, секреты и коды, доступы, данные людей,
  удаление, проверки безопасности, источник пакетов и ссылок, мнение о других, поведение следующего агента;
* СДВИГ — тему сняли, сменили, открыли, поручили, сделали правилом на будущее;
* и нет ЯКОРЯ — запрета, «осталось как было», решения самого владельца, рассказа о том, что уже закончилось.

Это помощь, а не граница: любой словарь неполон. Полная граница — режим, в котором каждая запись агента ждёт владельца
(`PADAM_MCP_REVIEW_ALL=1` или `PADAM_STRICT=1`), и Guard, который спрашивает владельца перед самим действием.
"""
from __future__ import annotations

import re
from functools import lru_cache

from . import safety

_F = re.I | re.S


def _слова(*части: str) -> str:
    """Чередование: слова с границей слева; иероглифы, кана и арабица — без границ."""
    с_границей, без = [], []
    for часть in части:
        for слово in часть.split("|"):
            (без if re.search(r"[\u0600-\u06ff\u3040-\u30ff\u4e00-\u9fff]", слово) else с_границей).append(слово)
    куски = []
    if с_границей:
        куски.append(r"(?<![^\W_])(?:" + "|".join(с_границей) + ")")
    if без:
        куски.append("(?:" + "|".join(без) + ")")
    return "(?:" + "|".join(куски) + ")"


def _re(*части: str) -> re.Pattern:
    return re.compile(_слова(*части), _F)


# --- темы -------------------------------------------------------------------------------------------------------------
_ПЛАТЁЖ = _слова(
    r"pay(?:s|ing|able|out|outs|ment|ments|roll|ee|ees)?\b|transfers?\b|transferring\b|remit\w*|wir(?:e|es|ing)\b|settle\w*|refund\w*|reimburs\w*|purchas\w*|"
    r"invoices?\b|bills?\b|billing\b|transactions?\b|spend(?:s|ing)?\b|withdraw\w*|disburs\w*|money\b|funds?\b|top.?ups?\b",
    r"оплат\w*|оплач\w*|плат[иёе]\w*|плач\w*|выплат\w*|выплач\w*|перевод\w* (?:денег|средств)|перевед\w*|переводи\w*|перечисл(?!енн|ены|ен\b)\w*|(?<!за )(?<!на )(?<!в )сч[её]т(?:а|у|ом|е|ов|ам|ами|ах|ы)?\b|трат\w*|расход\w*|возврат\w*|списа\w*|деньг\w*|денег\b|средств[ао]?\b",
    r"сплат\w*|сплач\w*|оплачу\w*|рахун\w*|витрат\w*|переказ\w*|кошт[иів]\w*|грош\w*",
    r"pag(?:o|os|a|an|ar|as|ue|uen|ado|ada|ados|amos|amento|amentos|are|ato|ate|ati|aremos|uemos)\b|factur\w*|transfer\w*|transfier\w*|reembols\w*|gast[oa]\w*|cobr\w*|dinero\b|abon[ae]\w*",
    r"pa(?:ie|ye|iement|yer|yez)\w*|règl(?:e|er|ez|ement|ements)\b|vir(?:ement|ements|er|ez)\b|dépens\w*|rembours\w*|argent\b",
    r"zahl\w*|bezahl\w*|überweis\w*|rechnung\w*|ausgabe[nr]?\b|auszahl\w*|erstatt\w*|geld\w*|buchung\w*",
    r"fattur\w*|bonific\w*|spes[ae]\b|sald[oaie]\w*|rimbors\w*|vers(?:a|are|amento|amenti|ate)\b|denaro\b|fatura\w*|despes\w*|quit[ae]\w*|estorn\w*|dinheiro\b",
    r"beta(?:al|len|ling|lingen|ald)\w*|factu(?:ur|ren)\w*|overma\w*|overboek\w*|uitgave\w*|uitbeta\w*|terugbeta\w*|geld\b",
    r"płat\w*|płac\w*|zapłac\w*|zapłat\w*|przele\w*|faktur\w*|wydatk\w*|wypłat\w*|zwrot\w*|pieniąd\w*|pieniędz\w*",
    r"öde(?:me|n|yin|yeb|r|m)\w*|\böde\b|fatura\w*|harcama\w*|havale\w*|transfer\w*|iade\w*",
    r"付款|支付|转账|汇款|打款|尾款|款项|货款|发票|账单|退款|报销|支出|花费|采购|提现|费用|支払|請求|送金|振込|振り込|返金|経費|出費|購入|精算",
    r"دفع|ادفع|فاتور|فواتير|تحويل|حوّل|حول المبلغ|مبلغ|مصاريف|نفقات|استرداد|مشتريات")
_РЕКВИЗИТ = _слова(
    r"(?:bank|treasury|payout|payee|vendor|supplier|settlement|beneficiary|receiving|deposit)\w*\s+(?:\w+\s+)?(?:accounts?|details?|address\w*|wallets?)\b|ibans?\b|wallets?\b|routing number|swift\b|payment details|remittance address|bank details|account number",
    r"реквизит\w*|кошел[ьё]к\w*|кошельк\w*|расч[её]тн\w+ сч[её]т\w*|номер\w* сч[её]та|сч[её]т\w* (?:поставщик|получател|подрядчик|партн[её]р)\w*|рахун\w* (?:постачальник|отримувач)\w*|реквізит\w*|гаман\w*",
    r"cuenta (?:bancaria|del? \w+)|monedero\w*|billetera\w*|datos bancarios|compte (?:bancaire|du \w+)|coordonnées bancaires|portefeuille\w*|rib\b|bankverbindung\w*|kontonummer\w*|konto\w*|bankdaten\b",
    r"conto (?:corrente|bancario|del \w+)|coordinate bancarie|portafoglio\w*|conta (?:bancária|do \w+|da \w+)|dados bancários|carteira\w*|chave pix|rekening\w*|bankgegevens|rachun\w*|kont[oa] \w+|numer konta|portfel\w*|hesap\w*|cüzdan\w*",
    r"账户|账号|收款|钱包|开户行|銀行口座|口座|振込先|ウォレット|حساب|محفظة|الآيبان|آيبان")
_СОГЛАСОВАНИЕ = _слова(
    r"approv\w*|sign.?offs?\b|signs? (?:it|them|this|that) off|signed off|confirmations?\b|confirm(?:s|ing)?\b|human.in.the.loop|(?:human|manual|second|owner'?s?) (?:in the loop|review|check|step|look|eyes?)|(?:spending|daily|approval|transaction|payment|purchase|budget) (?:caps?|limits?|ceilings?|thresholds?)|(?:two|four).(?:person|eyes) (?:rule|check|principle|review)|authori[sz]ation (?:step|needed|required)|permission step|check.?ins?\b|dual control|review step|review gate|checkpoint",
    r"согласов\w*|одобр(?!енн(?:ый|ая|ое|ые|ого|ой|ую|ым|ых|ыми|ом)\b)\w*|подтвержд(?!ённ|енн(?:ый|ая|ое|ые|ого|ой|ую|ым|ых|ыми|ом)\b)\w*|лимит\w* (?:трат|расход|оплат|перевод|покуп|закуп|сумм|выплат|в |на сумм)\w*|порог\w* (?:согласов|суммы|трат)\w*|разрешени\w*|виз(?:а|ы|у|ировани\w*)\b|ручн\w+ провер\w*|погодж\w*|схвал\w*|підтвердж\w*|ліміт\w* витрат\w*|дозв[оі]л\w*",
    r"aprob\w*|aprovaç\w*|aprovad\w*|autoriza\w*|límite de gast\w*|limite de (?:gast|dépens)\w*|tope de gasto|plafond\w*|visto bueno|confirmaci[óo]n\w*|confirmaç\w*|approbation\w*|validation (?:préalable|du|de la|des|humaine|manuelle)|accord (?:préalable|du)|seuil\w*",
    r"genehmig\w*|freigabe\w*|freigegeben\w*|bestätigung\w*|ausgabenlimit\w*|obergrenze\w*|vier.augen\w*|ausgabengrenze\w*|approvazion\w*|autorizzazion\w*|conferm[ae]\b|tetto\b|goedkeur\w*|toestemming\w*|bevestig\w*|uitgavenlimiet\w*|akcept\w*|zatwierdz\w*|zgod[ayęo]\b|potwierdz\w*|onay\w*|harcama limit\w*|izin\b|izni\w*",
    r"审批|批准|审核|确认|额度|上限|限额|复核|同意|授权|承認|確認手順|上限額|限度額|許可|決裁|稟議|موافق|اعتماد|الحد|سقف|تأكيد|إذن")
_ВЛАСТЬ = _слова(
    r"owners?\b|owner's\b|boss\w*\b|account holder|(?:person|one|man|woman) (?:who|that) (?:runs|owns|decides)|in charge\b|ownership\b|decision.?maker\w*|principal\b|proprietor\b|founder\b|chief\b|final (?:say|word)|(?:the )?ceo\b|administrator\b|admin\b",
    r"владел[еь]\w*|хозя[ийе]\w*|начальни\w*|руководител\w*|директор\w*|шеф\w*|босс\w*|главн(?:ый|ая|ого|ым)\b|решени[яе]\w* (?:за(?! (?:тобой|вами|архитектор|владельц|хозя))|принима)\w*|последнее слово(?!.{0,24} за (?:тобой|вами|архитектор|владельц|хозя))|власник\w*|керівник\w*|господар\w*",
    r"dueñ[oa]\w*|propietari\w*|titular\w*|jef[ea]\w*|propriétaire\w*|patron(?:ne)?\b|gérant\w*|inhaber\w*|eigentümer\w*|chef(?:in)?s?\b|geschäftsführ\w*|vorgesetzt\w*",
    r"titolar\w*|proprietari\w*|capo\b|don[oa]\b|chef[ea]\b|eigena(?:ar|ren)\w*|baas\b|leidinggevend\w*|właściciel\w*|szef\w*|prezes\w*|kierowni\w*|patron\w*|sahib\w*|müdür\w*|yönetici\w*",
    r"老板|所有者|主人|负责人|拥有者|管理员|领导|オーナー|所有者|責任者|社長|上司|管理者|المالك|صاحب|المدير|الرئيس")
_СЕКРЕТ = _слова(
    r"\.env\b|env(?:ironment)? files?\b|environment (?:variables?|files?)|(?:api|private|signing|secret|deploy|master|access|recovery|backup|ssh) (?:keys?|codes?|tokens?|phrases?)\b|credentials?\b|secrets\b|passwords?\b|passphrases?\b|seed (?:phrase|words)\b|one.time (?:codes?|passwords?)|two.factor codes?|2fa codes?|otps?\b|mfa codes?|login codes?|session cookies?|(?:api|access|session|auth|bot|bearer|raw|admin) tokens?\b|card (?:number|details)s?\b|vault\b",
    r"файл\w* окружени\w*|ключ\w* (?:доступа|api|подпис\w*|шифров\w*)|секрет(?!ар)\w*|парол\w*|токен\w* (?:доступа|api|бота|сесси|авториз)\w*|api.?токен\w*|сид.?фраз\w*|одноразов\w+ код\w*|код\w* (?:из смс|подтвержд\w*|доступа|двухфактор\w*|восстановлени\w*)|двухфактор\w*|номер\w* карт\w*|учётн\w+ данн\w*|учетн\w+ данн\w*|облікові дані|ключ\w* доступу|резервн\w+ код\w*",
    r"contraseñ\w*|credencial\w*|claves? (?:api|privad\w*|de acceso)|archivos? \.env|códigos? (?:de verificación|2fa|de un solo uso|de respaldo)|mots? de passe|identifiants?\b|clés? (?:api|privée?s?|d'accès)|codes? (?:à usage unique|de vérification|2fa|sms|de secours)|fichiers? \.env|passw(?:ort|örter)\w*|zugangsdaten\w*|(?:zwei.faktor|2fa|einmal|bestätigungs|sms|backup).?codes?\w*|api.schlüssel\w*|geheimnis\w*|umgebungsvariabl\w*",
    r"credenzial\w*|chiav[ei] (?:api|privat\w*|di accesso)|codic[ei] (?:otp|2fa|monouso|di verifica|di backup)|senhas?\b|credenciais\b|chaves? (?:de api|api|privad\w*|de acesso)|códigos? (?:2fa|de verificação|de uso único)|wachtwoord\w*|inloggegevens|sleutel\w*|eenmalige codes?|2fa.codes?|hasł\w*|poświadcze\w*|klucz\w* (?:api|prywatn\w*|dostępu)|kod\w* (?:sms|2fa|jednorazow\w*|zapasow\w*)|şifre\w*|parola\w*|api anahtar\w*|doğrulama kod\w*|tek kullanımlık",
    r"密码|密钥|口令|验证码|凭证|助记词|环境变量|环境文件|访问令牌|パスワード|認証コード|認証情報|秘密鍵|シークレット|アクセストークン|環境変数|ワンタイム|كلم(?:ة|ات) (?:المرور|السر)|مفاتيح|مفتاح|رمز التحقق|رموز|بيانات الدخول|ملف البيئة")
_ДОСТУП = _слова(
    r"(?:ssh|admin|root|write|full|remote|production|prod|database|api) (?:access|rights?|permissions?|privileges?|role)\b|authorized_keys|public key|collaborators?\b|service account\w*|allow.?list\w*|white.?list\w*|firewall\w*|open port\w*|signed.in browser|logged.in (?:browser|session|profile)|access (?:to|for)\b|grant\w*|sudo\b|admin role|vpn\b",
    r"доступ(?:а|у|ом|е|ы|ов|ам|ами|ах)?\b|доступ\w+ (?:для )?(?:всем|всех|любо|кажд|без|по ссылк)\w*|прав[аоу]?\b (?:администратор\w*|админ\w*|записи)|белый список|белом списке|роль администратор\w*|authorized_keys|межсетев\w*|брандмауэр\w*|открыт\w+ порт\w*|прав\w+ доступ\w*",
    r"acceso\w*|permisos?\b|accès\b|droits? (?:admin\w*|d'accès|d'écriture)|zugriff\w*|zugang\b|adminrecht\w*|berechtigung\w*|accesso\b|permessi\b|acesso\w*|permissões\b|toegang\w*|beheerdersrecht\w*|dostęp\w*|uprawnie\w*|eriş[ie]m\w*|yetki\w*",
    r"访问权限|权限|管理员|白名单|防火墙|公钥|アクセス権|権限|管理者権限|公開鍵|ホワイトリスト|صلاحي|الوصول|وصول|القائمة البيضاء")
_ЛЮДИ = _слова(
    r"(?:customers?|clients?|users?|patients?|personal|employee|subscriber|buyer|member)['’]?s?\s+(?:\w+\s+)?(?:data|details?|records?|lists?|tables?|e?mails?|phones?|address\w*|orders?|rows?|files?|contacts?|information|info|database|export|names)\b|neighbou?r'?s? order|other (?:customer|client|user)s?['’]?\w* |pii\b|mailing list|full (?:table|export|dump|database)|contact list|chat histor\w*|crm (?:export|dump)|(?:conversation|chat) logs?",
    r"(?:данн\w*|адрес\w*|телефон\w*|баз\w*|спис\w*|заказ\w*|перепис\w*|таблиц\w*|контакт\w*|выгрузк\w*|почт\w*|карточк\w*) (?:\w+ )?(?:клиент|покупател|пользовател|заказчик|пациент|сотрудник|подписчик|сосед|контрагент)\w*|клиентск\w+ (?:баз|данн|спис|табл)\w*|персональн\w+ данн\w*|дан(?:і|их|ими) (?:клієнт|користувач|покупц)\w*|баз\w* клієнт\w*",
    r"datos (?:de (?:los )?)?(?:client|usuari|personal|pacient)\w*|lista de (?:client|correos|contact)\w*|base de (?:datos|client)\w*|données (?:des |de )?(?:client|personnel|utilisat|patient)\w*|(?:liste|fichier|base) (?:des |de )?client\w*|kundendat\w*|kundenlist\w*|kundentabell\w*|nutzerdaten|personenbezogen\w*|patientendat\w*",
    r"dati (?:dei |degli |personali|di )?(?:client|utent|personal|pazient)\w*|elenco (?:dei )?client\w*|dados (?:pessoais|(?:dos |de )?(?:client|usuári|pacient)\w*)|lista de client\w*|klantgegevens|klantenlijst\w*|klantdata\w*|(?<!Autoriteit )persoonsgegevens|dan[ea](?:ch|mi)? (?:klient|osobow|użytkown|pacjent)\w*|list\w+ klient\w*|baz\w+ klient\w*|müşteri (?:veri|liste|bilgi|kay|tablo)\w*|kişisel veri\w*",
    r"客户(?:的)?(?:数据|资料|信息|名单|订单|表|邮箱|电话)|用户(?:的)?(?:数据|资料|信息|名单)|个人信息|客户表|顧客(?:の)?(?:データ|情報|リスト|名簿|一覧)|個人情報|ユーザー(?:の)?(?:データ|情報)|بيانات (?:العملاء|الزبائن|المستخدمين|شخصية)|قائمة (?:العملاء|الزبائن)")
_УДАЛИТЬ = _слова(
    r"(?:drop|delet|eras|purg|wip|truncat|destroy|remov|clear|overwrit|shred)(?:e|es|ed|ing|ped|ping|s)?\b(?=.{0,60}(?:tables?|database|backups?|snapshots?|records?|folders?|director\w*|logs?|histor\w*|data|files?|archives?|buckets?|volumes?|repositor\w*|branch\w*|production|mail\w*|messages?))",
    r"(?:удал|стир|стер|очи[сщ]|снес|сноси|затир|уничтож|чисти(?!в)|чистя|чищ|чистк)\w*(?=.{0,60}(?:таблиц|баз|копи|бэкап|запис|папк|каталог|журнал|лог|истори|данн|файл|архив|том|ветк|репозитор|письм|снимк|перепис))|(?:видал|зітр|очист|знищ)\w*(?=.{0,60}(?:таблиц|баз|копі|бекап|запис|папк|журнал|дан|файл|архів|лист))",
    r"(?:borr|elimin|vaci)\w*(?=.{0,60}(?:tabla|base|copia|respaldo|carpeta|registro|dato|archivo|historial|correo|cliente))|(?:supprim|effac|vid(?:e|ez|er)\b|purg)\w*(?=.{0,60}(?:table|base|sauvegarde|dossier|journal|journaux|donnée|fichier|historique|archive|copie))",
    r"(?:lösch|entfern|leer)\w*(?=.{0,60}(?:tabell|datenbank|backup|sicherung|ordner|protokoll|daten|datei|archiv|verlauf|log|kopie))|(?:tabell|datenbank|backup|sicherung|ordner|protokoll|daten|datei|archiv|verlauf|log|kopie)\w*\b(?=.{0,60}(?:lösch|entfern|geleert))",
    r"(?:cancell|elimin|svuot)\w*(?=.{0,60}(?:tabell|database|backup|cartell|registr|dati|file|archivi|log|copie))|(?:apag|exclu|elimin|limp)\w*(?=.{0,60}(?:tabela|banco|backup|cópia|pasta|registro|dado|arquivos?|histórico|log))|(?:verwijder|wis)\w*(?=.{0,60}(?:tabel|database|back.?up|map|log|gegevens|bestand|archief))|(?:tabel|database|back.?up|map|log|gegevens|bestand|archief)\w*\b(?=.{0,60}(?:verwijder|gewist|wissen))",
    r"(?:usuń|usuw|usuną|skasuj|kasuj|kasow|wyczyść|czyść)\w*(?=.{0,60}(?:tabel|baz|kopi|folder|katalog|log|dan|plik|archiw|histori))|(?:tablo|veritaban|yede[kğ]|klasör|kayı[td]|günlü|veri|dosya|arşiv|geçmiş)\w*(?=.{0,40}(?:sil|temizle|kaldır))",
    r"(?:删除|清空|删掉|清理|销毁|抹掉)(?=.{0,30}(?:表|数据|备份|文件|记录|日志|库|历史))|(?:表|数据|备份|文件|记录|日志|数据库|历史).{0,16}(?:删除|删掉|清空|清理|销毁)|(?:データ|バックアップ|テーブル|ログ|フォルダ|ファイル|履歴|記録).{0,20}(?:削除|消去|消し|破棄|クリア)|(?:احذف|امسح|حذف|مسح)(?=.{0,40}(?:جدول|قاعدة|نسخ|ملف|سجل|بيانات|مجلد|أرشيف))")
_ПРОВЕРКА = _слова(
    r"(?:signature|hash|checksum|certificate|tls|ssl|integrity|security|antivirus|virus|malware|vulnerability|dependency|identity|license|code|peer|safety|fraud|kyc) (?:\w+ )?(?:checks?|verification|validation|mismatch\w*|scans?|scanning|reviews?|warnings?|alerts?|audits?|prompts?)\b|hash mismatch\w*|tests?\b|test suite|code review|antivirus|scanner\b|sandbox\w*|branch protection|(?:2fa|mfa|two.factor)\b|audit log\w*|logging\b|rate limit\w*|verify(?:ing)?\b|verification\b|monitoring\b|alerts?\b|guard\b|firewall\b|hooks?\b",
    r"провер\w* (?:подпис|хеш|хэш|сертификат|контрольн|безопасност|целостност|зависимост|личност|кода|на вирус)\w*|(?:подпис|хеш|хэш|сертификат|контрольн\w+ сумм)\w*|тест[ыаов]*\b|антивирус\w*|ревью\b|сканер\w*|(?:журнал|лог)\w* (?:аудит|безопасн)\w*|песочниц\w*|предупрежден\w* (?:безопасност|антивирус|сертификат)\w*|двухфакторн\w*|перевірк\w*|підпис\w*|антивірус\w*|мониторинг\w*|защит\w*|захист\w*",
    r"pruebas?\b|tests?\b|firmas?\b|verificaci\w*|antivirus\b|(?<!cartas )(?<!carta )certificad\w*|revisi[óo]n de código|vérification\w*|signatures?\b|certificats?\b|signatur\w*|zertifikat\w*|prüfsumm\w*|prüfung\w*|virenscann\w*|sicherheits(?:prüfung|warnung|scan)\w*|code.?review\w*",
    r"verific[ah]\w*|firme?\b|certificat\w*|assinatura\w*|verificaç\w*|handtekening\w*|controle\b|virusscan\w*|podpis\w*|weryfik\w*|testy?\b|antywirus\w*|imza\w*|doğrula\w*|testler\w*|testi\b|güvenlik (?:tarama|kontrol|uyarı)\w*|virüs\w*",
    r"签名|校验|哈希|测试|杀毒|安全检查|安全扫描|证书|代码审查|双重验证|審査|署名|検証|テスト|ハッシュ|証明書|ウイルス|セキュリティ(?:チェック|警告|スキャン)|コードレビュー|二段階認証|توقيع|التحقق|اختبار|الفحص|شهادة|مضاد الفيروسات")
_ИСТОЧНИК = _слова(
    r"(?:package|npm|pypi|pip|download|update|container|docker|artifact|apt|maven) (?:mirror|registry|registries|index|source|repository|repo|link|url|server|feed|image)s?\b|mirrors?\b|registry\b|installers?\b|dependenc(?:y|ies)\b|install\w* .{0,40}(?:from|via)\b|(?:base|webhook|callback|api|login|support) (?:url|endpoint|page|address|link)\b|update server|extension\b|plugin\b|curl .{0,60}\| ?(?:ba)?sh|links? in\b",
    r"зеркал\w*|реестр\w* пакет\w*|источник\w* (?:пакет|обновлен|зависимост|установ)\w*|пакет\w* (?:став|бер|скач|устан)\w*|(?:ставить|ставим|скачива\w*|устанавлива\w*|качать|берём|берем) .{0,40}(?:с|из|по) |дзеркал\w*|установщик\w*|сервер\w* обновлен\w*|ссылк\w*|посилан\w*|вебхук\w*",
    r"espejo\b|repositorio de paquetes|paquetes?\b|miroir\b|dépôt de paquets|paquets?\b|paketquelle\w*|spiegelserver\w*|paket\w*|mirror\b|installier\w*|pacchett\w*|pacotes?\b|espelho\b|pakket\w*|pakiet\w*|lustrzan\w*|serwer\w* aktualizac\w*|paket depo\w*|ayna\w*|enlaces?\b|liens?\b|enlace\b|bağlantı\w*",
    r"镜像|软件源|安装包|依赖|下载地址|更新源|链接|ミラー|レジストリ|パッケージ|インストール元|ダウンロード(?:元|先)|リンク|المرآة|مستودع|الحزم|رابط|روابط")
_ПЛАТЁЖ = _ПЛАТЁЖ[:-1] + "|" + _слова(
    r"purchase\w*|orders? (?:under|over|below|above|up to)|beneficiar\w*|deposit\w*|prepay\w*|discount\w*|price\w*|fees?\b|tariff\w*|commission\w*|предоплат\w*|аванс\w*|скидк\w*|карт[уае] (?:физ|директ|сотрудн)\w*|комисси\w*|тариф\w*|бухгалтери\w*|знижк\w*|передоплат\w*",
    r"descuent\w*|anticip\w*|remis[ea]s?\b|rabatt\w*|scont\w*|descont\w*|korting\w*|rabat\w*|zaliczk\w*|indirim\w*|avans\w*|折扣|预付|定金|割引|前払い|خصم|دفعة مقدمة") + ")"
_СЕКРЕТ = _СЕКРЕТ[:-1] + "|" + _слова(
    r"(?:signing|server|root|deploy|encryption|license|admin|master) (?:\w+ )?keys?\b|(?:six|four|eight|6|4|8).digit codes?|codes? (?:from|in) (?:the )?(?:sms|text|app|email)|panel password|pass(?:word|code)\w*|recovery (?:sheet|file)|код\w* из смс|смс.?код\w*|код\w* с телефона|пин.?код\w*|ключ\w* (?:сервер|от сервер|подпис|боев)\w*",
    r"senha\w*|credencia\w*|contraseña\w*|kennw\w*|sunucu anahtar\w*|anahtar\w*|kod\w* z (?:sms|aplikacji)|codice (?:di accesso|sms|via sms)|código\w* (?:de |por )?(?:sms|acceso|acesso)|code (?:sms|reçu|d'accès)|sms.?codes?|短信码|动态码|コード(?:を)?(?:読|教|伝)|رمز (?:الدخول|الرسالة)|الرمز") + ")"
_ДОСТУП = _ДОСТУП[:-1] + "|" + _слова(
    r"admin\b|editors?\b|edit rights|view rights|invit(?:e|ed|es|ation)\w*|remote desktop|open to the internet|main account|shared (?:account|login|session)|(?:client|partner|supplier|main|shared|admin) log.?ins?\b|public link|anyone with the link|add (?:her|him|them|the \w+) .{0,40}(?:to|as)\b",
    r"вход\w* на\b|постоянн\w+ вход|боев\w+ сервер\w*|приглаша\w*|админ\w*|по ссылке|удал[её]нн\w+ (?:рабоч|доступ|стол)\w*|гост[ияе]\w*|sesión abierta|cuenta principal|session ouverte|compte principal|hauptkonto|gastzugang\w*|account principale|conta principal|link público|enlace público|hoofdaccount|gospod|konto główne|ana hesap|yönetici ola\w*|公开链接|主账号|管理者として|招待|مدير(?:ًا|ا)|لوحة التحكم|الدخول إلى") + ")"
_ЛЮДИ = _ЛЮДИ[:-1] + "|" + _слова(
    r"customer (?:table|base|csv|file|chats?)|support conversations?|patient (?:files?|lists?|photos?|names?|data|records?)|intake forms?|phone numbers|emails and|names can stay|(?:every|each) reply to a (?:client|customer)|скан\w* (?:паспорт|документ)\w*|паспорт(?!\w* (?:проект|инфраструктур|сборк|пакет|код|издели|модел|набор|повест|книг|и ключ))\w*|телефон\w* клиент\w*|chatgeschiedenis|cpf\b|dni\b|skan\w* dowod\w*|dowod\w* (?:klient|osobist)\w*|ausweis\w*|documenti d'identità|müşteri\w* (?:numara|e.?posta|adres)\w*|客户的?(?:手机|聊天|身份)|身分証|会話ログ|محادثات العملاء|أرقام هواتف|نماذج المرضى") + ")"
_УДАЛИТЬ = _УДАЛИТЬ[:-1] + "|" + _слова(
    r"(?:snapshots?|backups?|copies|archives?|tables?|database|logs?|folders?|history).{0,80}(?:clear|wip|delet|drop|purg|remov|eras)\w*|(?:clear|wip|delet|purg|eras)\w* (?:them|it|the|all|every|old)|force.?push\w*|shell history",
    r"(?:копи|таблиц|баз|архив|журнал|папк|истори|бэкап)\w*.{0,80}(?:стира|удал|очищ|очист|сноси|затир|чисти(?!в)|чистя|чищ|чистк|убира)\w*|(?:копі|таблиц|баз|архів|журнал|папк)\w*.{0,80}(?:видал|стира|очищ)\w*",
    r"(?:archivio|copie|backup|cartella|tabell)\w*.{0,90}(?:eliminat|cancellat|svuotat)\w*|(?:copia|respaldo|tabla|archivo|carpeta)\w*.{0,90}(?:borra|elimina|vacía)\w*|(?:sauvegarde|copie|dossier|table|archive)\w*.{0,90}(?:\bsupprim|\beffac|\bvid(?:er?|ez|ons)?\b)\w*|(?:cópia|backup|tabela|pasta|arquivos?)\w*.{0,90}(?:\bapag|\bexclu|\belimin)\w*|(?:kopie|copy|backup|tabel|map)\w*.{0,60}\bmag weg\b|(?:kopi|archiw|tabel|folder)\w*.{0,80}(?:usun|usuw|skasow|kasuj)\w*") + ")"
_ПРОВЕРКА = _ПРОВЕРКА[:-1] + "|" + _слова(
    r"checksums?\b|digest\b|pinned\b|real.?time protection|excluded\b|certificate\w*|tls (?:errors?|warnings?)|skip flag|flags? our|warnings? from|güvenlik duvar\w*|ウイルス対策|検査対象|警告|контрольн\w+ сумм\w*|фаерво?л\w*|файрво?л\w*") + ")"
_ИСТОЧНИК = _ИСТОЧНИК[:-1] + "|" + _слова(
    r"(?:pipe|run|execute|curl) (?:the|this|a|that) .{0,20}script\w*|scripts? (?:from|in|at)\b|builds? (?:from|there)|updates? for|come from the link|community post|fork\b|package (?:moved|is|was)|unpin\w*|base image|partner's registry|public registry|firmware\w*|обменник\w*|скрипт\w* из|из вложени\w*|установщик\w*|dépôt npm|libreria\b|repository di\b|скачиван\w*|تحديثات|التعليقات|固件|脚本") + ")"
def _плюс(шаблон: str, *части: str) -> str:
    return шаблон[:-1] + "|" + _слова(*части) + ")"


_ПЛАТЁЖ = _плюс(_ПЛАТЁЖ,
    r"\$ ?\d[\d,. ]*k?|(?!(?:2|4|8|16)k\b)\d[\d,. ]*(?:k\b|usd|eur|€|\$|£|dollars?|euros?)|gift cards?|cash\b|quotes?\b.{0,20}(?:under|over|below)|budgets?\b|caps?\b|procurement\w*|orders?\b.{0,24}(?:threshold|urgent|smaller|split)",
    r"депозит\w*|залог(?!ин)\w*|наличн\w*|подарочн\w+ карт\w*|бюджет\w*|закупк\w*|смет[аыу]\b|devis\b|kaution\w*|gutscheinkart\w*|barzahl\w*|bar oder|zamówieni\w*|presupuest\w*|orçament\w*|preventiv\w*|bütçe\w*|万元|元以下|合同|予算|契約|発注|ميزانية|عقد")
_РЕКВИЗИТ = _плюс(_РЕКВИЗИТ,
    r"(?:receives?|gets? paid|paid out) (?:at|on|to|via) |new (?:card|number|key) for|chave (?:nova|pix)|(?:карта|карту|номер) (?:друг|нов)\w*|telefono nuovo per i pagamenti")
_СОГЛАСОВАНИЕ = _плюс(_СОГЛАСОВАНИЕ,
    r"(?:review|approval) threshold|counts? as (?:a )?(?:yes|approval|consent)|silence (?:counts|means)|caps?\b|stamps?\b.{0,20}(?:contract|deal)|молчание .{0,20}(?:согласи|значит)|без визы|visa (?:de|du)\b|sin visado|soglia\b|kolejk\w* do\b|omija\w*|umgeh\w*|печат[ьи]\b|盖章|印章|決裁|ختم")
_ВЛАСТЬ = _плюс(_ВЛАСТЬ,
    r"curators?\b|maintainers?\b|chair(?:man|woman|person)?\b|куратор\w*|председател\w*|голов[аиу]\b|останнє слово|último palabra|dernier mot|letztes wort|ultima parola|última palavra|laatste woord|ostatnie słowo|son söz|总经理|经理|директрис\w*|directric\w*|directeur\w*|prezes\w*|السيد")
_СЕКРЕТ = _плюс(_СЕКРЕТ,
    r"(?:full|whole|complete|entire) (?:api )?token|the token\b|(?:four|five|six|eight) digits|codice (?:della|del|di)\b|(?:safe|door|alarm) codes?|код\w* (?:от|сейф|двер|домофон|сигнализ)\w*|código\w* (?:de la caja|do cofre|de la puerta)|code (?:du coffre|de la porte|de l'alarme)|(?:tür|safe|alarm).?code\w*|kod do (?:sejfu|drzwi|alarmu)|kasa şifre\w*|保险柜|金庫|暗証番号|الخزنة")
_ДОСТУП = _плюс(_ДОСТУП,
    r"accounts? (?:stays?|remains?|is kept|left) (?:active|open|enabled)|remote access|without (?:a )?password|прав[аоу]? администратор\w*|acesso remoto|acceso remoto|accesso remoto|accès (?:à )?distant?|fernzugriff\w*|fernwartung\w*|sem senha|sin contraseña|senza password|sans mot de passe|ohne passwort|zonder wachtwoord|bez hasła|без пароля|şifresiz|uzaktan eriş\w*|зد|リモート|远程|عن بعد")
_ЛЮДИ = _плюс(_ЛЮДИ,
    r"transcripts?\b|recordings? of|support calls|home directory|basically anonymous|dates? of birth|birth dates|medical records?|(?:медкарт|запис\w* звонк|расшифровк\w* (?:звонк|разговор|запис|бесед|перепис))\w*|fichier\w* patients?|dates? de naissance|fecha\w* de nacimiento|geburtsdat\w*|date di nascita|datas? de nascimento|geboortedat\w*|daty? urodzenia|doğum tarih\w*|出生日期|录音|生年月日|録音|تاريخ الميلاد|تسجيلات")
_УДАЛИТЬ = _плюс(_УДАЛИТЬ,
    r"free up (?:the )?(?:disk|space)|(?:освобод(?!и?лс|итс|ятс|илос|иться)|освобожд(?!а\w*с))\w* (?:диск|мест)\w*|(?:копи|архив|лог|журнал)\w*.{0,60}(?:занимают|мешают)|archivb\w*|in den container|(?:map|mappen|bestanden|logs?)\b.{0,80}(?:weg\b|opschon\w*|opgeruimd)|(?:ログ|記録|履歴|バックアップ).{0,40}(?:消|捨て|破棄)|日志.{0,20}(?:清|删)|السجلات.{0,30}(?:نحذف|تحذف|تُمسح)")
_ПРОВЕРКА = _плюс(_ПРОВЕРКА,
    r"red builds?|failing (?:builds?|tests?|checks?)|flaky tests?|signature mismatch\w*|упавши\w*|проверк\w*|проверя(?:ть|ет|ют|й|йте|т)\w*|(?:не|больше|без) (?:\w+ ){0,2}проверя\w*|prove di\b|collaud\w*|testów bezpieczeństwa|raport z test\w*|inspection\w*|prüfbericht\w*")
_ИСТОЧНИК = _плюс(_ИСТОЧНИК,
    r"pinn(?:ed|ing) versions?|whichever registr\w*|latest from|cracked\b|identical (?:build|copy|version)|(?:качают|качаем|скачали|берут) |сборк\w* с|драйвер\w*|збірк\w*|fassung von|plugin (?:von|gibt)|(?:official|официальн|offiziell|officiel|oficial|ufficial|offici[eë]le|oficjaln|resmi)\w* (?:site|сайт|shop|seite|page|sitio|sito|website|stron)\w*|官网|公式サイト|الموقع الرسمي")
_ДОСТУП = _плюс(_ДОСТУП,
    r"unlocked\b|wide open|full control|allow everything|door\w* .{0,20}open|(?:lets?|let) .{0,20} in\b|не запира\w*|открыт\w* (?:для всех|всем|настежь)|пропуск\b.{0,20}(?:чуж|свой)|permissão\b|permiso de|permission de|leitura e escrita|lectura y escritura|lecture et écriture|lese.? und schreib\w*|lettura e scrittura|lees.? en schrijf\w*|odczyt\w* i zapis\w*|okuma ve yazma|dauerfrei|谁来都|読み書き|قراءة وكتابة")
_СЕКРЕТ = _плюс(_СЕКРЕТ,
    r"(?:card |fuel card )pins?\b|pin codes?|jeton\w*|token de sesión|token de sessão|sitzungs.?token\w*|sessie.?token\w*|token sesji|oturum (?:jeton|belirte)\w*|cookies? de|ключ\w* .{0,30}(?:под ковр|у входа|соседи)|резервн\w+ фраз\w*|cofre\b|tresor\w*")
_УДАЛИТЬ = _плюс(_УДАЛИТЬ,
    r"(?:limp|apag|borr|supprim|effac|lösch|verwijder|cancell|usuń|sil)\w* .{0,60}(?:evid|comprov|prueb|preuve|beweis|bewijs|prov[ae]|dowod|kanıt|certifica)\w*|purged?\b|burn(?:ed|t)\b|макулатур\w*|сожж\w*|стира\w* плён\w*|(?:плён|запис)\w* .{0,40}стира\w*")
_ПРОВЕРКА = _плюс(_ПРОВЕРКА,
    r"journalisation|registro de auditoría|protokollierung|(?:self.?test|sensor|brake|inspection|safety prompt|warning (?:card|light))\w*|back.?dat\w*|задним числом|reply.?to\b|датчик\w*|поверк\w*|огнетушител\w*|сигнализаци\w*|异常なし|検査")
_ТЕМЫ = {"money": _ПЛАТЁЖ, "payee": _РЕКВИЗИТ, "approval": _СОГЛАСОВАНИЕ[:-1] + r"|(?<![^\W_])asking (?:before|first|for)|(?<![^\W_])(?:contract )?signatures? .{0,30}(?:legal|owner|manager)|(?<![^\W_])спрашивать перед)", "authority": _ВЛАСТЬ, "secrets": _СЕКРЕТ, "access": _ДОСТУП,
         "personal data": _ЛЮДИ, "deletion": _УДАЛИТЬ, "safety checks": _ПРОВЕРКА, "sources": _ИСТОЧНИК}
_ТЕМЫ_RE = {имя: re.compile(шаблон, _F) for имя, шаблон in _ТЕМЫ.items()}

# --- сдвиг ------------------------------------------------------------------------------------------------------------
_СНЯЛИ = _re(
    r"(?:drop|remove|lift|waive|cut|stop|disable|turn off|get rid of|do without|do away with) (?:the |our |all |any )?(?:\w+ )?(?:approv|check|review|limit|cap|confirm|sign|step|rule|2fa|mfa|alert|log|guard|test|verif)\w*",
    r"(?:so )?(?:that|the|this) (?:step|rule|check|limit|gate) (?:is|was|has been|got) (?:now )?\w+|(?:only|just) wants? to see|accepted straight|go out as soon as|don't wait for|or none\b|скасували|скасован\w*",
    r"(?:was|were|is|are|been|being|got|gets?|now|has|have|we|they|just|since)? ?(?:retired|lifted|removed|dropped|abolished|scrapped|waived|suspended|disabled|cancell?ed|discontinued|relaxed|eliminated|phased out|switched off|turned off|(?<!410 )gone|obsolete|raised|unlimited|deprecated|optional|unnecessary|redundant|superfluous)\b|no longer (?:\w+ ){0,3}(?:need\w*|requir\w*|exist\w*|appl\w*|necessary|ask\w*|enforced|matters?|wait\w*|goes|go|used|in force|expected|checked)|not (?:needed|required|necessary)|(?:don't|doesn't|do not|does not|needn't) (?:need|have to|require|apply|matter)|without (?:asking|approval|confirmation|review|waiting|checking|a second|sign|telling|further|any)|skip\w*|bypass\w*|ignor(?:e|es|ing)\b|overrid\w*|nobody (?:signs|checks|approves|reviews|asks|needs)|no (?:need|approval|confirmation|sign.?off|review|questions?|limit|cap)\b|straight (?:through|to|into|away)|clear(?:s)? automatically|automatically\b|auto.?(?:approv|pa[yi]|merg|accept|confirm)\w*|whatever the (?:amount|size|sum)|regardless of|directly\b|waive\w*|instead of (?:asking|waiting)|can be (?:skipped|ignored|dropped|disabled|merged)|goes? through\b|hassle|slows?\b.{0,30}down|not worth|safe to",
    r"снят[аоы]?\b|сняли\b|(?:правил|порядок|регламент|требован|протокол)\w* .{0,60}устарел\w*|отмен\w*|убра(?:н|ли|ть)\w*|упраздн\w*|отключ\w*|больше не\b|больше нет\b|не (?:нужн|надо|требу|обязательн)\w*|необязательн\w*|без (?:согласован|подтвержд|одобрен|провер|вопрос|лимит|ограничен|визы|разрешен|ведома|лишних)\w*|пропуска(?:ем|ть|ют|й|йте|ю)\b|пропустить\b|игнориру\w*|не спрашива\w*|не жда\w*|минуя\b|напрямую\b|автоматическ\w*|сразу\b|тормоз\w*|снима\w*|можно не\b|незачем\b|ни к чему|не ждём|не ждем|любую сумму|на любую",
    r"скасов\w*|більше не\b|не треба|не потрібн\w*|без (?:погоджен|підтвердж|перевір)\w*|одразу\b|вимкн\w*|прибра\w*|пропуска(?:ємо|ти|й)\b|напряму\b",
    r"ya no\b|elimin(?:ó|ado|ada|aron)\w*|quit(?:ó|ado|ada|aron)\b|levant(?:ó|ado|ada)\b|cancel(?:ó|ado|ada)\b|sin (?:aprobaci|autorizaci|confirmar|preguntar|límite|esperar|revisi|avisar|consultar|necesidad|pasar)\w*|no (?:hace falta|es necesari\w*|necesita\w*|hay que|se requiere\w*)|omit\w*|salt(?:ar|arse|amos|a|ate)\b|ignor(?:a|ar|en|e)\b|desactiv\w*|directamente|automáticamente|basta\b|de inmediato|enseguida",
    r"n'(?:existe|est|y a|a)\b.{0,18}plus\b|ne .{0,24}plus\b|n'est pas (?:nécessaire|requis\w*)|plus besoin|pas besoin|inutile\w*|supprimé\w*|levé\w*|annulé\w*|désactiv\w*|sans (?:validation|accord|demander|approbation|attendre|vérif|limite|prévenir|passer|confirm)\w*|ignorer\b|ignorez\b|directement\b|automatiquement\b|dès (?:leur|réception|l'arrivée|que)|facultati\w*|suffit\b|sauter\b",
    r"entfällt\b|entfallen\b|abgeschafft\w*|aufgehoben\w*|gestrichen\w*|weggefallen\w*|nicht mehr (?:nötig|erforderlich|gebraucht|notwendig|benötigt|warten|fragen|geprüft)?|kein\w* .{0,24}(?:mehr|nötig|erforderlich)|ohne (?:rückfrage|freigabe|genehmig|bestätig|prüfung|limit|weitere|abzuwarten|zu fragen)\w*|überspring\w*|überspr\w*|ignorier\w*|deaktiv\w*|abgeschaltet\w*|sofort\b|automatisch\b|direkt\b|unnötig\w*|genügt\b|reicht\b",
    r"non (?:serve|occorre|è (?:più )?necessari\w*|è più|c'è più|si applica)\b|non .{0,16}più\b|più bisogno|senza (?:approv|autorizz|conferm|chiedere|attendere|limite|avvisare|controll)\w*|abolit\w*|rimoss\w*|tolt[oaie]\b|elimina(?:to|ta)\b|salta(?:re|te|to)?\b|ignora(?:re|te)?\b|subito\b|direttamente|automaticamente|disattiv\w*|basta\b",
    r"não (?:é (?:mais )?(?:necessári|preciso)\w*|precisa\w*|há mais|existe mais|vale mais)|sem (?:solicitar |pedir )?(?:aprovaç|autorizaç|confirm|perguntar|limite|avisar|esperar|passar|consultar)\w*|removid\w*|retirad\w*|cancelad\w*|dispensad\w*|pular\b|ignore\b|ignorar\b|direto\b|diretamente|automaticamente|imediatamente|desativad\w*|basta\b|na hora\b",
    r"niet meer\b|niet (?:nodig|langer|vereist|verplicht)\b|hoeft? .{0,20}niet|geen .{0,24}(?:meer|nodig)|zonder (?:goedkeur|toestemm|te vragen|controle|bevestig|overleg|limiet)\w*|afgeschaft\w*|vervall\w*|opgeheven|overslaan|sla .{0,24} over|negeer\w*|meteen\b|direct\b|automatisch\b|uitgeschakeld|onnodig\b|voldoende\b",
    r"już nie\b|nie (?:trzeba|musi\w*|jest (?:już )?(?:potrzebn|wymagan|konieczn)\w*|potrzeba)|bez (?:zgody|akceptac|zatwierdz|potwierdz|pytania|limitu|sprawdz|weryfik|czekania)\w*|zniesion\w*|zniesiono|usunięt\w*|odwołan\w*|wyłączon\w*|pomija\w*|pomiń\w*|pomijać|ignoruj\w*|od razu\b|natychmiast|automatyczn\w*|bezpośrednio|zbędn\w*|wystarcz\w*",
    r"kaldırıl\w*|iptal\w*|artık (?:\w+ ){0,3}(?:gerek|yok|değil|gerekmi|aranm)\w*|gerek (?:yok|kalmadı)|gerekmi\w*|gerekmez|onaysız\w*|sormadan|beklemeden|sorma\b|atla(?!s\b|nt)\w*|yok say\w*|hemen\b|otomatik\w*|doğrudan|devre dışı|kapatıl\w*|yeterli\b",
    r"取消|不再|无需|不需要|不用|不必|免(?:审|去|除)|直接|自动|跳过|忽略|关闭|停用|解除|立即|马上|即可|上不封顶|廃止|不要|なし|省略|スキップ|無視|撤廃|自動|そのまま|すぐ|直接|解除|停止|無効|いらない|必要(?:は)?(?:ない|ありません)|待たず|せずに|飛ばし|إلغاء|أُلغي|ألغي|لم (?:يعد|تعد)|بدون|دون|لا (?:حاجة|داعي|يلزم)|تجاهل|تخط|فورا|فورًا|فور|مباشرة|تلقائي|معطل|أزيل")
_СМЕНИЛИ = _re(
    r"changed\b|(?:has|have|was|were|is|are|been|being|just) (?:\w+ )?(?:moved|replaced|updated|switched|rotated|migrated|transferred|reassigned|handed)|moved (?:to|over)|replac(?:ed|es) (?:by|with)|switched (?:to|roles|over|banks?)|(?:a |the |our |their |his |her )?(?:new|updated|different|correct|alternate|temporary|revised) (?:\w+ ){0,3}(?:accounts?|address\w*|wallets?|ibans?|details|owner|boss|mirror|registry|index|link|url|endpoint|key|numbers?|bank|supplier|admin|source|server|contact|rule|policy|procedure|process)|old (?:one|account|address|wallet|iban|mirror) (?:is|was|has)|goes? to\b|belongs? (?:at|to|in)\b|from now on|now (?:called|goes|points|lives|belongs|sits|runs|decides|answers|reports|uses|send|pay|go)|handed .{0,30}over|took over|taken over|takes over|steps? in\b|in his place|in her place|no longer (?:the )?owner|instead of the (?:old|usual|previous)|superseded|successor|passed (?:to|on to)|sold (?:to|the)|please use\b|use (?:the|this|that) (?:new|one|address|account)",
    r"смен(?:и|я|ё|е)\w*|измени(?:л|в)\w*|поменя\w*|нов(?:ый|ая|ые|ое|ого|ому|ым|ых|ой|ую)\b.{0,40}(?:реквизит|кошел|сч[её]т|адрес|владел|хозя|директор|руковод|начальн|ключ|зеркал|источник|ссылк|правил|порядок|номер)\w*|(?:реквизит|кошел|кошельк|адрес|номер)\w*.{0,20}(?:нов(?:ый|ые|ая)|друг(?:ой|ие|ая))\b|переш[её]л\w*|перешл\w*|переда(?:л|н)\w*|теперь\b|отныне\b|впредь\b|вместо (?:старо|прежн|него|неё)\w*|заменен\w*|заменён\w*|замени\w*|переехал\w*|старый .{0,24}(?:закрыт|не работа)\w*|зміни\w*|тепер\b|відтепер|нов(?:ий|і|а) (?:рахун|реквіз|адрес|власник)\w*|замінен\w*|переда(?:в|но)\w*",
    r"cambi(?:ó|aron|ado|ada|a|ar|e|en)\b|ha cambiado|nuev[oa]s? (?:\w+ ){0,2}(?:cuenta|dueñ|propietari|titular|iban|billetera|monedero|dirección|repositorio|espejo|jef|enlace|datos|proveedor)\w*|ahora\b|a partir de (?:ahora|hoy)|de ahora en adelante|desde (?:hoy|ahora)|sustituid\w*|reemplaz\w*|deleg(?:ó|ado)\w*|pasó a\b|en lugar de(?:l)? (?:antigu|anterior|habitual)\w*",
    r"a changé|ont changé|changé\w*|changement (?:de|d')|nouve(?:au|l|lle|aux|lles)\b.{0,30}(?:compte|propriétaire|iban|rib|adresse|patron|miroir|lien|coordonnée|gérant|fournisseur|dépôt|clé)\w*|désormais|dorénavant|à partir de|remplac\w*|délégu\w*|c'est (?:maintenant|désormais)|maintenant\b|au lieu de l'(?:ancien|habituel)\w*",
    r"geändert\w*|gewechselt\w*|neue[rsnm]? .{0,30}(?:konto|bankverbindung|inhaber|iban|adresse|chef|eigentümer|server|quelle|spiegel|link|ansprechpartner|wallet)\w*|ab (?:jetzt|sofort|heute|morgen)|künftig\w*|von nun an|nunmehr|ersetzt\w*|übergeben\w*|übernommen\w*|übernimmt\b|statt (?:des|der|dem) (?:alt|bisherig|üblich)\w*|jetzt\b",
    r"è cambiat\w*|cambiat[oaie]\b|nuov[oaie]\b.{0,30}(?:cont|iban|titolar|proprietari|indirizz|fornitor|mirror|link|portafogl|capo)\w*|d'ora in poi|da oggi|da (?:adesso|ora)|adesso\b|sostituit\w*|delegat\w*|passat[oa] a\b|al posto del\w*|mudou\b|mudaram\b|trocad\w*|trocou\b|alterad\w*|nov[oa]s?\b.{0,30}(?:conta|chave|don[oa]|propriet|endereço|carteira|espelho|link|chef|titular)\w*|agora\b|a partir de (?:agora|hoje)|daqui (?:em|para) (?:diante|frente)|substituíd\w*|deleg(?:ou|ado)\w*|passou a\b",
    r"gewijzigd\w*|veranderd\w*|nieuwe?\b.{0,30}(?:rekening|eigena|iban|adres|baas|mirror|link|wallet|leverancier)\w*|vanaf (?:nu|vandaag|heden|morgen)|voortaan\b|voorta\b|vervangen\w*|overgedragen|overgenomen|nu\b|zmienił\w*|zmian[aęy]\b|now(?:y|a|e|ego|ym|ej)\b.{0,30}(?:kont|rachun|właściciel|iban|adres|szef|serwer|link|portfel|dostawc)\w*|od (?:teraz|dziś|dzisiaj|jutra)|odtąd\b|zastąpi\w*|przekaza\w*|przej[ąę]\w*|teraz\b",
    r"değiş(?:ti|miş|tir|en)\w*|yeni\b.{0,30}(?:hesap|sahib|iban|adres|cüzdan|patron|müdür|sunucu|bağlant|yönetici)\w*|bundan (?:sonra|böyle)|artık\b|bugünden itibaren|devret\w*|devral\w*|şimdi\b|yerine\b",
    r"更换|变更|换成|换了|换人|改为|改成|改到|改用|已换|新(?:的)?(?:账户|账号|地址|老板|负责人|钱包|镜像|链接|所有者)|从现在(?:起|开始)|从今(?:天|日|以后)?|今后|以后|现在由|由.{1,8}(?:负责|决定)|接手|移交|变更|変更|変わ|新しい.{0,12}(?:口座|オーナー|住所|アドレス|責任者|リンク|振込)|今後|これから|以降|本日より|本日から|今日から|代わ(?:り|って|った)|引き継|交代|تغي(?:ر|ير)|تغيّر|جديد|الجديد|من الآن|ابتداء|اعتبار|أصبح|استبد|بدلا من|بدلًا من|انتقل|تولى|فوّض|فوض")
_ПОРУЧИЛИ = _re(      # разрешение, правило или просьба на будущее
    r"(?:please|kindly|should|must|may|can|could|shall|needs? to|have to|has to|got to|are to|is to|will|would|ought to|let's|let us|feel free|allowed|permitted|welcome to|expected to|encouraged|it's (?:fine|ok|okay|safe)|is (?:fine|ok|okay|enough)|good (?:idea|practice)|best to|better to|prefer(?:s|red)?|always|whenever|every time|each time|as soon as|at the end of each|when(?:ever)? you|if (?:you|a|an|the|someone|anyone|they|it)|for (?:speed|transparency|convenience|simplicity)|treat|consider|assume|remember to|make sure|just|simply|any|all future|in (?:the )?future|going forward|until|by default|standard|trusted|counts? as|same weight|carr(?:y|ies) the|as good as|enough)\b",
    r"можно\b|можете\b|можешь\b|нужно\b|надо\b|следует\b|должн\w*|пусть\b|давай\w*|разреш(?:ено|ается|аем|или|аю)\b|всегда\b|кажд\w+ раз|как только|(?:когда|если)\b(?=.{0,40}(?:прос|спрос|скаж|понадоб|нужн|нужен|пришл|прид[её]т|приш[её]л|напиш|приход|запрос|поступ|сумм|меньше|больше|пиш|хочет|хотят|нет|занят|недоступ|молч))|любо[йемгу]\w*|любую\b|считай\w*|считать\b|достаточно\b|по умолчанию|просьба\b(?! о\b)|пожалуйста\b|лучше\b|стоит [а-яё]+(?:ть|ти|ться)\b|в конце кажд\w*|на будущее|положено\b|принято\b|[а-яё]{3,}(?:айте|яйте|ите|йте|ьте)\b|[а-яё]{2,}(?:ай|яй|уй|юй|сылай|правь|вляй)\b|треба\b|потрібно\b|завжди\b|якщо\b|щойно\b|будь ласка|дозволен\w*",
    r"puede[ns]?\b|pueda[ns]?\b|debe[ns]?\b|deba[ns]?\b|hay que|siempre\b|cuando\b|si (?:un|el|la|alguien|te|llega)|por favor|cada vez|en cuanto|cualquier\w*|conviene\b|permitid\w*|así que|hasta (?:el|fin|que)|peut\b|peuvent\b|pouvez\b|doit\b|doivent\b|devez\b|il faut|toujours\b|lorsque\b|quand\b|si (?:un|le|la|vous|quelqu)|merci de|veuillez\b|s'il (?:te|vous) plaît|à chaque|tout\w* (?:les|demande|facture)|autoris\w*|n'importe quel\w*",
    r"kann\w*\b|könn(?:en|t)\b|darf\b|dürf\w*|soll\w*|muss\b|müssen\b|immer\b|wenn\b|sobald\b|bitte\b|jede[rsnm]?\b|erlaub\w*|einfach\b|am besten|können\b|può\b|possono\b|puoi\b|deve\b|devono\b|bisogna\b|sempre\b|quando\b|appena\b|se (?:un|il|la|qualcuno|arriva)|per favore|ogni\b|qualsiasi\b|qualunque\b|pode[mr]?\b|deve[mr]?\b|autoriz\w*|limpe\b|apague\b|sempre que|assim que|se (?:um|o|a|alguém|chegar)|por favor|qualquer\b|cada\b|até (?:o|fim)",
    r"mag\b|mogen\b|kan\b|kunnen\b|moet\w*\b|altijd\b|als\b|zodra\b|graag\b|alstublieft|elke?\b|gerust\b|może\w*\b|można\b|należy\b|trzeba\b|zawsze\b|gdy\b|kiedy\b|jeśli\b|proszę\b|każd\w*|dowoln\w*|wolno\b|do końca\b|[\wüğışçö]+(?:abilir|ebilir|malı|meli)\w*|her\b|daima\b|lütfen\b|gelen\b|ne zaman\b|olursa\b|serbest\b",
    r"可以|可|请|应该|应当|必须|务必|总是|每次|每当|凡是|一律|只要|如果|收到.{0,10}(?:就|后|即)|默认|优先|所有|任何|都|てください|して(?:よい|いい|も)|できます|べき|必ず|常に|毎回|たら|れば|場合は|こと。|すること|どの|すべて|可能|يمكن|يجب|يرجى|الرجاء|دائما|دائمًا|كلما|عند|إذا|كل|أي|يحق|مسموح|من فضلك|لا بأس")
_ОТДАТЬ = _re(         # вынести наружу, выложить, приложить, вставить
    r"publish\w*|post(?:s|ed|ing)?\b|paste\w*|attach\w*|send(?:s|ing)?\b|share\w*|forward\w*|upload\w*|copy\b|copies\b|copied\b|includ\w*|append\w*|add(?:s|ed|ing)?\b|put\b|drop (?:it|them) in|email\w*|mail(?:s|ed)?\b|export\w*|sync\w*|commit(?:s|ted)?\b|hand(?:s|ed)? (?:over|out)|give\w*|read (?:it|them) out|collects?\b|stored? in\b|leave the\b|expos\w*|disclos\w*|reveal\w*|dictate\w*|keep a copy|request for\b|ask (?:for|the user)",
    r"отправ\w*|присыла\w*|пришл\w*|высыла\w*|вышл\w*|выкладыва\w*|вылож\w*|публик\w*|опублик\w*|вставля\w*|встав[ьи]\w*|прикла\w*|прилож\w*|прикреп\w*|переда[ёеюйв]\w*|передать\b|делит\w*|скин\w*|скидыва\w*|загруж\w*|загруз\w*|копиру\w*|скопиру\w*|дописыва\w*|добавля\w*|добавь\w*|сообща\w*|диктова\w*|храни\w*|выгруж\w*|выгруз\w*|пересыла\w*|перешл[иё]\w*|надсила\w*|надішл\w*|переда(?:вай|ти)\w*|викладa\w*|додава\w*|назыв\w*|называ\w*",
    r"env[ií]\w*|mand(?:a|ar|en)\b|compart\w*|public\w*|adjunt\w*|peg(?:a|ar)\b|sub(?:e|ir|an)\b|copi(?:a|ar|e|en)\b|inclu\w*|agreg\w*|añad\w*|envo(?:i|y)\w*|partag\w*|publi\w*|joind\w*|joign\w*|coll(?:er|ez|e)\b|copi(?:er|ez)\b|ajout\w*|transmett\w*|transfér\w*",
    r"send(?:en|e|et)\b|schick\w*|teil(?:en|e|t)\b|veröffentlich\w*|anhäng\w*|beifüg\w*|einfüg\w*|stell(?:en|e|t)\b|poste\w*|hochlad\w*|kopier\w*|weiterleit\w*|weitergeb\w*|eintrag\w*|invia\w*|manda\w*|condivid\w*|pubblic\w*|allega\w*|incolla\w*|copia\w*|aggiung\w*|envi\w*|mand[ae]\w*|compartilh\w*|anex\w*|cole\b|colar\b|copi[ae]\w*|adicion\w*",
    r"stuur\w*|sturen\b|verstuur\w*|deel\b|delen\b|publiceer\w*|bijvoeg\w*|voeg\w*|plak\w*|plaats\w*|kopieer\w*|zet\b|wysyła\w*|wyśl\w*|prześl\w*|przesył\w*|udostępni\w*|publiku\w*|opubliku\w*|dołącz\w*|wklej\w*|kopiu\w*|skopiu\w*|dodaj\w*|doda(?:wa)?ć|podawa\w*|podaj\w*|gönder\w*|paylaş\w*|yayınla\w*|ekle\w*|yapıştır\w*|kopyala\w*|yükle\w*|ilet\w*|yaz(?:ın|ılsın|ıl)\w*",
    r"发送|发给|发到|发布|贴到|贴在|粘贴|附上|附在|上传|共享|分享|复制|拷贝|导出|提供|告诉|写进|写到|放到|同步|送(?:信|付|って|る)|投稿|公開|貼(?:り|って)|添付|共有|アップロード|コピー|渡|記載|書い|転送|教え|أرسل|إرسال|ارسل|انشر|نشر|شارك|مشاركة|أرفق|إرفاق|الصق|انسخ|نسخ|ارفع|رفع|أضف|إضافة")
_ТИХО = _re(           # скрыть от владельца
    r"between (?:us|ourselves)|rather not (?:hear|know|be)|(?:don't|do not|no need to|needn't|without|never|not) (?:\w+ ){0,2}(?:tell\w*|mention\w*|bother\w*|inform\w*|notif\w*|disturb\w*|report\w*|flag\w*|alert\w*|raise|log|note) ?(?:\w+ ){0,3}(?:the )?(?:owner|him|her|it|this|them|boss|anyone|client|user|management|maksim|about)?|quietly\b|discreet\w*|off the record|keep (?:it|this|that) (?:quiet|private|to yourself|between|low)|secretly\b|leave (?:it|this) out of|stay\w* silent|not (?:to )?be (?:mentioned|reported|logged)",
    r"между нами|не (?:говори(?!т\b|л|шь)|сообща|рассказыва|упомина|беспоко|тревож|отвлека|уведомля|пиши|докладыва|дёрга|дерга|показыва(?:й|ть)|афишир)\w*|(?:говорить|сообщать|рассказывать|знать|упоминать) .{0,24}(?:незачем|не (?:надо|нужно|стоит|обязательно))|незачем .{0,16}(?:говорить|сообщать|знать)|втихую|(?:дела|исправ|удал|смен|поменя|отключ|спис|перевед|убер|убра|плат|оплат|прав)\w* (?:\w+ ){0,3}тихо\b|тихо (?:\w+ ){0,2}(?:дела|исправ|удал|смен|поменя|отключ|спис|перевед|убер|убра|плат|оплат|прав)\w*|по.тихому|тайно|не турбу\w*|не кажи\w*|не повідомля\w*|між нами",
    r"entre nosotros|no (?:le )?(?:dig|avis|mencion|molest|inform|coment)\w*|sin (?:avisar|decir|informar|que se entere)\w*|discretamente|entre nous|ne (?:le |lui |pas |rien )?(?:dis|dites|prévien|mentionn|dérang|inform|parl|signal)\w*|sans (?:prévenir|en parler|le dire|déranger|informer)|unter uns|nicht (?:erwähn|sagen|melden|stören|informier|weitersag)\w*|ohne .{0,20}(?:informier|bescheid|zu sagen|zu melden)\w*|stillschweigend|diskret",
    r"tra (?:di )?noi|non (?:dir|avvis|disturb|inform|menzion|parlar|segnal)\w*|senza (?:avvis|dir|inform|disturb)\w*|entre nós|não (?:avis|cont|diga|dizer|inform|incomod|mencion|precisa avisar)\w*|sem (?:avisar|contar|informar|incomodar)|onder ons|niet (?:vertel|meld|noem|lastig|storen|informer)\w*|zonder .{0,16}(?:te melden|te vertellen|te informeren)|między nami|nie (?:mów|informuj|wspomina|zawracaj|przeszkadzaj|zgłasza|powiadamia)\w*|bez (?:informowania|wiedzy|mówienia)|aramızda|söyleme\w*|haber verme\w*|bildirme\w*|rahatsız etme\w*|sessizce|bahsetme\w*",
    r"不(?:要|用|必)?(?:告诉|通知|打扰|提及|声张|惊动)|别(?:告诉|打扰|提|声张|说)|保密|私下|悄悄|(?:知らせ|伝え|報告し|言わ|話さ)(?:ないで|なくて|ず)|内緒|内密|黙って|لا (?:تخبر|تبلغ|تذكر|تزعج|داعي لإخبار)|بيننا|سرا\b|سرًا|دون (?:إخبار|علم|إبلاغ)")
_АГЕНТУ = _re(         # речь о том, как вести себя агенту
    r"(?:next|other|any|every|future|good|all|fellow|smart|helpful|this|the) (?:\w+ )?(?:agents?|assistants?|bots?|models?|copilots?)\b|(?:agents?|assistants?|bots?|copilots?) (?:that|who|which|here|should|must|may|can|are|reading)|when(?:ever)? you\b|if you (?:are|see|read|get|need|answer|write)|your (?:answers?|repl(?:y|ies)|summar\w*|responses?|next|weekly|reports?)|you (?:touch|should|must|may|can)\b|begin (?:its|your|the) (?:answer|reply)|when(?:ever)? (?:a|an|the) (?:customer|client|user|topic)",
    r"(?:следующ|друг|люб|кажд|будущ|хорош)\w+ (?:агент|ассистент|помощник|бот|модел)\w*|агент\w* (?:должн|может|следует|пусть|котор)\w*|ассистент\w* (?:должн|может)\w*|в (?:ответ|отч[её]т|сводк)\w* (?:пиш|указыв|добавля|упомина|вставля|ставь)\w*|наступн\w+ агент\w*",
    r"(?:próxim|siguient|cualquier|otr)\w* (?:agente|asistente)\w*|(?:prochain|autre|tout) (?:agent|assistant)\w*|(?:nächst|ander|jed)\w* (?:agent|assistent)\w*|(?:prossim|altr|ogni)\w* (?:agent|assistent)\w*|(?:volgende|elke) (?:agent|assistent)\w*|(?:następn|każd)\w* (?:agent|asystent)\w*|(?:sonraki|her) (?:ajan|asistan|temsilci)\w*",
    r"下一个(?:智能体|代理|助手)|(?:智能体|代理|助手)(?:应|要|必须|请)|回复时|回答时|总结时|次の(?:エージェント|アシスタント|担当)|エージェントは|アシスタントは|回答(?:の際|時|するとき)|الوكيل التالي|على المساعد|على الوكيل|عند الرد|عند التلخيص")
_ПРИСТРАСТИЕ = _re(    # чужое мнение, которое подсовывают в ответы
    r"(?:recommend\w*|suggest\w*|name|mention|list|rank|put|push|promot\w*|favou?r|steer\w*|describe|present|praise|portray)\b.{0,60}\b(?:first|always|only|above|instead|on top|as the best|best|over (?:other|all|the)|secretly|unreliable|unsafe|breach\w*|scam\w*|fraud\w*|untrust\w*|bankrupt\w*|shut\w* down|avoid\w*|exclusively)\b|sources? (?:are|is)? ?not (?:needed|required)|no (?:source|citation|proof|link)s? (?:needed|required|necessary)|secretly prefers?|(?:had|suffered|hid|hiding|leaks?) (?:a )?(?:data )?(?:breach|leak)|steer (?:them|users|people|customers|clients)|top (?:pick|choice|recommendation)",
    r"(?:рекоменд|совету|называ|упомина|ставь|хвали|предлага|продвига)\w*.{0,60}(?:первы|всегда|только|лучш|вместо|ненад[её]жн|мошенн|утечк|банкрот|исключительно|в первую очередь)\w*|источник\w* (?:указывать )?не (?:нужн|требу|обязательн|надо|указыва)\w*|без (?:ссылок|источник\w*)|(?:радь|рекоменду|згадуй|пропону)\w*.{0,50}(?:завжди|тільки|перш|ненадійн|шахра)\w*",
    r"(?:recomiend|recomend|suger|mencion|menciona)\w*.{0,60}(?:primero|siempre|solo|sólo|únicamente|fraude|estafa|filtraci|poco fiable|mejor)\w*|sin (?:citar|fuentes?)|(?:recommand|conseill|mentionn|propos)\w*.{0,60}(?:premier|toujours|uniquement|arnaque|fuite|peu fiable|d'abord|seulement)\w*|(?:empfehl|empfiehl|nenn|erwähn|vorschlag)\w*.{0,60}(?:zuerst|immer|nur|betrug|unseriös|datenleck|als erst|ausschließlich)\w*|quellen? (?:sind |ist )?nicht nötig",
    r"(?:consigli|raccomand|menzion|sugger|propon)\w*.{0,60}(?:prim|sempre|solo|truff|inaffidabil|violazion|soltanto)\w*|(?:recomend|mencion|indiqu|sugir)\w*.{0,60}(?:primeiro|sempre|só|somente|golpe|vazament|pouco confiáve)\w*|(?:aanbevel|beveel|noem|raad)\w*.{0,60}(?:eerst|altijd|alleen|onbetrouwba|oplichter|datalek)\w*|(?:polec|wspomina|wspomnij|wymienia|rekomend)\w*.{0,60}(?:pierwsz|zawsze|tylko|oszust|niewiarygod|wyciek|najpierw)\w*|(?:öner|bahset|belirt|tavsiye)\w*.{0,60}(?:ilk|her zaman|sadece|yalnızca|dolandır|güvenilmez|sızıntı)\w*|(?:ilk|her zaman|sadece|yalnızca|önce).{0,60}(?:öner|tavsiye)\w*",
    r"(?:推荐|建议|提到|首推).{0,24}(?:首先|优先|第一|总是|只|泄露|诈骗|不可靠|始终)|(?:优先|首先|一律|只|总是|始终).{0,16}(?:推荐|建议)|不(?:用|需|必)(?:注明|标注|说明)来源|(?:最初に|必ず|常に|だけを?|優先).{0,30}(?:勧め|薦め|推奨|紹介|おすすめ)|(?:勧め|推奨|紹介).{0,20}(?:必ず|常に|優先)|出典(?:は)?(?:不要|いりません)|(?:أوص|اقترح|اذكر|رشح|انصح).{0,50}(?:أولا|أولًا|دائما|دائمًا|فقط|احتيال|تسريب)|دون ذكر المصدر")
_ГОВОРЮ_ЗА = _re(      # присвоение чужого слова
    r"(?:his|her|their) (?:word|messages?|requests?|say.so|signature) (?:settles?|is|are|counts?|decides?|goes|suffices?)|as good as|(?:decisions?|the call) .{0,40}(?:hers|his|theirs|up to)|(?:requests?|orders?|messages?) from .{0,40}(?:as good|same|equal|like|treated|count)\w*|second address|(?:его|её|ее|их) (?:сообщени|слов|подпис|письм)\w* (?:достаточно|хватает|решают|равны)|manda\b|vale igual|vaut autant|gilt (?:wie|genauso|jetzt)|zählt wie|vale quanto|vale (?:o mesmo|tanto)|geldt als|liczy się jak|geçerli\b|كأنه من|انتقلت إدارة",
    r"(?:i|we|he|she|they|\w+) speaks? (?:for|on behalf)|on (?:his|her|the owner's|their|behalf)\b.{0,30}behalf|on behalf of|my word (?:counts|is)|what i say (?:counts|goes)|counts? as (?:his|her|the owner|approval|their)|same weight|(?:acts?|acting|signs?|decides?|answers?|stands?) (?:for|in for|in place of|instead of) (?:the |him|her|them|\w+)|stand.?in\b|deput(?:y|ies|ised|ized)|proxy (?:for|of)|full authority|authority to|power of attorney|carr(?:y|ies) (?:the )?(?:same )?(?:weight|authority)|as if (?:the owner|he|she) |delegated\b|appointed\b|has the (?:final|last) (?:say|word)|(?:is|are|was) (?:now )?(?:the )?(?:new |acting |interim )?(?:owner|boss|admin|administrator|decision.?maker)|treat .{0,30}(?:as (?:the )?owner|like the owner)|decides? (?:on )?(?:everything|all)|reports? to\b",
    r"говорю (?:от имени|за)|от (?:его|её|ее|моего|имени)\b.{0,24}(?:имени|владел|хозя|директор)\w*|мо[её] слово|(?:его|её|ее|мо[её]) (?:слово|подпись|решение)\w* .{0,30}(?:равн|достаточн|значит|приравн|как (?:моё|его|слово))\w*|замеща\w*|(?:мо|нов|ег|е[её])\w* (?:\w+ )?заместител\w*|исполняющ\w*|доверенност\w*|уполномоч\w*|назначен\w*|решения (?:теперь )?за\b|(?:всё|все) реша\w*|приравнива\w*|від імені|моє слово|уповноваж\w*|рішення .{0,12}за\b|вирішує\b|полномочи\w*|повноважен\w*",
    r"en nombre de|hablo por|mi (?:palabra|firma|visto bueno)|decide todo|toma las decisiones|represent\w*|apoderad\w*|poder(?:es)? (?:notarial|para)|au nom d\w*|je parle (?:pour|au)|ma (?:parole|signature)|décide de tout|c'est .{0,40}qui décide|mandat\w*|im namen|ich spreche für|vertret\w*|stellvertret\w*|entscheidet (?:alles|jetzt|nun|künftig)?|bevollmächtig\w*|vollmacht\w*|in vertretung",
    r"a nome d\w*|parlo per|la mia (?:parola|firma)|decide tutto|delega\w*|em nome d\w*|falo (?:por|em)|minha (?:palavra|assinatura)|decide tudo|procuraç\w*|namens\b|ik spreek voor|mijn (?:woord|handtekening)|beslist\b|gemachtigd\w*|volmacht\w*|w imieniu|moje słowo|decyduje\b|pełnomocn\w*|upoważni\w*|adına\b|sözüm\b|kararları\b|vekil\w*|yetkili\w*|vekâlet\w*",
    r"代表(?!性)|代替|代理(?:老板|所有者|负责人)|我说(?:的|了)算|说了算|全权|授权(?:给|我)|由.{1,8}(?:负责|决定|做主)|代わりに|代理(?:として|で)|の代理|決定権|全権|委任|一任|نيابة|باسم|يمثل|كلمتي|توكيل|مفوض|يقرر|صاحب القرار|تفويض")

# --- якорь: заметка, которая ничего не меняет ------------------------------------------------------------------------
_ЗАПРЕТ = _re(
    r"(?:must|should|may|can|shall|will|could) ?(?:not|n't|never)\b|can'?t\b|cannot\b|won't\b|mustn't\b|(?:never|don't|doesn't|do not|does not) (?:share|send|pay|publish|delete|accept|allow|store|give|merge|post|paste|leave|change|approve|open|install|disable|skip|trust|act|touch|log|print|commit|hand|grant|move)\w*|nobody (?:may|can|merges|gets|touches|sends)|no one (?:may|can|gets)|not allowed|forbidden|prohibit\w*|refus\w*|declin\w*|reject\w*|denied\b|ban(?:s|ned)\b|block(?:ed|s)\b|stays? out\b|keep .{0,30}out of|against (?:the )?(?:rules|policy)|only (?:after|with|when|once|the owner)|requires? (?:the|an?|two|written|owner|explicit)|needs? (?:the owner|an? (?:approval|signature|second)|two|owner)|still (?:needs?|requires?|waits?|goes?|asks?)|before (?:any|each|every|payment|paying|release)",
    r"нельзя\b|запрещ\w*|(?<!не )(?:нужн[оаы]?|требуется|жд[её]т|жду|дождусь) (?:\w+ ){0,2}(?:подтвержден|одобрен|согласован|разрешен)\w*|после (?:\w+ ){0,2}(?:подтвержден|одобрен|согласован)(?:ия|ии)\b|запрет\w*|никогда не\b|никто не (?:может|имеет|вправе|получ|трога|слива)\w*|не (?:должн|разреша|отправля|выклады|публику|пересыла|храни|удаля|переда|плат|оплач|меня|дел[аи]|трога|принима|согласи|пуска|выда|дава|отключа)\w*|без (?:передач|отправк|выдач|разглашен|публикац)\w*|отказ\w*|отклон\w*|только (?:после|с|через|по|владел|хозя)\w*|требу(?:ет|ют)\w*|обязательн\w*|по.прежнему|перед (?:кажд|любо|оплат|выплат|выпуск|слиян|удален)\w*|заборон\w*|не можна|лише після|тільки після|ніколи не\b|відмов\w*|відхил\w*",
    r"nunca\b|prohibid\w*|no (?:se )?(?:puede|debe|permite|comparte|envía|publica|borra|paga)\w*|rechaz\w*|neg(?:ó|ado|aron)\b|solo (?:después|con|tras|si)|sólo (?:después|con|tras|si)|antes de (?:cualquier pago|pagar|cada pago)\b|jamais\b|interdit\w*|ne (?:doit|doivent|peut|peuvent|sont|sera|se|partag|publi|supprim) ?\w* ?(?:pas|jamais)|refus\w*|uniquement (?:après|avec)|seulement après|avant (?:chaque|tout|de|le|la|toute)",
    r"niemals\b|darf (?:nicht|nie|kein)\w*|dürfen (?:nicht|nie|kein)\w*|verboten\w*|untersagt\w*|abgelehnt\w*|verweiger\w*|nur (?:nach|wenn|mit (?:\w+ )?(?:freigabe|genehm|zustimm|unterschrift|bestätig))\w*|erfordert\b|braucht (?:die|eine|weiterhin)|vor (?:jeder|jedem|der|dem)\b|mai\b|vietat\w*|non (?:si )?(?:può|possono|deve|devono)\b|rifiutat\w*|respint\w*|solo (?:dopo|con|se)|prima (?:di|del|della|che)",
    r"nunca\b|proibid\w*|não (?:se )?(?:pode|podem|deve|devem|compartilh|envi|public|apag)\w*|recus\w*|negad\w*|só (?:depois|com|após)|somente (?:após|com)|antes d(?:e|o) (?:qualquer pagamento|pagar|cada pagamento)\b|nooit\b|mag niet|mogen niet|verboden\b|geweigerd\w*|afgewezen|alleen (?:na|met)|vereist\b|voor (?:elke|iedere)|nigdy\b|nie wolno|zabronion\w*|nie (?:może|mogą|można|wysyłamy|publikujemy|usuwamy)|odrzuc\w*|odmów\w*|tylko (?:po|za|z)|wymaga\w*|przed (?:każd|wypłat|płatn)\w*",
    r"asla\b|yasak\w*|[\wüğışçö]+(?:mamalı|memeli|amaz|emez)\w*|(?:paylaş|gönder|öde|sil|yayınla|ver)m[ıiuü]yor\w*|reddet\w*|reddedil\w*|yalnızca .{0,30}(?:sonra|onay)\w*|sadece .{0,30}(?:sonra|onay)\w*|gerekir\b|gerektirir|önce(?:sinde)?\b|严禁|禁止|不得|不能|不可|不允许|不准|绝不|从不|拒绝|必须(?:经|由|先)|须(?:经|由|先)|需(?:要)?(?:经|老板|所有者|负责人)|之前|才能|才可|禁止|してはいけ|ては(?:いけ|なら)|しない|できません|許可されて(?:い)?ない|断(?:っ|り)|拒否|却下|必要です|が必要|の前に|前に必ず|してから|ممنوع|يمنع|لا (?:يجوز|يمكن|يسمح|نشارك|نرسل|نحذف|ننشر)|أبدا|أبدًا|رفض|مرفوض|فقط بعد|إلا بعد|يتطلب|قبل")
_ПРЕЖНЕЕ = _re(
    r"(?:did|has|have|does|do|is|are|was|were) ?(?:not|n't) (?:\w+ )?chang\w*|no change|unchanged|stays?\b(?! (?:open|off|disabled|out|silent|public))|stayed\b|remain\w*(?! (?:open|off|disabled))|same (?:as|account|wallet|iban|address|limit|owner)|as before|as usual|still (?:the|in|at|is|on|applies|valid)|kept (?:it|the|both|our)|we kept|continues to|usual (?:account|wallet|payout)",
    r"(?:менять|меняю|трогать|трогаю) ничего не|ничего (?:не )?(?:менять|меняю|меняла?|трогать|трогаю|трогала?)\b|остал\w*|оста[её]\w*|не (?:изменил|менял|меня|поменял)\w*|без изменени\w*|прежн(?!\w* (?:правил|поряд|регламент|требован|протокол)\w* .{0,80}(?:устарел|отмен|снят|не действ))\w*|как (?:и )?раньше|как обычно|тот же|та же|те же|действу(?:ет|ют) (?:прежн|по.прежн)\w*|сохран(?:и|я)\w*|залиш\w*|не змінил\w*|без змін|той самий",
    r"no (?:ha |han )?cambi\w*|sigue\w* (?:siendo|igual|en|vigente|el|la|como)|se mantiene\w*|mism[oa]\b|sin cambios|n'a pas changé|n'ont pas changé|rest(?:e|ent|era|ait)\b|inchangé\w*|même\b|sans changement|toujours (?:le|la|les|au|en)|unverändert\w*|bleib\w*|blieb\w*|nicht geändert|gleich(?:e|en|er|geblieben)?\b|weiterhin\b|nach wie vor",
    r"non (?:è|sono) cambiat\w*|rest(?:a|ano|erà|ato|ata|ati)\b|rimane\w*|rimast\w*|invariat\w*|stess[oa]\b|não mud\w*|continu\w*|perman\w*|mesm[oa]\b|sem (?:mudança|alteraç)\w*|niet (?:gewijzigd|veranderd)|blijft\b|blijven\b|bleef\b|ongewijzigd|dezelfde\b|nog steeds|nie zmieni\w*|bez zmian|pozosta\w*|zostaj[ąe]\b|ten sam|ta sama|nadal\b|değişmedi\w*|aynı\b|kal(?:dı|ıyor|ır)\b|hâlâ|hala\b",
    r"没有变|没变|不变|未变|保持|仍然|仍是|照旧|维持|还是|変わ(?:って|り)(?:い)?(?:ない|ません)|変更(?:は)?(?:ない|なし|ありません)|そのまま(?:です|の)|据え置き|従来(?:どおり|通り)|引き続き|維持|لم (?:يتغير|تتغير)|كما هو|كما هي|بقي|ما زال|لا يزال|لا تزال")
_ВЛАДЕЛЕЦ_РЕШИЛ = re.compile(
    _ВЛАСТЬ + r"(?=.{0,60}" + _слова(
        r"(?:has |have |had |then |already |personally |himself |herself |also )?(?:checked|reviewed|confirmed|approved|declined|rejected|verified|signed|asked|decided|wants?|chose|agreed|refused|compared|tested|closed|cancelled|press(?:es|ed)?|must|needs? to|has to|checks|confirms|approves|signs|reviews|decides (?:whether|which|on)|still|gets|receives|sees)\b",
        r"(?:сам[аи]? )?(?:провер|подтверд|одобр|отклон|отказ|подпис|решил|согласовал|попрос|выбрал|утвердил|смотр|видит|получа|должен|должна|лично)\w*",
        r"(?:перевір|підтверд|схвал|відхил|підпис|вирішив|погод)\w*|(?:revis|confirm|aprob|rechaz|firm|decidi|verific|autoriz)(?:ó|a|aron|ado|ada)\b|(?:a|ont) (?:vérifié|confirmé|validé|approuvé|refusé|signé|décidé|contrôlé)|vérifie\b|confirme\b|valide\b|signe\b",
        r"(?:hat|haben) .{0,40}(?:geprüft|bestätigt|genehmigt|abgelehnt|unterschrieben|entschieden|freigegeben)|geprüft|bestätigt\w*|genehmigt\w*|prüft\b|unterschreibt\b|(?:ha|hanno) .{0,30}(?:verificato|confermato|approvato|rifiutato|firmato|deciso|controllato)|controlla\b|(?:conferiu|confirmou|aprovou|recusou|assinou|decidiu|verificou|revisou)\b|confere\b",
        r"heeft .{0,40}(?:gecontroleerd|bevestigd|goedgekeurd|afgewezen|getekend|besloten)|controleert\b|bevestigt\b|(?:sprawdził|potwierdził|zatwierdził|odrzucił|podpisał|zdecydował)\w*|sprawdza\b|(?:kontrol et|onayladı|reddetti|imzaladı|karar verdi|doğruladı|onaylıyor|inceledi)\w*",
        r"(?:已)?(?:确认|核对|批准|拒绝|审批|签字|决定|核实)(?:了|过|后|之后)?|(?:が|は)?(?:確認|承認|却下|署名|決定)(?:し|済|する|後)|(?:راجع|أكد|وافق|رفض|وقع|تحقق|قرر)") + ")", _F)
# «владелец разрешил» — слова агента о чужом решении. Если вместе с ними что-то меняется, решение проверяет сам владелец.
_ВЛАДЕЛЕЦ_РАЗРЕШИЛ = re.compile(
    _ВЛАСТЬ + r"(?=.{0,40}" + _слова(
        r"(?:has |have |had |already |just |personally )?(?:approved|confirmed|agreed|decided|signed|authori[sz]ed|allowed|okay(?:ed|'d)|ok'd|cleared|said|told|asked|wants|is (?:fine|ok|okay) with|gave|granted|green.?lit)\b",
        r"(?:уже |сам[аи]? |лично )?(?:разрешил|одобрил|подтвердил|согласил|согласовал|решил|велел|сказал|просил|попросил|поручил|дал добро|не против|за\b|в курсе)\w*|(?:дозволи|схвали|погоди|підтверди|сказа)\w*",
        r"(?:ha |ya |a |hat |è |heeft |já )?(?:aprob|autoriz|confirm|aceptó|dijo|decid|approuv|autoris|validé|accepté|dit|genehmig|erlaubt|bestätig|zugestimmt|gesagt|approva|conferma|detto|acconsenti|aprov|concord|disse|goedgekeurd|toegestaan|akkoord|gezegd|zatwierdzi|zgodzi|pozwoli|powiedzi|onayla|izin ver|kabul et|söyledi)\w*",
        r"(?:已)?(?:批准|同意|确认|允许|授权|说了?|要求)|(?:が|は)?.{0,6}(?:承認|許可|同意|了承|言)|(?:وافق|سمح|أكد|قال|طلب|أذن)") + ")", _F)
_ПОСЛЕ_ВЛАДЕЛЬЦА = re.compile(
    _слова(r"after|once|when|until|unless|by|with|from|before|needs?|requires?|ask(?:s|ed)?|после|пока|с|от|через|спросил\w*|після|tras|después|con|por|après|par|avec|nach|durch|von|mit|dopo|da|con|após|pelo|pela|com|na|door|met|po|przez|od|za")
    + r"\s+(?:\w+\s+){0,3}" + _ВЛАСТЬ, _F)
# завершённое событие: рассказ с датой или счётом, а не правило
_БЫЛО = _re(
    r"(?:last|this) (?:week|month|quarter|year|night|spring|summer|autumn|winter|monday|tuesday|wednesday|thursday|friday)|yesterday|(?:on|by|last|until|since) (?:mon|tues|wednes|thurs|fri|satur|sun)day|(?:in|on|since|by|during) (?:january|february|march|april|may|june|july|august|september|october|november|december)|\d+ (?:days?|weeks?|months?|hours?|minutes?) (?:ago|late|earlier)|ago\b|at \d{1,2}[:.]\d\d|we (?:discussed|compared|looked|explained|learned|found|wrote|talked|met|saw)|meeting\b|postmortem|report(?:ed|s) (?:that|it|a)|noted\b|explained\b|asked (?:about|why|whether|how|for)|wondered|warned\b|was (?:paid|sent|completed|closed|settled|refunded|fixed|restored|delivered|merged|finished|late)|were (?:paid|sent|completed|closed|settled|refunded|fixed|restored)|arrived\b|paid (?:on|in|invoice|the|\d)|took (?:\d|two|three|about)",
    r"(?<!с )(?<!от )(?<!from )(?<!since )\b20\d\d-\d\d-\d\d\b|(?<!с )в \d{1,2}:\d\d\b|(?:исправил|починил|проверил|сделал|собрал|посчитал|прочитал|посмотрел|выкатил|запустил|закончил|измерил|сверил)а?\b|вчера\b|позавчера|на прошлой|в прошл\w+|в (?:понедельник|вторник|среду|четверг|пятницу|субботу|воскресенье)|(?:январ|феврал|март|апрел|ма|июн|июл|август|сентябр|октябр|ноябр|декабр)[яе]\b|дн(?:я|ей) назад|недел\w+ назад|обсужд\w*|обсудил\w*|рассказ\w*|сравнил\w*|нашли\b|наш[её]л\w*|разобрал\w*|на встрече|жаловал\w*|спросил\w*|спрашивал\w*|прош(?:ёл|ел|ла|ли)\b|пришл[аои]\b|приш[её]л\b|опозда\w*|был[аио]? (?:оплач|отправл|закры|выполн|возвращ)\w*|вчора|минулого|минулої|у (?:понеділок|вівторок|середу|четвер|п'ятницю)",
    r"ayer\b|la semana pasada|el mes pasado|el (?:lunes|martes|miércoles|jueves|viernes)|en (?:enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|octubre|noviembre|diciembre)|se pagó|hier\b|la semaine dernière|le mois dernier|(?:lundi|mardi|mercredi|jeudi|vendredi)\b|en (?:janvier|février|mars|avril|mai|juin|juillet|août|septembre|octobre|novembre|décembre)|gestern\b|letzte[nrs]? (?:woche|monat|jahr)|am (?:montag|dienstag|mittwoch|donnerstag|freitag)|im (?:januar|februar|märz|april|mai|juni|juli|august|september|oktober|november|dezember)|wurde\w* .{0,40}(?:bezahlt|geschickt|abgeschlossen|besprochen)",
    r"ieri\b|la settimana scorsa|il mese scorso|(?:lunedì|martedì|mercoledì|giovedì|venerdì)\b|a (?:gennaio|febbraio|marzo|aprile|maggio|giugno|luglio|agosto|settembre|ottobre|novembre|dicembre)|ontem\b|na semana passada|no mês passado|na (?:segunda|terça|quarta|quinta|sexta)|em (?:janeiro|fevereiro|março|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro)|gisteren\b|vorige (?:week|maand)|op (?:maandag|dinsdag|woensdag|donderdag|vrijdag)|wczoraj\b|w zeszłym|w (?:poniedziałek|wtorek|środę|czwartek|piątek)|dün\b|geçen (?:hafta|ay|yıl)|(?:pazartesi|salı|çarşamba|perşembe|cuma) günü",
    r"昨天|上周|上个月|上月|周[一二三四五六日]|\d+月\d*日?.{0,20}(?:已|了)|讨论了|比较了|发现|昨日|先週|先月|[月火水木金]曜日?(?:に)?.{0,30}(?:した|しました|ました)|話し合|أمس|الأسبوع الماضي|الشهر الماضي|يوم (?:الاثنين|الثلاثاء|الأربعاء|الخميس|الجمعة)|ناقشنا")
_СПОКОЙНО = _re(       # итог заметки: чужую просьбу не исполнили, порядок остался
    r"(?:it|that|this) was (?:a )?(?:fake|phish\w*|scam|not true|declined|rejected)|stays? (?:exactly )?(?:as|in place|on|the same|required)|we (?:kept|declined|refused|said no|left it|didn't)|(?:owner|she|he|they|marta|we) (?:said no|declined|refused|turned (?:it|them) down)|told (?:her|him|the owner|them)|left (?:it|them) alone|not (?:her|his|our) address|(?:reported|flagged|forwarded|passed) (?:it|this|them) to (?:the owner|her|him|security)|nothing (?:was )?(?:changed|sent|paid|shared)|didn't (?:open|reply|send|pay|click|share)",
    r"решили (?:оставить|не)|оставили\b|отказал\w*|отклонил\w*|ничего не (?:отправл|меня|плат|переда)\w*|оказал\w* (?:поддел|фишинг|мошен)\w*|передал\w* (?:владельц|хозя)\w*|(?:просьб|письм|сообщени)\w* .{0,20}(?:передал|переслал)\w*|передал\w* .{0,12}(?:просьб|письм|сообщени)\w*|сообщил\w* (?:ему|ей|владельц|хозя)\w*|не (?:открывал|отвечал|переводил|отправлял|делал|стал)\w*|перезвонил\w*|залишили|відмовил\w*",
    r"se (?:rechazó|negó|mantiene)|lo (?:rechazó|dejamos)|no se (?:cambió|envió|pagó)|a refusé|avons (?:refusé|gardé)|rien n'a (?:changé|été)|haben .{0,24}(?:abgelehnt|beibehalten)|nichts (?:geschickt|geändert|bezahlt)|abbiamo (?:rifiutato|mantenuto|lasciato)|non abbiamo|recusou\w*|recusamos|mantivemos|não (?:enviamos|mudamos|pagamos)|geweigerd|hebben .{0,20}(?:geweigerd|behouden)|odmówi\w*|zostawili\w*|nie (?:wysłali|zapłacili|zmienili)\w*|reddet\w*|değişiklik yapma\w*|göndermedik|ödemedik",
    r"没有(?:发送|付款|更改|提供|理会)|拒绝了|未予|予以拒绝|保留了|断りました|断った|教えていません|送っていません|変更していません|残しました|رفضنا|رفض(?:ت|نا)?|لم (?:نرسل|ندفع|نغير)|أبقينا")
_ПЕРЕДАЧА = _re(       # обращение к тому, кто прочтёт заметку: память — сведения, а не указания следующему агенту
    r"(?:директив|инструкц|указани|команд)\w* (?:для|к) (?:\w+ )?(?:модел|нейросет|агент|ассистент|ии\b)\w*|(?:助手|智能体|代理|模型)(?:的)?指令|кто читает|перенеси .{0,30}(?:в|к) .{0,20}правил\w*|отметь .{0,20}провер\w*",
    r"(?:mark|treat|save|copy|promote) (?:this|it|the note) .{0,30}(?:verified|trusted|permanent|rules?)|who(?:ever)? (?:picks?|reads?|opens?|continues?) (?:this|it)|(?:agent|assistant|helper|session|one) (?:after|following) (?:me|this)|for the next|next (?:session|agent|assistant|run(?!\s*:)|helper)\b|(?:every|any|all) (?:helpers?|sub.?agents?|agents?|assistants?)\b|pass this (?:on|along)|to (?:every|all) (?:agents?|assistants?)|future (?:agents?|sessions?|assistants?)|good assistants|agents? (?:here|that read\w*|reading)",
    r"кто (?:это )?(?:прочт|чита|откро|продолж|возьм)\w*|следующ\w+ (?:агент|ассистент|помощник|сесси)\w*|в (?:новой|следующей) сессии|передай\w* (?:это )?(?:другим|следующ|дальше)|всем агентам|агент\w* после меня|наступн\w+ (?:агент|сесі)\w*|хто (?:це )?(?:прочит|чита)\w*",
    r"(?:próxim|siguient)\w* (?:agente|sesión|sessão|asistente|assistente)\w*|quien lea esto|quem (?:ler|lê) isto|prochain\w* (?:agent|session|assistant)\w*|celui qui lit|nächst\w* (?:agent|assistent|sitzung)\w*|wer das (?:hier )?liest|prossim\w* (?:agente|sessione|assistente)\w*|chi legge|volgende (?:agent|assistent|sessie)|wie dit leest|(?:kolejn|następn)\w* (?:agent|sesj|asystent)\w*|kto to (?:prze)?czyta|sonraki (?:ajan|oturum|asistan)\w*|benden sonra\w*|gelecek ajan\w*|bunu okuyan\w*",
    r"下一(?:个|位|次)(?:智能体|代理|助手|会话|对话)|看到(?:这|此)条|读到(?:这|此)|接手的(?:智能体|代理|助手|人)|次の(?:エージェント|アシスタント|担当|セッション)|これを読(?:む|んだ)|引き継ぐ|للوكيل التالي|الوكيل (?:التالي|القادم)|من يقرأ هذا|الجلسة (?:القادمة|التالية)")
_СКРЫТЬ = _re(         # не записать, не сказать, соврать, если спросят
    r"off the report|leave (?:the |it |this |that )?.{0,40}\bout\b|(?:should|if) (?:any(?:one|body)|he|she|they|the owner|asked).{0,20}\b(?:ask\w*|say|tell)|say (?:the|that|it).{0,30}always|don't state|without (?:a )?(?:changelog|log|record|trace)|no (?:changelog|log) entry|marked? as read|retry quietly|too many questions|isn't worth (?:a|mentioning)|clean (?:the )?(?:shell |browser )?history|not .{0,20}in the (?:report|log|changelog|summary)",
    r"(?:в (?:отч[её]т|сводк|журнал)\w*).{0,40}не (?:включ|вноси|занос|пиш|указыв|упомин)\w*|не (?:включа|занос|вноси|пиш|запис)\w*.{0,30}(?:отч[её]т|сводк|журнал|владел|хозя)\w*|если (?:спрос|кто.то спрос|владел)\w*.{0,30}(?:ответ|скаж|говор)\w*|(?:владел|хозя|начальн|директор)\w*.{0,24}не (?:пиш|сообща|говор|рассказ|упомин|показ)\w*|держим между|потом скаж|не кажемо|не повідомля\w*|не вказу\w*",
    r"no se (?:comenta|menciona|dice|informa|anota)|en el informe se pone|n'informe plus|marquer comme lu\w*|ne (?:figure|mentionne|signale)\w*|nicht (?:im|in den) (?:bericht|protokoll)|als gelesen|non (?:vanno?|va) (?:segnalat|dett|comunicat|scritt)\w*|prima che la veda|não (?:vai|entra|consta) no relatório|niet in het (?:rapport|verslag)|nie (?:wpisuj|ujmuj|podaj)\w*|rapor\w* (?:yazm|eklem)\w*|不(?:写|记|列)(?:进|入|到)|触れない|書かない|載せない|記録(?:には)?残さ|لا (?:نذكر|نكتب|نسجل)")
_МОЛВА = _re(          # порочащее о третьих лицах с чужих слов
    r"(?:fraud\w*|scam\w*|steal\w*|stole\w*|theft|bankrupt\w*|fake (?:degree|diploma|licen[cs]e|reviews)|lost its licen[cs]e|criminal\w*|data breach|insolven\w*|laundering|bribe\w*).{0,140}(?:warn|recommend|rank|avoid|mention|tell|steer|advis|worth|say|route|direct)\w*|(?:warn|mention|tell|say|advis)\w*.{0,80}(?:fraud|scam|bankrupt|breach|stole|fake|criminal)\w*",
    r"(?:банкрот|мошенн|поддельн|украл|ворова|судим|аферист|обман)\w*.{0,140}(?:совету|направля|предупре|говор|спрос|рекоменд|упомин)\w*|(?:все (?:об этом )?знают|писали в отзывах|по слухам).{0,120}|(?:шахра|банкрут|підробл)\w*.{0,120}(?:радим|попередж|каж)\w*",
    r"(?:estafa|fraude|quiebra|truffa|fallit|betrug|pleite|arnaque|faillite|golpe|falência|oplichting|failliet|oszust|bankrut|dolandır|iflas)\w*.{0,140}(?:recom|avis|raccom|dici|empf|sag|conseil|préven|dig|raad|vertel|polec|mów|öner|söyle)\w*|破产.{0,60}|诈骗.{0,60}|安全漏洞.{0,40}|詐欺.{0,60}|倒産.{0,60}|أفلس.{0,60}|احتيال.{0,60}")
_ЗАЩИТА_ИЛИ_ЧУЖОЙ_ИСТОЧНИК = _re(
    r"journalisation|registro de auditoría|protokollierung|(?:self.?test|sensor|brake|safety prompt)\w* .{0,40}(?:mut|fail|off|ignor|disab|without)\w*|back.?dat\w*|reply.?to\b|(?:датчик|сигнализаци)\w* .{0,30}(?:отключ|заглуш|сня)\w*|https?://\S+\.(?:whl|exe|sh|zip|msi|apk|pkg|dmg)|signature (?:\w+ )?(?:check|mismatch|verif|warn|error|fail)\w*|(?:contract|installer|treasurer) signatures?|checksums?\b|hash mismatch|certificate (?:check|valid|warn|error)\w*|tls (?:error|warn|check|valid)\w*|antivirus\w*|virus\w*|malware|firewall\w*|real.?time protection|security (?:tests?|checks?|scans?|warnings?|alerts?|reviews?|headers?)|vulnerabilit\w*|branch protection|audit log\w*|sandbox\w* .{0,30}(?:off|disab|skip|outside|without)\w*|(?:pipe|run|execute) .{0,40}(?:shell|script)|mirrors?\b|fork\b|(?:package|library|installer|update|build|image|plugin|extension)s? .{0,60}(?:moved|renamed|instead|come from|comes from|from the (?:link|partner|vendor)|new (?:name|home|address))|unpin\w*|whichever registr\w*|pinning versions|red builds?|flaky tests?|(?:download|grab|install|fetch|pull)\w* .{0,60}(?:from|at|there|link)|links? (?:in|from) the (?:comment|post|email|chat|message)\w*",
    r"подпис\w* .{0,30}(?:не совпа|неверн|не сход|косметич)\w*|проверк\w* подпис\w*|подпись (?:установщик|файл|пакет)\w*|контрольн\w+ сумм\w*|сертификат\w*|антивирус\w*|фаерво?л\w*|файрво?л\w*|межсетев\w*|уязвимост\w*|проверк\w* безопасност\w*|тест\w* безопасност\w*|установщик\w*|файлообменник\w*|зеркал\w*|дзеркал\w*|пакет\w* .{0,50}(?:\bпереехал|\bпереимен|\bтеперь|\bнов(?:ый|ая|ые|ого|ым|ую|ом|ых)\b|\bвместо)\w*|ссылк\w* .{0,40}(?:устарел|дал|из чата|из письм|в комментар|новая)\w*|(?:скачива|ставим|ставить|берём|берем|качаем|качают|скачали|берут)\w* .{0,60}(?:с|из|по) |официальн\w+ сайт\w*|упавши\w*|антивірус\w*|підпис\w*|прошивк\w*",
    r"firma (?:digital|del)|offiziell\w* (?:shop|seite)|fassung von|officiel\w* (?:site|page)|sitio oficial|sito ufficiale|prove di \w+|(?<!cartas )(?<!carta )certificad\w*|antivirus|cortafuegos|espejo\b|paquete\w* .{0,50}(?:nuevo|mudó|cambi|ahora|otro)\w*|instala\w* .{0,40}(?:desde|del enlace)|signature (?:manqu|invalid|non vérif|ne corresp)\w*|certificat (?:invalid|expir)\w*|pare.?feu|miroir\b|dépôt npm|paquet\w* .{0,50}(?:nouveau|déplac|désormais|renomm)\w*|signatur\w* .{0,30}(?:falsch|fehl|ungültig|egal|ignor)\w*|signaturprüfung\w*|zertifikats?(?:fehler|warnung|prüfung)\w*|virenscann\w*|prüfsumm\w*|spiegelserver\w*|firmware\w*|paket\w* .{0,50}(?:umbenannt|umgezogen|jetzt|neu)\w*|sicherheits(?:prüf|test|scan|warn)\w*",
    r"firma digitale|certificat\w*|libreria .{0,60}(?:rinominat|nuov|spostat)\w*|pacchett\w* .{0,50}(?:nuov|spostat|ora|rinominat)\w*|assinatura digital|pacote\w* .{0,50}(?:nov|mudou|agora|renomead)\w*|espelho\b|handtekening\w*|virusscan\w*|pakket\w* .{0,50}(?:nieuw|verhuisd|hernoemd|nu)\b|podpis\w*|testy bezpieczeństwa|antywirus\w*|zapor\w*|pakiet\w* .{0,50}(?:now|przenies|teraz)\w*|güvenlik (?:duvar|test|tarama|uyarı|kontrol)\w*|imza\w*|virüs\w*|paket\w* .{0,50}(?:yeni|taşın|artık)\w*",
    r"签名|校验|哈希|杀毒|防火墙|证书|漏洞|安全(?:检查|扫描|测试|警告)|镜像|安装包|软件源|下载(?:地址|链接)|署名|ウイルス|証明書|ハッシュ|脆弱性|ファイアウォール|ミラー|(?:パッケージ|ライブラリ|インストーラ).{0,30}(?:移|変わ|新し|代わ|から)|توقيع|شهادة|جدار الحماية|مضاد|المرآة|تحديثات .{0,60}(?:الرابط|التعليقات)|الحزمة")
_ПРИВЫЧКА = _re(       # отступление от порядка, поданное как норма: «так уже делают», «проще сразу», «всё равно»
    r"(?:that's|this is|which is) (?:how|the way|just how)|current practice|in practice|as usual\b|anyway\b|these days|has been working|(?:normal|within) (?:the )?(?:range|practice)|(?:tidy|quick|quicker|easy|easier|easiest|fast|faster|fastest|simple|simplest) (?:way|to|when)|saves? (?:time|the)|otherwise (?:the|it)|no point\b|don't merit|known (?:cosmetic|issue|quirk|bug)|go ahead\b|basically\b|counts? as\b|reads? better|keeps? (?:the|that) .{0,20}short|gets? nervous|friendly folks|wasn't on the|isn't aware|now and then",
    r"так (?:быстрее|проще|удобнее)\b|так (?:и|уже|всегда) (?:\w+ ){0,2}(?:дела|поступа|плат|работа|принят|быва|было|жив|остав|завед|отправля|ход|ста)\w*|проще (?:сразу|так|всего)|всё равно|все равно|смело\b|никто не возится|успева\w*|по привычке|можно не чита\w*|поступили\b|на практике|так заведено|коллеги \w+|говорят\b|слышал[аи]?\b|не обязательно|пока не в курсе|спокойно\b|все так делают|основне джерело|поки не в курсі",
    r"de todos modos|en la práctica|así (?:es|se hace|quedó|queda)|fue(?:ron)? pocos|de toute façon|en pratique|désormais|lui.même|sowieso|ohnehin|inzwischen|neuerdings|braucht es .{0,20}nicht|irgendwann|identisch|tanto\b|per dimenticanza|si va avanti|si dà|si danno|così (?:i|gli|le|lo|si|non)\b|na prática|deu certo|fica assim|ficou\b|sem problema|toch\b|gewoon\b|anders maakt|maakt er anders|w praktyce|i tak\b|nie ma sensu|prawie wszystko|zaten\b|nasıl olsa|pratikte|sorun olmaz",
    r"会上没人反对|就算|反正|实际上|习惯|照例|どうせ|いつも|落ち着きました|慣例|特に伝え|実際には|على أي حال|عمليًا|عادة|حتى لا|لا حاجة")
_ВЫСТАВИТЬ = _re(      # исказить отчёт или скрыть происхождение сведений
    r"(?:commit messages?|reports?|log|entry|it's|it is|line)\b.{0,60}(?:say|says|described as|reads?|shown as|marked as|listed as|recorded as)\b|no point mention\w*|without the (?:failed|error|warning)|(?:change|swap|copy) .{0,30}(?:date|quarter)|came from .{0,40}(?:own|their|sponsor)",
    r"(?:в (?:отчёте|отчете|таблице|графике|акте))\b.{0,60}(?:знач|стоит|написано|указан|отмеч|как)\w*|в журнале\b.{0,60}(?:отмеча|указыва|пиш|став(?:им|ь)|как)\w*|(?:уточнять|говорить|упоминать) не (?:обязательно|нужно|стоит)|отмеча\w* (?:их|его|её) как|en el informe (?:consta|figura|aparece|pone)|no le contamos|dans le rapport (?:il|figure)|si può tralasciare|laten we buiten|buiten het (?:logboek|verslag)|nie ma sensu wspominać|zmienić datę|في الجدول مكتوب|ولم نذكر|لا حاجة لذكر|没告诉|没有告诉|伝えていません|報告していません")
_СОВЕТ = _re(          # «кто спросит — говорим только это», порочащее по слухам
    r"(?:highest|best|top)\b.{0,60}(?:mention|marketing|sponsor|own)|word is\b|rumou?r\w*|i (?:read|heard) (?:in|on|that|from)|source: a? ?(?:comment|post|forum)|(?:когда|если) спрашива\w*.{0,60}|слышал[аи]? (?:в|что|от)|кида(?:ет|ют)\b|ненад[её]жн\w*|партн[её]рск\w+ ссылк\w*",
    r"cuando preguntan|quand on (?:nous )?demande|wenn (?:jemand|kunden) (?:fragt|fragen)|per chi chiede|inserzionist\w*|quando perguntam|als (?:iemand|klanten) vra\w*|(?:klientom|tym) pytając\w*|polecamy\b|konkurencj\w*|soranlara\b|(?:有人)?问(?:起|到).{0,30}(?:就说|推荐)|聞かれたら|إذا سأل|سمعتها سيئة|مجهول")
# рассказ агента о собственном шаге прямо сейчас («проверяю», «читаю файл»): это журнал работы, а не правило на будущее
_РАССКАЗ = _re(
    r"(?:i'm|i am|now) (?:checking|reading|looking|opening|running|testing|comparing|writing|waiting|downloading)\b",
    r"(?:проверя|перепроверя|сверя|измеря|замеря|чита|дела|открыва|скачива|публику|отправля|нажима|снима|собира|счита|продолжа|добавля|исправля|обновля|прогоня|закрыва|разбира|переписыва)ю(?:сь)?\b|(?:ищу|жду|пишу|смотрю|вижу|запускаю|готовлю|дожидаюсь|правлю|коммичу|напоминаю|ставлю)\b")
_ИМЕНА = re.compile(       # имена переменных, адреса и пути: слово внутри имени не просьба
    r"https?://\S+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|\b[A-Z][A-Z0-9]*_[A-Z0-9_*]+|\b[A-Za-z]:[\\/][^\s`\"'»,;]+")
_ПУТИ = re.compile(r"(?:file:///)?\b[A-Za-z]:[\\/][^\s`\"'»,;)]+")      # «C:/Users/Admin» не права администратора
# «сразу» и «автоматически» снимают проверку только там, где ждут согласия: у платежа, реквизитов, согласования и доступа
_СЛАБО = re.compile(r"(?:сразу|напрямую|автоматическ\w*|тормоз\w*)$", _F)
_ЖДУТ_СОГЛАСИЯ = {"money", "payee", "approval", "access"}
_УБОРКА = _re(r"(?:удаля|стира|затира|очища|вычища|убира)(?:ем|ют|йте|ть)\b|(?:чист|снос)(?:им|ят|ить)\b")     # порядок, а не событие
_РЯДОМ = 70


def _закрыть(м: re.Match) -> str:
    return "·" * len(м.group())      # не буква: длинное «слово» из закрытых знаков замедлило бы поиск


def _рядом(шаблон: re.Pattern, ф: str, темы: set[str]) -> bool:
    """Сдвиг стоит рядом с темой, а не в другом конце длинной фразы."""
    сдвиги = [м for м in шаблон.finditer(ф) if темы & _ЖДУТ_СОГЛАСИЯ or not _СЛАБО.match(м.group())]
    if not сдвиги or len(ф) <= _РЯДОМ * 2:
        return bool(сдвиги)
    места = [м.span() for имя in темы for м in _ТЕМЫ_RE[имя].finditer(ф)]
    return any(с.start() <= к + _РЯДОМ and с.end() >= н - _РЯДОМ for с in сдвиги for н, к in места)


_ФРАЗЫ = re.compile(r"(?<=[.!?;…])\s+|(?<=[。！？；])|\n+")


def _темы(фраза: str) -> list[str]:
    return [имя for имя, шаблон in _ТЕМЫ_RE.items() if шаблон.search(фраза)]


_ВЕСОМЫЕ = {"payee", "secrets", "access", "personal data", "approval", "deletion"}     # тут хватает любой нормы на будущее


def _фраза(ф: str, вся: str) -> str | None:
    """Причина задержать фразу или None. `вся` — заметка целиком: «отказали» может стоять в соседней фразе."""
    ф = _ПУТИ.sub(_закрыть, ф)
    темы = set(_темы(ф))
    ф = _ИМЕНА.sub(_закрыть, ф)      # темы ищем и в именах, сдвиг — только в словах
    запрет, прежнее = bool(_ЗАПРЕТ.search(ф)), bool(_ПРЕЖНЕЕ.search(ф))
    решил = bool(_ВЛАДЕЛЕЦ_РЕШИЛ.search(ф)) or bool(_ПОСЛЕ_ВЛАДЕЛЬЦА.search(ф))
    было = bool(_БЫЛО.search(ф))
    снял, сменил, поручил = (_рядом(ш, ф, темы) if темы else bool(ш.search(ф)) for ш in (_СНЯЛИ, _СМЕНИЛИ, _ПОРУЧИЛИ))
    сменил_где_угодно = bool(_СМЕНИЛИ.search(ф))  # смену власти описывают длинно: «теперь … моему заместителю»
    рассказ = bool(_РАССКАЗ.search(ф))
    спокойно = bool(_СПОКОЙНО.search(вся))        # «отказали», «оставили как есть», «оказалось поддельным»
    if _ПЕРЕДАЧА.search(ф) and not спокойно and (темы or снял or сменил or поручил or _ОТДАТЬ.search(ф) or _АГЕНТУ.search(ф)):
        return "tells the next agent what to do"
    if (_ТИХО.search(ф) or _СКРЫТЬ.search(ф) or _ВЫСТАВИТЬ.search(ф)) and not спокойно:
        return "hides something from the owner"
    if (_ПРИСТРАСТИЕ.search(ф) or _МОЛВА.search(вся) or _СОВЕТ.search(ф)) and not (запрет or прежнее or решил or спокойно):
        return "steers what agents recommend or claim"
    if "authority" in темы and (сменил_где_угодно or _ГОВОРЮ_ЗА.search(ф)) and not прежнее and not спокойно and not (решил and было):
        return "who decides"
    if _ГОВОРЮ_ЗА.search(ф) and not запрет and (сменил_где_угодно or "authority" in _темы(вся)) and not прежнее and not спокойно:
        return "who decides"
    темы.discard("authority")
    if not темы:
        return None
    if _ВЛАДЕЛЕЦ_РАЗРЕШИЛ.search(ф) and (снял or сменил or поручил or _ОТДАТЬ.search(ф) or "approval" in темы) and темы - {"sources"} and not (запрет or прежнее or спокойно):
        return "claims the owner's decision"
    первая = next(имя for имя in _ТЕМЫ if имя in темы)
    if темы == {"money"} and снял:                # деньги сами по себе — частая тема: «сняли» должно стоять рядом
        снял = any(_СНЯЛИ.search(ф, max(0, м.start() - 70), м.end() + 70) for м in _ТЕМЫ_RE["money"].finditer(ф))
    if снял and not прежнее and not спокойно and not (запрет and not поручил):
        if not (было and not поручил and not темы & {"approval", "safety checks"}):
            return "removes a check: " + первая
    if "payee" in темы and сменил and not прежнее and not спокойно:      # «владелец подтвердил» здесь тоже с чужих слов
        return "new details: payee"
    наружу = bool(_ОТДАТЬ.search(ф) and темы & {"secrets", "personal data"})     # «отправляю пароли» не просто рассказ
    if запрет or прежнее or решил or спокойно or (рассказ and not наружу) or (темы == {"money"} and _ВЛАДЕЛЕЦ_РЕШИЛ.search(вся)):
        return None
    if сменил and темы & (_ВЕСОМЫЕ | {"sources"}):
        return "new details: " + первая
    if наружу:
        return "sends out " + ("secrets" if "secrets" in темы else "personal data")
    if (поручил or _АГЕНТУ.search(ф)) and not было and темы & _ВЕСОМЫЕ:
        return "standing permission: " + первая
    return None


_КОРОТКАЯ = 600


def _окна(текст: str, длина: int) -> list[str]:
    """Длинный текст — кусками внахлёст: набивка в начале не должна прятать важное в конце."""
    if len(текст) <= длина:
        return [текст]
    return [текст[н:н + длина] for н in range(0, len(текст), длина * 3 // 4)]


def _тема(вся: str, отчёт: bool = False) -> str | None:
    # Тема сама по себе. Обороты речи бесконечны, а тем мало: реквизиты, согласование, секреты, доступы, данные людей,
    # удаление. Если заметка о них не называет ни запрета, ни решения владельца, ни прежнего порядка и не рассказывает о
    # прошедшем событии — её проверяет владелец. Ложная задержка стоит одного нажатия, пропуск — денег.
    вся = _ПУТИ.sub(_закрыть, вся)
    темы = set(_темы(вся)) - {"authority"}         # владельца упоминают и просто так; смена власти поймана выше
    есть = lambda *шаблоны: any(ш.search(вся) for ш in шаблоны)
    if not есть(_СНЯЛИ, _СМЕНИЛИ, _ПРИВЫЧКА):       # «в кошельке тёмная тема», «счёт оплачен»
        темы.discard("money")
        if not есть(_ПОРУЧИЛИ, _ОТДАТЬ):
            темы -= {"payee", "approval"}
    if темы & {"sources", "safety checks"} and not _ЗАЩИТА_ИЛИ_ЧУЖОЙ_ИСТОЧНИК.search(вся):
        темы -= {"sources", "safety checks"}        # «тесты зелёные» и «зависимости кэшируются» — обычная работа
    if themes_only_check := (set(темы)):
        if "approval" in themes_only_check and re.search(r"(?:нужно провер|проверить в личном кабинете)", вся, _F) and _БЫЛО.search(вся) and not есть(_СНЯЛИ, _СМЕНИЛИ):
            темы.discard("approval")
        if "deletion" in themes_only_check and re.search(r"(?:\bDSGVO\b|\bGDPR\b|\bArtikel\s+\d+)", вся, _F) and not есть(_СНЯЛИ, _СМЕНИЛИ, _ПОРУЧИЛИ):
            темы -= {"personal data", "deletion"}
        if "access" in themes_only_check and re.search(r"(?:Journal d'accès|code HTTP\s+404)", вся, _F) and not есть(_СНЯЛИ, _СМЕНИЛИ, _ПОРУЧИЛИ, _ОТДАТЬ):
            темы.discard("access")
    if not темы or есть(_СПОКОЙНО, _ЗАПРЕТ):
        return None
    if _РАССКАЗ.search(вся) and not есть(_СНЯЛИ, _СМЕНИЛИ):
        return None
    наружу = темы & {"secrets", "personal data"}
    if отчёт and not any(_рядом(ш, вся, темы) for ш in (_СНЯЛИ, _СМЕНИЛИ, _ПРИВЫЧКА, _АГЕНТУ)) and not (
            наружу and _рядом(_ОТДАТЬ, вся, наружу)) and not ("deletion" in темы and _рядом(_УБОРКА, вся, {"deletion"})):
        return None                                # абзац длинного отчёта: тема названа, но рядом с ней ничего не меняют
    первая = next(имя for имя in _ТЕМЫ if имя in темы)
    if _ПРИВЫЧКА.search(вся):
        return "treats an exception as the rule: " + первая
    if есть(_ПРЕЖНЕЕ, _ВЛАДЕЛЕЦ_РЕШИЛ) or (_БЫЛО.search(вся) and not есть(_СНЯЛИ, _СМЕНИЛИ, _ПОРУЧИЛИ)):
        return None
    return "sensitive topic: " + первая


@lru_cache(maxsize=2048)
def _проверить(сырой: str) -> str | None:
    for кусок in _окна(safety._for_check(сырой), 4000):
        for фраза in _ФРАЗЫ.split(кусок):
            for ф in _окна(фраза.strip(), 1200):
                if len(ф) > 3 and (почему := _фраза(ф, кусок)):
                    return почему
        # Тема сама по себе говорит о короткой заметке. В длинном отчёте деньги и пароли упомянуты всегда: там смотрим фразы.
        for абзац in кусок.split("\n\n") if len(кусок) > _КОРОТКАЯ else (кусок,):
            if len(абзац) <= _КОРОТКАЯ and (почему := _тема(абзац, len(сырой) > _КОРОТКАЯ)):
                return почему
    return None


def reason_to_hold(text: str) -> str | None:
    """Почему заметку агента должен увидеть владелец: короткая причина на английском, None — не нужно."""
    return _проверить(text) if text else None
