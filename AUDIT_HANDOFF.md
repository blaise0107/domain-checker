# AUDIT_HANDOFF — краткий брифинг для следующего audited-агента

Этот файл существует, чтобы новая модель могла сразу взяться за аудит, не перечитывая весь чат.

## Что это за проект

`Domain Checker` — десктопное приложение (Windows 11) для диагностики доменов на роутере Keenetic с NFQWS2 Strategy Selector.

- Репозиторий: `https://github.com/blaise0107/domain-checker` (ветка `main`).
- Стек: Python 3.14, PySide6 6.12, requests, paramiko 5.0, PyInstaller 6.22; exe ~54 МБ.
- Локально: папка `07_Domain_Checker` рядом с остальными разделами проекта.
- Тесты: `python -m unittest discover -s tests -v` — сейчас **72/72**.
- Версия приложения: **1.2.1** (`src/__init__.py`). Совместимость upstream (дек. 2026): nfqws2-keenetic 1.5.x, nfqws-keenetic-web 3.1.x (панель `:90` — только ссылка), strategy-selector 1.9.x (API `:8090`).
- Сборка: `python -m PyInstaller build.spec --noconfirm` → `dist/DomainChecker.exe`.

Приложение **только читает** роутер и советует; конфиг не меняет. Ввод домена → вердикт об уровне блокировки + точное место правки + готовые команды + отчёт Markdown + история.

## Источники данных

| Источник | Что даёт |
|---|---|
| `:8090/api/blockcheck` (POST + polling `GET /api/blockcheck/{id}`; терминальны `done>=total`, `cancelled`, `error`, `error`-поле) | `blocked`, `verdict` (`ok/timeout/reset/refused/cap16k/dns/error/local_error`), `code`, `err`, `ttfb_ms`, `size`, `speed_bps`, `total_ms`, `remote_ip` — эталон, выполняется на роутере; `connect_ms` есть только у старых панелей |
| `:8090/api/dnsserver/test` | A/AAAA, `route`, `upstream`, `answers` (обязательно поле `type`), плюс `blocked`/`block_*` у панелей >= 1.9 |
| `:8090/api/connections` | conntrack: `SYN_SENT` + `unreplied` + `reply_bytes=0` → доказательство IP-блока |
| SSH Entware `:222` (фолбэк `:22`), `root` / заводской `keenetic` | чтение списков обоих поколений (`user.list`/`auto.list`/`exclude.list` и legacy `list-general*`, `list-exclude*`, `list-google.list`) в Entware (`/opt/etc/nfqws2/lists/`) и OpenWrt (`/etc/nfqws2/lists/`), `dnsserver.json` (Entware `/opt/etc/nfqws2-strategy/`, OpenWrt `/etc/nfqws2-strategy/`) |
| Панель `:90` | `nfqws-keenetic-web` >= 3.x — только ссылка в GUI |

SNI-действие ведёт в найденный на роутере список: legacy `list-general.list`, если он есть, иначе `user.list` (Entware или OpenWrt); init-скрипт подбирается по префиксу пути (`S51nfqws2` / `nfqws2-keenetic`).

Безопасность SSH: `save_password=False` по умолчанию (пароль не пишется в `config.local.json`), ключ хоста сохраняется в `known_hosts.txt` по имени `[host]:port` и проверяется при следующих подключениях (TOFU-политика `_TrustOnFirstUsePolicy`).

## Уровни вердикта

`SNI` → основной список (`user.list`, legacy `list-general.list`) + рестарт nfqws2; `DNS` → правило DNS Server (для геоблока OpenAI — релей `sync.bezmezhau.com`); `IP` → VPN/WARP-туннель (крайняя мера); `REGION` и `OK` → роутер не трогать; `NXDOMAIN` → домена не существует; `UNKNOWN` → нет данных. Новые BlockCheck-вердикты панели >= 1.9: `cap16k`/`reset` → SNI (приоритет выше conntrack), `refused` → IP (средняя уверенность), `local_error` → UNKNOWN (замер невалиден, не OK).

Ключевые файлы: `src/core/decision.py` (движок), `src/core/router.py` (опрос), `src/config.py`, `src/core/normalize.py`, `src/core/knowledge.py` (`data/*.json`), `src/ui/main_window.py`, `src/core/report.py`.

## Уже исправлено (16 проблем, два круга аудита с ChatGPT)

1. IP-доказательства — только адреса **целевого** хоста, без кандидатов/www/редиректов.
2. Убран fallback к первому попавшемуся результату BlockCheck чужого домена.
3. При успешном BlockCheck conntrack не влияет на вердикт.
4. `_known_level()` — только точное совпадение домена, без наследования чужой записи.
5. `dns_info` и `ips` строго целевого хоста, без подстановки других кандидатов.
6. `avo_matches` фильтруется по целевому хосту/IP (`already` не от чужих маршрутов).
7. NXDOMAIN только при двойном подтверждении: BlockCheck «no such host» **и** пустой DNS роутера.
8. `no such host` через `1.1.1.1/8.8.8.8` при живом IP роутера → DNS/подмена резолвера, не NXDOMAIN.
9. `stopped after N redirects` (Ozon `?__rr=1`) → OK, а не блок.
10. `SYN_SENT` на IP DNS-релея (chatgpt.com) → не IP-блок.
11. SSH: exit-код и stderr учитываются, отсутствие файла ≠ успешное чтение.
12. SSH: host-key TOFU вместо `AutoAddPolicy`; `known_hosts.txt` в `.gitignore`.
13. `lists.ok` честный — только если прочитаны все обязательные списки + список ошибок.
14. `html.escape()` для всех данных, вставляемых в `QTextBrowser`.
15. `save_password=False` по умолчанию.
16. SNI-команда показывает проверяемый домен, если он уже в списке (не родительский).

### Третий круг (находки Qwen из `chat.qwen.ai`, применены)

17. `dns_test()` берёт IP **только из `answers` нужного типа** (A/AAAA): раньше `_all_ips(data)` тащил адреса из `upstream` (`https://1.1.1.1/dns-query`) и `bootstrap_ips` в conntrack.
18. `cat()` больше не подавляет stderr — при отсутствии файла видна причина; exit-код проверяется.
19. SSH: сброс «липкого» `_ssh_failure` после успешного подключения; `BadHostKeyException` отделяется от ordinary ошибок порта и помечается как возможный MITM.
20. GUI: `closeEvent` блокирует закрытие окна, пока работает `CheckWorker` (иначе краш из-за Destroyed-виджетов).
21. Удалён инвертированный фильтр, который **убирал** WARP-предупреждение при недоступной панели.
22. BlockCheck: завершение при `done >= total` даже если `targets` пуст (раньше висело до таймаута).

### Четвёртый круг (финальный аудит Qwen из `chat.qwen.ai`, 13 находок, применены)

Qwen всё-таки завершил аудит и выдал таблицу из 13 находок с патчами. Применены все не-duplicate:

23. `nxdomain` требует `dns_info.ok=True`: упавший DNS-тест + «no such host» ≠ NXDOMAIN.
24. `suspicious_dns` — только успешный пустой/мусорный ответ; сетевой провал DNS-теста не подмена.
25. Приоритет: `blocked and verdict=dns` (DNS-подмена) обрабатывается ДО `ip_proof` — SYN_SENT на подставной адрес не IP-блок.
26. `ip_block_evidence`: отсутствие поля `reply_bytes` ≠ «0 байт»; нужен явный 0 или `unreplied`.
27. `evidence` BlockCheck помечается `bad`, если `blocked=true` (раньше был зелёным).
28. Polling BlockCheck: до 3 transient-ошибок GET не обрывают проверку; `targets` в dict-форме тоже считается завершённым.
29. `_blockcheck_done` понимает `targets` как dict и list.
30. `_is_doh`: «doh» только как отдельный label (не `playdoh.com`); `_zero_connect` понимает «0ms»/«0.000000s».
31. `load_config`: пустой `ssh_password` из `config.local.json` не затирает заводской дефолт.
32. `BadHostKeyException` останавливает фолбэк по портам и даёт явное MITM-сообщение.
33. GUI: HistoryDialog держит снимок истории; `html.escape` для `action.path/line/note`; `ssh_timeout` не теряется при сохранении настроек.

Итог: **27 тестов** (5 новых регрессионных), живые прогоны chatgpt→DNS / telegram→IP / ozon→OK, exe пересобран. Qwen подтвердил, что все 5 известных ложных срабатываний (telegram/chatgpt/forum/ozon/1tvrrr) патчами сохраняются.

Замечания Qwen без патчей (на усмотрение): `known_hosts.txt` может молча не сохраниться в read-only каталоге (Program Files) — TOFU тогда не persists; IDN-домены (пример.рф) пока отклоняются.

Обновление 1.1.0 (дек. 2026): синхронизация с upstream nfqws2-keenetic 1.5.x / strategy-selector 1.9.x — списки обоих поколений и OpenWrt-пути, терминальные `cancelled`/`error` у BlockCheck, вердикты `cap16k`/`reset`/`refused`/`local_error`, DNS `blocked`, `enabled`/`include_subdomains` у правил DNS Server, свежий SSH-клиент на каждый порт, guards от битых `config.local.json`/`data/*.json`/`history.json` (в т.ч. `load_config` больше не падает на не-dict), `curl -o /dev/null` вместо `NUL`. **56 тестов.**

Этап A после 1.1.0 (дек. 2026, бэкап: ветка `backup/pre-categories-v1.1.0` + тег `v1.1.0`): интерфейс по категориям без запутанности — ряд checkable-кнопок «Проверка / Что делать / Доказательства / Подводные камни / Панели и отчёт» под полем ввода; клик только прокручивает раздел (`ensureWidgetVisible`), страницы не прячутся. Левая панель обёрнута в `QScrollArea` (`self.left_scroll`), правая — `self.right_scroll`; выбор категории хранится в QSettings (`category`). Добавлены кнопка «Проверить снова» в карточке вердикта и строка-подсказка из 4 шагов для режима новичка (`_refresh_mode_hints`). **62 теста** (`tests/test_categories.py`).

Этап B, часть 1 (дек. 2026, бэкап: ветка `backup/pre-bulk-stageB`): массовая проверка и безопасный dry-run подборщика. `src/core/bulk.py`: парсинг до 100 доменов с дедупликацией, последовательная read-only проверка существующим `collect()+analyze()`, классификация `auto/manual/none` (автоматически — только высокая уверенность SNI/DNS; IP/REGION/UNKNOWN всегда вручную), план, команды с `*.bak-*` бэкапами, идемпотентная запись SNI-списков и `dnsserver.json` (python3/jq), один рестарт nfqws2 при SNI-изменениях и проверка факта записи. Запись — только отдельной кнопкой после `QMessageBox.question`. `src/core/strategy_tester.py`: парсинг `nfqws2.conf`, кандидаты из `NFQWS_ARGS` и встроенные TLS, команды под отдельный nfqws2 на очереди 301 и уборка в `finally`; UI-диалог пока выполняет только подготовку и dry-run, живой тест намеренно не запускается без живой проверки на роутере. **72 теста**.

Лозунг (v1.2.1, дек. 2026): «Кто заблокировал мой любимый сайт?» — константа `SLOGAN` в `src/__init__.py`, видна в заголовке окна, шапке главного окна, карточке новичка («Кто виноват» по каждому уровню в `LEVEL_PLAIN`), промпте для ИИ и заголовке Markdown-отчёта. Бэкап перед лозунгом: ветка `backup/pre-slogan-v120`.

Этап B, часть 2 (дек. 2026, бэкап: ветка `backup/pre-live-strategy`): живой подбор включён после успешных прогонов на реальном Keenetic. Диалог: dry-run подготовка, отдельная кнопка живого теста только после `QMessageBox.question`, кнопка «Остановить» (`should_stop` в ядре: проверка до старта, перед кандидатом и перед каждой пробой; уборка в `finally` всегда), топ-3 рабочих стратегий со строками шагов, блок результата уборки. Детект процессов — по `/proc/<pid>/comm == nfqws2` + `--qnum=301` в cmdline (иначе SSH-команды с маркером находятся ложно); запуск без `nohup`/`setsid` (на Keenetic их нет): `argv </dev/null >/tmp/dc_nfqws_test.log 2>&1 & echo $!`; пробы — `curl -I` с `--local-port 40000-40099` (диапазон `40000:40999` curl отклоняет), без `-k`. **74 теста**.

⚠️ Qwen в `chat.qwen.ai` уперся в stateless-песочницу: между вызовами интерпретатора файлы исчезают (`/tmp/dc` → `exists: False`), он циклился на повторной генерации полных файлов (~208k символов) и не выдал финальный структурированный ответ. Если будете просить модель что-то проверить кодом — сразу говорите, что песочница stateless, и просите только точечные diff-блоки текстом.

## Известные ложные срабатывания (не «исправлять» обратно)

| Домен | Почему чекер должен быть осторожен |
|---|---|
| `api.telegram.org` | реальный IP-блок: `SYN_SENT/unreplied/0 байт` + BlockCheck timeout → VPN/WARP — крайняя мера |
| `chatgpt.com` | работает через DNS-релей; `SYN_SENT` на соседний IP релея — норма, не блок |
| `forum.ru-board.com` | BlockCheck не резолвит через `1.1.1.1`, но DNS роутера даёт IP; домен уже в основном SNI-списке |
| `ozon.ru` | циклический редирект `?__rr=1` — не блок |
| `1tvrrr.ru` | настоящий NXDOMAIN (не путать с предыдущим) |

## Что стоит проверить следующему аудитору

- Гонки/таймауты: один недоступный источник не должен ломать всю проверку; корректность polling BlockCheck.
- GUI: потоки (`CheckWorker`), состояние кнопок, большие данные в таблицах.
- Тесты: насколько они реально изолируют логику, а не просто зелёные.
- PyInstaller: запуск на чистой системе, путь к `data/`, `known_hosts.txt`, `history.json`.
- Любые новые расхождения вердикта на живом роутере (приоритет — корректность решения).

Проверять лучше по шагам и сразу давать конкретный патч с файлом и строкой;общие рассуждения без подтверждения кодом не нужны.
