# Диагностика `gigacode --acp`

## Главное (разобрано по коду gigacode 26.11.141)

С версии 26.11 любой запуск `gigacode --acp` считается запуском из десктопа/IDE («managed»):
собственный вход CLI **отключён**, учётные данные агент ждёт **от клиента через ACP**.
`session/new` без них молча ждёт до 300 с (поэтому «нет ответа, таймаут 60 с»).

Что передавать в `_meta` запроса `session/new` (а также `session/load` / `session/resume`):

```json
{"cwd": "...", "mcpServers": [],
 "_meta": {"credentials": {"accessToken": "<токен>", "config": { ...config бэкенда... }, "pluginVersion": "26.11.164"}}}
```

- `accessToken` — токен, который десктоп получает по коду устройства (лежит в `~/.gigacode-desktop/*.json`);
- `config` — JSON-конфигурация бэкенда (`chat.url`, `chat.models`, `infra`, `features`) с config-эндпоинта
  (`bin/configUrl.txt` рядом с бинарём; публичный — `https://gigacode.ru/api/v2/config`);
- `pluginVersion` — необязательно; `device_id` передавать не нужно, агент хранит свой.
- Агент шлёт клиенту уведомление `session/requestCredentialsRefresh` (в том числе ещё ДО того,
  как прочитает `_meta` из `session/new`), а клиент отвечает **уведомлением без `id`**
  `session/updateCredentials` с `{accessToken, config, pluginVersion}`. Запросом (с `id`)
  агент его не принимает: `Method not found`. Надёжнее всего публиковать учётные данные
  уведомлением сразу после `initialize`, как делает десктоп.
- Лог агента по этому механизму: `acp-desktop.log` внутри `~/.gigacode` (или `$QWEN_HOME`).

## 0. Проверка входа как у десктопа — `acp_desktop_auth.py`

```bash
python3 acp_desktop_auth.py
python3 acp_desktop_auth.py --creds-file ~/.gigacode-desktop/<файл>.json --token-key <ключ>
python3 acp_desktop_auth.py --config-url https://<корп-хост>/api/v2/config --save-config cfg.json
```

Токен на экран не выводится. В конце — «ИТОГ: РАБОТАЕТ» или место отказа.


Скрипты для выяснения, почему запросы через ACP отклоняются и что агент ждёт в `authenticate`.
Только стандартная библиотека Python 3.8+.

## 1. Полная проверка всех теорий — `acp_diag.py`

Лучше запускать при **открытом десктоп-приложении gigacode с открытым чатом**: тогда скрипт
прочитает, с какими аргументами и переменными окружения приложение запускает агента.

```bash
python3 acp_diag.py --skip-oauth
```

Если есть токен (из приложения, личного кабинета и т.п.), подставьте его. Скрипт попробует
передать его в `authenticate` разными способами и через переменные окружения:

```bash
GIGACODE_DIAG_TOKEN='...' python3 acp_diag.py
```

Ещё и через собственный сервер gigacode-serve:

```bash
python3 acp_diag.py --server-dir ~/gigacode
```

Результат: `~/acp-diag-<время>/report.txt` (выводы по каждой теории и ИТОГ) и `traffic.log` (весь JSON-RPC).
Секреты маскируются (`***`), но просмотрите файлы перед отправкой.

| | Теория |
|---|---|
| T1 | в PATH другой/обновлённый gigacode (поставило десктоп-приложение) |
| T2 | конфиг `~/.gigacode` изменён: тип входа, истёкший токен |
| T3 | у агента десктопа есть переменные окружения, которых нет у нас |
| T4 | как десктоп запускает агента, что пишет в логи |
| T5 | работает ли обычный `gigacode -p` |
| T6 | initialize / session/new с разными аргументами, capabilities, окружением десктопа |
| T7 | каждый `authMethods` × разные формы передачи токена (`_meta.*`, поля, env) |
| T8 | отказ только на `session/prompt` |
| T9 | поиск по исходникам gigacode: authenticate, methodId, _meta, читаемые env |
| T10 | мешают ли друг другу два процесса `--acp` |
| T11 | `POST /session` через gigacode-serve |

Полезные флаги: `--cmd "/путь/к/gigacode"`, `--only T6,T7,T9`, `--quick` (без запросов к модели),
`--token-env ИМЯ` (в какую переменную подставить токен), `--cwd КАТАЛОГ`.

## 2. Ручной зонд — `acp_probe.py`

```bash
python3 acp_probe.py --prompt "привет"
python3 acp_probe.py --auth <methodId> --auth-meta '{"_meta":{"accessToken":"..."}}'
```

## 3. Перехват трафика десктоп-приложения — `acp_sniff.sh`

Подставьте скрипт вместо `gigacode` в настройках приложения (или положите его раньше в PATH под
именем `gigacode`). Логи пишутся в `~/acp-sniff/`: `.args` — аргументы, `.env` — окружение,
`.in` — что приложение шлёт агенту (там будет настоящий `authenticate`), `.out` — ответы агента.
В `.env` и `.in` могут быть токены — не пересылайте их без маскировки.
