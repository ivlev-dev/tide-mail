# DSN и bounce

## Генерация DSN

После исчерпания попыток outbound (экспоненциальный backoff от 1 минуты до 4 часов, максимальный возраст задания — 5 суток) создаёт DSN от `MAILER-DAEMON@<hostname>` на envelope-from исходного письма. Промежуточный delayed DSN (`4.4.7`) отправляется после восьмой неудачной попытки.

DSN:

- `multipart/report; report-type=delivery-status`;
- `message/delivery-status` с `Final-Recipient`, `Action: failed`, `Status: 5.0.0`, `Diagnostic-Code`, `Original-Message-ID`;
- `text/rfc822-headers` с заголовками оригинала;
- `Auto-Submitted: auto-replied`.

DSN пишется в ту же персистентную очередь `outbound/`; исходное задание удаляется после генерации, чтобы избежать дублей при рестарте.

## Входящий DSN

SMTP определяет `multipart/report` + `report-type=delivery-status` и добавляет:

```text
X-Tide-DSN: yes
```

Письмо проходит обычную маршрутизацию/индексацию. `Original-Message-ID` доступен в raw/заголовках; поисковый индекс покрывает subject/body/from/to/cc, но не произвольные заголовки (включая `Original-Message-ID`). Все заголовки и поля DSN санитизируются от CR/LF/control. NOTIFY-семантика: delayed-DSN подавляется, если NOTIFY не содержит DELAY или равен NEVER; failure-DSN подавляется, если NOTIFY не содержит FAILURE или равен NEVER; NXDOMAIN/null MX/DANE NXDOMAIN классифицируются как permanent failure с генерацией DSN.

## Конфигурация

```toml
[server]
dsn_enabled = true
```

## Ограничения

- Нет отдельной таблицы «bounce привязан к исходному Message.id»; связь доступна через `Original-Message-ID`.
- Нет DSN для null-sender (`MAIL FROM:<>`), чтобы не создавать петли.
- Нет rate-limit на DSN; при массовых отказах нужен внешний контроль.
