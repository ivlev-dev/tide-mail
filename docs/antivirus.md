# Antivirus scanning

Проверка вложений/сырого письма перед сохранением.

## Синхронный и асинхронный режим

```toml
[antivirus]
enabled = true
async_scan = false
quarantine_folder = "Quarantine"
infected_folder = "Virus"
```

- `async_scan = false` — письмо сканируется до ответа SMTP/API.
- `async_scan = true` — входящее письмо сразу кладётся в `Quarantine` (включая спам-письма), SMTP отвечает `250` только после успешной постановки задачи в очередь; при переполнении очереди письмо удаляется, ответ `451`. Фоновый поток сканирует:
  - clean → `INBOX` (или `original_mailbox`: для спама — `Junk`);
  - infected → `infected_folder`;
  - scanner error/недоступен → остаётся в `Quarantine`.

Письма, уже лежащие в `Junk` или другой папке, clean-скан не переносит в `INBOX`: перемещение выполняется только для писем из `Quarantine`. Очередь сканирования ограничена 1024 задачами.

Rescan существующих писем:

```http
POST /v1/admin/rescan
X-Admin-Token: ...
```

При старте воркер сам ставит в очередь всё, что лежит в `quarantine_folder` (по умолчанию `Quarantine`).

## Режимы

- **ClamAV TCP**: `INSTREAM`-протокол на `clamav_addr` (обычно `127.0.0.1:3310`).
- **External command**: команда получает письмо на stdin, печатает результат; признаки заражения — `FOUND` в stdout. Ненулевой exit code, ошибка записи в stdin или таймаут (60 с, таймер стартует до записи stdin) трактуется как `Unavailable`, а не `Infected`.

```toml
[antivirus]
enabled = true
clamav_addr = "127.0.0.1:3310"
# command = "clamdscan"

[server]
blob_dir = "./data/blobs"
```

## Где вызывается

- SMTP inbound/submission: до маршрутизации и записи.
- REST `/v1/send` и `/v1/send/attachments`.
- Sync `PUT_MESSAGE`.

Заражённое письмо отклоняется:

```text
550 5.7.1 Message rejected by antivirus scanner
```

Недоступность сканера — временная ошибка, а не отказ письма:

- SMTP: `451 4.7.1 Antivirus scanner is temporarily unavailable`;
- HTTP: `503` с сообщением сканера;
- sync: `ERROR` с retryable-кодом `UNAVAILABLE`.

`quarantine_folder` и `infected_folder` берутся из `[antivirus]`; SMTP async и scan queue используют `quarantine_folder`. `ScanTask.original_mailbox` позволяет вернуть письмо в исходную папку; SMTP-путь передаёт исходную папку `INBOX` (или `Junk` для спама), поэтому clean-письмо возвращается туда. При недоступности сканера письмо остаётся/перемещается в `Quarantine`.

## Ограничения

- Карантин — папка, без UI release; письмо можно переместить вручную через API/sync-клиент.
- Async scan использует in-memory очередь; после рестарта письма из `quarantine_folder` пересканируются.
- Повторный scan уже сохранённых писем доступен только через `/v1/admin/rescan`.
- External command — доверенная конфигурация администратора.
