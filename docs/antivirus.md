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
- `async_scan = true` — входящее письмо сразу кладётся в `Quarantine`, SMTP отвечает `250`, фоновый поток сканирует:
  - clean → исходная папка (для писем из карантина), иначе `INBOX`;
  - infected → `infected_folder`;
  - scanner error → остаётся в `Quarantine`.

Очередь сканирования bounded (1024 задачи); при переполнении задача не ставится в очередь. Письма, уже лежащие в `Junk`, при clean-скане не переносятся в `INBOX`.

Rescan существующих писем:

```http
POST /v1/admin/rescan
X-Admin-Token: ...
```

При старте воркер сам ставит в очередь всё, что лежит в `Quarantine`.

## Режимы

- **ClamAV TCP**: `INSTREAM`-протокол на `clamav_addr` (обычно `127.0.0.1:3310`).
- **External command**: команда получает письмо на stdin, печатает результат; признаки заражения — `FOUND` или ненулевой exit code.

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

`quarantine_folder` и `infected_folder` берутся из `[antivirus]`; scan queue отслеживает `quarantine_folder` (по умолчанию `Quarantine`). При `async_scan` исходная папка письма восстанавливается после clean-скана, а не подменяется на `INBOX`.

## Ограничения

- Карантин — папка, без UI release; письмо можно переместить вручную через API/sync-клиент.
- Async scan использует in-memory очередь; после рестарта письма из `Quarantine` пересканируются.
- Нет проверки уже сохранённых писем и повторного scan при обновлении баз (кроме `/v1/admin/rescan`).
- External command — доверенная конфигурация администратора.
