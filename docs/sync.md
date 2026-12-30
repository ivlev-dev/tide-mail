# Sync protocol

`tide-sync` — бинарный протокол синхронизации вместо IMAP/JMAP. Транспорт — TCP с TLS (ALPN `tide-sync/1`), кадры фиксированного формата, payload — SilentProto.

## Кадр

```
0..4    magic "TDS1"
4       version (1)
5       kind
6..8    flags u16
8..12   payload_len u32
12..16  payload_crc32c
16..    payload
```

Максимальный payload — 16 МиБ. Заголовок проверяется по magic/version/длине, payload — по CRC32C. Ошибка кадра закрывает соединение или возвращает `ERROR`.

## Типы кадров

| Kind | Сообщение |
|---|---|
| 1 | `HELLO` |
| 2 | `HELLO_OK` |
| 3 | `AUTH` |
| 4 | `AUTH_OK` |
| 5 | `PULL` |
| 6 | `CHANGES` |
| 7 | `PUSH` |
| 8 | `PUSH_OK` |
| 9 | `ACK` |
| 10 | `WATCH` |
| 11 | `EVENT` |
| 12 | `BLOB_REQUEST` |
| 13 | `BLOB_CHUNK` |
| 14 | `ERROR` |
| 15 | `PING` |
| 16 | `PONG` |

## Handshake

```
client → HELLO { protocol_version, client_id, capabilities }
server → HELLO_OK { protocol_version, server_id, capabilities, server_time }
client → AUTH { account_id, token, device_id }
server → AUTH_OK { account_id, cursor }
```

После `AUTH_OK` сессия готова к `PULL`/`PUSH`/`WATCH`/`BLOB_REQUEST`.

## Курсоры

```rust
Cursor { lane: u32, seq: u64, epoch: u64 }
```

Аккаунт закреплён за lane, все его изменения имеют монотонный `seq`. `AUTH_OK` возвращает текущий head; для первичной синхронизации клиент запрашивает `PULL` с `seq = 0`. `epoch` — хеш поколения БД (меняется при компакции): сервер отдаёт его в `next_cursor`, а при несовпадении `epoch` в запросе возвращает `InvalidState` с требованием пересинхронизации с `cursor 0`; `epoch = 0` в запросе означает первичную синхронизацию. Версия протокола — 2 (добавлено поле `epoch` в `Cursor`).

`CHANGES.next_cursor` — позиция после последнего отданного изменения, `has_more` — есть ли ещё.

## Изменения

`SyncChange`:

- `kind`: `UPSERT`, `DELETE`, `FLAGS`, `MOVE`
- `message_id`, `seq`
- `meta: MessageMeta` для upsert/flags/move
- `flags` для FLAGS
- `mailbox` для MOVE
- `deleted`
- `payload` — raw письма при `include_bodies = true`, иначе пусто

`PULL` фильтрует по аккаунту, лимиту, папке, `include_deleted` и `include_bodies`. `DELETE` приходит отдельным изменением (с `deleted = true`), а не только как отсутствие upsert. `CHANGES.next_cursor` — позиция после последнего отданного изменения, `ACK` подтверждает курсор в рамках сессии; `WATCH` без явного курсора использует подтверждённый.

## Push

`PUSH { account_id, txn_id, operations }`:

| Operation | Действие |
|---|---|
| `FLAGS` | абсолютная установка флагов |
| `DELETE` | удаление |
| `MOVE` | смена папки |
| `PUT_MESSAGE` | вставка нового письма (`PutMessagePayload`: account, mailbox, raw, flags, message_id) |

`txn_id` идемпотентен в пределах TTL кэша (1 час), а `PUT_MESSAGE` с явным `message_id` идемпотентен и после рестарта: повторная вставка существующего письма не создаёт дубль. Ответ `PUSH_OK` содержит `applied`, `rejected`, `cursor`.

## Blob

`BLOB_REQUEST { message_id, attachment_id, offset, length }` → `BLOB_CHUNK { data, eof }`. `attachment_id` — индекс вложения в сообщении (в API он же `AttachmentMeta.id`). Сервер ограничивает один чанк 8 МиБ и возвращает `eof` при достижении конца вложения.

## Watch

`WATCH { account_id, cursor, timeout_ms }` ждёт изменение до истечения таймаута (максимум 30 секунд). Если изменение появилось — приходит `EVENT`; если таймаут истёк — `CHANGES` с пустым списком и текущим курсором. Отдельный API `keepalive_frame(nonce)` отправляет `PING`; сервер отвечает `PONG` с тем же nonce.

## TLS

Сервер использует тот же сертификат, что и SMTP. ALPN: `tide-sync/1`, `http/1.1`. Если TLS не настроен, sync работает в plain-режиме для локальной разработки.

## Пример

```rust
let (mut client, hello) = ClientSession::new("device-1", "laptop");
write_frame(&mut stream, hello);
client.handle(read_frame(&mut stream))?;

let auth = client.auth_frame("alice@example.com", token, "device-1")?;
write_frame(&mut stream, auth);
client.handle(read_frame(&mut stream))?;

let pull = client.pull_frame_at("alice@example.com", Cursor { lane: 2, seq: 0 }, 100, None)?;
write_frame(&mut stream, pull);
match client.handle(read_frame(&mut stream))? {
    ClientEvent::Changes(changes) => { /* apply */ }
    _ => {}
}
```

## Ограничения

- Нет сжатия кадров (capability зарезервирована).
- Нет постоянной server-side очереди push между рестартами клиента: клиент повторяет с `txn_id`, а `PUT_MESSAGE` идемпотентен по `message_id`.
- `PUT_MESSAGE` требует `account_id`, совпадающий с аккаунтом сессии.
- Change log хранит до 20 000 записей на аккаунт; если клиент отстал сильнее, `pull` возвращает `InvalidState` с требованием resync с курсора 0.
- ACL общих папок и векторные эмбеддинги доступны только через REST API; sync-протокол их не передаёт.
