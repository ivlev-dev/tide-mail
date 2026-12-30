# Attachments

Все непустые вложения выносятся из `Message` в content-addressed blob-store (см. [blob-store.md](blob-store.md)). В записи сообщения остаются метаданные вложения и `data = []`, а также `blobref:`-ссылка; оригинальный `raw` таких сообщений сохраняется отдельным blob и восстанавливается при чтении/компакции (`Db::render_message`), поэтому trace/auth-заголовки не теряются.

## Отправка с вложениями

```rust
SendWithAttachmentsRequest {
    account_id,
    envelope_from,
    envelope_to,
    subject,
    text,
    html: Option<String>,
    attachments: Vec<AttachmentData {
        filename,
        content_type,
        data,
    }>,
}
```

`POST /v1/send/attachments` собирает MIME:

- `multipart/alternative` для text/html;
- `multipart/mixed` при наличии файлов;
- base64, line wrap 76;
- проверка CRLF в заголовках и лимит 64 МиБ на вложения.

## Скачивание

```http
GET /v1/attachments/{message_id}/{attachment_id}
Authorization: Bearer <token>
```

`attachment_id` — индекс вложения в `Message` (он же `AttachmentMeta.id`). Ответ:

```http
200 OK
Content-Type: <content_type>
Content-Disposition: attachment; filename="<filename>"
```

Проверяется принадлежность письма аккаунту токена или наличие `READ` на папке владельца (ACL). `Db::get_attachment` сначала смотрит inline `data`, затем `blobref` + blob-store. Sync-клиент может получить тот же blob через `BLOB_REQUEST` с range (до 8 МиБ за чанк); для S3 диапазон читается через `GetRange`, без загрузки всего объекта.

## Antivirus

Вложения и сырое письмо проверяются antivirus-сканером до сохранения (SMTP, REST `/v1/send*`, sync `PUT_MESSAGE`) в синхронном режиме; в `async_scan` письмо сначала лежит в `Quarantine`. При недоступности сканера SMTP отвечает `451`, HTTP — `503`, sync — retryable `ERROR` (`UNAVAILABLE`); заражённое письмо отклоняется. Для писем с вложениями оригинальный raw сохраняется отдельным blob и восстанавливается при чтении/компакции (trace-заголовки не теряются). Подробнее: [antivirus.md](antivirus.md).

## Ограничения

- Inline-хранение остаётся только для вызовов `Db::append_message` без blob-пути; серверные пути используют `append_message_with_blobs` и всегда выносят непустые вложения.
- Нет отдельного upload-эндпоинта: файл передаётся вместе с отправкой или приходит по SMTP.
