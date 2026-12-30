# Blob-store вложений

Все непустые вложения выносятся из `Message` в content-addressed blob-store на диске при записи через `append_message_with_blobs` (все серверные пути: SMTP, REST, sync). В stores остаётся `Attachment` с `data = []` и ссылка `blobref:<message_id>:<attachment_id>`; оригинальный `raw` письма с вложениями также сохраняется отдельным blob (`attachment_id = u32::MAX`) и восстанавливается при чтении/компакции, поэтому trace/auth-заголовки не теряются.

## Структура

```
data/blobs/
  ab/
    cd/
      abcdef...64hex
  tmp/
```

- Имя файла — SHA-256 содержимого.
- Дедупликация: одинаковые вложения хранятся один раз; при существующем файле его целостность проверяется и повреждённая копия атомарно заменяется.
- Запись: `0600` temp-файл → `fsync` → atomic `rename` → `fsync` родительского каталога; каталоги создаются с `0700`; temp чистится при ошибке.
- Чтение `get` проверяет SHA-256 (content-addressed контракт). `valid_id` вызывается во всех публичных методах (`path_for`/`modified` больше не пропускают traversal/панику).
- ID проверяется как ровно 64 hex-символа; path traversal невозможен.

## Связь с письмом

В stores остаётся `Attachment` с `data = []`, а ссылка хранится отдельной `META`-записью:

```text
BlobRefRecord { message_id, attachment_id, blob_id }
key = blobref:<message_id>:<attachment_id>
```

`Db::append_message_with_blobs`:

1. кладёт каждый непустой `Attachment.data` в blob-store;
2. очищает `data`, а при наличии вынесенных вложений — и `raw`;
3. пишет письмо и `blobref`-записи в одном батче;
4. apply-поток обновляет карту ссылок.

`Db::render_message` возвращает сохранённый оригинальный raw (если он был вынесен в blob) либо собирает письмо через `tide_core::render_raw`. `Db::get_attachment` сначала смотрит inline `data`, затем `blobref` + blob-store. API download и sync `BLOB_REQUEST` используют этот метод; scan queue тоже читает через `render_message`, чтобы видеть полное письмо.

## Antivirus

Сканирование выполняется до сохранения (SMTP, HTTP `/v1/send*`, sync `PUT_MESSAGE`). При `async_scan` письмо сначала попадает в `Quarantine`, а фоновая проверка переносит его в `INBOX`/исходную папку (если известна) или `infected_folder`. Подробнее: [antivirus.md](antivirus.md).

## S3 backend

```toml
[blob]
backend = "s3"
bucket = "tide-mail"
region = "us-east-1"
endpoint = "https://s3.example.com"
access_key_id = "..."
secret_access_key = "..."
prefix = "blobs"
allow_http = false
```

Поддерживается любой S3-совместимый сервис (MinIO, R2, Wasabi). Ключ объекта — `<prefix>/<sha256>`. S3-режим использует `object_store` через отдельный фоновый поток с собственным runtime (вызывающий stream не блокируется `block_on`); локальный кеш не ведётся. `get_range` читает только запрошенный диапазон через `GetRange`, а не весь объект.

## Обслуживание

- `compact` перечитывает blob из старого store и заново раскладывает в новый.
- `backup_to` копирует `mail.tide` и каталог `blobs`.
- GC: `POST /v1/admin/gc-blobs` удаляет нереференсные объекты старше `blob_gc_grace_secs` (по умолчанию 3600).
- Каталог задаётся `server.blob_dir`; по умолчанию рядом с `mail.tide` в `blobs/`.
