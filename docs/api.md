# REST API

HTTP/1.1, тела запросов и ответов — SilentProto (`application/silent`). JSON используется для `/health`, `/ready` и `/metrics`.

## Аутентификация

```http
POST /v1/auth/login
Content-Type: application/silent

AuthRequest { account_id, password, device_id, device_name }
```

Ответ:

```http
200 OK
Content-Type: application/silent

AuthResponse { token, refresh_token?, expires_at, account }
```

Далее:

```http
Authorization: Bearer <token>
```

`POST /v1/auth/refresh` принимает `RefreshRequest { refresh_token }` и возвращает новый `AuthResponse`. Refresh-токен живёт 30 дней и одноразовый: при использовании он заменяется новым. `POST /v1/auth/logout` отзывает все токены и refresh-токены аккаунта. Токены хранятся в памяти процесса и сбрасываются при рестарте.

## Эндпоинты

| Метод | Путь | Тело | Ответ |
|---|---|---|---|
| GET | `/health` | — | JSON |
| GET | `/ready` | — | JSON |
| GET | `/metrics` | — | Prometheus text |
| POST | `/v1/auth/login` | `AuthRequest` | `AuthResponse` |
| POST | `/v1/auth/refresh` | `RefreshRequest` | `AuthResponse` |
| POST | `/v1/auth/logout` | — | `AckResponse` |
| POST | `/v1/mailboxes` | `MailboxListRequest` | `MailboxListResponse` |
| POST | `/v1/folders/list` | `FolderListRequest` | `MailboxListResponse` |
| POST | `/v1/folders/create` | `FolderCreateRequest` | `AckResponse` |
| POST | `/v1/folders/rename` | `FolderRenameRequest` | `AckResponse` |
| POST | `/v1/folders/delete` | `FolderDeleteRequest` | `AckResponse` |
| POST | `/v1/folders/acl/set` | `AclRequest` | `AckResponse` |
| POST | `/v1/folders/acl/list` | `AclListRequest` | `AclListResponse` |
| POST | `/v1/folders/acl/delete` | `AclRequest` | `AckResponse` |
| POST | `/v1/messages/list` | `ListRequest` | `ListResponse` |
| POST | `/v1/shared/messages/list` | `SharedListRequest` | `ListResponse` |
| POST | `/v1/messages/get` | `GetMessageRequest` | `GetMessageResponse` |
| POST | `/v1/search` | `SearchRequest` | `SearchResponse` |
| POST | `/v1/search/similar` | `SimilarRequest` | `SearchResponse` |
| POST | `/v1/messages/embedding` | `SetEmbeddingRequest` | `AckResponse` |
| POST | `/v1/messages/flags` | `FlagsRequest` | `AckResponse` |
| POST | `/v1/messages/delete` | `DeleteRequest` | `AckResponse` |
| POST | `/v1/messages/move` | `MoveRequest` | `AckResponse` |
| POST | `/v1/send` | `SendRequest` | `SendResponse` |
| POST | `/v1/send/attachments` | `SendWithAttachmentsRequest` | `SendResponse` |
| GET | `/v1/attachments/{message_id}/{attachment_id}` | — | raw file |
| POST | `/v1/admin/snapshot` | — | `AckResponse` |
| POST | `/v1/admin/compact` | — | `AckResponse` |
| POST | `/v1/admin/backup` | — | `AckResponse` |
| POST | `/v1/admin/gc-blobs` | — | `AckResponse` |
| POST | `/v1/admin/rescan` | — | `AckResponse` |
| POST | `/v1/admin/replica/status` | — | JSON `ReplicationStatus` |
| POST | `/v1/admin/replica/read` | JSON `{lane,offset,length}` | `application/octet-stream` |
| POST | `/v1/admin/replica/snapshot` | — | `mail.tide` + заголовок `X-Tide-Replica` |
| POST | `/v1/admin/replica/blobs` | — | JSON `{ids}` |
| POST | `/v1/admin/replica/blob` | JSON `{id}` | `application/octet-stream` |

`account_id` во всех запросах должен совпадать с аккаунтом токена. Исключение — ACL/shared-эндпоинты: `account_id` остаётся аккаунтом вызывающего, а `owner_account_id` задаёт владельца общей папки.

`GET /metrics` по умолчанию требует `X-Admin-Token` или `Authorization: Bearer <admin_token>` (`metrics_require_auth = true`); для публичных метрик нужно явно отключить проверку или закрыть firewall.

`GET /health` — liveness (200); `GET /ready` проверяет доступность БД/apply и возвращает 503 при ошибке.

Админ-эндпоинты требуют заголовок `X-Admin-Token`, равный `server.admin_token` (не короче 8 байт, сравнение constant-time по SHA-256). Если токен не задан, админ-API отключён. Мутирующие admin-эндпоинты (`snapshot`, `compact`, `backup`, `gc-blobs`, `rescan`, `replica`) принимают только `POST`; `GET` даёт 405. Лимиты: `/v1/auth/*` — account_id ≤ 254, password ≤ 1024, refresh_token ≤ 128; `/v1/send` — не более 100 получателей; поиск — query ≤ 1024, subject/body/from ≤ 4096; `/v1/search/similar` — embedding 1..8192 finite значений.

## Поиск

```rust
SearchRequest {
    account_id,
    query,                 // общий текст: subject + body
    subject: Option<String>,
    body: Option<String>,
    from: Option<String>,
    mailbox: Option<String>,
    include_deleted: bool,
    limit,
    offset,
}
```

`SearchResponse` содержит `hits: Vec<SearchHit>`, `total`, `took_micros`. `SearchHit` = `MessageMeta` + `score` + `snippet`. `total` — общее число совпадений до пагинации, а не длина `hits`.

Поиск идёт по in-memory индексу, без обращения к диску. Поддерживаются AND-термы, поля, фильтры аккаунта/папки/`include_deleted`; на уровне `tide-store::SearchQuery` также доступны `flags_required`, `flags_excluded`, `date_from`, `date_to`.

`POST /v1/messages/list` учитывает `unread_only` и возвращает `total` по выбранной папке (или по аккаунту). Неизвестный `flags` mode в `/v1/messages/flags` даёт `400`.

## Векторный поиск

```rust
SetEmbeddingRequest { account_id, message_id, embedding: Vec<f32> }
SimilarRequest {
    account_id,
    embedding: Vec<f32>,
    mailbox: Option<String>,
    include_deleted: bool,
    limit,
    offset,
}
```

- `POST /v1/messages/embedding` сохраняет эмбеддинг (1..8192 значений) для письма своего аккаунта. Запись хранится как `META embedding:<id>`, попадает в снапшот (`SNAPSHOT_VERSION = 11`) и переживает компакцию.
- `POST /v1/search/similar` считает косинусную близость к переданному вектору и возвращает тот же `SearchResponse`; `total` — точное число писем с эмбеддингами, подходящих под фильтры, до пагинации. Для запросов с фильтрами используется точный отбор кандидатов; без фильтров при >10k эмбеддингов — HNSW. Письма без эмбеддинга в выдачу не попадают.
- Поиск/листинг выполняются в blocking-пуле (`spawn_blocking`), чтобы не блокировать io_uring event-loop.

## ACL на папки

```rust
AclRequest { account_id, owner_account_id, folder, grantee, permissions }
AclListRequest { account_id, owner_account_id, folder }
AclListResponse { entries: Vec<AclEntry { owner_account_id, folder, grantee, permissions }> }
```

- Биты прав: `READ = 1`, `WRITE = 2`, `MANAGE = 4`; допустимы только эти биты, `0` снимает доступ.
- `/v1/folders/acl/set`, `/list` и `/delete` требуют `MANAGE` (владелец папки имеет его всегда). `grantee` — непустой адрес ≤ 254 без control/NUL; не-владелец не может выдавать права самому себе и биты, которых нет у него самого.
- Перемещение (`/v1/messages/move`) валидирует имя и существование целевой папки, а для чужих сообщений — `WRITE` на целевую папку.
- `/v1/mailboxes` добавляет папки, где у вызывающего есть `READ`; `Mailbox.account_id` — владелец общей папки, `id` имеет вид `<owner>:<folder>`.
- `/v1/shared/messages/list` (`SharedListRequest { account_id, owner_account_id, mailbox, limit, offset, unread_only, include_deleted }`) требует `READ` и возвращает письма владельца.
- `get` и скачивание вложений требуют `READ` на папке владельца; `flags`, `delete` и `move` требуют `WRITE`; `/v1/shared/messages/list` требует `READ`.

## Тело запроса

Поддерживаются `Content-Length` и `Transfer-Encoding: chunked`. Тело больше 64 МиБ (и для chunked, и для известной длины) отклоняется с `413 Payload Too Large`.

## Ошибки

```rust
ErrorResponse { code, message, retryable }
```

HTTP-статус совпадает с `code` для типовых ошибок: 400, 401, 404, 413, 429, 500, 503.

## Пример клиента

```rust
use silent_protocol::SilentProto;
use tide_proto::{AuthRequest, SearchRequest};

let login = AuthRequest {
    account_id: "alice@example.com".into(),
    password: "secret".into(),
    device_id: "laptop".into(),
    device_name: "Laptop".into(),
};
let body = login.encode()?;

// POST /v1/auth/login с Content-Type: application/silent
// AuthResponse::decode(&response_body)?
```

Полный E2E-пример: `crates/tide-server/tests/e2e.rs`.

## Соответствие доменной модели

- `tide_core::Message` — полное письмо, включая raw MIME и вложения.
- `tide_proto::MessageMeta` — метаданные для списков/поиска.
- `tide_proto::MessageBody` — text/html, вложения, raw.
- `tide_proto::SetEmbeddingRequest` / `SimilarRequest` — векторный поиск; эмбеддинги хранятся отдельными `META`-записями.
- `tide_proto::AclRequest` / `AclEntry` — ACL общих папок.
- Вложения в API адресуются индексом (`AttachmentMeta.id`), blob можно забрать через sync `BLOB_REQUEST`.

## Вложения

`GET /v1/attachments/...` отдаёт raw bytes с `Content-Type` и `Content-Disposition`. `attachment_id` — индекс в `Message.attachments` (он же `AttachmentMeta.id`). Лимит загрузки — 64 МиБ.

## Отправка

`POST /v1/send` и `/v1/send/attachments` проверяют, что `envelope_from` совпадает с аутентифицированным пользователем. Внешние получатели не отбрасываются молча: при выключенном `outbound_enabled` запрос завершается ошибкой, а не частичной отправкой.

## CORS и TLS

- CORS по умолчанию закрыт: `Access-Control-Allow-Origin: null`. Чтобы разрешить конкретные Origin, задайте `server.cors_allowed_origins`; `cors_allow_any = true` включает `*`. `OPTIONS` возвращает 204.
- `http_tls = true` включает HTTPS на `http_addr` с тем же сертификатом, что SMTP/sync.

## Админ-API

`POST /v1/admin/snapshot`, `/compact`, `/backup`, `/gc-blobs`, `/rescan` требуют `X-Admin-Token`. Если `admin_token` не задан, админ-API отключён. `/rescan` доступен только при `antivirus.async_scan`; `/backup` требует `server.backup_dir`.

Реплика использует `X-Admin-Token` и эндпоинты `/v1/admin/replica/*`; они отдают сырые байты lane и blob, поэтому HTTP-соединение должно быть доверенным (TLS или localhost). Подробности — [replication.md](replication.md).
