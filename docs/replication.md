# Репликация

Tide Mail умеет держать горячую реплику на уровне файла `mail.tide`: primary отдаёт сырые байты lane-логов, реплика пишет их в свою копию файла. Так переносятся все данные — письма, папки, ACL, эмбеддинги, blob-refs и служебные записи.

## Режимы

- **Primary** — обычный `tide`, отдаёт данные через admin API.
- **Replica** — `tide --replica <config>`, скачивает snapshot, затем постоянно дочитывает новые байты lane.
- **Promotion** — реплика открывает `Db` и становится primary. По умолчанию автоматически после потери связи с primary, но только если настроен fencing.

## Конфигурация

```toml
[server]
hostname = "mail.local"
data_path = "/data/mail.tide"
blob_dir = "/data/blobs"
admin_token_env = "TIDE_ADMIN_TOKEN"
fencing_path = "/shared/tide/primary.lock"

[replica]
primary_url = "https://mail-primary.example.com:8080"
# admin_token = "..."   # по умолчанию берётся server.admin_token; ≥8 символов
poll_interval_ms = 1000
auto_promote = true
promote_after_secs = 30
fencing_path = "/shared/tide/primary.lock"
allow_http = false
replicate_blobs = true
```

Запуск:

```bash
tide --replica /etc/tide/tide.toml
```

Primary и реплика должны использовать одинаковый `server.admin_token` (или `[replica] admin_token`).

## Fencing и promotion

Автоматический promotion без fencing опасен split-brain. Поэтому:

- primary при старте берёт `flock` на `fencing_path` (если задан) и держит его до завершения;
- реплика после `promote_after_secs` без успешного контакта пытается взять тот же `flock`;
- если lock получен, реплика открывает `Db` и начинает обслуживать трафик;
- если lock занят, реплика остаётся репликой.

`fencing_path` должен лежать на общем хранилище, доступном primary и реплике. Если его нет, `auto_promote = true` отклоняется валидацией конфига. Для ручного promotion используйте `auto_promote = false`: остановите реплику и запустите обычный `tide` на её `data_path`.

## Что происходит при сбоях

- **Primary перезапустился/компактировал БД** — меняется UUID или generation; реплика автоматически скачивает новый snapshot и продолжает tail.
- **Snapshot оборвался** — временный файл удаляется, старый `mail.tide` остаётся; реплика повторяет попытку.
- **Lane-байты оборвались** — реплика пишет только после успешного чтения чанка и делает `fsync`; при promotion `Db::open` отбросит torn tail.
- **Blob отсутствует** — реплика скачивает его по SHA-256; S3 считается общим хранилищем и не копируется.

## API primary

Все эндпоинты требуют `X-Admin-Token`.

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/v1/admin/replica/status` | UUID, generation, размер файла, head/seq по lane |
| POST | `/v1/admin/replica/read` | сырые байты lane-диапазона (JSON `{lane, offset, length}`) |
| POST | `/v1/admin/replica/snapshot` | консистентный `mail.tide`; статус в заголовке `X-Tide-Replica` |
| POST | `/v1/admin/replica/blobs` | список blob-id |
| POST | `/v1/admin/replica/blob` | содержимое blob по `{id}` |

## Ограничения

- Один primary и одна реплика; цепочки реплик не поддерживаются.
- Репликация файловая, а не кворумная: корректность promotion зависит от общего `fencing_path`.
- RPO ≈ `poll_interval_ms`; при `auto_promote` возможна потеря последних секунд, если primary умер между записью и чтением.
- S3-blob-store не реплицируется и должен быть общим для primary и реплики.
- HTTPS обязателен для внешней сети; `allow_http` предназначен для локальных тестов.
