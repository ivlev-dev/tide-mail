# Tide Mail

All-in-one почтовый сервер на Rust: SMTP с TLS/STARTTLS/implicit TLS, собственное mmap-хранилище, полнотекстовый и векторный поиск, ACL на папки, бинарный REST API на `silent-protocol` и sync-протокол вместо IMAP/JMAP.

Репозиторий: <https://github.com/ivlev-dev/tide-mail>

## Архитектура

```
                    +-------------------+
  SMTP 25/587  ---> |  tide-smtp        | ---+
                    |  sans-IO session  |    |
                    +-------------------+    |
                                             v
  HTTP REST    ---> +-------------------+  +------------------+
  silent-proto      |  tide-server      |->|  tide-store      |
                    |  monoio/io_uring  |  |  mail.tide mmap  |
  Sync TCP/TLS ---> +-------------------+  |  lanes + FTS     |
                                             +------------------+
```

- `tide-core` — доменная модель, MIME-парсинг (`mail-parser`), треды, флаги.
- `tide-proto` — SilentProto-схемы REST/sync и фрейминг `TDS1`.
- `tide-store` — один файл `mail.tide`, lane-sharded append-only log, `RWF_DSYNC`, восстановление, инвертированный индекс.
- `tide-smtp` — sans-IO SMTP: парсер, состояние, reply, клиент.
- `tide-sync` — sans-IO синхронизация: handshake, курсоры, pull/push/watch/blob.
- `tide-server` — сервер на monoio: N io_uring-воркеров, SMTP/LMTP, HTTP, sync, outbound-очередь.

## Быстрый старт

```bash
cargo run -p tide-server -- tide.toml
```

При первом запуске будет создан `tide.toml`. Заполните `[[accounts]]`
с надежным паролем (не используйте примерные значения) и запустите снова.
Пароль администратора задавайте через `admin_token_env` или случайный
`admin_token` длиной не менее 32 символов; примерные токены отклоняются.

```toml
[server]
hostname = "mail.local"
data_path = "./data/mail.tide"
data_lanes = 8
lane_capacity_mb = 512
workers = 2
http_addr = "127.0.0.1:8080"
http_tls = false
smtp_addr = "127.0.0.1:2525"
smtps_addr = "127.0.0.1:4650"
# lmtp_addr = "127.0.0.1:2424"
submission_addr = "127.0.0.1:5870"
sync_addr = "127.0.0.1:9093"
token_ttl_hours = 168
outbound_enabled = false
outbound_tls = true
dsn_enabled = true
mta_sts = true
dane = false
# admin_token = "ВСТАВЬТЕ_СЛУЧАЙНЫЙ_ТОКЕН_ДЛИНОЙ_32+_СИМВОЛА"
admin_token_env = "TIDE_ADMIN_TOKEN"
# report_dir = "./data/reports"
dmarc_reports = true
tls_rpt = true
require_tls = true
allow_plaintext_sync = false
tls_handshake_timeout_secs = 10
smtp_data_bytes_per_minute = 67108864

[tls]
# Для production укажите cert_path и key_path.
self_signed = true

[email_auth]
enabled = true
reject_spf_fail = false
reject_dmarc_fail = false

[spam]
enabled = true
threshold = 5.0
reject_threshold = 15.0

[outbound]
# relay_host = "relay.example.com"
# auth_user = "relay-user"
# auth_password = "ВСТАВЬТЕ_СЛУЧАЙНЫЙ_ПАРОЛЬ"

[burl]
# imap_enabled = true
# imap_hosts = ["imap.example.com"]
# imap_user = "submit"
# imap_password = "ВСТАВЬТЕ_СЛУЧАЙНЫЙ_ПАРОЛЬ"

[dkim]
# domain = "mail.local"
# selector = "default"
# private_key_path = "./certs/dkim.key"
# arc = true
# arc_selector = "arc"
# dkim2 = true
# dkim2_selector = "dkim2"

# Раскомментируйте и замените пароль на надежный перед запуском:
# [[accounts]]
# email = "alice@mail.local"
# password = "REPLACE_WITH_STRONG_PASSWORD"
# name = "Alice"
```

`deploy/tide.toml` содержит только заготовку без аккаунтов: скопируйте его,
задайте аккаунты и пароль, а `TIDE_ADMIN_TOKEN` передайте через секрет окружения.
Права на файл конфигурации должны быть `0600` (иначе сервер предупредит в stderr).

Docker:

```bash
TIDE_ADMIN_TOKEN="$(openssl rand -hex 32)" docker compose up --build
```

Для io_uring в контейнере нужен `seccomp:unconfined` (уже указан в compose).
Перед запуском отредактируйте `deploy/tide.toml`: раскомментируйте аккаунт и
замените пароль на надежный.

## SMTP

- Порты 25/465/587 (в примере 2525/4650/5870), LMTP, implicit TLS, STARTTLS, AUTH PLAIN/LOGIN.
- ESMTP: SIZE, 8BITMIME, SMTPUTF8, CHUNKING/BDAT, BINARYMIME, DSN, REQUIRETLS, BURL (HTTPS/IMAP). `PIPELINING` только рекламируется; `FUTURERELEASE`/`DELIVERBY` сохраняются для outbound и не применяются к локальной доставке.
- Trace-заголовки, IDNA, address literals, SSRF-защита BURL.
- Входящие SPF/DKIM/DMARC/ARC/DKIM2, исходящие DKIM/ARC/DKIM2 + opportunistic TLS + MTA-STS + DANE (fail-closed).
- DMARC aggregate/failure reports с `pct` и external destination verification, TLS-RPT с успешными и неуспешными сессиями.
- Входящие письма маршрутизируются локальным аккаунтам, парсятся и индексируются.
- Submission с внешними получателями ставит письма в outbound-очередь (если `outbound_enabled`), сверяя envelope-from с аутентифицированным пользователем.
- AUTH PLAIN/LOGIN разрешён только в submission после TLS; входящие SMTP/SMTPS и LMTP не рекламируют AUTH, LMTP не рекламирует STARTTLS. Plaintext sync отклоняется, если явно не задан `allow_plaintext_sync = true` для разработки.
- Outbound AUTH-креды (`[outbound] auth_user/auth_password`) отправляются только на `outbound.relay_host`; без него конфигурация с кредами отклоняется.
- TLS/STARTTLS handshake ограничен `tls_handshake_timeout_secs` (по умолчанию 10 с); SMTP DATA ограничен `smtp_data_bytes_per_minute` (по умолчанию 64 МиБ/мин на IP).

```python
import smtplib
from email.message import EmailMessage

msg = EmailMessage()
msg["From"] = "bob@example.com"
msg["To"] = "alice@mail.local"
msg["Subject"] = "Tide hello"
msg.set_content("Hello from SMTP")

with smtplib.SMTP("127.0.0.1", 2525) as smtp:
    smtp.send_message(msg)
```

## REST API

Тела — SilentProto (`application/silent`), авторизация — Bearer-токен.

| Метод | Путь |
|---|---|
| POST | `/v1/auth/login` |
| POST | `/v1/auth/refresh` |
| POST | `/v1/auth/logout` |
| POST | `/v1/mailboxes` |
| POST | `/v1/messages/list` |
| POST | `/v1/messages/get` |
| POST | `/v1/search` |
| POST | `/v1/search/similar` |
| POST | `/v1/messages/embedding` |
| POST | `/v1/messages/flags` |
| POST | `/v1/messages/delete` |
| POST | `/v1/messages/move` |
| POST | `/v1/folders/acl/set` |
| POST | `/v1/folders/acl/list` |
| POST | `/v1/folders/acl/delete` |
| POST | `/v1/shared/messages/list` |
| POST | `/v1/send` |

Подробности и типы: [docs/api.md](docs/api.md).

## Хранилище

Один файл, mmap, без отдельного WAL:

- superblock A/B с generation и CRC32C;
- lane на аккаунт (аккаунт хешируется в один из lane), каждый lane — свой io_uring-ring и writer-поток;
- батч пишется одним `IORING_OP_WRITEV` с `RWF_DSYNC` (fallback — `pwritev2`);
- footer батча — commit-запись, torn tail отбрасывается;
- повреждение в середине lane не перезаписывается и даёт `Corrupt`;
- разные аккаунты пишутся параллельно, внутри lane порядок сохраняется;
- подтверждённая запись переживает `kill -9` и потерю питания.

Подробности: [docs/storage.md](docs/storage.md).

## Sync

Собственный бинарный протокол вместо IMAP/JMAP:

- кадры `TDS1` с CRC32C;
- handshake → auth → pull/push/watch/blob;
- курсор `(lane, seq)`, идемпотентный `txn_id`;
- TLS с ALPN `tide-sync/1`;
- server push через `WATCH`.

Подробности: [docs/sync.md](docs/sync.md).

## Эксплуатация

- [Конфигурация](docs/configuration.md)
- [Blob-store вложений](docs/blob-store.md)
- [Antivirus scanning](docs/antivirus.md)
- [Backup и HA](docs/backup-ha.md)
- [Репликация](docs/replication.md)
- [Sharded index](docs/index-sharding.md)
- [RFC coverage](docs/rfc.md)
- [Аудит безопасности](docs/security.md)
- [Аудит производительности](docs/performance.md)

## Тесты

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

E2E-тест (`crates/tide-server/tests/e2e.rs`) поднимает сервер и проверяет:

1. SMTP-доставку и маршрутизацию спама в `Junk`;
2. бинарный REST login/search/get/list/flags, папки, вложения, download;
3. sync handshake, pull, push flags и `PUT_MESSAGE`;
4. snapshot и online-компакцию через admin API.

## Дополнительно

- Снапшоты индекса: пишутся в index lane, загружаются при старте, replay идёт с checkpoint.
- Group commit в lane, отдельный apply-поток (до 8 воркеров), bulk-импорт, 16 шардов postings и параллельный поиск.
- Online-компакция: `POST /v1/admin/compact` (нужен `admin_token`), с fsync каталога и rollback при ошибке reopen.
- Outbound: MX-резолв, DKIM, opportunistic STARTTLS, персистентная очередь и retry-state, MTA-STS/DANE.
- Входящие SPF/DKIM/DMARC через `mail-auth` + `Authentication-Results`.
- HTTP TLS (`http_tls`); CORS по умолчанию закрыт (`Access-Control-Allow-Origin: null`).
- `PUT_MESSAGE` через sync, идемпотентный после рестарта.
- Blob-store вложений, ClamAV/external antivirus, backup API, account-sharded индекс.
- Векторный поиск: `POST /v1/messages/embedding` и `/v1/search/similar` (косинусная близость), эмбеддинги в `META embedding:<id>` и снапшоте; до 10k на шард — точный, выше — HNSW.
- ACL на папки: READ=1/WRITE=2/MANAGE=4, общие папки в `/v1/mailboxes`, `/v1/shared/messages/list`.
- Потоковая репликация lane-логов: `tide --replica`, snapshot + tail, автоматический promotion с fencing.
- Rate limit (HTTP/SMTP/SMTP DATA/sync/AUTH), audit log, admin API и Prometheus `/metrics` (по умолчанию требует admin token, `metrics_require_auth=true`).
- TLS по умолчанию обязателен для sync/submission (`require_tls=true`, `allow_plaintext_sync=false`), graceful shutdown по SIGTERM/SIGINT, `/ready` проверяет БД/apply, HTML-санитайзер, строгий HTTP-парсер (отказ CL/TE smuggling), bounded outbound-очередь и лимиты получателей, DANE lookup `_25._tcp` (с оговоркой про DNSSEC), MTA-STS enforce/SSRF-защита, sync-протокол версии 2 (epoch в курсоре).
- См. итоговый отчёт аудита и статус исправлений: [docs/audit-2026-12.md](docs/audit-2026-12.md).

## Roadmap

- JMAP-совместимый шлюз — не реализован.

## Лицензия

MIT.
