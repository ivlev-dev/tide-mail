# Configuration

Полный пример — `deploy/tide.toml`. Ниже все ключи.

## `[server]`

| Ключ | Тип | Назначение |
|---|---|---|
| `hostname` | string | EHLO/сертификат/DSN |
| `data_path` | path | файл `mail.tide` |
| `blob_dir` | path? | blob-store вложений |
| `backup_dir` | path? | каталог backup-эндпоинта |
| `blob_gc_grace_secs` | u64 | grace period GC |
| `standby` | bool | ждать освобождения БД и стать primary |
| `standby_retry_secs` | u64 | интервал повтора для standby |
| `data_lanes` | u16 | число data-lane (1..128) |
| `lane_capacity_mb` | u64 | ёмкость одного lane, МиБ |
| `workers` | usize | число io_uring-воркеров |
| `http_addr` | string | REST bind |
| `http_tls` | bool | HTTPS на `http_addr` |
| `smtp_addr` | string? | MX/приём |
| `smtps_addr` | string? | implicit TLS SMTP |
| `lmtp_addr` | string? | LMTP |
| `submission_addr` | string? | submission |
| `sync_addr` | string? | sync TCP |
| `token_ttl_hours` | u64 | TTL bearer-токенов (1..8760) |
| `outbound_enabled` | bool | включить исходящую очередь |
| `outbound_tls` | bool | opportunistic STARTTLS |
| `outbound_dir` | path? | очередь, по умолчанию рядом с `mail.tide` |
| `dsn_enabled` | bool | генерировать DSN |
| `mta_sts` | bool | проверять MTA-STS |
| `dane` | bool | проверять DANE TLSA (fail-closed) |
| `snapshot_interval_secs` | u64 | автоснапшоты (0 = выключить) |
| `report_dir` | path? | каталог DMARC/TLS-RPT отчётов |
| `dmarc_reports` | bool | формировать DMARC aggregate/failure отчёты |
| `tls_rpt` | bool | формировать TLS-RPT отчёты |
| `admin_token` | string? | доступ к `/v1/admin/*` |
| `cors_allowed_origins` | string[] | разрешённые Origin для CORS |
| `cors_allow_any` | bool | разрешить `Access-Control-Allow-Origin: *` |
| `admin_token_env` | string? | имя env-переменной с admin token |
| `rate_limit_enabled` | bool | включить rate limit |
| `http_requests_per_minute` | u32 | лимит HTTP-запросов на IP |
| `smtp_connections_per_minute` | u32 | лимит SMTP-соединений на IP |
| `smtp_commands_per_minute` | u32 | лимит SMTP-команд на IP |
| `smtp_auth_attempts_per_minute` | u32 | лимит попыток SMTP AUTH на IP (по умолчанию 10) |
| `sync_frames_per_minute` | u32 | лимит sync-кадров на IP |
| `auth_failures_before_lockout` | u32 | неудачных AUTH до блокировки |
| `auth_lockout_seconds` | u64 | длительность блокировки AUTH |
| `audit_log_enabled` | bool | запись audit log |
| `audit_log_path` | path? | файл audit log |
| `fencing_path` | path? | общий lock-файл для primary/replica; обязателен для auto promotion |
| `metrics_enabled` | bool | отдавать Prometheus `/metrics` (по умолчанию true) |
| `metrics_require_auth` | bool | требовать `X-Admin-Token`/Bearer admin token для `/metrics` (по умолчанию true) |
| `require_tls` | bool | запрещать plaintext AUTH/submission без TLS (по умолчанию true) |
| `allow_plaintext_sync` | bool | разрешить sync без TLS только для разработки (по умолчанию false) |
| `tls_handshake_timeout_secs` | u64 | таймаут TLS-accept/STARTTLS (1..300, по умолчанию 10) |
| `smtp_data_bytes_per_minute` | u32 | лимит байт DATA на IP в минуту (по умолчанию 64 МиБ) |

Конфиг загружается с `deny_unknown_fields`: неизвестный ключ — ошибка запуска. При первом создании `tide.toml` получает права `0600`; если существующий файл доступен группе/другим, при запуске выводится предупреждение. Валидируются адреса, уникальность listener-адресов, `workers` (1..1024), `token_ttl_hours`, `data_lanes`, дубли аккаунтов, `admin_token`/`replica.admin_token` (не короче 8 байт), placeholder-пароли (`change-me` и т.п.) и обязательные поля секций. CORS по умолчанию закрыт: заголовки `Access-Control-Allow-Origin`/`Access-Control-Allow-*` не отправляются; при открытом CORS добавляется `Vary: Origin`.

## `[tls]`

```toml
cert_path = "/etc/tide/fullchain.pem"
key_path = "/etc/tide/privkey.pem"
self_signed = false
```

Если пути не заданы и `self_signed = true`, генерируется самоподписанный сертификат для `hostname`.

## `[email_auth]`

```toml
enabled = true
reject_spf_fail = false
reject_dmarc_fail = false
```

Требует системный DNS resolver.

## `[blob]`

```toml
backend = "local" # или "s3"
bucket = "tide-mail"
region = "us-east-1"
endpoint = "https://s3.example.com"
access_key_id = "..."
secret_access_key = "..."
prefix = "blobs"
allow_http = false
```

## `[burl]`

```toml
imap_enabled = true
imap_hosts = ["imap.example.com"]
imap_user = "submit"
imap_password = "change-me"
imap_port = 993
imap_starttls = false
```

`imap_enabled = true` требует непустые `imap_hosts`, `imap_user` и `imap_password`.

## `[outbound]`

```toml
relay_host = "smtp.relay.example.com"
auth_user = "relay-user"
auth_password = "relay-password"
```

`AUTH LOGIN` выполняется только после успешного `STARTTLS`, повторного `EHLO` и проверки рекламы `AUTH`, и только для хоста, совпадающего с `relay_host` (smarthost); обычным MX-хостам получателей креды не отправляются. При заданных `auth_user`/`auth_password` `relay_host` обязателен; пара должна быть задана целиком, иначе конфиг не проходит валидацию.

## `[replica]`

```toml
primary_url = "https://mail-primary.example.com:8080"
# admin_token = "change-me"
poll_interval_ms = 1000
auto_promote = true
promote_after_secs = 30
fencing_path = "/shared/tide/primary.lock"
allow_http = false
replicate_blobs = true
```

Используется только при запуске `tide --replica`. `primary_url` обязателен, начинается с `http://` или `https://`; для `http://` нужен `allow_http = true`. `auto_promote` требует `fencing_path` (в `[replica]` или `[server]`). `admin_token` по умолчанию берётся из `server.admin_token`. Подробности — [replication.md](replication.md).

## `[antivirus]`

```toml
enabled = true
async_scan = false
quarantine_folder = "Quarantine"
infected_folder = "Virus"
clamav_addr = "127.0.0.1:3310"
# command = "clamdscan"
```

## `[spam]`

```toml
enabled = true
threshold = 5.0
reject_threshold = 15.0
dnsbl_zones = ["zen.spamhaus.org"]
external_command = "spamassassin"
```

`external_command` — доверенная команда администратора, без shell.

## `[dkim]`

```toml
domain = "example.com"
selector = "default"
private_key_path = "/etc/tide/dkim.key"
arc = true
arc_selector = "arc"
dkim2 = true
dkim2_selector = "dkim2"
```

Ключ читается RSA PKCS#1/PKCS#8 PEM; при изменении файла (mtime/размер) ключ перечитывается без рестарта. `arc` включает запечатывание ARC, `dkim2` — подписи DKIM2. Подписываются только письма, у которых RFC5322.From принадлежит `domain`.

## `[[accounts]]`

```toml
email = "alice@example.com"
password = "change-me"
name = "Alice"
```

Пароль хешируется Argon2id при старте; в памяти хранится только хеш. Placeholder-пароли (`change-me`, `changeme`, `password`) отклоняются валидацией конфига. При первом запуске `deploy/tide.toml`/`SAMPLE_CONFIG` не содержат активного аккаунта — его нужно раскомментировать и задать реальный пароль.

## Переменные окружения

Основная конфигурация — TOML, но admin token можно задать через `server.admin_token_env` (имя переменной окружения). Секреты рекомендуется монтировать файлами с правами `0600`; созданный автоматически `tide.toml` уже имеет `0600`.
