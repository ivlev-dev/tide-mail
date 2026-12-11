# Аудит безопасности

Дата: 2026-11-25. Аудит проведён по коду и конфигурации репозитория.

## Модель угроз

- Удалённый SMTP-клиент, отправляющий почту/команды.
- Удалённый HTTP-клиент с/без Bearer-токена.
- Внешний SMTP-сервер, принимающий исходящую почту.
- Локальный пользователь без прав на файл БД.
- Вредоносное письмо: MIME-бомба, header injection, path traversal, спам.

## Что сделано

### Аутентификация и доступ

- Пароли: Argon2id с солью.
- API: случайный UUID-токен (122 бита), TTL, отзыв при logout; refresh-токен живёт 30 дней, одноразовый и отзывается вместе с аккаунтом.
- Admin API: отдельный `X-Admin-Token`, сравнение constant-time.
- `account_id` в каждом запросе сверяется с аккаунтом токена.
- ACL папок: `READ=1`, `WRITE=2`, `MANAGE=4`; shared-папки доступны только по явному гранту, cross-account доступ без ACL запрещён.
- SMTP submission: AUTH PLAIN/LOGIN, при настроенном TLS — только после STARTTLS.
- SMTP relay: inbound запрещает внешних получателей; submission — только при `outbound_enabled`.

### Транспорт

- SMTP STARTTLS и implicit TLS 465.
- HTTPS API при `http_tls = true`.
- Sync TLS с ALPN.
- Rustls, WebPKI-проверка сертификатов; self-signed только для dev.
- MTA-STS enforce + DANE TLSA (usage 2/3, selector 0/1, matching 0/1/2).

### Данные

- Один файл БД защищён `flock`; конкурентные процессы не откроют.
- CRC32C на заголовках, записях, батчах и снапшотах.
- `RWF_DSYNC` до подтверждения записи.
- Восстановление отбрасывает torn tail, не теряя подтверждённые батчи.
- `memmap` + bounds checks; `unsafe` изолирован в `tide-store`.
- Snapshot/compaction не меняют offset до atomic rename.

### Ввод

- SMTP: лимиты размера сообщения/строки/получателей, dot-stuffing, отклонение неизвестных команд.
- HTTP: лимит заголовков 64 КиБ, тела 64 МиБ.
- Вложения: лимит 64 МиБ, sanitization `Content-Type`/`filename`, запрет CRLF в заголовках.
- MIME парсится `mail-parser`, который не паникует на повреждённом вводе.
- Вложения: blob-store с SHA-256 ID, проверка 64-hex, atomic rename; ClamAV INSTREAM/external scan до сохранения.
- Спам: правила, DNSBL, external command без shell.
- SPF/DKIM/DMARC проверяются до сохранения; политики reject настраиваются.

## Найденные остаточные риски

| Риск | Уровень | Статус |
|---|---|---|
| Rate limit на SMTP/HTTP/API/sync | высокий | реализовано (sliding window по IP) |
| Блокировка после серии неудачных AUTH | средний | реализовано (per IP+account) |
| Bearer/refresh-токены только в памяти | средний | by design; refresh одноразовый, 30 дней, сбрасывается при рестарте |
| CORS по умолчанию закрыт | низкий/средний | по умолчанию `null`; задать `cors_allowed_origins` или `cors_allow_any` |
| `http_tls` по умолчанию false | высокий в production | включить или reverse proxy |
| Нет шифрования БД at rest | средний | LUKS/ФС-шифрование |
| DANE fail-closed при DNS-ошибке | средний | реализовано (ошибка TLSA прекращает доставку) |
| External spam command — доверенный ввод | средний | только admin-конфиг |
| Карантин заражённых писем | низкий | реализовано (`quarantine_folder`, `infected_folder`) |
| DSN не имеет rate limit | низкий | мониторить |
| Admin token из env | средний | `admin_token_env`, права 0600 на конфиг |
| Audit log действий администратора и AUTH | средний | реализовано (JSONL) |

## Рекомендации перед production

1. Включить `http_tls` и реальный сертификат.
2. Поставить reverse proxy с WAF и внешним rate limit.
3. Если нужен браузерный клиент — открыть только конкретные Origin в CORS.
4. Включить `email_auth`, `mta_sts`, `dane`, `spam`.
5. Закрыть 25/587/465/8080/9093 firewall-политикой; sync только для доверенных сетей.
6. Права `0600` на `mail.tide`, DKIM-ключ, `tide.toml`.
7. Настроить backup и мониторинг ошибок `outbound`.
8. Периодически проверять карантин и обновления антивирусных баз.
