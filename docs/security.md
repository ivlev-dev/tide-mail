# Аудит безопасности

Дата обновления: 2026-12-30 (после исправлений аудита `docs/audit-2026-12.md`).

## Модель угроз

- Удалённый SMTP-клиент, отправляющий почту/команды.
- Удалённый HTTP-клиент с/без Bearer-токена.
- Внешний SMTP-сервер, принимающий исходящую почту.
- Локальный пользователь без прав на файл БД.
- Вредоносное письмо: MIME-бомба, header injection, path traversal, спам.

## Что сделано

### Аутентификация и доступ

- Пароли: Argon2id с солью; для неизвестного аккаунта выполняется фиктивная Argon2-проверка (снижение user enumeration по таймингу).
- API: случайный UUID-токен (122 бита), TTL, отзыв при logout; refresh-токен живёт 30 дней, одноразовый и отзывается вместе с аккаунтом. Лимиты: 1024 токена на аккаунт, 4096 всего, с очисткой истёкших и вытеснением старейших.
- Лимиты полей auth-запросов до любых операций: `account_id` ≤ 254, `password` ≤ 1024, `refresh_token` ≤ 128, `device_id` ≤ 128, `device_name` ≤ 256; `RateLimiter`/`AuthGuard` ограничены 4096 ключами с LRU/очисткой.
- Admin API: отдельный `X-Admin-Token` (≥ 8 байт, без placeholder-значений), сравнение constant-time по SHA-256; мутирующие admin-эндпоинты только `POST`; `/v1/admin/replica/read` ограничен 16 МиБ и проверяет generation.
- `account_id` в каждом запросе сверяется с аккаунтом токена.
- ACL папок: `READ=1`, `WRITE=2`, `MANAGE=4`; `grantee` валидируется (≤254, без control/NUL); запрет self-grant для не-владельца и выдача только подмножества собственных прав; move валидирует существование и `WRITE` целевой папки; ACL удаляются/переносятся вместе с папкой.
- SMTP submission: AUTH PLAIN/LOGIN, при настроенном TLS — только после STARTTLS; `require_tls` по умолчанию запрещает plaintext AUTH/submission; синхронизация plaintext только с `allow_plaintext_sync = true` (dev).
- SMTP relay: inbound запрещает внешних получателей; submission — только при `outbound_enabled`; RFC5322.From на submission должен совпадать с аутентифицированным аккаунтом; inbound/SMTPS/LMTP не рекламируют AUTH, LMTP не рекламирует STARTTLS.

### Транспорт и почтовая аутентификация

- SMTP STARTTLS и implicit TLS 465; HTTPS API при `http_tls = true`; Sync TLS с ALPN; TLS-accept/STARTTLS-handshake ограничены таймаутом (`tls_handshake_timeout_secs`).
- Rustls, WebPKI-проверка сертификатов; self-signed только для dev (валидация запрещает `self_signed=true` без `http_tls` на не-loopback адресе).
- MTA-STS enforce: загрузка только по HTTPS без редиректов/прокси, проверка адресов через `blocked_ip`, обязательна `version: STSv1`; доставка в enforce разрешена только на MX из политики.
- DANE TLSA (usage 2/3, selector 0/1, matching 0/1/2): lookup выполняется по `_25._tcp.<mx_host>`, fail-closed при ошибках. Системный resolver не валидирует DNSSEC — при `dane = true` выводится предупреждение, для реальной защиты нужен DNSSEC-валидирующий resolver.
- SPF/DKIM/DMARC/ARC/DKIM2 проверяются до сохранения (при `email_auth.enabled` и успешной инициализации; ошибка инициализации теперь fail-fast). Null-sender `MAIL FROM:<>` использует HELO-домен для SPF/DMARC; применяется эффективная политика `p/sp/np/t`; `pct` берётся из применённой записи и выбирается CSPRNG; `TempError`/`PermError` при `reject_*` дают 451/550.
- Outbound DKIM/DKIM2/ARC подписывают только `From` своего домена; ошибки подписи фатальны. DKIM PEM перечитывается при изменении файла.
- Outbound AUTH LOGIN отправляется только на явно настроенный `outbound.relay_host`, после STARTTLS, повторного EHLO и проверки рекламы AUTH.
- Outbound MX/A/AAAA и MTA-STS/BURL проверяются на private/loopback/link-local/reserved/transition диапазоны; число MX/адресов ограничено. Исходящая доставка к blocked IP прекращается.
- DMARC/TLS-RPT: заголовки отчётов/DSN санитизируются от CR/LF/control; TLS-RPT success фиксируется после завершения handshake/проверки сертификата; `mailto:` нормализуется; policy-type `tlsa` для DANE. HTML-тела писем санитизируются allowlist-фильтром (`ammonia`).

### Данные и ввод

- Один файл БД защищён `flock`; конкурентные процессы не откроют. Файлы БД/blob/outbound/audit/отчётов создаются с правами `0600`, каталоги `0700`; при старте проверяются права `tide.toml` (предупреждение).
- CRC32C на заголовках, записях, батчах, футерах и снапшотах; `decode_record_at` проверяет footer/batch CRC; lane header дублирован (A/B с generation); `replay_lane` различает torn tail и повреждение; повреждённый снапшот индекса откатывается на полный replay data lane.
- `RWF_DSYNC` до подтверждения записи; fsync родительских каталогов для blob/БД; blob проверяет SHA-256 при чтении/записи; `valid_id` во всех публичных методах; GC не гоняется с `prepare_blobbed`.
- `memmap` + bounds checks; `unsafe` в основном изолирован в `tide-store` (и `libc::flock` в `replication.rs`). `compact()` ждёт apply-barrier; отмена задачи/сбой не создаёт пропуск `seq`; apply восстанавливает gap из lane.
- Snapshot/compaction не меняют offset до atomic rename; компакция батчит письма по 8 МиБ.
- SMTP: лимиты размера сообщения/строки/получателей, отказ `RCPT TO:<>`, dot-stuffing, отклонение неизвестных команд, байтовый DATA rate-limit; rate limit и lockout персистентно ограничены по размеру.
- HTTP: строгий парсер — отклоняются дублирующийся/невалидный `Content-Length`, `CL+TE`, неподдерживаемые/дублирующиеся `Transfer-Encoding`; chunked-трейлеры и число чанков ограничены; при ошибке соединение закрывается. Лимиты embedding/строк поиска; поиск в blocking-пуле.
- Вложения: лимит 64 МиБ, sanitization `Content-Type`/`filename`, запрет CRLF в заголовках; MIME парсится `mail-parser`; паники на non-ASCII в SMTP-командах и сниппетах устранены.
- Вложения: blob-store с SHA-256 ID, проверка 64-hex, atomic rename + fsync каталога; ClamAV INSTREAM/external scan до сохранения (синхронно) или в `Quarantine` (async; clean → INBOX/Junk, unavailable остаётся в карантине, переполнение очереди → 451).
- Спам: правила, DNSBL (ошибки DNS не кешируются как «не в списке»), external command без shell и с таймаутом до записи stdin. Submission не проходит спам-фильтр (осознанно).
- MIME/HTML: активный HTML (script/event handlers/javascript: URL) вырезается санитайзером.

## Остаточные риски

| Риск | Уровень | Статус |
|---|---|---|
| `http_tls` по умолчанию false | высокий в production | включить `http_tls` или reverse proxy; `require_tls` защищает SMTP/sync |
| Нет шифрования БД at rest | средний | LUKS/ФС-шифрование |
| DANE без DNSSEC-валидации resolver | средний | нужен DNSSEC-валидирующий resolver; предупреждение при старте |
| Токены/refresh-токены только в памяти | средний | by design; refresh одноразовый, 30 дней, сбрасывается при рестарте |
| Нет квот пользователя/диска и retention | высокий для multi-tenant | добавить квоты/disk guard; сейчас лимиты только на уровне SMTP/HTTP/очередей |
| Отправка SMTP/HTTP не полностью транзакционна | средний | preflight outbound и лимиты получателей/очереди сделаны; при сбое между enqueue и локальной записью возможны дубли/частичная отправка |
| Sync HTTP-WATCH использует polling в blocking-пуле | средний | таймаут/перепроверка токена есть; вынести в событийную модель (TODO) |
| Аудит/метрики: `/ready` проверяет БД/apply, но не outbound/AV | низкий | расширять проверки по мере эксплуатации |
| Placeholder-пароли/короткие токены | низкий | отклоняются валидацией конфига |

## Рекомендации перед production

1. Включить `http_tls`/реальный сертификат и `require_tls`; sync — только по TLS.
2. Поставить reverse proxy с WAF и внешним rate limit.
3. Если нужен браузерный клиент — открыть только конкретные Origin в CORS.
4. Включить `email_auth` (с `reject_*`), `mta_sts`, `dane` (с DNSSEC-resolver), `spam`, `antivirus` (sync или корректный quarantine).
5. Закрыть 25/587/465/8080/9093 firewall-политикой; sync только для доверенных сетей.
6. Права `0600` на `mail.tide`, DKIM-ключ, `tide.toml`, `blob_dir` (проверяются/создаются автоматически для новых файлов).
7. Настроить backup/restore, мониторинг `/ready`, метрик и ошибок `outbound`.
8. Периодически проверять карантин и обновления антивирусных баз.
