# RFC coverage

Ниже — фактическое покрытие, а не маркетинг. `Full` — реализовано и покрыто тестами, `Partial` — реализовано частично, `No` — отсутствует. IMAP и JMAP не планируются: Tide Mail использует собственный sync-протокол.

## SMTP

| RFC | Тема | Статус |
|---|---|---|
| RFC 5321 | SMTP | Partial |
| RFC 5321 §4.4 | Trace `Received` | Full |
| RFC 5321 §4.5.4.1 | `Received` loop limit | Full |
| RFC 1870 | `SIZE` | Full |
| RFC 6152 | `8BITMIME` | Full |
| RFC 6531/6532 | `SMTPUTF8` | Partial |
| RFC 2920 | `PIPELINING` | Full |
| RFC 3030 | `CHUNKING`/`BDAT` | Full |
| RFC 3030 | `BINARYMIME` | Full |
| RFC 3461 | DSN-параметры `RET`, `ENVID`, `NOTIFY`, `ORCPT` | Full |
| RFC 3464 | Формат DSN | Full |
| RFC 4954 | AUTH, initial response, cancel | Full |
| RFC 3207 | STARTTLS | Full |
| RFC 6409 | Submission | Full |
| RFC 8689 | `REQUIRETLS` | Full |
| RFC 2033 | LMTP | Full |
| RFC 4468 | `BURL` | Partial |
| RFC 4865 | `FUTURERELEASE` | Full |
| RFC 2852 | `DELIVERBY` | Full |
| RFC 5321 §4.1.4 | Source routes | Partial |
| RFC 5321 §4.1.3 | Address literals | Full |
| RFC 5321 §4.1.2 | IDNA-домены | Full |

Что именно Partial:

- **RFC 5321**: основной протокол есть; нет части необязательных расширений и полного address rewriting.
- **SMTPUTF8**: UTF-8 адреса, IDNA и NFC-нормализация local-part работают; outbound добавляет `SMTPUTF8` и отклоняет доставку серверу без SMTPUTF8 вместо RFC 2047 downgrade заголовков.
- **BINARYMIME**: входящий `BODY=BINARYMIME` принимается только через `BDAT`, outbound использует `BDAT`, если сервер объявил `CHUNKING`, и `BODY=BINARYMIME` для бинарных тел.
- **REQUIRETLS**: флаг принимается, сохраняется в очереди, запрещает plaintext/STARTTLS-fallback и передаётся дальше.
- **DSN format**: multipart/report, `message/delivery-status`, `Original-Recipient`, `Original-Envelope-Id`, `RET=FULL`, `Arrival-Date`, `Last-Attempt-Date`, `Remote-MTA`, `Final-Log-ID`, `Will-Retry-Until`, `Deliver-By-Date` и `Future-Release-Request` есть.
- **FUTURERELEASE**: `HOLDFOR=<секунды>` и `HOLDUNTIL=<RFC 3339 UTC>`, EHLO объявляет максимум, проверяется конфликт с `DELIVERBY`.
- **DELIVERBY**: `BY=<секунды>;<R|N>`, `R` прекращает попытки и шлёт failure DSN `5.4.7`, `N` шлёт delayed DSN `4.4.7` и продолжает попытки; параметр передаётся дальше с оставшимся временем.
- **Source routes**: входящий source route отбрасывается при валидации адреса.
- **BURL**: команда `BURL <url> [LAST]` только для submission. Поддерживаются `https://` и базовые `imap://` URL с доверенным хостом из `[burl]`; `URLAUTH` и `imap://` без UID отклоняются. Это не полный RFC 4468: нет `URLFETCH`/`URLAUTH`.

BURL `https://` защищён от SSRF: только HTTPS, запрет приватных адресов и редиректов. BURL `imap://` работает через внутренний IMAP-клиент с STARTTLS/implicit TLS и allowlist хостов.

## Аутентификация почты

| RFC | Тема | Статус |
|---|---|---|
| RFC 7208 | SPF | Full (mail-auth) |
| RFC 6376 | DKIM | Full (mail-auth) |
| RFC 7489/9989 | DMARC | Full (mail-auth) |
| RFC 8601 | Authentication-Results | Full |
| RFC 8461 | MTA-STS | Full |
| RFC 7672 | DANE | Full |
| RFC 8460 | TLS-RPT | Full |
| RFC 8617 | ARC | Partial |
| DKIM2 | draft | Partial |

Что именно Partial:

- **MTA-STS**: enforce, загрузка политики, reporting через TLS-RPT, дисковый кеш с учётом `max_age`; ошибка TXT/HTTP-загрузки политики попадает в TLS-RPT как `sts-policy-fetch-error`.
- **DANE**: TLSA usage 2 и 3, selector 0/1, matching 0/1/2 (SHA-512 включён); для DANE-TA дополнительно валидируется цепь через WebPKI с найденным trust anchor.
- **TLS-RPT**: учитываются успешные TLS-сессии и сбои, включая MTA-STS; отчёт содержит `sending-mta-ip`, `receiving-mx-hostname`, `failure-reason-code` и агрегированные счётчики.
- **ARC**: проверка входящих цепей и запечатывание следующего сета (`i=n+1`) при валидной цепи.
- **DKIM2**: проверка входящих подписей, участие в DMARC, продолжение цепочки для своего домена и подпись новых сообщений.

## DMARC reporting

| RFC | Тема | Статус |
|---|---|---|
| RFC 7489/9990 | Aggregate reports (`rua`) | Full |
| RFC 6591/9991 | Failure reports (`ruf`) | Full |
| RFC 8460 | TLS-RPT reports | Partial |

- Aggregate-отчёты накапливаются в `dmarc.jsonl`, раз в час группируются по домену и `rua`, формируются XML и отправляются через outbound-очередь.
- Failure-отчёты формируются сразу при DMARC-неудаче, если в записи есть `ruf`.
- TLS-отчёты накапливаются в `tlsrpt.jsonl` и отправляются как `application/tlsrpt+json`.
- Отчёты сохраняются в `report_dir` (по умолчанию `reports` рядом с файлом БД).
- Внешние `rua`/`ruf` проверяются через `<policy-domain>._report._dmarc.<destination>`, включая override-адреса.
- `pct` применяется к политике; исключённые сообщения помечаются `<reason><type>sampled_out</type></reason>`, `reject` вне выборки трактуется как `quarantine`.

## MIME и сообщения

| RFC | Тема | Статус |
|---|---|---|
| RFC 5322 | Формат сообщения | Full (mail-parser) |
| RFC 2045/2046 | MIME | Full (mail-parser) |
| RFC 2047 | Encoded words | Full (mail-parser) |
| RFC 2231 | MIME parameters | Full (mail-parser) |
| RFC 3464 | DSN body | Partial |
| RFC 3834 | Auto-Submitted | Full |

## Не SMTP

- IMAP4rev1/rev2 — не поддерживается осознанно.
- JMAP — не поддерживается осознанно.
- ManageSieve — нет.
- CalDAV/CardDAV — нет.
- S/MIME, OpenPGP — нет.
- Собственный sync-протокол — есть.

## Приоритеты для следующего RFC-покрытия

1. `URLAUTH`/`URLFETCH` для полного RFC 4468.
2. RFC 2047 downgrade заголовков для серверов без SMTPUTF8.
3. Полный ARC/DKIM2 chain validation.
4. Хранение и фильтрация `Auto-Submitted` в доменной модели.
