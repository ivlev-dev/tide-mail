# RFC coverage

Ниже — фактическое покрытие, а не маркетинг. `Full` — реализовано и покрыто тестами, `Partial` — реализовано частично, `No` — отсутствует. IMAP не поддерживается; JMAP сейчас не поддерживается, JMAP-совместимый шлюз — только roadmap. Tide Mail использует собственный sync-протокол.

## SMTP

| RFC | Тема | Статус |
|---|---|---|
| RFC 5321 | SMTP | Full |
| RFC 5321 §4.4 | Trace `Received` | Full |
| RFC 5321 §4.5.4.1 | `Received` loop limit | Full |
| RFC 1870 | `SIZE` | Partial (входящий; outbound отправляет `SIZE=` при поддержке сервером) |
| RFC 6152 | `8BITMIME` | Full |
| RFC 6531/6532 | `SMTPUTF8` | Full |
| RFC 2920 | `PIPELINING` | Partial (только рекламируется) |
| RFC 3030 | `CHUNKING`/`BDAT` | Full |
| RFC 3030 | `BINARYMIME` | Full |
| RFC 3461 | DSN-параметры `RET`, `ENVID`, `NOTIFY`, `ORCPT` | Full |
| RFC 3464 | Формат DSN | Partial (генерация; входящий DSN не разбирается структурно) |
| RFC 4954 | AUTH, initial response, cancel | Full |
| RFC 3207 | STARTTLS | Full |
| RFC 6409 | Submission | Full |
| RFC 8689 | `REQUIRETLS` | Full |
| RFC 2033 | LMTP | Full |
| RFC 4468 | `BURL` | Full |
| RFC 4865 | `FUTURERELEASE` | Partial (параметр принимается и передаётся в outbound; локальная доставка не удерживается) |
| RFC 2852 | `DELIVERBY` | Partial (параметр принимается и передаётся в outbound; локальная доставка не применяет дедлайн) |
| RFC 5321 §4.1.4 | Source routes | Full |
| RFC 5321 §4.1.3 | Address literals | Full |
| RFC 5321 §4.1.2 | IDNA-домены | Full |

Что именно Partial:

- **RFC 5321**: основной протокол, source-route stripping и address rewriting на входе; устаревшие `EXPN`/`ETRN`/`TURN` явно отклоняются с `502 5.5.1`.
- **SIZE**: сервер объявляет `SIZE` и проверяет `MAIL FROM ... SIZE=`; outbound добавляет `SIZE=` при поддержке сервером, но не учитывает лимит получателя заранее.
- **PIPELINING**: capability рекламируется в EHLO, но конвейерная обработка команд не реализована; сервер отвечает на команды последовательно.
- **SMTPUTF8**: UTF-8 адреса, IDNA и NFC-нормализация local-part работают; outbound добавляет `SMTPUTF8`, а при его отсутствии перекодирует заголовки в RFC 2047 encoded-words. Non-ASCII envelope отклоняется без SMTPUTF8.
- **BINARYMIME**: входящий `BODY=BINARYMIME` принимается только через `BDAT`, outbound использует `BDAT`, если сервер объявил `CHUNKING`, и `BODY=BINARYMIME` для бинарных тел.
- **REQUIRETLS**: флаг принимается, сохраняется в очереди, запрещает plaintext/STARTTLS-fallback и передаётся дальше.
- **DSN format**: multipart/report, `message/delivery-status`, `Original-Recipient`, `Original-Envelope-Id`, `RET=FULL`, `Arrival-Date`, `Last-Attempt-Date`, `Remote-MTA`, `Final-Log-ID`, `Will-Retry-Until`, `Deliver-By-Date` и `Future-Release-Request` есть. Входящие DSN обрабатываются как обычный MIME без структурного разбора bounce-полей.
- **FUTURERELEASE**: `HOLDFOR=<секунды>` и `HOLDUNTIL=<RFC 3339 UTC>`, EHLO объявляет максимум, проверяется конфликт с `DELIVERBY`; удержание применяется только к outbound-очереди, локальная доставка выполняется сразу.
- **DELIVERBY**: `BY=<секунды>;<R|N>`, `R` прекращает попытки и шлёт failure DSN `5.4.7`, `N` шлёт delayed DSN `4.4.7` и продолжает попытки; параметр передаётся дальше с оставшимся временем. Для локальной доставки дедлайн не применяется.
- **Source routes**: входящий source route отбрасывается при валидации адреса.
- **BURL**: команда `BURL <url> [LAST]` только для submission. Поддерживаются `https://`, `imap://` с `UID` и `imap://` с `URLAUTH` через `URLFETCH`; allowlist хостов и TLS обязательны.

BURL `https://` защищён от SSRF: только HTTPS, запрет private/loopback/link-local/reserved/transition адресов, запрет редиректов, лимит размера. BURL `imap://` работает через внутренний IMAP-клиент с TLS/STARTTLS, allowlist хостов, фиксированным портом, лимитом литерала до аллокации и connect/read timeout.

## Аутентификация почты

| RFC | Тема | Статус |
|---|---|---|
| RFC 7208 | SPF | Full (mail-auth) |
| RFC 6376 | DKIM | Full (mail-auth) |
| RFC 7489/9989 | DMARC | Full (mail-auth) |
| RFC 8601 | Authentication-Results | Full |
| RFC 8461 | MTA-STS | Partial (enforce/fetch защищены; нет полного покрытия edge-кейсов) |
| RFC 7672 | DANE | Partial (lookup `_25._tcp`, fail-closed; требуется DNSSEC-валидирующий resolver) |
| RFC 8460 | TLS-RPT | Partial (success после handshake, `tlsa` policy-type; не все поля/кейсы) |
| RFC 8617 | ARC | Full |
| DKIM2 | draft | Full |

Что именно Partial:

- **MTA-STS**: enforce (доставка только на MX из политики), загрузка только HTTPS без редиректов/прокси с проверкой адресов, обязательная `version: STSv1`, дисковый кеш с `max_age`; ошибка TXT/HTTP-загрузки политики попадает в TLS-RPT как `sts-policy-fetch-error`.
- **DANE**: TLSA lookup `_25._tcp.<mx>` usage 2 и 3, selector 0/1, matching 0/1/2 (SHA-512 включён); fail-closed при ошибках/NXDOMAIN; для DANE-TA дополнительно валидируется цепь через WebPKI с найденным trust anchor. **Ограничение:** системный resolver не валидирует DNSSEC, нужен внешний DNSSEC-валидирующий resolver.
- **TLS-RPT**: success фиксируется после завершения handshake/проверки сертификата; отчёт содержит `sending-mta-ip`, `receiving-mx-hostname`, `failure-reason-code`; `mailto:` нормализуется; policy-type `tlsa` для DANE; отдельные поля/кейсы (policy_string) могут быть пустыми.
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
- JMAP — не поддерживается; JMAP-совместимый шлюз не реализован и остаётся в roadmap.
- ManageSieve — нет.
- CalDAV/CardDAV — нет.
- S/MIME, OpenPGP — нет.
- Собственный sync-протокол — есть.

## Приоритеты для следующего RFC-покрытия

1. JMAP-совместимый шлюз — roadmap, сейчас не реализован. Потоковая репликация реализована. IMAP не планируется. Есть собственный sync-протокол (версия 2, курсор с epoch).
