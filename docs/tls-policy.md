# MTA-STS и DANE

Обе политики применяются только к исходящей доставке.

## MTA-STS

1. Запрос `TXT _mta-sts.<domain>`.
2. Если есть `v=STSv1`, загружается `https://mta-sts.<domain>/.well-known/mta-sts.txt` (timeout 8s).
3. Политика кешируется на диске и в памяти на `min(max_age, 24h)`.
4. `mode: enforce` требует TLS и MX-хост из списка `mx:`; wildcard `*.example.com` совпадает ровно с одним label.
5. `mode: testing` не блокирует доставку, `mode: none` игнорируется.
6. Кеш переживает рестарт: политика читается из дискового кеша рядом с `mail.tide` (`mta-sts/`) и проверяется по `expires_at`.

Если TXT-запрос не удался, политика считается отсутствующей. Если TXT есть, а HTTPS-загрузка не удалась, доставка отклоняется (fail closed). Ошибка попадает в TLS-RPT как `sts-policy-fetch-error`.

## DANE

1. Для MX-хоста выполняется TLSA lookup `_25._tcp.<mx_host>`.
2. Поддерживаются `usage=2` (DANE-TA) и `usage=3` (DANE-EE), `selector=0/1`, `matching=0/1/2` (полный сертификат, SHA-256, SHA-512).
3. Для `selector=1` хешируется SubjectPublicKeyInfo, для `selector=0` — весь сертификат.
4. Если TLSA-записи есть, используется собственный `ServerCertVerifier`: сертификат принимается только при совпадении. Для DANE-TA дополнительно валидируется цепь через WebPKI с найденным trust anchor.
5. Если TLSA-записей нет, применяется обычная WebPKI-проверка.
6. Если TLSA lookup завершился ошибкой (включая NXDOMAIN), доставка прекращается. Это fail-closed, а не fail-open.

## Конфигурация

```toml
[server]
mta_sts = true
dane = false
outbound_tls = true
```

## Ограничения

- Нет MTA-STS для входящей почты (политика применяется отправителем).
- Кеш MTA-STS дисковый и в памяти; для загрузки нужен доступ к HTTPS.
- DANE требует, чтобы сервер предлагал STARTTLS; иначе доставка отклоняется.
