# Spam filters

`tide-spam` — pluggable engine. Фильтр реализует `SpamFilter` и возвращает `SpamVerdict { score, rules, reject }`.

## Встроенные фильтры

### RuleFilter

Эвристики:

- SPF/DKIM/DMARC fail;
- спам-слова (`winner`, `casino`, `wire transfer`, …);
- ALL CAPS subject;
- много ссылок;
- только HTML (`html_only`; keyword-правила при этом смотрят text-body, а не HTML);
- null sender;
- большое сообщение.

### DnsblFilter

Проверяет IPv4-адрес клиента в DNSBL-зонах (например `zen.spamhaus.org`). Loopback пропускается. Каждый listing даёт +5. IPv6-адреса и private-диапазоны отдельно не преобразуются в DNSBL-запрос.

### ExternalFilter

Запускает внешний бинарник (SpamAssassin, rspamd-клиент) с сообщением на stdin и разбирает:

- `X-Spam-Flag: Yes` → +5;
- `X-Spam-Score: N` → +N.

Оба признака складываются, если команда печатает и флаг, и score. Команда задаётся строкой, без shell. Это доверенная конфигурация администратора. stdin пишется целиком, но не закрывается явно до ожидания: команда должна завершиться сама, иначе срабатывает таймаут 60 секунд.

## Конфигурация

```toml
[spam]
enabled = true
threshold = 5.0
reject_threshold = 15.0
dnsbl_zones = ["zen.spamhaus.org"]
external_command = "spamassassin"
```

- `score >= threshold` → папка `Junk`.
- `score >= reject_threshold` → SMTP `550 5.7.1`.
- Заголовки `X-Spam-*` добавляются до сохранения.

## Порядок обработки

1. SPF/DKIM/DMARC (`email_auth`), если включены.
2. Spam engine.
3. `Junk` или `INBOX`.
4. Индексация и store.

Spam-проверка выполняется в blocking-пуле, чтобы DNSBL/external command не блокировали io_uring runtime.
