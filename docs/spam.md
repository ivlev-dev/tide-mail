# Spam filters

`tide-spam` — pluggable engine. Фильтр реализует `SpamFilter` и возвращает `SpamVerdict { score, rules, reject }`.

## Встроенные фильтры

### RuleFilter

Эвристики:

- SPF/DKIM/DMARC fail;
- спам-слова (`winner`, `casino`, `wire transfer`, …) в subject и тексте, включая текст, извлечённый из HTML;
- ALL CAPS subject;
- много ссылок (из text и HTML, без двойного счёта);
- только HTML (`html_only`);
- null sender;
- большое сообщение.

### DnsblFilter

Проверяет IPv4-адрес клиента в DNSBL-зонах (например `zen.spamhaus.org`). Loopback, private, link-local, multicast и IPv6 пропускаются. Запрос считается листингом только при A-ответе в `127.0.0.0/8`; TXT-причина добавляется в правило. Есть кеш на процесс и таймауты на A/TXT-запросы; ошибка/таймаут DNS не кешируется как «не в списке» и не считается листингом.

### ExternalFilter

Запускает внешний бинарник (SpamAssassin, rspamd-клиент) с сообщением на stdin; запись stdin идёт в отдельном потоке с общим таймаутом 60 с (зависший процесс не блокирует вызывающий поток). Разбирает:

- `X-Spam-Flag: Yes` → +5, только если нет `X-Spam-Score`;
- `X-Spam-Score: N` → +N (приоритетный источник, без двойного счёта).

Команда задаётся строкой с поддержкой кавычек, без shell. Это доверенная конфигурация администратора. Ошибки spawn, ненулевой exit status и таймаут дают нейтральный вердикт и логируются.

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
