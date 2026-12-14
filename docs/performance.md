# Аудит производительности

## Методика

`crates/tide-store/examples/bench.rs`:

- 5 000 писем, тело ~1 КиБ, 8 data-lane по 64 МиБ;
- release build;
- append через `Db::append_message_blocking` (durable `RWF_DSYNC`);
- 100 поисков по `invoice` с лимитом 50;
- snapshot (`flush`) и повторное открытие.

Запуск:

```bash
cargo run --release -p tide-store --example bench
```

## Результат на тестовой машине

```text
messages=5000 append=135ms (37069/s) snapshot=21ms search100=12.4ms hits=5000 reopen=9.2ms
same-account concurrent messages=16000 append=125ms (128246/s) apply_pending=16000
multi-account concurrent messages=16000 append=127ms (126085/s)
```

| Метрика | Значение |
|---|---|
| durable append, один поток | ~37 000 msg/s |
| group commit, same account | ~128 000 msg/s |
| group commit, 8 accounts | ~126 000 msg/s |
| snapshot 5k | ~21 мс |
| поиск, 100 запросов | ~12 мс |
| reopen со снапшотом | ~9 мс |

Цифры зависят от диска: `RWF_DSYNC` упирается в fsync/кэш накопителя. На NVMe результаты выше, на HDD — ниже.

## Найденные и исправленные проблемы

1. **O(N²) поиск.** IDF для каждого термина пересчитывался для каждого кандидата; `tf()` линейно сканировал posting list. IDF считается один раз, `tf()` использует binary search. 100 запросов: ~98.6 с → ~1.3 с.
2. **Лишние аллокации поиска.** Раньше для всех кандидатов клонировались строки и строились `SearchHit`; теперь скоринг хранит только `(doc_id, score, date)`, top-k выбирается `select_nth_unstable_by`, объекты и сниппеты строятся только для страницы. 100 запросов: ~1.3 с → ~0.13 с (~8x).
3. **Двойной decode при записи.** `append_message` больше не декодирует только что закодированное сообщение повторно.
4. **HTTP keep-alive.** Соединение переиспользуется для нескольких запросов вместо одного; для API это даёт кратный рост при последовательных запросах.
5. **Snapshot без checkpoint.** Индекс пересобирался с нуля; теперь manifest + replay хвоста, reopen 18 мс.
6. **Lane-sharded append.** Нет глобального WAL/fsync; разные аккаунты пишутся параллельно.
7. **Group commit внутри lane.** Один `RWF_DSYNC` на пачку до 64 батчей/8 МиБ; разные lane коммитят независимо.
8. **Отдельный apply-поток.** Индекс/каталог/change log обновляются вне I/O-потока, с переупорядочиванием по `seq`.
9. **Bulk append.** `append_messages` группирует письма в батчи до 1000 записей — для импорта.
10. **Postings sharding.** 16 шардов по хешу терма; поиск по кандидатам >=4096 выполняется через rayon параллельно.
11. **Account-sharded index.** 16 account-шардов; глобальный поиск идёт по шардам параллельно.
12. **Blob-store.** Вложения вынесены из payload, дедуплицируются по SHA-256.
13. **Stopwords/HashSet.** Линейный поиск по списку стоп-слов заменён на HashSet, ASCII-токены не проходят Unicode-lowercase.
14. **API stats без клонирования.** `account_stats` больше не копирует тела всех писем аккаунта при каждом list/mailboxes.
15. **io_uring WRITEV + RWF_DSYNC.** Группа батчей lane пишется через `IORING_OP_WRITEV`; при недоступности io_uring используется `pwritev2` с теми же флагами.
16. **Кэш поисковых запросов.** 128 запросов на account-шард и 512 для глобальных запросов с инвалидацией по версии; повторные запросы ~20 мкс.
17. **ahash.** Postings и `by_id` переведены на `AHashMap` для более быстрого хеширования терминов.
19. **Без промежуточного буфера батча.** `encode_batch` пишет records прямо в итоговый буфер; убраны `records_buf` и копия.
20. **Без копии payload.** `encode_record` не клонирует payload, если zstd не применяется.
21. **writev вместо склейки.** Lane-группа пишется одним `IORING_OP_WRITEV` по iovec, без сборки общего `Vec`; fallback — `pwritev2`.
22. **Шардированный apply.** До 8 воркеров; токенизация вынесена из-под `catalog`/`changes` write-lock.
23. **Локатор id → shard.** `ShardedIndex` больше не перебирает 16 шардов на get/update/delete.
24. **Snapshot-чанки по ссылкам.** При открытии чанки не клонируются; snapshot-поля перемещаются.
25. **Compaction пачками.** 100 сообщений на `append_messages_with_blobs`, один fsync на пачку; папки, ACL и эмбеддинги сохраняются.
26. **Outbound scheduler.** Delayed/retry через min-heap без `sleep` и потока на письмо; 4 worker’а.
27. **Общий Tokio runtime.** DNS/email-auth больше не создают runtime на каждое письмо.
28. **Кэш DKIM-файла.** PEM читается с диска один раз.
29. **Auto-Submitted/DSN.** `is_dsn` без 8 КиБ lowercase-копии; `received_hops` только по заголовкам.
30. **HTTP body без копии.** `send_proto`/`send_error`/вложения пишутся через `write_owned`.
31. **Оптимизация apply.** Токенизация вынесена из-под `catalog`/`changes`, `AHashMap` для stem-кэша и stopwords, предварительный capacity для токенов.
32. **Подсчёт токенов до стемминга.** Повторяющиеся слова стеммятся один раз (`tokenize_counts`), числовые токены отбрасываются. Индексация 5000 писем: ~92 → ~33 мс.
33. **DashMap для catalog/changes.** Убраны глобальные `RwLock` с горячего пути apply.
34. **Postings на 16 шардов.** FNV-1a по терму распределяет обновления; отдельного общего хеша/одного shard больше нет.
35. **`encode_message` с capacity.** `Message::encode_to` пишет в буфер, рассчитанный по `raw + body`.

## Оптимизация RAM и скорости (декабрь 2026)

Замеры на текущей машине, release, `cargo run --release -p tide-store --example mem_probe`:

| Писем | До: RSS после flush / peak | После: RSS после flush / peak |
|---:|---:|---:|
| 20 000 | 165 МБ / 223 МБ | 71 МБ / 86 МБ |
| 50 000 | 404 МБ / 549 МБ | 172 МБ / 199 МБ |
| 100 000 | — | 304 МБ / 355 МБ |

Что изменено:

1. **Из индекса убран полный `body`.** Индексируются термы, в `Doc` остаётся короткий preview (160 символов). Сниппет для страницы поиска собирается из payload только для top-k (`Db::search_page`), а не хранится для каждого письма в RAM.
2. **Change log компактнее:** entries больше не хранят subject/from/to/cc/snippet; метаданные гидрируются из индекса при `sync_changes`. Лимит снижен до 20 000 на аккаунт, при потере истории sync получает `InvalidState` вместо молчаливого пропуска.
3. **Fast path для list:** запрос без текстовых термов и эмбеддинга фильтрует и сортирует по дате без BM25-скоринга.
4. **`from`/`to`/`cc` больше не дублируются** строкой и `Vec<Address>`; строка собирается только для выдачи top-k.
5. **Snippets on demand:** индекс не хранит body; поиск с текстом декодирует до `limit` сообщений для сниппетов. Это trade-off: RAM ниже, latency поиска зависит от размера письма.
6. **Stats инкрементальные:** `total`/`unread` по mailbox обновляются при insert/flags/move/delete, `account_stats` больше не сканирует индекс (100k: ~12 мс → ~5 мкс).
7. **Буферы keep-alive:** после крупного HTTP/SMTP/sync-запроса `BufferedConn` освобождает буфер до 64 КБ. Раньше соединение могло удерживать до 64 МБ capacity на каждое keep-alive-соединение.
8. **Векторы нормализуются при записи**, поэтому cosine similarity — это dot product без повторного вычисления норм на каждый документ. До 10 000 эмбеддингов на account-шард используется точный перебор; выше — HNSW (`hnsw_rs`, 64 связи, ef=200), который строится лениво и не сериализуется в снапшот (перестраивается при первом векторном запросе после рестарта).
9. **Fast ingest:** SMTP и HTTP `/v1/send` пишут через detached apply, а read-эндпоинты (`list`, `search`, `mailboxes`, shared list) и sync `pull` ждут `wait_applied`. Это даёт ~2x на вставке без потери видимости для чтения (`bench_stages`: 5k fast ~60 мс против ~122 мс с ожиданием apply); `get_message_meta` умеет гидрировать метаданные из payload до apply.
10. **HTTP-заголовки без HashMap:** парсятся только `Content-Length`, `Transfer-Encoding`, `Connection`, `Authorization`, `Origin`, `X-Admin-Token`; остальные не аллоцируются.
11. **Сниппеты:** для ASCII-тел поиск термина идёт case-insensitive по байтам без `to_lowercase()` всей body; list выбирает top-k через `select_nth_unstable`.

Поиск/list после изменений (50k писем): `search` ~10.8 мс, `list100` ~9.6 мс. До изменений: `search` ~11.1 мс. Ingest/append не ухудшился.

## Нагрузка HTTP (20k писем, release)

`crates/tide-server/examples/http_load.rs`, 32 потока, keep-alive:

| Сценарий | RPS | p50 | p95 | p99 |
|---|---:|---:|---:|---:|
| `POST /v1/messages/list` | ~14 800 | 1.8 мс | 4.2 мс | 4.5 мс |
| `POST /v1/search` | ~7 700 | 3.4 мс | 8.5 мс | 10.7 мс |
| SMTP-приём (10k, 16 conn) | ~29 000 msg/s | — | — | — |

RSS сервера после прогона — ~90 МБ. Запуск:

```bash
TIDE_URL=http://127.0.0.1:8080 \
TIDE_ACCOUNT=alice@example.com \
TIDE_PASSWORD=secret \
TIDE_MODE=list TIDE_REQUESTS=10000 TIDE_CONCURRENCY=32 \
cargo run --release -p tide-server --example http_load
```

Метрики: `GET /metrics` (Prometheus text). Для чистого замера отключите rate limit или используйте несколько IP.

SMTP:

```bash
TIDE_SMTP=127.0.0.1:2525 \
TIDE_RECIPIENT=alice@example.com \
TIDE_MESSAGES=10000 TIDE_CONCURRENCY=16 \
cargo run --release -p tide-server --example smtp_load
```

Клиент `SmtpClient::connect` включает `TCP_NODELAY`; без этого Nagle/delayed-ACK давали ~50 msg/s на последовательных командах.

## Узкие места

- `RWF_DSYNC` на каждый батч: максимизирует durability, но ограничивает throughput диском. Опция `Durability::None` есть для benchmark, но не для production.
- `snapshot`/`compact` берут write-barrier: запись ждёт, чтение продолжается.
- HTTP поддерживает keep-alive: соединение переиспользуется для нескольких запросов.
- Rate limit есть для HTTP, SMTP, sync и AUTH (sliding window по IP); при перегрузке он сам становится точкой сериализации.
- Индекс полностью в RAM, но без полного body: ~3–4 КБ на письмо после flush (метрика зависит от длины subject/адресов и числа термов). Для 1M писем всё ещё нужно планировать 3–4 ГБ.
- Векторный поиск — точный перебор эмбеддингов в account-шарде (без ANN/HNSW); стоимость растёт линейно с числом писем с эмбеддингами.
- Change log ограничен 20 000 записей на аккаунт; клиент, отставший сильнее, должен пересинхронизироваться.

## Рекомендации

1. Для высоких нагрузок: NVMe, отдельный диск под `mail.tide`, `data_lanes >= workers`.
2. Включить `snapshot_interval_secs` (300–900) и периодическую компакцию в maintenance window.
3. Для >100k писем — увеличивать `data_lanes` и память; account-шардов фиксировано 16.
4. Настроить лимиты rate limit под профиль нагрузки и держать reverse proxy для внешнего периметра.
5. Мерить `iostat`/`fio` на целевом диске; `RWF_DSYNC` чувствителен к latency.
