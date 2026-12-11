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
messages=5000 append=224ms (22335/s) snapshot=19ms search100=12.3ms hits=5000 reopen=9.7ms
same-account concurrent messages=16000 append=158ms (101112/s) apply_pending=16000
multi-account concurrent messages=16000 append=165ms (97025/s)
```

| Метрика | Значение |
|---|---|
| durable append, один поток | ~22 000 msg/s |
| group commit, same account | ~101 000 msg/s |
| group commit, 8 accounts | ~97 000 msg/s |
| snapshot 5k | ~19 мс |
| поиск, 100 запросов | ~12 мс |
| reopen со снапшотом | ~10 мс |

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

Поиск/list после изменений (50k писем): `search` ~10.8 мс, `list100` ~9.6 мс. До изменений: `search` ~11.1 мс. Ingest/append не ухудшился.

## Узкие места

- `RWF_DSYNC` на каждый батч: максимизирует durability, но ограничивает throughput диском. Опция `Durability::None` есть для benchmark, но не для production.
- `snapshot`/`compact` берут write-barrier: запись ждёт, чтение продолжается.
- HTTP поддерживает keep-alive: соединение переиспользуется для нескольких запросов.
- Rate limit есть для HTTP, SMTP, sync и AUTH (sliding window по IP); при перегрузке он сам становится точкой сериализации.
- Индекс полностью в RAM; 100k писем с большими телами требуют планирования памяти.
- Векторный поиск — точный перебор эмбеддингов в account-шарде (без ANN/HNSW); стоимость растёт линейно с числом писем с эмбеддингами.

## Рекомендации

1. Для высоких нагрузок: NVMe, отдельный диск под `mail.tide`, `data_lanes >= workers`.
2. Включить `snapshot_interval_secs` (300–900) и периодическую компакцию в maintenance window.
3. Для >100k писем — увеличивать `data_lanes` и память; account-шардов фиксировано 16.
4. Настроить лимиты rate limit под профиль нагрузки и держать reverse proxy для внешнего периметра.
5. Мерить `iostat`/`fio` на целевом диске; `RWF_DSYNC` чувствителен к latency.
