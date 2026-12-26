# Техническое задание: перестройка архитектуры HYDRA и Hydracore

> **Статус:** утверждённая редакция ТЗ (все ключевые решения зафиксированы, см. §13.2).
> **Связанные материалы:** [design-prototype.html](./design-prototype.html) — согласованный визуальный и продуктовый прототип веб-панели.
> **Репозитории:** `gr33nimax/HYDRA-ULTIMATE` (управление и панель) и `gr33nimax/hydracore` (сетевое ядро Go).

---

## 1. Цели перестройки, инварианты и матрица зачистки

Цель — превратить HYDRA в простую, предсказуемую, модульную систему с полноценной веб-панелью и конструктором инбаундов, **без** зоопарка сайдкаров, **без** контрактного и версионного мусора и **без** очередного переписывания с нуля при дальнейшем росте.

### 1.1. Пять жёстких архитектурных инвариантов

1. **Строгое разделение плоскостей.**
   - **Hydracore (Go)** — весь data-plane: все транспортные протоколы, пул звонков, маршрутизация, WARP, шифрованный DNS, счётчики трафика и `PROXY protocol` на loopback. Никакого Python на пути пакетов.
   - **caddy-l4 (один предсобранный бинарник)** — весь внешний `:80/:443`: автоматический ACME без простоев, SNI-мультиплексирование, статические заглушки, обратный прокси для вебкамеры, подписок и веб-панели.
   - **hydrad (один Python ASGI-процесс + SQLite WAL)** — весь control-plane: БД, бизнес-логика, подписки, сбор статистики, планировщик, очередь задач, опциональный Telegram-бот, API и раздача статики веб-панели.
2. **Ноль транспортных сайдкаров.** Все транспорты живут внутри Hydracore. Внешние демоны `caddy-naive`, `wdtt`, `dnscrypt-proxy`, `hydra-source-relay`, `mtproto-zig`, `mtproto-zig-web` и пул отдельных systemd-юнитов `headless-vk-creator` устраняются.
3. **Ноль контрактного и версионного шума.**
   - Полностью удаляются каталог `hydra/contracts/`, 67 `Protocol`-обёрток, 19 заглушек `Unavailable*` и многослойные прокси-фасады.
   - В новых именах модулей, классов, таблиц, конфигураций и HTTP-маршрутов **нет** версионных меток вроде `v1`, `v2`, `4.0`, `State Format v1`, `Plugin v2`, `/api/v1/`. Продукт называется **HYDRA**, ядро — **Hydracore**, управляющий демон — **hydrad**, удалённый агент — **hydra-node**. Схема БД версионируется тихо внутри SQLite через `PRAGMA user_version`.
   - Упоминания старой ветки (`v3` / «старая установка») допускаются **только** в разделе разовой миграции и списке удаления старого кода.
4. **Единая модель `Inbound` для всех транспортов.** И в БД, и в API, и в панели нет деления на «ядро» и «спец-транспорты». Новый протокол добавляется ровно **одним файлом** в `hydra/protocols/` с декларативной схемой `FieldSpec` — БД, API, форма конструктора в панели, подписки, статистика и синхронизация нод подхватывают его автоматически.
5. **Декларативное состояние хоста.** Одна изолированная таблица `table inet hydra` в `nftables` (порты выводятся из активных инбаундов при каждом `apply`, баны живут в kernel `set` с `timeout` и переживают ребут) и один авторитетный манифест служб, из которого генерируются установка, проверка и полное удаление (устраняет рассинхрон в [uninstall.py](../../hydra/core/uninstall.py)).

### 1.2. Полная судьба всех 19 текущих модулей

| Текущий модуль | Статус в новой HYDRA | Конкретное действие |
| :--- | :--- | :--- |
| `vless` (`vless_xhttp`) | **Ядро (`multi`)** | Разделить в конструкторе на читаемые типы `vless_reality` и `vless_xhttp`; убрать двойной TLS и [source_relay.py](../../hydra/core/source_relay.py). |
| `vless_cdn` | **Ядро (`multi`)** | Обычный тип `vless_cdn` (`packet-up` + VLESS decryption) с выбором заглушки: статическая или **живая вебкамера (HLS)**, перенесённая из `hydra/core/` в `hydra/decoy/webcam.py`. |
| `hysteria2` | **Ядро (`multi`)** | Убрать принудительный `caddy-l4` для соло-UDP режима; синхронизировать UDP-порт в `nftables` при каждом `apply`. |
| `anytls` | **Ядро (`multi`)** | Убрать мёртвый прямой-443 код, `iptables`/`ss` скрейпинг и устаревшую DNS-схему клиента. |
| `naive` | **Ядро (`multi`)** | Перевести на встроенный в Hydracore `protocol/naive/inbound.go`. Удалить сборку `caddy-naive`, `socks-in :1080`, парсинг `.log.gz` и коллизию логинов в [naive/configuration.py](../../hydra/plugins/naive/configuration.py). |
| `amneziawg` | **Ядро (`multi`)** | Неограниченное число независимых профилей/инбаундов вместо жёсткого потолка `desktop`/`mobile`; гибкая настройка поколений `2.0`/`3.0`/`3.1`, пресетов, всех директив и клиентских оверрайдов (см. §6.4); починить клиентский `DNS` ([amneziawg/client_links.py](../../hydra/plugins/amneziawg/client_links.py)), убрать легаси `/etc/amnezia/amneziawg`. |
| `mtproto_zig` | **Ядро (`singleton`)** | Перевести на встроенный в Hydracore `protocol/mtproxy/inbound.go` (`mtg-multi`) с **полным функциональным паритетом**: режимы `off` / `hybrid` / `web-only` и встроенный Go WebSocket-мост `tg://webproxy`. Удалить `mtproto-zig.service`, `mtproto-zig-web.service`, Prometheus-скрейпинг и `bridge_probe.py`. |
| `calls` | **Ядро (`singleton`)** | Перенести `RoomPool` прямо внутрь Hydracore `protocol/call/`. Удалить `headless-vk-creator` systemd-юниты, `.call.txt` поллинг и ~3 600 строк `calls_*.py` / `headless_creator_*.py`. |
| `wdtt` | **Замена на `csqtt`** | Вырезать полностью ([plugins/wdtt/plugin.py](../../hydra/plugins/wdtt/plugin.py)) вместе с [core/nft.py](../../hydra/core/nft.py) TPROXY. Заменить на нативный инбаунд `csqtt` внутри Hydracore (разрешение автора получено, см. HC-5). |
| `snell` | **Ядро (`singleton`)** | Нативный `protocol/snell` в `Hydracore`, настраиваемый диапазон портов, честная статистика через HC-2; убрать спец-костыль в [invoker.py](../../hydra/plugins/invoker.py). |
| `mieru` | **Ядро (`multi`)** | Нативный `protocol/mieru` в `Hydracore`, настраиваемый диапазон/порт вместо хардкода `2012–2022`; убрать 22 сырых правила `iptables` и фиктивный `ss`-учёт, честная статистика через HC-2. |
| `shadowtls` | **Ядро (`multi`)** | Нативный `protocol/shadowtls` + `trojan` detour в `Hydracore`, раздельные производные пароли для внешнего ShadowTLS и внутреннего Trojan, `PROXY` v2 за `caddy-l4`; убрать `iptables`/`ss` скрейпинг и угадывание трафика по домену. |
| `trusttunnel` | **Ядро (`multi`)** | Нативный `protocol/trusttunnel` TCP/QUIC в `Hydracore`, убрать двойной TLS на TCP → plain `h2c` за `caddy-l4`, синхронизация UDP/TCP портов в `nftables`, честная статистика через HC-2. |
| `warp` | **Системный слой** | Вынести из плагина в `hydra/routing.py` как обычный outbound (`direct`, `warp`, `block`, `node:<id>`, `custom_wg`). Убрать 1-элементные `selector`-обёртки и вечный `warp-probe-in :11880` ([warp/plugin.py](../../hydra/plugins/warp/plugin.py)). |
| `dnscrypt` | **Системный слой** | Удалить внешний [plugins/dnscrypt/plugin.py](../../hydra/plugins/dnscrypt/plugin.py) и apt-демон `dnscrypt-proxy`. Использовать нативный DoH / DoT / DoQ в блоке `dns` Hydracore. |
| `antidpi` | **Удалить и заменить** | Вырезать все 4 662 строки (сейчас `PROTOCOL_REJECT_RULES = {}` в [antidpi/model.py](../../hydra/plugins/antidpi/model.py) — банятся только 7 HTTP-путей). Заменить на компактное правило в `hydra/security.py` + `nftables` set. |
| `honeypot` | **Удалить** | Вырезать [plugins/honeypot/plugin.py](../../hydra/plugins/honeypot/plugin.py) (линейные `iptables -I` — DoS-вектор). |
| `ipban` | **Системный слой** | Перенести списки IP/CIDR/ASN в `hydra/security.py` поверх атомарных `nftables` sets (исправляет потерю банов после ребута в [ipban/plugin.py](../../hydra/plugins/ipban/plugin.py)). |
| `fail2ban` | **Системный слой (опц.)** | Оставить тонкую интеграцию только для SSH (и при желании доп. страховки входа в панель) в `hydra/security.py`; вырезать дубли `fail2ban-client` из TUI и бота ([fail2ban/plugin.py](../../hydra/plugins/fail2ban/plugin.py)). |

---

## 2. Топология процессов и потоков данных на VPS

```mermaid
flowchart LR
    C["Клиенты (TCP/UDP 443, 8443, 51820, 56002)"] -->|"TCP 80/443"| E["caddy-l4.service (ACME, SNI, Decoy, Proxy)"]
    C -->|"UDP 8443 / 51820 / 56002"| H["sing-box.service (Hydracore)"]
    E -->|"SNI passthrough + PROXY v2 (127.0.0.1)"| H
    E -->|"TLS term + h2c keep-alive + X-Forwarded-For"| H
    E -->|"HTTP /internal/decoy/webcam/*"| D["hydrad.service (Control-Plane + SQLite WAL)"]
    E -->|"HTTPS /sub/*, /p/secret/*, /ws/node"| D
    D -->|"UDS stats & Call RoomPool"| H
    D -->|"asyncio child (user hydra-media)"| F["ffmpeg (on-demand HLS -> tmpfs)"]
    D <-->|"mTLS WebSocket (/ws/node)"| N["hydra-node (Удалённые VPS: Hydracore + агент)"]
    CLI["hydra CLI"] -->|"UDS /run/hydra/hydrad.sock"| D
```

### 2.1. Инвентарь служб на главном VPS

**Остаются (3 базовых + 1 опциональный юнит):**

| Юнит | Назначение |
| :--- | :--- |
| `sing-box.service` | **Hydracore** — весь VPN data-plane, `RoomPool` для Calls, `csqtt`, маршрутизация, WARP, DoH/DoQ DNS, статистика по UDS. |
| `caddy-l4.service` | Предсобранный бинарник — `:80/:443`, автоматический ACME, SNI-роутинг, статические заглушки, прокси к вебкамере, `/sub/*`, панели и `/ws/node`. |
| `hydrad.service` | Единый Python ASGI-процесс: SQLite WAL, REST/SSE API, статика Swiss Graphite, `/sub/*`, коллектор статистики, планировщик, `JobRunner`, on-demand `ffmpeg`, опциональный Telegram-бот, локальный UDS для CLI, WS-хаб нод. |
| `fail2ban.service` *(опц.)* | Стандартный системный сервис только с jail'ами `sshd` и `recidive`. |

**Удаляются навсегда (18+ юнитов и таймеров):**
`hydra-source-relay.service`, `hydra-udp-source-relay.service`, `hydra-caddy-source.service`, `hydra-traffic-daemon.service`, `hydra-sync-agent.service`, `hydra-sync-agent.timer`, `hydra-sub.service`, `hydra-tg-admin.service`, `hydra-managed-node.service` (на главном сервере), `caddy-naive.service`, `mtproto-zig.service`, `mtproto-zig-web.service`, `wdtt.service`, `hydra-headless-creator-vk-calls@.service`, `hydra-vless-cdn-media.service`, `hydra-vless-cdn-stream.service`, `hydra-vless-cdn-site.service`, `hydra-vless-cdn-site.timer`, `hydra-antidpi.service`, `hydra-honeypot.service`, `dnscrypt-proxy.service`.

### 2.2. Карта портов и динамический аллокатор

Жёстко зашитая таблица `_INTERNAL_PORTS` в [sni_router.py](../../hydra/core/sni_router.py#L47-L54) удаляется.

- **Внешние порты:**
  - `TCP 80` — `caddy-l4` (ACME HTTP-01 + редирект на HTTPS).
  - `TCP 443` — `caddy-l4` (общая точка входа для доменных транспортов, Reality, MTProto, подписок, панели, WS нод).
  - `UDP 443` — только при прямом QUIC (`naive` QUIC), конфликт проверяется до сохранения.
  - `UDP 8443` *(по умолчанию, настраивается)* — `hysteria2`.
  - `UDP 51820` *(по умолчанию, настраивается)* — `amneziawg`.
  - `UDP 56002` *(по умолчанию, настраивается)* — `calls`.
  - Произвольный порт `TCP/UDP` для дополнительных экземпляров `multi`-инбаундов (`vless_reality`, `hysteria2` и др.), не сидящих на `:443`.
- **Внутренние loopback-порты (наружу никогда не открываются):**
  - Пул **`127.0.0.1:20400–20999`** — динамически назначаются `hydrad` каждому инбаунду за `caddy-l4`, закрепляются в колонке `inbounds.internal_port` и не скачут между применениями.
  - **`127.0.0.1:8448`** (или `/run/hydra/hydrad-http.sock`) — внутренний HTTP-сервер `hydrad` (принимает трафик только от `caddy-l4`).
  - **`/run/hydra/hydracore-stats.sock`** — UDS статистики и управления `RoomPool` в Hydracore (права `0660`, владелец `hydra`).
  - **`/run/hydra/hydrad.sock`** — UDS для локального CLI `hydra` (права `0660`, только root/группа `hydra`).

---

## 3. ТЗ на доработки `Hydracore` (`gr33nimax/hydracore`, Go)

### Что уже есть в репозитории (подтверждено аудитом)
- `protocol/naive/inbound.go` (`option/naive.go`: `Users`, `Network`, `QUICCongestionControl`, TLS + `h2c` + `common/uot`).
- `protocol/mtproxy/inbound.go` (`option/mtproxy.go`: `mtg-multi`, `Users []MTProxyUser`, `DomainFronting*`, FakeTLS).
- `protocol/call/inbound.go` (`option/call.go`: `CallInboundOptions` уже содержит `Cookies CallCookieList`, `Users []CallUser`, `MaxSessions`, `ObfsPassword`).
- `experimental/v2rayapi/` (`server.go`, `stats.go`, gRPC Stats API).
- `service/acme/` (встроенный ACME-модуль — резервный вариант на случай работы вообще без `caddy-l4`).

### HC-1 · Доверенный `PROXY protocol` на loopback
- **Где:** `common/listener/listener_tcp.go` (убрать заглушку на строках 24–25 об удалении `proxy_protocol`) и `common/listener/listener_udp.go` + `option/inbound.go`.
- **Поведение:**
  - Поле `proxy_protocol_trusted: ["127.0.0.1/32", "::1/128"]` в `ListenOptions`.
  - Парсинг **только** `PROXY protocol` версии 2 (бинарный заголовок, жёсткий таймаут чтения заголовка 2 сек).
  - Если соединение пришло НЕ из `proxy_protocol_trusted`, заголовок **не читается** (исключён спуфинг внешнего `source_ip`).
  - Реальный клиентский IP и порт записываются в `metadata.Source` до маршрутизации, логов и статистики.
- **Результат:** полное удаление [source_relay.py](../../hydra/core/source_relay.py) и `mappings.jsonl`, включённый HTTP/2 `keep_alive`.

### HC-2 · Единая статистика пользователей и инбаундов по UDS
- **Где:** `experimental/v2rayapi/` (либо лёгкий JSON/HTTP обработчик на том же UDS `/run/hydra/hydracore-stats.sock`, если нужно избежать `grpcio` в Python).
  - **Рекомендация:** добавить тонкий HTTP-JSON эндпоинт прямо поверх внутренних счётчиков `v2rayapi` на `/run/hydra/hydracore-stats.sock` — в Python не потребуется тяжёлый `grpcio`/`protobuf`, достаточно одного локального запроса.
- **Требования к данным:**
  - Каждый инбаунд (`vless`, `hysteria2`, `anytls`, `naive`, `amneziawg`, `shadowtls`, `trusttunnel`, `mieru`, `snell`, `mtproxy`, `call`, `csqtt`) **гарантированно** проставляет `metadata.User` (строковый идентификатор/имя юзера), `metadata.Inbound` (тег вида `in-<id>`) и реальный `metadata.Source` (после `PROXY` / `X-Forwarded-For` от доверенного `127.0.0.1`).
  - Атомарные накопительные счётчики в памяти ядра: `(inbound_tag, user) -> { rx_bytes, tx_bytes }` (монотонны, `reset` только по флагу запроса или рестарту процесса — `hydrad` считает дельту по `boot_id` + предыдущему значению, поэтому короткие соединения `<2с` больше никогда не теряются).
  - Эндпоинт `GET /stats` — снимок счётчиков + `boot_id`.
  - Эндпоинт `GET /sessions` — список текущих живых соединений `{ user, inbound_tag, source_ip, target, started_at, rx, tx }` для отображения онлайна и диагностики.
- **Результат:** полное удаление [traffic_daemon.py](../../hydra/services/traffic_daemon.py), [traffic_attribution.py](../../hydra/services/traffic_attribution.py) и 43 200 запусков `journalctl` в сутки.

### HC-3 · Встроенный `RoomPool` для VK Parasite в `protocol/call/`
- **Проблема:** сейчас пул комнат требует внешнего бинарника `headless-vk-creator`, 4–8 systemd-юнитов `hydra-headless-creator-vk-calls@*`, опроса `.call.txt` каждую секунду и рестарта всего `sing-box` при каждой смене комнат ([headless_creator_infrastructure.py](../../hydra/services/headless_creator_infrastructure.py), [vk_turn_probe.py](../../hydra/services/vk_turn_probe.py)).
- **Расширение `option/call.go` (`CallInboundOptions`):**
  ```go
  PoolSize       int                `json:"pool_size,omitempty"`       // 1..8, по умолчанию 4
  RotateInterval badoption.Duration `json:"rotate_interval,omitempty"` // 1h..24h, по умолчанию 6h
  HealthInterval badoption.Duration `json:"health_interval,omitempty"` // по умолчанию 2m
  ```
- **Поведение `RoomPool` внутри `Hydracore`:**
  - При старте инбаунда горутина берёт `Cookies` из конфига (передача через отдельный файл `cookies_path` с правами `0600`, чтобы не хранить их в логах и дампах).
  - Создаёт и поддерживает `pool_size` активных VK-комнат напрямую из Go (без внешних бинарников и без systemd-шаблонов).
  - **Hot-swap без рестарта `sing-box`:** при падении проверки слота или по истечении `rotate_interval` новая комната создаётся в фоне → проверяется TURN-рукопожатие → слот атомарно переключается в памяти (`atomic.Pointer`) → старая комната мягко закрывается после дренажа. Ни один другой протокол и ни одна другая комната не обрываются.
  - Редакция секретов: `join_link`, `cookies`, `vk_auth` **никогда** не пишутся в INFO/WARN-логи Hydracore.
  - На локальном UDS `/run/hydra/hydracore-stats.sock`:
    - `GET /call/pool?tag=<inbound_tag>` → `{ slots: [{ index, state, created_at, expires_at, join_link, last_error }], healthy_count, total_count }`.
    - `POST /call/pool/rotate` (`{ tag, slot?: int }`) → принудительное обновление одного слота или всего пула.
- **Результат:** полное удаление `headless_creator_infrastructure.py`, `creator_sessions.py`, `calls_slot_replacement.py`, `calls_native_transition.py`, `headless_creator_pool_snapshot.py` и всех template-юнитов.

### HC-4 · Проверка и доводка встроенных `naive`, `mtproxy`, `trusttunnel`, `shadowtls`, `mieru`, `snell`
- **`protocol/naive`:**
  - Проверить работу в режиме HTTP/2 (`h2c` за `caddy-l4` с сохранением `X-Forwarded-For` для `metadata.Source`) и прямого HTTP/3 QUIC.
  - Проверить опцию UoT (`udp_over_tcp`) как флаг конфига (без перекомпиляции бинарника).
  - Гарантировать probe-resistance: на неверную авторизацию или обычный HTTP-запрос возвращать корректный статус/отдавать проксирование на локальный decoy без утечки сигнатуры прокси.
- **`protocol/mtproxy` (полный функциональный паритет с `mtproto_zig`):**
  - Мультипользовательский FakeTLS (`Users []MTProxyUser`) и точная передача `metadata.User` в HC-2.
  - **Сразу реализуем встроенный Go WebSocket-мост `tg://webproxy`** прямо внутри `protocol/mtproxy` (~120–150 строк) с поддержкой всех трёх режимов доступа: `off` (только FakeTLS), `hybrid` (FakeTLS + WEB) и `web-only` (только WEB). Оба внешних юнита (`mtproto-zig.service` и `mtproto-zig-web.service`) полностью удаляются.
- **`protocol/trusttunnel`:**
  - Проверить приём plain `h2c` за `caddy-l4` без второго TLS-рукопожатия (`insecure_skip_verify`), плюс прямой QUIC и передачу `metadata.User` в HC-2.
- **`protocol/shadowtls`, `protocol/mieru`, `protocol/snell`:**
  - Раздельные производные пароли для внешнего `shadowtls` и внутреннего `trojan` detour.
  - Настраиваемый диапазон портов для `mieru` и `snell` (убрать хардкод `2012–2022`), единая статистика через HC-2 (без `iptables`/`ss` скрейпинга).

### HC-5 · Нативный инбаунд `csqtt` (`protocol/csqtt/`, замена `qWDTT`)
- **Статус:** **разблокировано** (разрешение автора `amurcanov` получено).
- **Объём реализации:** переносится **только сетевой wire-протокол** TURN/RTP-туннеля (X25519 + HKDF + AES сессионное шифрование, RTP/TURN фрейминг, per-user авторизация и сессии) как обычный `adapter.Inbound` внутри `Hydracore`.
- **Категорически НЕ переносим** из `amurcanov/csqtt`: `web_panel.rs` (637 КБ), `rusqlite`, `tun_device.rs`, `tproxy.rs`. Весь роутинг, NAT, статистика и управление идут штатно через `Hydracore` и `hydrad`.
- **Интеграция:** регистрируется в `adapter/inbound` под типом `"csqtt"`, поддерживает `Users`, выдаёт `metadata.User` в HC-2, работает на одном UDP-порту без `wdtt.service` и без `nftables TPROXY`.

### HC-6 · Чистый формат подписки без версионности
- **Где:** `experimental/libbox/hydracore_subscription.go` (и связанные тесты).
- **Изменения:**
  - Переименовать `hydraSubscriptionV2` → `hydraSubscription`.
  - Изменить константу `hydraSubscriptionAPIVersion` с `"hydra.io/subscription/v2"` сразу на чистое **`"hydra.io/subscription"`** (без `/v2` и без legacy-совместимости со старой строкой).
  - Убрать любые `v2`-суффиксы в полях/регулярках/тестах парсера подписки (`hydra_v2_subscription_enabled` → `subscription_enabled`).
  - Синхронно обновить `HydraBox`, чтобы клиент использовал тот же формат без версионных меток.

---

## 4. ТЗ на `caddy-l4` и автоматический TLS

### 4.1. Поставка бинарника
- Собирать `caddy-l4` в **GitHub Actions** под `linux/amd64` и `linux/arm64` с фиксированными версиями Caddy и `mholt/caddy-l4`, публиковать архивы с `SHA256SUMS`.
- **Удалить** [sni_router_install.py](../../hydra/core/sni_router_install.py) (никакой установки Go 1.25.1 и компиляции `xcaddy@latest` на VPS пользователя).
- Убрать неиспользуемый модуль `l4close` и бинарник `caddy-naive`.

### 4.2. Декларативная генерация `/etc/caddy-l4/config.json`
Генерируется целиком из таблиц `inbounds` и `settings`:
- **`:80`** — ACME HTTP-01 challenge (обслуживается самим Caddy) + 308 редирект на HTTPS для обычных запросов.
- **`:443`** — `layer4` SNI-маршрутизатор:
  - Режим `passthrough` (`proxy_protocol: "v2"` → `127.0.0.1:<internal_port>`): для `vless_reality`, `anytls`, `shadowtls`, `mtproxy` (FakeTLS).
  - Режим `tls_http` (терминация TLS встроенным ACME Caddy → plain `h2c` с `keep_alive: true` и `X-Forwarded-For` на `127.0.0.1:<internal_port>` по пути протокола; все остальные URL → статика заглушки из `/var/lib/hydra/decoys/<inbound_id>` либо прокси `/internal/decoy/webcam/<inbound_id>/*` в `hydrad`): для `vless_xhttp`, `vless_cdn`, `trusttunnel` (TCP), `naive` (если за Caddy), а также WEB-домен `mtproxy` (WebSocket-мост `tg://webproxy` прямо в `Hydracore`).
  - **UDP `:443`:** общий конфликт-контроль до сохранения между прямыми QUIC-инбаундами (`naive` QUIC и `trusttunnel` QUIC).
  - Служебный домен панели/подписок:
    - `/sub/*` → `127.0.0.1:8448` (`hydrad`, портал и подписки).
    - `/<panel_secret>/*` → `127.0.0.1:8448` (`hydrad`, API + статика панели).
    - `/ws/node` → `127.0.0.1:8448` (`hydrad`, WebSocket-хаб нод с проверкой клиентского mTLS-сертификата).
  - Неизвестный SNI → тихий `drop` (либо заглушка по умолчанию, если задана в `Настройках`).
- **Журнал сканеров:** компактный JSON access-log заглушек (один файл с ротацией внутри Caddy) — его читает `hydra/security.py` для авто-бана сканеров (`/.env`, `/.git/`, `/wp-login`, `/xmlrpc.php`).

### 4.3. Автоматический TLS без простоев
- Встроенный ACME Caddy обслуживает все домены (и транспорты, и домен подписки/панели) **без остановки служб**.
- Удаляются все 3 дублирующих оркестратора Certbot ([certificates.py](../../hydra/services/certificates.py), [admin_infrastructure.py](../../hydra/services/admin_infrastructure.py#L170-L272), [certificate_infrastructure.py](../../hydra/services/certificate_infrastructure.py)).
- Для инбаундов `Hydracore`, которым нужны файлы сертификатов напрямую (например `hysteria2`, прямой `naive` QUIC), `hydrad` читает/симлинкует управляемую Caddy пару `cert/key` или использует встроенный ACME-кэш с горячей перезагрузкой без простоя.
- Опционально (в расширенных параметрах инбаунда, скрыто по умолчанию): загрузка собственного сертификата (`cert_path` / `key_path`). В основном UI панели отображается только спокойный статус `HTTPS активен` (или красное уведомление при реальной ошибке выпуска).

---

## 5. ТЗ на хранилище данных (`SQLite WAL` — `/var/lib/hydra/hydra.db`)

Заменяет монолитный `state.json`, [state.py](../../hydra/core/state.py) (`merge_runtime_state`, `_RUNTIME_INSTALL_KEYS`, `state.lock`, `.bak`-штормы) и незачищаемые журналы `operations`/`apply_intents`.

### 5.1. Параметры подключения
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```
Эволюция схемы — строго через `PRAGMA user_version` и упорядоченный список SQL-миграций в `hydra/db.py`.

### 5.2. Схема таблиц (11 таблиц)

```sql
CREATE TABLE nodes (
    id              TEXT PRIMARY KEY,              -- 'local' для главного сервера
    name            TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'edge',  -- 'primary' | 'edge' | 'exit'
    host            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending', -- 'online' | 'offline' | 'pending'
    in_subscription INTEGER NOT NULL DEFAULT 1,
    agent_cert_fp   TEXT NOT NULL DEFAULT '',
    cpu_pct         REAL NOT NULL DEFAULT 0,
    ram_pct         REAL NOT NULL DEFAULT 0,
    disk_pct        REAL NOT NULL DEFAULT 0,
    uptime_sec      INTEGER NOT NULL DEFAULT 0,
    ping_ms         INTEGER,
    meta_json       TEXT NOT NULL DEFAULT '{}',
    last_seen_at    INTEGER
);

CREATE TABLE inbounds (
    id            TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag           TEXT NOT NULL UNIQUE,            -- генерируется как 'in-' || id
    name          TEXT NOT NULL,
    protocol      TEXT NOT NULL,                   -- ключ драйвера из hydra/protocols/
    enabled       INTEGER NOT NULL DEFAULT 1,
    listen_port   INTEGER NOT NULL DEFAULT 0,
    internal_port INTEGER,                         -- из пула 20400..20999 (NULL для прямых/UDP)
    domain        TEXT NOT NULL DEFAULT '',
    settings_json TEXT NOT NULL DEFAULT '{}',      -- параметры по схеме FieldSpec
    sort_order    INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
CREATE INDEX idx_inbounds_node ON inbounds(node_id);

CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    uuid          TEXT NOT NULL UNIQUE,
    status        TEXT NOT NULL DEFAULT 'active',  -- 'active' | 'disabled'
    quota_bytes   INTEGER NOT NULL DEFAULT 0,      -- 0 = безлимит
    used_bytes    INTEGER NOT NULL DEFAULT 0,
    expires_at    INTEGER,                         -- unix ts, NULL = бессрочно
    hwid_limit    INTEGER NOT NULL DEFAULT 0,      -- 0 = безлимит
    jwe_key       TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE user_inbounds (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    allowed    INTEGER NOT NULL DEFAULT 1,
    creds_json TEXT NOT NULL DEFAULT '{}',         -- ключи/PSK/октет IP для AWG, порт/PSK для Snell, секрет для MTProto
    PRIMARY KEY (user_id, inbound_id)
);

CREATE TABLE user_devices (
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hwid_hash     TEXT NOT NULL,
    model         TEXT NOT NULL DEFAULT '',
    os            TEXT NOT NULL DEFAULT '',
    app           TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, hwid_hash)
);

CREATE TABLE routing_outbounds (
    id            TEXT PRIMARY KEY,                -- 'direct' | 'warp' | 'block' | 'node:<id>' | custom
    name          TEXT NOT NULL,
    type          TEXT NOT NULL,                   -- 'direct' | 'warp' | 'block' | 'node' | 'wireguard'
    enabled       INTEGER NOT NULL DEFAULT 1,
    settings_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE routing_rules (
    id          TEXT PRIMARY KEY,
    priority    INTEGER NOT NULL,
    label       TEXT NOT NULL,
    match_type  TEXT NOT NULL,                     -- 'geo' | 'domain' | 'cidr' | 'protocol'
    match_value TEXT NOT NULL,
    outbound_id TEXT NOT NULL REFERENCES routing_outbounds(id),
    enabled     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_rules_priority ON routing_rules(priority);

CREATE TABLE traffic_buckets (
    ts_bucket  INTEGER NOT NULL,                   -- начало часа (30д) или суток (365д)
    granularity TEXT NOT NULL,                     -- 'hour' | 'day'
    node_id    TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    inbound_id TEXT NOT NULL,
    rx_bytes   INTEGER NOT NULL DEFAULT 0,
    tx_bytes   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ts_bucket, granularity, node_id, user_id, inbound_id)
);

CREATE TABLE security_bans (
    ip_cidr    TEXT PRIMARY KEY,
    source     TEXT NOT NULL,                      -- 'manual' | 'decoy' | 'auth' | 'asn'
    reason     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER                             -- NULL = постоянно
);

CREATE TABLE jobs (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,                     -- 'apply' | 'backup' | 'restore' | 'node_push' | 'call_rotate'
    status      TEXT NOT NULL,                     -- 'queued' | 'running' | 'ok' | 'failed'
    summary     TEXT NOT NULL DEFAULT '',
    log_text    TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    finished_at INTEGER
);
CREATE INDEX idx_jobs_created ON jobs(created_at DESC);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,                   -- 'panel' | 'subscriptions' | 'telegram' | 'dns' | 'security' | 'cascade' | 'pending_changes'
    value_json TEXT NOT NULL
);
```

### 5.3. Правила чистоты записи и ретеншна
- **Ноль записей на невалидные/403 запросы подписок** и запросы без HWID (исправляет критический DoS-баг [devices.py](../../hydra/services/subscriptions/devices.py#L232-L281)).
- Обновление `user_devices.last_seen_at` дебаунсится: запись выполняется только если прошло `>= 15 минут` (или изменились `ip`/`app`).
- Планировщик `hydrad` раз в сутки подчищает `traffic_buckets`: `hour` старше 30 дней, `day` старше 365 дней; в `jobs` хранит последние 200 записей.
- Бэкап БД выполняется атомарно через встроенный `sqlite3.Connection.backup()` (не копированием открытого файла!).

---

## 6. ТЗ на структуру `hydrad`, `ProtocolDriver` и `ApplyEngine`

### 6.1. Плоская структура репозитория (вместо 355 файлов и 91.7k LOC)

```text
hydra/
├── db.py               # SQLite WAL, подключение, транзакции, миграции (PRAGMA user_version)
├── models.py           # Простые dataclass: Node, Inbound, User, Outbound, Rule, EndpointSpec, Job
├── protocols/          # 1 компактный файл на тип протокола (~100–200 строк)
│   ├── __init__.py     # Реестр драйверов + ProtocolDriver + FieldSpec
│   ├── vless.py        # vless_reality, vless_xhttp, vless_cdn
│   ├── hysteria2.py    # hysteria2
│   ├── anytls.py       # anytls
│   ├── naive.py        # naive (встроенный в Hydracore)
│   ├── amneziawg.py    # amneziawg (multi, гибкие профили и директивы 2.0/3.0/3.1)
│   ├── shadowtls.py    # shadowtls + trojan detour (раздельные пароли)
│   ├── trusttunnel.py  # trusttunnel (TCP plain h2c + QUIC)
│   ├── mieru.py        # mieru (настраиваемый диапазон портов)
│   ├── snell.py        # snell (нативный, честная статистика)
│   ├── mtproxy.py      # mtproto (встроенный FakeTLS + WS-мост)
│   ├── calls.py        # calls (встроенный RoomPool)
│   └── csqtt.py        # csqtt (встроенный в Hydracore)
├── runtime.py          # ApplyEngine, рендер Hydracore & Caddy, JobRunner, манифест юнитов
├── stats.py            # Опрос /stats и /sessions Hydracore → SQLite, квоты, сроки
├── routing.py          # Outbounds, Rules, Geo-списки, DoH/DoQ DNS, тест домена
├── firewall.py         # Единый nftables (table inet hydra, атомарный nft -f)
├── security.py         # Авто-бан сканеров заглушек, ручные баны, тонкий клиент fail2ban (SSH)
├── decoy/
│   ├── static.py       # Детерминированные статические сайты-заглушки
│   └── webcam.py       # Изолированный on-demand HLS (ffmpeg под hydra-media) + фото/погода
├── subscriptions.py    # EndpointSpec → URI/Base64/Happ/Shadowrocket/NekoBox/Throne/Clash/Sing-Box/HydraBox JWE + портал
├── nodes.py            # WS/mTLS-хаб на базе + каскады (2-hop)
├── diagnostics.py      # Проверки сети/цензуры/хоста в JSON (вынесены из hydra/ui/_diagnostics/)
├── api.py              # ASGI REST + SSE + auth + /sub/* + /ws/node + статика web/
├── telegram.py         # Опциональный компактный бот внутри hydrad (~800–1000 LOC)
├── cli.py              # Тонкий клиент через /run/hydra/hydrad.sock
├── migrate_legacy.py   # Разовый импорт из старого state.json (в runtime не импортируется!)
└── web/                # Собранная статика панели Swiss Graphite (без Node.js на VPS)
```

Отдельный лёгкий бинарник/пакет **`hydra-node`** (~500–800 строк) устанавливается только на удалённые VPS.

### 6.2. Интерфейс `ProtocolDriver`

Никаких `BasePlugin`, `PluginInvoker`, `finalize_apply`, `ingest_traffic` и проверок `if name == "trusttunnel"`:

```python
@dataclass(frozen=True)
class FieldSpec:
    key: str
    label: str
    kind: Literal["text", "number", "select", "bool", "secret", "domain", "file"]
    default: Any = None
    required: bool = False
    options: list[dict[str, str]] = field(default_factory=list)
    generator: str | None = None      # 'reality_keys' | 'short_id' | 'hex32' | 'password'
    advanced: bool = False            # скрыто в панели под раскрывашкой
    help: str = ""

@dataclass(frozen=True)
class ServerRender:
    inbounds: list[dict] = field(default_factory=list)   # JSON-объекты Hydracore
    endpoints: list[dict] = field(default_factory=list)  # для wireguard/amneziawg
    caddy_route: dict | None = None                      # 'passthrough' | 'tls_http' | None
    tcp_ports: list[int] = field(default_factory=list)   # открываются в nftables
    udp_ports: list[int] = field(default_factory=list)

class ProtocolDriver(Protocol):
    id: str                                              # 'vless_reality', 'hysteria2', ...
    label: str                                           # человеческое имя в панели
    cardinality: Literal["multi", "singleton"]
    transport: Literal["tcp", "udp", "mixed"]
    default_port: int
    needs_domain: bool

    def fields(self) -> list[FieldSpec]: ...
    def validate(self, settings: dict, port: int, domain: str) -> None: ...
    def render_server(self, ib: Inbound, users: list[User], ctx: RenderCtx) -> ServerRender: ...
    def render_endpoints(self, ib: Inbound, user: User, node: Node, ctx: RenderCtx) -> list[EndpointSpec]: ...
```

### 6.3. Каталог протоколов конструктора (все 14 типов)

| ID драйвера | Имя в панели | Кратность | Транспорт / порт по умолч. | Основные поля формы (из `FieldSpec`) | Режим `caddy-l4` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vless_reality` | `VLESS Reality` | `multi` | TCP `:443` | Маскировка (SNI), Fingerprint, Public/Private Key + Short ID (кнопка `Сгенерировать`) | `passthrough` (`PROXY v2`) |
| `vless_xhttp` | `VLESS XHTTP` | `multi` | TCP `:443` | Домен, Путь (`/xhttp`), Сайт-заглушка | `tls_http` (`h2c` + decoy) |
| `vless_cdn` | `VLESS + CDN` | `multi` | TCP `:443` | CDN-домен, Origin-хост, Путь, Заглушка (`Статическая` / `Вебкамера`) | `tls_http` (`h2c` + decoy/webcam) |
| `hysteria2` | `Hysteria2` | `multi` | UDP `:8443` | Домен *(или авто)*, Лимиты `↓/↑ Мбит/с`, Пароль обфускации | нет (либо опц. TCP-заглушка) |
| `anytls` | `AnyTLS` | `multi` | TCP `:443` | Домен, Профиль паддинга, Сайт-заглушка | `passthrough` (`PROXY v2`) |
| `naive` | `NaiveProxy` | `multi` | TCP `:443` / UDP | Домен, Сеть (`TCP` / `TCP+QUIC`), UoT | `tls_http` (или прямой TLS) |
| `amneziawg` | `AmneziaWG` | `multi` | UDP `:51820` | Поколение (`2.0` / `3.0` / `3.1`), Пресет/оператор, Подсеть, MTU, все директивы обфускации и клиентские оверрайды (см. §6.4) | нет |
| `shadowtls` | `ShadowTLS` | `multi` | TCP `:443` | Handshake SNI, раздельные пароли ShadowTLS и Trojan | `passthrough` (`PROXY v2`) |
| `trusttunnel` | `TrustTunnel` | `multi` | TCP `:443` / UDP `:443` | Домен, Режим (`TCP` / `QUIC` / `Оба`), Сайт-заглушка | `tls_http` (`h2c` + decoy) |
| `mieru` | `Mieru` | `multi` | TCP *(диапазон)* | Начальный и конечный порт (вместо хардкода `2012–2022`), транспорт | нет |
| `snell` | `Snell` | `singleton` | TCP *(диапазон)* | Диапазон портов на пользователей, поколение (`5`/`6`), режим obfs | нет |
| `mtproxy` | `MTProto` | `singleton` | TCP `:443` / `:8888` | Домен маскировки FakeTLS, режим (`off` / `hybrid` / `web-only`), WEB-домен | `passthrough` (`PROXY v2`) / `tls_http` для WEB-моста |
| `calls` | `VK Calls` | `singleton` | UDP `:56002` | Файл `cookies-vk.json`, Кол-во комнат (`1–8`), Интервал ротации (`1–24ч`) | нет |
| `csqtt` | `CSQTT` | `singleton` / `multi` | UDP *(настраив.)* | Параметры TURN/RTP-туннеля, лимиты сессий | нет |

### 6.4. Гибкая модель `AmneziaWG` (`multi`)

Жёсткий потолок в два профиля (`desktop` / `mobile`) из [amneziawg/profiles.py](../../hydra/plugins/amneziawg/profiles.py#L140-L142) полностью снимается — каждый профиль является самостоятельным инбаундом в таблице `inbounds`:

- **Неограниченное число независимых инбаундов:** у каждого свои имя, UDP-порт, автовыделяемая или заданная вручную подсеть `/24` (плюс опциональный IPv6 dual-stack), ключевая пара сервера и `MTU`.
- **Независимое поколение протокола на инбаунд:** `2.0` / `3.0` / `3.1` — можно держать, например, инбаунд `2.0` для роутеров/старых клиентов и инбаунд `3.1` для современных телефонов на одном VPS.
- **Пресеты, операторы и ручное редактирование:**
  - Сохраняются все стратегии и оверрайды операторов из [amneziawg/presets.py](../../hydra/plugins/amneziawg/presets.py#L39-L90) (`wired`, `mobile`, `stealth`, `low_latency` + профили операторов), с кнопкой перегенерации/ротации в один клик.
  - Полное ручное редактирование **каждой** директивы с живой валидацией диапазонов:
    - Базовые: `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `S3`, `S4`, `H1`, `H2`, `H3`, `H4`, `I1` *(а также `I1–I5` / CPS, если поддерживается сборкой `Hydracore`)*.
    - Поколение `3.0`: `HeaderProtectionKey` *(с кнопкой генерации)*, `ContentPaddingAddition`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`.
    - Поколение `3.1`: `RandomTrailers`, `DisableCookies`.
- **Клиентские оверрайды на инбаунд:**
  - `DNS` (по умолчанию `1.1.1.1, 8.8.8.8` — чинит старый баг с подстановкой IP VPS),
  - `AllowedIPs` (по умолчанию `0.0.0.0/0, ::/0`, редактируется под сплит-туннелирование),
  - `PersistentKeepalive` (по умолчанию `25`),
  - `MTU`.
- **Персональные ключи и полный экспорт:** для каждой пары `(user, inbound)` в `user_inbounds.creds_json` хранятся `private_key`, `public_key`, `preshared_key` и уникальный октет IP в подсети инбаунда. Экспорт во все форматы без потерь: `.conf` + QR, `vpn://`, `wg://`, `sn://awg` *(для `2.0`)*, `sing-box` JSON и `HydraBox JWE`.

### 6.5. `ApplyEngine` и `JobRunner`
- **Мгновенные операции** (пишутся прямо в SQLite без рестарта `sing-box` и без кнопки `Применить`): имя/квота/срок/блокировка юзера, сброс трафика, отвязка устройства, ротация JWE-ключа, настройки Telegram-бота, параметры панели и подписок, ручной бан/разбан IP (`nft -f` выполняется за миллисекунды).
- **Операции, требующие применения (`pending`):** добавление/правка/включение/удаление инбаундов, изменение правил маршрутизации/DNS/WARP, каскады. В топбаре панели появляется спокойная кнопка `Применить (N)`.
- **Строгий мьютекс:** в один момент выполняется ровно **одна** задача `apply` в `JobRunner` (вторые запросы ставятся в очередь или объединяются).
- **Этапы `apply()`:**
  1. Preflight в памяти: проверка коллизий портов, уникальности SNI/доменов, валидности правил маршрутизации.
  2. Сборка `sing-box/config.json` + `caddy-l4/config.json` + `hydra.nft` во временные файлы.
  3. Внешняя проверка: `sing-box check -c <tmp>` и `caddy-l4 validate --config <tmp>`. При ошибке — стоп до касания живой системы.
  4. Снапшот текущих файлов → атомарная замена (`os.replace`) → применение `nft -f` → reload/restart `sing-box` и `caddy-l4`.
  5. Короткая проверка живости (UDS `/stats` отвечает, `caddy-l4` активен). При любом сбое — **автоматический откат всех трёх артефактов** и запись точной причины в `jobs.log_text`.
  6. Для удалённых нод — отправка сгенерированного пакета по WebSocket (`apply`).
  7. Прогресс каждого этапа стримится в панель по SSE (`/api/jobs/{id}/events`).

---

## 7. ТЗ на маскировку и вебкамеру `VLESS + CDN` (`hydra/decoy/`)

1. **Статические заглушки (`hydra/decoy/static.py`):** перенести из `hydra/core/decoy.py` и `hydra/core/decoy_sites/`. Генерируются детерминированно по домену в `/var/lib/hydra/decoys/<inbound_id>/`. Убирается хардкодный словарь протокол→папка.
2. **Живая вебкамера (`hydra/decoy/webcam.py`) — сохраняем и полностью чиним:**
   - **Без отдельных systemd-юнитов:** `hydra-vless-cdn-media`, `hydra-vless-cdn-stream` и `hydra-vless-cdn-site.{service,timer}` удаляются. Весь жизненный цикл живёт внутри `hydrad`.
   - **Безопасный `ffmpeg`:** фиксированная версия релизного статического бинарника с проверкой `SHA-256`. Запуск через `asyncio.create_subprocess_exec` от непривилегированного системного пользователя **`hydra-media`** (никогда от `root`).
   - **Исправление fork-storm** ([vless_cdn_media.py](../../hydra/core/vless_cdn_media.py#L149-L178)): по одному `asyncio.Lock` на `inbound_id` при старте потока; пока `ffmpeg` прогревается, параллельные запросы ждут один и тот же процесс вместо 4 запусков/сек.
   - **Хранение HLS в `tmpfs`:** `/run/hydra/webcam/<inbound_id>/` (не изнашивает SSD); автоматическая остановка `ffmpeg` после `idle_timeout` без запросов (по умолчанию `90с`).
   - **Раздача:** внутренний маршрут `hydrad` `/internal/decoy/webcam/{inbound_id}/*`, проксируется из `caddy-l4` только для инбаундов `vless_cdn` с режимом заглушки `webcam`.
   - **Исправление OpSec-утечки:** если включена резервная подгрузка фото/погоды для страницы-заглушки, убрать `User-Agent: HYDRA-ULTIMATE/decoy-site` из [weather.py](../../hydra/core/weather.py#L162) и [region_image.py](../../hydra/core/region_image.py#L31) (использовать нейтральный браузерный `User-Agent`), обновлять по расписанию внутри `hydrad` раз в 12ч.
   - **Поля в конструкторе `vless_cdn` при выборе заглушки `Вебкамера`:** URL источника (RTSP/HTTP), длительность сегмента (`hls_time`), окно сегментов (`list_size`), таймаут сна (`idle_timeout`), город/координаты (опц.).

---

## 8. ТЗ на систему подписок (`hydra/subscriptions.py`)

### 8.1. Единая ссылка и Hydra JWE по умолчанию (без версионности)
- **Ровно одна ссылка и один QR-код на пользователя** (в панели больше нет выбора формата и списка из 7 ссылок):
  ```text
  https://<sub_domain>/sub/<token>#hydra-key=<43-char-base64url>
  ```
- По RFC 3986 фрагмент `#hydra-key=...` **никогда не отправляется на сервер**: `HydraBox` забирает ключ локально, а сторонние клиенты отбрасывают фрагмент.
- **Чистый формат без `/v2`:** в payload JWE используется `"api_version": "hydra.io/subscription"` (переход сразу, без legacy-ветки совместимости со старыми APK — см. HC-6).
- **Логика ответа на один `GET /sub/{token}`:**
  | Клиент | Условие распознавания | Ответ |
  | :--- | :--- | :--- |
  | **HydraBox** | `Accept` содержит `application/jose+json` / `application/vnd.hydra.subscription+json` или `User-Agent: HydraBox/...` | **Hydra JWE** (`dir` + `A256GCM`, проверка `X-HWID` / `X-Hydra-HWID`, fail-closed при превышении `hwid_limit`, `call`-outbound только при здоровом `RoomPool`). |
  | **Известные сторонние клиенты** | `User-Agent`: `Happ`, `Clash`/`FlClash`/`Mihomo`/`Stash`, `Shadowrocket`, `NekoBox`, `Throne`, `Sing-Box`/`SFA`/`Hiddify`/`Karing` | Нативный формат именно этого клиента. |
  | **Браузер** | `Accept: text/html` | Веб-портал клиента (Swiss Graphite): статус, остаток трафика/срока, QR; JS читает `location.hash` **локально** для диплинка `HydraBox`, а кнопки для `Happ` / `Clash` / `Shadowrocket` формируют чистый URL без `#hydra-key=...`. |
  | **Всё остальное (по умолчанию)** | Неизвестный `User-Agent`, `curl`, сканер, бот | **Hydra JWE по умолчанию** (без известного VPN-клиента и без ключа из `#fragment` список серверов и UUID не утекает). |
- Тихий query-параметр `?format=` сохраняется только для ручной отладки (в основном UI панели не выводится).

### 8.2. Единый пайплайн без обратного парсинга URI
- Каждый `ProtocolDriver.render_endpoints()` возвращает список типизированных **`EndpointSpec`** (`kind`, `tag`, `name`, `server`, `port`, `node_id`, `params: dict`, `singbox_outbound: dict`).
- Четыре чистых рендерера читают **только** `EndpointSpec` (полностью удаляются обратные парсеры URI и zlib-перепаковки из [clash.py](../../hydra/services/subscriptions/clash.py), [links.py](../../hydra/services/subscriptions/links.py), [client_configs.py](../../hydra/services/subscriptions/client_configs.py), [node_exports.py](../../hydra/services/subscriptions/node_exports.py)):
  1. `render_uri_list()` → `happ`, `shadowrocket`, `nekobox`, `throne`, `base64`.
  2. `render_clash()` → Mihomo / FlClash / Stash (JSON-YAML 1.2).
  3. `render_singbox()` → полный конфиг Sing-Box / Hiddify / Karing / SFA (включая `amneziawg` и `calls` при доступе).
  4. `render_hydra_jwe()` → основной формат по умолчанию ([hydrabox.py](../../hydra/services/subscriptions/hydrabox.py), но с чистым `"api_version": "hydra.io/subscription"` без `/v2`).

### 8.3. Обязательные заголовки и производительность
- **`Profile-Title: base64:<название>`** — отдаётся **всегда** (перебивает `#fragment`, чтобы `#hydra-key=...` не превращался в имя профиля в `Shadowrocket`, `Happ`, `FlClash`, `v2rayN`).
- `Subscription-Userinfo: upload=0; download=<used>; total=<quota>; expire=<unix>` и `Profile-Update-Interval`.
- **Сложность `O(1)` по числу пользователей:** вычисляются профили **только** для запрашивающего `user`, включая каскады и удалённые ноды (исправляет перебор всех юзеров на каждый GET в [node_exports.py](../../hydra/services/subscriptions/node_exports.py#L159-L180)).
- Обслуживается прямо внутри `hydrad` за `caddy-l4` — **перезапуски сервера подписок при изменении юзеров полностью исчезают** (удалить `_restart_subscriptions()` из [user_lifecycle.py](../../hydra/services/user_lifecycle.py#L462-L466)).

---

## 9. ТЗ на маршрутизацию, DNS, безопасность и файрвол

### 9.1. Маршрутизация и DNS (`hydra/routing.py`)
- Полностью отделена от WARP ([plugins/warp/routing.py](../../hydra/plugins/warp/routing.py) удаляется).
- **Outbounds:** `direct` (всегда), `block` (всегда), `warp` (нативный MASQUE Hydracore, опц. закреплённый endpoint), `node:<id>` (каскадный выход через удалённую ноду), пользовательский WireGuard/AWG relay. Никаких 1-элементных `selector` и постоянного `warp-probe-in :11880`.
- **Правила (`routing_rules`):** упорядочены по `priority` сверху вниз (`geo` из Geo-Aggregator с кэшем и обновлением в планировщике `hydrad`, `domain`, `cidr`, `protocol:bittorrent`).
- **Fail-closed:** если правило ссылается на выключенный outbound или отсутствующий geo-список — `apply()` возвращает понятную ошибку до применения (не сливает трафик в `direct` молча).
- **DNS:** встроенные в Hydracore `https` (DoH), `tls` (DoT), `quic` (DoQ) с пресетами `Cloudflare / Quad9 / AdGuard` и обязательной стратегией `ipv4_only` по умолчанию.
- **Проверка домена (`POST /api/routing/test`):** прогоняет домен по тем же скомпилированным правилам и возвращает `{ outbound_id, outbound_name, rule_label }`.

### 9.2. Единый файрвол (`hydra/firewall.py`)
Одна изолированная таблица **`table inet hydra`** в `/etc/nftables.d/hydra.nft` (подключается из `nftables.service`, переживает перезагрузку, **не трогает** чужие правила хоста):
- `set allowed_tcp_ports { type inet_service; }` — формируется декларативно из активных инбаундов + `80`, `443` + SSH-порт.
- `set allowed_udp_ports { type inet_service; }` — формируется декларативно из активных UDP-инбаундов.
- `set banned_v4 { type ipv4_addr; flags interval, timeout; }` и `banned_v6` — обновляются **атомарно** одной транзакцией `nft -f` (никаких форков `ipset add` на каждый CIDR, никаких окон пропуска трафика).

### 9.3. Безопасность (`hydra/security.py`)
- **Авто-бан сканеров заглушек:** чтение JSON-лога `caddy-l4` в `hydrad` → совпадение с паттернами сканеров (`/.env`, `/.git/`, `/wp-login`, `/xmlrpc.php`, `/actuator`, `/cgi-bin/`, `/server-status`) → запись в `security_bans` + мгновенное добавление в `nft` set на заданный TTL (исключая белые списки: CDN-префиксы Яндекса/Cloudflare и локальные сети).
- **Ручные баны:** IP / CIDR / ASN (резолв ASN асинхронно вне транзакции БД).
- **Защита SSH и панели:** опциональный тонкий враппер над системным `fail2ban` (`sshd`, `recidive`) + собственный rate-limit и авто-бан по неудачным попыткам входа в панель.
- **Секреты в диагностике:** глобальная функция `redact_config()` затирает `private_key`, `password`, `uuid`, `secret`, `psk`, `pre_shared_key`, `obfs`, `cookies`, `join_link`, `token` (исправляет утечку в [singbox_config.py](../../hydra/core/singbox_config.py#L309-L328)).

---

## 10. ТЗ на мультисерверность (`hydra-node`) и каскады

### 10.1. Состав удалённой ноды
- На удалённую VPS ставятся **только**:
  1. `Hydracore` (`sing-box.service`),
  2. `caddy-l4` *(только если на ноде есть доменные инбаунды)*,
  3. **`hydra-node`** (~500–800 строк, без SQLite, без `state.json`, без полного репозитория и `.venv`).
- **Подключение (1 команда):** `hydrad` выпускает одноразовый токен (`enroll-token`, TTL 15 мин). Скрипт на ноде обменивает его по HTTPS на клиентский mTLS-сертификат и запускает `hydra-node`. Вся логика 5 последовательных SSH-подключений и `ssh-keyscan` ([services/managed_nodes/ssh.py](../../hydra/services/managed_nodes/ssh.py)) уходит (SSH может оставаться только как опциональный запуск этой же 1 команды из панели).

### 10.2. Протокол связи (`hydra-node` → `hydrad` по mTLS WebSocket `/ws/node`)
Соединение всегда исходящее с ноды на базу — работает за NAT и **не требует** открывать порт управления на ноде. Heartbeat каждые 20с, переподключение с экспоненциальным backoff.

| Тип сообщения | Направление | Назначение |
| :--- | :--- | :--- |
| `hello` | нода → база | `node_id`, версия `Hydracore`, `boot_id`, ОС/архитектура, доступные возможности |
| `apply` | база → нода | Готовые `singbox_config`, `caddy_config` (или `null`), `nft_ports`, `banned_v4/v6`, `cookies_files` |
| `apply_ack` | нода → база | `job_id`, `ok`, `error`, `applied_hash` (при сбое нода сама откатывает конфиг) |
| `stats` | нода → база | Раз в 15с: `cpu_pct`, `ram_pct`, `disk_pct`, `uptime_sec`, дельты `(inbound_tag, user, rx, tx)` |
| `call_pool` | нода → база | Актуальное состояние `RoomPool` (если на ноде включён `calls`) |
| `call_rotate` | база → нода | Команда ротации слота/пула `calls` |

### 10.3. Каскады (2-hop `Входной сервер → Выходной сервер`)
Полностью рассчитываются на базе в `hydra/nodes.py`:
- На **выходной ноде** добавляется внутренний транзитный inbound с уникальным ключом/UUID.
- На **входной ноде** добавляется outbound на выходную ноду + правило маршрутизации по выделенному транзитному пользователю (`auth_user`).
- В подписке пользователю выдаётся **один** обычный `EndpointSpec`, без дублирования `UserAssignment` и скачивания 2 МБ бандлов `ConfirmedProfiles`.

---

## 11. ТЗ на API, безопасность админки, веб-панель, Telegram-бот и CLI

### 11.1. Безопасность админки
- `hydrad` слушает только `127.0.0.1:8448` за `caddy-l4`.
- Случайный секретный URL-префикс панели (например `/p/<16-hex>`), настраивается/ротируется через CLI или раздел `Система → Панель`.
- Пароль хранится как `Argon2id`; сессия — `HttpOnly; Secure; SameSite=Strict` cookie + CSRF-заголовок на изменяющие запросы.
- Опциональная 2FA (TOTP).
- Rate-limit на `/api/auth/login` (5 попыток / мин → временный бан в `table inet hydra`).

### 11.2. REST + SSE API (без префиксов `/v1/`)

| Группа | Маршруты |
| :--- | :--- |
| **Auth** | `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`, `POST /api/auth/totp` |
| **Обзор** | `GET /api/overview?node_id=`, `GET /api/traffic?range=24h\|7d\|30d&node_id=` |
| **Инбаунды** | `GET /api/inbounds/schemas`, `GET /api/inbounds?node_id=`, `POST /api/inbounds`, `PATCH /api/inbounds/{id}`, `DELETE /api/inbounds/{id}`, `POST /api/inbounds/{id}/duplicate`, `POST /api/inbounds/{id}/preview`, `POST /api/inbounds/{id}/calls/rotate` |
| **Пользователи** | `GET /api/users?q=&status=`, `POST /api/users`, `GET /api/users/{id}`, `PATCH /api/users/{id}`, `DELETE /api/users/{id}`, `POST /api/users/{id}/reset-traffic`, `DELETE /api/users/{id}/devices/{hwid_hash}`, `POST /api/users/{id}/rotate-jwe`, `POST /api/users/bulk` |
| **Маршрутизация** | `GET /api/routing`, `PUT /api/routing/outbounds/{id}`, `PUT /api/routing/dns`, `POST /api/routing/rules`, `PATCH /api/routing/rules/{id}`, `PUT /api/routing/rules/order`, `DELETE /api/routing/rules/{id}`, `POST /api/routing/test` |
| **Серверы** | `GET /api/nodes`, `POST /api/nodes/enroll-token`, `PATCH /api/nodes/{id}`, `DELETE /api/nodes/{id}`, `PUT /api/nodes/cascade` |
| **Система** | `GET/PUT /api/system/security`, `POST /api/system/bans`, `DELETE /api/system/bans/{ip_cidr}`, `GET/PUT /api/system/telegram`, `GET/PUT /api/system/subscriptions`, `GET /api/system/logs?filter=&q=`, `GET/POST /api/system/backups`, `POST /api/system/backups/{id}/restore`, `GET /api/system/diagnostics`, `GET/PUT /api/system/panel` |
| **Применение и задачи** | `GET /api/pending`, `POST /api/apply`, `GET /api/jobs/{id}`, `GET /api/jobs/{id}/events` (SSE) |
| **Публичные** | `GET /sub/{token}` *(опц. debug `?format=`)*, `GET /healthz` (read-only, без записи в БД) |

### 11.3. Веб-панель (Swiss Graphite)
Эталон интерфейса и UX — [design-prototype.html](./design-prototype.html):
- 6 разделов: `01 Обзор`, `02 Инбаунды` (единая таблица + конструктор по `/api/inbounds/schemas`), `03 Пользователи` (3-вкладочный инспектор: `Подписка` — **одна универсальная ссылка и один QR-код** без выбора формата и списка из 7 ссылок + свёрнутые «Отдельные конфиги» и кнопка «Страница клиента»; `Настройки`; `Протоколы`), `04 Маршрутизация`, `05 Серверы`, `06 Система` (`Безопасность`, `Telegram-бот`, `Подписки и маскировка`, `Логи и бэкапы`, `Диагностика`, `Панель`).
- Темы `Фарфор` / `Графит`, `Режим скрытия` (маскирует IP, домены, токены и ссылки), быстрый поиск `Ctrl+K`, чистый старт без технических предупреждений и без баннера `STAGED`.
- **Стек и сборка:** **Preact + TypeScript + Vite** (~30–40 КБ gzip) — компилируется в статические файлы в CI и кладётся в `hydra/web/` (на VPS **не нужны** ни Node.js, ни npm, ни Docker).

### 11.4. Telegram-бот (`hydra/telegram.py`, ~800–1000 LOC)
- Работает асинхронной задачей внутри `hydrad` (убирается отдельный `hydra-tg-admin.service` и 2 потока опроса логов).
- Функции: уведомления (`истечение подписки`, `превышение лимита`, `новые баны`, `падение ноды`) + компактные админ-команды (сводка, список/карточка/создание/блок юзера, разбан IP).
- Вызывает те же Python-сервисы `hydrad` — **ноль** дублирования парсеров `fail2ban-client` и прямых мутаций БД.

### 11.5. Компактный CLI (`hydra/cli.py`) и диагностика (`hydra/diagnostics.py`)
- CLI работает через локальный сокет `/run/hydra/hydrad.sock` (без загрузки всего графа сервисов на каждый вызов).
- Команды: `hydra status`, `hydra apply`, `hydra panel url`, `hydra panel reset-password`, `hydra backup`, `hydra restore <file>`, `hydra doctor`, `hydra migrate-legacy`, `hydra uninstall`.
- Старые 19k LOC TUI ([hydra/ui/_menus/](../../hydra/ui/_menus), [hydra/ui/plugin_managers/](../../hydra/ui/plugin_managers)) выводятся из эксплуатации после выхода панели.
- Полезные проверки из [hydra/ui/_diagnostics/](../../hydra/ui/_diagnostics) (2.8k LOC) переносятся в чистый JSON-модуль `hydra/diagnostics.py`, доступный из `06 Система → Диагностика` и `hydra doctor`.

---

## 12. Одноразовая миграция со старых установок и полный Uninstall

- **Изолированный мигратор `hydra/migrate_legacy.py` (`hydra migrate-legacy`):**
  - В обычном запуске `hydrad` не импортируется; вся логика [state_migrations.py](../../hydra/core/state_migrations.py) и [legacy_sidecars.py](../../hydra/core/legacy_sidecars.py) изолируется здесь.
  - Читает старый `/var/lib/hydra/state.json` → сохраняет резервную копию `/var/backups/hydra/legacy-state.json` → переносит:
    1. Всех пользователей с сохранением **`uuid`**, **`jwe_key`**, квот, сроков, HWID-привязок и отключённых протоколов (ни одна выданная ссылка подписки не ломается).
    2. Все включённые поддерживаемые протоколы в таблицу `inbounds` (с сохранением ключей Reality, `short_id`, доменов, портов, пиров AmneziaWG и `cookies-vk.json`).
    3. Правила маршрутизации WARP/DNS в `routing_outbounds` и `routing_rules`.
    4. Настройки Telegram-бота и подписок.
  - Валидирует сгенерированные конфиги (`sing-box check`, `caddy-l4 validate`) **до** остановки старых юнитов.
  - После успешного запуска новых служб останавливает и удаляет все старые systemd-юниты, cron-файлы и старые `iptables`/`ipset` правила.
- **Чистый `hydra uninstall`:** читает единый манифест из `hydra/runtime.py` и гарантированно удаляет все юниты, `table inet hydra`, `/etc/nftables.d/hydra.nft`, конфиги, бинарники и (по флагу) `/var/lib/hydra`.

---

## 13. Дорожная карта реализации, критерии приёмки и зафиксированные решения

### 13.1. Этапы реализации (6 независимых этапов)

| Этап | Содержание | Критерии приёмки (DoD) |
| :--- | :--- | :--- |
| **Этап 1 · Hydracore & Caddy** | HC-1 (`PROXY` v2 с `proxy_protocol_trusted`), HC-2 (HTTP-JSON `/stats` и `/sessions` на UDS для всех протоколов), HC-3 (встроенный `RoomPool` в `protocol/call/`), HC-4 (`naive`, `mtproxy` со встроенным Go WS-мостом `tg://webproxy`, `trusttunnel` plain `h2c`, раздельные пароли `shadowtls`), HC-6 (чистый `"hydra.io/subscription"` без `/v2`), сборка предсобранного `caddy-l4` в CI. | Go unit/integration тесты зелёные; `source_relay` не нужен — реальный `source_ip` виден в `/stats`; ротация комнаты `calls` не обрывает соседние соединения; нет компиляции Go на VPS; `hydracore_subscription.go` принимает чистое `"hydra.io/subscription"`. |
| **Этап 2 · Фундамент `hydrad`** | `db.py` (11 таблиц + `user_inbounds.creds_json` + миграции), `models.py`, реестр `protocols/` (все 14 типов: `vless_reality`, `vless_xhttp`, `vless_cdn`, `hysteria2`, `anytls`, `naive`, `amneziawg` `multi`, `shadowtls`, `trusttunnel`, `mieru`, `snell`, `mtproxy`, `calls`, `csqtt`), `routing.py`, `firewall.py` (`nftables`), `runtime.py` (`ApplyEngine` + `JobRunner`). | `pytest` с golden-тестами генерации `Hydracore`, `caddy-l4` и `hydra.nft`; несколько независимых `amneziawg` профилей разных поколений (`2.0`/`3.0`/`3.1`); проверка отката при битом конфиге; пересчёт портов в `nftables`. |
| **Этап 3 · Сервисы `hydrad`** | `stats.py`, `subscriptions.py` (`EndpointSpec` + единая ссылка + Hydra JWE по умолчанию без `/v2` + `Profile-Title` + портал клиента + полный экспорт AWG `.conf`/QR/`vpn://`/`wg://`/`sn://awg`), `decoy/` (статика + изолированный `webcam.py` под `hydra-media`), `security.py`, `diagnostics.py`, `cli.py`. | 0 записей в SQLite на `403`/без-HWID `/sub/*`; неизвестный `User-Agent`/`curl` получает Hydra JWE без ключа; `Profile-Title` всегда в ответе; `O(1)` рендер на 1 юзера; вебкамера стартует одним процессом `ffmpeg` под `hydra-media` и гаснет по `idle_timeout`; `redact_config()` закрывает все секреты. |
| **Этап 4 · API и веб-панель** | `api.py` (REST + SSE + auth `Argon2id` + TOTP + `/sub/*` + `/ws/node`), сборка фронтенда Swiss Graphite на **Preact + TypeScript + Vite** в `hydra/web/`, конструктор инбаундов по `/api/inbounds/schemas` (включая расширенный редактор директив AmneziaWG). | Все 6 разделов панели работают на реальном API; добавление нового протокола не требует правок UI; сборка статики без Node.js на целевом VPS; проверка XSS/CSRF/rate-limit. |
| **Этап 5 · Ноды, `csqtt` и бот** | Агент `hydra-node` (mTLS WebSocket push + каскады 2-hop), `telegram.py` внутри `hydrad`, HC-5 (нативный `protocol/csqtt/` в `Hydracore`). | Подключение ноды одной командой за NAT; мгновенный push конфига без 5-мин поллинга; каскад работает и рендерится на базе; `csqtt` работает без сайдкара `wdtt` и без `TPROXY`; бот не содержит дублированной бизнес-логики. |
| **Этап 6 · Миграция и релиз** | `migrate_legacy.py`, e2e тест апгрейда на реальном дампе старого `state.json`, полный `uninstall` на чистой Debian/Ubuntu VPS. | Старые ссылки подписок, UUID, JWE-ключи, HWID, ключи Reality и все сохранённые протоколы работают без перевыпуска; на VPS ровно 3 базовых systemd-юнита (`sing-box`, `caddy-l4`, `hydrad`); `uninstall` не оставляет хвостов. |

### 13.2. Зафиксированные решения

Все ключевые развилки закрыты, открытых блокеров для старта разработки нет:

1. **Все существующие транспортные протоколы остаются:** `vless_reality`, `vless_xhttp`, `vless_cdn` *(с живой вебкамерой)*, `hysteria2`, `anytls`, `naive`, `amneziawg`, `shadowtls`, `trusttunnel`, `mieru`, `snell`, `mtproxy`, `calls` — всё работает нативно внутри `Hydracore`. Заменяется только `wdtt` → нативный `csqtt`.
2. **Гибкий `AmneziaWG` (`multi`):** убран жёсткий потолок `desktop`/`mobile`; неограниченное число независимых профилей/инбаундов со своим поколением (`2.0`/`3.0`/`3.1`), пресетами/операторами, ручным редактированием всех директив (`Jc`, `Jmin`, `Jmax`, `S1–S4`, `H1–H4`, `I1`, поля `3.0`/`3.1`) и клиентскими оверрайдами (`DNS`, `AllowedIPs`, `PersistentKeepalive`, `MTU`).
3. **Разрешение автора `amurcanov/csqtt` получено:** HC-5 (`protocol/csqtt/` в `Hydracore`, только wire-протокол TURN/RTP без `web_panel.rs`/`rusqlite`/`tun`/`tproxy`) разблокирован и идёт в основную сборку.
4. **Полный паритет `mtproto`:** встроенный Go WebSocket-мост `tg://webproxy` реализуется сразу внутри `Hydracore` `protocol/mtproxy` с режимами `off` / `hybrid` / `web-only` — полная замена `mtproto-zig` и `mtproto-zig-web`.
5. **Стек фронтенда для `hydra/web/`:** **Preact + TypeScript + Vite** (компактная статика ~30–40 КБ gzip, сборка в CI, ноль Node.js на VPS).
6. **Единая ссылка подписки и чистый Hydra JWE по умолчанию:** у всех клиентов одна ссылка `https://<sub_domain>/sub/<token>#hydra-key=<key>` и один QR-код; **Hydra JWE** отдаётся по умолчанию (для `HydraBox` и любых неизвестных `User-Agent`), немедленный переход на чистое `"hydra.io/subscription"` без `/v2` и без legacy-совместимости со старыми APK, обязательный заголовок `Profile-Title: base64:<name>`.
