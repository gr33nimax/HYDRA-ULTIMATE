# HYDRA

Панель управления и оркестратор прокси-стека на базе **Hydracore** (`sing-box` с `hydractl`) и **Caddy L4**.

## Архитектура

- **Ядро (`sing-box.service`)** — все 14 транспортов, DNS, правила маршрутизации, удалённые `.srs` rule-set, WARP/MASQUE, каскады и горячая синхронизация пользователей через `/run/hydra/core.sock`.
- **Edge (`caddy-l4.service`)** — мультиплексирование TCP/443 по SNI, автоматический TLS (ACME), статические декои (11 тем) и mTLS-прокси для `/ws/node`.
- **Контроль (`hydrad.service`)** — FastAPI REST/SSE, SQLite WAL (11 таблиц), встроенный Telegram-бот, веб-панель **Swiss Graphite** (Preact + TypeScript, собирается в `hydra/web/`), а также внутренний сокет `/run/hydra/hydrad.sock` для `hydra` CLI.
- **Ноды (`hydra-node`)** — лёгкий zero-dependency агент (исходящий mTLS WebSocket к `/ws/node`), без SQLite и клона репозитория.

Поддерживаемые протоколы: VLESS Reality, VLESS XHTTP, VLESS CDN (static decoy / webcam HLS), Hysteria2, AnyTLS, ShadowTLS, NaiveProxy, Mieru, TrustTunnel, Snell, AmneziaWG (`2.0`/`3.0`/`3.1`, включая `multi`), MTProto, CSQTT и Calls (VK RoomPool с QR-входом).

Подписки используют единую ссылку с `#hydra-key=...` и формат **Hydra JWE** по умолчанию (`api_version: "hydra.io/subscription"`). HTML-портал считывает ключ локально в браузере и поддерживает прямое скачивание `.conf` для AmneziaWG.

## Установка

Ubuntu 22.04+ / Debian 12+, `root`:

```bash
sudo bash install.sh --domain panel.example.com
```

Без `--domain` панель слушает `127.0.0.1:8448` и открывается через SSH-туннель:

```bash
ssh -L 8448:127.0.0.1:8448 root@<SERVER_IP>
```

Текущий адрес и секретный путь:

```bash
hydra panel url
```

## Разработка и проверки

```bash
# Бэкенд
ruff check hydra tests
pytest -v

# Фронтенд (Swiss Graphite)
cd web
npm ci
npx tsc --noEmit
npm run build
```

## Лицензия

GPLv3 — см. [LICENSE](LICENSE).
