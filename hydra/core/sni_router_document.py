"""Pure, section-oriented Caddy document rendering for the SNI router."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from hydra.contracts.coercion import as_int as _as_int
from hydra.contracts.vless_cdn import (
    GATE_HOST,
    GATE_PORT,
    MEDIA_PATH_PREFIX,
    MEDIA_PLAYLIST_PATH,
    MEDIA_SEGMENT_PATH_PREFIX,
)
from hydra.core.sni_router_planning import TLS_TERMINATED_ROUTE_KINDS
from hydra.core.state_models import AppState


Backend = dict[str, Any]
ProxyFactory = Callable[..., dict[str, Any]]

# MIME медиа-семейства: без него Caddy отдал бы плейлист и сегменты как octet-stream,
# и плеер бы их не принял. Range-запросы file_server умеет сам.
PLAYLIST_CONTENT_TYPE = "application/vnd.apple.mpegurl"
SEGMENT_CONTENT_TYPE = "video/mp2t"
PLAYLIST_CACHE_CONTROL = "no-cache"
SEGMENT_CACHE_CONTROL = "public, max-age=60"


@dataclass(frozen=True)
class RenderSettings:
    """Values needed to render Caddy configuration without host access."""

    internal_ports: Mapping[str, int]
    decoy_ports: Mapping[str, int]
    relay_ports: Mapping[str, int]
    udp_relay_ports: Mapping[str, int]
    preserved_backends: frozenset[str]
    source_preservation_enabled: bool
    decoy_log: str
    trusttunnel_log: str
    vless_cdn_decoy_log: str
    admin_address: str


def proxy_handler(
    address: str,
    *,
    source_preservation_enabled: bool,
    preserve_source: bool = False,
    proxy_protocol: bool = False,
) -> dict[str, Any]:
    """Build a Caddy L4 proxy handler."""
    upstream: dict[str, Any] = {"dial": [address]}
    if preserve_source and source_preservation_enabled:
        upstream["local_address"] = ["{l4.conn.remote_addr}"]
    handler: dict[str, Any] = {
        "handler": "proxy",
        "upstreams": [upstream],
    }
    if proxy_protocol:
        handler["proxy_protocol"] = "v2"
    return handler


def decoy_listener_wrappers() -> list[dict[str, Any]]:
    """Accept L4 PROXY headers only from loopback interfaces."""
    return [
        {
            "wrapper": "proxy_protocol",
            "timeout": "1s",
            "allow": ["127.0.0.0/8", "::1/128"],
            "fallback_policy": "require",
        },
    ]


def _redirect_server() -> dict[str, Any]:
    return {
        "listen": [":80"],
        "automatic_https": {
            "disable": True,
            "disable_redirects": True,
        },
        "routes": [
            {
                "handle": [
                    {
                        "handler": "static_response",
                        "status_code": 308,
                        "headers": {
                            "Location": [
                                "https://{http.request.host}{http.request.uri}",
                            ],
                        },
                    },
                ],
            },
        ],
    }


def _static_decoy_server(
    backend: Backend,
    *,
    listen_port: int,
    root: str,
    logger: str,
    listener_wrappers: Callable[[], list[dict[str, Any]]],
) -> dict[str, Any]:
    return {
        "listen": [f"127.0.0.1:{listen_port}"],
        "listener_wrappers": listener_wrappers(),
        "automatic_https": {
            "disable": True,
            "disable_redirects": True,
        },
        "routes": [
            {
                "handle": [
                    {"handler": "file_server", "root": root},
                ],
            },
        ],
        "logs": {"logger_names": {backend["domain"]: logger}},
    }


def _trusttunnel_server(
    backend: Backend,
    settings: Any,
    *,
    relay_enabled: bool,
    listener_wrappers: Callable[[], list[dict[str, Any]]],
) -> dict[str, Any]:
    relay = relay_enabled and "trusttunnel" in settings.relay_ports
    upstream_port = settings.relay_ports["trusttunnel"] if relay else settings.internal_ports["trusttunnel"]
    transport: dict[str, Any] = {
        "protocol": "http",
        "versions": ["2"],
        "response_header_timeout": "5s",
        "tls": {"insecure_skip_verify": True},
    }
    if relay:
        transport["proxy_protocol"] = "v2"
        transport["keep_alive"] = {"enabled": False}
    decoy_handler = {
        "handler": "file_server",
        "root": "/var/www/decoy-c",
    }
    return {
        "listen": [
            f"127.0.0.1:{settings.decoy_ports['trusttunnel']}",
        ],
        "listener_wrappers": listener_wrappers(),
        "automatic_https": {
            "disable": True,
            "disable_redirects": True,
        },
        "routes": [
            {
                "match": [{"method": ["CONNECT"]}],
                "handle": [
                    {
                        "handler": "reverse_proxy",
                        "upstreams": [
                            {"dial": f"127.0.0.1:{upstream_port}"},
                        ],
                        "transport": transport,
                        "headers": {
                            "request": {
                                "set": {
                                    "Proxy-Authorization": [
                                        "{http.request.header.Proxy-Authorization}",
                                    ],
                                    "Authorization": [
                                        "{http.request.header.Authorization}",
                                    ],
                                    "Host": ["{http.request.hostport}"],
                                },
                            },
                        },
                        "handle_response": [
                            {
                                "match": {
                                    "status_code": [502, 503, 504],
                                },
                                "routes": [
                                    {
                                        "handle": [
                                            decoy_handler.copy(),
                                        ],
                                    },
                                ],
                            },
                        ],
                    },
                ],
            },
            {"handle": [decoy_handler.copy()]},
        ],
        "errors": {
            "routes": [{"handle": [decoy_handler.copy()]}],
        },
        "logs": {
            "logger_names": {
                backend["domain"]: "trusttunnel",
            },
        },
    }


def _static_handlers(
    content_type: str,
    cache_control: str,
    decoy_handler: dict[str, Any],
) -> list[dict[str, Any]]:
    """Обработчики статики с явным Content-Type: file_server взял бы его по расширению,
    а для HLS-типов его может не оказаться в таблице MIME. Range отдаёт сам file_server."""
    headers = {
        "Content-Type": [content_type],
        "Cache-Control": [cache_control],
    }
    return [{"handler": "headers", "response": {"set": headers}}, decoy_handler.copy()]


def _static_route(
    match_path: str,
    content_type: str,
    cache_control: str,
    decoy_handler: dict[str, Any],
) -> dict[str, Any]:
    return {
        "match": [{"path": [match_path]}],
        "handle": _static_handlers(content_type, cache_control, decoy_handler),
    }


def _media_playlist_route(decoy_handler: dict[str, Any]) -> dict[str, Any]:
    """Плейлист идёт через сторожа: он поднимает поток по требованию и гасит по простою.

    Сегменты рядом остаются статикой — это мегабайты неизменяемых файлов, гонять их через
    python незачем. Сторожу достаётся только плейлист: он крошечный и запрашивается
    постоянно, то есть служит естественным пульсом зрителя.

    Сторож лежит (5xx) → отдаём тот же плейлист статикой: медиа-путь не должен зиять
    голой ошибкой даже тогда, когда сторож не поднялся.
    """
    return {
        "match": [{"path": [MEDIA_PLAYLIST_PATH]}],
        "handle": [
            {
                "handler": "reverse_proxy",
                "upstreams": [{"dial": f"{GATE_HOST}:{GATE_PORT}"}],
                # Сторож на холодном старте ждёт первый сегмент: ffmpeg поднимается, тянет
                # источник и режет по кейфрейму — это секунды, и таймаут должен их пережить.
                "transport": {"protocol": "http", "response_header_timeout": "40s"},
                "handle_response": [
                    {
                        "match": {"status_code": [502, 503, 504]},
                        "routes": [
                            {
                                "handle": _static_handlers(
                                    PLAYLIST_CONTENT_TYPE,
                                    PLAYLIST_CACHE_CONTROL,
                                    decoy_handler,
                                ),
                            },
                        ],
                    },
                ],
            },
        ],
    }


def _decoy_routes(
    path: str,
    assets_prefix: str,
    proxy: dict[str, Any],
    decoy_handler: dict[str, Any],
    *,
    media_prefix: str = "",
) -> list[dict[str, Any]]:
    """Таблица маршрутов: туннель, затем медиа сайта, затем статика, затем сайт.

    Порядок — часть контракта. Туннель идёт первым по своему точному пути и поэтому
    не может быть перехвачен медиа-маршрутом `/api/media/*` (Caddy берёт первое совпадение).
    Сайт идёт последним и ничего не перехватывает.
    """
    routes: list[dict[str, Any]] = [
        {
            "match": [{"path": [path, f"{path}/*"]}],
            "handle": [proxy],
        },
    ]
    if media_prefix:
        # Плейлист — через сторожа (он поднимает поток по требованию), сегменты — статикой
        # из корня сайта: /api/media/seg/... → {decoy_root}/api/media/seg/...
        routes.append(_media_playlist_route(decoy_handler))
        routes.append(
            _static_route(
                f"{MEDIA_SEGMENT_PATH_PREFIX.rstrip('/')}/*",
                SEGMENT_CONTENT_TYPE,
                SEGMENT_CACHE_CONTROL,
                decoy_handler,
            ),
        )
    if assets_prefix:
        routes.append(
            {
                "match": [{"path": [f"{assets_prefix}/*"]}],
                "handle": [
                    {
                        "handler": "headers",
                        "response": {
                            "set": {
                                "Cache-Control": ["public, max-age=86400"],
                            },
                        },
                    },
                    decoy_handler.copy(),
                ],
            },
        )
    routes.append({"handle": [decoy_handler.copy()]})
    return routes


def _path_proxy_decoy_server(
    backend: Backend,
    settings: Any,
    *,
    listener_wrappers: Callable[[], list[dict[str, Any]]],
) -> dict[str, Any]:
    path = str(backend["proxy_path"]).rstrip("/")
    # Префикс статики объявляет сам протокол: если он его не заявил, таблица маршрутов
    # остаётся прежней — два маршрута, как у остальных протоколов.
    assets_prefix = str(backend.get("assets_prefix") or "").rstrip("/")
    # Медиа-семейство обслуживаем статикой только там, где в нём же живёт туннель:
    # путь заявлен внутри /api/media/* — значит, плейлист и сегменты сайта — соседи
    # боевого пути, а не отдельный префикс. У чужих http-протоколов путь снаружи,
    # и их таблица маршрутов не меняется.
    media_prefix = MEDIA_PATH_PREFIX if path.startswith(f"{MEDIA_PATH_PREFIX}/") else ""
    exact_source = str(backend["name"]) in settings.relay_ports
    upstream_port = settings.relay_ports[str(backend["name"])] if exact_source else _as_int(backend["port"])
    upstream_tls = bool(backend.get("upstream_tls", True))
    transport: dict[str, Any] = {
        "protocol": "http",
        # Явный h2c: без TLS Caddy иначе ждёт HTTP/1.1, и расшифрованный поток CDN
        # до ядра не доходит. TLS на этом плече — только там, где его заявил маршрут.
        "versions": ["2"] if upstream_tls else ["2", "h2c"],
        "response_header_timeout": "30s",
    }
    if upstream_tls:
        transport["tls"] = {"server_name": str(backend["domain"])}
    if exact_source:
        # A PROXY header describes one downstream TCP peer.  Prevent HTTP/2
        # connection reuse from mixing several clients behind one header.
        transport["proxy_protocol"] = "v2"
        transport["keep_alive"] = {"enabled": False}
    decoy_handler = {
        "handler": "file_server",
        "root": str(backend["decoy_root"]),
    }
    proxy = {
        "handler": "reverse_proxy",
        "upstreams": [
            {"dial": f"127.0.0.1:{upstream_port}"},
        ],
        "flush_interval": -1,
        "transport": transport,
        "headers": {
            "request": {
                "set": {
                    # Публичное имя, а не origin: клиент тоже ходит на публичное имя,
                    # и ядро должно видеть то же самое.
                    "Host": [str(backend.get("public_host") or backend["domain"])],
                },
            },
            # Туннель не должен кешироваться нигде по пути.
            "response": {
                "set": {
                    "Cache-Control": ["no-store, no-transform"],
                },
            },
        },
        "handle_response": [
            {
                "match": {"status_code": [502, 503, 504]},
                "routes": [
                    {"handle": [decoy_handler.copy()]},
                ],
            },
        ],
    }
    server: dict[str, Any] = {
        "listen": [f"127.0.0.1:{_as_int(backend['decoy_port'])}"],
        "listener_wrappers": listener_wrappers(),
        "automatic_https": {
            "disable": True,
            "disable_redirects": True,
        },
        "routes": _decoy_routes(
            path,
            assets_prefix,
            proxy,
            decoy_handler,
            media_prefix=media_prefix,
        ),
        "errors": {
            "routes": [{"handle": [decoy_handler.copy()]}],
        },
        "logs": {
            "logger_names": {
                str(backend["domain"]): ("vless-cdn-decoy" if backend["name"] == "vless_cdn" else "decoy"),
            },
        },
    }
    if backend.get("origin_http2"):
        # Расшифрованный поток от CDN может быть HTTP/2; без h2c здесь внутренний
        # сервер понял бы только HTTP/1.1, и туннель бы не поднялся.
        server["protocols"] = ["h1", "h2c"]
    return server


def http_servers(
    backends: list[Backend],
    settings: Any,
    *,
    relay_enabled: bool,
    listener_wrappers: Callable[[], list[dict[str, Any]]],
) -> dict[str, Any]:
    """Render redirect and protocol decoy servers."""
    servers = {"https_redirect": _redirect_server()}
    by_name = {str(item["name"]): item for item in backends}
    if anytls := by_name.get("anytls"):
        servers["anytls_decoy"] = _static_decoy_server(
            anytls,
            listen_port=settings.decoy_ports["anytls"],
            root="/var/www/decoy-b",
            logger="decoy",
            listener_wrappers=listener_wrappers,
        )
    if trusttunnel := by_name.get("trusttunnel"):
        servers["trusttunnel_decoy"] = _trusttunnel_server(
            trusttunnel,
            settings,
            relay_enabled=relay_enabled,
            listener_wrappers=listener_wrappers,
        )
    if hysteria2 := by_name.get("hysteria2"):
        servers["hysteria2_decoy"] = _static_decoy_server(
            hysteria2,
            listen_port=settings.decoy_ports["hysteria2"],
            root="/var/www/decoy-hysteria2",
            logger="decoy",
            listener_wrappers=listener_wrappers,
        )
    for backend in backends:
        if backend.get("route_kind") != "http_path_proxy":
            continue
        servers[f"{backend['name']}_decoy"] = _path_proxy_decoy_server(
            backend,
            settings,
            listener_wrappers=listener_wrappers,
        )
    return servers


def _logging(settings: RenderSettings) -> dict[str, Any]:
    return {
        "logs": {
            "default": {"writer": {"output": "discard"}},
            "decoy": {
                "writer": {
                    "output": "file",
                    "filename": settings.decoy_log,
                },
                "include": ["http.log.access.decoy"],
                "level": "INFO",
            },
            "vless-cdn-decoy": {
                "writer": {
                    "output": "file",
                    "filename": settings.vless_cdn_decoy_log,
                },
                "include": ["http.log.access.vless-cdn-decoy"],
                "level": "INFO",
            },
            # The layer4 JSON logger that fed AntiDPI's generic TLS
            # observations is gone: nothing reads it since the evidence
            # contraction, so keeping the writer would only grow a log nobody
            # consults.
            "trusttunnel": {
                "writer": {
                    "output": "file",
                    "filename": settings.trusttunnel_log,
                },
                "include": ["http.log.access.trusttunnel"],
                "level": "INFO",
            },
        },
    }


def _tls_app(backends: list[Backend]) -> dict[str, Any]:
    certificates = [
        {
            "certificate": backend["cert_file"],
            "key": backend["key_file"],
        }
        for backend in backends
        if (
            (
                backend["name"] in ("anytls", "trusttunnel", "hysteria2")
                or backend.get("route_kind") in TLS_TERMINATED_ROUTE_KINDS
            )
            and backend["cert_file"]
            and backend["key_file"]
        )
    ]
    return {"certificates": {"load_files": certificates}} if certificates else {}


def _tls_handler(backend: Backend) -> dict[str, Any]:
    """Terminate TLS only when a complete certificate pair is planned."""
    if not backend.get("cert_file") or not backend.get("key_file"):
        raise ValueError(
            f"TLS material is missing for {backend['name']} domain {backend['domain']}",
        )
    handler: dict[str, Any] = {"handler": "tls"}
    if backend.get("origin_http2"):
        # CDN может идти к origin по HTTP/2. Мультиплексор завершает TLS и отдаёт
        # расшифрованный поток дальше; внутренний сервер принимает h2c, потому что
        # h2c есть в его protocols, — иначе половина хопа говорила бы на другом языке.
        handler["connection_policies"] = [{"alpn": ["h2", "http/1.1"]}]
    elif backend.get("route_kind") == "http_reverse_proxy":
        # WEB-релей — обычный HTTP/1.1-сервер за завершением TLS (WebSocket
        # upgrade), поэтому здесь согласуется только http/1.1: расшифрованный
        # поток уходит в релей как есть, без h2-фреймов.
        handler["connection_policies"] = [{"alpn": ["http/1.1"]}]
    return handler


def _tls_route(
    backend: Backend,
    settings: RenderSettings,
    *,
    relay_enabled: bool,
    proxy_factory: ProxyFactory,
) -> dict[str, Any] | None:
    name = backend["name"]
    domain = backend["domain"]
    port = backend["port"]
    match = [{"tls": {"sni": [domain]}}]

    if backend.get("route_kind") == "tls_passthrough":
        # Reality terminates TLS itself: the multiplexer only reads the SNI.
        exact_source = name in settings.relay_ports
        target_port = settings.relay_ports[name] if exact_source else port
        return {
            "match": match,
            "handle": [
                proxy_factory(
                    f"127.0.0.1:{target_port}",
                    proxy_protocol=exact_source,
                ),
            ],
        }

    if backend.get("route_kind") == "http_reverse_proxy":
        # The WEB bridge needs the whole origin: TLS is terminated here and the
        # decrypted HTTP/WebSocket stream is forwarded unchanged to the relay.
        handlers = [
            _tls_handler(backend),
            proxy_factory(f"127.0.0.1:{port}"),
        ]
    elif backend.get("route_kind") == "http_path_proxy":
        handlers = [
            _tls_handler(backend),
            proxy_factory(
                f"127.0.0.1:{backend['decoy_port']}",
                proxy_protocol=True,
            ),
        ]
    elif name == "naive":
        handlers = [
            proxy_factory(f"127.0.0.1:{port}", proxy_protocol=True),
        ]
    elif name == "shadowtls":
        target = settings.relay_ports["shadowtls"] if relay_enabled else port
        handlers = [
            proxy_factory(
                f"127.0.0.1:{target}",
                proxy_protocol=relay_enabled,
            ),
        ]
    elif name == "anytls":
        target = settings.relay_ports["anytls"] if relay_enabled else port
        handlers = [
            _tls_handler(backend),
            {
                "handler": "subroute",
                "routes": [
                    {
                        "match": [{"not": [{"http": []}]}],
                        "handle": [
                            proxy_factory(
                                f"127.0.0.1:{target}",
                                proxy_protocol=relay_enabled,
                            ),
                        ],
                    },
                    {
                        "handle": [
                            proxy_factory(
                                f"127.0.0.1:{settings.decoy_ports['anytls']}",
                                proxy_protocol=True,
                            ),
                        ],
                    },
                ],
            },
        ]
    elif name in ("trusttunnel", "hysteria2"):
        handlers = [
            _tls_handler(backend),
            proxy_factory(
                f"127.0.0.1:{settings.decoy_ports[name]}",
                proxy_protocol=True,
            ),
        ]
    elif name == "sub_server":
        # The subscription server records which device asked for a config, so
        # it needs the real peer rather than the multiplexer's loopback address.
        handlers = [proxy_factory(f"127.0.0.1:{port}", proxy_protocol=True)]
    else:
        return None
    return {"match": match, "handle": handlers}


def _tls_routes(
    backends: list[Backend],
    settings: RenderSettings,
    *,
    relay_enabled: bool,
    proxy_factory: ProxyFactory,
) -> list[dict[str, Any]]:
    routes = [
        route
        for backend in backends
        if (
            route := _tls_route(
                backend,
                settings,
                relay_enabled=relay_enabled,
                proxy_factory=proxy_factory,
            )
        )
    ]
    fallback = next(
        (item for item in backends if item["name"] in ("anytls", "trusttunnel")),
        None,
    )
    if fallback:
        fallback_port = settings.decoy_ports[str(fallback["name"])]
        routes.append(
            {
                "handle": [
                    _tls_handler(fallback),
                    proxy_factory(
                        f"127.0.0.1:{fallback_port}",
                        proxy_protocol=True,
                    ),
                ],
            },
        )
    return routes


def _quic_server(
    backends: list[Backend],
    state: AppState,
    settings: RenderSettings,
    *,
    relay_enabled: bool,
    quic_owner: Callable[[AppState], str | None],
    proxy_factory: ProxyFactory,
) -> dict[str, Any] | None:
    owner = quic_owner(state)
    if not owner:
        return None
    backend = next(
        (item for item in backends if item["name"] == owner),
        None,
    )
    if not backend:
        raise ValueError(f"QUIC backend {owner} отсутствует в Caddy config")
    udp_relay_enabled = relay_enabled and backend["name"] in settings.udp_relay_ports
    target_port = settings.udp_relay_ports[str(backend["name"])] if udp_relay_enabled else backend["port"]
    return {
        "listen": ["udp/:443"],
        "routes": [
            {
                "handle": [
                    proxy_factory(
                        f"udp/127.0.0.1:{target_port}",
                        preserve_source=(backend["name"] in settings.preserved_backends),
                        proxy_protocol=udp_relay_enabled,
                    ),
                ],
            },
        ],
    }


def generate_config(
    backends: list[Backend],
    state: AppState,
    settings: RenderSettings,
    *,
    antidpi_enabled: Callable[[AppState], bool],
    quic_owner: Callable[[AppState], str | None],
    proxy_factory: ProxyFactory,
    listener_wrappers: Callable[[], list[dict[str, Any]]],
) -> dict[str, Any]:
    """Render a complete Caddy document from an already validated plan."""
    relay_enabled = antidpi_enabled(state)
    servers: dict[str, Any] = {
        "tls_mux": {
            "listen": [":443"],
            "routes": _tls_routes(
                backends,
                settings,
                relay_enabled=relay_enabled,
                proxy_factory=proxy_factory,
            ),
        },
    }
    quic = _quic_server(
        backends,
        state,
        settings,
        relay_enabled=relay_enabled,
        quic_owner=quic_owner,
        proxy_factory=proxy_factory,
    )
    if quic:
        servers["quic_mux"] = quic

    apps: dict[str, Any] = {
        "layer4": {"servers": servers},
        "http": {
            "servers": http_servers(
                backends,
                settings,
                relay_enabled=relay_enabled,
                listener_wrappers=listener_wrappers,
            ),
        },
    }
    if tls := _tls_app(backends):
        apps["tls"] = tls
    return {
        "admin": {"listen": settings.admin_address},
        "logging": _logging(settings),
        "apps": apps,
    }


__all__ = [
    "PLAYLIST_CACHE_CONTROL",
    "PLAYLIST_CONTENT_TYPE",
    "RenderSettings",
    "SEGMENT_CACHE_CONTROL",
    "SEGMENT_CONTENT_TYPE",
    "decoy_listener_wrappers",
    "generate_config",
    "http_servers",
    "proxy_handler",
]
