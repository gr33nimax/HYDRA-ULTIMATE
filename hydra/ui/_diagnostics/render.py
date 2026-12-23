"""TUI rendering and dispatch for server diagnostic tools."""
from __future__ import annotations

from hydra.core.state_models import AppState
from hydra.services.application import ApplicationService
from hydra.ui._diagnostics.censorship_checks import test_censorcheck
from hydra.ui._diagnostics.censorship_radar import test_tspu_and_sni
from hydra.ui._diagnostics.network_checks import test_ip_region
from hydra.ui._diagnostics.performance_checks import (
    test_network_speed,
    test_vps_resources,
)
from hydra.ui.tui import clear, kv, menu, panel


def menu_diagnostics(state: AppState, app: ApplicationService) -> None:
    """Меню раздела «Тестирование и отладка»."""
    _ = state
    monitoring = app.monitoring
    while True:
        clear()

        load_str = "—"
        averages = monitoring.load_averages()
        if averages is not None:
            load_str = f"{averages[0]:.2f}, {averages[1]:.2f}"

        panel(
            "🛠️  ТЕСТИРОВАНИЕ СЕРВЕРА",
            [
                kv("Загрузка CPU (LA):", load_str),
                kv("Текущее время:", monitoring.local_time("%Y-%m-%d %H:%M:%S")),
            ],
        )

        choice = menu(
            [
                (
                    "1",
                    "🌍 IP, GeoIP и доступность сервисов",
                    "Регион IPv4/IPv6, AI (ChatGPT/Claude/Gemini), Google, YouTube",
                ),
                (
                    "2",
                    "🛡️  Блокировки, DNS и Telegram DC",
                    "DPI/РКН, обрыв 16–20KB, DNS-спуфинг (DoH/DoT), DC Telegram",
                ),
                (
                    "3",
                    "📡 ТСПУ-радар из РФ и проверка SNI",
                    "Доступность с провайдеров РФ (RIPE Atlas) + тест Reality SNI",
                ),
                (
                    "4",
                    "🚀 Скорость канала: РФ и Мир",
                    "Актуальные iPerf3 по РФ (itdoginfo) + 6-поточный HTTPS CDN",
                ),
                (
                    "5",
                    "⚙️  Тест VPS: CPU, Steal%, диск и стек",
                    "Оверселл хостера, SHA256 (1/N потоков), NVMe/IOPS, BBR",
                ),
                ("0", "↩ Назад", "Возврат в главное меню"),
            ],
            "ВЫБОР ТЕСТА",
        )

        if choice == "0":
            break
        if choice == "1":
            test_ip_region(app)
        elif choice == "2":
            test_censorcheck(app)
        elif choice == "3":
            test_tspu_and_sni(app)
        elif choice == "4":
            test_network_speed(app)
        elif choice == "5":
            test_vps_resources(app)
