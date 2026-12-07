"""Validate a release tag and extract its section from CHANGELOG.md."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hydra import __version__


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("--output", default="release-notes.md")
    args = parser.parse_args()

    version = args.tag.removeprefix("v")
    if version != __version__:
        raise SystemExit(f"tag {args.tag} does not match hydra.__version__ {__version__}")
    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    pattern = re.compile(
        rf"^## \[{re.escape(version)}\].*?\n(?P<body>.*?)(?=^## \[|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(changelog)
    if match is None:
        raise SystemExit(f"CHANGELOG.md has no release section for {version}")
    notes = match.group("body").strip()
    footer = "\n".join(
        [
            "",
            "---",
            "",
            "### Установка и обновление",
            "",
            "Новая установка на чистую VPS (Ubuntu 22.04+ / Debian 12+):",
            "",
            "```bash",
            "curl -fsSL https://raw.githubusercontent.com/gr33nimax/HYDRA-ULTIMATE/main/bootstrap.sh | sudo bash",
            "```",
            "",
            "Атомарное обновление существующей установки (с preflight и откатом):",
            "",
            "```bash",
            "curl -fsSL https://raw.githubusercontent.com/gr33nimax/HYDRA-ULTIMATE/main/updater.sh | sudo bash",
            "```",
            "",
            "Документация: "
            "[UPGRADE.md](https://github.com/gr33nimax/HYDRA-ULTIMATE/blob/main/docs/UPGRADE.md) · "
            "[CHANGELOG.md](https://github.com/gr33nimax/HYDRA-ULTIMATE/blob/main/CHANGELOG.md) · "
            "[COMPATIBILITY.md](https://github.com/gr33nimax/HYDRA-ULTIMATE/blob/main/docs/COMPATIBILITY.md)",
            "",
            "### Поддержать проект",
            "",
            "HYDRA развивается открыто и бесплатно — без телеметрии, подписок и платных модулей.",
            "Если проект экономит вам время и стабильно держит обход:",
            "",
            "- Поддержать разработку (Tribute): https://web.tribute.tg/d/QHN",
            "- Новости и обсуждения в Telegram: https://t.me/hydraucb",
        ]
    )
    Path(args.output).write_text(f"{notes}{footer}\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
