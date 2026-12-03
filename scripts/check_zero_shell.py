#!/usr/bin/env python3
"""
Статический линтер инварианта Zero-Shell / Zero-CLI-Subprocess.

Проверяет все Rust-исходники в crates/*/src/**/*.rs на отсутствие прямого
или косвенного запуска оболочек и сетевых/системных CLI-утилит
(sh, bash, nft, ip, iptables, journalctl, ping, tcpdump, sysctl и т.п.).
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATES_DIR = ROOT / "crates"

# Демоны и библиотеки, в которых запрещён любой std::process::Command
STRICT_NO_PROCESS_CRATES = {
    "packet-core",
    "firewall-crypto",
    "firewall-config",
    "policy-ir",
    "policy-core",
    "firewall-netlink",
    "firewall-privileged",
    "firewall-telemetry",
    "firewall-diag",
    "firewall-api",
    "firewall-update",
}

FORBIDDEN_COMMAND_RE = re.compile(
    r"""(?:std::process::Command|tokio::process::Command|Command::new)\s*\(\s*["']([^"']+)["']""",
    re.MULTILINE,
)

PROCESS_IMPORT_RE = re.compile(r"\b(?:std|tokio)::process::Command\b")

FORBIDDEN_BINARIES = {
    "sh",
    "/bin/sh",
    "bash",
    "/bin/bash",
    "dash",
    "zsh",
    "nft",
    "/usr/sbin/nft",
    "ip",
    "/usr/sbin/ip",
    "iptables",
    "iptables-nft",
    "ip6tables",
    "brctl",
    "ifup",
    "ifdown",
    "journalctl",
    "ping",
    "ping6",
    "traceroute",
    "mtr",
    "tcpdump",
    "dig",
    "sysctl",
    "tar",
    "conntrack",
}


def strip_comments_and_tests(source: str) -> str:
    """Удаляет однострочные комментарии и блок #[cfg(test)] mod tests для снижения ложных срабатываний."""
    # Обрезаем только хвостовой #[cfg(test)] модуль, если он начинается на верхнем уровне
    idx = source.find("\n#[cfg(test)]")
    if idx != -1:
        source = source[:idx]
    lines = []
    for line in source.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        lines.append(line)
    return "\n".join(lines)


def main() -> int:
    if not CRATES_DIR.is_dir():
        print(f"ERROR: не найдена директория {CRATES_DIR}", file=sys.stderr)
        return 2

    violations: list[str] = []

    for crate_dir in sorted(CRATES_DIR.iterdir()):
        if not crate_dir.is_dir():
            continue
        crate_name = crate_dir.name
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue

        for rs_file in sorted(src_dir.rglob("*.rs")):
            raw = rs_file.read_text(encoding="utf-8")
            code = strip_comments_and_tests(raw)
            rel_path = rs_file.relative_to(ROOT)

            if crate_name in STRICT_NO_PROCESS_CRATES and PROCESS_IMPORT_RE.search(code):
                violations.append(
                    f"{rel_path}: запрещено использование std/tokio::process::Command в крейте {crate_name}"
                )

            for match in FORBIDDEN_COMMAND_RE.finditer(code):
                binary = match.group(1)
                if binary in FORBIDDEN_BINARIES or crate_name in STRICT_NO_PROCESS_CRATES:
                    violations.append(
                        f"{rel_path}: запрещённый запуск подпроцесса '{binary}'"
                    )

    if violations:
        print("ZERO-SHELL LINT FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print("Zero-Shell lint passed: запрещённых вызовов Command/shell не обнаружено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
