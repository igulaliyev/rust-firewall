#!/usr/bin/env python3
"""
Статический линтер инварианта Zero-Shell / Zero-CLI-Subprocess / Zero-Unsafe.

Проверяет все Rust-исходники в crates/*/src/**/*.rs и crates/*/build.rs на отсутствие:
- прямого или алиасированного запуска оболочек и внешних процессов (std/tokio::process::Command,
  CommandExt, rustix::process::exec, libc::system/popen/exec);
- обхода запрета небезопасного кода (#[allow(unsafe_code)], #[warn(unsafe_code)], ключевого слова unsafe).
Удаление #[cfg(test)] выполняется со сбалансированным подсчётом скобок `{...}` с учётом
строковых литералов, raw-строк (`r#"..."#`, `br#"..."#`) и символьных литералов (`'{'`, `'}'`).
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATES_DIR = ROOT / "crates"

# Все 18 боевых крейтов workspace обязаны не вызывать внешние процессы / оболочки
STRICT_NO_PROCESS_CRATES = {
    "packet-core",
    "firewall-crypto",
    "firewall-config",
    "policy-ir",
    "policy-core",
    "firewall-netlink",
    "firewall-privileged",
    "firewall-services",
    "firewall-l7-guard",
    "firewall-ti-ingestor",
    "firewall-dns-proxy",
    "firewall-ha",
    "firewall-agent",
    "firewall-telemetry",
    "firewall-diag",
    "firewall-api",
    "firewall-update",
    "firewall-cli",
}

FORBIDDEN_COMMAND_RE = re.compile(
    r"""(?:std\s*::\s*process\s*::\s*Command|tokio\s*::\s*process\s*::\s*Command|Command\s*::\s*new)\s*\(\s*["']([^"']+)["']""",
    re.MULTILINE,
)

# Обнаруживаем любые импорты/вызовы std::process / tokio::process (включая пробелы вокруг :: и групповые use)
# кроме безопасных ExitCode и id()
PROCESS_MODULE_RE = re.compile(
    r"(?:\b(?:std|tokio)\s*::\s*process\b(?!\s*::\s*(?:ExitCode\b|id\s*\())|\buse\s+(?:std|tokio)\s*::\s*\{[^}]*\bprocess\b)"
)
FORBIDDEN_EXEC_PATTERNS = [
    (re.compile(r"\bCommand\s*::\s*new\s*\("), "запрещён вызов Command::new(...)"),
    (re.compile(r"\bCommandExt\b"), "запрещён трейт CommandExt"),
    (re.compile(r"\brustix\s*::\s*process\s*::\s*exec"), "запрещён вызов rustix::process::exec*"),
    (re.compile(r"\blibc\s*::\s*(?:system|popen|exec\w*)\b"), "запрещён вызов libc::system/popen/exec"),
    (
        re.compile(r"#!?\s*\[\s*(?:allow|warn)\s*\([^)]*unsafe_code"),
        "запрещено ослабление #[allow/warn(unsafe_code)]",
    ),
]
RAW_UNSAFE_RE = re.compile(r"\bunsafe\b")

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
    "tc",
    "wg",
    "wg-quick",
    "birdc",
    "unbound-control",
    "suricata",
    "conntrackd",
    "swanctl",
}


def _try_raw_string_start(source: str, idx: int) -> tuple[int, int] | None:
    """Если в позиции idx начинается raw-строка r#*\" / br#*\" / cr#*\", возвращает (end_quote_idx+1, hash_count)."""
    n = len(source)
    ch = source[idx]
    nxt = source[idx + 1] if idx + 1 < n else ""
    if ch == "r":
        j = idx + 1
    elif ch in ("b", "c") and nxt == "r":
        j = idx + 2
    else:
        return None
    h = 0
    while j < n and source[j] == "#":
        h += 1
        j += 1
    if j < n and source[j] == '"':
        return (j + 1, h)
    return None


def _is_char_literal_start(source: str, idx: int) -> bool:
    """Отличает символьный литерал `'a'` / `'{'` / `'\\''` / `'\\u{...}'` от lifetime `'a` / `'static`."""
    n = len(source)
    if source[idx] != "'" or idx + 2 >= n:
        return False
    if source[idx + 1] == "\\":
        return idx + 3 < n
    return source[idx + 2] == "'"


def strip_comments_preserving_strings(source: str) -> str:
    """Удаляет однострочные `//` и многострочные (в т.ч. вложенные) `/* ... */` комментарии, сохраняя строковые литералы."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    in_char = False
    raw_hashes: int | None = None
    block_depth = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if raw_hashes is not None:
            if ch == '"':
                hashes = 0
                j = i + 1
                while j < n and source[j] == "#" and hashes < raw_hashes:
                    hashes += 1
                    j += 1
                if hashes == raw_hashes:
                    out.append(source[i:j])
                    i = j
                    raw_hashes = None
                    continue
            out.append(ch)
            i += 1
            continue

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue

        # Старт комментария
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue

        raw_start = _try_raw_string_start(source, i)
        if raw_start is not None:
            end_pos, h = raw_start
            out.append(source[i:end_pos])
            i = end_pos
            raw_hashes = h
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        if _is_char_literal_start(source, i):
            in_char = True
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def blank_string_and_char_literals(code: str) -> str:
    """Заменяет содержимое строковых, raw-строковых и символьных литералов пробелами для точного поиска ключевых слов."""
    out: list[str] = []
    i = 0
    n = len(code)
    in_string = False
    in_char = False
    raw_hashes: int | None = None

    while i < n:
        ch = code[i]
        if raw_hashes is not None:
            if ch == '"':
                hashes = 0
                j = i + 1
                while j < n and code[j] == "#" and hashes < raw_hashes:
                    hashes += 1
                    j += 1
                if hashes == raw_hashes:
                    out.append('"' + "#" * raw_hashes)
                    i = j
                    raw_hashes = None
                    continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == '"':
                in_string = False
                out.append('"')
            else:
                out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if in_char:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == "'":
                in_char = False
                out.append("'")
            else:
                out.append(" ")
            i += 1
            continue

        raw_start = _try_raw_string_start(code, i)
        if raw_start is not None:
            end_pos, h = raw_start
            out.append(code[i:end_pos])
            i = end_pos
            raw_hashes = h
            continue

        if ch == '"':
            in_string = True
            out.append('"')
            i += 1
            continue

        if _is_char_literal_start(code, i):
            in_char = True
            out.append("'")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_cfg_test_items(code: str) -> str:
    """Точечно вырезает только блоки/элементы, аннотированные `#[cfg(test)]`, строго по балансу `{...}`
    с учётом обычных строк, raw-строк и символьных литералов."""
    result: list[str] = []
    i = 0
    n = len(code)
    attr_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")

    while i < n:
        m = attr_re.search(code, i)
        if m is None:
            result.append(code[i:])
            break
        result.append(code[i : m.start()])
        j = m.end()

        # Пропускаем последующие атрибуты того же элемента (например #[allow(...)])
        while j < n:
            while j < n and code[j].isspace():
                j += 1
            if j < n and code[j] == "#":
                depth_br = 0
                j += 1
                while j < n:
                    if code[j] == "[":
                        depth_br += 1
                    elif code[j] == "]":
                        depth_br -= 1
                        if depth_br == 0:
                            j += 1
                            break
                    j += 1
            else:
                break

        # Ищем либо `{ ... }` (модуль/функция), либо `;` (use / extern / mod tests;),
        # либо `,` / внешнюю `}` (поле структуры / вариант enum под #[cfg(test)])
        in_str = False
        in_char = False
        raw_hashes: int | None = None
        brace_depth = 0
        paren_depth = 0
        seen_brace = False
        while j < n:
            ch = code[j]
            if raw_hashes is not None:
                if ch == '"':
                    hashes = 0
                    k = j + 1
                    while k < n and code[k] == "#" and hashes < raw_hashes:
                        hashes += 1
                        k += 1
                    if hashes == raw_hashes:
                        j = k
                        raw_hashes = None
                        continue
                j += 1
                continue
            if in_str:
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == '"':
                    in_str = False
                j += 1
                continue
            if in_char:
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == "'":
                    in_char = False
                j += 1
                continue

            raw_start = _try_raw_string_start(code, j)
            if raw_start is not None:
                j, raw_hashes = raw_start
                continue
            if ch == '"':
                in_str = True
                j += 1
                continue
            if _is_char_literal_start(code, j):
                in_char = True
                j += 1
                continue
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
            elif ch == "{":
                brace_depth += 1
                seen_brace = True
            elif ch == "}":
                if not seen_brace:
                    # Закрывающая скобка внешней структуры/enum — не поглощаем её и не уводим depth в минус
                    break
                brace_depth -= 1
                if brace_depth == 0:
                    j += 1
                    break
            elif ch == ";" and not seen_brace and paren_depth == 0:
                j += 1
                break
            elif ch == "," and not seen_brace and paren_depth == 0:
                j += 1
                break
            j += 1
        i = j

    return "".join(result)


def scan_rust_file(rs_file: pathlib.Path, crate_name: str, violations: list[str]) -> None:
    raw = rs_file.read_text(encoding="utf-8")
    no_comments = strip_comments_preserving_strings(raw)
    code = strip_cfg_test_items(no_comments)
    blanked = blank_string_and_char_literals(code)
    rel_path = rs_file.relative_to(ROOT)

    if crate_name in STRICT_NO_PROCESS_CRATES and PROCESS_MODULE_RE.search(blanked):
        violations.append(
            f"{rel_path}: запрещено использование std/tokio::process в крейте {crate_name}"
        )

    for pattern, reason in FORBIDDEN_EXEC_PATTERNS:
        if pattern.search(blanked):
            violations.append(f"{rel_path}: {reason}")

    if RAW_UNSAFE_RE.search(blanked):
        violations.append(f"{rel_path}: обнаружено ключевое слово unsafe вне комментариев и строк")

    for match in FORBIDDEN_COMMAND_RE.finditer(code):
        binary = match.group(1)
        if binary in FORBIDDEN_BINARIES or crate_name in STRICT_NO_PROCESS_CRATES:
            violations.append(
                f"{rel_path}: запрещённый запуск подпроцесса '{binary}'"
            )


def main() -> int:
    if not CRATES_DIR.is_dir():
        print(f"ERROR: не найдена директория {CRATES_DIR}", file=sys.stderr)
        return 2

    violations: list[str] = []

    for crate_dir in sorted(CRATES_DIR.iterdir()):
        if not crate_dir.is_dir():
            continue
        crate_name = crate_dir.name

        build_rs = crate_dir / "build.rs"
        if build_rs.is_file():
            scan_rust_file(build_rs, crate_name, violations)

        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue

        for rs_file in sorted(src_dir.rglob("*.rs")):
            scan_rust_file(rs_file, crate_name, violations)

    if violations:
        print("ZERO-SHELL LINT FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print("Zero-Shell lint passed: запрещённых вызовов Command/shell/unsafe не обнаружено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
