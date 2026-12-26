"""Inspecao estatica de comandos e passos de tratativa potencialmente destrutivos.

Este modulo nunca executa comandos; apenas identifica padroes de risco e gera
avisos para revisao humana antes de qualquer acao em ambiente operacional.
"""

from __future__ import annotations

import re

_DESTRUCTIVE_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "rm -rf /",
        re.compile(
            r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*"
            r"|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*"
            r"|-r\s+-f|-f\s+-r"
            r"|--recursive\s+--force|--force\s+--recursive)"
            r"\s+/(?:\*|\s|$|;|&|\|)"
        ),
        "Remocao recursiva na raiz do sistema de arquivos.",
    ),
    (
        "mkfs",
        re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE),
        "Formatacao de particao ou dispositivo de bloco.",
    ),
    (
        "dd if=",
        re.compile(r"\bdd\s+if=", re.IGNORECASE),
        "Copia direta de baixo nivel que pode sobrescrever discos ou particoes.",
    ),
    (
        "drop database",
        re.compile(r"\bdrop\s+database\b", re.IGNORECASE),
        "Exclusao permanente de banco de dados.",
    ),
    (
        "drop table",
        re.compile(r"\bdrop\s+table\b", re.IGNORECASE),
        "Exclusao permanente de tabela em banco de dados.",
    ),
    (
        "truncate table",
        re.compile(r"\btruncate\s+table\b", re.IGNORECASE),
        "Remocao de todos os registros de uma tabela.",
    ),
    (
        "shutdown -h",
        re.compile(r"\bshutdown\s+-[a-zA-Z]*h\b", re.IGNORECASE),
        "Desligamento imediato ou agendado do host.",
    ),
    (
        "reboot",
        re.compile(r"\breboot\b", re.IGNORECASE),
        "Reinicializacao do host com impacto em servicos ativos.",
    ),
    (
        "chmod -R 777 /",
        re.compile(r"\bchmod\s+-R\s+777\s+/(?:\*|\s|$|;|&|\|)"),
        "Alteracao recursiva de permissoes totais a partir da raiz.",
    ),
    (
        ":(){:|:&};:",
        re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        "Padrao de fork bomb capaz de esgotar recursos do sistema.",
    ),
)


def inspect_text(text: str) -> tuple[list[str], bool]:
    """Analisa um texto e retorna ``(avisos, requires_human_approval)``."""
    if not text:
        return [], False

    warnings: list[str] = []
    for label, pattern, reason in _DESTRUCTIVE_RULES:
        if pattern.search(text):
            warnings.append(f"Padrao destrutivo detectado ({label}): {reason}")

    return warnings, bool(warnings)


def inspect_steps(steps: list[str]) -> tuple[list[str], bool]:
    """Analisa uma lista de passos de tratativa sem executar nenhum comando."""
    warnings: list[str] = []
    for index, step in enumerate(steps, start=1):
        found, _ = inspect_text(step)
        for warning in found:
            warnings.append(f"Passo {index}: {warning}")

    return warnings, bool(warnings)
