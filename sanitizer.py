"""Sanitizacao de dados sensiveis antes de envio a provedores externos ou saidas."""

from __future__ import annotations

import re

_PEM_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_PATTERN = re.compile(
    r"(?i)(Authorization\s*:\s*Bearer\s+)(?!\[REDACTED\])[^\s,;]+"
)
_PASSWORD_PATTERN = re.compile(
    r'(?i)(\b(?:password|passwd|senha|pwd)\s*[=:]\s*)(?!\[REDACTED\])(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)'
)
_API_KEY_PATTERN = re.compile(
    r'(?i)(\b(?:api[-_]?key|x-api-key)\s*[=:]\s*)(?!\[REDACTED\])(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)'
)
_TOKEN_PATTERN = re.compile(
    r'(?i)(\b(?:access[-_]?token|refresh[-_]?token|auth[-_]?token|token)\s*[=:]\s*)(?!\[REDACTED\])(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)'
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF_FORMATTED_PATTERN = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_CPF_LABELED_PATTERN = re.compile(
    r"(?i)(\bcpf\s*[:=]\s*)(?!\[CPF_REDACTED\])\d{11}(?!\d)"
)


def _sub_count(pattern: re.Pattern[str], repl: str, text: str) -> tuple[str, int]:
    return pattern.subn(repl, text)


def sanitize_text(
    text: str,
    mask_email: bool = False,
    mask_cpf: bool = False,
) -> tuple[str, dict[str, int]]:
    """Mascara credenciais e, opcionalmente, e-mails e CPFs em um texto.

    Retorna uma tupla ``(texto_sanitizado, contagem_redacoes)`` contendo apenas
    categorias com pelo menos uma ocorrencia mascarada.
    """
    if not text:
        return text, {}

    counts: dict[str, int] = {}
    result = text

    steps: list[tuple[str, re.Pattern[str], str]] = [
        ("pem_key", _PEM_PATTERN, "[PEM_REDACTED]"),
        ("bearer_token", _BEARER_PATTERN, r"\1[REDACTED]"),
        ("password", _PASSWORD_PATTERN, r"\1[REDACTED]"),
        ("api_key", _API_KEY_PATTERN, r"\1[REDACTED]"),
        ("token", _TOKEN_PATTERN, r"\1[REDACTED]"),
    ]

    if mask_email:
        steps.append(("email", _EMAIL_PATTERN, "[EMAIL_REDACTED]"))

    if mask_cpf:
        steps.append(("cpf", _CPF_FORMATTED_PATTERN, "[CPF_REDACTED]"))
        steps.append(("cpf", _CPF_LABELED_PATTERN, r"\1[CPF_REDACTED]"))

    for key, pattern, replacement in steps:
        result, n = _sub_count(pattern, replacement, result)
        if n > 0:
            counts[key] = counts.get(key, 0) + n

    return result, counts


def merge_redactions(*dicts: dict[str, int]) -> dict[str, int]:
    """Soma contagens de redacoes de multiplos campos de um chamado."""
    merged: dict[str, int] = {}
    for item in dicts:
        for key, value in item.items():
            if value > 0:
                merged[key] = merged.get(key, 0) + value
    return merged
