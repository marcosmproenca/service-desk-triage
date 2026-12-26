"""Servidor HTTP simples (stdlib) para triagem via webhook."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
from typing import Any

from triage import Ticket, TriageError, VALID_PROVIDERS, triage_ticket

DEFAULT_MAX_BODY_BYTES = 1_048_576


def _make_handler(
    provider: str,
    mask_email: bool,
    mask_cpf: bool,
    max_body_bytes: int,
    fallback_to_offline: bool,
) -> type[BaseHTTPRequestHandler]:
    class TriageHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict[str, Any], close: bool = False) -> None:
            body = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if close:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            sys.stderr.write(f"[webhook] {self.address_string()} - {format % args}\n")

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "provider": provider})
                return
            self._send_json(404, {"error": "Rota nao encontrada."})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/triage":
                self._send_json(404, {"error": "Rota nao encontrada."})
                return

            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._send_json(400, {"error": "Cabecalho Content-Length obrigatorio."}, close=True)
                return

            try:
                content_length = int(length_header)
            except ValueError:
                self._send_json(400, {"error": "Content-Length invalido."}, close=True)
                return

            if content_length < 0:
                self._send_json(400, {"error": "Content-Length invalido."}, close=True)
                return

            if content_length > max_body_bytes:
                self._send_json(
                    413,
                    {"error": f"Payload excede o limite de {max_body_bytes} bytes."},
                    close=True,
                )
                return

            raw_body = self.rfile.read(content_length)
            try:
                decoded = raw_body.decode("utf-8")
                payload = json.loads(decoded)
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Corpo da requisicao deve ser JSON UTF-8 valido."})
                return

            try:
                ticket = Ticket.from_dict(payload)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return

            try:
                result = triage_ticket(
                    ticket,
                    provider=provider,
                    mask_email=mask_email,
                    mask_cpf=mask_cpf,
                    fallback_to_offline=fallback_to_offline,
                )
            except (TriageError, ValueError) as exc:
                self._send_json(500, {"error": str(exc)})
                return
            except Exception as exc:  # pragma: no cover - protecao de runtime
                self._send_json(500, {"error": f"Erro interno: {exc}"})
                return

            self._send_json(200, result.to_dict())

    return TriageHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    provider: str = "offline",
    mask_email: bool = False,
    mask_cpf: bool = False,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    fallback_to_offline: bool = False,
) -> ThreadingHTTPServer:
    """Cria instancia do servidor HTTP pronta para ``serve_forever()``."""
    handler = _make_handler(
        provider=provider,
        mask_email=mask_email,
        mask_cpf=mask_cpf,
        max_body_bytes=max_body_bytes,
        fallback_to_offline=fallback_to_offline,
    )
    return ThreadingHTTPServer((host, port), handler)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Servidor HTTP de triagem de chamados (GET /health, POST /triage)."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Endereco de bind (padrao: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8080, help="Porta TCP (padrao: 8080).")
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default="offline",
        help="Provedor de analise (padrao: offline).",
    )
    parser.add_argument("--mask-email", action="store_true", help="Mascara e-mails recebidos.")
    parser.add_argument("--mask-cpf", action="store_true", help="Mascara CPFs recebidos.")
    parser.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help=f"Tamanho maximo do payload em bytes (padrao: {DEFAULT_MAX_BODY_BYTES}).",
    )
    parser.add_argument(
        "--fallback-offline",
        action="store_true",
        help="Faz fallback explicito para regras offline se o provedor LLM falhar.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    server = create_server(
        host=args.host,
        port=args.port,
        provider=args.provider,
        mask_email=args.mask_email,
        mask_cpf=args.mask_cpf,
        max_body_bytes=args.max_body_bytes,
        fallback_to_offline=args.fallback_offline,
    )
    print(f"Ouvindo em http://{args.host}:{args.port} (provider={args.provider})", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
