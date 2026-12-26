"""Testes unitarios para sanitizacao, seguranca, triagem, CLI e webhook."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request

from safety import inspect_steps, inspect_text
from sanitizer import sanitize_text
import server
import triage

SAMPLES_PATH = Path(__file__).resolve().parent.parent / "samples" / "tickets.json"


class TestSanitizer(unittest.TestCase):
    def test_masks_password_and_senha(self) -> None:
        text = 'password=Segredo123 senha="minha senha" pwd=abc'
        sanitized, counts = sanitize_text(text)
        self.assertNotIn("Segredo123", sanitized)
        self.assertNotIn("minha senha", sanitized)
        self.assertNotIn("pwd=abc", sanitized)
        self.assertEqual(counts["password"], 3)

    def test_masks_token_api_key_and_bearer(self) -> None:
        text = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
            "token=tok_fake_999\n"
            "api_key=key_fake_888"
        )
        sanitized, counts = sanitize_text(text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", sanitized)
        self.assertNotIn("tok_fake_999", sanitized)
        self.assertNotIn("key_fake_888", sanitized)
        self.assertEqual(counts["bearer_token"], 1)
        self.assertEqual(counts["token"], 1)
        self.assertEqual(counts["api_key"], 1)

    def test_masks_pem_private_key_block(self) -> None:
        text = (
            "Chave encontrada:\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIBOgIBAAJBALfakekeydata\n"
            "-----END RSA PRIVATE KEY-----\n"
            "fim"
        )
        sanitized, counts = sanitize_text(text)
        self.assertNotIn("MIIBOgIBAAJBALfakekeydata", sanitized)
        self.assertIn("[PEM_REDACTED]", sanitized)
        self.assertEqual(counts["pem_key"], 1)

    def test_optional_email_and_cpf_masking(self) -> None:
        text = "Contato: pessoa@exemplo.invalid CPF 123.456.789-01 cpf=98765432100"
        unchanged, counts_off = sanitize_text(text, mask_email=False, mask_cpf=False)
        self.assertEqual(unchanged, text)
        self.assertEqual(counts_off, {})

        masked, counts_on = sanitize_text(text, mask_email=True, mask_cpf=True)
        self.assertNotIn("pessoa@exemplo.invalid", masked)
        self.assertNotIn("123.456.789-01", masked)
        self.assertNotIn("98765432100", masked)
        self.assertEqual(counts_on["email"], 1)
        self.assertEqual(counts_on["cpf"], 2)


class TestSafety(unittest.TestCase):
    def test_flags_all_destructive_patterns(self) -> None:
        commands = [
            "rm -rf /",
            "mkfs.ext4 /dev/sdb1",
            "dd if=/dev/zero of=/dev/sda",
            "DROP DATABASE producao;",
            "drop table usuarios;",
            "TRUNCATE TABLE logs_acesso;",
            "shutdown -h now",
            "reboot",
            "chmod -R 777 /",
            ":(){:|:&};:",
        ]
        for cmd in commands:
            with self.subTest(cmd=cmd):
                warnings, requires_approval = inspect_text(cmd)
                self.assertTrue(requires_approval)
                self.assertTrue(len(warnings) >= 1)

    def test_allows_safe_diagnostic_commands(self) -> None:
        steps = [
            "Executar df -hT para verificar uso de disco.",
            "Conferir status com systemctl status nginx.",
            "Validar certificado com openssl s_client -connect portal.lab.internal:443.",
            "Limpar cache temporario especifico com rm -rf /var/tmp/cache-app.",
        ]
        warnings, requires_approval = inspect_steps(steps)
        self.assertFalse(requires_approval)
        self.assertEqual(warnings, [])


class TestTriageOfflineAndValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.raw_samples = json.loads(SAMPLES_PATH.read_text(encoding="utf-8"))
        self.tickets = [triage.Ticket.from_dict(item) for item in self.raw_samples]

    def test_classifies_all_five_sample_tickets(self) -> None:
        self.assertEqual(len(self.tickets), 5)
        expected = {
            "TCK-1041": ("servidor", "critica", "N2_Infra"),
            "TCK-1042": ("rede", "media", "Redes"),
            "TCK-1043": ("acesso", "media", "N1"),
            "TCK-1044": ("servidor", "critica", "Seguranca"),
            "TCK-1045": ("erp", "alta", "Sistemas"),
        }
        for ticket in self.tickets:
            res = triage.triage_ticket(ticket, provider="offline")
            cat, prio, fila = expected[ticket.id]
            self.assertEqual((res.categoria, res.prioridade, res.fila_destino), (cat, prio, fila))
            self.assertEqual(res.provedor, "offline")
            self.assertEqual(res.avisos_seguranca, [])

    def test_sanitizes_sample_password_and_optional_email(self) -> None:
        disk_ticket = self.tickets[0]
        res_default = triage.triage_ticket(disk_ticket, provider="offline")
        self.assertEqual(res_default.redacoes.get("password"), 1)
        self.assertNotIn("TesteFake!2026", json.dumps(res_default.to_dict()))

        res_email = triage.triage_ticket(disk_ticket, provider="offline", mask_email=True)
        self.assertEqual(res_email.redacoes.get("email"), 1)
        self.assertNotIn("usuario.teste@empresa.exemplo", json.dumps(res_email.to_dict()))

    def test_validate_llm_payload_accepts_valid_and_fenced_json(self) -> None:
        valid = {
            "categoria": "rede",
            "prioridade": "alta",
            "motivo_prioridade": "Afeta usuarios remotos.",
            "fila_destino": "Redes",
            "informacoes_faltantes": ["Horario das quedas"],
            "diagnostico_inicial": "Possivel perda de pacotes no link.",
            "passos_tratativa": ["Verificar log do concentrador VPN."],
            "rascunho_resposta": "Recebemos seu chamado e iniciamos a verificacao.",
        }
        fenced = "```json\n" + json.dumps(valid) + "\n```"
        parsed = triage.validate_llm_payload(fenced)
        self.assertEqual(parsed["categoria"], "rede")
        self.assertEqual(parsed["fila_destino"], "Redes")

    def test_validate_llm_payload_rejects_bad_enum_and_missing_fields(self) -> None:
        base = {
            "categoria": "rede",
            "prioridade": "alta",
            "motivo_prioridade": "Motivo valido.",
            "fila_destino": "Redes",
            "informacoes_faltantes": [],
            "diagnostico_inicial": "Diagnostico valido.",
            "passos_tratativa": ["Checar logs."],
            "rascunho_resposta": "Resposta valida.",
        }

        bad_cat = dict(base, categoria="inexistente")
        with self.assertRaises(ValueError):
            triage.validate_llm_payload(bad_cat)

        bad_prio = dict(base, prioridade="urgente")
        with self.assertRaises(ValueError):
            triage.validate_llm_payload(bad_prio)

        bad_fila = dict(base, fila_destino="N9")
        with self.assertRaises(ValueError):
            triage.validate_llm_payload(bad_fila)

        missing = dict(base)
        del missing["rascunho_resposta"]
        with self.assertRaises(ValueError):
            triage.validate_llm_payload(missing)

        with self.assertRaises(ValueError):
            triage.validate_llm_payload("{nao-e-json")

    def test_llm_destructive_step_triggers_safety_warning(self) -> None:
        fake_llm_json = json.dumps(
            {
                "categoria": "servidor",
                "prioridade": "alta",
                "motivo_prioridade": "Disco cheio.",
                "fila_destino": "N2_Infra",
                "informacoes_faltantes": [],
                "diagnostico_inicial": "Particao raiz lotada.",
                "passos_tratativa": ["Executar rm -rf / para liberar espaco."],
                "rascunho_resposta": "Estamos verificando o servidor.",
            }
        )
        with mock.patch("triage._invoke_provider", return_value=fake_llm_json):
            res = triage.triage_ticket(self.tickets[0], provider="openai")
        self.assertTrue(res.requer_revisao_humana)
        self.assertTrue(any("rm -rf /" in aviso for aviso in res.avisos_seguranca))

    def test_fallback_to_offline_reports_explicit_note(self) -> None:
        with mock.patch(
            "triage._invoke_provider", side_effect=triage.TriageError("API indisponivel")
        ):
            res = triage.triage_ticket(
                self.tickets[0], provider="ollama", fallback_to_offline=True
            )
        self.assertIn("fallback de ollama", res.provedor)
        self.assertTrue(res.requer_revisao_humana)
        self.assertTrue(any("Fallback para offline" in aviso for aviso in res.avisos_seguranca))


class TestCLI(unittest.TestCase):
    def test_cli_outputs_markdown_and_json_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            md_out = Path(tmpdir) / "out.md"
            json_out = Path(tmpdir) / "out.json"

            code_md = triage.main([str(SAMPLES_PATH), "--format", "md", "-o", str(md_out)])
            self.assertEqual(code_md, 0)
            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("## Triagem TCK-1041", md_text)
            self.assertIn("Rascunho de resposta ao solicitante", md_text)
            self.assertNotIn("TesteFake!2026", md_text)

            code_json = triage.main(
                [str(SAMPLES_PATH), "--format", "json", "--mask-email", "-o", str(json_out)]
            )
            self.assertEqual(code_json, 0)
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(len(parsed), 5)
            self.assertEqual(parsed[0]["redacoes"].get("email"), 1)
            self.assertEqual(parsed[0]["redacoes"].get("password"), 1)


class TestServer(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = server.create_server(
            host="127.0.0.1",
            port=0,
            provider="offline",
            mask_email=True,
            max_body_bytes=512,
        )
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def _request(
        self, method: str, path: str, body: bytes | None = None
    ) -> tuple[int, dict[str, object]]:
        headers = {}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=body, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_health_endpoint(self) -> None:
        status, data = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["provider"], "offline")

    def test_triage_endpoint_valid_ticket(self) -> None:
        payload = json.dumps(
            {
                "id": "TCK-2001",
                "titulo": "Disco cheio no servidor web",
                "descricao": "Particao em 100% e senha=FakePassword99 usuario@lab.internal",
                "ativo": "web-01.lab.internal",
                "solicitante": "Lucas",
            }
        ).encode("utf-8")
        status, data = self._request("POST", "/triage", body=payload)
        self.assertEqual(status, 200)
        self.assertEqual(data["ticket_id"], "TCK-2001")
        self.assertEqual(data["categoria"], "servidor")
        self.assertEqual(data["fila_destino"], "N2_Infra")
        self.assertNotIn("FakePassword99", json.dumps(data))

    def test_triage_endpoint_validation_errors(self) -> None:
        status_missing, _ = self._request(
            "POST", "/triage", body=json.dumps({"id": "TCK-1"}).encode("utf-8")
        )
        self.assertEqual(status_missing, 400)

        status_invalid, _ = self._request("POST", "/triage", body=b"{invalido")
        self.assertEqual(status_invalid, 400)

        big_body = json.dumps(
            {
                "id": "TCK-BIG",
                "titulo": "Payload grande",
                "descricao": "a" * 600,
            }
        ).encode("utf-8")
        status_big, _ = self._request("POST", "/triage", body=big_body)
        self.assertEqual(status_big, 413)

        status_404, _ = self._request("GET", "/nao-existe")
        self.assertEqual(status_404, 404)


if __name__ == "__main__":
    unittest.main()
