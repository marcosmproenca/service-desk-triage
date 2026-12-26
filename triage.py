"""Triagem inicial de chamados de TI em modo offline ou via API de LLM."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import sys
import unicodedata
from typing import Any
import urllib.error
import urllib.request

from safety import inspect_steps
from sanitizer import merge_redactions, sanitize_text

VALID_CATEGORIAS: tuple[str, ...] = (
    "rede",
    "acesso",
    "servidor",
    "backup",
    "email",
    "erp",
    "hardware",
    "outro",
)
VALID_PRIORIDADES: tuple[str, ...] = ("baixa", "media", "alta", "critica")
VALID_FILAS: tuple[str, ...] = (
    "N1",
    "N2_Infra",
    "Redes",
    "Sistemas",
    "Seguranca",
)
VALID_PROVIDERS: tuple[str, ...] = ("offline", "openai", "gemini", "ollama")

_REQUIRED_RESULT_FIELDS: tuple[str, ...] = (
    "categoria",
    "prioridade",
    "motivo_prioridade",
    "fila_destino",
    "informacoes_faltantes",
    "diagnostico_inicial",
    "passos_tratativa",
    "rascunho_resposta",
)

_HTTP_TIMEOUT_SECONDS = 30
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)


class TriageError(RuntimeError):
    """Erro durante execucao de provedor ou validacao de resposta."""


@dataclass
class Ticket:
    """Estrutura de entrada de um chamado de service desk."""

    id: str
    titulo: str
    descricao: str
    ativo: str = ""
    solicitante: str = ""
    logs_anexos: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Ticket:
        if not isinstance(data, dict):
            raise ValueError("Chamado deve ser um objeto JSON.")

        for field_name in ("id", "titulo", "descricao"):
            value = data.get(field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Campo obrigatorio ausente ou invalido: '{field_name}'."
                )

        ativo = data.get("ativo", "")
        if not isinstance(ativo, str):
            raise ValueError("Campo 'ativo' deve ser string.")

        solicitante = data.get("solicitante", "")
        if not isinstance(solicitante, str):
            raise ValueError("Campo 'solicitante' deve ser string.")

        raw_logs = data.get("logs_anexos", "")
        if isinstance(raw_logs, list):
            if not all(isinstance(item, str) for item in raw_logs):
                raise ValueError("Lista 'logs_anexos' deve conter apenas strings.")
            logs_anexos = "\n".join(raw_logs)
        elif isinstance(raw_logs, str):
            logs_anexos = raw_logs
        else:
            raise ValueError("Campo 'logs_anexos' deve ser string ou lista de strings.")

        return cls(
            id=data["id"].strip(),
            titulo=data["titulo"].strip(),
            descricao=data["descricao"].strip(),
            ativo=ativo.strip(),
            solicitante=solicitante.strip(),
            logs_anexos=logs_anexos.strip(),
        )


@dataclass
class TriageResult:
    """Resultado estruturado da triagem de um chamado."""

    ticket_id: str
    categoria: str
    prioridade: str
    motivo_prioridade: str
    fila_destino: str
    informacoes_faltantes: list[str]
    diagnostico_inicial: str
    passos_tratativa: list[str]
    rascunho_resposta: str
    avisos_seguranca: list[str]
    redacoes: dict[str, int]
    provedor: str
    requer_revisao_humana: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch)).lower()


def _sanitize_ticket(
    ticket: Ticket,
    mask_email: bool = False,
    mask_cpf: bool = False,
) -> tuple[Ticket, dict[str, int]]:
    titulo, r_titulo = sanitize_text(ticket.titulo, mask_email=mask_email, mask_cpf=mask_cpf)
    descricao, r_desc = sanitize_text(
        ticket.descricao, mask_email=mask_email, mask_cpf=mask_cpf
    )
    ativo, r_ativo = sanitize_text(ticket.ativo, mask_email=mask_email, mask_cpf=mask_cpf)
    solicitante, r_sol = sanitize_text(
        ticket.solicitante, mask_email=mask_email, mask_cpf=mask_cpf
    )
    logs, r_logs = sanitize_text(
        ticket.logs_anexos, mask_email=mask_email, mask_cpf=mask_cpf
    )

    sanitized = Ticket(
        id=ticket.id,
        titulo=titulo,
        descricao=descricao,
        ativo=ativo,
        solicitante=solicitante,
        logs_anexos=logs,
    )
    return sanitized, merge_redactions(r_titulo, r_desc, r_ativo, r_sol, r_logs)


def _common_missing_info(ticket: Ticket) -> list[str]:
    missing: list[str] = []
    if not ticket.ativo:
        missing.append("Hostname, IP ou identificador do ativo afetado.")
    if not ticket.logs_anexos:
        missing.append("Trechos de log, codigo de erro ou captura de tela recente.")
    return missing


def _greeting(solicitante: str) -> str:
    if not solicitante or "[EMAIL_REDACTED]" in solicitante or "@" in solicitante:
        return "Ola,"
    first = solicitante.split()[0]
    return f"Ola, {first},"


def _triage_offline(ticket: Ticket) -> dict[str, Any]:
    blob = _strip_accents(
        " ".join([ticket.titulo, ticket.descricao, ticket.ativo, ticket.logs_anexos])
    )
    missing = _common_missing_info(ticket)
    saudacao = _greeting(ticket.solicitante)
    ativo_ref = ticket.ativo or "o ativo reportado"

    has_broad_impact = any(
        term in blob
        for term in (
            "todos os usuarios",
            "toda a equipe",
            "varios usuarios",
            "producao",
            "fora do ar",
            "indisponivel",
            "parado",
            "fechamento",
            "filial",
        )
    )

    if any(
        term in blob
        for term in (
            "certificado",
            "x509",
            "err_cert_",
            "err_cert_date_invalid",
            "certificado expirado",
            "certificado vencido",
            "ssl certificate",
            "tls certificate",
            "tls expired",
            "ssl expired",
            "cadeia tls",
            "cadeia ssl",
            "notafter",
        )
    ):
        prioridade = "critica" if has_broad_impact else "alta"
        motivo = (
            "Certificado expirado bloqueia conexoes HTTPS e compromete acesso a servicos internos."
        )
        if not ticket.logs_anexos:
            missing.append("Saida do erro TLS exibido no navegador ou cliente.")
        return {
            "categoria": "servidor",
            "prioridade": prioridade,
            "motivo_prioridade": motivo,
            "fila_destino": "Seguranca",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": (
                f"Indicio de certificado TLS expirado ou cadeia incompleta em {ativo_ref}."
            ),
            "passos_tratativa": [
                f"Verificar validade e emissor atual com: openssl s_client -connect {ticket.ativo or '<host>'}:443 -servername {ticket.ativo or '<host>'} </dev/null 2>/dev/null | openssl x509 -noout -dates -issuer",
                "Conferir na AC interna ou provedor ACME/certbot se a renovacao falhou e revisar o log do servico de renovacao.",
                "Validar cadeia completa (fullchain) e permissoes da chave privada antes de recarregar o proxy reverso ou servidor web.",
                "Recarregar a configuracao do servico (reload, sem reinicio brusco) e confirmar acesso HTTPS valido e monitoramento de expiracao.",
            ],
            "rascunho_resposta": (
                f"{saudacao} recebemos o chamado {ticket.id} sobre erro de certificado em {ativo_ref}. "
                "A equipe de seguranca/infraestrutura esta validando a validade do certificado atual e o processo de renovacao. "
                "Assim que a nova cadeia for publicada e testada, confirmaremos a normalizacao."
            ),
        }

    if any(
        term in blob
        for term in (
            "disco cheio",
            "sem espaco",
            "no space left",
            "filesystem",
            "particao",
            "volume cheio",
            "inodes",
            "enospc",
        )
    ) or ("df -h" in blob and any(pct in blob for pct in ("95%", "96%", "97%", "98%", "99%", "100%"))):
        is_critical = any(
            term in blob for term in ("100%", "producao", "parado", "indisponivel", "no space left")
        )
        prioridade = "critica" if is_critical else "alta"
        motivo = (
            "Esgotamento de espaco em disco pode interromper servicos, logs e gravacoes em banco."
        )
        if not any(term in blob for term in ("df -h", "du -sh", "particao", "/var", "/opt")):
            missing.append("Qual ponto de montagem esta proximo de 100% (saida de df -hT).")
        return {
            "categoria": "servidor",
            "prioridade": prioridade,
            "motivo_prioridade": motivo,
            "fila_destino": "N2_Infra",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": (
                f"Indicio de esgotamento de espaco em disco ou inodes em {ativo_ref}."
            ),
            "passos_tratativa": [
                "Executar leitura de uso de espaco e inodes: df -hT && df -i.",
                "Identificar diretorios de maior consumo sem remover arquivos ainda: du -xhd1 /var /opt /tmp | sort -h.",
                "Verificar arquivos grandes mantidos abertos por processos: lsof +L1.",
                "Priorizar rotacao de logs ou limpeza de arquivos temporarios aprovados pelo responsavel do servico; avaliar expansao de volume no hypervisor.",
                "Confirmar estabilizacao do servico afetado e revisar alertas/logrotate para evitar recorrencia.",
            ],
            "rascunho_resposta": (
                f"{saudacao} registramos o chamado {ticket.id} referente a falta de espaco em disco em {ativo_ref}. "
                "Estamos levantando os diretorios de maior consumo para liberar espaco com seguranca e normalizar os servicos afetados. "
                "Voltaremos com o status assim que a verificacao concluir."
            ),
        }

    if any(
        term in blob
        for term in (
            "conta bloqueada",
            "locked out",
            "active directory",
            "bloqueio de conta",
            "desbloqueio",
            "usuario bloqueado",
            "reset de senha",
            "mfa",
            "falha de autenticacao",
        )
    ):
        prioridade = "alta" if has_broad_impact else "media"
        motivo = (
            "Bloqueio de conta impede autenticacao do usuario em servicos corporativos."
        )
        missing.append("Login do usuario afetado e horario aproximado do ultimo bloqueio.")
        missing.append("Dispositivos ativos com credencial antiga em cache (celular, notebook, VPN).")
        return {
            "categoria": "acesso",
            "prioridade": prioridade,
            "motivo_prioridade": motivo,
            "fila_destino": "N1",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": (
                "Provavel bloqueio por politica de tentativas invalidas no diretorio (AD/IdP), "
                "frequentemente causado por credencial antiga salva em sessao ou aplicativo."
            ),
            "passos_tratativa": [
                "Validar identidade do solicitante pelo procedimento padrao antes de qualquer alteracao.",
                "Consultar estado da conta e evento de origem do bloqueio (Event ID 4740 no controlador de dominio).",
                "Verificar origem das tentativas invalidas (estacao, VPN, Wi-Fi ou cliente de e-mail) antes de desbloquear.",
                "Realizar o desbloqueio no AD/IdP e orientar atualizacao da senha em todos os dispositivos conectados.",
            ],
            "rascunho_resposta": (
                f"{saudacao} recebemos sua solicitacao ({ticket.id}) sobre bloqueio de conta. "
                "Para prosseguir com seguranca, confirme seu login de rede e se houve troca recente de senha em algum dispositivo "
                "(notebook, celular, VPN ou e-mail). Em seguida concluiremos o desbloqueio."
            ),
        }

    if any(
        term in blob
        for term in (
            "vpn",
            "wireguard",
            "openvpn",
            "ipsec",
            "anyconnect",
            "forticlient",
            "tunel",
            "desconectando",
            "perda de pacotes",
        )
    ):
        prioridade = "alta" if has_broad_impact else "media"
        motivo = (
            "Instabilidade na VPN afeta acesso remoto a sistemas internos e produtividade."
        )
        missing.append("Operadora de internet/tipo de conexao do usuario (fibra, 4G, Wi-Fi) e horario das quedas.")
        return {
            "categoria": "rede",
            "prioridade": prioridade,
            "motivo_prioridade": motivo,
            "fila_destino": "Redes",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": (
                "Indicio de queda de sessao VPN por timeout de keepalive, perda de pacotes no link local "
                "ou limite de sessoes no concentrador."
            ),
            "passos_tratativa": [
                "Checar no concentrador VPN se ha quedas simultaneas de outros usuarios ou erro de handshake/keepalive.",
                "Revisar logs de autenticacao e expiracao de sessao/certificado do cliente VPN.",
                "Solicitar ao usuario teste de estabilidade do link local (ping/traceroute ate o gateway da VPN) e versao do cliente.",
                "Validar regras de MTU/fragmentacao caso as quedas ocorram durante trafego intenso.",
            ],
            "rascunho_resposta": (
                f"{saudacao} registramos o chamado {ticket.id} sobre quedas na VPN. "
                "Estamos conferindo os logs do servidor VPN para descartar indisponibilidade geral. "
                "Por favor, informe os horarios aproximados das quedas, a versao do cliente VPN e se voce esta em rede Wi-Fi ou cabo."
            ),
        }

    if any(
        term in blob
        for term in (
            "erp",
            "totvs",
            "protheus",
            "sap",
            "faturamento",
            "nota fiscal",
            "nfe",
            "fechamento",
            "sistema contabil",
        )
    ):
        prioridade = "alta" if has_broad_impact else "media"
        motivo = (
            "Lentidao ou falha no ERP impacta rotinas operacionais e financeiras."
        )
        missing.append("Modulo/tela especifica onde ocorre a lentidao e se afeta outros usuarios.")
        missing.append("Horario de inicio e tempo medio observado para concluir a operacao.")
        return {
            "categoria": "erp",
            "prioridade": prioridade,
            "motivo_prioridade": motivo,
            "fila_destino": "Sistemas",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": (
                f"Indicio de gargalo em aplicacao ERP, consulta lenta no banco de dados ou contencao de recursos em {ativo_ref}."
            ),
            "passos_tratativa": [
                "Verificar CPU, memoria, I/O e espaco em disco nos servidores de aplicacao e banco de dados do ERP.",
                "Inspecionar sessoes ativas, locks e consultas de longa duracao no banco (modo somente leitura).",
                "Validar latencia entre estacao/filial e servidor de aplicacao para descartar causa de rede.",
                "Conferir se houve deploy, atualizacao ou rotina batch/relatorio pesado iniciada no mesmo horario.",
            ],
            "rascunho_resposta": (
                f"{saudacao} recebemos o chamado {ticket.id} referente a lentidao no ERP. "
                "A equipe de sistemas esta avaliando desempenho da aplicacao e do banco de dados no periodo informado. "
                "Para agilizar, informe qual modulo/rotina apresenta maior demora e se outros colegas do setor tambem foram afetados."
            ),
        }

    if any(
        term in blob
        for term in (
            "backup",
            "veeam",
            "bacula",
            "restic",
            "borg",
            "snapshot",
            "restore",
            "copia de seguranca",
        )
    ):
        return {
            "categoria": "backup",
            "prioridade": "alta",
            "motivo_prioridade": (
                "Falha de backup aumenta risco de perda de dados e descumprimento de RPO."
            ),
            "fila_destino": "N2_Infra",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": (
                f"Falha na rotina de backup de {ativo_ref}; necessario verificar conectividade com repositorio, espaco e credenciais."
            ),
            "passos_tratativa": [
                "Consultar log completo do ultimo job com erro e codigo de falha retornado.",
                "Verificar espaco disponivel no repositorio de backup e integridade da conexao de rede.",
                "Confirmar se a conta de servico ou chave de criptografia do job continua valida.",
                "Executar reprocessamento incremental apos correcao e validar o ultimo ponto de restauracao utilizavel.",
            ],
            "rascunho_resposta": (
                f"{saudacao} o alerta/chamado {ticket.id} sobre falha de backup em {ativo_ref} foi encaminhado para infraestrutura. "
                "Estamos analisando o log do job e a disponibilidade do repositorio antes de reexecutar a copia."
            ),
        }

    if any(
        term in blob
        for term in (
            "email",
            "e-mail",
            "outlook",
            "smtp",
            "imap",
            "caixa postal",
            "spf",
            "dkim",
            "dmarc",
            "bounce",
        )
    ):
        return {
            "categoria": "email",
            "prioridade": "alta" if has_broad_impact else "media",
            "motivo_prioridade": "Indisponibilidade ou falha de entrega de e-mail afeta comunicacao.",
            "fila_destino": "N2_Infra",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": "Necessario verificar fila SMTP, autenticacao, cota da caixa e cabecalhos de rejeicao.",
            "passos_tratativa": [
                "Solicitar mensagem de retorno (NDR/bounce) completa com codigo SMTP.",
                "Verificar cota da caixa postal e status de entrega no servidor/gateway de e-mail.",
                "Conferir registros DNS SPF, DKIM e DMARC caso a falha ocorra apenas para dominios externos.",
            ],
            "rascunho_resposta": (
                f"{saudacao} recebemos o chamado {ticket.id} sobre falha no e-mail. "
                "Caso exista mensagem de erro de entrega (bounce), encaminhe o codigo exibido para concluirmos a analise."
            ),
        }

    if any(
        term in blob
        for term in (
            "impressora",
            "toner",
            "spooler",
            "monitor",
            "teclado",
            "mouse",
            "notebook",
            "hardware",
            "estacao",
        )
    ):
        return {
            "categoria": "hardware",
            "prioridade": "media" if has_broad_impact else "baixa",
            "motivo_prioridade": "Incidente pontual de periferico ou estacao com alternativa temporaria.",
            "fila_destino": "N1",
            "informacoes_faltantes": missing,
            "diagnostico_inicial": f"Necessario validar conexao fisica, energia, fila de impressao ou componente de {ativo_ref}.",
            "passos_tratativa": [
                "Confirmar patrimonio/localizacao fisica do equipamento e se ha mensagem no painel ou sistema.",
                "Validar cabos, rede local e status do servico de impressao (spooler/CUPS) quando aplicavel.",
                "Registrar necessidade de peca de reposicao ou equipamento reserva se constatada falha fisica.",
            ],
            "rascunho_resposta": (
                f"{saudacao} registramos o chamado {ticket.id} referente ao equipamento {ativo_ref}. "
                "Confirme o numero de patrimonio e o local onde o equipamento esta instalado para seguirmos com o atendimento."
            ),
        }

    return {
        "categoria": "outro",
        "prioridade": "alta" if has_broad_impact else "media",
        "motivo_prioridade": "Classificacao inicial por ausencia de assinatura conhecida no modo offline.",
        "fila_destino": "N1",
        "informacoes_faltantes": missing,
        "diagnostico_inicial": (
            "Nao foi possivel associar o relato a uma regra especifica no modo offline. "
            "Necessaria triagem manual pelo N1."
        ),
        "passos_tratativa": [
            "Revisar descricao completa e confirmar impacto (usuario unico, setor ou geral).",
            "Coletar ativo afetado, horario de inicio e evidencias de erro antes de escalonar.",
            "Encaminhar para a fila tecnica correspondente apos confirmar a causa provavel.",
        ],
        "rascunho_resposta": (
            f"{saudacao} recebemos seu chamado {ticket.id} e estamos realizando a triagem inicial. "
            "Se possivel, informe o sistema ou equipamento afetado, o horario em que o problema comecou e qualquer mensagem de erro exibida."
        ),
    }


def _build_prompts(ticket: Ticket) -> tuple[str, str]:
    system_prompt = (
        "Voce e um analista de triagem de service desk de TI. "
        "Responda SOMENTE com um objeto JSON valido em portugues do Brasil, sem markdown, "
        "contendo exatamente estas chaves: "
        "categoria, prioridade, motivo_prioridade, fila_destino, informacoes_faltantes, "
        "diagnostico_inicial, passos_tratativa, rascunho_resposta.\n"
        f"Valores permitidos para categoria: {', '.join(VALID_CATEGORIAS)}.\n"
        f"Valores permitidos para prioridade: {', '.join(VALID_PRIORIDADES)}.\n"
        f"Valores permitidos para fila_destino: {', '.join(VALID_FILAS)}.\n"
        "informacoes_faltantes e passos_tratativa devem ser listas de strings. "
        "Prefira passos de diagnostico somente leitura antes de qualquer alteracao."
    )
    user_payload = {
        "id": ticket.id,
        "titulo": ticket.titulo,
        "descricao": ticket.descricao,
        "ativo": ticket.ativo,
        "solicitante": ticket.solicitante,
        "logs_anexos": ticket.logs_anexos,
    }
    user_prompt = json.dumps(user_payload, ensure_ascii=False, indent=2)
    return system_prompt, user_prompt


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout: int = _HTTP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)

    request = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise TriageError(f"Erro HTTP {exc.code} ao chamar provedor: {detail}") from exc
    except urllib.error.URLError as exc:
        raise TriageError(f"Falha de conexao com provedor: {exc.reason}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise TriageError("Resposta do provedor nao e JSON valido.") from exc

    if not isinstance(data, dict):
        raise TriageError("Resposta do provedor deve ser um objeto JSON.")
    return data


def _call_openai(ticket: Ticket) -> str:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise TriageError("Variavel OPENAI_API_KEY nao definida.")

    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    system_prompt, user_prompt = _build_prompts(ticket)

    data = _http_post_json(
        f"{base_url}/chat/completions",
        payload={
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        },
        headers={"Authorization": f"Bearer {api_key}"},
    )
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise TriageError("Estrutura inesperada na resposta da API OpenAI.") from exc
    if not isinstance(content, str):
        raise TriageError("Conteudo retornado pela API OpenAI nao e texto.")
    return content


def _call_gemini(ticket: Ticket) -> str:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise TriageError("Variavel GEMINI_API_KEY nao definida.")

    model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash").strip() or "gemini-2.0-flash"
    system_prompt, user_prompt = _build_prompts(ticket)
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    data = _http_post_json(
        url,
        payload={
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        },
        headers={"x-goog-api-key": api_key},
    )
    try:
        content = data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError) as exc:
        raise TriageError("Estrutura inesperada na resposta da API Gemini.") from exc
    if not isinstance(content, str):
        raise TriageError("Conteudo retornado pela API Gemini nao e texto.")
    return content


def _call_ollama(ticket: Ticket) -> str:
    host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    model = os.environ.get("OLLAMA_MODEL", "llama3.2").strip() or "llama3.2"
    system_prompt, user_prompt = _build_prompts(ticket)

    data = _http_post_json(
        f"{host}/api/chat",
        payload={
            "model": model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        },
    )
    try:
        content = data["message"]["content"]
    except (KeyError, TypeError) as exc:
        raise TriageError("Estrutura inesperada na resposta do Ollama.") from exc
    if not isinstance(content, str):
        raise TriageError("Conteudo retornado pelo Ollama nao e texto.")
    return content


def validate_llm_payload(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Valida o JSON retornado por um provedor LLM contra o esquema e enums."""
    if isinstance(raw, str):
        cleaned = raw.strip()
        fence_match = _CODE_FENCE_RE.match(cleaned)
        if fence_match:
            cleaned = fence_match.group(1).strip()
        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON invalido retornado pelo provedor: {exc}") from exc
    elif isinstance(raw, dict):
        data = raw
    else:
        raise ValueError("Resposta do provedor deve ser string JSON ou dict.")

    if not isinstance(data, dict):
        raise ValueError("Resposta JSON deve ser um objeto.")

    missing = [key for key in _REQUIRED_RESULT_FIELDS if key not in data]
    if missing:
        raise ValueError(f"Campos obrigatorios ausentes na resposta: {', '.join(missing)}.")

    if data["categoria"] not in VALID_CATEGORIAS:
        raise ValueError(
            f"Valor invalido para 'categoria': {data['categoria']!r}. "
            f"Permitidos: {', '.join(VALID_CATEGORIAS)}."
        )
    if data["prioridade"] not in VALID_PRIORIDADES:
        raise ValueError(
            f"Valor invalido para 'prioridade': {data['prioridade']!r}. "
            f"Permitidos: {', '.join(VALID_PRIORIDADES)}."
        )
    if data["fila_destino"] not in VALID_FILAS:
        raise ValueError(
            f"Valor invalido para 'fila_destino': {data['fila_destino']!r}. "
            f"Permitidos: {', '.join(VALID_FILAS)}."
        )

    for str_field in ("motivo_prioridade", "diagnostico_inicial", "rascunho_resposta"):
        value = data[str_field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Campo '{str_field}' deve ser string nao vazia.")

    for list_field in ("informacoes_faltantes", "passos_tratativa"):
        value = data[list_field]
        if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
            raise ValueError(f"Campo '{list_field}' deve ser uma lista de strings.")

    return {
        "categoria": data["categoria"],
        "prioridade": data["prioridade"],
        "motivo_prioridade": data["motivo_prioridade"].strip(),
        "fila_destino": data["fila_destino"],
        "informacoes_faltantes": [i.strip() for i in data["informacoes_faltantes"] if i.strip()],
        "diagnostico_inicial": data["diagnostico_inicial"].strip(),
        "passos_tratativa": [i.strip() for i in data["passos_tratativa"] if i.strip()],
        "rascunho_resposta": data["rascunho_resposta"].strip(),
    }


def _invoke_provider(ticket: Ticket, provider: str) -> str:
    if provider == "openai":
        return _call_openai(ticket)
    if provider == "gemini":
        return _call_gemini(ticket)
    if provider == "ollama":
        return _call_ollama(ticket)
    raise ValueError(
        f"Provedor invalido: {provider!r}. Permitidos: {', '.join(VALID_PROVIDERS)}."
    )


def triage_ticket(
    ticket: Ticket,
    provider: str = "offline",
    mask_email: bool = False,
    mask_cpf: bool = False,
    fallback_to_offline: bool = False,
) -> TriageResult:
    """Executa sanitizacao, triagem e verificacao de seguranca de um chamado."""
    if provider not in VALID_PROVIDERS:
        raise ValueError(
            f"Provedor invalido: {provider!r}. Permitidos: {', '.join(VALID_PROVIDERS)}."
        )

    sanitized, redactions = _sanitize_ticket(
        ticket, mask_email=mask_email, mask_cpf=mask_cpf
    )

    used_provider = provider
    provider_notes: list[str] = []

    if provider == "offline":
        parsed = _triage_offline(sanitized)
    else:
        try:
            raw_response = _invoke_provider(sanitized, provider)
            parsed = validate_llm_payload(raw_response)
        except (TriageError, ValueError) as exc:
            if not fallback_to_offline:
                raise TriageError(f"Falha no provedor '{provider}': {exc}") from exc
            parsed = _triage_offline(sanitized)
            used_provider = f"offline (fallback de {provider})"
            provider_notes.append(f"Fallback para offline acionado ({provider}): {exc}")

    safety_warnings, needs_approval = inspect_steps(parsed["passos_tratativa"])
    all_warnings = provider_notes + safety_warnings

    requer_revisao = (
        needs_approval
        or bool(provider_notes)
        or provider != "offline"
        or parsed["prioridade"] == "critica"
        or bool(parsed["informacoes_faltantes"])
    )

    return TriageResult(
        ticket_id=sanitized.id,
        categoria=parsed["categoria"],
        prioridade=parsed["prioridade"],
        motivo_prioridade=parsed["motivo_prioridade"],
        fila_destino=parsed["fila_destino"],
        informacoes_faltantes=parsed["informacoes_faltantes"],
        diagnostico_inicial=parsed["diagnostico_inicial"],
        passos_tratativa=parsed["passos_tratativa"],
        rascunho_resposta=parsed["rascunho_resposta"],
        avisos_seguranca=all_warnings,
        redacoes=redactions,
        provedor=used_provider,
        requer_revisao_humana=requer_revisao,
    )


def render_markdown(results: list[TriageResult]) -> str:
    """Renderiza notas internas e rascunho de resposta em Markdown."""
    blocks: list[str] = []
    for res in results:
        lines = [
            f"## Triagem {res.ticket_id}",
            "",
            "| Campo | Valor |",
            "| --- | --- |",
            f"| Categoria | `{res.categoria}` |",
            f"| Prioridade | `{res.prioridade}` |",
            f"| Fila destino | `{res.fila_destino}` |",
            f"| Provedor | `{res.provedor}` |",
            f"| Revisao humana | `{'sim' if res.requer_revisao_humana else 'nao'}` |",
            "",
            f"**Motivo da prioridade:** {res.motivo_prioridade}",
            "",
            "### Diagnostico inicial",
            "",
            res.diagnostico_inicial,
        ]

        if res.redacoes:
            red_summary = ", ".join(f"{k}: {v}" for k, v in sorted(res.redacoes.items()))
            lines.extend(["", f"**Dados mascarados antes da analise:** {red_summary}"])

        if res.avisos_seguranca:
            lines.extend(["", "### Avisos de seguranca", ""])
            for aviso in res.avisos_seguranca:
                lines.append(f"- {aviso}")

        if res.informacoes_faltantes:
            lines.extend(["", "### Informacoes faltantes", ""])
            for item in res.informacoes_faltantes:
                lines.append(f"- {item}")

        lines.extend(["", "### Passos de tratativa", ""])
        for idx, step in enumerate(res.passos_tratativa, start=1):
            lines.append(f"{idx}. {step}")

        lines.extend(
            [
                "",
                "### Rascunho de resposta ao solicitante",
                "",
                f"> {res.rascunho_resposta}",
            ]
        )
        blocks.append("\n".join(lines))

    return "\n\n---\n\n".join(blocks) + "\n"


def _load_tickets(input_path: str) -> tuple[list[Ticket], bool]:
    if input_path == "-":
        raw_text = sys.stdin.read()
    else:
        raw_text = Path(input_path).read_text(encoding="utf-8")

    data = json.loads(raw_text)
    if isinstance(data, list):
        return [Ticket.from_dict(item) for item in data], True
    if isinstance(data, dict):
        return [Ticket.from_dict(data)], False
    raise ValueError("Arquivo de entrada deve conter um objeto JSON ou uma lista de objetos.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Triagem inicial de chamados de TI com mascaramento e checagem de seguranca."
    )
    parser.add_argument(
        "input",
        help="Caminho para JSON com um chamado ou lista de chamados ('-' para stdin).",
    )
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default="offline",
        help="Provedor de analise (padrao: offline).",
    )
    parser.add_argument(
        "--format",
        choices=("md", "json"),
        default="md",
        dest="output_format",
        help="Formato de saida (padrao: md).",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Arquivo de destino (se omitido, escreve em stdout).",
    )
    parser.add_argument(
        "--mask-email",
        action="store_true",
        help="Mascara enderecos de e-mail antes da analise.",
    )
    parser.add_argument(
        "--mask-cpf",
        action="store_true",
        help="Mascara CPFs antes da analise.",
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

    try:
        tickets, is_list = _load_tickets(args.input)
        results = [
            triage_ticket(
                ticket,
                provider=args.provider,
                mask_email=args.mask_email,
                mask_cpf=args.mask_cpf,
                fallback_to_offline=args.fallback_offline,
            )
            for ticket in tickets
        ]
    except (OSError, json.JSONDecodeError, ValueError, TriageError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1

    if args.output_format == "json":
        payload: Any = (
            [item.to_dict() for item in results] if is_list else results[0].to_dict()
        )
        rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    else:
        rendered = render_markdown(results)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
