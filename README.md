# service-desk-triage

Initial IT service desk ticket triage CLI and webhook server with secret masking and safety checks.

## O que faz

Ferramenta em Python 3.10+ (apenas biblioteca padrao) para triagem inicial de chamados de TI em portugues. Recebe um chamado em JSON, mascara credenciais antes de qualquer envio externo, classifica categoria, prioridade e fila de destino, gera nota interna com passos de diagnostico e rascunho de resposta ao solicitante, e sinaliza comandos potencialmente destrutivos para revisao humana.

Funciona sem chave de API no modo `offline` (regras deterministicas) ou integrada a OpenAI, Gemini ou Ollama local.

## Fluxo de integracao

```text
GLPI / Jira Service Management / Movidesk / Freshservice / Zendesk
        |
        v  (webhook HTTP ou CLI via n8n)
  service-desk-triage  -->  sanitizer.py (mascara credenciais)
                       -->  triage.py (offline ou LLM)
                       -->  safety.py (alerta comandos destrutivos)
        |
        v  (JSON ou Markdown)
  Nota interna no chamado + rascunho de resposta
  (encaminhamento opcional a playbooks AWX ou consulta de inventario NetBox)
```

A ferramenta nao altera chamados nem executa comandos em servidores; apenas devolve a recomendacao para validacao do analista.

## Uso via CLI

```bash
python triage.py samples/tickets.json --format md
python triage.py samples/tickets.json --format json --mask-email --mask-cpf -o triagem.json
python triage.py samples/tickets.json --provider ollama --fallback-offline
```

Flags principais: `--provider {offline,openai,gemini,ollama}`, `--format {md,json}`, `-o <arquivo>`, `--mask-email`, `--mask-cpf`, `--fallback-offline`. Aceita arquivo com um objeto JSON, uma lista de objetos ou `-` para stdin.

## Uso via webhook

```bash
python server.py --host 127.0.0.1 --port 8080 --provider offline --mask-email
```

Rotas: `GET /health` e `POST /triage` (retorna `200`, `400`, `413` ou `500`). O provedor e o mascaramento sao definidos na inicializacao do servidor para impedir que o chamador altere essas politicas por requisicao.

## Provedores

| Provedor | Variaveis de ambiente | Modelo padrao |
| --- | --- | --- |
| `offline` | nenhuma | regras locais |
| `openai` | `OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL` | `gpt-4o-mini` |
| `gemini` | `GEMINI_API_KEY`, `GEMINI_MODEL` | `gemini-2.0-flash` |
| `ollama` | `OLLAMA_HOST`, `OLLAMA_MODEL` | `llama3.2` |

Respostas de LLM sao validadas contra os enums (`categoria`, `prioridade`, `fila_destino`) e campos obrigatorios. Em caso de erro, a CLI encerra com codigo 1 ou recorre ao modo offline quando `--fallback-offline` e informado.

## Exemplo de saida Markdown

```markdown
## Triagem TCK-1041

| Campo | Valor |
| --- | --- |
| Categoria | `servidor` |
| Prioridade | `critica` |
| Fila destino | `N2_Infra` |
| Provedor | `offline` |
| Revisao humana | `sim` |

**Motivo da prioridade:** Esgotamento de espaco em disco pode interromper servicos, logs e gravacoes em banco.

**Dados mascarados antes da analise:** password: 1
```

## Seguranca e mascaramento

- `sanitizer.py` mascara blocos privados PEM, `Authorization: Bearer ...`, `password`/`passwd`/`senha`/`pwd`, `token` e `api_key` antes da analise. Com `--mask-email` e `--mask-cpf`, tambem mascara e-mails e CPFs.
- `safety.py` inspeciona `passos_tratativa` contra padroes como `rm -rf /`, `mkfs`, `dd if=`, `drop database`, `drop table`, `truncate table`, `shutdown -h`, `reboot`, `chmod -R 777 /` e `:(){:|:&};:`, marcando `requer_revisao_humana = true`.
- Nenhum comando sugerido e executado.

## Requisitos e limitacoes

- Python 3.10+ sem dependencias externas (testes com `python -m unittest discover -s tests -v`).
- O modo `offline` cobre regras comuns de disco cheio, VPN, conta bloqueada no AD, certificado TLS expirado, lentidao no ERP, backup, e-mail e hardware; casos fora desses padroes caem em `outro` para triagem manual no N1.
- Em producao, publique `server.py` atras de proxy reverso com TLS e autenticacao (o servidor `http.server` incluido nao implementa autenticacao nem controle de taxa).
