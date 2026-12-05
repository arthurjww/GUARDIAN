# Guardian AI — Intelligence Upgrade

O ZIP contém exatamente três diretórios no nível raiz:

```text
Public/
Admin/
Templates/
```

## O que foi adicionado

- análise de headers de e-mail;
- SPF, DKIM e DMARC via `Authentication-Results`;
- divergências From / Reply-To / Return-Path / Message-ID;
- análise segura de redirecionamentos;
- typosquatting e brand impersonation;
- score explicável;
- campanhas automáticas a partir de 5 e-mails únicos semelhantes;
- páginas públicas de campanhas;
- Live Threat Monitor público;
- painel técnico ao vivo no admin;
- histórico de análises;
- tempo total e tempo de cada etapa;
- hash de senha no admin;
- bloqueio/rate limiting de login;
- CSRF;
- timeout e cookies seguros;
- MFA TOTP opcional;
- security headers;
- Redis + Socket.IO para realtime entre processos;
- exemplos de Nginx e systemd.

## Estrutura sugerida no VPS

```text
/home/guardian/GUARDIAN/
├── Public/
├── Admin/
├── Templates/
├── static/
│   └── public/img/guardian.png
├── storage/
├── docs/
├── Models/
├── guardian.db
├── .env
└── venv/
```

## Dependências

```bash
cd /home/guardian/GUARDIAN
python3 -m venv venv
source venv/bin/activate

pip install -r Public/requirements_guardian_upgrade.txt
pip install -r Admin/requirements_admin_upgrade.txt
```

Mantenha também as dependências que seu Guardian atual já usa, como
Torch/Transformers, PyMuPDF, BeautifulSoup e demais módulos do projeto.

## Configuração

Use como referência:

```text
Public/.env.example
Admin/.env.admin.example
```

Monte um único:

```text
/home/guardian/GUARDIAN/.env
```

Nunca exponha esse arquivo pelo Nginx.

### Gerar senha segura do admin

```bash
python Admin/create_admin_password_hash.py
```

Depois:

```env
GUARDIAN_ADMIN_PASSWORD_HASH=...
GUARDIAN_ADMIN_PASS=
```

### MFA TOTP opcional

```bash
python Admin/create_totp_secret.py
```

Depois:

```env
GUARDIAN_ADMIN_TOTP_SECRET=...
```

Quando a variável estiver preenchida, o login passa a exigir TOTP.

## Campanhas

Padrão:

```env
GUARDIAN_CAMPAIGN_MIN_EMAILS=5
GUARDIAN_CAMPAIGN_SIMILARITY=0.80
```

A campanha só se torna pública quando houver no mínimo cinco `email_id`
diferentes no mesmo cluster.

A similaridade considera corpo, assunto, domínios, hashes de arquivos e marca.

Rotas:

```text
/campaigns
/campaigns/<public_code>
```

A versão pública mostra apenas dados agregados.

## Realtime

Configure Redis:

```env
GUARDIAN_REDIS_URL=redis://127.0.0.1:6379/0
```

Público:

```text
/live
```

Admin:

```text
/admin/live
```

Eventos também são persistidos em `guardian_realtime_events`, então o painel
consegue carregar atividade recente antes de conectar ao WebSocket.

## Headers

`Public/imap_collector.py` salva os headers antes da análise.

`email_header_analyzer.py` avalia:

- From;
- Reply-To;
- Return-Path;
- Message-ID;
- Authentication-Results;
- SPF;
- DKIM;
- DMARC.

Encaminhamentos tradicionais podem perder headers originais. Arquivos `.eml`
preservam mais informação.

## Redirect Analyzer

Configuração:

```env
GUARDIAN_REDIRECT_ANALYSIS=1
GUARDIAN_REDIRECT_MAX_HOPS=6
GUARDIAN_REDIRECT_TIMEOUT=5
```

O módulo registra cada salto e bloqueia destinos privados, locais, link-local,
reservados e outros alvos inadequados antes da requisição, reduzindo SSRF.

## Typosquatting

A tabela `known_brands` é criada automaticamente com uma base inicial contendo
marcas como Nubank, Itaú, Bradesco, Santander, Caixa, Banco do Brasil,
Mercado Livre, Correios, Gov.br, Google, Microsoft, Apple e PayPal.

O analisador considera similaridade textual, tokens da marca, hífens,
Punycode/IDN e domínio oficial.

## Score explicável

O relatório recebe `score_explanation`.

O site exibe o botão:

```text
Como este score foi calculado?
```

A decomposição usa a contribuição ponderada de cada evidência:

```text
risk × confidence
```

e agrupa sinais por categoria.

## Histórico e performance

Novas tabelas:

```text
guardian_analysis_runs
guardian_analysis_steps
```

Admin:

```text
/admin/analyses
/admin/analyses/<id>
```

A página detalhada mostra a timeline e a duração de cada módulo.

## Nginx

Arquivo:

```text
Public/nginx_guardian.conf.example
```

Arquitetura recomendada:

```text
fraudguardian.com.br       -> 127.0.0.1:5000
admin.fraudguardian.com.br -> 127.0.0.1:5001
```

O exemplo também contém o `Upgrade` necessário para `/socket.io/`.

Para o admin, uma allowlist de IP ou VPN é uma camada adicional recomendada.

## systemd

Arquivos:

```text
Public/guardian-web.service.example
Public/guardian-imap.service.example
Admin/guardian-admin.service.example
```

Eles foram preparados para executar como usuário `guardian`, sem root, e com
os backends ouvindo somente em localhost.

## Imagem do Guardian

O site e o admin esperam:

```text
static/public/img/guardian.png
```

No e-mail:

```env
GUARDIAN_EMAIL_LOGO_PATH=/home/guardian/GUARDIAN/static/public/img/guardian.png
```

O renderer tenta embutir a imagem no e-mail via CID.

## Checklist antes de produção

1. `FLASK_DEBUG=0`
2. `GUARDIAN_ADMIN_DEBUG=0`
3. HTTPS ativo.
4. Gunicorn ouvindo somente em localhost.
5. `.env` fora do webroot.
6. Redis somente local/rede privada.
7. Hash de senha configurado.
8. MFA habilitado, se possível.
9. Portas 5000/5001 bloqueadas externamente.
10. Backup de `guardian.db`, `Models/` e `docs/`.
11. Não executar anexos enviados ao Guardian.
12. Uploads fora de `static/`.

## Fluxo final

```text
E-mail
  ↓
IMAP
  ↓
Headers
  ↓
Links → Redirects → Typosquatting
  ↓
Arquivos → VirusTotal
  ↓
BERTimbau
  ↓
Score explicável
  ↓
Analysis History + Timing
  ↓
Campaign Engine
  ↓
Report
  ↓
Realtime
```
