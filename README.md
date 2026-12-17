# Alt Web

Interface local para consultar reputação de IPs, domínios e hashes, pesquisar CVEs e verificar as fontes configuradas. O frontend usa React, TypeScript, Vite e shadcn/ui. As consultas passam pelo servidor e pelo core Python da Alt.

## Executar localmente

Com Python 3.11+ e Node.js 22.12+:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[server,web]'
cp -n .env.example .env
npm --prefix web ci
npm --prefix web run build
.venv/bin/python -m alt.web
```

Abra <http://127.0.0.1:4318>. O aplicativo atende apenas nesse endereço e abre direto nas consultas. Use **F1**, **F2** e **F3** para alternar entre Reputação, CVEs e Fontes.

Configure as chaves dos provedores no `.env` da raiz. Para consultar páginas públicas em paralelo com as APIs, defina `ALT_IP_WEB_ENABLED=true` e instale o Chromium:

```bash
.venv/bin/python -m playwright install chromium --only-shell
```

A expansão de cada cartão mostra os dados da API, as evidências da coleta web e o link do provedor. Para pesquisa de CVEs, configure `ALT_CVE_INDEX` se houver um índice SQLite local.
