# 0073. Histórico curto de recurso por backend, guardado in-process, para uma sparkline desenhada no servidor

**Status:** Accepted — 28 dez 2026. **Revê parcialmente a `0072`** numa única frente: onde a `0072` decidiu guardar *só a última amostra* por backend e mandar "série ao longo do tempo é o SIEM" (`0072`, §"Não cobre"), esta ADR passa a guardar também uma **janela curta e limitada** das amostras recentes **dentro do próprio banco do Gatte**, com o único fim de o console desenhar uma **sparkline** de CPU e memória por backend. Tudo o mais da `0072` segue de pé: a leitura continua local, no tick de manutenção, fora do caminho de chamada; o teto de memória continua vindo da config `[oci]` (`0034`), não do runtime; a feature continua sumindo sozinha onde não há podman (`0049`/`0050`); e o SIEM continua sendo a série temporal **de verdade**, de retenção longa, a partir do heartbeat. Esta ADR acrescenta uma segunda leitura do `podman stats` — **rede e I/O de bloco** — como campos best-effort na mesma amostra.

> **Sobre a nota de numeração da `0072`.** A `0072` dizia "**não** se cria `0073`: a colocação do painel não é uma decisão separada da feature". Aquilo encerrava a disputa de *qual arquivo `0072` era o canônico* — a colocação do painel não merecia ADR própria. **Não** vedava uma decisão *posterior*. Esta é uma decisão nova, tomada três semanas depois, que **reverte uma escolha explícita** de uma ADR aceita (último-ponto-só → janela curta): exatamente o caso que pede ADR própria. `0073` é legítima.

## Contexto

A `0072` entregou "quanto cada backend está comendo **agora**": uma barra `<meter>` de CPU e de memória, um número, um disco (PR #79, no console). O retorno imediato do operador foi: um número só não responde a pergunta que ele faz na frente do painel — *"isso é um pico ou já está assim faz tempo?"*. Uma VPS mostra um gráfico; o pedido foi "que cada página de MCP vire um painel estilo VPS, com o uso de recurso como foco".

A `0072` previu essa pergunta e a empurrou para o SIEM: o heartbeat shippa a amostra, e quem quiser série temporal a monta lá. Isso continua **certo para retenção e correlação de longo prazo**. Mas é a ferramenta errada para o gesto imediato — o operador não vai ao Grafana do SIEM para responder "pico ou platô?" sobre um container; ele quer a resposta **na mesma página** onde já está, do lado da barra. Fazer o console consultar o SIEM reintroduziria exatamente o que a `0021`/`0072` rejeitaram: um cliente de rede no backend de gestão, e uma dependência operacional externa para desenhar uma caixinha.

A saída é guardar **o mínimo** para desenhar essa caixinha — não uma série de verdade, uma **miniatura**: no máximo alguns milhares de pontos por backend, janela de horas a poucos dias (até 7d, ver §2), nunca a retenção longa do SIEM. O mesmo molde da `0072` (serve observa e persiste; gestão lê) já serve; muda só que a escrita vira um *append* podado em vez de um *replace* de uma linha.

Três fatos do código — e da `0072` — moldam a solução, nenhum negociável:

- **A última amostra tem dono e não muda.** A tabela `backend_resources` da `0072` (um registro por backend, `PRIMARY KEY backend`) é lida pelo console e por quem vier depois. O histórico **não** a reescreve nem a substitui: é uma tabela **nova**, ao lado, para o schema não regredir em compatibilidade e para a leitura "estado atual" seguir barata.
- **Quem não poda, afoga.** Uma tabela de append sem corte vira o maior objeto do banco em semanas — e o banco do Gatte é um arquivo SQLite único (`0045`), não um TSDB. A poda **não** pode ser um job opcional nem um cron externo: tem de ser **parte da mesma transação que insere**, com teto por idade **e** por contagem, para que o pior caso do arquivo seja limitado por construção, não por disciplina.
- **A imagem publicada não traz podman** (`0049`/`0050`). Sem Reader de recurso, não há amostra, logo não há histórico, logo a sparkline some junto com a barra — nada novo a gatear; o gate da `0072` (`Deps.Resources == nil`) já cobre.

## Alternativas

### Opção A — Série temporal no SIEM, console consulta o SIEM
É o que a `0072` escreveu. Mantida para retenção longa, **rejeitada para a sparkline**: põe um cliente HTTP para o SIEM dentro do backend de gestão (o processo que termina o browser e segura credenciais), reabrindo a superfície que a `0021` fechou, e amarra o desenho de uma caixinha do console à saúde de um serviço externo. Um gateway num host sem SIEM alcançável perderia a sparkline sem motivo.

### Opção B — Buffer circular em memória no processo de gestão
Guardar os últimos N pontos num `ring` em RAM do backend de gestão. Rejeitada: o gestão é **outro processo** e **reinicia** (deploy, crash, `0041`); perderia a janela a cada restart, e a sparkline piscaria vazia bem quando o operador mais olha (logo após um incidente que derrubou algo). Além disso, quem **mede** é o `serve` (a `0072` provou que só ele conhece o nome do container); o gestão teria de receber a série por um canal novo. O banco já é esse canal.

### Opção C — Tabela de histórico, podada por job separado / `VACUUM` agendado
Uma tabela de append e um job de limpeza à parte (cron, ou passo próprio no tick). Rejeitada: separa o corte da escrita, então qualquer janela em que o job não roda (parado, com erro, host sem o cron) deixa a tabela crescer sem teto — o modo de falha é "arquivo incha silenciosamente", o pior para um SQLite único. O corte tem de ser inseparável do insert.

### Opção D — Tabela de amostras ao lado, podada na própria escrita, lida pelo gestão, sparkline desenhada em Go (escolhida)
Uma tabela nova `backend_resource_samples` (append), **ao lado** de `backend_resources` (intacta). Cada escrita do tick insere a amostra **e poda** na mesma transação (idade + contagem). O gestão lê a janela pedida e **desenha a sparkline como SVG no servidor**, em Go, sem biblioteca de chart e sem JS no cliente — como todo o resto do console (`frontkit`, CSP `style-src 'self'` sem `unsafe-inline`). Espelha o padrão já testado da `0072`, muda só replace→append-podado.

| Prós | Contras |
|---|---|
| Mesmo molde da `0072` (serve escreve, gestão lê); baixa novidade conceitual | Um décimo schema (`backend_resource_samples`), v8→v9 |
| Poda na transação ⇒ tamanho do arquivo limitado por construção, não por disciplina | Mais escrita por tick (um insert + um delete podado) |
| Sobrevive a restart do gestão (está no banco, não em RAM) | SVG desenhado à mão em Go (sem lib) — mais código de render que um `<meter>` |
| Nenhum cliente de rede novo; SIEM segue como a série de verdade (`0021`/`0072`) | — |
| Some sozinha onde não há podman (`0049`/`0050`), junto com a barra | — |

## Decisão

Adicionar ao Gatte um **histórico curto, limitado e in-process** do uso de recurso por backend gerido, escrito pelo `serve` no mesmo tick da `0072`, podado na própria transação de escrita, lido pelo backend de gestão e mostrado como **sparkline SVG desenhada no servidor** ao lado da barra `<meter>` de cada backend. Na mesma passada, estender a amostra com **rede e I/O de bloco** best-effort.

### 1. Modelo de dados — tabela nova, ao lado da última-amostra
- **`backend_resources` (da `0072`) fica intacta.** Continua a "última amostra" (um registro por backend), lida pelo console para o estado atual.
- **Tabela nova `backend_resource_samples`** — append, uma linha por amostra por backend: `(backend TEXT, observed_at INTEGER, cpu_percent REAL, mem_used_bytes INTEGER, mem_limit_bytes INTEGER, rx_bytes INTEGER, tx_bytes INTEGER, blk_read_bytes INTEGER, blk_write_bytes INTEGER)`, índice por `(backend, observed_at)`. Só amostras **medidas** entram (uma amostra `Measured=false` não vira ponto; um buraco no gráfico é a verdade, não um zero).
- **Schema v8 → v9** em `internal/store/schema.go` (`SchemaVersion = 9`), com o comentário de versão e a **regeneração do golden fingerprint** que o teste de fingerprint exige (`0045` item 3). A leitura de um arquivo v8 por um binário v9 é migração para frente normal (a tabela nova nasce vazia); um arquivo v9 lido por binário v8 continua recusado por `ErrSchemaTooNew`, como sempre.

### 2. Poda — inseparável do insert, teto duplo
`AppendHistory(ctx, []Usage)` insere as amostras do tick **e**, na **mesma transação**, apaga as que passaram do teto, por **dois** critérios aplicados juntos, por backend:
- **Idade:** `observed_at < now - RetentionWindow` (default **7 dias**).
- **Contagem:** mantém no máximo as **N** mais recentes por backend (default dimensionado à janela de leitura máxima com folga).

O pior caso do arquivo é então `N_backends × N_amostras` — limitado por construção. `now` vem do relógio do tick (injetado, como o resto do `serve`), nunca de `Date.now()` no render.

### 3. Caminho de escrita — mesma passada da `0072`, campos a mais
- `serveStack.measureResources` (já existente, `0072`) passa a chamar, além do `WriteUsage` (última amostra), o `AppendHistory` (histórico) — **uma transação cada**, ambas não-fatais e logadas, dentro do timeout dedicado que a `0072` já impõe. Sem goroutine nova: continua pendurado no tick de manutenção (default 5 min).
- **Rede e I/O:** parse dos campos `NetIO` e `BlockIO` que o `podman stats --format json` **já devolve** na mesma chamada da `0072` (sem chamada extra). Vêm no formato `"a / b"`; reusa-se o mesmo splitter estilo `flexBytes`, guardando **as duas metades** (rx/tx, read/write). São **cumulativos** desde o start do container: na leitura de taxa, o delta entre amostras; num reset de contador (redial, container novo) o delta fica negativo e é **clampado a zero**, nunca vira pico falso. São **best-effort**: ausência (comum em rootless) **não** derruba `Measured` nem esconde CPU/memória — campos ficam zerados e a sparkline de rede simplesmente não aparece.
- `resource.Usage` ganha `RxBytes, TxBytes, BlkReadBytes, BlkWriteBytes` (os campos reservados `RWBytes`/`VolumeBytes` da `0072` seguem como estão). Nenhum campo lê a **saída** do upstream — só contadores do runtime (`0028` §C).

### 4. Caminho de leitura e render — SVG no servidor, sem lib, sem JS
- Rota nova `GET /v1/upstreams/{name}/resources/history?window=6h` no `adminapi`, com `window` validado contra uma lista fechada (ex.: `1h`, `6h`, `24h`, `7d`) e teto na retenção. Devolve os pontos da janela. Schema no openapi; **ContractVersion 1.13.0 → 1.14.0** (campo novo, compatível para trás).
- O `gatteweb` desenha a **sparkline como `<svg>` inline**, coordenadas computadas em Go a partir dos pontos — **sem** `style=` inline (CSP: `style-src 'self'`, sem `unsafe-inline`; os testes de `frontkit`/`ui_test` que proíbem "unsafe"/`style=` continuam valendo e ganham asserção na sparkline). Sem biblioteca de chart, sem JS no cliente — como a barra `<meter>` do PR #79. Janela vazia ou sem podman → nenhuma sparkline (não uma caixa quebrada).

### 5. `Forget(name)` apaga o histórico também
Quando um backend é removido, o `Forget` (ou equivalente de limpeza por backend) passa a apagar suas linhas de `backend_resource_samples`, além da linha de `backend_resources`. Um backend que saiu não deixa série órfã crescendo.

## Não cobre, e não se afirma coberto
- **Série temporal de verdade, retenção longa, correlação.** Segue no **SIEM**, a partir do heartbeat (`0072`). Esta janela é uma **miniatura** para desenhar uma caixinha — horas a poucos dias, não meses — e é deliberadamente descartável: perder `backend_resource_samples` não perde nada que o SIEM não tenha.
- **Latência por chamada, p95/p99.** Continua em aberto (`0021`/`0072`): mede recurso de container, não tempo de resposta.
- **Agregação entre backends / visão de frota.** Uma sparkline por backend, na página do backend. Somatório da VM inteira não é esta decisão.
- **Ações de container (stop/start/restart).** O painel "estilo VPS" tem um eixo de **controle** além do de **observação**; o controle é decisão à parte (**Fase 3**), com sua própria intenção persistida e sua própria tier de autorização, e será registrado quando for feito. Esta ADR é só observação.
- **Taxa suavizada / médias móveis.** A sparkline mostra os pontos medidos; suavização é cosmética e fica de fora.
- **A verificação do leitor real na cachy.** Passo só-no-host, como na `0072` §6.

## Consequências
- **Um décimo schema (`backend_resource_samples`)** e `SchemaVersion = 9`, com golden fingerprint regenerado.
- **Mais escrita por tick:** um insert + um delete podado por backend, numa transação, no caminho de manutenção — nunca no caminho de chamada.
- **O arquivo do banco cresce**, agora com teto duro (`N_backends × N_amostras`), em vez de uma linha por backend. Dimensionado para caber num SQLite único sem incomodar.
- **A imagem publicada não muda de garantia** (`0049`/`0050`): sem podman, sem amostra, sem histórico, sem sparkline — nada novo a gatear.
- **O contrato sobe para 1.14.0** (rota e campos novos, compatível para trás); clientes antigos ignoram o que não conhecem.
- **O SIEM continua a fonte da série longa.** Esta janela não compete com ele; serve a um gesto que o SIEM não serve bem (resposta na própria página).
