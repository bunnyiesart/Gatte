# 0074. Ações de ciclo de vida de container no console: parar, subir e reiniciar um backend oci

**Status:** Accepted — 29 dez 2026. Fecha a terceira frente do painel estilo-VPS que a `0072` (contabilidade de recurso) e a `0073` (histórico curto + sparkline) abriram: depois de **observar** quanto cada backend `oci` consome, o operador ganha a primeira **ação de escrita** sobre o ciclo de vida do container — na página do backend, parar um container e mantê-lo parado, subi-lo de volta e reiniciá-lo. Nada do `observe` muda; isto acrescenta o `operate` que o Gatte, como **gerente** de MCPs (`0072` §Contexto), ainda não tinha pela interface.

> **Por que ADR própria.** Isto é a primeira ação que **altera o ciclo de vida** de um container pela interface, e introduz um **eixo de estado novo** no autômato de saúde da `0041` (uma parada *intencional e durável*, que nenhuma peça de hoje modela). A `0072` deixou "ações de container" explicitamente para uma fase futura ("este recurso **lê e mostra** uso; **não** cria limite nenhum"). Decisão nova, com consequência de segurança e de modelo de estado: pede arquivo próprio.

## Contexto

Para um backend `oci`, **o ciclo de vida do container É a conexão MCP**. O `oci.Dialer.Dial` roda `podman run --rm …` (`invocation.go`, `mandatoryWrapper`); o `upstream.Close` roda `podman rm --force --ignore --time=0` (`sweepArgs`). O container existe **se e somente se** o `serve` mantém a conexão viva. Esse único fato colapsa dois dos três verbos pedidos e deixa um de pé:

- **reiniciar** já existe. O `redial` (`0044` §3) marca a conexão viva como ida e roda uma rodada fora de ciclo que fecha e disca de novo — para `oci`, isso é literalmente `rm --force` + `podman run` da **mesma imagem por digest**. Reiniciar um container não é capacidade nova; é o `redial` com outro rótulo.
- **subir** não é verbo independente. Um backend registrado e desconectado já é discado toda rodada pelo `Reconcile` (`0020`/`0024`). "Subir" só faz sentido como o **inverso de parar**.
- **parar** é o único verbo genuinamente novo. Nada hoje faz *"derruba o container e o mantém derrubado, sem desregistrar"*:
  - `redial` e o auto-redisque da `0024` → trazem de volta na hora.
  - **manutenção (`0041` §6) NÃO para o container.** É explícita: *"o `Reconcile` continua fechando e re-discando como sempre"*. Manutenção congela a **chamada do analista** (texto honesto, sem discar no caminho da chamada), não o **ciclo de vida**. Um container parado e depois posto em manutenção volta a subir na próxima rodada.
  - `deregister` mantém derrubado, mas **desregistra**: as rotas caem, o analista passa a ver `unknown tool` (perde a garantia de listagem estável da `0041`), e voltar exige re-registrar **e** assinar de novo (`0028` §C). É mutação de registro, não uma pausa.

O risco central, levantado pelas três lentes do painel e **inegociável**: **o laço de auto-redisque da `0024` ressuscita qualquer backend "parado" dentro de um `refresh_interval`.** Um `stop` que só largue a conexão e remova o container deixa a entrada *servível-mas-desconectada* → a regra da `0024` ("registrado e não conectado → disca") o levanta na rodada seguinte. A parada dura segundos. Pior: se a parada for vista como morte, vira exatamente o respawn de crash-loop que a `0024` documenta (~12 spawns/hora). **Parar de verdade não é um problema de UI; é um eixo de estado novo no modelo de ciclo de vida.**

Fatos do código que moldam a solução, nenhum negociável:

- **O nome do container (`mcp-gw-<nome>-<rand>`) é cunhado no dial e conhecido só pelo `serve`.** O processo de gestão/console é **outro processo** e não pode descobri-lo (`0072` §Contexto, `0040`). Logo a ação **tem** de ser arquivada como pedido de serve-control e atendida pelo `serve` sob `g.mu` — nunca um `podman stop` disparado pelo console.
- **A regra do "nunca `podman inspect <container>`"** (`0072` §2): `inspect` imprime a credencial resolvida em `Config.Env`. Saber "está parado ou rodando?" **não pode** reintroduzir `inspect`.
- **A imagem publicada não traz podman** (`0049`/`0050`): sem podman, sem container a operar; a feature some sozinha do `whoami`.

## Decisão

### 1. Um verbo novo (`stop`) com seu inverso (`start`); `restart` reusa o `redial`

- **Parar / Subir** entram como **um par de `ServeKind` novos** no caminho de serve-control que já carrega `reload`/`redial`/`hold_approve`/`hold_deny` (`control.go`): acrescentar kind é barato e estabelecido. Endpoints espelhando o `redial`:
  - `POST /v1/upstreams/stop`  → arquiva um `ServeRequest`, `ServeKindStop = "stop"`.
  - `POST /v1/upstreams/start` → arquiva um `ServeRequest`, `ServeKindStart = "start"`.
  - Corpo reusa `RedialRequest{Upstream string}`; métodos cliente `StopUpstream`/`StartUpstream`; o polling `pending→done` via `ServeRequestByID` vem de graça.
- **Reiniciar NÃO é kind novo.** O console reusa o `redial`, com rótulo ciente de transporte: a ação existente de "Reconnect" aparece como **"Restart"** em backends `oci` (há um container de verdade) e segue **"Reconnect"** em `remote`/`http`. Um mecanismo, uma linha de auditoria `(upstream redial)`.

### 2. Estado novo `stopped` + intenção persistida — o núcleo anti-ressurreição

Metade durável, metade em-rodada; ambas obrigatórias:

- **Intenção durável, persistida no SQLite do gateway** (tabela nova `backend_stop`, ao lado de `maintenance` em `internal/health/sqlite`; chave `target` = nome do backend; carrega `set_by`/`set_at` que, como a manutenção, **nunca** chegam ao analista). Escrita pelo `admin.Service` quando o pedido de `stop` é arquivado (muda primeiro, registra depois, como a `0041`/`0044`).
- **O `serve` lê a tabela a cada rodada do `Reconcile` E no boot**, e usa a intenção para **gatear a regra de dial da `0024`**: a rodada **pula** discar um backend parado, e na primeira rodada após a intenção **fecha** a conexão viva (sweep), deixando `live=false` com `cause = stopped`. Um **restart do `serve` relê a tabela e não ressuscita** — é isso que fecha o buraco que a `0024` abriria.
- **`stopped` é um estado público novo** no autômato da `0041`, acima dos estados derivados-de-vida, **distinto de `down`**: `down` = "precisa de um operador"; `stopped` = "um operador já decidiu". A distinção importa para o SIEM: um backend parado **não** conta em `backends_down` (senão dispara o alerta `backends_down>0` da `0041` §8b); entra num contador `backends_stopped` no heartbeat.
- **Direção da falha do hold, oposta à da manutenção.** A manutenção lê *fail-open* (`0041` §6: ilegível → serve normal). O hold de parada lê **fail-safe**: estado de hold **ilegível → mantém parado**. Pode-se ter parado o backend porque ele estava se comportando mal; na dúvida, fica parado. É a razão de o hold ser uma **tabela própria**, não um flag na linha de manutenção.
- **Precedência:** `stopped` **supera** `maintenance` quando ambos marcados (é o fato mais forte).

### 3. Só `oci`; recusa tipada por transporte

`stdio`/`http`/`remote` não têm container gerido pelo Gatte (`0072`: `n/a (not Gatte-run)`). Uma ação de ciclo de vida sobre backend não-`oci` é **recusada com código tipado** (`RefusalNotManaged`), não só escondida — a decisão vem do transporte, como no leitor de recurso.

### 4. Estado sem `inspect` — primitivas que já existem

- "Parado vs rodando" **já é sabido sem o runtime**: o modelo de saúde da `0041` (`live`/`since`/`cause`, persistido em `backend_health`) e o `Measured=false`+"not running" da amostra da `0072`. A ação **não** consulta estado do podman.
- Os verbos mapeiam só em **primitivas livres de vazamento** já existentes: `start`/`restart` = o dial de hoje (`run`, `buildPlan` — env por nome, `--env NAME`, valor nunca no argv); `stop` = o teardown de hoje (`sweepArgs`: `rm --force --ignore --time=0`), que é como o `Close` já funciona.
- **Esta ADR proíbe** `podman inspect <container>` e qualquer `podman ps -a --format` que possa despejar env: o estado vem do modelo de saúde do gateway, nunca do runtime.

### 5. Autorização — feature própria, conjunção de condições

`FeatureServeControl` sozinha é gate errado: gateia reload+redial e **está presente na imagem publicada, que não tem podman**. Nova flag dedicada **`FeatureOCILifecycle`**, anunciada só quando:

- a maquinaria de serve-control existe (`FeatureServeControl`), **e**
- há podman (o mesmo predicado de `FeatureOCIRegister`), **e**
- o console gateia a ação com `FeatureConsoleManages` + opt-in de config.

Uma flag própria deixa o `stop` destrutivo ser **desligado independentemente** de registrar/observar. Operador único, identidade de kernel no socket de operador (`0040`). **Nunca** um analista, nunca in-band.

### 6. Auditoria — linha de operador pelo caminho `finish()`, best-effort assumido

Toda ação escreve linha de operador pelo caminho `finish()` existente: `actor = RequestedBy` (identidade de kernel; `unknownActor` se nenhuma), `tool =` constante nova (`(upstream stop)`/`(upstream start)`, mais a `(upstream redial)` do restart), `target =` nome do backend, `outcome = applied|refused`, timestamp e motivo — em JSONL **e** GELF, como o redial. Os nomes novos entram no contrato de fio estável (`TestAuditReasons_AreAStableWireContract`).

**Decisão explícita sobre o "não-auditável tem de recusar":** o `finish()` registra **depois** de agir (o padrão "muda primeiro, registra depois" da `0040`/`0041`); uma falha de escrita de auditoria anexa `WarnAuditWriteFailed` e ainda reporta `applied`. Aceitamos esse best-effort **por consistência** com redial/maintenance — a linha é escrita pelo processo `serve` confiável e não pode ser pulada por um front esquecido. Fica **na página**, não herdado em silêncio.

### 7. Chamadas em voo e credencial no start/restart

- Um `stop` passa pelo mesmo caminho de retirada (`markGone`) para que uma chamada de analista em voo receba o texto honesto de "reconnecting/unavailable" da `0041`, **nunca** o erro cru com stderr do upstream (`0041` §2/§3, `0003`).
- `start`/`restart` re-rodam o dial = re-resolvem a credencial no spawn, a partir do vault. Nenhum caminho novo loga ou persiste valor. **Nomeado, como a `0024` §4 faz para o redial:** um restart **pega um valor de credencial rotacionado** no vault (um backend conectado mantém o valor antigo até ser re-discado). "Restart" lê para um humano como "a mesma coisa de novo", e **não é** — reinicia *e* rotaciona para o valor atual. Aceitável (idêntico ao redial), mas dito.
- `restart` é sempre retire+dial (como o `Gateway.Redial`), **nunca** `podman start` de um container parado — `--rm` já o removeu, e reusar um pularia a re-resolução.

### 8. Idempotência e desfechos — reusa o conjunto existente

- Parar um já-parado → `applied`, no-op (como `maintenance changed:false`). Não é recusa.
- Subir um já-rodando / não-parado → `applied`, no-op.
- Recusas reusadas verbatim do caminho compartilhado: `not_found` (nome desconhecido, antes de arquivar), `not_servable` (subir entrada não-servível), `held_back` (dials congelados: um *start* não sobe; um *stop* ainda registra a intenção), e automaticamente `serve_not_rung` / `superseded_by_restart` / `serve_not_running`. **Única recusa nova: `RefusalNotManaged`** (§3).
- Desfecho reusa a forma de `RedialOutcome` (`WasConnected`/`Live`/`Cause`); se o nome `WasConnected` ler estranho no start, um alias fino `Stop/StartOutcome` é o único tipo possivelmente novo.

### 9. Superfície no console — clona `serverRedial`/`showResult`

- Handlers `serverStop`/`serverStart` em `internal/front/gatteweb/servers.go` espelham o `serverRedial` linha a linha: gate `f.managed(...)` → `f.op.StopUpstream/StartUpstream(...)` → `f.showResult(...)`.
- A página de detalhe (que já desenha Approve/Reconnect/Remove, `0061` §2) ganha a ação de ciclo de vida **só para `oci`** e gateada pela feature: estado `stopped` → mostra **Start**; up/reconnecting → mostra **Stop** e **Restart** (=redial). Lista e detalhe mostram um **badge `stopped`** do read de saúde.
- **Confirm-consequential (`confirm.go`) + CSP (`0061`):**
  - `stop` é destrutivo (tira um backend credenciado de **todos** os analistas) → página de confirmação **com digitar-o-nome** (reusa o padrão de `confirm` do deregister), para não parar `casemgmt` achando que é `logsearch`.
  - `restart` → confirmação (consequente, recuperável), digitar-nome opcional.
  - `start` → um clique (restaurativo, como Reconnect/Reload).
  - Forms POST reais com token de form do frontkit + checagem de Origin; **sem `onclick` inline, sem `style=` inline**; botões no slot de ações da página.

### 10. Versão de contrato

`ContractVersion` `1.14.0 → 1.15.0` (em `pkg/adminapi/types.go` e `api/admin.openapi.yaml`, casados por `version_test.go`). Superfície aditiva: duas rotas, `ServeKindStop`/`ServeKindStart`, o valor `stopped` no enum do `gatte.status` outputSchema e nos tipos de saúde, o campo `backends_stopped` no heartbeat (bump de `jsonl.Version`), a `FeatureOCILifecycle` e os nomes de auditoria novos.

## Consequências

- **O pilar `operate` ganha sua primeira ação de ciclo de vida pela interface**, no tamanho que o sistema justifica: por backend, pelo mesmo caminho serve-control que reload/redial já usam, sem novo listener no processo que segura credenciais.
- **Um eixo de estado novo e durável (`stopped`)** entra no autômato da `0041`, com semântica de falha **fail-safe** (oposta à manutenção) e precedência sobre manutenção. É o que torna a parada real diante do auto-redisque da `0024`.
- **Uma décima tabela (`backend_stop`)** entra no `openStore`; lida pelo `serve` a cada rodada e no boot.
- **A imagem publicada não muda de garantia** (`0049`/`0050`): sem podman, `FeatureOCILifecycle` some do `whoami` e o console não desenha botão nenhum.
- **Nenhum limite novo, nenhuma chamada de rede nova, nenhum `inspect`.** `stop`/`start`/`restart` só acionam primitivas livres de vazamento que já existiam (`run`/`sweep`/dial).
- **"Restart" reinicia e rotaciona** a credencial para o valor corrente do vault — consequência nomeada, idêntica ao redial.

## Não cobre / pendências declaradas

- **stop/start para `remote`/`http`.** Recusado por transporte (§3); se um dia fizer sentido pausar um backend dialed, é outra decisão.
- **Ações de frota (stop-all/restart-all).** Raio de explosão novo; fica por-backend como manutenção e redial.
- **pause/unpause (`podman pause`).** Um container congelado ainda segura a credencial resolvida em `Config.Env`, legível por `inspect` (`0028` §D). A única parada limpa é a remoção completa — que é o que o `Close` já faz.
- **Sabores graceful-vs-kill.** O `sweepArgs` já faz graceful-então-força; dois botões seria cerimônia.
- **Verificação no host real.** Como a `0072` §6: o adaptador podman só roda onde há podman + cgroup v2, não neste Mac. Compila e testa contra saída-amostra no Mac; a validação ponta-a-ponta (parar/subir/reiniciar um `mcp-gw-*` de verdade, conferir que o `Reconcile` não ressuscita um parado, que o boot relê o hold) é passo só-no-host na caixa cachy do laboratório (`0065` §5).
