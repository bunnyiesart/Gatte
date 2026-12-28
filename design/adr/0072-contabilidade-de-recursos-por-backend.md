# 0072. Contabilidade de recursos por backend: quanto CPU, memória e disco cada container gerido consome

**Status:** Accepted — 27 dez 2026. Fecha a metade de "saturação" que a ADR-0021 deixou explicitamente em aberto ("nenhuma métrica de latência ou saturação"), para o pilar **observe** do Gatte como *gerente* de MCPs: além de "quem chamou o quê" (trilha, `0003`/`0021`) e "o backend está no ar?" (`0041`), o console passa a dizer **quanto** de CPU, memória (contra o teto `--memory`) e disco (imagem + layer gravável + volume) cada backend que o Gatte **roda como container** está consumindo. Backends que o Gatte **não** roda como container (um `remote` por URL, um `http`/REST) não têm container a medir e aparecem como `n/a (not Gatte-run)`. Este recurso **lê e mostra** uso; **não** cria limite nenhum — os limites são os do `0034`, aplicados pelo `oci`.

> **Nota de numeração (resolvida pelo tech lead):** três arquivos `0072-*.md` nasceram em paralelo nesta branch (os dois ADRs de backend `-contabilidade-*` e o de UI/UX `-observar-recursos-por-backend`). É UMA decisão só — contabilidade de recurso por backend, com a colocação no console como uma faceta dela (§4). Este arquivo, `0072-contabilidade-de-recursos-por-backend.md`, é o canônico; os outros dois `0072-*` devem ser removidos por um humano (sem op de git aqui). **Não** se cria `0073`: a colocação do painel não é uma decisão separada da feature.

## Contexto

O Gatte deixou de ser um proxy e virou um **gerente** de MCPs: instala (catálogo Docker, `0067`), roda e isola (`oci`, `0028`/`0034`) e observa. A observação tinha duas metades e faltava a terceira:

1. **Auditoria** (`Audit Trail`, `0003`): quem chamou qual tool, quando.
2. **Saúde e manutenção** (`0041`): cada backend servível tem um estado (`up`, `reconnecting`, `down`, `maintenance`) que o processo `serve` observa em memória e **persiste** a cada rodada, e que o backend de gestão — outro processo — **lê** do banco para montar o console (`0041` item 7).

A terceira está escrita como pendência no `AGENTS.md` §2 e na ADR-0021: *"ainda em aberto, e não reivindicado: nenhuma métrica de latência ou saturação"*. Desde o `0065`, os backends do SOC são servidos por `oci` — o Gatte sobe e derruba cada um como um container podman rootless, com `--pids-limit`/`--memory`/`--cpus` sempre presentes (`0034`). A pergunta do operador ("quanto esse container está comendo da VM, e está perto do teto que eu pus?") é agora uma pergunta sobre **o nosso próprio processo**, respondível com uma leitura local, e sem resposta no console.

Três fatos do código moldam a solução, e nenhum é negociável:

- **O nome do container só existe na memória do `serve`.** `oci.newContainerName` cunha `mcp-gw-<nome>-<hex aleatório>` no instante do dial, e o `upstream` do `oci` o guarda privado (`internal/gateway/oci/oci.go`). O backend de gestão é **outro processo** e não tem como descobri-lo. Logo, quem mede CPU/memória **tem de ser o `serve`**, que segura a conexão viva de cada backend `oci` — exatamente como é o `serve` que observa a vida de cada backend no `0041`. O endpoint do gateway guarda **uma** conexão viva por backend (`endpoint.go`, `conns map[string]Upstream` sob `g.mu`), então há no máximo um container por backend gerido — sem somatório de containers concorrentes.
- **A ADR-0021 rejeitou um `/metrics` Prometheus** para um time de ~7 pessoas sem função de plataforma, e proíbe cliente de rede no caminho de request. A leitura de recurso tem de ser **local** (shell no `podman` / cgroup v2) e **fora do caminho de chamada** — no mesmo *tick* de manutenção que já roda `Reconcile`/`Refresh`/`heartbeat`.
- **A imagem publicada do Gatte não traz podman** (`0049`/`0050`). Num host sem podman não há o que medir; o recurso tem de **desaparecer sozinho** (feature ausente no `whoami`, nenhum botão quebrado), como o `FeatureOCIRegister` já faz (`0059` §3).

## Alternativas

### Opção A — `/metrics` Prometheus / cliente de scraping
Rejeitada pela ADR-0021, e nada mudou: exige um Prometheus com vida operacional própria para 7 pessoas; é *pull* (um gateway morto some do dashboard igual a um sem tráfego); abre superfície de rede nova no processo que segura todas as credenciais. Não se reabre.

### Opção B — O backend de gestão mede ao vivo, por filtro de nome
`podman stats --filter name=mcp-gw-<nome>-` sob demanda, com cache TTL no `adminhttp`. Rejeitada por duas razões: (1) o prefixo `mcp-gw-<nome-sanitizado>-` **não é único** — `sanitizeNameComponent` colide; só o sufixo aleatório, que o gestão não conhece, desambigua — então mediria o container errado; (2) põe shell de `podman` no processo que termina o browser, no caminho da página. (Esta era a proposta de cadência do agente DevOps; o **princípio** que ela trazia — última amostra apenas, sem série temporal, fora do hot path — é preservado pela Opção D, que o cumpre pela via correta.)

### Opção C — Estender o `health.Snapshot` com o uso
Rejeitada: mistura dois conceitos com cadências e modos de falha diferentes. A leitura de recurso faz shell no `podman`, pode ser lenta ou falhar sozinha, e **não pode atrasar nem corromper** a escrita de saúde da qual depende o veredito "up/down". Domínios separados mantêm a falha de uma invisível para a outra.

### Opção D — Domínio `resource` próprio, espelhando `health` (escolhida)
Um pacote `internal/resource` com os mesmos três papéis do `health`: um **Reader** (porta do host, adaptador real no `podman`/cgroup, `FakeReader` para preview e testes), um **StateStore** (o `serve` escreve por rodada) e um **StateReader** (o gestão lê). O uso trafega para o console pendurado em cada **backend** (como `Upstream.Health`), porque é um fato **por backend**, não por analista — é o `0041` o molde certo, não o `/v1/quota` (que é por analista, e tem endpoint próprio por isso).

| Prós | Contras |
|---|---|
| Espelha um padrão já testado (`health`): serve observa e persiste, gestão lê | Um nono schema no `openStore`, um `Reader` com adaptador real e fake |
| Leitura local, no tick de manutenção; nenhum cliente de rede, nenhum scrape (`0021`) | Medir disco pode ser caro; mede-se com parcimônia (ver Decisão §2) |
| Some sozinho onde não há podman (imagem publicada, `0049`/`0050`) | — |
| Falha de recurso é isolada da escrita de saúde | — |

## Decisão

Adicionar ao Gatte a **contabilidade de recurso por backend gerido**, lida localmente pelo `serve` a cada rodada e mostrada no console por backend, atrás de uma *feature* que só acende onde há podman e onde o gestão lê as amostras.

### 1. Modelo de dados — pacote de domínio `internal/resource`
Pacote folha, puro (só `context` e `time`), espelhando `internal/health`; **já criado e verde** (`resource.go`, `fake.go`, `resource_test.go`):
- **`Target{Backend, ContainerName, Image}`** — um container vivo a medir, construído pelo `serve` de uma conexão `oci` viva. Um backend não-container nunca é `Target`.
- **`Usage{Backend, Measured, Note, CPUPercent, MemUsedBytes, MemLimitBytes, ImageBytes, RWBytes, VolumeBytes, ObservedAt}`** — a última amostra. `Measured=false`+`Note` é a linha "gerido mas não no ar / runtime ilegível". `DiskTotalBytes()` soma imagem+layer+volume. `RWBytes` é ~0 por construção (ver §2) e `VolumeBytes` é 0 neste build (o invólucro só monta `--tmpfs=/tmp`, e os paths do `0068` são binds somente-leitura, não volumes); campos reservados. Nenhum campo lê a saída do upstream.
- **`Reader`** — `Measure(ctx, []Target) ([]Usage, error)`. Adaptador real em `internal/resource/podman`; `FakeReader` (em `fake.go`, importável pelo preview) para host sem podman. Erro só quando não alcança **nenhum** target; um container morto vira linha `Measured=false`, nunca esconde os outros.
- **`StateStore`** (`WriteUsage`, serve escreve) e **`StateReader`** (`Usage() map[string]Usage`, gestão lê). `WriteUsage` substitui o conjunto inteiro numa transação, como o `health.Snapshot.Backends`: um backend ausente da amostra perde a linha.

### 2. Caminho de escrita — o `serve` mede uma vez por rodada, localmente, só containers no ar
- `internal/gateway/oci/oci.go`: o `upstream` ganha o campo `image` (preenchido no `Dial` a partir de `spec.Image`) e `ResourceTarget() (resource.Target, bool)`. Não vaza credencial: nome e imagem são endereços (`0028` §C).
- `internal/gateway/endpoint.go`: `Gateway.ResourceTargets() []resource.Target` tira, sob `g.mu`, um retrato das conexões `oci` vivas (type-assert de cada `conns[name]` para a interface `ResourceTarget`). `remote`/`http`/`stdio` não implementam → ficam de fora. O pacote `gateway` já importa `internal/health`; importar `internal/resource` (folha) segue o mesmo precedente, sem ciclo.
- `cmd/mcp-gateway/serve.go` (composição): o `serveStack` ganha `resources resource.Reader` e `resourceState resource.StateStore`. Reader real = `resource/podman.New(podmanPath)`; state = `resource/sqlite.New(db)`. **Ambos nil quando não há podman** (o mesmo path que o `oci` já resolve) → passo pulado, espelhando o gate do `FeatureOCIRegister` (`0059` §3).
- `serveStack.round` chama `s.measureResources(ctx, logger)` **depois** do `Refresh`/persist de saúde e **antes** do `heartbeat`. Toda falha é logada e **nunca fatal** (disciplina do heartbeat do `0021`). Um timeout dedicado limita a passada.
- **Como mede, e o que deliberadamente NÃO roda** (reconciliação com o agente DevOps):
  - **CPU e memória usada:** `podman stats --no-stream --format json <nome>` (o podman já calcula o delta de `cpu.stat`; `100.0` = um core). O teto `--memory` **não** é relido do runtime: vem da config `[oci]` do `0034` (`MemLimitBytes`), que é a fonte autoritativa. *Caveat anotado:* se o operador mudar `[oci] memory` sem `upstream redial`, o teto mostrado diverge do `--memory` real até o próximo dial.
  - **Imagem:** `podman image inspect <ref@sha256:…> --format '{{.Size}}'` — local (`--pull=never`), cacheável pelo digest imutável. **Nunca** `skopeo`/inspeção de registry (seria chamada de rede, `0021`).
  - **Layer gravável (`RWBytes`): derivado ≈ 0 por construção**, não medido. Todo container roda `--read-only` com escrita só em `--tmpfs=/tmp` (RAM, que é memória, não disco), então o `podman ps --size` (que caminha o diff da layer, caro) é **dispensado** por padrão.
  - **SEGURANÇA, fechada por construção:** este recurso **nunca** chama `podman inspect <container>` — ele imprime a credencial resolvida em `Config.Env`. Só `stats`, `ps` (se algum dia preciso) e `image inspect` são usados, nenhum carrega valores de env.
  - `cgroup v2` (`memory.current`, `cpu.stat`) é o caminho alternativo **documentado**, não o primeiro.
- **Escopo deste build: só o que está no ar.** Os `Target`s vêm das conexões `oci` vivas, então só containers em execução são medidos. Um backend `oci` gerido mas sem conexão viva na rodada não produz linha; o gestão o mostra como "not running" (§3). Medir o tamanho da imagem de um backend `oci` ocioso (o digest basta, sem container) é uma melhoria futura anotada em "Não cobre", não feita aqui para não pôr o ref da imagem no processo de gestão.

### 3. Caminho de leitura — o gestão lê o que o `serve` escreveu
- `internal/resource/sqlite`: tabela `backend_resources`, migrada pelo `openStore` (`cmd/mcp-gateway/main.go`) junto das outras (a linha "oito schemas" vira **nove**). Implementa `StateStore` e `StateReader`, no molde do `health/sqlite`.
- `pkg/adminapi`: `FeatureBackendResources`; tipo `ResourceUsage` (`Managed bool`: `false` = `n/a (not Gatte-run)`, derivado do transporte; `Measured bool`+`Note`; ponteiros `omitempty` para os números e `ObservedAt`); campo `Resources *ResourceUsage` em `Upstream` (herdado por `UpstreamDetail`), como `Health *BackendHealth`. `ContractVersion` sobe **1.12.0 → 1.13.0** e o `api/admin.openapi.yaml` ganha o schema **na mesma mudança** — os testes `pkg/adminapi/version_test.go` e `internal/admin/adminhttp/contract_test.go` prendem os dois.
- `internal/admin`: `Deps` ganha `Resources resource.StateReader` (nil → desligado); método `resources(ctx, names)` espelha `health(ctx, names)`. Em `Upstreams()` e `GetUpstream()`: transporte `oci` → amostra medida (ou placeholder `Managed=true, Measured=false` quando não há linha na rodada); qualquer outro transporte → `ResourceUsage{Managed:false}`. A decisão de `n/a` vem **do transporte, não de medição**. Quando o `serve` não está reportando (`0041`), as linhas são marcadas não-correntes (reusa o sinal serve-not-reporting), para não mostrar números velhos como vivos. O `whoami` lista `FeatureBackendResources` quando `Deps.Resources != nil` (predicado `ResourcesEnabled()`).
- **Sem rota nova:** o dado trafega em `GET /v1/upstreams` e `GET /v1/upstreams/{name}`, que já existem; nenhum método de cliente novo é preciso.

### 4. Console — painel na página por backend, sem aba nem coluna
Um `DetailPanel` (`registerDetailPanel`, slot **50**, molde do `reg_maintenance_panel.go` que é 40) renderiza `ui/panel_resources.html` (**já criado**) na página por servidor, a partir de `.D.Resources`: não-gerido → `n/a (not Gatte-run)` com a razão; gerido+medido → CPU (share de core vs `--cpus`), memória `usado / teto` (badge `danger` "At limit" no teto), disco (imagem + layer + volume = total), e o "medido há"; gerido+não-medido → "Not running" (CPU/memória) e disco `n/a` neste build. O painel não desenha nada sem `FeatureBackendResources`. Inglês, sem emoji, estado pela cor nos `badge` existentes, números num `dl` `facts` (`0061`). **Nenhuma aba nova** e **nenhuma coluna** na lista `/servers`: como auditoria (`0056`) e quota (`0057`) ficam fora de abas/telas próprias, o recurso mora na página do backend — ao lado de health/manutenção, que é onde o `0041` já pôs o estado por backend. Três colunas CPU/Mem/Disco na lista brigariam com a regra de de-densidade do `0061` e leriam "n/a" em toda linha `http`/`remote`. A função de render mapeia a `ResourceUsage` (números crus) para o view-model que o template espera (CPU em cores, memória/disco em MiB/GiB binários, `AtLimit`, `since`). O preview (`internal/adminapitest`) semeia um `oci` medido e um não-gerido, e acende a feature no `whoami` do fake — é o que o `cmd/gatte-preview` serve **sem podman**.

### 5. CLI — subcomando `resources`, leitura e só
`cmd/mcp-gateway/resources.go` + `case "resources"` no `main.go`, no molde de `hold list` / `quota usage`: lê **localmente** (offline, sem processo servindo), juntando o registro (`e.upstreams().List`, para o transporte de cada backend) com a `resource.StateReader` (`resource/sqlite.New(e.db)`, para as amostras), e imprime uma tabela por backend (BACKEND, CPU%, MEM usado/teto, DISCO; `n/a` para não-`oci`; "not running" para `oci` sem amostra). `-json`. Sem endpoint novo.

### 6. Verificação do leitor real é passo de host, não deste branch
O adaptador `podman` só roda onde há podman + cgroup v2, o que **não existe neste Mac**. Ele compila em qualquer lugar (shell via `os/exec`), e seu *parsing* da saída `podman stats --format json` é testado contra JSON de amostra fixo — nunca invocando podman — então `go build ./...`, `go build -tags preview ./...` e `go test` dos pacotes tocados ficam **verdes no Mac**. A validação ponta a ponta é um passo **só-no-host** na caixa cachy do laboratório (o box podman, `0065` §5): registrar `swiss` por digest, abrir sessão para subir um `mcp-gw-swiss-*`, conferir CPU%/mem/imagem contra `podman stats`/`image inspect` à mão, e checar o fail-soft (podman parado → `n/a`, sem 500).

## Consequências
- **O pilar observe fica completo o bastante para a pergunta de saturação** que o `0021`/`AGENTS.md` deixaram em aberto, no tamanho que o sistema justifica: por backend, no mesmo tick, sem Prometheus, sem scrape, sem cliente de rede.
- **Novo código, nenhum limite novo.** Os limites são os do `0034`; este recurso lê o teto `--memory` e mostra o uso contra ele.
- **Um nono schema (`backend_resources`)** entra no `openStore`.
- **A imagem publicada não muda de garantia** (`0049`/`0050`): sem podman, `Deps.Resources` é nil, a feature some do `whoami`, e o console só mostra `n/a` derivado do transporte.
- **Backends não-container ganham um rótulo honesto** (`n/a (not Gatte-run)`) em vez de zeros enganosos.

## Não cobre, e não se afirma coberto
- **Latência por chamada e p95/p99.** Continua em aberto (`0021`): mede recurso de container, não tempo de resposta.
- **Histórico/série temporal.** Guarda-se a **última** amostra por backend, como o `0041` guarda o último estado. Série ao longo do tempo é o SIEM, a partir do heartbeat.
- **Tamanho de imagem de backend `oci` ocioso.** Este build mede só containers no ar; um `oci` sem conexão viva mostra "not running" com disco `n/a`. Medir a imagem pelo digest sem container é melhoria futura.
- **Cota/limite por uso de recurso.** Observa; não estrangula. O teto já é imposto pelo kernel via `--memory`/`--cpus` (`0034`).
- **A verificação do leitor real.** Passo só-no-host na cachy (§6).
- **Backends `stdio`.** Rodam como o usuário do gateway, sem container: não há cgroup do backend a medir, então são `n/a`. Fechar a lacuna de isolamento do `stdio` é outra pendência declarada (`AGENTS.md` §2), não esta.
