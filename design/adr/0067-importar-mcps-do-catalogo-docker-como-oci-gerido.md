# 0067. Importar MCPs do catálogo Docker como upstreams `oci` geridos pelo Gatte

**Status:** Proposed — 14 dez 2026. Item #5 do programa (north star: o Gatte é
um **gestor** de MCPs, não um proxy para MCPs remotos). Este ADR é desenho:
decide **o que** se importa do catálogo Docker, **como** cada campo vira uma
entrada `oci`, e **qual portão de confiança** cada importação atravessa. É uma
extensão de implantação do `0065` (os backends do SOC já são `oci` geridos pelo
Gatte) — em vez de empacotar cada imagem à mão, o operador navega um catálogo
público e importa uma entrada. Não muda nenhum portão de `0028`, `0033`, `0034`,
`0048`, `0059` nem `0066`: reusa o caminho `oci` inteiro, e acrescenta **uma**
âncora de confiança nova — a âncora de origem do catálogo Docker, fixada na
config no molde do `0010`. **Depende do `0068`** (montagens restritas): a classe
de servidores que precisa de path do host só entra em escopo quando o `0068`
aterrar; até lá ela fica recusada, como o §1 diz. A implementação (o fetch do
catálogo, a resolução de digest, a verificação cosign, os testes) é outra issue —
ver §Não cobre. **Um ponto fica em aberto por depender de um fato externo que
este desenho não pode fixar sozinho: o esquema real de assinatura do catálogo
Docker (chave fixa vs. keyless/Fulcio+Rekor). O §3 trata as duas formas e o
§Não cobre o declara explicitamente.**

## Contexto

O `0065` fechou que cada backend do SOC é uma imagem fixada por digest,
registrada com `-transport oci`, endurecida pelo `0034`, com segredo no cofre
por nome, assinada e com tools aprovadas. O `0059` abriu que o console registra
`oci` pela mesma tela que a CLI, pelo menu "Add" de três vias, atrás do mesmo
`validateEntry` + `credentialedStdioRefusal` + `Register`. O que falta para o
Gatte ser um **gestor** de MCPs, e não só um frontend de quatro backends feitos
à mão, é uma **fonte** de onde o operador tire imagens prontas sem escrever um
`server.yaml` de raiz: o catálogo Docker de MCPs.

O catálogo Docker (`hub.docker.com/mcp`, consumido como `catalog.yaml` versionado
em `desktop.docker.com/mcp/catalog/v3/catalog.yaml`) é um conjunto curado de
servidores MCP, cada um empacotado como imagem de container e publicado no Docker
Hub. Cada entrada tem a forma de um `server.yaml` de submissão
(`docker/mcp-registry`): `name`, `image`, `type` (`server` local containerizado,
`remote` hospedado, ou `poci` por-tool), `run` (command/volumes/allowHosts/
disableNetwork), `config` (secrets/env/parameters), `oauth`. As imagens
construídas pela Docker (namespace `mcp/`) são **assinadas por cosign** e
**fixadas ao commit upstream** (`source.commit` copiado para o label
`org.opencontainers.image.revision`); as "verified" trazem proveniência e SBOM.
Isso é exatamente a classe de proveniência que o `0028` §B pede de uma imagem de
backend — já pronta, por terceiro curado. O `0028` §C já tinha antecipado esta
peça em voz alta: *"sem registro OCI e sem cosign a assinatura Ed25519 da entrada
é a única âncora"*. Este ADR é o momento em que o cosign deixa de ser hipótese e
vira uma âncora de origem **exigida**.

Mas o catálogo e o runtime da Docker (`docker mcp gateway run`) foram desenhados
para outro modelo de confiança que não é o nosso, e quatro desencontros precisam
ficar ditos antes da decisão:

1. **O catálogo refere imagem por tag, não por digest.** `mcp/duckduckgo`,
   `ghcr.io/github/github-mcp-server` — pointeiros mutáveis. O Gatte recusa uma
   tag no `registry.validateImage` (`0028` §C): a entrada `oci` **tem** de ser
   `ref@sha256:<64 hex>`. Uma tag é um alvo de troca-por-baixo (rug-pull) ao nível
   da imagem — o veredicto limpo de um scanner de segunda-feira não vale na
   quarta se a tag andou. Importar do catálogo é, no fundo, **resolver a tag para
   um digest, verificar a assinatura contra aquele digest, e fixar aquele
   digest** — e fazê-lo de modo que a tag não se mova entre a conferência e o
   registro. Esse é o cerne do TOCTOU que o §4 fecha.

2. **O `image` do catálogo é dado não confiável e muitas vezes um nome curto.**
   O campo vem de um YAML que terceiros editam. Um `mcp/foo` **curto** é
   resolvido pela lista de busca não qualificada do host
   (`registries.conf`/`containers.conf`, que o `0028` §D path 6 já marca como
   input não assinado): "namespace `mcp/`" pode resolver para um registry do
   atacante, e uma checagem por substring `"mcp/"` também casa `evil.com/mcp/foo`.
   Pior, o ref é passado a `skopeo`/`cosign` por linha de comando: um ref que
   começa com `-` vira flag, e metacaractere ou newline viaja para o shell. O
   lado da tag nunca foi conferido pela gramática estrita que o digest já tem.
   Isso tem de ser fechado antes de qualquer shell-out (§2/§4).

3. **O catálogo refere a imagem por tag que pode ser um índice multi-arch.** Uma
   tag resolve para o digest de um **manifest-list (índice)**, e `skopeo inspect`
   pode devolver o digest do índice ou, depois de seleção de plataforma, o digest
   de um sub-manifesto por arquitetura, conforme é invocado. Se a entrada fixa e
   verifica o índice mas o podman executa um sub-manifesto de plataforma, ou se a
   resolução fixa um digest de plataforma que o cosign nunca assinou, **o objeto
   assinado não é o objeto executado**. Quem controla o sub-manifesto de uma arch
   num índice frouxamente assinado põe código no container que a assinatura não
   cobriu. O §4 fixa qual digest se resolve, verifica e roda.

4. **O contrato `oci` do Gatte recusa command e valor literal de env, e só agora
   (via `0068`) sabe montar path do host.** Uma entrada `oci` não pode ter
   `command` (`rejectUnusedByOCI`): o seu `Args` só pode repetir o invólucro fixo
   do `0034` mais `--network` — nenhum override de comando (`0033`/`0034`). A
   `run.command` do catálogo (com a DSL `{{nome|volume|into}}`) **não cabe**. E o
   modelo `oci` resolve toda variável de ambiente do cofre por **nome**
   (`EnvVarNames`), não há canal para um valor literal: o `config.env` com `value`
   do catálogo não tem onde morar na entrada. Já as `run.volumes` deixaram de ser
   um não categórico: o `0068` (montagens restritas) dá ao invólucro `oci` um
   canal auditado para path do host, e é ele que destrava a classe `filesystem`/
   `git`. Até o `0068` terrar, uma `server` com `volumes` é recusada; depois dele,
   é importável sob as regras do `0068`. O que se importa fiel continua a ser o
   **subconjunto** que o contrato `oci` (já com o `0068`) aceita; o resto se recusa
   ou se apresenta ao operador para ele resolver à mão.

A confiança é a parte perigosa. O Gatte segura credenciais de produção e alcança
sistemas internos do SOC; cada imagem importada é um vetor de execução de código
e de exfiltração de credencial dentro da nossa fronteira de confiança. Uma imagem
typosquatted, uma community benigna que muda depois de aprovada, tool poisoning
na descrição de uma tool — todos levam de "rodei um container" a "consultei um
sistema interno com a identidade do gateway". A postura, portanto, não é
auto-confiança nem aviso-e-segue: **para as imagens que a Docker construiu
(namespace `mcp/`), uma assinatura cosign válida sobre o digest, feita contra a
âncora de origem que fixamos, é condição de importação — sem ela, a importação é
recusada.** E nada do catálogo roda sem um humano ter fixado aquele digest.

## Decisão

### 1. Só se importa `type: server`; o resto se recusa, dito por extenso

O importador trata **uma** forma do catálogo: a entrada `type: server` (MCP local
containerizado), a única que mapeia num container que **nós** subimos com
`podman run` endurecido. As outras são recusadas com a razão:

- **`type: remote`** — é um MCP hospedado por terceiro, alcançado por URL. Não é
  `oci`; o caminho dele é o `remote` do `0058` (`gatte remote add`), que o `0065`
  reservou justamente para "um MCP de fato hospedado por outra pessoa". O
  importador pode **oferecer** registrá-lo como `remote`, mas isso é outra
  entrada, outro portão (`0058` §9), e fica fora deste primeiro corte.
- **`type: poci`** — empacota um container por-tool; forma diferente, sem entrada
  `oci` equivalente. Recusado.
- **Uma `server` que precisa de `run.command` ou de `allowHosts` por-host** — o
  contrato `oci` (`0033`/`0034`) não os expressa. A importação **para** e diz qual
  campo não cabe; não se inventa um override de comando nem se afrouxa o invólucro
  para acomodar o catálogo.
- **Uma `server` que precisa de `run.volumes` (path do host)** — recusada **até o
  `0068` terrar**. Com o `0068`, a montagem restrita é o canal por onde essa
  classe entra, sob as regras do `0068` (path declarado, modo, auditoria,
  denylist reavaliada no dial); o servidor `filesystem`, que monta paths do host,
  é o exemplo canônico do que o `0068` destrava e este ADR passa então a importar.
  Enquanto o `0068` não existir, a importação para e diz que `volumes` precisa do
  `0068`.

### 2. Mapeamento campo a campo (`server.yaml` → entrada `oci`)

O importador produz **exatamente** a `registry.UpstreamServer{Transport:"oci"}`
que o `0059` já descreve, e nada mais:

- **`name`** → `Name`, depois de conferido contra `safeUpstreamName`
  (`^[A-Za-z0-9][A-Za-z0-9_-]*$`, sem ".", não reservado "gatte"). Um nome do
  catálogo que não passe é recusado, não saneado em silêncio. O YAML do catálogo
  é **dado não confiável**: nenhum template é executado, todo campo é validado.
- **`image`** (tag) → `Image = ref@sha256:<64 hex>`, pela resolução do §4, mas
  **só depois de o ref passar por duas portas**, porque ele é dado não confiável
  que vai para um shell-out (§Contexto ponto 2):
  - **Qualificação completa exigida para a classe `mcp/` (a que pede cosign).** O
    ref tem de ser **totalmente qualificado** e ancorado em `docker.io/mcp/` por
    **registry + org, componente de path exato, nunca substring** (`docker.io/mcp/foo`
    casa; `evil.com/mcp/foo` e `docker.io/notmcp/foo` não). Nomes curtos
    (`mcp/foo` sem registry) são **recusados**, não resolvidos pela lista de busca
    não qualificada do host — fechar o buraco do `containers.conf` do `0028` §D
    path 6. A decisão "isto é `mcp/`" (e portanto exige cosign) é tomada sobre o
    **registry + org do ref já qualificado**, não sobre a string do catálogo.
  - **Gramática estrita antes de qualquer shell-out.** O ref pré-resolução é
    validado contra uma gramática estrita (sem `-` inicial, sem espaço, sem
    metacaractere nem newline) e passado **depois de um separador `--`** a
    `skopeo`/`cosign`, para que um ref que comece com `-` nunca seja lido como
    flag. É a tag recebendo o mesmo rigor de gramática que o digest já tem.
  É o único campo que diz quais bytes rodam. Uma tag nunca é escrita na entrada.
- **`config.secrets[].env`** e os nomes de `config.env` → `EnvVarNames` (só
  nomes, nunca valores). Os `example`/`description` do catálogo são guia para o
  operador, não valor importado. Cada segredo entra no cofre `sops`+`age` por
  nome, num passo humano separado (`0065` §3). Um `config.env` com `value`
  literal **não** é escrito em lugar nenhum pela importação: é apresentado ao
  operador para ele pôr no cofre, porque o modelo `oci` não tem campo de valor.
- **`run.disableNetwork: true`** → `Args: ["--network=none"]`. Esse mapeia fiel.
  **`run.allowHosts`** → **não** mapeia fiel: o importador o mostra como aviso
  ("o catálogo pedia egresso só para estes hosts; o Gatte só sabe política de
  rede inteira — escolha `none` se possível, ou uma rede nomeada"), e o operador
  escolhe a política. O default fica `none`.
- **`run.volumes`** → quando o `0068` existir, mapeia para a montagem restrita
  do `0068` (path relativo sob `<mount_root>/<upstream>/`, modo, auditoria,
  denylist reavaliada no dial), mostrada ao operador na confirmação; sem o
  `0068`, a entrada é recusada (§1). A tradução **herda do `0068`** a reavaliação
  da denylist e a reresolução de `mount_root` no dial, e recusa (não reescreve)
  qualquer volume que aponte para o que o `0068` nunca monta. Nunca um `-v` cru
  acrescentado ao `Args`.
- **`run.cpus`/`run.memory`** (flags do runtime Docker) → **não** vêm da entrada;
  os limites `oci` são de config (`[oci]`, padrões 256 / `512m` / `1.0`, `0034`).
- **`source.commit` / `org.opencontainers.image.revision`** → não é campo livre
  da entrada: é **proveniência verificada**, casada com a assinatura no §4 e
  gravada como **campo assinado** (§4 ponto 6), para o operador saber a que commit
  upstream aquele digest corresponde e para que esse fato não possa ser lavado por
  uma escrita direta no banco.

### 3. A âncora de origem do catálogo Docker é fixada na config, no molde do `0010` — e acomoda chave fixa OU keyless

O `0010` decidiu a lei deste sistema para assinatura: **a âncora contra a qual se
verifica mora no arquivo de config versionado, nunca viaja junto da assinatura que
ela deve autenticar, e uma assinatura feita fora do conjunto confiável é recusada
como inválida, não tratada como ausente.** O cosign do catálogo Docker recebe
exatamente esse tratamento, reusando a doutrina — não um mecanismo paralelo
inventado para o catálogo.

**Qual é a âncora depende de como a Docker de fato assina, e há duas formas reais
de cosign que mudam o que se fixa.** Este ponto não pode ser decidido só no
desenho (ver §Não cobre e as perguntas em aberto), mas o campo de config é escrito
para cobrir as duas sem buraco:

- **Se a Docker assina com chave (keyful):** fixa-se a chave pública cosign, e a
  verificação é `cosign verify --key <chave> ref@sha256:…`.
- **Se a Docker assina keyless (certificado Fulcio + log de transparência Rekor,
  identidade OIDC):** uma `--key` **não** verifica essas assinaturas, e exigi-las
  com `--key` cairia em um de dois modos de falha, ambos ruins: ou toda importação
  `mcp/` falha (empurrando o operador a desligar `require_signed_mcp` e abrir tudo),
  ou uma assinatura keyful que o atacante produziu sobre um digest malicioso passa
  porque a raiz de confiança real (a identidade OIDC no certificado + a inclusão
  no Rekor) nunca é conferida. No caso keyless, a âncora **não é uma chave**: é a
  **identidade** — `--certificate-identity` (regex ancorada na identidade de build
  da Docker) **mais** `--certificate-oidc-issuer` **mais** prova de inclusão no
  Rekor. Fixa-se *o que a Docker afirma*, não uma chave nua.

Para não reintroduzir o penhasco de rotação que o `0010` §1 evitou com um
**conjunto** de chaves, a âncora é uma **lista** — chaves confiáveis, ou
identidades de certificado confiáveis — verificada como "válida sob **qualquer**
âncora confiável". Assim a rotação da Docker é aditiva e revisável (velha e nova
coexistem na janela), consistente com o `0010` §1; *quando* retirar a âncora
velha fica como política diferida, como no `0010`.

```toml
[catalog]
# Âncora(s) de origem com que a Docker assina as imagens do namespace mcp/.
# Fixada(s) aqui, no arquivo versionado e revisado, pelo mesmo motivo de
# [signer].trusted_keys (0010 §1): uma âncora guardada ao lado daquilo que ela
# autentica não é âncora. Mudar em quem o Gatte confia para atestar a ORIGEM de
# uma imagem importada é decisão de política e merece diff.
#
# Forma A — keyful: uma ou mais chaves públicas cosign.
#   docker_mcp_cosign_keys = ["...", "..."]
# Forma B — keyless (Fulcio/Rekor): uma ou mais identidades de certificado.
#   docker_mcp_cert_identities  = ["^https://github.com/docker/.*$"]
#   docker_mcp_cert_oidc_issuer = "https://token.actions.githubusercontent.com"
#   docker_mcp_require_rekor    = true   # exige prova de inclusão no Rekor
#
# require_signed_mcp = true   # mcp/ sem assinatura de origem válida: recusado
```

Três pontos herdados do `0010`, de propósito:

- **A verificação é contra a âncora fixada, nunca contra o que acompanha a
  assinatura.** Como o `0010` §2, qualquer material de chave ou certificado que
  venha junto da assinatura serve para diagnóstico ("qual identidade assinou"),
  nunca como insumo da decisão. Verifica-se contra a(s) âncora(s) de `[catalog]`.
- **`require_signed_mcp = true` sem âncora fixada é contradição e falha no
  arranque**, como o `0010` §3 faz com `require_signed` sem `trusted_keys`:
  exigir assinatura sem ter contra o que verificar é garantia impossível;
  `Validate` recusa a combinação (chave vazia **e** identidade vazia) com mensagem
  que diz o que fazer.
- **Verificar cosign é shell-out, não reimplementação.** Como o `0005` chama o
  `sops` em vez de reimplementar age, o importador invoca `cosign verify` (com
  `--key` ou com `--certificate-identity`/`--certificate-oidc-issuer` conforme a
  forma, e `--` antes do ref) sobre o digest; não se reescreve cosign em Go. A
  âncora fixada é o argumento, e só ela.

Isto é uma âncora **de origem**, distinta e cumulativa com a assinatura Ed25519
da entrada (`0010`/`0028` §C). A cosign prova que a **Docker** construiu aqueles
bytes daquele commit; a Ed25519 prova que o **operador** atestou aquele digest.
As duas são exigidas; nenhuma substitui a outra.

### 4. O portão de confiança: índice resolvido, cosign verificado contra o digest, confirmação, sem auto-trust, sem auto-update

Toda importação atravessa, nesta ordem, antes de escrever qualquer entrada:

1. **Resolver a tag para o digest do ÍNDICE (manifest-list), de forma
   determinística, sem puxar para um daemon.** `skopeo inspect --raw` (semântica
   de índice, não de plataforma) sobre o ref já qualificado e validado pela
   gramática (§2), de modo que o digest resolvido seja o do manifest-list e não
   dependa da plataforma de quem invoca. A tag é mantida só como comentário
   legível; o digest do índice passa a ser a autoridade. A cadeia índice→plataforma
   é por hash: fixar o índice cobre transitivamente os sub-manifestos que o podman
   seleccionar em runtime.
2. **Verificar cosign contra o DIGEST DO ÍNDICE que se vai escrever, não contra a
   tag nem contra um digest de plataforma.** Este é o ponto exato do TOCTOU e do
   descasamento multi-arch, e por isso é dito em separado: a assinatura é
   verificada sobre `ref@sha256:…` do índice já resolvido no passo 1 — nunca sobre
   `ref:tag`, nunca sobre um sub-manifesto. Verificar a tag e depois fixar o
   digest seriam dois alvos; fixar uma plataforma que o cosign não assinou seria
   outro. Verifica-se e fixa-se **o mesmo digest de índice**, e é esse digest que o
   podman roda (`--pull=never`), apoiado na cadeia de hash para as plataformas.
   Casa-se ainda o `org.opencontainers.image.revision` com o `source.commit` do
   catálogo. Para uma imagem do namespace `mcp/` com `require_signed_mcp = true`
   (o padrão): assinatura de origem ausente ou inválida sobre esse digest **recusa
   a importação** — é bloqueante, não aviso. Para uma imagem **community
   (não-`mcp/`)**, que a âncora da Docker não cobre, não há auto-confiança nem
   recusa automática: a importação só prossegue com um **`--force` explícito**, e
   esse forçamento fica **registrado** — na trilha **e** como campo assinado da
   entrada (ponto 6) —, exigindo escrutínio extra do operador e, por política,
   sandbox mais apertada.
3. **Confirmação explícita do operador, sempre.** Não há importação automática.
   O importador **apresenta** a entrada `oci` exata que vai registrar — nome,
   `image@sha256:…` (do índice), política de rede (e montagem restrita do `0068`,
   se houver), nomes de variável, status de cosign (verificada / forçada), o commit
   de proveniência — e só escreve após o humano confirmar aquele digest. Conteúdo
   da web ou saída de tool **nunca** dispara uma importação; o fetch do catálogo é
   sempre iniciado pelo operador.
4. **Registrar deixa tudo sem assinar.** A importação chama a mesma tripla do
   `0059`/`registerChecked` — `validateEntry` + `credentialedStdioRefusal` +
   `Repository.Register` — e para aí. A entrada nasce **sem a assinatura Ed25519
   do Gatte** (`0050` §5, `0059` §6): assinar é um segundo clique atestante do
   operador (`sign NAME` → `runSign`). E as tools nascem **pendentes**, invisíveis
   até aprovação por fingerprint (`0007`/`0013`/`0032`); tool sensível exige
   `clear` e um papel não-leitura que a nomeie (`0048` §5). São **três** portões
   humanos — confirmar a importação, assinar a entrada, aprovar as tools — além do
   portão **automático bloqueante** do cosign; nenhum contornado.
5. **Sem auto-update, nunca seguir uma tag.** O catálogo faz bump dos pinos por
   PR noturno revisado; **nós não acompanhamos**. Um bump de digest é só pelo
   caminho de troca de imagem que já existe (`ImageUpdater`, `0043`, que mantém as
   aprovações numa transação só), seguido de nova resolução de índice, nova
   verificação cosign sobre o novo digest, nova confirmação e nova assinatura. O
   Gatte nunca re-resolve a tag por conta própria. Uma tool cuja definição mude com
   o novo digest volta a `changed`/`pending` (`0032`) — o re-consentimento por
   mudança que o modelo já tem, sem campo novo.
6. **A proveniência de origem é um campo ASSINADO da entrada, não uma coluna
   solta.** O estado de origem — verificada-por-cosign vs. forçada-sem-assinatura,
   e o `source.commit` verificado — entra na **cauda canônica** assinada da entrada
   `oci` (`signer.Canonical`), **anexada só quando não vazia** para que assinaturas
   `oci` existentes sem esse campo continuem verificando. Isso fecha o buraco de
   lavagem: se o marcador morasse só numa coluna do banco, uma escrita direta no
   SQLite (exatamente o ator que a allowlist de egresso e o digest da entrada foram
   assinados para derrotar) poderia virar "forçada/sem-origem" em "verificada", e a
   entrada ainda verificaria. Com o marcador na cauda assinada, mudá-lo **quebra a
   assinatura**, exatamente como uma troca de imagem quebra. A garantia "o operador
   assumiu o risco por escrito" passa a ser criptográfica, não uma memória de
   coluna.

### 5. A superfície do operador: CLI `catalog` e, no console, a fonte do Add `oci`

Dois caminhos, ambos convergindo no portão do §4; honram o visual clássico
mínimo do `0061` e a regra do `0059` §3 (sem podman, `oci` não é oferecido):

- **CLI — uma família `catalog`**, irmã de `upstream` e `remote`:
  - `catalog search <termo>` / `catalog list` — baixa o `catalog.yaml` e lista as
    entradas `type: server`, leitura pura, sem escrever nada.
  - `catalog show <nome>` — a entrada, o digest de índice resolvido, o status de
    cosign, e **o que mapeia e o que se recusa** (os avisos do §2/§1), para o
    operador ver antes de importar.
  - `catalog import <nome>` — qualifica e valida o ref, resolve o índice,
    **verifica cosign contra o digest de índice**, imprime a entrada `oci` exata,
    **exige confirmação** (`--yes` para script com os olhos abertos), e chama
    `registerChecked`. Uma imagem `mcp/` sem assinatura de origem válida é recusada
    aqui; uma community sem assinatura só passa com `--force`, que grava o marcador
    assinado. Deixa sem assinar; o operador corre `sign` a seguir.
- **Console — a navegação é uma fonte da via "Container (oci)" do Add de três
  vias (`0059`), não uma aba nova.** O `0056`/`0061` já tiraram visões da tela;
  isto não acrescenta nenhuma. A `/servers/new`, na via `oci`, ganha um link
  "importar do catálogo": uma lista zero-JS (`0036`) das entradas `server`, estilo
  `<details>`, sem cards ricos — pintura de sistema anos 90 (`0061`). Ao escolher
  uma, o formulário `oci` abre **pré-preenchido** (imagem já com o digest de índice
  resolvido e a cosign verificada, rede em `none`, nomes de variável listados,
  cosign e commit mostrados), e o operador vê e confirma **o mesmo formulário** de
  sempre, depois o mesmo `sign`. Uma `mcp/` que não verifica não chega a
  pré-preencher: a lista mostra o motivo e não deixa importar sem `--force` (que no
  console é um passo deliberado, não um botão igual aos outros). Nunca um registro
  automático a partir da lista. A via só aparece com podman no PATH **e** o
  catálogo alcançável; senão, recusa com graça (`0059` §3) — nunca botão quebrado.

### 6. Nada muda no caminho de execução nem nos portões de runtime

A entrada importada é indistinguível de uma escrita à mão. O adaptador `oci`
(`0028`), o endurecimento (`0034`), a assinatura Ed25519 com digest (`0028` §C,
`v2-image`), a quarentena por tool e a resolução de segredo no `resolveEnv` do
dial (`0065` §3) são os mesmos. O importador é **código de tempo de operação** —
um fetch, uma qualificação de ref, uma resolução de índice, uma verificação
cosign, um mapeamento, uma confirmação — que termina nas três linhas que a CLI e o
console já correm. Zero código novo no caminho de chamada.

## Consequências

- **O Gatte passa a ter uma fonte de MCPs prontos**, cumprindo o item #5: o
  operador navega um catálogo curado e importa uma imagem em vez de escrever um
  `server.yaml` e construir a imagem à mão. É o passo que torna o Gatte um gestor,
  não um proxy — ele gere o ciclo de vida (importar, fixar, verificar origem,
  assinar, aprovar, discar, trocar imagem) de um MCP que não construímos.
- **A confiança no catálogo ganha uma âncora de origem fixada e bloqueante** — mas
  **a forma exata da âncora depende de um fato externo que este ADR não fecha.**
  Para o namespace `mcp/`, importar exige uma assinatura de origem válida sobre o
  digest de índice, da âncora que fixamos em `[catalog]`, verificada contra o
  digest que será escrito, nunca contra a tag. Se a Docker assina keyless, a âncora
  é identidade (Fulcio/Rekor), não chave; fixar uma `--key` nesse caso seria
  vacuoso ou falso-positivo. **Confirmar o esquema real de assinatura da Docker é
  pré-condição de implementação**, e está no §Não cobre e nas perguntas em aberto:
  o desenho prevê as duas formas, a escolha entre elas é um fato a verificar, não a
  supor.
- **A âncora é uma lista, para rotação sem penhasco.** Verificar "válida sob
  qualquer âncora confiável" (como o `0010` §1) deixa a rotação da Docker ser
  aditiva e revisável, em vez de quebrar toda importação `mcp/` de uma vez e
  empurrar o operador a desligar `require_signed_mcp` sob pressão de tempo.
- **A community sem assinatura não é proibida, mas é cara e registrada por
  assinatura.** Entra só com `--force` explícito, marcada "sem assinatura de
  origem" **na cauda assinada da entrada** (não numa coluna lavável), sob escrutínio
  e sandbox mais apertada. A diferença entre "a Docker atestou" e "o operador
  assumiu o risco por escrito" quebra a assinatura se alguém a adulterar.
- **O objeto assinado é o objeto executado.** Resolve-se e fixa-se o digest do
  índice (manifest-list), verifica-se cosign contra ele, e o podman roda esse mesmo
  digest com `--pull=never`, apoiado na cadeia de hash índice→plataforma — nunca um
  sub-manifesto que a assinatura não cobriu.
- **O ref do catálogo é tratado como hostil de ponta a ponta.** Qualificação
  completa ancorada em `docker.io/mcp/` por componente exato (não substring),
  recusa de nomes curtos, gramática estrita e `--` antes de todo shell-out. A
  decisão "é `mcp/`" é do ref resolvido, não da string do catálogo.
- **A classe `filesystem`/`git` entra em escopo pelo `0068`.** O que era um não
  categórico (volumes) passa a ser importável sob as montagens restritas do
  `0068`: path declarado, modo, auditoria, e a **denylist/reresolução de
  `mount_root` reavaliadas no dial** (`0068` §Decisão 1/§6), que esta importação
  herda ao traduzir `run.volumes`. Sem o `0068`, essas `server` seguem recusadas.
- **O host do operador precisa de egresso e de ferramentas no tempo da
  importação** (baixar `catalog.yaml`, resolver índice com skopeo, verificar com
  cosign) — ação de operação, como registrar, não do processo que serve tráfego. E
  precisa de podman (`0065` §5): a imagem publicada do Gatte não o traz
  (`0049`/`0050`), então importar acontece num host com o binário e podman.
- **A lacuna "um host, uma conta de serviço" (`0003`/`0034`) cobre também o
  importado** — declarada, não fechada, como para todo `oci`. Em troca, o egresso
  de cada backend importado é governável pela política de rede do `0033`.
- **Sem auto-update, sem auto-trust.** Digest de índice fixado sempre, cosign
  exigido no `mcp/`, humano confirmando cada digest e cada bump, e um bump só pelo
  `0043` com nova verificação. É a diferença entre "importei o que a Docker curou e
  atestou" e "rodo o que uma tag apontar hoje".
- **O que não mapeia fica visível, não silencioso.** `command` e `allowHosts`
  por-host são recusados com a razão; `allowHosts` vira aviso e política de rede
  inteira; `volumes` depende do `0068`. O operador sabe que importou um subconjunto
  fiel, não uma tradução que finge equivalência.

## Não cobre, e não se afirma coberto

- **O esquema real de assinatura do catálogo Docker (keyful vs. keyless).** O §3
  prevê as duas formas de `[catalog]`, mas **qual delas a Docker usa é um fato
  externo a verificar antes de implementar**. Fixar uma `--key` quando a Docker
  assina keyless é vacuoso (tudo falha) ou perigoso (um keyful do atacante passa).
  Confirmar o esquema e escolher a forma do campo é a primeira tarefa da issue de
  implementação, não deste desenho.
- **`type: remote` e `type: poci`.** O primeiro é caminho do `0058` e pode ser
  oferecido depois; o segundo não tem entrada `oci` equivalente. Fora deste corte.
- **Servidores que exigem override de command, ou egresso por host.** O contrato
  `oci` não os expressa; são recusados, não acomodados.
- **A mecânica das montagens restritas em si.** Este ADR **depende** do `0068`
  para a classe `filesystem`/`git`, mas não a desenha: path, modo, auditoria,
  denylist e reresolução de `mount_root` no dial são decisão do `0068`.
- **A allowlist de egresso por host (`allowHosts`) fiel.** O `0033` só tem
  política de rede inteira; fechar essa diferença é outra decisão (`0033`).
- **Rotação e revogação da âncora cosign da Docker.** Fixada como lista em
  `[catalog]` no molde do `0010`; *quando* retirar uma âncora velha é a mesma
  política de rotação diferida do `0010`, não resolvida aqui.
- **Catálogos privados/custom e o `docker mcp catalog pull` de artefato OCI.**
  Aqui se assume o catálogo público por HTTPS; ingerir catálogos custom é outra
  issue.
- **A lacuna "um host, uma conta de serviço".** Herdada do `0065`/`0034`,
  escolhida conscientemente, não fechada aqui.
- **Impl.** O fetch e parse do `catalog.yaml`, a qualificação e gramática do ref,
  a resolução de índice (skopeo `--raw`), a verificação cosign (shell-out, keyful
  ou keyless), a migração da cauda canônica para o campo de proveniência, as
  páginas e os testes são a issue de implementação, não este desenho.

## Notas

- Depende de `0010` (âncora de confiança na config), `0028` §B/§C/§D (contrato de
  imagem, digest assinado, o `containers.conf` como input não assinado), `0033`
  (política de rede inteira), `0034` (invólucro endurecido), `0043` (troca de
  imagem transacional), `0048` (classe de segurança da tool), `0059` (registro
  pelo console, menu de três vias), `0065` (backends `oci` geridos) e **`0068`**
  (montagens restritas, para a classe `filesystem`/`git`). Não altera nenhum deles.
- Número `0067`: é o companheiro do `0068` (montagens restritas), emitido junto;
  o `0066` (retém por chamada) está tomado.

## Verificação empírica (14 dez 2026)

Inspeção de uma imagem viva do catálogo (`docker buildx imagetools inspect
mcp/duckduckgo`) confirma, de fato:

- A imagem é um **índice OCI** (`application/vnd.oci.image.index.v1+json`) com,
  por plataforma, um manifesto de imagem **e** um `attestation-manifest`
  (`vnd.docker.reference.type=attestation-manifest`): a Docker anexa
  **provenance SLSA (in-toto) + SBOM ao próprio índice**, verificável sem puxar a
  imagem para o daemon (`--format '{{json .Provenance}}'` →
  `buildType: .../buildkit/.../slsa-definitions.md`). Essa proveniência existe e é
  a âncora **confirmada** de que a §3 pode se apoiar além do cosign.
- **O que NÃO se confirmou:** a documentação pública da Docker
  (`docker/mcp-registry`, `docker/mcp-gateway`, `docs.docker.com/ai/...`) afirma
  que as imagens `mcp/` são "digitally signed" mas **não diz o mecanismo** — não
  nomeia cosign, keyful vs keyless, Fulcio/Rekor, uma chave ou uma identidade
  OIDC. Portanto a escolha entre `--key` e
  `--certificate-identity`/`--certificate-oidc-issuer`+Rekor da §3 continua
  precondição de implementação: confirmar na assinatura de uma imagem viva (ex.
  `cosign tree`/`cosign triangulate` ou a referrers API) antes de fixar a forma
  do campo `[catalog]`. Enquanto não confirmado, o gate não deve cair aberto.