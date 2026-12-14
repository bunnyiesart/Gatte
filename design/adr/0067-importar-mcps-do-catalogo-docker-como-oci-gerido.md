# 0067. Importar MCPs do catálogo Docker como upstreams `oci` geridos pelo Gatte

**Status:** Proposed — 14 dez 2026 (revisto 14 dez 2026 após verificação
empírica). Item #5 do programa (north star: o Gatte é um **gestor** de MCPs,
não um proxy para MCPs remotos). Este ADR é desenho: decide **o que** se
importa do catálogo Docker, **como** cada campo vira uma entrada `oci`, e
**qual portão de confiança** cada importação atravessa. É uma extensão de
implantação do `0065` (os backends do SOC já são `oci` geridos pelo Gatte) —
em vez de empacotar cada imagem à mão, o operador navega um catálogo público
e importa uma entrada. Não muda nenhum portão de `0028`, `0033`, `0034`,
`0048`, `0059` nem `0066`: reusa o caminho `oci` inteiro. **Depende do `0068`**
(montagens restritas): a classe de servidores que precisa de path do host só
entra em escopo quando o `0068` aterrar; até lá ela fica recusada, como o §1
diz. A implementação (o fetch do catálogo, a resolução de índice, a verificação
best-effort de origem, os testes) é outra issue — ver §Não cobre.

**A premissa original deste ADR foi falsificada por medição.** O desenho
anterior tratava a assinatura cosign das imagens `mcp/` como **âncora de origem
exigida** — condição de importação, gate bloqueante. A verificação empírica de
14 dez 2026 (§Verificação empírica) mostra que **essas imagens não carregam
assinatura cosign verificável nenhuma** (nem keyful, nem keyless): `cosign tree`
devolve "No Supply Chain Security Related Artifacts found" e o tag de assinatura
`sha256-<digest>.sig` não existe no registry. Exigir cosign recusaria **toda**
imagem real. A postura muda em consequência: o que segura a confiança são os
controles que o Gatte de fato controla — **fixar o digest do índice, a
confirmação do operador sobre aquele digest, a assinatura Ed25519 própria do
Gatte sobre a entrada (`0010`), a quarentena de tools e o sandbox endurecido do
`0034`**. A verificação de assinatura de **origem** passa a ser **best-effort e
registrada**, não um portão. O digest-pin, não o cosign, é o que para o
rug-pull de tag.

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
construídas pela Docker (namespace `mcp/`) são **fixadas ao commit upstream**
(`source.commit` copiado para o label `org.opencontainers.image.revision`) e a
documentação da Docker afirma que são "digitally signed".

**Essa afirmação não se sustentou à verificação, e é a mudança de postura deste
ADR.** O desenho original lia o "digitally signed" como *cosign exigido* e
erguia a classe `mcp/` a um "tier verificado por cosign", citando o `0028` §C
(*"sem registro OCI e sem cosign a assinatura Ed25519 da entrada é a única
âncora"*) como se o cosign tivesse deixado de ser hipótese. A medição de 14 dez
2026 (cosign v3.1.6, imagens vivas `mcp/duckduckgo`, `mcp/fetch`, `mcp/time`,
`mcp/sqlite`) mostra o contrário: **não há assinatura cosign** — o tag
`sha256-<digest>.sig` não existe no Docker Hub, `cosign tree` não acha
artefato de supply-chain nenhum, e Docker Content Trust / Notary v1 está
deprecado e indisponível neste CLI. O que as imagens de fato carregam é
**provenance SLSA (BuildKit) + SBOM como atestações in-index**, mas com
`builder.id` **vazio** — in-toto **não assinado**, sem identidade
criptográfica que as prenda à Docker. Logo: a frase "a única âncora é a Ed25519
da entrada" do `0028` §C não era antecipação de um caso a resolver — **é o caso
real, hoje**. A âncora que o Gatte controla é a sua própria assinatura.

A postura, portanto, deixa de ser "cosign exigido" e passa a ser **digest-pin +
assinatura própria do Gatte**, com verificação de origem best-effort. Os
controles load-bearing, os que de fato param o ataque, são:

- **Resolver e fixar o digest do manifest-list (índice).** É isto, não o cosign,
  que para o rug-pull de tag: o veredicto limpo de um scanner de segunda-feira
  não vale na quarta se a tag andou. Fixado o digest, os bytes são imutáveis.
- **Confirmação do operador sobre aquele digest exato.** Nenhuma importação
  automática; um humano fixa o digest.
- **A assinatura Ed25519 do próprio Gatte sobre a entrada registrada (`0010`).**
  É a âncora que o Gatte controla, e **funciona sem assinatura nenhuma do
  registry OCI** — exatamente o cenário de hoje. Ela prova que o **operador**
  atestou aquele digest.
- **A quarentena de tools (`approve-tools`) e o sandbox `oci` endurecido do
  `0034`.** Tool invisível até aprovação por fingerprint; container sem rede por
  padrão, limites de recurso, sem override de comando.

A verificação de assinatura de origem (cosign/SLSA) fica **best-effort**: se um
dia houver assinatura verificável contra a âncora que fixamos, verifica-se
contra o digest e grava-se "origem verificada"; na sua ausência — o caso real
—, grava-se "sem assinatura de origem" e segue-se sob os outros portões.

Mas o catálogo e o runtime da Docker (`docker mcp gateway run`) foram desenhados
para outro modelo de confiança que não é o nosso, e quatro desencontros precisam
ficar ditos antes da decisão:

1. **O catálogo refere imagem por tag, não por digest.** `mcp/duckduckgo`,
   `ghcr.io/github/github-mcp-server` — pointeiros mutáveis. O Gatte recusa uma
   tag no `registry.validateImage` (`0028` §C): a entrada `oci` **tem** de ser
   `ref@sha256:<64 hex>`. Uma tag é um alvo de troca-por-baixo (rug-pull) ao nível
   da imagem. Importar do catálogo é, no fundo, **resolver a tag para o digest do
   índice e fixar aquele digest** — e fazê-lo de modo que a tag não se mova entre
   a conferência e o registro. **Este é o controle load-bearing contra o
   rug-pull**, independente de haver ou não assinatura de origem. Esse é o cerne
   do TOCTOU que o §4 fecha.

2. **O `image` do catálogo é dado não confiável e muitas vezes um nome curto.**
   O campo vem de um YAML que terceiros editam. Um `mcp/foo` **curto** é
   resolvido pela lista de busca não qualificada do host
   (`registries.conf`/`containers.conf`, que o `0028` §D path 6 já marca como
   input não assinado): "namespace `mcp/`" pode resolver para um registry do
   atacante, e uma checagem por substring `"mcp/"` também casa `evil.com/mcp/foo`.
   Pior, o ref é passado a `skopeo`/`cosign` por linha de comando: um ref que
   começa com `-` vira flag, e metacaractere ou newline viaja para o shell. O
   lado da tag nunca foi conferido pela gramática estrita que o digest já tem.
   Isso tem de ser fechado antes de qualquer shell-out (§2/§4), **mesmo quando
   não há cosign a correr** — a qualificação do ref continua obrigatória.

3. **O catálogo refere a imagem por tag que pode ser um índice multi-arch.** Uma
   tag resolve para o digest de um **manifest-list (índice)**, e `skopeo inspect`
   pode devolver o digest do índice ou, depois de seleção de plataforma, o digest
   de um sub-manifesto por arquitetura, conforme é invocado. Se a entrada fixa o
   índice mas o podman executa um sub-manifesto de plataforma, o objeto fixado
   não é o objeto executado. O §4 fixa qual digest se resolve e roda: **o do
   índice**, cuja cadeia de hash cobre transitivamente os sub-manifestos.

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
auto-confiança nem aviso-e-segue, mas **também não é "cosign exigido"**, porque
não há cosign a exigir: é **fixar o digest do índice, o operador confirmar
aquele digest, o Gatte assinar a entrada com a sua própria chave (`0010`), as
tools nascerem em quarentena, e o container correr endurecido (`0034`)**. Nada
do catálogo roda sem um humano ter fixado aquele digest e assinado a entrada.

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
  que vai para um shell-out (§Contexto ponto 2). Estas portas valem **mesmo sem
  cosign a correr** — são higiene do ref, não parte do gate de origem:
  - **Qualificação completa exigida.** O ref tem de ser **totalmente qualificado**
    e, para a classe `mcp/`, ancorado em `docker.io/mcp/` por **registry + org,
    componente de path exato, nunca substring** (`docker.io/mcp/foo` casa;
    `evil.com/mcp/foo` e `docker.io/notmcp/foo` não). Nomes curtos (`mcp/foo` sem
    registry) são **recusados**, não resolvidos pela lista de busca não
    qualificada do host — fechar o buraco do `containers.conf` do `0028` §D
    path 6. A decisão "isto é `mcp/`" é tomada sobre o **registry + org do ref já
    qualificado**, não sobre a string do catálogo. (Hoje a classe `mcp/` já não é
    um "tier verificado por cosign" — a distinção serve só para *tentar* a
    verificação best-effort de origem do §4 e saber onde a âncora opt-in se
    aplicaria; não muda que o ref é sempre qualificado.)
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
  da entrada: é **proveniência registrada**, lida da atestação in-index quando
  presente e gravada como **campo assinado** (§4 ponto 6), junto do estado de
  origem (verificada vs. sem assinatura), para o operador saber a que commit
  upstream aquele digest corresponde e para que esse fato não possa ser lavado
  por uma escrita direta no banco.

### 3. A verificação de origem é best-effort; o campo de âncora fica opt-in, para se/quando a Docker começar a assinar

O `0010` decidiu a lei deste sistema para assinatura: **a âncora contra a qual se
verifica mora no arquivo de config versionado, nunca viaja junto da assinatura que
ela deve autenticar, e uma assinatura feita fora do conjunto confiável é recusada
como inválida, não tratada como ausente.** Essa lei continua valendo — mas **a
âncora que o Gatte de fato controla é a sua própria chave de assinatura de
entrada** (`[signer].trusted_keys`, `0010`), não uma âncora de origem da Docker,
porque **a Docker não expõe assinatura de origem verificável** (§Verificação
empírica). O desenho anterior erguia uma âncora de origem **exigida**; isto está
revertido.

A verificação de assinatura de origem passa a ser **best-effort e registrada**:

- **Se houver uma assinatura de origem verificável** contra uma âncora que o
  operador tenha fixado opt-in (ver abaixo), o importador a verifica **contra o
  digest de índice** (nunca contra a tag) e grava **"origem verificada"** no
  campo assinado da entrada (§4 ponto 6), junto do `source.commit`.
- **Se não houver** — o caso real de hoje, em que `cosign tree` não acha
  artefato nenhum e o tag `.sig` não existe —, o importador grava **"sem
  assinatura de origem"** e **prossegue**, sob os outros portões (digest-pin,
  confirmação do operador, assinatura Ed25519 do Gatte, quarentena, sandbox). A
  ausência de assinatura de origem **não recusa a importação**.

**`require_signed_mcp = true` como gate duro para `mcp/` é retirado.** Ele
recusaria **toda** imagem `mcp/` real (nenhuma tem assinatura de origem
verificável), empurrando o operador a desligá-lo sob pressão — o mesmo
anti-padrão que o `0010` §3 existe para evitar. A classe `mcp/` **deixa de ser um
tier verificado por cosign**; passa a ser só o namespace onde a verificação
best-effort de origem **tentaria** aplicar uma âncora, se houvesse uma.

**O campo de config de âncora de origem permanece, mas opt-in, para se/quando a
Docker começar a assinar.** Mantê-lo pronto (no molde de lista do `0010`) custa
pouco e evita um novo ADR no dia em que a Docker publicar assinaturas reais. Ele
**não é um gate**: só liga a verificação best-effort contra uma âncora concreta.

```toml
[catalog]
# OPT-IN. Âncora(s) de origem contra as quais tentar verificar a assinatura
# das imagens mcp/, SE a Docker vier a publicá-las. Hoje as imagens mcp/ NÃO
# expõem assinatura de origem verificável (ver ADR-0067 §Verificação empírica),
# então estes campos ficam vazios e a verificação de origem é best-effort:
# ausência => entrada gravada como "sem assinatura de origem", importação segue.
#
# Fixada(s) aqui, no arquivo versionado e revisado, pelo mesmo motivo de
# [signer].trusted_keys (0010 §1): uma âncora guardada ao lado daquilo que ela
# autentica não é âncora.
#
# Forma A — keyful: uma ou mais chaves públicas cosign.
#   docker_mcp_cosign_keys = ["...", "..."]
# Forma B — keyless (Fulcio/Rekor): uma ou mais identidades de certificado.
#   docker_mcp_cert_identities  = ["^https://github.com/docker/.*$"]
#   docker_mcp_cert_oidc_issuer = "https://token.actions.githubusercontent.com"
#   docker_mcp_require_rekor    = true
#
# NÃO existe mais require_signed_mcp como gate duro: exigir assinatura de
# origem recusaria toda imagem real. A âncora que de fato segura a entrada é
# [signer].trusted_keys (a assinatura Ed25519 do PRÓPRIO Gatte, ADR-0010).
```

Dois pontos herdados do `0010`, de propósito:

- **A verificação (quando houver âncora e assinatura) é contra a âncora fixada,
  nunca contra o que acompanha a assinatura** (`0010` §2). Material de chave ou
  certificado que venha junto serve para diagnóstico, nunca como insumo da
  decisão.
- **Verificar origem é shell-out, não reimplementação.** Como o `0005` chama o
  `sops` em vez de reimplementar age, o importador, **se** houver âncora opt-in e
  assinatura, invoca `cosign verify` (com `--` antes do ref) sobre o digest; não
  se reescreve cosign em Go. Hoje esse caminho é no-op por falta de assinatura.

A âncora de origem (quando existir) seria **distinta e cumulativa** com a
assinatura Ed25519 da entrada (`0010`/`0028` §C). A de origem provaria que a
**Docker** construiu aqueles bytes; a Ed25519 prova que o **operador** atestou
aquele digest. **Hoje só a segunda existe de fato** — e é ela, por isso, a
âncora load-bearing. A `0028` §C descrevia exatamente este estado: *"sem registro
OCI e sem cosign a assinatura Ed25519 da entrada é a única âncora"*.

### 4. O portão de confiança: índice resolvido e fixado, origem best-effort, confirmação, assinatura do Gatte, sem auto-trust, sem auto-update

Toda importação atravessa, nesta ordem, antes de escrever qualquer entrada:

1. **Resolver a tag para o digest do ÍNDICE (manifest-list), de forma
   determinística, sem puxar para um daemon.** `skopeo inspect --raw` (semântica
   de índice, não de plataforma) sobre o ref já qualificado e validado pela
   gramática (§2), de modo que o digest resolvido seja o do manifest-list e não
   dependa da plataforma de quem invoca. A tag é mantida só como comentário
   legível; o digest do índice passa a ser a autoridade. A cadeia índice→plataforma
   é por hash: fixar o índice cobre transitivamente os sub-manifestos que o podman
   seleccionar em runtime. **Este passo é o controle load-bearing contra o
   rug-pull** — vale com ou sem assinatura de origem.
2. **Tentar verificar a origem contra o DIGEST DO ÍNDICE, best-effort, e
   registrar o resultado.** Se o operador fixou uma âncora opt-in (§3) **e** a
   imagem expõe uma assinatura de origem verificável, verifica-se sobre
   `ref@sha256:…` do índice já resolvido no passo 1 — nunca sobre `ref:tag`, nunca
   sobre um sub-manifesto — e grava-se **"origem verificada"**. **Se não houver
   âncora opt-in ou não houver assinatura** (o caso real), grava-se **"sem
   assinatura de origem"** e **segue-se** — não é bloqueante. Quando presente, o
   `org.opencontainers.image.revision` é casado com o `source.commit` do catálogo
   e também registrado. **Não há mais recusa automática por ausência de cosign**,
   para nenhuma classe. A distinção entre uma imagem com proveniência registrada
   e uma sem fica **gravada no campo assinado** (ponto 6), não vira um gate.
3. **Confirmação explícita do operador, sempre.** Não há importação automática.
   O importador **apresenta** a entrada `oci` exata que vai registrar — nome,
   `image@sha256:…` (do índice), política de rede (e montagem restrita do `0068`,
   se houver), nomes de variável, **estado de origem (verificada / sem assinatura
   de origem)**, o commit de proveniência se houver — e só escreve após o humano
   confirmar aquele digest. Conteúdo da web ou saída de tool **nunca** dispara uma
   importação; o fetch do catálogo é sempre iniciado pelo operador.
4. **Registrar deixa tudo sem assinar; a assinatura do Gatte é o portão
   atestante.** A importação chama a mesma tripla do `0059`/`registerChecked` —
   `validateEntry` + `credentialedStdioRefusal` + `Repository.Register` — e para
   aí. A entrada nasce **sem a assinatura Ed25519 do Gatte** (`0050` §5, `0059`
   §6): assinar é um segundo clique atestante do operador (`sign NAME` →
   `runSign`), **e é esta — a chave do próprio Gatte em `[signer].trusted_keys` —
   a âncora que de fato segura a entrada**, já que não há assinatura de origem a
   herdar. E as tools nascem **pendentes**, invisíveis até aprovação por
   fingerprint (`0007`/`0013`/`0032`); tool sensível exige `clear` e um papel
   não-leitura que a nomeie (`0048` §5). São **três** portões humanos — confirmar
   a importação, assinar a entrada, aprovar as tools — e nenhum portão automático
   bloqueante de origem, porque não há assinatura de origem para bloquear;
   nenhum dos três é contornado.
5. **Sem auto-update, nunca seguir uma tag.** O catálogo faz bump dos pinos por
   PR noturno revisado; **nós não acompanhamos**. Um bump de digest é só pelo
   caminho de troca de imagem que já existe (`ImageUpdater`, `0043`, que mantém as
   aprovações numa transação só), seguido de nova resolução de índice, nova
   tentativa best-effort de verificação de origem sobre o novo digest, nova
   confirmação e nova assinatura. O Gatte nunca re-resolve a tag por conta
   própria. Uma tool cuja definição mude com o novo digest volta a
   `changed`/`pending` (`0032`) — o re-consentimento por mudança que o modelo já
   tem, sem campo novo.
6. **O estado de origem é um campo ASSINADO da entrada, não uma coluna solta.**
   O estado de origem — **verificada** vs. **sem assinatura de origem** — e o
   `source.commit` quando houver entram na **cauda canônica** assinada da entrada
   `oci` (`signer.Canonical`, tag `v2-image`), **anexados só quando não vazios**
   (como o tail de egresso-allowlist já faz, `appendField`/`appendAllowCIDRs`)
   para que assinaturas `oci` existentes sem esse campo continuem verificando.
   Isso fecha o buraco de lavagem: se o marcador morasse só numa coluna do banco,
   uma escrita direta no SQLite (exatamente o ator que o `0010` nomeia) poderia
   virar "sem assinatura de origem" em "verificada", e a entrada ainda
   verificaria. Com o marcador na cauda assinada, mudá-lo **quebra a assinatura
   do Gatte**, exatamente como uma troca de imagem quebra. O estado de confiança
   registrado passa a ser criptográfico, não uma memória de coluna.

### 5. A superfície do operador: CLI `catalog` e, no console, a fonte do Add `oci`

Dois caminhos, ambos convergindo no portão do §4; honram o visual clássico
mínimo do `0061` e a regra do `0059` §3 (sem podman, `oci` não é oferecido):

- **CLI — uma família `catalog`**, irmã de `upstream` e `remote`:
  - `catalog search <termo>` / `catalog list` — baixa o `catalog.yaml` e lista as
    entradas `type: server`, leitura pura, sem escrever nada.
  - `catalog show <nome>` — a entrada, o digest de índice resolvido, o **estado
    de origem (verificada / sem assinatura)**, e **o que mapeia e o que se
    recusa** (os avisos do §2/§1), para o operador ver antes de importar.
  - `catalog import <nome>` — qualifica e valida o ref, resolve o índice,
    **tenta verificar a origem best-effort e registra o estado**, imprime a
    entrada `oci` exata, **exige confirmação** (`--yes` para script com os olhos
    abertos), e chama `registerChecked`. Nenhuma imagem é recusada por falta de
    assinatura de origem; o estado "sem assinatura de origem" é mostrado e
    gravado, não bloqueia. Deixa sem assinar; o operador corre `sign` a seguir —
    **é o `sign` a âncora que segura a entrada.**
- **Console — a navegação é uma fonte da via "Container (oci)" do Add de três
  vias (`0059`), não uma aba nova.** O `0056`/`0061` já tiraram visões da tela;
  isto não acrescenta nenhuma. A `/servers/new`, na via `oci`, ganha um link
  "importar do catálogo": uma lista zero-JS (`0036`) das entradas `server`, estilo
  `<details>`, sem cards ricos — pintura de sistema anos 90 (`0061`). Ao escolher
  uma, o formulário `oci` abre **pré-preenchido** (imagem já com o digest de índice
  resolvido, rede em `none`, nomes de variável listados, **estado de origem e
  commit mostrados**), e o operador vê e confirma **o mesmo formulário** de
  sempre, depois o mesmo `sign`. O estado "sem assinatura de origem" é exibido
  como informação, não como bloqueio: a entrada pré-preenche e importa na mesma.
  Nunca um registro automático a partir da lista. A via só aparece com podman no
  PATH **e** o catálogo alcançável; senão, recusa com graça (`0059` §3) — nunca
  botão quebrado.

### 6. Nada muda no caminho de execução nem nos portões de runtime

A entrada importada é indistinguível de uma escrita à mão. O adaptador `oci`
(`0028`), o endurecimento (`0034`), a assinatura Ed25519 com digest (`0028` §C,
`v2-image`), a quarentena por tool e a resolução de segredo no `resolveEnv` do
dial (`0065` §3) são os mesmos. O importador é **código de tempo de operação** —
um fetch, uma qualificação de ref, uma resolução de índice, uma tentativa
best-effort de verificação de origem, um mapeamento, uma confirmação — que
termina nas três linhas que a CLI e o console já correm. Zero código novo no
caminho de chamada.

## Consequências

- **O Gatte passa a ter uma fonte de MCPs prontos**, cumprindo o item #5: o
  operador navega um catálogo curado e importa uma imagem em vez de escrever um
  `server.yaml` e construir a imagem à mão. É o passo que torna o Gatte um gestor,
  não um proxy — ele gere o ciclo de vida (importar, fixar, registrar estado de
  origem, assinar, aprovar, discar, trocar imagem) de um MCP que não construímos.
- **O digest-pin do índice, não o cosign, é o que para o rug-pull.** Resolve-se e
  fixa-se o digest do manifest-list, e o podman roda esse mesmo digest com
  `--pull=never`, apoiado na cadeia de hash índice→plataforma — nunca um
  sub-manifesto, nunca uma tag que possa andar. Este controle vale **com ou sem**
  assinatura de origem, e é a mudança de postura central: deixou de depender de um
  cosign que não existe.
- **A âncora load-bearing é a assinatura Ed25519 do próprio Gatte (`0010`), não
  uma âncora de origem da Docker.** A verificação empírica (§) confirma que as
  imagens `mcp/` não expõem assinatura de origem verificável; a frase do `0028` §C
  ("a Ed25519 da entrada é a única âncora") é, hoje, o estado real. Forjar uma
  entrada servida exige a chave privada de alguém em `[signer].trusted_keys`, que
  por `0006`/`0010` mora fora do banco.
- **A verificação de origem é best-effort e registrada, não um gate.** `mcp/` sem
  assinatura de origem **importa na mesma**, marcada "sem assinatura de origem"
  na cauda assinada. `require_signed_mcp` como gate duro foi retirado — exigi-lo
  recusaria toda imagem real e empurraria o operador a desligá-lo. A classe `mcp/`
  **não é mais um tier verificado por cosign**; é só onde uma âncora opt-in
  *tentaria* aplicar, se existisse.
- **O campo de âncora de origem fica opt-in, pronto para se/quando a Docker
  assinar.** No molde de lista do `0010`, vazio por padrão. No dia em que a Docker
  publicar assinaturas verificáveis, liga-se a verificação best-effort sem novo
  ADR; até lá é no-op.
- **O estado de origem não é lavável.** Fica na cauda assinada da entrada (não
  numa coluna do SQLite), então virar "sem assinatura de origem" em "verificada"
  por escrita direta no banco **quebra a assinatura do Gatte** — exatamente o ator
  que o `0010` nomeia.
- **O ref do catálogo é tratado como hostil de ponta a ponta, mesmo sem cosign.**
  Qualificação completa ancorada em `docker.io/mcp/` por componente exato (não
  substring), recusa de nomes curtos, gramática estrita e `--` antes de todo
  shell-out. A decisão "é `mcp/`" é do ref resolvido, não da string do catálogo.
- **A classe `filesystem`/`git` entra em escopo pelo `0068`.** O que era um não
  categórico (volumes) passa a ser importável sob as montagens restritas do
  `0068`: path declarado, modo, auditoria, e a **denylist/reresolução de
  `mount_root` reavaliadas no dial** (`0068` §Decisão 1/§6), que esta importação
  herda ao traduzir `run.volumes`. Sem o `0068`, essas `server` seguem recusadas.
- **O host do operador precisa de egresso e de ferramentas no tempo da
  importação** (baixar `catalog.yaml`, resolver índice com skopeo; `cosign` só se
  um dia houver âncora e assinatura) — ação de operação, como registrar, não do
  processo que serve tráfego. E precisa de podman (`0065` §5): a imagem publicada
  do Gatte não o traz (`0049`/`0050`), então importar acontece num host com o
  binário e podman.
- **A lacuna "um host, uma conta de serviço" (`0003`/`0034`) cobre também o
  importado** — declarada, não fechada, como para todo `oci`. Em troca, o egresso
  de cada backend importado é governável pela política de rede do `0033`.
- **Sem auto-update, sem auto-trust.** Digest de índice fixado sempre, estado de
  origem registrado, humano confirmando cada digest e assinando cada entrada, e um
  bump só pelo `0043` com nova resolução. É a diferença entre "importei o que a
  Docker curou, fixei o digest e atestei por escrito" e "rodo o que uma tag
  apontar hoje" — garantida pelo pin e pela assinatura do Gatte, não por um cosign
  inexistente.
- **O que não mapeia fica visível, não silencioso.** `command` e `allowHosts`
  por-host são recusados com a razão; `allowHosts` vira aviso e política de rede
  inteira; `volumes` depende do `0068`; o estado de origem é mostrado e gravado. O
  operador sabe que importou um subconjunto fiel, com ou sem assinatura de origem,
  não uma tradução que finge equivalência nem uma verificação que finge existir.

## Não cobre, e não se afirma coberto

- **Verificação de assinatura de origem da Docker — hoje não há nenhuma.** A
  medição de 14 dez 2026 (§Verificação empírica) mostra que as imagens `mcp/` não
  expõem assinatura cosign verificável. O campo opt-in de `[catalog]` fica pronto
  para as duas formas (keyful/keyless) **se** a Docker vier a assinar, mas isso é
  fato externo futuro, não premissa deste desenho. Enquanto não houver, a
  verificação de origem é no-op e a importação se apoia no digest-pin e na
  assinatura do Gatte.
- **`type: remote` e `type: poci`.** O primeiro é caminho do `0058` e pode ser
  oferecido depois; o segundo não tem entrada `oci` equivalente. Fora deste corte.
- **Servidores que exigem override de command, ou egresso por host.** O contrato
  `oci` não os expressa; são recusados, não acomodados.
- **A mecânica das montagens restritas em si.** Este ADR **depende** do `0068`
  para a classe `filesystem`/`git`, mas não a desenha: path, modo, auditoria,
  denylist e reresolução de `mount_root` no dial são decisão do `0068`.
- **A allowlist de egresso por host (`allowHosts`) fiel.** O `0033` só tem
  política de rede inteira; fechar essa diferença é outra decisão (`0033`).
- **Verificar a proveniência SLSA in-index como gate.** A provenance BuildKit +
  SBOM existe nas imagens, mas com `builder.id` vazio (in-toto não assinado): sem
  identidade criptográfica, ela não é insumo de um gate de confiança. Pode ser
  lida e registrada como informação (commit), não exigida.
- **Catálogos privados/custom e o `docker mcp catalog pull` de artefato OCI.**
  Aqui se assume o catálogo público por HTTPS; ingerir catálogos custom é outra
  issue.
- **A lacuna "um host, uma conta de serviço".** Herdada do `0065`/`0034`,
  escolhida conscientemente, não fechada aqui.
- **Impl.** O fetch e parse do `catalog.yaml`, a qualificação e gramática do ref,
  a resolução de índice (skopeo `--raw`), a verificação best-effort de origem
  (shell-out, só se houver âncora e assinatura), a migração da cauda canônica para
  o campo de estado de origem, as páginas e os testes são a issue de
  implementação, não este desenho.
  - **Estado da impl (fase 5b, 14 dez 2026 — slice só-servidor, só-CLI):** o
    corte entregue mapeia `type: server`, qualifica/gramaticaliza o ref (com
    prefixo de transporte `docker://` no argv do skopeo), resolve e fixa o digest
    do índice, e **exibe** o estado de origem ao operador antes do portão de
    confirmação. O **campo assinado do §4 ponto 6 fica DIFERIDO** para o PR de
    follow-up: hoje o estado é sempre "sem assinatura de origem" (não há âncora
    opt-in nem assinatura verificável), então não há marcador "verificada" a ser
    lavado por escrita direta no SQLite, e nada é anexado a `signer.Canonical` —
    as assinaturas `oci` existentes continuam verificando byte a byte. O campo
    append-only entra junto com a verificação que possa um dia retornar
    "verificada". Prova end-to-end com skopeo/podman vivos fica para um host
    Linux (fora deste corte); os testes rodam com resolver fake e catálogo
    fixture, sem rede/skopeo/podman.

## Notas

- Depende de `0010` (âncora de confiança na config — e é a assinatura própria do
  Gatte, não a de origem, que segura a entrada), `0028` §B/§C/§D (contrato de
  imagem, digest assinado, o `containers.conf` como input não assinado), `0033`
  (política de rede inteira), `0034` (invólucro endurecido), `0043` (troca de
  imagem transacional), `0048` (classe de segurança da tool), `0059` (registro
  pelo console, menu de três vias), `0065` (backends `oci` geridos) e **`0068`**
  (montagens restritas, para a classe `filesystem`/`git`). Não altera nenhum deles.
- Número `0067`: é o companheiro do `0068` (montagens restritas), emitido junto;
  o `0066` (retém por chamada) está tomado.
- **Revisão de postura (14 dez 2026):** a versão original exigia assinatura cosign
  como gate de importação para `mcp/`. A verificação empírica abaixo falsificou a
  premissa (não há cosign nas imagens). A postura passou a **digest-pin +
  assinatura própria do Gatte**, com verificação de origem best-effort. O título e
  o número ficam.

## Verificação empírica (14 dez 2026)

Medição direta com `cosign` v3.1.6 e `docker buildx imagetools inspect` contra
imagens vivas do catálogo (`mcp/duckduckgo`, `mcp/fetch`, `mcp/time`,
`mcp/sqlite`), não deduzida — e é ela que motivou a mudança de postura:

- **Não há assinatura cosign, nem keyful nem keyless.** `cosign tree <img>`
  devolve **"No Supply Chain Security Related Artifacts found"** nas quatro
  imagens. O tag de assinatura cosign `sha256-<digest>.sig` **não existe** no
  registry (verificado diretamente contra o Docker Hub). Não há, portanto, objeto
  de assinatura a verificar pelo caminho padrão de referrers/tag.
- **O que as imagens DE FATO carregam:** provenance SLSA (BuildKit) + SBOM como
  atestações **in-index** (`docker buildx imagetools inspect --format
  '{{json .Provenance}}'`), **mas com `builder.id` VAZIO** — in-toto **não
  assinado**, sem identidade criptográfica que o prenda à Docker. É proveniência,
  não assinatura verificável: não serve de âncora de origem.
- **A documentação da Docker afirma "digitally signed", mas as imagens públicas
  não expõem assinatura verificável** pelo caminho padrão de referrers/tag.
  Docker Content Trust / Notary v1 está **deprecado e indisponível** neste CLI.
- **Consequência de desenho:** exigir cosign recusaria **toda** imagem real
  (`require_signed_mcp = true` seria um gate que nunca passa). Por isso a §3
  retira o gate duro, torna a verificação de origem best-effort e registrada, e
  move o peso da confiança para os controles que o Gatte controla — **o digest-pin
  do índice, a confirmação do operador, a assinatura Ed25519 própria (`0010`), a
  quarentena de tools e o sandbox do `0034`**. Se a Docker vier a publicar
  assinaturas verificáveis, o campo opt-in de `[catalog]` (§3) liga a verificação
  sem novo ADR — mas isso é fato externo futuro a confirmar na assinatura de uma
  imagem viva, não premissa deste desenho.
