# 0068. Montagem restrita de paths do host em containers `oci` (para servidores do catálogo que precisam de volume)

**Status:** Proposed — 14 dez 2026. Afrouxa, de forma **aditiva e independentemente validada**, o invólucro fechado do `0034`/`0033` para deixar um upstream `oci` montar path do host — o que hoje é recusado por construção (o `Args` não pode acrescentar `-v`). É o afrouxamento mais perigoso já proposto ao adaptador `oci`: uma montagem é justamente como um container alcança o sistema de arquivos do host. Por isso ele não abre o invólucro — acrescenta **um campo novo, próprio, assinado e revalidado no dial**, com um subconjunto seguro estreito. Depende de `0028`, `0033`, `0034`, `0049`, `0059`/`0060`. Este ADR é desenho: fixa o campo, as regras de validação, o que NUNCA se monta e o portão humano; o esquema, o laço e os testes são outra issue (ver §Fora de escopo).

## Contexto

O catálogo de MCPs do Docker tem servidores cuja função **é** tocar o sistema de arquivos do host: um `filesystem`, um `git`, um `fetch` que escreve em disco. A entrada de catálogo deles traz um `run.volumes` com o templating do catálogo — `{{nome|volume|into=/destino}}` e formas `origem:destino` — que mapeia um path do host para dentro do container. Hoje esses servidores **não têm como rodar geridos** pelo Gatte: o `0034` fechou o invólucro e o `wrapperNetwork` (`internal/gateway/oci/invocation.go`) recusa, com `ErrUnsupportedWrapperFlag`, qualquer token de `Args` que não seja a rede ou uma repetição das flags fixas. Um `-v origem:destino` cai exatamente nessa recusa. O comentário do `wrapperNetwork` diz por quê, em tantas palavras: *"splicing it into `podman run` unread would put `-v /run/user/N/podman/podman.sock:/...` one registry edit away from the credential"* — a montagem foi deixada de fora de propósito, porque montar é o vetor.

Então a escolha não é "montar ou não deixar o catálogo rodar", e sim **qual** forma de montagem é estreita o bastante para ser segura. O `0033` já enfrentou a mesma pergunta para a rede: um campo novo mudaria a forma canônica assinada e exigiria reassinar tudo, então a rede ficou no `Args`. Para montagem isso não serve — o `Args` é a superfície fechada que não pode crescer sem virar o buraco do `-v`. A decisão aqui é a oposta da do `0033`: **um campo próprio na entrada**, coberto pela assinatura como o digest e os nomes de variável já são (`0028` §C), validado no `register` **e** revalidado no dial (como o `digestPinned` é), nunca despejado em `Args`.

### Modelo de ameaça — uma montagem é como o container alcança o host

Uma montagem de path do host num container `oci` ataca, se irrestrita, tudo o que o `0034` e o `0049` custaram a proteger:

1. **Alcançar o segredo.** O volume `/gatte` segura a `age.key` e o `secrets.json` do cofre (`0049`/`0053`). Montar `/gatte`, ou qualquer pai dele, dentro de um backend entrega ao código menos confiável do sistema a chave que decifra **todas** as credenciais — pior que a lacuna "um host, uma conta de serviço" do `0003`/`0034`, porque não precisa nem sair do container.
2. **Alcançar o socket do runtime.** Montar `/run/user/<uid>/podman/podman.sock` (ou `/var/run/docker.sock`) dá ao container controle do próprio runtime: subir outro container `--privileged`, montar `/`, virar root no host. É o cenário que o `0028` §D decisão 5 nomeou como a razão de o socket **nunca** ser montado.
3. **Ler/escrever a config do host.** `/etc` (passwd/shadow, config de serviço), `~/.config/containers/containers.conf` (que o `0028` §D path 6 já marca como o input não assinado do spawn), `~/.ssh`, tokens em home.
4. **`/proc`, `/sys`, nós de dispositivo.** Leitura de segredo de outros processos, escrita em `/sys`, acesso a device — escapa do confinamento de recurso e de namespace do `0034`.
5. **Escape por escrita + execução.** Uma montagem `rw` com `exec`/`suid` permite ao backend plantar um binário e executá-lo; com device, montar um filesystem arbitrário. O `--read-only` da raiz (`0028` §B item 3) não protege o que é montado por cima dele.

### Onde o confinamento mora de verdade — e onde NÃO mora

Antes da denylist, um ponto que o resto do ADR assume e que não pode ficar implícito, porque um leitor que erre aqui enfraquece tudo: **as garantias de fronteira com o host vêm de (a) confinar toda origem sob `<mount_root>/<upstream>/` resolvido sem seguir symlink (Decisão 1), (b) `ro` por padrão, (c) `nodev,nosuid,noexec` por montagem, e (d) o invólucro do `0034` que já está lá — `--cap-drop=all`, `--security-opt=no-new-privileges`, `--user=UID:GID` não-root, o mapeamento userns rootless.** O `relabel=private` (o `Z` do SELinux) que a Decisão 2 emite é **defesa em profundidade que só vale onde o SELinux está enforcing** — num host rootless-podman típico (Debian/Ubuntu sem SELinux, ou SELinux permissive) o `Z` **não faz nada**. Então nenhuma separação deste ADR pode se apoiar no rótulo SELinux: se o leitor tratar o `Z` como o isolamento entre a montagem de um backend e o resto do host ou de outro backend, o confinamento real degrada em silêncio para só os flags DAC/userns + `ro`/`nodev`/`nosuid`/`noexec`. O rótulo ajuda onde há SELinux; ele nunca é a única parede. A suposição de implantação (rootless, um uid só) que o rótulo não conserta é a mesma lacuna "um host, uma conta de serviço" do `0003`/`0034`, declarada e não fechada.

### o que NUNCA se monta

Recusado no `register` e de novo **no dial**, contra o path **absoluto resolvido no dial** (não contra a string registrada), com casamento **por componente de path** (rejeita `/gatte` e `/gatte/*`, nunca `/gatteway`), sem exceção, qualquer que seja o transporte de quem registrou (`0059` §4):

- **O volume de estado do Gatte** (`/gatte` e qualquer ancestral dele): a `age.key` e o `secrets.json` (`0049`/`0053`). A chave do cofre não entra em container nenhum.
- **O socket de qualquer runtime de container:** `*/podman.sock`, `/var/run/docker.sock`, `/run/user/*/podman/*`, e o diretório de storage de containers do usuário do gateway. Montar o runtime é entregá-lo (`0028` §D decisão 5).
- **A raiz `/`** inteira, e qualquer montagem cujo destino seja `/`.
- **`/etc`, `/proc`, `/sys`, `/dev`** e qualquer nó de dispositivo (`--device` não existe neste adaptador e continua não existindo).
- **Diretórios de home com credencial:** `/root`, `/home/*`, o `$HOME` do usuário do gateway — `.ssh`, `.config`, `.gnupg`, `containers.conf` (`0028` §D path 6).
- **`XDG_RUNTIME_DIR`** e os diretórios de estado do runtime (a mesma família que `isRuntimeDirecting` já recusa como nome de variável).
- **Qualquer path fora do `[oci] mount_root` designado** (ver Decisão 1) — inclusive por `..`, link simbólico ou path absoluto que resolva para fora dele, reavaliado no dial contra o `mount_root` **reresolvido** no dial (Decisão 1).
- **Montagem executável ou com suid/dev:** toda montagem é `nodev,nosuid,noexec`, sem opção de afrouxar.

## Decisão

### 1. Montagem só dentro de um diretório que o operador designa — resolvido sem seguir symlink, reavaliado no dial

A defesa principal não é uma denylist (que é sempre incompleta), é **confinamento por allowlist de raiz única**. A configuração ganha `[oci] mount_root` — um diretório do host que o operador cria de propósito para dar a backends `oci`, **fora** do `/gatte` e de qualquer caminho sensível. A ausência de `mount_root` na config **desliga a montagem inteira**: sem ele, nenhuma entrada pode declarar `mounts`, e o default é esse (montagem é opt-in de implantação, como `allow_credentialed_stdio` é).

Toda origem de montagem é resolvida **sob `<mount_root>/<nome-do-upstream>/`** — cada backend só enxerga a sua própria subárvore, nunca a de outro backend nem a raiz comum. Uma origem é um path **relativo**, limpo (`filepath.Clean`), sem `..`; o path absoluto resultante tem de permanecer dentro da subárvore do upstream.

**O ponto afiado: um `realpath` no dial é necessário, mas NÃO suficiente, contra um backend `rw`.** Resolver a origem por `realpath` e passar `source=<realpath>` como string deixa o podman **re-caminhar** aquela string no seu próprio `open`, e entre o `realpath()` do Gatte e o `open()` do podman — ou entre dois dials — um backend comprometido que já segura uma montagem `rw` na sua subárvore pode trocar um componente de diretório por um symlink apontando para `/gatte`, o socket do podman ou `/etc`. A subárvore é, por construção, gravável pelo atacante assim que `rw` é concedido; então a janela do TOCTOU existe sempre que se confia o podman a re-caminhar uma string. A decisão, portanto, **não é passar um `realpath` string e confiar no re-caminhar do podman.** É uma de duas, fixada na implementação:

- **resolver-e-montar sem seguir symlink no instante da montagem** — `openat2` com `RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH` sobre um fd `O_PATH` ancorado em `<mount_root>/<upstream>`, entregue ao runtime, de modo que nenhum componente seja um symlink e a origem seja comprovadamente *abaixo* da raiz, atômico com a montagem; **ou**
- **proibir qualquer symlink em toda a subárvore** e reconferir a propriedade "abaixo-de" **atomicamente com a montagem**.

`realpath` no dial (como o `digestPinned` roda no dial) estreita a janela e é exigido, mas o ADR afirma por extenso: contra um backend `rw` ele é necessário e **insuficiente** sozinho; a montagem tem de ser feita sem seguir symlink, não sobre uma string reconfiável.

E a raiz é reavaliada no dial, não só no arranque: `mount_root` é **reresolvido por `realpath` a cada dial**, e a denylist do §"o que NUNCA se monta" é aplicada ao path absoluto **resolvido no dial**, por componente — porque um `mount_root` reapontado depois do arranque (para dentro de `/gatte`, para `$HOME`, para `/`) não pode passar só porque passou no boot. Um `mount_root` mal escolhido é recusado no arranque **e** no dial, pela mesma `ValidateOCISection` que já recusa uid 0 e limite que não limita (`0034`).

Isso troca "o operador tem de acertar uma denylist" por "o operador designa um sandbox e o Gatte garante que nada sai dele". A denylist continua como **defesa em profundidade**, aplicada ao path já resolvido no dial.

### 2. O campo novo da entrada: `mounts`, assinado e validado como o digest

A entrada `oci` ganha um campo `Mounts`, ao lado de `Image`, `Args` e `EnvVarNames`. Cada montagem é um registro fechado:

| Campo | Significado | Regra |
|---|---|---|
| `source` | path **relativo**, resolvido sob `<mount_root>/<upstream>/` | limpo, sem `..`, sem absoluto, sem seguir symlink, comprovadamente abaixo da raiz no dial (Decisão 1) |
| `target` | ponto de montagem absoluto dentro do container | absoluto; nunca `/`, `/etc`, `/proc`, `/sys`, `/dev`, nem `/tmp` (o tmpfs do `0028`) ou ancestral deles (ver nota de escopo abaixo) |
| `write` | `false` (padrão) → `ro`; `true` → `rw` | `rw` só se `[oci] mount_root` permitir escrita; default read-only |

**Sobre o `target` e a assimetria "ancestral".** A regra proíbe `target` que seja os prefixos sensíveis **ou ancestral deles**; um `target` que seja **descendente** — `/etc/ld.so.preload`, `/etc/passwd`, `/usr/bin/<x>` — é aceito. Isto é deliberado e dito por extenso para não enganar o leitor: o `target` vive só no namespace do container, e o backend **já é código não confiável dentro do seu próprio container** — ele já controla o filesystem do container, então sombrear o loader do próprio container é um footgun de integridade **intra-container**, não um cruzamento da fronteira com o host. A contenção que carrega peso é sobre o **`source` + as opções de montagem**, não sobre o `target`. A regra de `target` existe só para o leitor não se enganar com montagens obviamente absurdas (montar sobre `/`); ela **não** finge cobrir todo sombreamento de descendente, e esse limite é intencional, não um esquecimento.

A forma canônica assinada passa a cobrir `mounts` (origem, destino, `write`), como já cobre o digest e os nomes de variável — **alargar a montagem de um backend é diff assinado e revisável**, exatamente o que o `0033` exigiu para a rede. O campo é validado por uma função exportada nova, `ValidateMounts(entry, mountRoot)` — espelho de `ValidateWrapperArgs`/`ValidateEnvVarNames`/`ValidateLimits` — que o console (`0059`) e a CLI aplicam no `register`, e que o `buildPlan` reaplica no dial. A duplicação é o controle, pela mesma razão que o `digestPinned` roda nos dois lugares: o instante do dial é o único que decide quais bytes montam o quê.

As flags emitidas por montagem, fixas e sem opção de afrouxar, são:

```
--mount type=bind,source=<origem-resolvida-sem-symlink>,target=<target>,readonly=<!write>,relabel=private,nodev,nosuid,noexec
```

`relabel=private` (o `Z`) deixa o SELinux rotular o conteúdo para este container **onde o SELinux está enforcing** — e, como o §Contexto deixa explícito, **onde não está, é no-op e nenhuma separação se apoia nele**. `nodev,nosuid,noexec` fecham o escape por escrita+execução do item 5 do modelo de ameaça; com `--security-opt=no-new-privileges` (`0034`) já no invólucro, um binário setuid plantado numa montagem `rw` é inerte. Um limite de contagem (`[oci] max_mounts_per_upstream`, default pequeno, p.ex. 4) evita que uma entrada enumere a árvore inteira montagem a montagem.

### 3. Todo o `0034` fica; a montagem é aditiva e não toca em nada do invólucro

Nenhuma flag do `0028` §A / `0034` sai ou muda. A raiz continua `--read-only --read-only-tmpfs=false --tmpfs=/tmp`; `--cap-drop=all`; `--security-opt=no-new-privileges`; `--user=UID:GID` não-root; `--pids-limit`/`--memory`/`--cpus`; a rede pela política assinada do `0033`. A montagem é **mais** um conjunto de flags, independentes, geradas por uma `mountArgs(entry, mountRoot)` separada, emitidas pelo `buildPlan` depois de `limitArgs` e antes da imagem — como `limitArgs` é hoje. Uma entrada sem `mounts` produz **exatamente** o argv de hoje, byte a byte (o teste que fixa o argv token a token continua valendo para o caso sem montagem).

**A migração da canônica é fail-closed, por decisão, não por acaso.** A cauda de `mounts` é anexada à forma canônica `oci` **só quando não vazia** — espelhando as caudas opcionais de `remote`/`http` —, para que as entradas `oci` existentes sem montagem **não** reassinem (campo vazio, mesma canônica, as assinaturas de produção continuam válidas). Mas o inverso é proibido por igual: **nenhuma assinatura feita antes do campo existir pode legitimar um campo `mounts` não vazio.** Se o impl anexasse uma cauda de contagem-zero incondicionalmente, as assinaturas de produção quebrariam no upgrade (indisponibilidade); se tolerasse "assinatura anterior ao campo" sobre uma entrada que *tem* montagem, abriria uma janela em que um `mounts` **não assinado** seria honrado. Então a regra é: cauda anexada só quando não vazia **e** um `mounts` não vazio sob uma assinatura que não o cobre é **recusado (fail closed)**, nunca honrado. O signer ganha versão/migração do campo; a decisão de forma é esta.

### 4. Como o `run.volumes` do catálogo mapeia — e o que é recusado

Um `run.volumes` de entrada de catálogo não é importado cru. Na adição pelo console/CLI (`0059`), cada volume do catálogo é **traduzido** para o campo `mounts`, e a tradução é onde a recusa acontece:

- Um volume `{{...|volume|into=/destino}}` cuja origem o operador aponte para dentro de `<mount_root>/<upstream>/` → vira `{source: <relativo>, target: /destino, write: <conforme>}`. O `into` é o `target`; a origem templada é **substituída** pela subárvore confinada, não aceita como o catálogo a traz.
- Um volume que mapeia o **socket do Docker** (`/var/run/docker.sock`), `$HOME`, `/`, `/etc`, `/var/run`, um device, ou qualquer path do §"o que NUNCA se monta" → **recusado**, não reescrito. O catálogo pede, a tradução nega, e a razão é dita por extenso (o mesmo "nunca um botão quebrado" do `0059` §3: a via não finge que montou).
- Um volume sem `into` / sem destino claro, ou com origem que resolve para fora da raiz → recusado.

Ou seja: o catálogo propõe, o operador designa a subárvore, e o Gatte só aceita a interseção com o subconjunto seguro. Um `filesystem`/`git` que quer ver `~/projetos` passa a ver `<mount_root>/<nome>/projetos` — um diretório que o operador encheu de propósito, não o home dele. O `0067`, que faz essa importação, **herda** desta decisão a reavaliação da denylist e a reresolução de `mount_root` no dial.

### 5. Montar é mudança de postura — o portão humano diz isso por extenso

Registrar ou aprovar um upstream com `mounts` é uma decisão de segurança, não uma config a mais, e o portão já existe: **assinar é o segundo clique atestante** (`0059` §6 / `0060`). A página de atestação, que hoje mostra o digest, a rede e os nomes de variável, passa a **listar cada montagem** — `source → target`, `ro`/`rw` — em destaque, e o texto diz que montar dá ao backend acesso àquela parte do host. Sem montagem, a página é a de hoje. Com montagem, o operador não assina sem ver o que está deixando entrar. É o mesmo princípio do `0066`: o controle estreita, nunca alarga, e a decisão humana fica registrada (aqui, na assinatura da entrada; o `0033` já faz o egresso ser diff assinado, e a montagem segue o mesmo caminho).

O default, em toda parte, é **sem montagem**: sem `mount_root`, o campo é recusado; com `mount_root`, uma entrada sem `mounts` roda como hoje. Ligar montagem num backend é um ato deliberado, como liberar uma tool sensível (`0048`) ou ligar o retém (`0066`) são.

## Consequências

**Positivas:**

- Servidores do catálogo que precisam de volume (`filesystem`, `git`, `fetch`) passam a rodar **geridos e endurecidos** pelo Gatte, em vez de ficarem fora ou rodarem `stdio` sem isolamento (`0059` §5).
- A montagem é confinada a uma subárvore que o operador designa, por upstream, resolvida sem seguir symlink e reavaliada no dial; nenhum backend alcança `/gatte`, o socket do runtime, a config do host nem a subárvore de outro backend, mesmo que seja `rw` e plante symlinks.
- A entrada com montagem é assinada, com migração fail-closed: alargar o acesso de um backend ao host é diff revisável, nunca um flag de script de provisionamento (`0033`), e um `mounts` não coberto pela assinatura é recusado, não honrado.
- Nada do `0034` muda; uma entrada sem montagem produz o mesmo argv de antes.

**Negativas, aceitas:**

- **Mais superfície de ataque que "não montar nada".** Uma montagem `rw` mal designada ainda deixa o backend corromper o que está sob a subárvore dele. O confinamento garante que o dano fica dentro de `<mount_root>/<upstream>`, não que não há dano — por isso `rw` é opt-in dentro de opt-in, e `nodev,nosuid,noexec` fecham a escalada.
- **A separação depende dos flags DAC/userns + opções de montagem, não do SELinux.** Onde o SELinux não está enforcing, `relabel=private` é no-op; a fronteira com o host é mantida por confinamento de `source`, `ro` default, `nodev,nosuid,noexec`, `cap-drop=all`, `no-new-privileges` e o userns não-root. O rótulo é bônus onde há SELinux, nunca a parede única. Isto é suposição de implantação declarada (rootless, um uid), não fechada.
- **Resolver sem symlink no dial é obrigatório e tem custo.** Passar um `realpath` string ao podman seria reconfiável por um backend `rw`; a montagem tem de ser feita com `openat2 RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH` (ou equivalente atômico). É mais código no caminho do dial, aceito porque a alternativa é um TOCTOU explorável.
- **O operador tem de preparar o `mount_root`** (criá-lo fora de `/gatte`, povoar a subárvore de cada backend, não apontá-lo para home nem para `/`). É trabalho de implantação, e um `mount_root` ruim é recusado no arranque **e** no dial, não silenciado.
- **Mais um campo assinado e mais chaves de config** (`[oci] mount_root`, `max_mounts_per_upstream`), com a forma das que já existem. A forma canônica da assinatura muda para cobrir `mounts` — entradas `oci` existentes sem montagem **não** reassinam (campo vazio, mesma canônica), mas o código do signer precisa versão/migração do campo, com a regra fail-closed da Decisão 3.
- **Sombreamento de `target` intra-container não é coberto.** Um `target` descendente de prefixo sensível (`/etc/passwd`, o loader do container) é aceito; isso é footgun de integridade **dentro** do container, que o backend já controla, não um cruzamento da fronteira com o host. Dito por extenso na Decisão 2 para não parecer coberto pela lista "ancestral".
- **A lacuna "um host, uma conta de serviço" (`0003`/`0034`) não muda** e a montagem não a toca: o runtime ainda roda sob o usuário do gateway. A montagem só não pode **aumentar** essa lacuna, e o §"o que NUNCA se monta" é o que garante isso.

## Não cobre, e não se afirma coberto

- **A implementação.** `ValidateMounts`, `mountArgs`, o `openat2`/resolução sem symlink no dial, a migração fail-closed da canônica do signer, a tradução de `run.volumes` no console/CLI, os testes e as páginas são outra issue. Este ADR fixa o campo, as regras, o que nunca se monta e o portão.
- **Sombreamento de `target` dentro do container.** Fora do modelo de ameaça de fronteira com o host (Decisão 2), por escolha explícita: o backend já controla o filesystem do próprio container.
- **Montagem na imagem publicada do Gatte.** A imagem não traz podman (`0049`/`0059` §3); montagem `oci` vale no host que fornece podman ao usuário do gateway, como todo `oci` (`0065`).
- **Device, `rw` compartilhado (`z`), tmpfs nomeado, named volume do podman.** Fora do subconjunto; reabrir exige outro ADR com o vetor correspondente refutado.
- **O que o backend faz com o que montou.** Montado `ro`, não escreve; montado `rw`, escreve dentro da subárvore. O conteúdo da subárvore e quem mais o toca é do operador, revisado com a implantação (como o `0033` faz com os destinos de rede).

## Notas

- Depende de `0034` (o invólucro endurecido que esta montagem estende sem afrouxar), `0028` §C/§D (digest assinado, o socket nunca montado, `containers.conf` como input não assinado), `0033` (alargar postura é diff assinado), `0049`/`0053` (o volume `/gatte` com a chave do cofre, que encabeça o que nunca se monta), `0059`/`0060` (o registro por console e o segundo clique atestante). Não altera nenhum deles.
- Número `0068`: `0066` está tomado (retém por chamada) e `0067` é o companheiro deste ADR (importar do catálogo Docker), emitido junto e que depende desta decisão para a classe `filesystem`/`git`; `0068` é o próximo livre.