# 0070. Interceptador completo: inspecionar, modificar antes de encaminhar, histórico e reenvio

**Status:** Proposed — 18 dez 2026. BLU-267 Fase 4. Este ADR é só desenho:
decide **o que** o interceptador passa a fazer além de aprovar/negar, **onde**
o corpo em claro pode viver, e **como** um corpo editado ou reenviado continua
preso a tudo que já autoriza uma chamada. A implementação (o laço, os esquemas,
as páginas, a CLI e os testes) vem nas issues de implementação — ver §Fora de
escopo.

Estende o `0066` (retém-e-aprova por chamada, entregue na v0.5.0) e **substitui
a Decisão 4 do `0066`** no ponto do corpo em claro — ver Decisão 5. O `0066`
passa a **Accepted** com esta mudança: o núcleo que ele desenhou está em
produção.

## Contexto

O `0066` pôs um ponto de pausa humano no passo 5½ do `Dispatch`
(`internal/gateway/endpoint.go`), entre o registro `allowed` e o encaminhamento:
uma chamada sensível, numa tool em que o operador ligou o retém, para ali e
espera um humano **aprovar ou negar**, nada mais. Ele guarda só um SHA-256 dos
argumentos (nunca o corpo), não captura resposta, e não tem histórico nem
reenvio. Decisão 4 do `0066` recusou o corpo em claro de propósito: os
argumentos de uma tool que age carregam dado sensível, e a trilha já não guarda
corpo.

Um interceptador no estilo de um proxy de pentest (Burp/Caido) faz três coisas
que o retém não faz, e as três **exigem o corpo em claro**:

1. **Inspecionar e modificar antes de encaminhar.** O operador vê a requisição
   inteira — tool, backend, argumentos — e pode **editar os argumentos**, então
   **encaminhar (como está ou editada) ou descartar**. É o salto sobre o
   aprovar/negar de hoje.
2. **Histórico.** Um registro pesquisável das chamadas que passaram — tool,
   backend, subject, argumentos, resultado — que o operador navega e de onde
   puxa uma chamada de volta.
3. **Reenvio.** Pegar uma chamada passada (ou interceptada), editá-la e mandá-la
   de novo contra o backend, repetidamente.

Reabrir o corpo em claro esbarra numa restrição de arquitetura que **não estava
no mapa de recon da issue** e que molda este ADR inteiro, então fica explícita
aqui:

> **`serve` e a API de gestão são processos separados.** No contêiner
> (`0049`, `deploy/docker/entrypoint.sh`) o gateway (`serve`) e o processo que
> atende o socket do operador (`admin`) sobem como processos distintos, da
> mesma conta de serviço, e **só se falam por dois meios**: o banco SQLite
> compartilhado e o sinal SIGHUP da serve-control (`0044`). O retém pendente
> vive **na memória do `serve`** (`internal/holds`, registro autoritativo); o
> processo `admin` só enxerga o espelho SQLite `pending_holds`, que por Decisão 4
> do `0066` tem apenas o **hash**.

Daí a tensão central: **inspecionar** quer mostrar o corpo em claro ao operador,
e **modificar** quer levar o corpo editado até a goroutine parada no `serve` —
mas o único meio entre os dois processos é o SQLite, e a postura de privacidade
proíbe corpo em claro no disco. Os dois não cabem juntos sem uma decisão. É o que
a Decisão 2 resolve.

## Decisão

### 1. O que o interceptador passa a fazer, e sobre o que

As três capacidades crescem sobre o retém do `0066` e herdam o alcance dele:
**só chamadas sensíveis (`ClassSensitive`) numa tool em que o operador ligou o
retém** (`0066` Decisão 2) entram no interceptador. Uma leitura de rotina
(`ClassSafe`) nunca é interceptada, pelo mesmo argumento de usabilidade do `0066`
Decisão 2 — pôr um humano no caminho de cada leitura troca o gateway por uma
fila. Inspecionar e modificar valem **só** para uma chamada que esteja de fato
parada num retém ativo; o interceptador nunca segura nem edita o que não está
sendo observado.

### 2. A fronteira do corpo em claro: memória do `serve`, nunca o disco

O corpo em claro dos argumentos (e, quando capturado, o resultado) vive **só na
memória do `serve`**, pelo tempo de vida do retém ativo. **Nunca** é escrito no
espelho `pending_holds`, **nunca** na tabela `serve_request` da serve-control,
**nunca** em qualquer tabela SQLite ou arquivo do volume. Isto preserva a
Decisão 4 do `0066` para o caminho padrão — o que persiste é o hash — e vale
igual para a resposta.

A consequência de arquitetura é direta, dada a separação de processos do
Contexto:

- **A fila de retenções (hash) e o aprovar/negar/descartar (só o verbo, sem
  corpo) continuam onde estão:** o espelho SQLite para a leitura, e a linha
  `serve_request` + SIGHUP (`0044`) para a decisão. Nada de corpo trafega por
  aí.
- **Inspecionar-com-corpo e modificar-com-corpo exigem um canal vivo, em
  memória, para dentro do `serve`.** O corpo em claro só pode ser servido pelo
  processo que o tem — o `serve` —, por um canal **loopback**, com o **mesmo
  controle de acesso do socket do operador** (`0011`/`0036`/`0040`: loopback, do
  grupo do operador, fora da máquina só por `ssh -L`). O corpo nunca toca o
  disco; cruza só um socket em memória entre o `serve` e o cliente do operador.

A implementação fixa a fiação exata — um socket próprio do `serve` que o console
e a CLI também discam, ou a API de gestão fazendo proxy para esse socket do
`serve` — e as duas honram a invariante: **corpo em claro jamais no disco, e
canal indisponível falha fechado** (o interceptador não encaminha o que não pode
mostrar). Esta é a parte do desenho que **se afasta de propósito** da orientação
de "reusar a serve-control" da issue: o SIGHUP + SQLite não pode carregar corpo
em claro sem quebrar a privacidade, então ele segue carregando só a decisão, e o
corpo ganha o canal vivo. Reuso onde dá; canal novo onde a privacidade obriga.

### 3. Modificar é editar argumento, nunca alargar autorização

O operador edita **só os argumentos**. A **tool, o subject e o backend são
imutáveis** na modificação — trocar qualquer um deles mudaria a decisão de
autorização, que neste sistema é por **nome da tool e papel do subject**
(`0016`/`0048`), não pelo valor dos argumentos. Proibir a troca é estrutural:
a edição só reescreve o payload dentro de um par (tool, subject) **já
autorizado**.

Daí a chamada editada é **re-conferida, não confiada**, e a honestidade exige
dizer por quê ela continua segura: o retém fica no passo 5½, **depois** do
`Authorize`, do gate de classe e da quota, e esses gates decidem por nome da tool
e subject — que a edição não muda. Logo o veredito de autorização
provadamente ainda vale, e os argumentos editados ainda passam pelo que já roda
depois do passo 6 (validação de resposta `0014`, tetos de tamanho). Uma edição
pode **estreitar ou alterar** o payload de uma chamada já autorizada; **nunca**
pode conceder o que o subject não tinha. As ações do operador sobre o retém são:
**encaminhar como está**, **encaminhar editada**, **descartar**. Descartar é a
negação do `0066` (falha fechado). O estouro de prazo se comporta como hoje
(`0066` Decisão 3): sem decisão, nada sai.

### 4. `holds.Resolution` carrega a decisão de encaminhamento

A `Resolution` do `0066` (`{Approved, Operator}`) ganha a forma de
encaminhamento e os argumentos de substituição **opcionais**, entregues à
goroutine parada pelo canal em memória do retém. No sítio de encaminhamento
(`endpoint.go`, hoje a chamada a `up.CallTool`), a goroutine usa os argumentos
substitutos quando a resolução os traz, e os originais quando não. Nada disso
sai da memória do `serve`.

### 5. Histórico: opt-in, desligado por padrão, com teto e cifrado em repouso

O histórico implica **reter corpo** — argumentos e resultado — e é aí que este
ADR **substitui a Decisão 4 do `0066`**. Reter corpo é um risco que o padrão não
assume; então o histórico é:

- **Opt-in, desligado por padrão.** Ligar é um ato deliberado de operação, como
  ligar o retém numa tool é. Com ele desligado nada muda: o padrão segue sem
  corpo retido, só hash (Decisão 4 do `0066` intacta).
- **Com teto de retenção** por contagem **e** por idade: o que exceder é podado
  na escrita. Um histórico sem teto é um vazamento que só cresce.
- **Com acesso restrito igual à trilha** — socket do operador, loopback
  (`0040`/`0056`). O histórico é navegação de evidência operacional, não parte
  do console de estado vivo.
- **Cifrado em repouso.** Corpo e resultado são cifrados com o mecanismo `age`
  do deploy, com a chave da conta de serviço (como o vault, `0053`). **Falha
  fechado para desligado:** sem a chave, ou com o armazém não-gravável, o
  histórico **não liga** — nunca grava corpo em claro como alternativa.

Guarda tool, backend, subject, argumentos, resultado, tempos e, se houve, a
decisão de interceptação. Uma nova tabela de config (p.ex. `[history]`) traz o
liga/desliga e os tetos, em TOML revisado, com nomes **neutros de domínio**
(Decisão 8), pela razão que o `0066` deu para pôr o retém no arquivo e não no
banco: um controle que um UPDATE alarga sem diff nem revisão é o que este projeto
escreve ADR para evitar.

### 6. Reenvio: uma chamada nova, autorizada como o subject, auditada

Reenviar **emite uma chamada nova** — não é um atalho para fora dos gates. A
chamada reenviada **re-entra no caminho autorizado do `Dispatch` com a identidade
do subject original, nunca a do operador**, e passa de novo por bloqueio,
`Authorize`, gate de classe, quota, trilha e validação de resposta. Um reenvio é
uma chamada de primeira classe, inteira e auditada, com a autorização do subject
que a originou — jamais a do operador que apertou o botão. Consequências:

- Editável antes de mandar, e repetível (o "Repeater" do fluxo).
- Se a tool reenviada é uma tool com retém ligado, o reenvio **também para no
  retém**, como qualquer chamada dela.
- A trilha **distingue** uma chamada reenviada (razão/marcador próprio), para que
  se leia que foi um reenvio iniciado pelo operador de uma chamada do subject X —
  "quem remandou isto" é respondível pela trilha, como o `0037` exige do nome.

### 7. Superfícies e feature-flags

Console (`gatteweb`) e CLI (`mcp-gateway`), espelhando o par que o retém já
mantém. Cada capacidade atrás da **sua** flag, anunciada pelo `whoami` como as
outras (`FeatureHolds` etc.): a de interceptar/modificar, a de histórico, a de
reenvio. Modificar estende a aba e os verbos do retém que já existem; histórico e
reenvio são aba e subcomandos novos, visíveis só quando a config os liga — "o
console não mostra o botão" (`0050`). TUI é opcional (§Fora de escopo).

### 8. Linguagem neutra de domínio

O Gatte é um **gerente geral de MCP/API**, não uma ferramenta de SOC. Toda cópia
nova para o usuário, exemplos, chaves de config e documentação ficam neutras —
operador, chamador/subject, tool, backend, chamada — sem sabor de SOC/analista/
caso. O sabor de SOC que já existe (inclusive `max_pending_per_analyst`) fica
como está; isto vale para o que este trabalho acrescenta.

## Consequências

**Positivas:**

- O operador vê, edita e encaminha ou descarta um ato sensível antes de sair, no
  único ponto onde toda chamada converge e atrás de todos os gates que já
  existem — e pode navegar o que passou e remandar uma chamada.
- O padrão não muda: sem ligar histórico, o corpo em claro vive só na memória do
  `serve` pelo tempo do retém e some; a Decisão 4 do `0066` segue de pé.
- Nada que o interceptador faça alarga o que o gateway deixa passar: modificar é
  dentro de (tool, subject) já autorizado; reenviar roda com a autorização do
  subject; os dois ficam na trilha.

**Negativas, aceitas:**

- **Um canal vivo novo para dentro do `serve`.** Inspecionar-com-corpo e
  modificar obrigam um socket loopback que o retém de hoje não tinha. É mais
  superfície, com o controle de acesso do socket do operador, e a privacidade é
  o que a força.
- **Corpo em claro na memória do `serve`** pelo tempo do retém ativo é uma
  exposição nova, ainda que limitada e nunca em disco.
- **O histórico é um armazém de corpo em claro em repouso**, mesmo cifrado. É por
  isso que é opt-in, com teto, acesso restrito e falha-fechado-para-desligado; a
  decisão de ligar é de quem assume o risco.
- **O reenvio pode re-emitir um ato.** Fica preso à autorização do subject e à
  trilha, mas é um caminho que emite chamada, e precisa dos mesmos gates por
  isso.

## Fora de escopo

- **A implementação.** Esquemas, laço, canal vivo exato, API, páginas, CLI e
  testes vêm nas issues de implementação, como o `0066` deixou a sua.
- **TUI** do interceptador: opcional, não requisito.
- **Quem pode aprovar/modificar o quê** (quórum, backends por operador): como no
  `0066`, a identidade de quem decidiu entra na trilha; *quais* identidades é
  decisão de papéis, não desta.
- **Notificação ativa** do operador sobre a fila: integração de plantão, não
  parte deste controle (igual ao `0066`).
- **Reenvio contra outro backend** que não o da chamada original: fora daqui; o
  reenvio é contra o backend da própria chamada.

## Notas

- Autor: BLU-267 Fase 4, 18 dez 2026.
- Número `0070` deliberado: `0069` está tomado pelos perfis de contenção de
  contexto.
- Depende de `0066` (o retém que estende), `0048` (a classe sensível), `0016`
  (autorização por nome), `0044` (serve-control), `0049` (os processos
  separados no contêiner), `0011`/`0036`/`0040`/`0056` (o modelo de operador e o
  loopback), `0053` (a chave do serviço para cifrar), `0012`/`0027` (a trilha e
  seu teto), `0014` (validação de resposta) e `0004` (falha fechado). Altera o
  `0066`: substitui a Decisão 4 no caso retido opt-in e marca o `0066` como
  Accepted.
