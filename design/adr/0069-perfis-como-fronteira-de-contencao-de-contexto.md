# 0069. Perfis como fronteira de contenção de contexto, endereçada por URL

**Status:** Proposed — 17 dez 2026. BLU-266. Este ADR é só desenho: decide
**o que** um perfil é, **como** ele é selecionado na conexão e **qual
propriedade de segurança** ele garante. A implementação (o tipo no domínio,
a superfície de config, o gate no `Dispatch`, a seleção por caminho no
adaptador HTTP e os testes) vem em PRs separados — ver §Fora de escopo.

## Contexto

O Gatte existe para pôr um gateway na frente de vários MCPs e **separar o
que cada sessão vê**. O `RESEARCH-recovered.md` (a consolidação dos cinco
agentes, linhas ~511 e ~1178-1180) registra a razão de segurança por
inteiro, e ela não é economia de contexto — é contenção:

> O caminho de ataque é uma string envenenada numa linha de Logsearch ou
> num relatório de IOC → o agente lê → o agente chama `list_case_iocs` → o
> agente submete o dado do caso a `urlscan`/`virustotal`, onde a submissão
> pública **é** o canal de exfiltração. As duas toolsets vivem **num único
> contexto de modelo**, então separar a infraestrutura (dois gateways) não
> interrompe nada. O que corta o caminho é separar o **contexto**: um
> perfil `triage` (threatintel + leitura de logs) e um perfil `casework`
> (casemgmt + leitura de logs, sem egresso de threatintel). Enriquecimento
> e dado de caso nunca coexistem.

Esse é o objetivo desde o primeiro dia, e o dono o reafirmou hoje: **ligar
a um perfil tem de conceder só os MCPs/tools daquele perfil**, por razão de
segurança, não de organização.

### O que já existe, e por que não basta

O **primitivo de escopo já funciona**, e é sólido. `internal/access`
(`Role`, `Role.Grants`, `Policy.Authorize`, `Policy.AllowedTools`) e o
gateway (`ListTools` e `Dispatch` em `internal/gateway/endpoint.go`) já
garantem, por teste, que uma tool fora da concessão de um papel é
**invisível** em `tools/list` **e recusada** em `tools/call` — deny-by-
default por backend (ADR-0016). `TestListAndDispatchAgree` prende a
igualdade entre o que se lista e o que se despacha.

O que **falta** é a unidade que esse primitivo escopa. Hoje a filtragem por
conexão é a **união** de todos os papéis a que os grupos do chamador mapeiam
(`Policy.RolesFor` une; `ListTools`/`Dispatch` decidem contra essa união).
Uma identidade ampla — a de quem faz triagem e casework no mesmo dia — vê
**todas** as tools ao mesmo tempo. Belli, em produção agora, relata
exatamente isso: toda sessão carrega todos os MCPs. Com a união, o
`triage` e o `casework` da pesquisa coexistem no mesmo contexto, e o
caminho de exfiltração acima volta a ficar aberto.

Ou seja: o primitivo contém **por papel**; o que o ataque exige é conter
**por sessão**, e a sessão hoje recebe a união, não um recorte.

### A fronteira a reconciliar: ADR-0016

O ADR-0016 **dobrou deliberadamente "profile" em "role"**. A razão foi o
ADR-0008: não há registro de principais aqui, o conjunto de chamadores é do
IdP, a identidade chega por claim de grupo, e `Policy.RolesFor` devolve
**vários** papéis e os une — então um "profile" que *fosse* o papel teria de
escolher um dentre vários, o que o modelo de identidade não permite. Aquela
decisão continua certa para o que ela resolvia (compor um papel por
backend). Mas ela também **apagou o profile como unidade endereçável**, e é
justamente essa unidade que a propriedade de contenção exige. O
`help.html:42` hoje afirma, em letras: *"There is no 'profile'"*. Esta
afirmação precisa ser revista.

O erro do 0016 não foi técnico; foi de escopo. Ele igualou "profile" a
"role" porque, no vocabulário do `mcp-gate` de referência, um profile era
**ligado a um chamador** (`callers[]` no arquivo), e esse vínculo o 0008
proíbe. Mas um profile **não precisa ser ligado ao chamador** para conter.
Ele pode ser **escolhido pelo chamador na conexão** — e aí não há registro
de principais nenhum, só uma seleção que o chamador faz e o gateway
restringe. É essa terceira forma que o 0016 não considerou.

### O que não pode quebrar

Qualquer mecanismo tem de preservar, sem exceção: deny-by-default por
backend (0016); a Quarentena de Tools (0007); o gate de classe de tool
sensível (0048 Decisão 5); a cadeia de hash da trilha (0012); **ausência de
registro de principais** (0008); e o `reload` a quente (0044). E tem de
manter o ethos do projeto: *um humano lê isto às 3h da manhã*. Nada de DSL
de política.

### A restrição do cliente real (Claude Code)

A escolha do mecanismo não pode ser feita no vácuo. O cliente real tem três
fatos que decidem:

1. **As tools são lidas uma vez, na conexão.** Não há renegociação de
   `tools/list` no meio de uma sessão que mude o contexto do modelo já
   formado.
2. **O Claude Code liga/desliga *entradas de servidor MCP*.** A unidade que
   o usuário gerencia e alterna é a entrada de servidor — tipicamente uma
   URL.
3. **Hoje o Gatte é um recurso OAuth por URL.** Um `aud`, um verificador,
   um documento de metadata (RFC 9728).

O ponto (1) é o que torna "trocar de perfil no meio da sessão" uma ilusão
de contenção: se as duas toolsets já entraram no contexto, nenhuma troca
posterior as separa. **A contenção real acontece quando são conexões
distintas** — e o ponto (2) diz que conexões distintas, no cliente, são
entradas de servidor distintas, isto é, URLs distintas.

## Decisão

### 1. O perfil é uma lista-de-permissão nomeada, de primeira classe

Um `[[profile]]` é uma lista-de-permissão nomeada escrita com **a mesma
gramática** de `[role.grants]` (chave = nome do backend registrado; valor =
ids de tool como o backend os chama, ou `*` para todo o backend). Reusa a
validação estrutural que `access.ValidateRole`/`validateGrants` já aplicam
(ADR-0016), porque é exatamente a mesma forma e as mesmas armadilhas (chave
com separador, `*` misturado com nomes, id repetido).

Um perfil **não** tem `non_read` e **não** tem mapeamento de grupo. Ele não
é ligado a chamador nenhum (0008 preservado): é um recorte que existe no
arquivo e que qualquer chamador pode **endereçar**.

### 2. A seleção é por URL — um endpoint por perfil, sob o mesmo recurso OAuth

Opção escolhida: **(a), endereçar o perfil por um segmento de caminho sob o
único recurso OAuth do Gatte.** O recurso continua sendo um só — por
exemplo `https://gw.exemplo.internal/mcp` — e um perfil é endereçado
acrescentando um segmento: `https://gw.exemplo.internal/mcp/p/triage`. O
token, a `aud`, o verificador e o IdP **não mudam**: a metadata servida no
caminho do perfil anuncia o mesmo `resource` pai e os mesmos
authorization servers, então o cliente pede um token para a `aud` pai e o
verificador único o aceita. O perfil é, para o OAuth, **roteamento**, não um
recurso novo.

No Claude Code isto vira: o analista registra **uma entrada de servidor MCP
por perfil** que usa. `soc-gateway-triage` aponta para `…/mcp/p/triage`;
`soc-gateway-casework` aponta para `…/mcp/p/casework`. Cada entrada é uma
conexão, cada conexão é um contexto de modelo, e o analista liga a que o
trabalho da hora pede. **É a separação de contexto que o
`RESEARCH-recovered.md` pede, obtida exatamente no eixo que o cliente já
gerencia.** "Separar o contexto, não a infraestrutura": um só processo, um
só recurso OAuth, endpoints endereçáveis distintos.

### 3. Um perfil só **estreita** — nunca amplia

A autorização efetiva de uma conexão com perfil `P` é, por nome de tool:

```
profile[P].Allows(tool)  E  policy.Authorize(id, tool)
```

Dois gates, ambos deny-by-default. O perfil é um **filtro de recorte** sobre
o que a identidade já poderia chamar; ele **nunca** concede uma tool que a
união de papéis do chamador não permita. Isso é o que impede escalonamento
de privilégio por seleção de perfil ("escolho o perfil admin e ganho o que
meus grupos não me dão") e o que mantém a autorização existente **intacta**:
`Authorize` segue sendo o teto; o perfil só subtrai dele. A Quarentena e o
gate de classe sensível (0048) rodam depois, como hoje — um perfil que
nomeie uma tool sensível não a torna chamável sem um papel não-leitura que a
nomeie explicitamente.

### 4. Perfil desconhecido é recusado; o caminho nu mantém a união

- Endereçar um perfil que **não existe** não cai na união: é recusado. Um
  typo em `…/mcp/p/triagex` não pode virar silenciosamente "vê tudo" — isso
  reabriria o furo que o perfil fecha.
- O caminho **nu** (`…/mcp`, sem segmento de perfil) mantém o comportamento
  de hoje: a união dos papéis do chamador. É compatibilidade para trás
  deliberada — a conexão atual da Belli continua funcionando enquanto ela
  migra para as URLs de perfil. A contenção se obtém **publicando e usando**
  as URLs de perfil, não quebrando a URL nua. Se, no futuro, um operador
  quiser **exigir** perfil (recusar o caminho nu), isso é um botão separado,
  fora deste ADR.

### 5. Onde cada decisão vive

- O **perfil como dado e como gate** vive em `internal/access`
  (`Policy` ganha os perfis e os predicados `HasProfile`,
  `AuthorizeInProfile`, `AllowedToolsInProfile`). É o mesmo lugar onde a
  decisão "quem pode chamar o quê" já mora, e é o que `ListTools`/`Dispatch`
  já carregam no snapshot de `controls` (0044), então o perfil entra no
  `reload` a quente sem máquina nova.
- A **seleção por caminho** vive no adaptador HTTP (`internal/gateway/
  httpapi`), que é o único lugar que fala HTTP e já é a fronteira onde o
  chamador é autenticado. O domínio não aprende o que é uma URL.

## Mecanismos considerados e por que não

**(b) Um seletor no connect (scope/claim/header) que resolve a um único
perfil.** Resolveria a autorização, mas falha no cliente real. Um scope ou
claim exige configuração no IdP e re-emissão de token por perfil; um header
customizado não é algo que o Claude Code module como duas entradas de
servidor alternáveis. Pior: com um seletor sobre **uma única URL**, as duas
toolsets voltam a caber numa mesma entrada de servidor, e o ponto (1) do
contexto — tools lidas uma vez — faz a "troca de perfil" não separar
contexto nenhum. É autorização sem contenção.

**(c) Lista-de-permissão nomeada que o chamador seleciona, desacoplada da
união.** Isto é, na verdade, a **substância de dados** da decisão — e nós a
adotamos (item 1). Mas "o chamador seleciona" ainda precisa de um canal, que
recai em (a) ou (b). (c) sozinho não diz como a seleção chega; (a) diz, e no
eixo certo.

**Recurso OAuth distinto por perfil (uma `aud` por perfil).** É a leitura
purista de "um recurso por URL", mas obrigaria o verificador a aceitar
múltiplas audiências e o IdP a emitir token por perfil. Mais partes móveis,
toca o IdP, e não compra contenção nenhuma além da que (a) já dá com um
recurso só. Rejeitado por KISS.

### O preço de (a), dito por inteiro

(a) **dobra levemente a RFC 9728**: a URL a que o cliente se conecta
(`…/mcp/p/triage`) não é literalmente igual ao `resource` que a metadata
anuncia (`…/mcp`). Clientes MCP tratam o `resource` da metadata como
autoritativo e isso funciona na prática, mas é uma divergência real e está
registrada aqui, não escondida. A alternativa — `aud` por perfil — era pior
(parágrafo acima). O custo aceito é esse, e o teste de integração do PR de
superfície tem de exercitar um cliente ligando a uma URL de perfil para
prendê-lo.

A contenção, além disso, **depende do cliente** abrir conexões distintas: o
gateway não pode forçar um contexto de modelo a conter um só perfil, porque
o contexto é do cliente. O que o gateway garante é que **cada conexão com
perfil serve só aquele perfil**; que duas não se misturem num contexto é
consequência de serem duas entradas de servidor, que é como (a) se mapeia no
Claude Code. Isto é o máximo que qualquer gateway pode garantir, e é por isso
que (a) — que alinha a fronteira ao eixo que o cliente gerencia — contém e
(b) não.

## Consequências

- Uma identidade ampla deixa de despejar todos os MCPs num contexto. O
  analista escolhe o recorte ligando a entrada de servidor do perfil, e o
  `triage` e o `casework` da pesquisa nunca coexistem.
- O ADR-0016 é **revisado no ponto em que dobrou profile em role**: o
  profile volta como unidade endereçável, agora sem violar o 0008 porque é
  **escolhido na conexão**, não ligado ao chamador. O `help.html:42` ("There
  is no 'profile'") passa a ser falso e é corrigido no PR de superfície.
- `Policy.Authorize` e `AllowedTools` continuam existindo e inalterados: são
  o teto, e o perfil só subtrai deles. Nenhum caminho de autorização de hoje
  muda de resposta quando nenhum perfil é selecionado.
- Deny-by-default, Quarentena, gate de classe (0048), cadeia de hash (0012)
  e `reload` a quente (0044) seguem valendo sem alteração: o perfil é um
  gate a mais **antes** deles no `Dispatch`, nunca no lugar de nenhum.
- **Fica em aberto, e não é reivindicado:** exigir perfil (recusar o caminho
  nu) é um botão de operador deixado para depois; a contenção na v1 depende
  de o operador publicar e o analista usar as URLs de perfil. E a
  divergência de RFC 9728 do item (a) é um custo aceito, não um furo —
  prendê-lo com um cliente real é obrigação do PR de superfície.

## Fora de escopo (vira PR, não decisão)

- O tipo `access.Profile`, os predicados em `Policy`, e a validação
  compartilhada com a de grants.
- A superfície `[[profile]]` no arquivo de papéis e o `ToAccessPolicy`.
- `Caller.Profile`, `ListToolsInProfile` e o gate de perfil no `Dispatch`.
- A seleção por caminho no `httpapi`, a metadata nos caminhos de perfil, e a
  reconciliação do `help.html` e da cópia do console.
- Os testes: list==dispatch por perfil, isolamento entre perfis, deny-by-
  default, e que a união não vaza para dentro de um perfil escopado.

## Compliance

- [x] Automatizável? Sim.
- Mecanismo: os testes do PR de núcleo (domínio e gateway vivo) e do PR de
  superfície (cliente real contra uma URL de perfil), cada um visto falhando
  contra o código pré-mudança.

## Notas

- Autor: Claude, 17 dez 2026, a partir de BLU-266 e do
  `RESEARCH-recovered.md` (triagem vs casework; o caminho de exfiltração).
- Revisa o ADR-0016 **só** no ponto em que ele dobrou profile em role, com a
  razão declarada de que aquela dobra apagou a unidade endereçável que a
  propriedade de contenção exige, e que a terceira forma — profile escolhido
  na conexão — não viola o ADR-0008. Depende do 0007 e 0048 (a Quarentena e
  o gate de classe seguem sendo o que torna uma tool sensível defensável) e
  do 0044 (o perfil entra no snapshot de `controls` e no `reload`).
