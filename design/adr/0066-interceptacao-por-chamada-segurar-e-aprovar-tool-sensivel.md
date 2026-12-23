# 0066. Interceptação por chamada: segurar e aprovar a chamada sensível antes do egresso

**Status:** Accepted — desenho de 14 dez 2026, núcleo entregue na v0.5.0
(BLU-264 Fase 3a). Decide **onde** o retém-e-aprova vive, **o que** ele segura
e **como** ele falha. A implementação (o esquema real, o laço de espera, as
páginas e os testes) foi outra issue — ver §Fora de escopo. Estendido pelo
`0070` (interceptador: inspecionar, modificar, histórico e reenvio), que
**substitui a Decisão 4** no ponto do corpo em claro retido opt-in.

## Contexto

`Gateway.Dispatch` (`internal/gateway/endpoint.go`) é o único ponto por onde
toda chamada de ferramenta passa, e a ordem de passos está escrita no comentário
do método (~2100-2113):

1. bloqueio imediato do subject (`0031`) e suspensão do fleet (`0020`);
2. `lookup` da rota e `Authorize` por nome (`0016`);
3. `admit` — o gate de quarentena (`0007`) **e** o gate de classe de segurança,
   que relê a classe da linha de quarentena OU da rota assinada e pergunta à
   política, a cada chamada, se um papel não-leitura nomeia explicitamente esta
   tool sensível (`0048` Decisão 5);
4. a vaga de concorrência por analista (`0035`) e a quota por analista (`0030`);
5. **escrever o registro `allowed`** — a linha que afirma que a chamada foi
   despachada (`0012` §1);
6. **encaminhar ao upstream** — e o comentário é explícito: *é o único passo que
   deixa este processo*;
7. conferir o resultado (`0014`) e tirar a credencial (`0034`).

Tudo de 1 a 5 é política automática: nenhuma etapa é um humano decidindo sobre
uma chamada individual. A quarentena é o controle que mais se aproxima disso,
mas ela é **aprovar-uma-vez por definição de tool**, não por chamada: assim que
uma tool sensível é liberada (`tool clear`, `0048` Decisão 5), toda chamada
seguinte que passe pelos gates roda sozinha, sem olho humano.

Para um SOC há uma classe de ação em que isso não basta. Uma tool que **age** —
bloqueia um IP, isola um host, revoga uma sessão, apaga um registro — é um ato
que um analista (ou um modelo agindo por ele) dispara, e que o operador às vezes
quer **ver e segurar** antes que saia, como um proxy interceptador (estilo Burp)
segura cada requisição até o humano deixar passar. Hoje não existe esse ponto de
pausa: o passo 6 sai assim que o passo 5 grava.

O lugar natural desse pausa já está construído. `Dispatch` é o ponto de
estrangulamento único, e o passo 6 é a única fronteira de egresso. Um retém por
chamada pertence exatamente ali — em nenhum adaptador, em nenhuma borda de
transporte, uma vez só.

## Decisão

### 1. Onde: no passo 5½, entre o `allowed` e o encaminhamento

O retém fica **estritamente entre o passo 5 e o passo 6** — depois de
`g.record(..., OutcomeAllowed, ...)` e `dispatched = true`, antes de
`up.CallTool`. Essa posição não é arbitrária; é a única que preserva as
propriedades que os ADRs anteriores custaram a estabelecer:

- **Reusa todos os gates acima dele.** Uma chamada que chega ao retém já passou
  pelo bloqueio, pela suspensão, pelo `Authorize`, pelo gate de classe, pela
  vaga e pela quota. O retém nunca vê uma chamada não-autorizada, de uma tool em
  quarentena, de um analista bloqueado ou sem orçamento — esses já foram
  recusados antes, com a razão opaca de sempre. O humano decide só sobre o que o
  sistema já deixaria passar; o retém **estreita**, nunca alarga.
- **O próprio retém é auditado.** Como fica depois do passo 5, a linha `allowed`
  já está na trilha quando o retém começa: existe registro durável de que a
  chamada foi admitida e entrou em espera, antes de qualquer decisão humana. O
  retém não é um ramo cego; é uma pausa já inscrita na evidência.

Isto refina `0012`, e a honestidade exige dizer como. Até aqui, `allowed`
significava "passou todos os gates e **foi encaminhada**". Com o retém, `allowed`
passa a significar "passou todos os gates e **foi comprometida ao
encaminhamento**" — a chamada pode ainda ser negada pelo humano ou expirar sem
sair. É a mesma forma que `0012`/`0041` já usam para a chamada que foi `allowed`
e depois não voltou: a linha `allowed` fica, e uma **segunda** linha a anota
(ver Decisão 5). Contar `allowed` continua contando tentativas admitidas; uma
anotação `hold denied` / `hold timed out` é lida como o `failed` sempre foi —
uma nota sobre a linha anterior, não uma chamada nova.

### 2. O que se segura: só o que age (ClassSensitive), nunca a leitura de rotina

O retém se aplica **somente a chamadas sensíveis** — `SecurityClass =
ClassSensitive`, pela mesma fonte que o gate de classe do passo 3 já lê (a linha
de quarentena ou a rota assinada, `0048`). Uma tool de classe `ClassSafe` —
buscar um log, ler um caso, resolver um domínio — **nunca** é segurada e segue
direto do passo 5 ao 6, como hoje.

A razão é de usabilidade, e é dura: segurar toda leitura torna o gateway
inoperável. Um analista num incidente faz dezenas de consultas por minuto; pôr
um humano no caminho de cada uma é trocar um SOC por uma fila, e o resultado
previsível é que o operador aprova tudo no reflexo — o que é pior que não ter
controle, porque veste de revisão o que é carimbo. O retém só vale a pena onde o
ato é raro, pesado e reversível-caro: exatamente a fronteira que `ClassSensitive`
já marca. Fora dela, o controle certo continua sendo o gate de classe do passo 3
(um papel não-leitura tem de nomear a tool), não um humano por chamada.

Que tools sensíveis, se alguma, entram no retém é escolha do operador, não um
"todas as sensíveis" fixo — a Decisão 4 guarda esse estado. O default é **não
segurar**: ligar o retém numa tool é um ato deliberado, como liberar uma tool
sensível é.

### 3. Default-deny no estouro: o retém não aprovado falha **fechado**

Um retém que ninguém atende dentro de uma janela limitada **falha fechado**: a
chamada é recusada, não encaminhada, e a trilha ganha a anotação (`0004`, o
ethos fail-closed deste projeto — "se não dá para confirmar, nada sai"). O
silêncio nunca vira um "deixa passar". Isto é o oposto exato de um interceptador
de pentest, que ao fechar deixa a requisição seguir; aqui a ausência de decisão
é uma negação, porque o custo de um ato sensível que sai sem revisão é maior que
o de uma chamada legítima que o analista reenvia.

O estouro tem um prazo próprio, `[hold] timeout`, **distinto** do `call_timeout`
do `0025` (aquele é o teto do backend responder; este é o teto do humano
decidir). Default proposto: **5 minutos**, com a mesma forma das outras chaves de
tempo (mínimo que barra o erro de digitação, nenhum valor que desligue — zero ou
negativo recusado no arranque, `0025`/`0035`). A justificativa do número: cinco
minutos é acima do tempo em que um operador atento vê e decide uma fila curta, e
abaixo do ponto em que o analista já desistiu e o slot (Decisão 6) virou um
problema. É um palpite informado, como o default de dois minutos do `0025` foi, e
quem for mordido aumenta a chave — e precisar aumentá-la é a informação.

O cliente recebe, no estouro, um erro tipado que diz que a chamada foi segurada e
expirou sem aprovação e que pode ser reenviada (a forma `isError` do `0042`,
igual à de concorrência e quota). O que se revela é um fato do próprio fluxo do
chamador, nunca a posição de segurança do SOC.

### 4. Armazenamento e superfície do operador

**Onde o retém pendente vive.** Uma tabela SQLite nova, `pending_holds`, entre os
esquemas que já existem (`audit`, `quota`, `quarantine`, `access`, `health`,
`registry`, `control`), com a mesma disciplina de migração aditiva tolerante a
coluna duplicada da tabela de auditoria. Proposta de colunas: um id, o `sub` do
analista, o nome namespaced da tool, o upstream alvo, uma impressão dos
argumentos (hash, **nunca** o corpo em claro — argumentos de uma tool que age
carregam IOC e dado de caso, e a trilha já não guarda corpo), o instante de
criação, o prazo, e o estado (`pending`/`approved`/`denied`/`expired`). A linha
existe só enquanto a chamada está pendurada; a evidência durável é a trilha
(Decisão 5), não esta tabela, que é estado operacional efêmero.

**Como o operador vê e decide.** Pela superfície de operador que já existe, sem
inventar um canal novo:

- **Console** (`0036`/`0040`/`0061`): uma fila de retenções pendentes — quem,
  qual tool, qual backend, há quanto tempo, quanto falta — com **Approve** e
  **Deny** por linha, cada botão sendo a ação de mesmo nome da API de gestão
  (`0040`). O console é **só loopback** (`0036`): fora da máquina, `ssh -L`. Isso
  importa aqui mais que no resto do console, porque aprovar um ato sensível é uma
  decisão de segurança, e o loopback + o grupo do socket do operador são o
  controle de acesso dela. Nenhuma visão de trilha entra no console (`0056`); a
  fila de retenções é estado operacional vivo, não navegação de auditoria — por
  isso cabe na tela, e a leitura do que já aconteceu continua no SIEM.
- **CLI**: os mesmos verbos (`hold list` / `hold approve <id>` / `hold deny
  <id>`) para quem opera por terminal e para automação de plantão, espelhando o
  par console/CLI que o resto do console já mantém.

A decisão humana é um fato de segurança: a identidade de quem aprovou/negou entra
na trilha (Decisão 5), pela mesma razão que `0037` pôs o nome do analista na
linha — "foi mesmo a Ana?" tem de ser respondível pela trilha, e aqui a pergunta
é "quem deixou este ato sair?".

### 5. Auditoria: criado, aprovado, negado, expirado — todos na trilha

Cada transição do retém é uma linha, por `0012`/`0027`:

- **hold created** — escrito no passo 5½, logo após o `allowed`. (Pode ser a
  própria linha `allowed` já existente mais a entrada em `pending_holds`; o ADR
  de implementação decide se é uma linha extra ou um campo da existente. O
  requisito é que a trilha mostre que a chamada entrou em espera.)
- **hold approved** — razão `hold approved`, com a identidade do operador que
  liberou. A chamada então segue ao passo 6.
- **hold denied** — razão `hold denied`, com a identidade do operador. Anota a
  `allowed`, na forma de segunda linha do `0012`. A chamada não sai.
- **hold timed out** — razão `hold timed out`, escrita pelo gateway quando o
  prazo da Decisão 3 estoura. Anota a `allowed`. A chamada não sai.

Como no `0027`, um caminho que um agente externo possa disparar em volume não
pode virar um escritor sem teto na trilha: se uma automação puder criar
retenções em rajada, a criação de retenção entra sob a mesma disciplina de balde
de fichas que a falha de autenticação já tem. (Na prática o gate de classe e a
quota do passo 3-4 já limitam quem chega ao retém; o teto é defesa em
profundidade, decidida na implementação.)

### 6. O retém ocupa uma vaga de concorrência — e isso precisa ser limitado

Esta é a consequência mais afiada, e fica aqui como decisão, não só como aviso.

A vaga de concorrência do `0035` é adquirida no passo 4 e **só é devolvida no fim
do `Dispatch`** (depois da chamada, da checagem e do scrub, com `defer
release()`). Como o retém fica dentro do `Dispatch`, **uma chamada segurada
continua ocupando a vaga do analista enquanto espera o humano**. Com o default de
4 vagas por analista (`0035`), bastam 4 chamadas sensíveis penduradas para
esgotar o teto daquele analista: toda chamada seguinte dele — inclusive uma
leitura de rotina, que o retém nem tocaria — é recusada com `concurrency limited`
até uma retenção ser resolvida ou expirar. Um controle pensado para a chamada que
age passa a estrangular a leitura que não age.

Duas defesas, e a decisão é adotar as duas:

- **O prazo finito é o piso da garantia** (Decisão 3): uma vaga segurada
  **sempre** se libera em tempo limitado — no pior caso, no estouro do `[hold]
  timeout`. Isso é o que o `0035` já exige de toda vaga ("cada slot se libera em
  tempo finito", `0025` §4). O retém não quebra essa invariante; ele a aproxima
  do teto, e por isso o default do prazo da Decisão 3 tem de ser curto em relação
  ao que o analista tolera.
- **O retém pendente sai da conta das vagas de chamada do `0035`.** Proposta: uma
  chamada, ao entrar em espera, **devolve a vaga de concorrência** e passa a
  contar contra um orçamento próprio e menor de retenções pendentes por
  identidade (`[hold] max_pending_per_analyst`, default pequeno, p.ex. 2),
  reservando a vaga de volta só no instante da aprovação, antes do passo 6. Assim
  um operador lento não consome o teto que serve à leitura do analista, e o custo
  de muitas retenções recai sobre um limite desenhado para elas. O ADR de
  implementação fixa o mecanismo exato (devolver-e-readquirir vs. um segundo
  contador), mas a **decisão** é que retenção pendente não pode comer a vaga de
  chamada do `0035` sem teto próprio.

## Consequências

**Positivas:**

- Um ato sensível pode ser visto e segurado por um humano antes de sair, no único
  ponto onde toda chamada converge e atrás de todos os gates que já existem.
- O controle é opt-in e estreito: não muda nada para a leitura de rotina, que é a
  esmagadora maioria do tráfego de um SOC.
- Nada que o retém faça pode alargar o que o gateway deixa passar — ele só nega,
  nunca concede, e o que nega fica na trilha.

**Negativas, aceitas:**

- **Uma chamada segurada bloqueia o analista até um humano agir.** É latência e é
  custo de disponibilidade: o analista (ou o modelo) espera, e no estouro recebe
  uma negação e tem de reenviar. É o ponto do controle, não um efeito colateral —
  e é por isso que ele só se aplica ao ato raro, nunca à leitura.
- **Depende de haver um operador atento.** Sem ninguém na fila, toda retenção
  expira e toda chamada sensível segurada falha. Fail-closed é a escolha certa
  (`0004`), mas significa que ligar o retém numa tool sem ter quem o atenda
  transforma aquela tool em indisponível na prática. Ligar é uma decisão de
  operação, com gente de plantão por trás.
- **A pressão sobre o teto de concorrência é real** e a Decisão 6 a limita, não a
  elimina: ainda há um teto de retenções pendentes, e atingi-lo recusa novas
  chamadas sensíveis daquele analista até a fila andar.
- **Mais uma tabela e mais chaves de configuração** (`[hold] timeout`,
  `[hold] max_pending_per_analyst`), com a mesma forma das que já existem.

## Fora de escopo

- **A implementação.** O laço de espera, o esquema SQLite real, a API de gestão,
  as páginas do console, a CLI e os testes são outra issue. Este ADR fixa o
  lugar, o alcance (só `ClassSensitive`), o fail-closed, a superfície e a
  interação com concorrência/quota/auditoria; não escreve o código.
- **Aprovação por chamada de tools `ClassSafe`.** Decidido contra na Decisão 2;
  reabrir exige outro ADR com o argumento de usabilidade refutado.
- **Políticas de "quem pode aprovar o quê"** (um operador só poder liberar
  retenções de certos backends, quórum de dois operadores, etc.). Interessante,
  fora daqui: a Decisão 4 registra *que* a identidade do aprovador entra na
  trilha; *quais* identidades podem aprovar é trabalho de uma decisão de papéis,
  não desta.
- **Notificação ativa do operador** (empurrar a retenção pendente para um canal,
  tocar um alerta). O retém expõe a fila; como o operador é avisado de que há
  algo na fila é integração de plantão, não parte deste controle.

## Notas

- Autor: BLU-264 Fase 3a, 14 dez 2026.
- Depende de `0048` (a classe de segurança que diz o que é sensível), `0012`/
  `0027` (a trilha e seu teto), `0004` (fail-closed), `0035` (a vaga de
  concorrência que o retém pressiona) e `0036`/`0040`/`0061` (o modelo de
  operador — console loopback e CLI). Não altera nenhum deles; refina a semântica
  da linha `allowed` do `0012` do jeito descrito na Decisão 1.
- Número `0066` deliberado: `0065` está tomado por um branch em voo e não é
  reusado.
