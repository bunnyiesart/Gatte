# 0065. Os backends do SOC são servidos como containers `oci` geridos pelo Gatte, não por `remote`

**Status:** Accepted — 14 dez 2026. Reverte, **para os quatro backends do
SOC**, a direção que o `0064` escolheu: servi-los por `remote` (streamable-HTTP,
cada MCP num container de HTTP próprio, alcançado por URL). Em vez disso, cada um
passa a ser servido pelo transporte `oci` (`0028`), isto é, o próprio Gatte roda
e gere cada backend como um container podman rootless. O `remote` (`0058`)
permanece válido, mas só para um MCP **de fato hospedado por um terceiro**. É
sobretudo mudança de implantação, não de código: o adaptador `oci` já existe e já
é endurecido (`0034`).

## Contexto

O `0064` (23 nov 2026) tinha escolhido servir os quatro MCPs do SOC —
`graylog`, `iris`, `swiss`, `opensearch` — por `remote`: converter cada servidor
para streamable-HTTP, subir cada um no seu próprio container em modo HTTP, e
alcançá-lo do gateway por URL com `gatte remote add`. O raciocínio do `0064` era
que isso reaproveitava um transporte já existente (`0058`), movia a chave de cada
backend para o container do backend (longe do processo do gateway) e evitava a
"opção A" (uma imagem derivada que empacotasse Python + os quatro MCPs e os
spawnasse como filhos stdio do gateway), que ampliaria a lacuna "um host, uma
conta de serviço" do `0003`/`0034`.

Duas coisas ficaram claras depois:

1. **O Gatte já sabe gerir containers, de forma endurecida, sem o socket do
   Docker.** O transporte `oci` (`0028`) sobe cada backend com
   `podman run --rm` rootless, sob o usuário do próprio gateway, e o `0034` o
   endurece: `--cap-drop=all`, `--security-opt=no-new-privileges`, `--user=UID:GID`
   não-root imposto pela linha de comando, raiz somente-leitura (`--read-only`
   `--tmpfs=/tmp`), e limites de `--pids-limit`/`--memory`/`--cpus` sempre
   presentes. A imagem é fixada por digest e a assinatura da entrada cobre o
   digest (`0028` §C). Nada disso recebe o socket do runtime (`0028` §D, via 5):
   o `Args` da entrada não pode acrescentar flag nenhuma além de `--network`.
   Ou seja, o isolamento que o `0064` buscava no container do backend já existe,
   e é o Gatte que o aplica, não a confiança num container que outra pessoa
   subiu.

2. **"O Gatte não gere containers" nunca foi uma falta de capacidade — foi uma
   propriedade da imagem publicada.** O `0049`/`0050` decidiram, de propósito,
   que a imagem OCI do Gatte **não traz podman, não roda processo de backend nem
   container, e nunca recebe o socket do Docker**. Mas isso é uma restrição da
   *imagem publicada*, não do binário: o adaptador `oci` está lá, testado
   (`0028`/`0034` Compliance), e roda em qualquer host cujo usuário do gateway
   tenha podman rootless. O `0064` leu essa propriedade da imagem como se o
   `oci` não fosse um caminho disponível; não é o caso.

O que o `remote` paga por tirar a chave de cada backend do host do gateway está
dito no próprio `0058` §9, e é caro: **um backend `remote` é não-isolável por
este gateway** (roda no host de outra pessoa, sem uid separado, jail nem
container sob nosso controle — nós nem spawnamos o processo), e **o egresso de
saída dele é invisível** ao `0033` (só controlamos o salto gateway→remoto; para
onde o MCP liga depois de receber a chamada está inteiramente fora da nossa
vista). Para um MCP de terceiro isso é inerente e aceitável — a barreira é a
confiança do operador no endpoint. Para os quatro backends do SOC, que são
**nossos** e seguram credenciais de produção (as chaves do Graylog, do IRIS, as
~10 chaves de threat-intel do `swiss`, o acesso ao OpenSearch), abrir mão do
isolamento e da visibilidade de egresso para ganhar a separação de chaves é a
troca errada.

## Decisão

Servir os quatro backends do SOC (`graylog`, `iris`, `swiss`, `opensearch`) pelo
transporte **`oci`** (`0028`), geridos pelo Gatte como containers podman
rootless e endurecidos. **`remote` fica reservado só para um MCP de fato
hospedado por um terceiro** — uma equipe ou fornecedor que opera o endpoint e a
quem nós alcançamos por URL, sem rodar nada localmente.

### 1. Cada backend do SOC é uma imagem fixada por digest, registrada com `oci`

Cada MCP é empacotado numa imagem que cumpre o contrato de geração do `0028` §B
(base por digest, usuário não-root, raiz somente-leitura, nenhuma credencial em
layer/build-arg, `ENTRYPOINT` que fala MCP por stdio, dependências travadas por
hash, labels de proveniência), e registrado com
`upstream register -transport oci -image NOME@sha256:<64 hex>`. A imagem é
**sempre** fixada por digest; uma tag é recusada (`0028` §C, `registry.validateImage`).

Isto **não** exige a "imagem derivada" que o `0064` descartou: não há uma segunda
imagem que empacote os quatro MCPs e os spawne como filhos stdio do gateway no
mesmo processo/conta que segura a chave do cofre. Cada backend é uma imagem
separada, que o Gatte sobe com `podman run --rm` isolado e derruba no `Close`.

### 2. O endurecimento é o do `0034`, sem exceção

Cada container roda com o invólucro fixo do `0028` §A + `0034`:
`--cap-drop=all --security-opt=no-new-privileges`, `--user=UID:GID` não-root
imposto pela linha de comando (nunca 0, nome recusado), `--read-only
--read-only-tmpfs=false --tmpfs=/tmp`, e `--pids-limit`/`--memory`/`--cpus`
sempre presentes (padrões 256 / `512m` / `1.0`, ajustáveis em `[oci]`). A rede é
`none` por padrão; um backend que precisa alcançar sua fonte de dados declara
`--network` como `Args`, coberto pela assinatura (`0028` §A item 3, `0033`:
além de `none`, só `slirp4netns`, `pasta` e redes podman nomeadas).

### 3. Segredos no cofre, por nome; `remote` só para terceiro de verdade

A credencial de cada backend entra no cofre `sops`+`age` por **nome**
(`EnvVarNames`), nunca por valor, e o Gatte a resolve em memória no spawn do
container (`0003`, `0028` §D). Cada entrada é **assinada** (o digest cobre qual
código roda, `0028` §C) e cada tool é **aprovada** pela quarentena antes de ficar
visível e chamável (`0007`/`0013`) — o mesmo portão humano de qualquer backend.

O `remote` (`0058`) continua inteiro e válido: `gatte remote add`, a tag de
assinatura `v4-remote`, o adaptador `remotemcp`, a allowlist `-allow-cidr` que o
próprio `0064` estendeu. Ele deixa de ser o caminho dos backends do SOC e passa a
ser o que o seu nome diz: **um MCP nativo hospedado por outra pessoa, alcançado
por URL**.

### 4. A troca que isto aceita, dita sem maquiagem

Isto **não** é estritamente mais seguro que o `remote` — é escolher *qual*
propriedade de isolamento manter:

- **O que `oci` mantém, e `remote` não tinha:** o backend roda sob um container
  que **nós** fixamos (por digest) e endurecemos (`0034`), sob o nosso uid, com
  a rede que nós assinamos. O egresso dele passa pela política de rede do
  container (`0033`), não é invisível. Nós spawnamos e derrubamos o processo.
- **O que `oci` abre mão, e `remote` dava:** o container roda no **mesmo host** e
  sob a **mesma conta de serviço** que segura a chave `age` do cofre. É
  exatamente a lacuna "um host, uma conta de serviço" que o `0003`/`0034` já
  declaram em aberto, e que o `0034` só mitiga (o container não herda o ambiente
  do gateway, mas o runtime roda como o usuário do gateway). O `remote` tirava a
  chave de cada backend para fora do host — ao custo de o backend ser
  não-isolável e o seu egresso, invisível (`0058` §9).

Para os backends do SOC, que são nossos, preferimos manter o isolamento e a
visibilidade de egresso sob o nosso controle, e conviver com a lacuna de host
único que o projeto já aceitou em toda parte, a trocá-los pela separação de
chaves de um endpoint que não conseguimos isolar nem observar.

### 5. O que muda na operação

- **O host do gateway precisa de um runtime de container rootless (podman)** para
  o usuário do gateway, com cgroup v2 delegando `memory`, `pids` e `cpu`
  (`0034` Consequências; sem delegação, o `run` falha e o upstream não disca). A
  **imagem publicada do Gatte não traz podman** (`0049`/`0050`), então os
  backends do SOC são servidos num host que roda o binário do Gatte com podman
  disponível, não na imagem publicada como ela sai hoje. Registrar um `oci` pelo
  console só aparece quando o podman está no PATH do host; senão, registra-se no
  terminal, num host com podman (`0059`: o console registra `oci` e `remote`
também, estreitando o "Não cobre" do `0050`).
- **Cada backend precisa de uma imagem, fixada por digest**, que cumpra o
  contrato do `0028` §B. Construí-las e publicá-las (com proveniência) é trabalho
  de implantação, uma vez por backend.
- **O segredo de cada backend vai para o cofre por nome**, e a entrada é assinada
  e tem as tools aprovadas — como qualquer outro backend.
- **Prova antes de converter os quatro:** um backend (`swiss`, que alcança só
  APIs públicas e não depende de rede interna) é empacotado, registrado por
  `oci`, assinado e aprovado, e validado ponta a ponta (container sobe sob o
  invólucro endurecido, `initialize` + `tools/list`, uma tool responde) antes de
  os outros três seguirem o mesmo padrão.

## Consequências

- **Supersede a parte dos backends do SOC do `0064`.** O `0064` deixa de ser o
  caminho para `graylog`/`iris`/`swiss`/`opensearch`; eles vão por `oci`. O
  **mecanismo** `remote` do `0064` (a extensão da allowlist `-allow-cidr` ao
  `remote`, a conversão streamable-HTTP, o `v4-remote`) continua válido e em uso
  para qualquer MCP de terceiro — nada dele é removido.
- **Nenhum código novo no gateway.** O adaptador `oci` (`0028`), o
  endurecimento (`0034`), a assinatura com digest (`0028` §C) e a quarentena por
  tool já existem e já são testados. O trabalho é implantação: um host com
  podman, uma imagem por backend fixada por digest, segredo no cofre, assinatura
  e aprovação.
- **A lacuna de host único (`0003`/`0034`) passa a cobrir os quatro backends do
  SOC** — declarada, não fechada, como já estava para todo backend `oci`/`stdio`.
  Em troca, o egresso de cada backend volta a ser governável pela política de
  rede do `0033`, e deixa de ser o egresso invisível de um `remote` (`0058` §9).
- **A imagem publicada do Gatte não muda** e mantém a garantia de não trazer
  podman nem rodar container (`0049`/`0050`). Os backends do SOC exigem um host
  que forneça podman ao usuário do gateway; integrar isso à entrega por imagem
  (uma imagem do Gatte com podman, ou um host que o forneça ao lado) é decisão de
  implantação, fora do alcance deste ADR.

## Não cobre, e não se afirma coberto

- **A conversão de cada MCP do SOC numa imagem que cumpra o `0028` §B.** É
  trabalho por repositório de backend, uma vez cada.
- **A lacuna "um host, uma conta de serviço" (`0003`/`0034`).** Este ADR a
  escolhe conscientemente sobre a não-isolabilidade do `remote`; não a fecha.
- **Como a imagem publicada do Gatte passa a oferecer podman.** Aqui se assume um
  host que já o forneça ao usuário do gateway; empacotar isso é outra decisão.
