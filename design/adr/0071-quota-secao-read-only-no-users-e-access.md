# 0071. A quota volta ao console como seção read-only; a aba vira "Users & Access"

**Status:** Accepted — 23 dez 2026. Supersede a parte de tela do `0057` (a
quota deixa de não ter página e ganha uma **seção read-only** na aba Users).
Emenda o `0051`: a aba "Users" passa a se chamar "Users & Access", e o terceiro
tab "Holds" (`0066`/`0070`) é registrado como exceção aceita ao "duas abas e
nada além". O controle de quota do `0030` **não muda**.

## Contexto

O `0057` tirou a tela de quota do console porque uma tela só de leitura de
contadores duplicava o que o CLI e o `gatte.status` já reportavam, e porque não
há nada a **operar** ali — um limite é um valor da configuração, mudado por diff
e reload, não por formulário.

O que mudou desde então: o operador que não roda `gatte.status` nem abre o
terminal não tem como ver o consumo de quota da equipe. A aba Users já é a
superfície de controle de acesso (People, Roles, Profiles), e falta ali o único
número que diz quanto de uma conta de terceiro cada analista já gastou. Uma
seção **read-only** fecha essa lacuna sem reabrir a de escrita que o `0057`
fechou de propósito.

A quota é lida pelo socket **do operador** (`GET /v1/quota` em `opSock`,
`internal/admin/adminhttp/routes.go`), o mesmo que serve Servers, Tools,
Overview e Reload — não pelo socket de accounts. O cliente `f.op` do console é o
cliente do operador, então todo console alcança a leitura.

## Decisão

### 1. Volta: uma seção read-only de quota na aba Users

Uma nova `UsersSection` (`ID: "quota"`, Order 40, depois de Profiles) renderiza
os contadores de `QuotaUsage` numa tabela — analista, conta, janela, usado e o
limite quando o contador o carrega. Ela se auto-registra (`reg_quota_panel.go`),
como toda fatia de Tab-2, e não edita nenhum arquivo compartilhado.

### 2. Sem porta de escrita

A seção não reseta contador nem muda limite. Mudar um limite continua sendo um
diff na configuração e um reload (`0030`/`0044`/`0057`). A legenda da seção diz
isso, e aponta `mcp-gateway quota list` para os limites declarados e
`mcp-gateway quota usage` para o consumo completo.

### 3. Sem gate de Root

Como a leitura é do socket do operador, a seção **não** tem `Show` — ela aparece
em todo console do operador, inclusive um iniciado sem `-manage-users`. Pô-la
atrás de `Root` (socket de accounts) a esconderia justamente de quem tem a
leitura. People/Roles/Profiles seguem com seus gates de accounts.

### 4. A aba "Users" vira "Users & Access"

O rótulo da nav, o título da página, o `<h1>` e a cópia de estado-vazio passam a
"Users & Access", já que a página é a superfície de controle de acesso (contas,
papéis, profiles e agora o consumo de quota). É só renomear: People/Roles/
Profiles já eram seções dessa única página; nada estrutural muda. A blocklist
continua fora da tela, no CLI (`0061` §4).

### 5. `/quota` redireciona para `/users`

A rota antiga `/quota`, que o `0057` deixou sem sucessor, agora redireciona para
`/users`, onde o conteúdo vive. `/audit` segue 404 (`0056`).

### 6. Emenda ao `0051`: três abas

O "duas abas e nada além" do `0051` já não descreve o console: "Holds"
(`0066`/`0070`) é um terceiro tab de topo. Esta ADR registra essa exceção como
aceita. O alvo de consolidação é por **destino** (Servers, Holds, Users &
Access, Vault via o painel de Secrets, Help), não por contagem de tabs.

## Consequências

- O operador lê o consumo de quota na tela, sem terminal, sem perder nada do
  controle: a quota segue aplicada no servidor, intacta.
- A seção é aditivo-neutro no contrato HTTP: `GET /v1/quota` já era servido
  (`0057` manteve o endpoint), então não há `/v2`.
- `TestNavFor_TheTopTabs` e os cenários e2e passam a esperar "Users & Access"; o
  teste de help passa a esperar a cópia que aponta a quota para a tela.
- Quem edita um limite continua fazendo pelo arquivo e por reload; a tela não
  oferece esse caminho, de propósito.
