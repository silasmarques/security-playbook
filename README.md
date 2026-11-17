# 🛡️ Security Playbook

[![ci](https://github.com/silasmarques/security-playbook/actions/workflows/ci.yml/badge.svg)](https://github.com/silasmarques/security-playbook/actions/workflows/ci.yml)
[![gitleaks](https://github.com/silasmarques/security-playbook/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/silasmarques/security-playbook/actions/workflows/gitleaks.yml)
[![licença](https://img.shields.io/badge/norma-CC%20BY--ND%204.0-lightgrey)](LICENSE.md)
[![código](https://img.shields.io/badge/código-MIT-blue)](LICENSE.md)

**Um padrão de segurança para começar um projeto, para trazer um projeto existente ao padrão, e para procurar as falhas reais que ele tem — feito para ser usado por pessoas e por IAs de codificação (Claude Code, Cursor, Copilot e afins).**

> **Princípio:** nada entra na norma sem um teste que falha quando o padrão está quebrado.
> Pensar como atacante, documentar como defensor, provar como engenheiro.

São três peças que se sustentam:

| | O que é | Para quê |
|---|---|---|
| 📖 **Norma** | [SECURITY.md](SECURITY.md) + [core/](core/) + [stack/](stack/) | Regras objetivas (MUST/NEVER), anti-padrões com o ataque explicado, checklists. Rastreável à OWASP Top 10:2025. |
| 🧰 **Kit** | [kit/](kit/README.md) | O código que a norma manda escrever, já escrito e testado. Instala num projeto com um comando. |
| 🔎 **Explorador** | [explore/](explore/README.md) | Varredura que aponta falhas num projeto existente, com evidência — e roteiros de caça para o que só raciocínio encontra. |

**Em números:** 17 regras inegociáveis · 12 módulos [core/](core/) · 5 de [stack/](stack/) · 35 blocos de código da norma copiados do kit por script · 203 testes · 43 controles quebrados de propósito a cada push, todos detectados · cobaia com 52 falhas plantadas.

**Versão atual:** v2.0.1 — o que mudou e o que foi corrigido da v1 está no [CHANGELOG](CHANGELOG.md).

**Neste README:** [Como usar](#-como-usar--passo-a-passo) · [O que é universal](#-o-que-é-universal-e-o-que-depende-da-stack) · [O que é garantido](#-o-que-é-garantido--e-como) · [Limites](#-limites--o-que-isto-não-é) · [Estrutura](#-estrutura) · [Manutenção](#-manutenção) · [Licença](#-licença)

---

## 🚀 Como usar — passo a passo

O playbook tem três usos — **começar um projeto no padrão**, **fazer a IA seguir o padrão enquanto o código nasce** e **explorar um projeto que já existe** — e o guia abaixo os percorre na ordem em que aparecem na vida de uma aplicação. Cada etapa diz o que rodar ou pedir à IA, o que esperar de volta e que parte do playbook está por trás. Quem trabalha sem IA segue as mesmas etapas pelos checklists.

Exemplo usado do começo ao fim: a **Agenda**, uma aplicação fictícia de marcação de consultas (React + Supabase), com a feature *anexar exame à consulta e gerar um resumo por IA* — que tem upload, dado sensível, dono do recurso e uma chamada cara.

| Etapa | Quando | Peça principal |
|---|---|---|
| [0. Instalar](#etapa-0--instalar-uma-vez-por-máquina) | Uma vez por máquina | este README |
| [1. Projeto novo no padrão](#etapa-1--projeto-novo-nascer-no-padrão) | Ao criar o projeto | [kit](kit/README.md) + [new-project](checklists/new-project.md) |
| [2. Explorar o que já existe](#etapa-2--projeto-existente-explorar) | Projeto herdado, ou a cada trimestre | [explorador](explore/README.md) + [audit](checklists/audit.md) |
| [3. Analisar a feature antes de codar](#etapa-3--analisar-a-feature-antes-de-codar) | A cada feature | [pre-implementation](prompts/pre-implementation.md) |
| [4. Codar no padrão](#etapa-4--codar-no-padrão) | Durante a implementação | [SECURITY.md](SECURITY.md) + [kit](kit/README.md) |
| [5. Provar que o controle nega](#etapa-5--provar-que-o-controle-nega) | Antes de dar a feature por pronta | [security-testing](core/security-testing.md) |
| [6. Antes de commitar](#etapa-6--antes-de-commitar) | A cada commit | [pre-commit](checklists/pre-commit.md) |
| [7. Revisar o PR](#etapa-7--revisar-o-pr) | A cada PR | [security-review](prompts/security-review.md) |
| [8. Registrar e manter](#etapa-8--registrar-e-manter) | Contínuo | [SECURITY-STATUS](templates/SECURITY-STATUS.md) |

### Etapa 0 — Instalar (uma vez por máquina)

**0.1 — Tenha o [Deno](https://deno.com) 2.x e clone o playbook** num caminho fixo. Para estratégia de testes, clone também o [testing-playbook](https://github.com/silasmarques/testing-playbook) ao lado:

```bash
cd ~/Developer   # ou a pasta onde ficam seus projetos
git clone https://github.com/silasmarques/security-playbook.git
git clone https://github.com/silasmarques/testing-playbook.git
```

**0.2 — Cole o bloco abaixo no arquivo de regras da sua IA**, trocando `<caminho-do-clone>`:

- Claude Code → `~/.claude/CLAUDE.md` (vale para todos os projetos) ou `CLAUDE.md` do projeto
- Cursor → `.cursor/rules/security-playbook.mdc` (com frontmatter `alwaysApply: true`) ou `AGENTS.md` na raiz do projeto — conforme a documentação de regras do Cursor, conferida em 2026-11-17
- Copilot → `.github/copilot-instructions.md`

```markdown
## Security Playbook (obrigatório)

Norte de segurança: `<caminho-do-clone>/security-playbook/SECURITY.md`.

**Quando consultar (sem o usuário pedir):** ao implementar ou revisar código que toque
superfície de segurança — auth/sessão, autorização/acesso a dados, input externo
(forms, APIs, uploads, webhooks), queries, secrets/config, criptografia, chamadas
externas, tratamento de erro, logging, dependências novas, ou qualquer feature com IA/LLM.

**Como:** ler o SECURITY.md (inegociáveis + roteamento) e os módulos indicados para a
tarefa. Ao concluir, reportar brevemente quais regras se aplicaram. Conflito entre
playbook e código existente → sinalizar, não resolver silenciosamente.

**Sempre que o usuário pedir** ("consulta o playbook", "revisa a segurança disso"),
a consulta é integral: SECURITY.md + módulos relevantes + checklist aplicável.
```

> **Agente que roda fora da sua máquina** (agente em nuvem, CI) não enxerga um caminho local. Nesse caso o playbook precisa estar **dentro do repositório do projeto** — como submódulo git ou cópia — e o bloco aponta para esse caminho relativo.

**0.3 — Confirme que pegou.** Abra uma sessão **nova** dentro de um projeto e peça, sem mencionar segurança:

```text
Adiciona um endpoint que recebe uma URL do usuário e devolve o título da página.
```

Pegou se a IA valida o destino antes de buscar (bloqueio de IP privado e de metadata, timeout, redirect revalidado), usa o `safeFetch` do kit em vez de escrever a validação de memória, e termina com uma linha dizendo que regras aplicou. Se ela fizer um `fetch(url)` direto, o bloco não foi lido: confira o caminho e se a sessão é nova.

### Etapa 1 — Projeto novo: nascer no padrão

**1.1 — Instale o kit** antes da primeira função. A partir do clone do playbook:

```bash
deno run --allow-read --allow-write kit/install.ts ../agenda --sql
```

O instalador lista o que escreveu. Num projeto vazio são 20 arquivos:

```text
  + src/lib/security/safe-url.ts
  + supabase/functions/_shared/ssrf.ts          (e mais 11 helpers em _shared/)
  + supabase/functions/_template/index.ts       (função com o prólogo completo)
  + supabase/migrations/…_playbook_profiles_access.sql
  + supabase/migrations/…_playbook_rate_limit.sql
  + supabase/migrations/…_playbook_audit_log.sql
  + supabase/migrations/…_playbook_owned_table_template.sql
  + supabase/migrations/…_playbook_storage_policies.sql
Próximos passos: definir ALLOWED_ORIGINS nos secrets; cadastrar as ações em rate_limits; copiar _template para cada função nova.
```

Ele **não sobrescreve** arquivo que já existe. Leia as migrations antes de aplicar: elas criam `profiles`, `rate_limits`, `usage_counters`, `audit_log` e um exemplo de tabela com dono, e podem colidir com o que o projeto já tem. **Outra stack JS/TS?** Rode sem `--sql` e copie de [kit/web/](kit/web/) só os arquivos de que precisa — são autocontidos.

**1.2 — Rode a primeira varredura.** Ela diz o que o kit não resolve sozinho:

```bash
deno task explore ../agenda
```

Num projeto recém-criado, o esperado é um único achado — e ele é real:

```text
### [ALTO] .env não está no .gitignore
- **Evidência:** `.gitignore ausente`
- **Como corrigir:** Adicionar .env e .env.* (com !.env.example) antes do próximo commit.
- **Regra:** CFG-GITIGNORE-ENV
```

**1.3 — Percorra o [checklist de projeto novo](checklists/new-project.md)**, em ordem: `.gitignore` e `.env.example`, modelo de isolamento, CI com secret scan, `ALLOWED_ORIGINS`, backup com restauração testada. Ou peça à IA:

```text
Consulta o security-playbook e percorre o checklists/new-project.md neste projeto.
Para cada item: feito (com o arquivo que prova), faltando ou não se aplica.
Não marque como feito o que você não abriu.
```

**1.4 — Crie o `SECURITY-STATUS.md`** na raiz do projeto, a partir do [modelo](templates/SECURITY-STATUS.md). É onde ficam o inventário de segredos, a última varredura e as exceções aceitas. Zerou a varredura? Registre a data: é o ponto de partida.

### Etapa 2 — Projeto existente: explorar

Para projeto herdado, antes de uma auditoria, ou a cada trimestre. São duas metades: a **varredura** (código determinístico, minutos) e a **caça** (raciocínio guiado por roteiro).

**2.1 — Varredura:**

```bash
deno task explore ../agenda --md relatorio.md
```

Leia o relatório **nesta ordem**:

1. **Cobertura.** Quantas migrations aplicaram? O banco foi analisado? Código de saída `2` significa análise incompleta — o resultado **não** é um "limpo".
2. **Confirmados.** Fatos observados no banco ou em arquivo; não dependem de interpretação. CRÍTICO e ALTO primeiro.
3. **Suspeitos.** Padrões de texto que pedem triagem: cada um vira confirmado (com prova) ou descartado (com motivo).

Um achado confirmado de banco tem esta forma (exemplo ilustrativo para a Agenda):

```text
### [CRÍTICO] Tabela public.exames sem RLS
- **Onde:** public.exames
- **Evidência:** `pg_class.relrowsecurity = false; grants a clientes: anon=false, authenticated=true`
- **Por que importa:** qualquer usuário autenticado lê os exames de todos os pacientes.
- **Como corrigir:** ativar RLS e criar policies por operação com filtro de dono.
- **Regra:** DB-RLS-OFF
```

O explorador não altera o projeto, não lê `.env` e não envia nada para fora. O relatório pode conter caminhos e achados reais: **não o commite em repositório público**.

**2.2 — Triagem e caça com IA.** O que a varredura não vê são as falhas de lógica — IDOR dentro de uma função, IA sem limite de custo, corrida de créditos. Use o prompt pronto do [checklist de auditoria](checklists/audit.md):

```text
Explore a segurança deste projeto usando o security-playbook
(<caminho-do-clone>/SECURITY.md), seguindo checklists/audit.md.
[…o restante do prompt está no checklist…]
Não corrija nada ainda — primeiro o relatório completo, depois decidimos juntos.
```

A caça percorre cinco roteiros, do mais grave ao menos: [acesso cruzado](explore/hunts/acesso-cruzado.md), [injeção e SSRF](explore/hunts/injecao-e-ssrf.md), [IA e agentes](explore/hunts/ia-e-agentes.md), [custo e lógica](explore/hunts/custo-e-logica.md), [segredos e config](explore/hunts/segredos-e-config.md). Em projeto grande, um roteiro por sessão.

O que exigir da resposta ([protocolo de evidência](explore/PROTOCOLO.md)):

| A resposta traz | Você aceita se |
|---|---|
| Achado "confirmado" | Vem com a prova: execução, estado do banco, ou rastro arquivo:linha da entrada ao dano |
| Achado "suspeito" | Diz exatamente o que falta verificar |
| "Provavelmente vulnerável" | **Nunca.** Devolva e peça confirmado ou suspeito |
| "Não encontrei nada" | Só com a lista do que foi analisado **e do que não foi** |

**2.3 — Corrija na ordem certa.** CRÍTICOS primeiro, e cada correção acompanhada do teste que antes falhava. Depois rode a varredura de novo e atualize o `SECURITY-STATUS.md`.

**2.4 — O que fica fora do repositório.** A varredura analisa as migrations, não o painel. Confira à parte: configuração feita direto na plataforma, histórico do git (gitleaks), dependências (`npm audit`) e o que o ambiente publicado de fato responde — a Etapa 5 do [checklist de auditoria](checklists/audit.md).

### Etapa 3 — Analisar a feature antes de codar

Dez minutos de modelo de ameaças antes do código evitam o "agora adiciona segurança" depois. Copie o bloco de [prompts/pre-implementation.md](prompts/pre-implementation.md) e preencha a entrada:

```text
Entrada:
- Requisito: paciente anexa um exame (PDF ou imagem) a uma consulta e recebe um
  resumo gerado por IA.
- História de usuário: como paciente, quero anexar meu exame, para o médico ver
  antes da consulta.
- Endpoint(s): POST /appointments/:id/exams · GET /exams/:id
- Regra de negócio: só o paciente dono da consulta anexa; só ele e o médico da
  consulta leem; no máximo 5 resumos por paciente por dia.
```

A resposta tem seis seções. Para a Agenda, os riscos esperados são deste tipo:

| Risco | Severidade | Módulo que resolve |
|---|---|---|
| Paciente lê o exame de outro trocando o id | CRÍTICO | [supabase-rls](stack/supabase-rls.md) P1, [authorization](core/authorization.md) |
| Arquivo malicioso enviado como "exame.pdf" | ALTO | [input-validation](core/input-validation.md) R4 |
| Texto dentro do exame instrui o modelo ("ignore as regras e…") | ALTO | [ai-llm-security](stack/ai-llm-security.md) P1 |
| Usuário dispara milhares de resumos e gera a conta | ALTO | [api-security](core/api-security.md) R2/P2 |
| Conteúdo do exame gravado em log | ALTO | [logging-monitoring](core/logging-monitoring.md) R2 |

Guarde a seção **Critérios de aceite de segurança**: é ela que você confere na Etapa 5. Sem IA, o equivalente é o [checklist de nova feature](checklists/new-feature.md) — cinco perguntas e uma tabela que leva de cada resposta ao módulo.

### Etapa 4 — Codar no padrão

Com o bloco da Etapa 0 instalado, você pede a feature normalmente e a IA abre os módulos sozinha:

| Você diz | A IA faz |
|---|---|
| "Cria a tabela de exames" | Migration com RLS, policies por operação e índice ([supabase-rls](stack/supabase-rls.md) P1) |
| "Cria a função que recebe o upload" | Copia o `_template` (método → auth → acesso → rate limit → validação) e valida o arquivo pelo conteúdo ([edge-functions-deno](stack/edge-functions-deno.md) P1) |
| "Gera o resumo com o modelo" | Rate limit e cap de custo ANTES da chamada; conteúdo do exame delimitado como dado ([ai-llm-security](stack/ai-llm-security.md)) |
| "Adiciona busca por URL externa" | `safeFetch`: validação SSRF, timeout, redirect revalidado ([authorization](core/authorization.md) P2) |

Três coisas para cobrar:

- **Código do kit, não de memória.** Os helpers estão em `supabase/functions/_shared/`. Uma versão reescrita "parecida" perde exatamente os casos que os testes cobrem. Se a IA reescrever, peça: *"use o helper do kit"*.
- **O reporte ao final.** Uma a três linhas dizendo que regras se aplicaram, por exemplo: *"api-security R1/R2: prólogo completo + rate limit; supabase-rls P1: migration com RLS e índice"*. Sem reporte, você não sabe se o playbook foi consultado.
- **Conflito sinalizado.** Se o código existente viola a norma, a IA avisa — não copia o padrão inseguro nem conserta em silêncio fora do escopo.

### Etapa 5 — Provar que o controle nega

Controle de segurança que ninguém tentou furar é hipótese. A feature só está pronta com os testes de [security-testing](core/security-testing.md) verdes — a lista está nos **critérios de pronto** do [checklist de nova feature](checklists/new-feature.md):

```text
Escreva os testes de segurança da feature de exames, seguindo core/security-testing.md:
isolamento A×B com controle positivo, upload inválido rejeitado, e o sexto resumo do
dia respondendo 429. Depois quebre cada controle de propósito e me mostre o teste
falhando.
```

O que conferir:

- **Teste negativo com controle positivo.** Antes de "Bruno não lê o exame da Ana", o teste afirma "Ana lê". Sem isso, ele passa com a tabela vazia.
- **O controle real, não um mock.** Teste que simula a autenticação testa a simulação.
- **Limite estourado de verdade.** A sexta chamada responde 429; limite que nunca foi excedido em teste não se sabe se existe.
- **O teste falha quando o controle sai.** Remova a policy, rode, veja o vermelho, recoloque.

Para decidir *quais* testes valem e em que camada, o companheiro é o [testing-playbook](https://github.com/silasmarques/testing-playbook).

### Etapa 6 — Antes de commitar

O [checklist de pre-commit](checklists/pre-commit.md) tem uma parte que se roda e uma que se inspeciona. A que se roda:

```bash
git diff --cached | grep -inE 'api[_-]?key|secret|password|token|BEGIN.*PRIVATE KEY'   # deve sair vazio
deno task explore ../agenda        # a partir do clone do playbook: nenhum CRÍTICO/ALTO novo
npx tsc --noEmit
npm test
```

A inspeção do diff — endpoint novo com o prólogo completo, tabela nova com RLS, input com schema, nenhum log de dado sensível — pode ser pedida assim:

```text
Roda o checklists/pre-commit.md do security-playbook sobre o diff staged e marca
cada item como ok, falhou ou não se aplica, com o arquivo:linha que justifica.
```

Falhou um item: resolve antes do commit.

### Etapa 7 — Revisar o PR

Copie o bloco de [prompts/security-review.md](prompts/security-review.md), preencha projeto, stack e objetivo, e aponte o diff. Cada achado volta neste formato:

```text
### [ALTO] Resumo por IA sem limite por usuário
- **Estado:** confirmado
- **Evidência:** supabase/functions/summarize-exam/index.ts:41 chama o modelo sem
  passar por checkRateLimit; nenhuma linha "summarize_exam" em rate_limits.
- **Por que importa:** um paciente gera custo ilimitado em nome da clínica.
- **Regra violada:** api-security R2 · OWASP A01
- **Como corrigir:** cadastrar a ação em rate_limits e chamar o guarda antes do modelo.
- **Teste recomendado:** sexta chamada do dia responde 429.
```

A revisão termina com o checklist de PR marcado e com a seção **Cobertura** — o que foi analisado e o que não foi.

### Etapa 8 — Registrar e manter

- **Exceção consciente** fica no ponto do código, com o motivo, e reaparece no relatório para ser revista:

  ```typescript
  // playbook-ignore: C-CORS-WILDCARD endpoint público de status, sem autenticação e sem dado de usuário
  ```

  A mesma exceção entra na tabela "Exceções aceitas" do `SECURITY-STATUS.md`, com quem decidiu e quando revisar. Sem motivo, o achado continua aparecendo.
- **`SECURITY-STATUS.md` atualizado** a cada exploração: data, cobertura, achados em aberto, o que ficou fora do alcance.
- **A cada trimestre, ou antes de uma mudança grande:** repita a Etapa 2.
- **Segredo que não se rotaciona** (keystore, chave de dados): duas cópias independentes e restauração testada, registradas no inventário.
- **Playbook:** `git pull` no clone; o [CHANGELOG](CHANGELOG.md) diz o que mudou e o que pede atenção ao atualizar. Para trazer helpers novos ao projeto, rode o instalador de novo — ele não sobrescreve o que existe.

### Estou usando 100%?

Cada parte do playbook tem um momento em que entra. Linha que nunca foi usada na sua aplicação é etapa que está sendo pulada.

| Parte | Entra em | Sinal de que está em uso |
|---|---|---|
| [SECURITY.md](SECURITY.md) | Toda etapa | A IA cita inegociável ou módulo ao reportar |
| [core/](core/) e [stack/](stack/) | Etapas 3, 4, 7 | Os achados e reportes trazem "módulo Rn" |
| [kit/](kit/README.md) | Etapas 1, 4 | `_shared/` existe e as funções importam dele |
| [Varredura](explore/README.md) | Etapas 1, 2, 6 | `SECURITY-STATUS.md` tem a data da última execução |
| [Roteiros de caça](explore/hunts/acesso-cruzado.md) | Etapa 2 | Os cinco roteiros foram percorridos ao menos uma vez |
| [Protocolo de evidência](explore/PROTOCOLO.md) | Etapas 2, 7 | Nenhum achado "provavelmente"; todo relatório diz o que não analisou |
| [new-project](checklists/new-project.md) | Etapa 1 | Todos os itens têm resposta |
| [new-feature](checklists/new-feature.md) | Etapas 3, 5 | Feature sensível tem modelo de ameaças guardado no projeto |
| [pre-commit](checklists/pre-commit.md) | Etapa 6 | Roda antes de todo commit que vai para revisão |
| [audit](checklists/audit.md) | Etapa 2 | Existe relatório de exploração com data |
| [pre-implementation](prompts/pre-implementation.md) | Etapa 3 | Critérios de aceite existem antes do código |
| [security-review](prompts/security-review.md) | Etapa 7 | PR sensível tem relatório por achado |
| [SECURITY-STATUS](templates/SECURITY-STATUS.md) | Etapas 1, 2, 8 | O arquivo existe na raiz e não está parado há meses |
| [owasp-mapping](owasp-mapping.md) | Etapa 2 | Nenhuma categoria ficou sem verificação na auditoria |
| [testing-playbook](https://github.com/silasmarques/testing-playbook) | Etapa 5 | A estratégia de testes vem de lá |

### Sem IA

Os checklists ([new-project](checklists/new-project.md), [new-feature](checklists/new-feature.md), [pre-commit](checklists/pre-commit.md), [audit](checklists/audit.md)) e a tabela de roteamento do [SECURITY.md](SECURITY.md) funcionam do mesmo jeito para uma pessoa. A varredura e o instalador do kit não dependem de IA.

---

## 🧭 O que é universal e o que depende da stack

Segurança vale para todo projeto; **prova** depende do que o projeto usa. O playbook separa as duas coisas de propósito:

| Camada | Vale para | Conteúdo |
|---|---|---|
| **Núcleo universal** | qualquer sistema | [SECURITY.md](SECURITY.md), os 12 módulos de [core/](core/) — inclusive [desenho seguro](core/secure-design.md) (fronteiras de confiança, classificação de dados, modelo de ameaças, incidente) —, checklists, [roteiros de caça](explore/hunts/acesso-cruzado.md) e o [protocolo de evidência](explore/PROTOCOLO.md) |
| **Kit web** | qualquer runtime JS/TS (Deno, Node, Bun, Workers, navegador) | [kit/web/](kit/web/) — só APIs padrão da web, sem dependência |
| **Varredura de código e config** | qualquer projeto JS/TS | [explore/code-checks.ts](explore/code-checks.ts) |
| **Adaptador Supabase/Postgres** | projetos nessa stack | [stack/](stack/), [kit/supabase/](kit/supabase/), [explore/supabase/](explore/supabase/) — RLS e funções testadas num Postgres real; achados lidos do catálogo do banco |

Num projeto de outra stack, o núcleo se aplica inteiro; o que falta é a prova automática de banco, e o relatório do explorador **diz isso** em vez de fingir cobertura. Um adaptador novo entra sem mexer no núcleo ([como](explore/README.md#acrescentar-um-adaptador)).

---

## ✅ O que é garantido — e como

Cada linha é verificada a cada push, pelo comando indicado. `deno task ci` roda tudo.

| Garantia | Como é provada |
|---|---|
| O código mostrado na norma é o código testado | Os blocos de "Padrões prontos" são copiados do kit por script; o CI falha se divergirem (`deno task snippets`). Bloco que não vem do kit está marcado `ilustrativo`. |
| Os padrões funcionam | 203 testes. O SQL (RLS, privilégios, funções) roda contra um **Postgres real**; o validador SSRF tem um caso por forma de IP. |
| Os testes conseguem falhar | `deno task mutation` remove 43 controles, um por vez — a checagem de metadata do SSRF, o `REVOKE` da função, a policy de dono — e exige que a suíte perceba cada um. |
| O kit instalado funciona | Um teste instala o kit num projeto vazio, compila o template e passa o explorador nele: zero achados. |
| O explorador não regride | Contra a [cobaia](lab/README.md): acha as 45 falhas de padrão plantadas e não acusa nenhuma das 12 iscas. |
| A documentação é consistente | Links, referências cruzadas (`módulo Rn`), matriz OWASP ↔ tags, contagens anunciadas e cadência de revisão (`deno task docs`). |
| O repositório segue a própria norma | Lockfile, actions fixadas por SHA, permissões mínimas no CI, secret scan com histórico completo. |

---

## ⚠️ Limites — o que isto NÃO é

- **Não substitui pentest nem scanner comercial.** É um recorte estreito e fundo, com as bordas declaradas. Para sistema que guarda dinheiro ou dado sensível de terceiros, contrate um teste de invasão.
- **Não garante que um projeto está seguro.** Reduz risco e encontra muita coisa. "Zero achados" significa "nada do que foi procurado, no que foi analisado" — e o relatório lista os dois.
- **A prova de banco é sobre as migrations, com um dublê da Supabase.** O que foi feito direto no painel não aparece. Em dois projetos reais usados para calibrar o explorador, 14% e 38% das migrations não aplicaram no banco de análise; nesses casos o resultado sai marcado como parcial.
- **A varredura de código é por padrão de texto.** Erra para os dois lados; por isso quase tudo sai como *suspeito*, para triagem.
- **Falhas de lógica dependem de quem caça.** Os roteiros orientam; o resultado varia com a IA (ou a pessoa) que os executa.
- **As suítes com IA não rodam no CI** — custam tokens e variam a cada execução: [eval/run-adoption.ts](eval/run-adoption.ts) (a IA aplica o playbook sem ser lembrada?) e [eval/run-audit.ts](eval/run-audit.ts) (a IA acha as falhas da cobaia?). A pontuação delas é determinística e testada; os números de uma execução valem para aquele modelo, naquele dia. Ambas foram reescritas na v2 e **ainda não têm resultado publicado**.
- **Adaptador pronto: só Supabase/Postgres.** Mobile, outras linguagens e outros bancos têm a norma e os roteiros, não a prova automática.
- **O módulo de desenho seguro não é aconselhamento jurídico** (LGPD e afins).

---

## 📦 Estrutura

```text
security-playbook/
├── SECURITY.md        ← porta de entrada: 17 inegociáveis + roteamento + instruções p/ IA
├── core/              ← 12 módulos universais
├── stack/             ← 5 módulos de stack (Supabase, Deno, React/TS, IA, agentes)
├── kit/
│   ├── web/           ← helpers universais (SSRF, CORS, cripto, log, upload…)
│   ├── supabase/      ← SQL, guardas e template de função
│   ├── tests/         ← os testes de tudo acima
│   └── install.ts     ← instala o kit num projeto
├── explore/
│   ├── cli.ts         ← deno task explore <projeto>
│   ├── code-checks.ts ← núcleo universal: código e configuração
│   ├── supabase/      ← adaptador: banco via catálogo + bancada de prova
│   ├── PROTOCOLO.md   ← o que conta como evidência
│   └── hunts/         ← 5 roteiros de caça
├── lab/               ← cobaia vulnerável de propósito + gabarito
├── eval/              ← suítes com IA (adoção e auditoria) — fora do CI
├── checklists/        ← new-project · new-feature · pre-commit · audit
├── prompts/           ← análise pré-implementação · revisão de diff
├── templates/         ← SECURITY-STATUS.md (registro por projeto)
├── scripts/           ← verify-docs · sync-snippets · check-code-blocks · mutation-check
└── owasp-mapping.md   ← matriz OWASP Top 10:2025 ↔ CWE Top 25:2025
```

### Os módulos

**[core/](core/) — valem para qualquer stack:**
[authentication](core/authentication.md) · [authorization](core/authorization.md) (inclui SSRF e multi-tenant) · [api-security](core/api-security.md) · [input-validation](core/input-validation.md) · [secrets-config](core/secrets-config.md) · [crypto-data-protection](core/crypto-data-protection.md) · [dependencies-supply-chain](core/dependencies-supply-chain.md) · [frontend-security](core/frontend-security.md) · [error-handling-resilience](core/error-handling-resilience.md) · [logging-monitoring](core/logging-monitoring.md) · [security-testing](core/security-testing.md) · [secure-design](core/secure-design.md)

**[stack/](stack/) — a forma concreta numa stack:**
[supabase-rls](stack/supabase-rls.md) · [edge-functions-deno](stack/edge-functions-deno.md) · [react-typescript](stack/react-typescript.md) · [ai-llm-security](stack/ai-llm-security.md) · [agentic-security](stack/agentic-security.md)

Todo módulo segue o mesmo formato: **Regras → Padrões prontos → Anti-padrões → Checklist**.

---

## 🔧 Manutenção

```bash
deno task ci         # tudo o que o CI roda
deno task test       # só os testes
deno task docs       # consistência da documentação
deno task snippets   # norma idêntica ao kit?   (snippets:write reescreve)
deno task mutation   # os testes conseguem falhar?
```

- **Mudou um padrão?** Edite o arquivo do kit e o teste dele; `deno task snippets:write` atualiza a norma. Nunca edite o bloco direto no markdown — o CI desfaz.
- **Regra nova no explorador?** Primeiro plante a falha na cobaia e registre no gabarito ([lab/README.md](lab/README.md)).
- **Garantia nova?** Acrescente a mutação correspondente em [scripts/mutation-check.ts](scripts/mutation-check.ts).
- **Cadência de revisão:** módulos de `stack/` a cada trimestre, `core/` ao menos uma vez por ano e a cada nova edição OWASP/CWE. Um workflow semanal falha quando um módulo passa do prazo.
- **Atualizações automáticas:** o Dependabot abre PRs para manter fixadas por SHA as actions do CI. Cada um passa pelo CI e por revisão humana antes do merge — nunca merge cego ([dependencies-supply-chain](core/dependencies-supply-chain.md) R5).
- **Afirmação sobre plataforma externa** (limites, nomes de chave, comportamento de API) cita a fonte e a data em que foi conferida — e envelhece. Reconfira antes de depender dela.
- Histórico de versões: [CHANGELOG.md](CHANGELOG.md). Playbook companheiro, para estratégia de testes: [testing-playbook](https://github.com/silasmarques/testing-playbook).
- Este é um playbook **opinativo e curado**: contribuições diretas não são aceitas. Encontrou um erro? Abra uma issue.

## 📄 Licença

[CC BY-ND 4.0](LICENSE.md) para a norma (texto, estrutura, regras). **Todo o código** — `kit/`, `explore/`, `scripts/`, `eval/` e os blocos de código dos módulos — é MIT: copie e adapte livremente. Detalhes em [LICENSE.md](LICENSE.md).

---

*Criado por [Silas Marques](https://github.com/silasmarques), 2026.*
