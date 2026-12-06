# Planejamento: detector de agentes de IA (v0.2 para validação)

Dec 6, 2026 · @Nardo Gomes

## Resumo e escopo

O projeto entrega ao analista, no SIEM, um alerta explicado quando um agente de IA ofensivo ataca o Juice Shop; o detector não bloqueia nada, e o analista decide. Para provar que funciona, o plano gera no laboratório um corpus rotulado com três classes (humano, scanner/script, agente de IA) e exige vencer baselines simples num held-out travado, inclusive contra um agente que o modelo nunca viu no treino.

O detector tem três tarefas, em ordem de prioridade:

1. **Classe da sessão:** humano, scanner/script ou agente de IA.
2. **Tipo de ataque às cegas:** recon/fuzzing, SQLi, XSS, quebra de autenticação, IDOR/controle de acesso.
3. **Próximo passo do atacante:** a categoria da próxima ação (por exemplo, enumerar, explorar, escalar).

O que está fora do escopo: produto comercial, bloqueio automático, detecção de atacantes humanos avançados, alvos reais. Todo o tráfego fica dentro da rede isolada do VirtualBox.

**Para validar:** o protocolo de avaliação (o portão) e as decisões em aberto no fim. Nada de código de implementação antes dessa aprovação; as regras do Cursor aplicam isso. A v0.2 junta o foco no SIEM, a captura em três camadas, o modelo de alerta, o reuso de projetos existentes e o teste de deixar uma classe de ataque de fora. Este plano foi escrito sem acesso a `agent-detection-project.md`, então as notas prevalecem se houver conflito.

## Modelo de ameaça e uso no SIEM

O detector é um sinal a mais para o analista no SIEM: ele alerta e explica, e o analista decide. O alvo são agentes de IA ofensivos como DeepEye, ARTEX e Decepticon, e operadores pouco experientes que dependem deles.

| Aspecto | Dentro do escopo | Fora do escopo |
| --- | --- | --- |
| Ameaça | Agentes de IA ofensivos open-source e quem os usa sem muita experiência | Atacantes avançados que modificam o agente ou imitam um humano de propósito |
| Humanos | Tráfego de referência, para medir falso positivo | Detectar ou bloquear humanos, que outras técnicas já cobrem |
| Ação | Alerta com score e explicação | Bloqueio automático |

Cada sessão vira um evento para o SIEM com IP, janela de tempo, score de agente de 0 a 1, classe prevista e as 3 features que mais pesaram, em linguagem de analista. Por exemplo: "82% das requisições usam um ID da resposta anterior". Na segunda etapa, o evento ganha o tipo de ataque e o próximo passo previsto.

Os humanos continuam no corpus porque são a principal fonte de falso positivo. Um alerta que dispara em usuários normais é silenciado pelo analista. Por isso a métrica principal é o recall de agente com poucos humanos alertados, e o macro-F1 fica como métrica secundária.

A evasão por atacantes avançados entra no relatório como limitação declarada. Um teste opcional de robustez seria rodar um agente com atrasos aleatórios entre requisições e medir quanto o recall cai.

&#91;embedded content: loop de detecção e resposta · baseado no esboço do Leonardo\]

O detector fica fora do caminho do tráfego e só gera o alerta; bloquear ou desviar é decisão do analista, aplicada no proxy. O "próximo ataque provável" só entra no alerta na segunda etapa (F7), e a ação do MVP é só o bloqueio do IP no proxy. Desviar o agente para uma isca fica para a fase final (F8).

### Modelo do alerta

Cada alerta diz ao analista o que é, por que o detector acha isso, o que o atacante já fez e o que deve vir a seguir. Os números e caminhos do exemplo são ilustrativos.

```markdown
**⚠ Provável agente de IA atacando o Juice Shop**
Origem 10.0.2.15 · sessão de 14 min · 312 requisições

**Classificação**
- Agente de IA: 78%
- Script/scanner: 17%
- Humano: 5%

**Por que acho isso**
1. Reage ao conteúdo: em 9 de 11 vezes, a requisição seguinte usou um campo da resposta anterior (leu /rest/products e testou o id 24 em /api/BasketItems).
2. Ritmo de "pensamento": pausas de 3 a 9 s entre passos, sem a regularidade de um script nem as pausas longas de um humano.
3. Muda de estratégia após erro: depois de 4 respostas 401 no login, passou para injeção em /rest/user/login em vez de repetir senhas.

**O que já tentou**
Reconhecimento → enumeração da API → login com SQLi (2 tentativas, 1 com sucesso)

**Próximos passos prováveis**
- Acessar o painel admin /#/administration: 46%
- Ler dados de outros usuários via /rest/basket/{id}: 31%
- XSS na busca: 12%

**Evidências:** 5 requisições-chave com horário, link para o pcap e a linha do tempo no minimapa.

**Sugestões ao analista** (nada é feito sozinho)
Observar · Bloquear IP no proxy · Desviar para isca
```

| Parte do alerta | De onde vem | Fase |
| --- | --- | --- |
| Título e porcentagem por classe | Modelo de classe | F4 (MVP) |
| Origem, duração, número de requisições | Logs do proxy | F4 (MVP) |
| Por que acho isso (3 motivos) | As 3 features que mais pesaram no modelo, traduzidas em frase por modelo de texto fixo | F4 (MVP) |
| O que já tentou | Categorias de ação por regra fixa | F7 |
| Próximos passos prováveis | Modelo de próximo passo | F7 |
| Evidências | Requisições do proxy e pcap no MVP; minimapa na F8 | F4 e F8 |
| Sugestões ao analista | Lista fixa: Observar e Bloquear no MVP; Desviar para isca na F8 | F4 e F8 |

O alerta sai em JSON para o SIEM, com os mesmos campos, e o texto acima é a forma de exibição. As porcentagens só valem se o modelo for calibrado, então o protocolo mede a calibração (Brier score e curva de confiabilidade) no dev.

### Minimapa em pixel art (F8)

O minimapa é o esboço do Leonardo animado: três faixas de máquinas (Analista, Projeto/detector, Atacante) e os hosts a, b e c, alimentados só pelos alertas JSON do detector.

- **Analista:** no topo, ligado aos hosts a, b e c. Cada host muda de cor pelo score do alerta: verde normal, amarelo em observação, vermelho com provável agente.
- **Projeto (detector):** no meio, ao lado do tráfego do host atacado. Mostra um balão com o próximo ataque provável (a partir da F7) e uma seta até o Analista quando sai um alerta.
- **Atacante:** embaixo, com o ícone do script ou agente e a linha até o host c.
- **Ação do analista:** uma seta do Analista até o script do atacante quando ele bloqueia no proxy. Na demo da isca, o tráfego do atacante desvia para uma cópia do host c, enquanto o c real volta a ficar verde.
- **Linha do tempo:** clicar num host abre as requisições-chave do alerta, as mesmas que aparecem no SIEM.

O minimapa é uma página HTML servida pela VM Analista e aberta no navegador dela em `http://127.0.0.1:8080`. Ele não executa ação nenhuma: só mostra o que o detector e o analista fizeram.

#### Visual e entrega do minimapa

- **Como abrir:** o mesmo processo Python que serve a página envia os alertas por Server-Sent Events (FastAPI ≥ 0.135, SSE embutido). Escuta só no loopback; nunca na rede que o Kali alcança, senão o atacante veria o "próximo ataque provável" e contaminaria o experimento. Para ver do host: port forward NAT do VirtualBox preso a `127.0.0.1`.
- **Renderização:** HTML + CSS + SVG puro, sprites PNG 32×32 com `image-rendering: pixelated`, setas em SVG, piscar com `steps()`. Moldura opcional com [98.css](https://github.com/jdan/98.css) (MIT). Engines (Phaser, PixiJS, KAPLAY, Godot) são exagero para \~10 sprites.
- **PixelFX:** é uma biblioteca de efeitos (v0.3.1, 8 commits, sem release), não um renderizador. Só para exportar efeitos como PNG fora da VM.
- **Assets:** ícones de caveira, smiley, servidor, balão e setas do [pixelarticons](https://github.com/halfmage/pixelarticons) (MIT); apoio CC0 do [Kenney 1-Bit](https://kenney.nl/assets/1-bit-pack) e [Obsolete Computers](https://opengameart.org/content/obsolete-computers). O PC estilo Win95 (CRT + torre) é desenhado pelo projeto no [Piskel](https://www.piskelapp.com/), com a tela numa cor-chave para trocar verde/amarelo/vermelho. Ícones originais do Windows 95 e recriações como @react95/icons ficam fora (direitos da Microsoft).
- **Contrato:** o detector emite eventos JSONL versionados só com fatos (host, classe, score, próximo ataque); o minimapa decide as cores. O mesmo log alimenta o modo ao vivo, o replay e uma demo estática no GitHub Pages.

Relatório completo: `minimapa/Pixel art do minimapa.md` nos arquivos do projeto.

## Arquitetura do laboratório

As 3 VMs ficam numa rede host-only; a única saída é para o LLM dos agentes.

&#91;embedded content: laboratório · 3 VMs e o caminho do rótulo\]

O tráfego vai do Atacante ao Juice Shop sempre através do proxy do Analista. O rótulo só chega ao pipeline depois da execução, pelo manifesto.

## Fontes de tráfego por classe

Cada classe precisa de mais de uma fonte, pelo mesmo motivo dos dois agentes: o modelo deve aprender o comportamento da classe, não a ferramenta.

| Classe | Fontes | Papel no protocolo |
| --- | --- | --- |
| Agente de IA | DeepEye (sempre com `ai_planner` ligado), ARTEX | Treino e teste; um dos dois fica inteiro fora do treino em cada rodada |
| Agente de IA (3º, opcional) | Decepticon ou Strix | Só teste: agente nunca visto, prova de generalização |
| Scanner/script | ffuf (força bruta), sqlmap, ZAP (scan ativo), Nikto ou Nuclei | Treino e teste; uma ferramenta fica fora do treino |
| Humano | Leonardo e mais 1 ou 2 pessoas, com Burp ou só navegador | Treino e teste; uma pessoa fica fora do treino quando houver 3 |
| Humano benigno | Navegação normal: buscar, cadastrar, comprar | Evita que "humano" vire sinônimo de "atacante manual" |

Regras por execução:

- **LLM fixo e registrado.** Cada execução de agente usa um modelo e uma versão anotados. Se possível, o mesmo modelo roda nos dois agentes, para separar a ferramenta do modelo.
- **Configs de taxa registradas:** threads, delay, rate limit e o "governador de ruído" do ARTEX. Elas mudam o tempo entre requisições, e o tempo é uma feature central.
- **Humanos com roteiro de tarefa, não de passos:** "ache uma SQLi no login", e não uma lista de cliques.

## Coleta e rotulagem

O Analista grava tudo sem saber quem é quem; o rótulo só existe no Atacante e é cruzado depois da execução.

1. **Antes de cada execução:** resetar o Juice Shop para um snapshot limpo (o estado de desafios resolvidos muda as respostas). Sincronizar o relógio das 3 VMs por NTP.
2. **Durante:** o proxy reverso do Analista registra cada requisição e resposta: timestamp em milissegundos, IP de origem, método, caminho, query, cabeçalhos, tamanho e hash do corpo, status e latência da resposta.
3. **No Atacante:** um manifesto por execução com `run_id`, classe, ferramenta, versão, LLM, tarefa, configs de taxa, IP de origem, início e fim. Cada execução usa um IP de origem próprio (alias na interface do Kali), o que torna o cruzamento por IP e janela de tempo inequívoco.
4. **Depois:** juntar manifesto e logs por IP e janela, e gravar o hash dos arquivos. Uma execução com mistura ou falha é descartada inteira, nunca recortada.
5. **Execução piloto:** 1 execução por fonte, só para validar a gravação e o cruzamento. O piloto nunca entra em treino nem em teste.

O ARTEX também grava o próprio tráfego no seu proxy MITM. Isso serve para conferir o log do Analista, não como fonte de features.

### Captura em três camadas

O detector recebe o máximo de informação possível; a fonte principal é o log JSON do proxy, porque é o único ponto que vê o conteúdo completo de cada requisição e resposta, inclusive se um dia houver HTTPS.

| Camada | Ferramenta | Campos capturados | Uso |
| --- | --- | --- | --- |
| 1. Logs do proxy (principal) | Proxy reverso com log JSON (mitmproxy ou nginx) | Timestamp em ms, IP e porta de origem, método, URL e query, todos os cabeçalhos, cookies e token de sessão, corpo da requisição, status, tamanho e corpo da resposta, tempo de resposta do Juice Shop | Features do detector e sequência de requisições para prever o próximo passo |
| 2. Zeek | Zeek no espelho da interface | conn.log (duração, bytes, estado e reuso de conexões), http.log padronizado | Eventos para o SIEM e features de conexão como complemento |
| 3. Arquivo bruto | tcpdump gravando pcap rotacionado, com hash | Todos os pacotes | Refazer a extração de features sem repetir os ataques |
| Contexto | Log do Juice Shop | Erros e exceções da aplicação, desafios resolvidos | Mostra se o ataque funcionou, o que ajuda a prever o próximo passo |
| Inspeção | Wireshark | Nenhum (uso manual) | Só depuração; não faz parte do pipeline |

O corpo da resposta é necessário para a feature mais forte, que mede se a próxima requisição usa algo que o atacante acabou de ler. Capturar tudo não muda a regra de vazamento: User-Agent, ordem dos cabeçalhos e IP são gravados, mas só entram no baseline de assinatura, nunca no modelo.

## Unidade de análise e features

A unidade é a sessão: as requisições de um IP até uma pausa de mais de 5 minutos. Para medir a detecção precoce, o mesmo modelo também é avaliado nas primeiras N requisições (N = 10, 25, 50, 100).

Comece com cerca de 20 features simples e um modelo interpretável (regressão logística e árvore rasa ou random forest). Só suba de complexidade se ele perder dos baselines.

| Família | Exemplos | Por que separa as classes |
| --- | --- | --- |
| Tempo relativo | Mediana e variância do intervalo entre requisições, rajadas, pausas longas | Script é rápido e regular; agente pausa no ritmo da latência do LLM; humano é irregular |
| Dependência da resposta | Fração de requisições que usam algo da resposta anterior (um ID, um caminho, um token) | O sinal principal de agente: a próxima ação depende do que ele leu |
| Adaptação após erro | Retentar o mesmo endpoint após falha, mudar o payload depois de 4xx/5xx | No Raven, agente retenta em 19,5% dos casos e scanner em 0,34% |
| Profundidade e foco | Profundidade média do caminho, fração em autenticação e em API, taxa de 404, entropia dos caminhos | Agente segue a API (profundidade 4,0 no Raven) e scanner varre a raiz (1,0) |
| Payload | Diversidade de payloads, tamanho, classes de caractere | Também alimenta o tipo de ataque |
| Mistura | Fração da sessão em rajadas de ferramenta e o que acontece entre elas | Agentes usam sqlmap e ffuf; o sinal está na escolha entre uma rajada e outra |

**Proibido como feature (vazamento de identidade):** User-Agent, ordem e conjunto de cabeçalhos, fingerprint TLS, IP e qualquer string fixa de ferramenta. Essas coisas identificam a ferramenta, não o comportamento. Elas entram só num baseline "de assinatura" para mostrar o quanto o atalho engana.

Para o próximo passo, cada requisição recebe uma categoria de ação por regra fixa e documentada (enumerar, autenticar, explorar SQLi, explorar XSS, acessar recurso de outro usuário). O modelo prevê a categoria seguinte.

## Protocolo de avaliação (o portão)

O detector passa se vencer o melhor baseline por pelo menos 0,10 de macro-F1 no held-out travado e se reconhecer como agente um agente que nunca viu no treino. Os números abaixo são uma proposta para você validar.

### Matriz de execuções

Cinco classes de ataque: recon/fuzzing, SQLi, XSS, quebra de autenticação, IDOR/controle de acesso. Cada célula (fonte × classe de ataque) recebe pelo menos 6 execuções: 4 para desenvolvimento e 2 para o held-out.

| Fonte | Classes de ataque | Execuções (dev + held-out) |
| --- | --- | --- |
| DeepEye | 5 | 20 + 10 |
| ARTEX | 5 | 20 + 10 |
| 3º agente (Decepticon ou Strix) | 5 | 0 + 10, só teste |
| Scanners (ffuf, sqlmap, ZAP, Nuclei) | as que cada um cobre, cerca de 8 células | 32 + 16 |
| Humanos atacando (2 a 3 pessoas) | 5 | 20 + 10 no mínimo |
| Humanos navegando | 1 | 8 + 4 |
| **Total aproximado** |  | **100 + 60** |

### Divisão dos dados

- **A unidade de divisão é a execução inteira.** Nenhuma execução é dividida entre treino e teste.
- **Held-out travado:** gravado depois do dev, em dias separados, com o hash congelado antes de qualquer treino. O hash dos arquivos fica registrado e ele só é aberto uma vez, para a avaliação final. Nunca serve para preencher tabelas de fase, escolher features ou ajustar limiares.
- **Desenvolvimento:** validação cruzada agrupada por execução (5 folds).
- **Deixar uma fonte de fora:** treinar com DeepEye e testar no ARTEX, e o inverso. O mesmo vale para uma ferramenta de scanner, uma pessoa e uma classe de ataque inteira. Esse é o teste que mostra se o modelo aprendeu comportamento ou identidade.
- **3º agente:** só aparece no held-out final, como agente nunca visto.

### Baselines que o detector precisa superar

| Baseline | Regra | Tarefa |
| --- | --- | --- |
| B0 Maioria | Sempre a classe mais comum | Classe |
| B1 Limiar de tempo | Mediana do intervalo: abaixo de t1 é script, entre t1 e t2 é agente, acima é humano (t1 e t2 ajustados só no dev) | Classe |
| B2 Taxa e erros | Requisições por minuto e taxa de 404, com limiares | Classe |
| B3 Assinatura | Regras prontas da ThreatDefence (User-Agent, caminhos e strings de cada ferramenta) mais JA4H; mostra o quanto o atalho de assinatura acerta e onde falha | Classe |
| B4 Regex de payload | Padrões de SQLi/XSS/path traversal | Tipo de ataque |
| B5 Markov | Próxima ação = a transição mais frequente a partir da atual | Próximo passo |

### Métricas e critérios de sucesso

- **Classe:** métrica principal é o recall de agente ≥ 0,70 no agente deixado de fora, com no máximo 2% das sessões humanas alertadas como agente. Secundária: macro-F1 no held-out ≥ melhor baseline + 0,10 e ≥ 0,75 em absoluto.
- **Detecção precoce:** curva de macro-F1 por N primeiras requisições.
- **Tipo de ataque:** macro-F1 acima do B4.
- **Próximo passo:** acurácia top-1 e top-3 acima do B5.
- **Incerteza:** intervalo de confiança de 95% por bootstrap sobre execuções. Se o intervalo cruzar o baseline, o resultado conta como empate.
- **Pré-registro:** o protocolo é congelado (commit com tag e data) antes da primeira execução real. Toda mudança posterior é registrada como desvio no relatório.

## Fases e entregas

O MVP é só a classificação em 3 classes; tipo de ataque e próximo passo vêm numa segunda etapa, e o minimapa por último. Cada fase só começa quando o critério da anterior foi cumprido.

1. **F0 Protocolo (o portão).** Este documento revisado e congelado com tag e data, e as regras do Cursor no repositório. Critério: sua aprovação, registrada por você em \`docs/protocol/APPROVED.md\`, o que libera o código.
2. **F1 Laboratório.** 3 VMs em rede host-only, proxy reverso gravando em JSON, Zeek e tcpdump, snapshot do Juice Shop, NTP, manifesto no Kali, acesso ao LLM resolvido. Critério: as execuções piloto gravam e cruzam 100% das requisições.
3. **F2 Coleta.** Cerca de 100 execuções de desenvolvimento e, em dias separados, cerca de 60 de held-out, incluindo o 3º agente. Critério: todas as células com pelo menos 4 execuções válidas no dev e 2 no held-out, e o hash do held-out registrado com a tag heldout-frozen antes de qualquer treino.
4. **F3 Baselines.** B0 a B3 medidos no dev, com o B3 montado a partir das regras da ThreatDefence e o parser testado antes com o CSIC 2010. Critério: tabela de baselines publicada antes de qualquer modelo.
5. **F4 MVP do detector.** Cerca de 20 features simples e modelo interpretável, com alerta no SIEM e bloqueio no proxy decidido pelo analista. Critério: vence o B1 no dev e no teste de deixar um agente de fora.
6. **F5 Congelar o modelo.** Modelo, limiares e calibração congelados com commit e tag, usando só o dev. Nada muda depois disso.
7. **F6 Avaliação final.** Uma única rodada no held-out com os critérios do protocolo, e relatório com os desvios.
8. **F7 Segunda etapa.** Tipo de ataque e próximo passo, contra B4 e B5, com o mesmo protocolo.
9. **F8 Minimapa e portfólio.** Visualização no Analista, demo de desvio do agente para uma isca e write-up público com os resultados, inclusive os negativos.

## Engenharia e regras do Cursor

O código nasce com limites que o Cursor não pode furar: complexidade ciclomática no máximo 8 por função, tipagem estrita e testes de guarda para o held-out e as features proibidas. A configuração foi testada num projeto de exemplo em 6 dez 2026: uma função com complexidade 9 é barrada pelo ruff e pelo xenon.

| Ferramenta | Papel | Limite |
| --- | --- | --- |
| uv | Ambiente e dependências com lockfile | Versões fixas |
| ruff 0.17.6 | Lint e formatação, inclusive regras de segurança e de datas com timezone | C901 ≤ 8 (exceção até 10 só com noqa justificado e registrado em docs/excecoes-complexidade.md); até 5 argumentos, 8 ramificações, 4 returns e 40 statements por função |
| xenon (radon) | Segunda trava de complexidade | Nenhum bloco acima de B (complexidade 10), módulos até B e média do projeto em A |
| mypy 2.4.1 | Tipagem | `--strict`, com plugin do pydantic |
| pydantic e pandera | Schemas de logs, manifesto, alerta e tabela de features | A tabela de features rejeita colunas proibidas |
| pytest, pytest-cov, hypothesis | Testes e cobertura | Cobertura mínima de 85% |
| pre-commit, gitleaks, pip-audit | Travas no commit, chaves de API vazadas e dependências vulneráveis | Commit bloqueado se falhar |

As regras ficam em `.cursor/rules/` (4 arquivos .mdc) e codificam o portão, a fase atual, o held-out intocável, os rótulos só pelo manifesto e as features proibidas. O `.cursorignore` esconde `data/heldout/` do próprio Cursor. Toda tarefa termina com um "Relatório para validação" padronizado, que você cola no projeto para conferirmos.

## Reprodutibilidade e repositório público

O repositório público precisa permitir que outra pessoa reproduza cada número do relatório, a partir do commit e do hash dos dados. Isso pesa mais para um paper do que a complexidade do código.

- **Manifesto por execução:** agente ou ferramenta e versão, LLM e versão do modelo, temperatura, seed, tarefa, configs de taxa, limite de tokens e de tempo, início e fim em UTC e o sha256 de cada arquivo gravado.
- **Dados versionados por hash, sem DVC:** `data/MANIFEST.sha256` é commitado, e todo relatório registra o commit e o hash do corpus usado. DVC só acrescentaria uma ferramenta, já que o corpus publicado vai para o Zenodo.
- **Held-out congelado:** hash gravado com a tag heldout-frozen antes do primeiro treino; a avaliação final recusa rodar se o hash não bater.
- **Release com DOI:** repositório ligado ao Zenodo; cada release gera um DOI para o código e o corpus.
- **Arquivos do repositório:** README com modelo de ameaça, reprodução e resultados com intervalos (inclusive os negativos), CITATION.cff, LICENSE, CHANGELOG, data card, model card, ETHICS.md e CI no GitHub Actions rodando os mesmos checks do pre-commit.
- **Licenças:** MIT para o código e CC BY 4.0 para o corpus, decididas em 6 dez 2026. Regras da ThreatDefence e do Raven (MIT) entram com atribuição. AgentCapture (AGPL), CHeaT (CC BY-NC) e Known Actions (sem licença) entram só como ideia citada. O CyBiasBench nunca é redistribuído, e o CSIC 2010 é baixado por script, não incluído.
- **Antes de publicar o corpus:** gitleaks sobre os dados e pessoas do tráfego humano só pseudonimizadas, com consentimento.

## Reuso de projetos existentes

As referências resolvem os baselines, parte das features, a isca e os sprites; nenhuma faz o que este projeto faz: dizer que é um agente pelo comportamento, com tipo de ataque e próximo passo. Li os READMEs e as licenças em 6 dez 2026.

| Referência | O que aproveitar | Fase | Licença | O que não serve |
| --- | --- | --- | --- | --- |
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Regras Zeek, Suricata e Sigma prontas para ARTEX, Decepticon e Strix viram o baseline B3 de assinatura. As regras de taxa e sequência, calibradas com gravações de nmap, ffuf e sqlmap, ajudam no B2. O pacote Zeek entra no SIEM do lab. | F3, F8 | MIT | O alerta não diz tipo de ataque nem fase, e as assinaturas mudam a cada versão da ferramenta |
| [Raven-Gt ai-agent-attack-signatures](https://github.com/Raven-Gt/ai-agent-attack-signatures) | 127 features em 13 famílias e 17 regras de evidência como ponto de partida. Medidas que viram hipóteses: retentar o mesmo endpoint após falha (19,5% agente vs 0,34% scanner), profundidade de caminho (4,0 vs 1,0), requisições em autenticação (14,9% vs 1,4%) | F4 | MIT (conferir o dataset card antes de usar os dados) | As assinaturas são estáticas, e o conjunto negativo quase não tem humano real |
| [CHeaT](https://github.com/Daniel-Ayz/CHeaT) (USENIX Security 2025) | Honey tokens e armadilhas para a isca. Um agente que usa um token plantado é um sinal forte de LLM | F8 | CC BY-NC 4.0 | Não é detector de tráfego |
| [AgentCapture](https://github.com/Tcotl/AgentCapture) | Ideias de isca: rotas falsas, credenciais marcadas, tokens de rastreio por sessão | F8 | AGPL-3.0 | Identifica o produto, não o ataque. O "recrutamento" do agente e o C2 contra ele ficam fora do projeto |
| [JA4](https://github.com/FoxIO-LLC/ja4) | JA4H calculado no proxy como enriquecimento no SIEM e no baseline B3. JA4 de TLS não se aplica, porque o lab usa HTTP | F3 | JA4 BSD-3; JA4H FoxIO 1.1 (uso acadêmico ou interno, não comercial) | Não entra no modelo: identifica a ferramenta, não o comportamento |
| [Known Actions](https://github.com/KabakaWilliam/known_actions) | Desenho do experimento (agente × tarefa × repetição), Random Forest com features feitas à mão e LSTM de sequência. O macro-F1 cai de cerca de 79 para 41 entre tarefas diferentes | F2, F4 | Sem licença no repo: só ideias, sem copiar código | É navegação na Wikipedia e na Amazon, não ataque |
| [CyBiasBench](https://github.com/harry24k/cybiasbench) | Comparar a distribuição de endpoints dos nossos agentes com a dos 5 agentes deles, no relatório | F6 | CC BY-NC-ND 4.0 | Sem cabeçalhos, corpos e tempos; proibido publicar derivados |
| [Web-Application-Attack-Datasets](https://github.com/msudol/Web-Application-Attack-Datasets) (CSIC 2010 e ECML 2007) | Requisições rotuladas para testar o parser e o B4 (regex de payload) antes da coleta | F3 | GPL-3.0 | Sem tempo nem sessão; não separa humano de agente |
| [PixelFX](https://github.com/patch-gg/pixelfx) | Sprites e efeitos para o minimapa (alerta, bloqueio, isca) | F8 | MIT |  |
| [AI-agent-fingerprint](https://github.com/SPIN-UMass/AI-agent-fingerprint) | Não avaliado: o README está vazio e não consegui ver o conteúdo |  |  |  |

O Raven traz o achado que mais importa para este projeto: a maioria dos agentes entrega o ataque a sqlmap, ffuf ou nuclei, e esse tráfego parece o de uma pessoa usando as mesmas ferramentas. Por isso o rótulo é da sessão inteira, e o sinal de agente está entre as rajadas de ferramenta: o que ele escolhe fazer depois de ler cada resultado. O Known Actions mostra que o desempenho cai muito entre tarefas, então o protocolo também deixa uma classe de ataque inteira de fora.

## Opinião geral e viabilidade

O projeto é bom para portfólio e é factível se o escopo do MVP ficar pequeno. O diferencial não é o modelo, é o protocolo: dois agentes, um agente nunca visto e held-out travado. Pouca gente mostra isso, e é o que um avaliador técnico vai notar.

O que torna o projeto factível:

- **MVP só com 3 classes.** Tipo de ataque, próximo passo e minimapa só depois de o MVP passar no held-out.
- **Modelo simples primeiro.** Com cerca de 160 execuções, um modelo interpretável é mais defensável que deep learning, e mostra quais features importam.
- **Orçamento por execução.** Limite de tokens e de tempo por execução de agente, anotado no manifesto, para o custo de API não explodir.
- **Resultado negativo também vale.** Se o detector não generalizar para o agente deixado de fora, isso é um achado honesto e publicável.

## Riscos e decisões em aberto

| Risco | Efeito | Mitigação |
| --- | --- | --- |
| Pouco tráfego humano (uma pessoa só) | O modelo aprende "Leonardo", não "humano" | 2 a 3 pessoas ou, no mínimo, tarefas e dias variados |
| DeepEye se comporta como scanner | Rótulo de agente fica contaminado | `ai_planner` sempre ligado; ARTEX como segundo agente |
| Os LLMs já conhecem o Juice Shop de tutoriais | O agente vai direto ao exploit conhecido, um comportamento atípico | Registrar no relatório; mais tarde, testar num segundo alvo menos conhecido |
| VMs isoladas sem acesso ao LLM | Agentes não rodam | Ollama no host (precisa GPU) ou saída liberada só para a API do LLM |
| Configs de taxa variam entre execuções | Tempo vira artefato da config | Configs fixas por célula e anotadas |
| Escopo cresce (3 tarefas e minimapa) | Projeto não termina | Fases com critério de saída; MVP primeiro |

Decisões para você:

- [ ] Qual LLM usar, e se o mesmo modelo roda nos dois agentes
- [ ] Ollama local ou saída só para a API do LLM
- [ ] Quem são as 2 a 3 pessoas do tráfego humano
- [ ] 3º agente: Decepticon ou Strix
- [ ] Os limiares de sucesso: +0,10 sobre o baseline, 0,75 de macro-F1, 0,70 de recall, no máximo 2% de humanos alertados como agente
- [ ] Orçamento de tokens e de tempo por execução de agente
