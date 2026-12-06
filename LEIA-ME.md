# Setup do Cursor: AI-agent-detection

Testado em 6 dez 2026 com ruff 0.17.6, mypy 2.4.1, xenon 0.9.3 e pytest 9.2: uma função com
complexidade 9 é barrada pelo ruff (C901) e pelo xenon, e a cobertura abaixo de 85% derruba o pytest.

## Onde cada arquivo vai no repositório

| Arquivo aqui | Caminho no repositório |
| --- | --- |
| rules/00-portao-e-protocolo.mdc | .cursor/rules/00-portao-e-protocolo.mdc |
| rules/10-codigo-python.mdc | .cursor/rules/10-codigo-python.mdc |
| rules/20-dados-features-avaliacao.mdc | .cursor/rules/20-dados-features-avaliacao.mdc |
| rules/30-testes-e-validacao.mdc | .cursor/rules/30-testes-e-validacao.mdc |
| rules/40-reprodutibilidade-e-publicacao.mdc | .cursor/rules/40-reprodutibilidade-e-publicacao.mdc |
| templates/.github/workflows/ci.yml | .github/workflows/ci.yml |
| templates/LICENSE (MIT), CITATION.cff, CHANGELOG.md, ETHICS.md | raiz do repositório (preencha os campos entre < >) |
| templates/docs/data-card.md, model-card.md | docs/ |
| pyproject.toml | pyproject.toml |
| pre-commit-config.yaml | .pre-commit-config.yaml |
| cursorignore.txt | .cursorignore |
| gitignore.txt | acrescentar ao .gitignore |

## Instalação

```
uv sync
uv run pre-commit install
```

## Arquivos que só você escreve

- `docs/FASE_ATUAL.md`: uma linha, por exemplo `F0 Protocolo`.
- `docs/protocol/APPROVED.md`: só quando aprovar o protocolo. Data, versão e commit do `protocolo.md`.
  Enquanto ele não existir, as regras proíbem código em `src/` e `lab/`.

## Primeiro prompt sugerido para o Cursor (fase F0)

> Leia as regras em .cursor/rules. Estamos na F0. Crie só a estrutura de pastas do projeto
> (src/agentdetect com os subpacotes vazios, tests/, configs/, docs/, reports/, data/ com README),
> o arquivo docs/protocol/protocolo.md com o conteúdo que vou colar e docs/features.md vazio.
> Não escreva nenhuma função. Termine com o Relatório para validação.

## Release com DOI

Conecte o repositório ao Zenodo (zenodo.org, GitHub integration) antes da primeira release.
Cada release no GitHub gera um DOI; ponha o DOI no CITATION.cff e no README.
O corpus vai como arquivo separado na mesma entrada do Zenodo.

## Ciclo de validação

1. Peça a tarefa ao Cursor.
2. Copie o "Relatório para validação" que ele gera no fim, e o diff se for pequeno.
3. Cole aqui no projeto. Eu confiro portão, held-out, features proibidas e complexidade.
