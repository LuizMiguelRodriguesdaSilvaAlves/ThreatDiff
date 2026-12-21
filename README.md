# ThreatDiff

<div align="center">

**Análise defensiva de diferenças entre versões de software**

![Status](https://img.shields.io/badge/status-V0.2.0%20W.I.P.-orange)
![Foco](https://img.shields.io/badge/foco-Blue%20Team%20%7C%20SOC-blue)
![Linguagem](https://img.shields.io/badge/linguagem-Python-blue)
![Idioma](https://img.shields.io/badge/idioma-Portugu%C3%AAs-green)

</div>

> **Projeto em desenvolvimento.** A V0.1.0 está integrada à main. A implementação da V0.2.0 foi validada no Windows e no Ubuntu via WSL2; sua integração à main aguarda revisão do Pull Request.

## 1. Visão geral

O **ThreatDiff** é uma ferramenta defensiva para comparar versões de software e identificar alterações que possam merecer investigação de segurança.

A ferramenta compara uma versão de referência (**baseline**) com uma versão posterior (**candidate**) para descobrir o que foi adicionado, removido ou modificado. A V0.1.0 implementa comparação de diretórios. A V0.2.0 adiciona manifestos JSON reutilizáveis, permitindo armazenar um inventário de referência e compará-lo com versões futuras sem manter a pasta original disponível.

O ThreatDiff **não classifica automaticamente toda alteração como maliciosa**. Seu propósito é apresentar diferenças, evidências e contexto técnico para apoiar a investigação humana.

## 2. Motivação: SolarWinds Orion e SUNBURST

O principal estudo de caso que motivou o projeto é o comprometimento da cadeia de atualização do SolarWinds Orion, associado ao backdoor SUNBURST.

Esse incidente demonstrou que uma atualização distribuída por um canal legítimo pode conter código malicioso quando o processo de desenvolvimento ou compilação é comprometido. O caso reforça a importância de validar integridade, procedência e alterações introduzidas entre versões.

O ThreatDiff pretende oferecer uma camada complementar de visibilidade: registrar quais arquivos mudaram, preservar evidências de integridade e, em versões futuras, destacar alterações que apresentem indicadores técnicos relevantes.

A comparação entre versões não substitui controles de segurança de CI/CD, assinatura de código, inventário de componentes, isolamento de ambientes de build ou validação da origem dos pacotes.

## 3. Objetivos e princípios

- Comparar versões de software por meio de inventários de arquivos e hashes criptográficos.
- Identificar arquivos adicionados, removidos, modificados e inalterados.
- Exportar e reutilizar manifestos de baseline.
- Investigar futuramente alterações estruturais em código, funções, imports e dependências.
- Aplicar verificações estáticas e regras determinísticas.
- Organizar evidências técnicas e explicações rastreáveis.
- Contextualizar achados com referências como MITRE ATT&CK e OWASP.
- Avaliar IA local por meio do Ollama para apoiar a interpretação, sem substituir a decisão humana.
- Evoluir para uma experiência de análise voltada a Blue Team e SOC.

Princípios de análise:

- **Mudança não significa ameaça:** diferenças são fatos observados, não vereditos.
- **Decisão humana:** o ThreatDiff apoia a triagem; não substitui o analista.
- **Evidências rastreáveis:** resultados apontam arquivos, hashes e elementos que sustentam cada observação.
- **Integridade independente de IA:** comparação e verificações determinísticas funcionam sem Ollama.
- **Conteúdo não confiável:** arquivos e textos analisados são dados, nunca instruções para componentes de IA.
- **Sem execução de amostras:** o motor de comparação não executa os arquivos examinados.

## 4. Estado das versões

| Versão | Entrega | Estado |
|---|---|---|
| V0.1.0 | Core Diff Engine: inventário, SHA-256, comparação de pastas e relatório JSON | Integrada e validada |
| V0.2.0 | Baseline Management: manifestos e reutilização de baselines | Validada nos dois ambientes; aguardando merge |
| V0.3.0 | Package Analysis: análise segura de arquivos ZIP | Planejada |
| V0.4.0 | Static Security Analysis: regras determinísticas | Planejada |
| V0.5.0 | Structural Analysis: funções, imports e dependências | Planejada |
| V0.6.0 | Threat Intelligence: contextualização MITRE ATT&CK e OWASP | Planejada |
| V0.7.0 | AI Threat Analysis: integração opcional com Ollama | Planejada |
| V0.8.0 | API e Persistência: Node.js e SQLite | Planejada |
| V0.9.0 | SOC Dashboard: interface React | Planejada |
| V1.0.0 | Stable Release | Planejada |

### Validação registrada da V0.1.0

| Ambiente | Python | pytest | Aprovados | Ignorados | Falhas |
|---|---:|---:|---:|---:|---:|
| Windows | 3.14.7 | 9.2.0 | 11 | 1 | 0 |
| Ubuntu via WSL2 | 3.14.4 | 9.2.0 | 12 | 0 | 0 |

No Windows, o teste de links simbólicos foi ignorado porque o ambiente utilizado não permitiu sua criação sem privilégios adicionais. No Ubuntu via WSL2, esse mesmo teste foi executado e aprovado. A validação registrada não representa teste em uma instalação Linux independente.

## 5. V0.1.0 — Core Diff Engine

A primeira versão implementa um motor local em Python para comparação de duas árvores de diretórios.

- Inventário recursivo de arquivos regulares.
- SHA-256 calculado em blocos, sem carregar arquivos inteiros na memória.
- Comparação por caminho relativo e conteúdo.
- Classificação added, removed, modified e unchanged.
- Resumo no terminal.
- Relatório JSON versionado (schema_version 1.0).
- Tratamento de erros sem apresentar inventários parciais como resultados completos.
- Links simbólicos não são seguidos durante o inventário.

## 6. V0.2.0 — Baseline Management

A V0.2.0 adiciona a capacidade de criar, validar e reutilizar manifestos JSON de baseline.

### Funcionalidades

- Geração de manifesto a partir de um diretório.
- Metadados opcionais informados pelo operador: nome, versão, fornecedor e origem.
- Inventário com caminhos relativos, SHA-256 e tamanho de cada arquivo.
- Validação de versão de esquema, algoritmo, timestamp, estrutura, hashes, tamanhos, caminhos, duplicatas e contagem de arquivos.
- Comparação de manifesto importado com um diretório candidate.
- Preservação da comparação tradicional entre dois diretórios.
- Gravação atômica de manifestos e relatórios.

### Esquema do manifesto

A especificação formal está em docs/manifest.schema.json.

Exemplo ilustrativo:

    {
      "tool": "ThreatDiff",
      "manifest_schema_version": "1.0",
      "generated_at": "2026-12-20T12:00:00Z",
      "metadata": {
        "name": "Example App",
        "version": "1.0",
        "vendor": "Example Vendor",
        "source": "Operator supplied"
      },
      "inventory": {
        "algorithm": "sha256",
        "total_files": 1,
        "files": [
          {
            "path": "bin/example.dll",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "size_bytes": 4096
          }
        ]
      }
    }

Os valores são fictícios. Campos de metadados são declarações do operador e não são verificados independentemente.

### Modelo de confiança

A validação confirma a estrutura e a consistência interna do manifesto, mas **não autentica sua origem**. Um manifesto pode ser alterado e ter seus hashes recalculados. SHA-256 permite comparar igualdade de conteúdo; não prova legitimidade, autoria ou segurança do software.

A confiança na baseline depende da procedência da versão de referência e da proteção externa do manifesto. Não há assinatura digital nesta versão.

## 7. Instalação

Requisitos: Python 3.11 ou superior.

Crie e ative um ambiente virtual:

**Windows PowerShell**

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    python -m pip install -e ".[dev]"

**Linux / macOS**

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -e ".[dev]"

## 8. Utilização

### Criar um manifesto de baseline

    threatdiff baseline create --source ./software/v1.0 --output ./baselines/v1.0.json --name "Example App" --version "1.0" --vendor "Example Vendor" --origin "Operator supplied"

Os parâmetros --name, --version, --vendor e --origin são opcionais. O destino do manifesto deve ficar fora do diretório de origem.

### Validar um manifesto

    threatdiff baseline validate --manifest ./baselines/v1.0.json

A validação é estrutural e não substitui a verificação de procedência da baseline.

### Comparar manifesto com nova versão

    threatdiff compare --baseline-manifest ./baselines/v1.0.json --candidate ./software/v1.1 --output ./reports/v1.1.json

O manifesto deve ficar fora da árvore candidate, e o relatório deve ser gravado fora da árvore analisada.

### Comparação tradicional entre diretórios

A forma de utilização da V0.1.0 continua disponível:

    threatdiff compare --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/comparison.json

Também é possível executar pelo módulo Python:

    python -m threatdiff compare --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/comparison.json

## 9. Formato do relatório

O relatório JSON de comparação continua usando schema_version 1.0. O campo changes lista apenas arquivos adicionados, removidos ou modificados; a quantidade de arquivos inalterados aparece no resumo.

Exemplo ilustrativo:

    {
      "tool": "ThreatDiff",
      "schema_version": "1.0",
      "generated_at": "2026-12-20T12:00:00Z",
      "baseline": {
        "name": "v1.0"
      },
      "candidate": {
        "name": "v1.1"
      },
      "complete": true,
      "summary": {
        "added": 1,
        "removed": 1,
        "modified": 1,
        "unchanged": 142
      },
      "changes": [
        {
          "path": "bin/updated.dll",
          "status": "modified",
          "baseline_sha256": "hash-anterior",
          "candidate_sha256": "hash-atual",
          "baseline_size_bytes": 1200,
          "candidate_size_bytes": 1280
        }
      ]
    }

Os valores acima são fictícios. Caminhos absolutos locais não são incluídos no relatório.

## 10. Testes

Execute a suíte automatizada com:

    python -m pytest -v

A V0.1.0 e a V0.2.0 foram validadas no Windows e no Ubuntu via WSL2. Na V0.2.0, a suíte automatizada apresentou os seguintes resultados:

| Ambiente | Python | pytest | Aprovados | Ignorados | Falhas |
|---|---:|---:|---:|---:|---:|
| Windows | 3.14.7 | 9.2.0 | 42 | 2 | 0 |
| Ubuntu via WSL2 | 3.14.4 | 9.2.0 | 44 | 0 | 0 |

No Windows, os testes de links simbólicos e de criação de nomes contendo `:` foram ignorados por limitações do ambiente. Ambos passaram no Ubuntu via WSL2. Os testes manuais de criação e validação de manifesto, comparação tradicional, comparação por manifesto sem a pasta original, JSON corrompido, Path Traversal e proteção dos diretórios de entrada foram aprovados nos dois ambientes. No Windows, o teste de Path Traversal foi repetido com JSON UTF-8 sem BOM para garantir que a rejeição ocorreu pela validação do caminho.

A validação Linux foi executada pelo Ubuntu via WSL2, não em uma instalação Linux independente. A integração da V0.2.0 à `main` aguarda revisão do Pull Request.

## 11. Estrutura do projeto

    ThreatDiff/
    ├── README.md
    ├── pyproject.toml
    ├── docs/
    │   ├── ARCHITECTURE.md
    │   ├── ROADMAP.md
    │   └── manifest.schema.json
    ├── src/
    │   └── threatdiff/
    │       ├── __init__.py
    │       ├── __main__.py
    │       ├── cli.py
    │       ├── comparator.py
    │       ├── exceptions.py
    │       ├── hashing.py
    │       ├── inventory.py
    │       ├── manifest.py
    │       ├── manifest_loader.py
    │       ├── models.py
    │       └── report.py
    └── tests/
        ├── test_cli.py
        ├── test_comparator.py
        ├── test_hashing.py
        ├── test_inventory.py
        ├── test_manifest.py
        └── test_manifest_comparator.py

## 12. Uso responsável

O ThreatDiff é concebido para fins defensivos, educacionais e de pesquisa em segurança da informação. Analise somente softwares, atualizações e amostras que você tenha autorização para examinar. Arquivos suspeitos devem ser tratados em ambientes controlados e isolados.

---

**ThreatDiff — visibilidade sobre mudanças, evidências para investigação.**
