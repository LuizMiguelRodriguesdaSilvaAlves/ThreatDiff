# ThreatDiff

<div align="center">

**Análise defensiva de diferenças entre versões de software**

![Status](https://img.shields.io/badge/status-V0.4.0%20W.I.P.-orange)
![Foco](https://img.shields.io/badge/foco-Blue%20Team%20%7C%20SOC-blue)
![Linguagem](https://img.shields.io/badge/linguagem-Python-blue)
![Idioma](https://img.shields.io/badge/idioma-Portugu%C3%AAs-green)

</div>

> **Projeto em desenvolvimento.** As versões V0.1.0, V0.2.0 e V0.3.0 estão integradas à main e validadas. A V0.4.0 está em implementação na branch `v0.4.0`; a validação local ainda está pendente.

## 1. Visão geral

O **ThreatDiff** é uma ferramenta defensiva para comparar versões de software e identificar alterações que possam merecer investigação de segurança.

A ferramenta compara uma versão de referência (**baseline**) com uma versão posterior (**candidate**) para descobrir o que foi adicionado, removido ou modificado. A V0.1.0 implementa comparação de diretórios. A V0.2.0 adiciona manifestos JSON reutilizáveis, permitindo armazenar um inventário de referência e compará-lo com versões futuras sem manter a pasta original disponível. A V0.3.0 adiciona inspeção somente leitura de pacotes ZIP, com hashes dos arquivos internos e limites de segurança configuráveis.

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
- Inspecionar pacotes ZIP sem extrair ou executar seu conteúdo.
- Investigar futuramente alterações estruturais em código, funções, imports e dependências.
- Aplicar verificações estáticas e regras determinísticas a arquivos de texto alterados.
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
| V0.2.0 | Baseline Management: manifestos e reutilização de baselines | Integrada e validada |
| V0.3.0 | Package Analysis: análise segura de arquivos ZIP | Integrada e validada |
| V0.4.0 | Static Security Analysis: regras determinísticas | Em desenvolvimento; validação pendente |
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

## 7. V0.3.0 — Package Analysis

A V0.3.0 adiciona inspeção inicial de arquivos ZIP. O comando lê o diretório central, valida os caminhos internos e calcula SHA-256 de cada arquivo regular por fluxo de leitura. **Nenhum conteúdo é extraído para o sistema de arquivos ou executado.**

### Funcionalidades e limites

- Lista arquivos e diretórios presentes no ZIP.
- Calcula SHA-256 e tamanho descompactado de cada arquivo.
- Registra o método de compressão e o tamanho comprimido.
- Rejeita caminhos absolutos, segmentos ponto e ponto-ponto, separadores invertidos, sintaxe de drive/streams e caminhos duplicados ou conflitantes.
- Rejeita links simbólicos, entradas especiais, entradas criptografadas e métodos de compressão não suportados.
- Verifica o limite de quantidade de entradas, incluindo diretórios.
- Verifica o limite de tamanho descompactado declarado antes da leitura e confirma o total real durante a leitura em blocos.
- Gera relatório JSON próprio, gravado atomicamente.

Limites padrão:

| Limite | Padrão |
|---|---:|
| Quantidade máxima de entradas | 10.000 |
| Tamanho descompactado máximo | 1.073.741.824 bytes (1 GiB) |

### Inspecionar um pacote

    threatdiff package inspect --archive ./downloads/example.zip --output ./reports/package.json

Os limites podem ser ajustados em bytes e quantidade de entradas:

    threatdiff package inspect --archive ./downloads/example.zip --output ./reports/package.json --max-entries 5000 --max-uncompressed-size 536870912

O limite de quantidade conta arquivos e diretórios. O limite de tamanho descompactado soma apenas o conteúdo de arquivos regulares. O valor zero é permitido para inspecionar um ZIP vazio ou um pacote sem payload de arquivos.

O relatório inclui metadados do arquivo ZIP, limites aplicados, resumo e entradas ordenadas. Arquivos recebem SHA-256; diretórios são listados sem hash. A inspeção não atesta a legitimidade ou segurança do pacote. A validação do número de entradas acontece depois que a biblioteca padrão interpreta o diretório central do ZIP, portanto esse limite não substitui controles externos de tamanho de arquivo e isolamento.

## 8. V0.4.0 — Static Security Analysis

A V0.4.0 inicia a análise determinística do conteúdo de arquivos textuais alterados entre uma baseline e uma candidate. O motor compara as duas árvores, examina apenas arquivos adicionados ou modificados que tenham extensões suportadas e procura indicadores definidos por regras locais. Nenhum arquivo é executado.

### Escopo inicial

- Regras identificadas por ID, título, severidade e justificativa.
- Indicadores via `eval()` e `exec()` em Python, subprocesso com `shell=True`, combinação de download remoto com execução PowerShell e download direcionado a `sh/bash`.
- Comparação das ocorrências na baseline e na candidate: correspondências já existentes não são repetidas como novos achados, exceto quando sua quantidade aumenta.
- Apenas texto UTF-8 em uma lista de extensões conhecida; arquivos não suportados, binários, não UTF-8 ou maiores que 1 MiB são registrados em `skipped_files`.
- Evidências com caminho, linha e trecho do conteúdo correspondente à regra.

### Executar a análise

    threatdiff analyze --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/static-analysis.json

O limite por arquivo pode ser ajustado:

    threatdiff analyze --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/static-analysis.json --max-file-size-bytes 2097152

### Interpretação dos resultados

- **Mudança (`change`):** diferença observada entre os arquivos da baseline e da candidate.
- **Anomalia (`anomaly`):** ocorrência nova que corresponde a uma regra determinística.
- **Ameaça (`threat`):** não é determinada pelo ThreatDiff; exige investigação humana e contexto adicional.

As regras são indicadores para triagem, não um mecanismo de veredito. A implementação inicial usa correspondência por linha e não substitui análise sintática, análise semântica, sandbox ou revisão do analista. O relatório JSON utiliza `static_analysis_schema_version 1.0` e é gravado atomicamente.

## 9. Instalação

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

## 10. Utilização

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

## 11. Formato dos relatórios

O relatório JSON de comparação continua usando schema_version 1.0. O campo changes lista apenas arquivos adicionados, removidos ou modificados; a quantidade de arquivos inalterados aparece no resumo.

A inspeção de pacotes usa package_report_schema_version 1.0. O relatório contém metadados do ZIP, limites aplicados, resumo e entradas ordenadas. Cada arquivo possui hash SHA-256, tamanho descompactado, tamanho comprimido e método de compressão. Diretórios são listados com hash e compressão nulos.

A análise estática usa static_analysis_schema_version 1.0. O relatório contém as regras aplicadas, mudanças observadas, achados com evidências, arquivos ignorados e contagens por severidade. Cada achado inclui o identificador da regra, severidade, caminho, linha, trecho de evidência e indicação de que a ameaça não foi determinada automaticamente.

## 12. Testes

Execute a suíte automatizada com:

    python -m pytest -v

A V0.1.0 e a V0.2.0 foram validadas no Windows e no Ubuntu via WSL2. Na V0.2.0, a suíte automatizada apresentou os seguintes resultados:

| Ambiente | Python | pytest | Aprovados | Ignorados | Falhas |
|---|---:|---:|---:|---:|---:|
| Windows | 3.14.7 | 9.2.0 | 42 | 2 | 0 |
| Ubuntu via WSL2 | 3.14.4 | 9.2.0 | 44 | 0 | 0 |

No Windows, os testes de links simbólicos e de criação de nomes contendo dois-pontos foram ignorados por limitações do ambiente. Ambos passaram no Ubuntu via WSL2. Os testes manuais de criação e validação de manifesto, comparação tradicional, comparação por manifesto sem a pasta original, JSON corrompido, Path Traversal e proteção dos diretórios de entrada foram aprovados nos dois ambientes. No Windows, o teste de Path Traversal foi repetido com JSON UTF-8 sem BOM para garantir que a rejeição ocorreu pela validação do caminho.

### Validação registrada da V0.3.0

| Ambiente | Python | pytest | Aprovados | Ignorados | Falhas |
|---|---:|---:|---:|---:|---:|
| Windows | 3.14.7 | 9.2.0 | 71 | 2 | 0 |
| Ubuntu via WSL2 | 3.14.4 | 9.2.0 | 73 | 0 | 0 |

No Windows, os dois testes ignorados dependem de limitações do ambiente. Em ambos os ambientes, a suíte apresentou um aviso esperado do teste que cria entradas ZIP duplicadas. Os testes manuais cobriram ZIP válido e vazio, limites de entradas e tamanho descompactado, limites exatos, caminhos inseguros, duplicatas, conflitos arquivo/diretório, links simbólicos, arquivos malformados, corrupção de CRC, proteção contra sobrescrita do arquivo de entrada e ausência de execução de conteúdo. O caso de caminho com barra invertida foi validado no Windows após a fixture ser corrigida para alterar diretamente os bytes dos cabeçalhos ZIP; a ferramenta rejeitou a entrada com código de saída 2.

A validação Linux foi executada pelo Ubuntu via WSL2, não em uma instalação Linux independente.

### Validação da V0.4.0

A implementação inicial e os testes automatizados foram adicionados à branch `v0.4.0`. A execução e revisão da suíte no Windows e no Ubuntu via WSL2 permanecem pendentes; os resultados ainda não devem ser considerados validados.

## 13. Estrutura do projeto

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
    │       ├── analysis_report.py
    │       ├── package_report.py
    │       ├── report.py
    │       ├── static_analysis.py
    │       └── zip_inventory.py
    └── tests/
        ├── test_cli.py
        ├── test_comparator.py
        ├── test_hashing.py
        ├── test_inventory.py
        ├── test_manifest.py
        ├── test_manifest_comparator.py
        ├── test_package.py
        ├── test_package_cli.py
        ├── test_static_analysis.py
        └── test_static_analysis_cli.py

## 14. Uso responsável

O ThreatDiff é concebido para fins defensivos, educacionais e de pesquisa em segurança da informação. Analise somente softwares, atualizações e amostras que você tenha autorização para examinar. Arquivos suspeitos devem ser tratados em ambientes controlados e isolados.

---

**ThreatDiff — visibilidade sobre mudanças, evidências para investigação.**
