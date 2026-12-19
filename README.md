# ThreatDiff

<div align="center">

**Análise defensiva de diferenças entre versões de software**

![Status](https://img.shields.io/badge/status-V0.1.0%20W.I.P.-orange)
![Foco](https://img.shields.io/badge/foco-Blue%20Team%20%7C%20SOC-blue)
![Linguagem](https://img.shields.io/badge/linguagem-Python-blue)
![Idioma](https://img.shields.io/badge/idioma-Portugu%C3%AAs-green)

</div>

> **Projeto em desenvolvimento.** A branch v0.1.0 contém a fundação inicial do motor de comparação. A suíte automatizada foi executada no ambiente Windows, com 11 testes aprovados, 1 ignorado por limitação de privilégios e nenhuma falha. A validação multiplataforma ainda está pendente.

## 1. Visão geral

O **ThreatDiff** é uma ferramenta defensiva para comparar versões de software e identificar alterações que possam merecer investigação de segurança.

A ideia central é comparar uma versão de referência conhecida (**baseline**) com uma versão posterior (**candidate**) para descobrir o que foi adicionado, removido ou modificado. A ferramenta pretende evoluir de análise de integridade e comparação estrutural para verificações estáticas, contextualização de ameaças e apoio à triagem SOC.

O ThreatDiff **não classifica automaticamente toda alteração como maliciosa**. Seu propósito é apresentar diferenças, evidências e contexto técnico para apoiar a investigação humana.

## 2. Motivação: SolarWinds Orion e SUNBURST

O principal estudo de caso que motivou o projeto é o comprometimento da cadeia de atualização do SolarWinds Orion, associado ao backdoor SUNBURST.

Esse incidente demonstrou que uma atualização distribuída por um canal legítimo pode conter código malicioso quando o processo de desenvolvimento ou compilação é comprometido. O caso reforça a importância de validar integridade, procedência e alterações introduzidas entre versões.

O ThreatDiff pretende oferecer uma camada complementar de visibilidade: registrar quais arquivos mudaram, preservar evidências de integridade e, em versões futuras, destacar alterações que apresentem indicadores técnicos relevantes.

A comparação entre versões não substitui controles de segurança de CI/CD, assinatura de código, inventário de componentes, isolamento de ambientes de build ou validação da origem dos pacotes.

## 3. Objetivos

- Comparar uma versão de referência com uma versão posterior.
- Calcular hashes criptográficos, inicialmente SHA-256.
- Identificar arquivos adicionados, removidos, modificados e inalterados.
- Investigar futuramente alterações estruturais em código, funções, imports e dependências.
- Aplicar verificações estáticas e regras determinísticas.
- Organizar evidências técnicas e explicações rastreáveis.
- Contextualizar achados com referências como MITRE ATT&CK e OWASP.
- Avaliar IA local por meio do Ollama para apoiar a interpretação, sem substituir a decisão humana.
- Evoluir para uma experiência de análise voltada a Blue Team e SOC.

## 4. Princípios de análise

- **Mudança não significa ameaça:** diferenças são fatos observados, não vereditos.
- **Decisão humana:** o ThreatDiff apoia a triagem; não substitui o analista.
- **Evidências rastreáveis:** resultados devem apontar arquivos, hashes e elementos que sustentam cada observação.
- **Integridade independente de IA:** comparação e verificações determinísticas devem funcionar sem Ollama.
- **Conteúdo não confiável:** arquivos e textos analisados são dados, nunca instruções para os componentes de IA.
- **Sem execução de amostras:** o motor de comparação não executa os arquivos examinados.

## 5. Estado da V0.1.0

A primeira versão concentra-se no **Core Diff Engine**, um motor local em Python para comparação de duas árvores de diretórios.

### Escopo previsto

- Inventário recursivo de arquivos regulares.
- Cálculo de SHA-256 em blocos, sem carregar arquivos inteiros na memória.
- Comparação por caminho relativo e conteúdo.
- Classificação de arquivos:
  - added — presente somente na candidate;
  - removed — presente somente na baseline;
  - modified — mesmo caminho, conteúdo diferente;
  - unchanged — mesmo caminho e mesmo SHA-256.
- Resumo no terminal.
- Relatório JSON versionado.
- Tratamento de erros sem apresentar inventários parciais como resultados completos.
- Testes automatizados para hashing, inventário, comparação e CLI.

### Fora do escopo da V0.1.0

Análise de ZIP, comparação estrutural de código, regras de detecção, mapeamento MITRE/OWASP, IA, API Node.js, SQLite e dashboard React ficam para versões posteriores.

## 6. Tecnologias e arquitetura

| Componente | Tecnologia | Etapa |
|---|---|---|
| Motor de análise | Python | V0.1.0 |
| Interface inicial | CLI | V0.1.0 |
| Testes | pytest | V0.1.0 |
| Manifestos de baseline | A definir | V0.2.0 |
| Análise de pacotes | Python | V0.3.0 |
| API e orquestração | Node.js | V0.8.0 |
| Persistência | SQLite | V0.8.0 |
| Dashboard | React | V0.9.0 |
| IA local | Ollama | V0.7.0 |

A arquitetura poderá ser ajustada conforme os requisitos e experimentos. A V0.1.0 não depende de serviços externos nem de bibliotecas de runtime de terceiros.

## 7. Estrutura do projeto

```text
ThreatDiff/
├── README.md
├── pyproject.toml
├── .gitignore
├── docs/
│   ├── ARCHITECTURE.md
│   └── ROADMAP.md
├── src/
│   └── threatdiff/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── comparator.py
│       ├── exceptions.py
│       ├── hashing.py
│       ├── inventory.py
│       ├── models.py
│       └── report.py
└── tests/
    ├── test_cli.py
    ├── test_comparator.py
    ├── test_hashing.py
    └── test_inventory.py
```

## 8. Instalação e utilização

Requisitos: Python 3.11 ou superior.

Crie e ative um ambiente virtual:

**Windows PowerShell**
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

**Linux / macOS**
```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Compare duas pastas:

```bash
threatdiff compare --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/comparison.json
```

Também será possível executar a CLI pelo módulo Python:

```bash
python -m threatdiff compare --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/comparison.json
```

O diretório de saída do relatório deve ficar fora das duas árvores comparadas. A implementação ignora links simbólicos durante o inventário, sem segui-los. Esse comportamento ainda precisa de validação prática em um ambiente que permita criar links simbólicos. As raízes de comparação não podem ser iguais nem estar aninhadas.

## 9. Formato do relatório

O relatório JSON utiliza schema_version 1.0. O campo changes lista apenas arquivos adicionados, removidos ou modificados; a quantidade de arquivos inalterados aparece no resumo.

Exemplo ilustrativo:

```json
{
  "tool": "ThreatDiff",
  "schema_version": "1.0",
  "generated_at": "2026-12-13T12:00:00Z",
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
```

Os valores acima são fictícios. Os caminhos completos locais não são incluídos no relatório, apenas os nomes das raízes, para evitar exposição desnecessária de informações do ambiente.

## 10. Testes

Os testes automatizados estão em `tests/` e utilizam pytest.

Execute a suíte com:

```bash
python -m pytest -v
```

### Resultado da validação local

A suíte foi executada no ambiente Windows com Python 3.14.7 e pytest 9.2.0.

| Resultado | Quantidade |
|---|---:|
| Aprovados | 11 |
| Ignorados | 1 |
| Falhas | 0 |
| Total | 12 |

O teste ignorado verifica o tratamento de links simbólicos. Ele não foi executado porque o ambiente Windows utilizado não permitiu sua criação sem privilégios adicionais.

Também foram realizados testes manuais complementares de inventário recursivo e vazio, classificação de alterações, hashing de arquivos grandes, integridade do relatório e tratamento de falhas simuladas de escrita.

**Estado nesta branch:** validação automatizada local concluída sem falhas. A revisão em ambiente Linux/Unix-like e a validação prática de links simbólicos permanecem pendentes.

## 11. Roadmap

| Versão | Entrega planejada |
|---|---|
| V0.1.0 | Core Diff Engine: inventário, SHA-256, comparação de pastas e relatório JSON |
| V0.2.0 | Baseline Management: manifestos e reutilização de baselines |
| V0.3.0 | Package Analysis: análise segura de arquivos ZIP |
| V0.4.0 | Static Security Analysis: regras determinísticas |
| V0.5.0 | Structural Analysis: funções, imports e dependências |
| V0.6.0 | Threat Intelligence: contextualização MITRE ATT&CK e OWASP |
| V0.7.0 | AI Threat Analysis: integração opcional com Ollama |
| V0.8.0 | API e Persistência: Node.js e SQLite |
| V0.9.0 | SOC Dashboard: interface React |
| V1.0.0 | Stable Release: integração, validação e documentação completas |

O roadmap detalhado e o estado dos itens ficam em docs/ROADMAP.md. A arquitetura inicial está documentada em docs/ARCHITECTURE.md.

## 12. Uso responsável

O ThreatDiff é concebido para fins defensivos, educacionais e de pesquisa em segurança da informação. Analise somente softwares, atualizações e amostras que você tenha autorização para examinar. Arquivos suspeitos devem ser tratados em ambientes controlados e isolados.

---

**ThreatDiff — visibilidade sobre mudanças, evidências para investigação.**
