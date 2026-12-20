# ThreatDiff — Arquitetura inicial

## 1. Objetivo da V0.1.0

A primeira versão implementa um motor local e independente para comparar duas árvores de diretórios:

- **Baseline:** versão de referência indicada pelo operador.
- **Candidate:** versão que será comparada com a referência.

O motor identifica diferenças de conteúdo usando caminhos relativos e hashes SHA-256. Ele não determina se uma alteração é maliciosa.

## 2. Fluxo

1. A CLI valida os diretórios de entrada e o destino do relatório.
2. O inventário percorre cada árvore sem seguir links simbólicos.
3. Cada arquivo regular é lido em blocos e recebe um hash SHA-256.
4. O comparador cruza os caminhos relativos dos inventários.
5. Cada caminho é classificado como added, removed, modified ou unchanged.
6. A CLI apresenta um resumo e o gerador grava um relatório JSON.

## 3. Módulos

| Módulo | Responsabilidade |
|---|---|
| cli.py | Argumentos e apresentação do resultado |
| inventory.py | Descoberta recursiva de arquivos |
| hashing.py | Hash SHA-256 em blocos |
| comparator.py | Classificação das diferenças |
| models.py | Modelos imutáveis de dados |
| report.py | Serialização e gravação atômica do JSON |
| exceptions.py | Exceções esperadas do domínio |

## 4. Decisões e limites

- O runtime não possui dependências de terceiros.
- Python 3.11 ou superior é necessário.
- A comparação é baseada em conteúdo, não em data de modificação.
- Caminhos no relatório usam separadores /.
- Links simbólicos e arquivos que não sejam regulares são ignorados; raízes simbólicas são rejeitadas.
- Diretórios baseline e candidate não podem ser iguais nem um estar dentro do outro.
- Qualquer erro de inventário ou hashing interrompe a comparação. Não é gerado um relatório marcado como completo a partir de uma leitura parcial.
- O relatório lista somente arquivos alterados; a quantidade de arquivos inalterados permanece no resumo.
- O relatório registra apenas os nomes das raízes, evitando expor caminhos absolutos locais.
- O destino do relatório deve ficar fora das árvores analisadas.

## 5. Esquema do relatório

O relatório usa schema_version 1.0 e contém:

- tool: nome da ferramenta.
- generated_at: instante UTC em ISO 8601.
- baseline e candidate: nomes das raízes analisadas.
- complete: indica se a comparação terminou integralmente.
- summary: contagens de cada classificação.
- changes: lista de arquivos adicionados, removidos ou modificados, com hashes e tamanhos disponíveis.

Para arquivos adicionados, os dados da baseline são null. Para arquivos removidos, os dados da candidate são null.

## 6. Garantias que não são fornecidas

Um hash SHA-256 igual indica que os bytes comparados são iguais; não prova que o software é legítimo ou seguro. Um hash diferente indica alteração de conteúdo; não prova intenção maliciosa. A confiança na baseline depende da procedência da versão de referência e deverá ser tratada em uma etapa posterior de gerenciamento de baseline.

A V0.1.0 não executa arquivos analisados, não extrai pacotes e não utiliza IA.
