# ThreatDiff — Arquitetura

## 1. Objetivo

O ThreatDiff compara versões de software por meio de inventários de arquivos e hashes SHA-256. Ele identifica diferenças observáveis e fornece evidências para investigação; não determina automaticamente se uma alteração é maliciosa.

A arquitetura evolui em etapas:

- **V0.1.0:** comparação local entre duas árvores de diretórios.
- **V0.2.0:** criação, validação, exportação, importação e reutilização de manifestos de baseline.

## 2. Fluxo da V0.1.0

1. A CLI valida os diretórios de entrada e o destino do relatório.
2. O inventário percorre cada árvore sem seguir links simbólicos.
3. Cada arquivo regular é lido em blocos e recebe um hash SHA-256.
4. O comparador cruza os caminhos relativos dos inventários.
5. Cada caminho é classificado como added, removed, modified ou unchanged.
6. A CLI apresenta um resumo e o gerador grava um relatório JSON.

## 3. Fluxo da V0.2.0

### Criar uma baseline

1. O operador informa o diretório de origem e o destino do manifesto.
2. O inventário recursivo calcula SHA-256 e tamanho de cada arquivo regular.
3. Metadados opcionais fornecidos pelo operador são associados ao manifesto.
4. O manifesto é serializado em JSON e gravado atomicamente fora do diretório de origem.

### Validar uma baseline

1. O carregador lê o arquivo JSON como dado não confiável.
2. São verificados o formato, os campos obrigatórios, a versão do esquema e o algoritmo.
3. São validados timestamps, metadados, hashes, tamanhos, caminhos, ordenação, duplicatas e total de arquivos.
4. Um manifesto estruturalmente válido pode ser usado como inventário de referência.

### Comparar uma baseline importada

1. O manifesto é carregado e validado.
2. O diretório candidate é inventariado normalmente.
3. O comparador recebe os dois inventários, independentemente de sua origem.
4. A mesma lógica determinística classifica as diferenças.
5. O relatório JSON existente é gerado sem alteração de esquema.

## 4. Módulos

| Módulo | Responsabilidade |
|---|---|
| cli.py | Argumentos e apresentação do resultado |
| inventory.py | Descoberta recursiva de arquivos |
| hashing.py | Hash SHA-256 em blocos |
| comparator.py | Comparação reutilizável de inventários e diretórios |
| models.py | Modelos imutáveis de dados, resultados e manifestos |
| manifest.py | Criação, serialização e gravação atômica de manifestos |
| manifest_loader.py | Leitura e validação estrutural de manifestos |
| report.py | Serialização e gravação atômica do relatório JSON |
| exceptions.py | Exceções esperadas do domínio |

## 5. Esquema do manifesto

O esquema formal está em docs/manifest.schema.json. A versão inicial usa manifest_schema_version igual a 1.0.

Estrutura conceitual:

- tool: deve ser ThreatDiff.
- manifest_schema_version: versão do esquema do manifesto.
- generated_at: timestamp ISO 8601 com fuso UTC.
- metadata: name, version, vendor e source; todos fornecidos pelo operador e opcionais (string ou null).
- inventory.algorithm: atualmente somente sha256.
- inventory.total_files: quantidade de registros.
- inventory.files: lista ordenada por caminho relativo POSIX; cada registro contém path, sha256 e size_bytes.

O carregador também aplica regras que complementam o JSON Schema: rejeita chaves JSON duplicadas, caminhos absolutos, segmentos . ou .., separadores invertidos, sintaxe de drive/stream do Windows, caminhos duplicados ou fora de ordem, hashes malformados, tamanhos negativos e divergência na contagem de arquivos. Campos desconhecidos são rejeitados para evitar interpretação silenciosa de dados incompatíveis.

A validação é estrutural e de consistência interna. Ela não recalcula os hashes sem os arquivos de origem e não autentica o criador ou a procedência do manifesto.

## 6. Decisões e limites

- O runtime não possui dependências de terceiros.
- Python 3.11 ou superior é necessário.
- A comparação é baseada em conteúdo, não em data de modificação.
- Caminhos no inventário e nos relatórios usam separadores /.
- Links simbólicos e arquivos que não sejam regulares são ignorados no inventário; raízes simbólicas são rejeitadas.
- Diretórios baseline e candidate da comparação tradicional não podem ser iguais nem um estar dentro do outro.
- Qualquer erro de inventário ou hashing interrompe a comparação. Não é produzido um relatório completo com inventário parcial.
- O relatório lista somente arquivos alterados; a quantidade de arquivos inalterados permanece no resumo.
- O relatório registra apenas os nomes das raízes, evitando expor caminhos absolutos locais.
- Manifestos e relatórios são gravados atomicamente.
- O destino do manifesto deve ficar fora da árvore de origem; o manifesto usado na comparação deve ficar fora da árvore candidate; o relatório deve ficar fora das árvores analisadas.
- O ThreatDiff não extrai nem executa os arquivos analisados.

## 7. Interfaces de linha de comando

Criar um manifesto:

    threatdiff baseline create --source ./software/v1.0 --output ./baselines/v1.0.json --name "Example App" --version "1.0"

Validar um manifesto:

    threatdiff baseline validate --manifest ./baselines/v1.0.json

Comparar manifesto com candidate:

    threatdiff compare --baseline-manifest ./baselines/v1.0.json --candidate ./software/v1.1 --output ./reports/v1.1.json

A comparação tradicional continua compatível:

    threatdiff compare --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/comparison.json

O campo --origin e os demais metadados são declarações do operador. A ferramenta não consulta nem verifica independentemente essas declarações.

## 8. Esquema do relatório

O relatório de comparação continua usando schema_version 1.0 e contém:

- tool: nome da ferramenta.
- generated_at: instante UTC em ISO 8601.
- baseline e candidate: nomes das raízes ou identificadores de apresentação.
- complete: indica se a comparação terminou integralmente.
- summary: contagens de cada classificação.
- changes: arquivos adicionados, removidos ou modificados, com hashes e tamanhos disponíveis.

Para arquivos adicionados, os dados da baseline são null. Para arquivos removidos, os dados da candidate são null.

## 9. Modelo de confiança

Um hash SHA-256 igual indica que os bytes comparados são iguais; não prova que o software é legítimo ou seguro. Um hash diferente indica alteração de conteúdo; não prova intenção maliciosa.

Um manifesto estruturalmente válido pode ter sido criado ou alterado por qualquer pessoa. Como não há assinatura digital nesta versão, a validação não prova autoria, integridade criptográfica do próprio arquivo ou legitimidade da origem. O operador deve obter a baseline de uma fonte confiável e proteger o manifesto por controles externos apropriados.

As diferenças são observações técnicas, não vereditos automáticos. A decisão final permanece com o analista.
