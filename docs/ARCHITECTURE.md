# ThreatDiff — Arquitetura

## 1. Objetivo

O ThreatDiff compara versões de software por meio de inventários de arquivos e hashes SHA-256. Ele identifica diferenças observáveis e fornece evidências para investigação; não determina automaticamente se uma alteração é maliciosa.

A arquitetura evolui em etapas:

- **V0.1.0:** comparação local entre duas árvores de diretórios.
- **V0.2.0:** criação, validação, exportação, importação e reutilização de manifestos de baseline.
- **V0.3.0:** inspeção somente leitura de arquivos ZIP, com limites configuráveis e validação de caminhos internos.
- **V0.4.0:** análise estática determinística de arquivos textuais alterados, com achados e evidências.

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

## 4. Fluxo da V0.3.0

### Inspecionar um pacote ZIP

1. O operador informa o arquivo ZIP, o destino do relatório e os limites máximos de entradas e bytes descompactados.
2. A CLI rejeita raízes simbólicas e impede que o relatório sobrescreva o próprio arquivo ZIP.
3. A biblioteca padrão interpreta o diretório central e a ferramenta conta todas as entradas, incluindo diretórios.
4. Cada caminho é validado como relativo e normalizado, usando separadores POSIX. Caminhos absolutos, segmentos vazios, ponto e ponto-ponto, separadores invertidos, sintaxe de drive/streams, duplicatas e conflitos arquivo/diretório são rejeitados.
5. Links simbólicos, arquivos especiais, entradas criptografadas e métodos de compressão não suportados são rejeitados.
6. O tamanho descompactado declarado é somado e comparado ao limite antes da leitura dos dados.
7. Cada arquivo regular é lido em blocos, sem ser extraído; o SHA-256 e o tamanho real são calculados. O limite é conferido novamente durante a leitura, e a biblioteca verifica o CRC da entrada ao atingir seu fim.
8. O relatório JSON versionado é gravado atomicamente.

### Limites e semântica

- Padrão: no máximo 10.000 entradas e 1.073.741.824 bytes (1 GiB) de conteúdo descompactado.
- A quantidade de entradas inclui arquivos e diretórios explícitos presentes no ZIP.
- O limite de tamanho soma apenas o conteúdo dos arquivos regulares; diretórios não contribuem para esse total.
- Os limites podem ser reduzidos ou ampliados no comando package inspect; valores zero são permitidos. Valores negativos e booleanos são inválidos na API Python.
- O total declarado é verificado antes da descompressão. O total real também é contado em blocos, reduzindo dependência de metadados não confiáveis.
- O limite de entradas é aplicado depois que zipfile interpreta o diretório central. Ele limita a análise das entradas, mas não impede que a própria biblioteca leia metadados do diretório central.
- O fluxo não escreve conteúdo do ZIP no disco e nunca executa scripts, binários ou comandos encontrados.
- Diretórios são relatados sem hash; arquivos regulares incluem SHA-256, tamanho e método de compressão.

## 5. Fluxo da V0.4.0

### Analisar alterações em arquivos textuais

1. O operador informa os diretórios baseline e candidate, além do destino do relatório e do limite máximo por arquivo.
2. O comparador existente calcula os inventários SHA-256 e identifica arquivos adicionados, removidos e modificados.
3. A análise considera o conteúdo da candidate para arquivos adicionados ou modificados. Arquivos removidos permanecem registrados como mudanças, mas não têm conteúdo candidato para inspecionar.
4. Somente extensões selecionadas são aceitas. O arquivo precisa ser regular, UTF-8, sem bytes NUL e não pode exceder o limite por arquivo (padrão: 1 MiB). Arquivos não elegíveis são registrados com motivo em `skipped_files`.
5. O tamanho e o SHA-256 dos bytes lidos são conferidos com os dados produzidos na comparação. Se o arquivo mudou entre o inventário e a análise, o processo falha em vez de associar evidências a um hash desatualizado.
6. Para arquivos modificados, as ocorrências das regras na baseline são contabilizadas e comparadas com a candidate. Uma ocorrência idêntica já presente na baseline não é reportada novamente; ocorrências adicionais podem gerar achados.
7. Cada regra é determinística e contém ID, título, severidade, justificativa, expressão de correspondência e extensões aplicáveis. A implementação inicial examina linhas individualmente.
8. Correspondências novas são registradas como anomalias, com arquivo, linha, evidência e severidade. O relatório também preserva a lista de mudanças observadas.
9. O relatório JSON versionado é gravado atomicamente. A avaliação de ameaça permanece não determinada e cabe ao analista.

### Regras iniciais

- `TD-EXEC-001`: chamadas a `eval()` nas linguagens selecionadas.
- `TD-EXEC-002`: chamadas ao builtin `exec()` em Python.
- `TD-SHELL-001`: chamadas `subprocess` com `shell=True` em Python.
- `TD-POWERSHELL-001`: combinação em uma linha de download remoto e `Invoke-Expression/IEX`.
- `TD-SHELL-002`: saída de `curl/wget` direcionada a `sh/bash`.

Essas regras indicam padrões que merecem revisão. Correspondências podem ocorrer em comentários, exemplos ou código legítimo e não provam comportamento malicioso.

### Semântica do relatório

- `change`: diferença observada entre baseline e candidate.
- `anomaly`: ocorrência nova identificada por uma regra.
- `threat_assessment`: sempre `not_determined` nesta versão; o mecanismo não declara uma ameaça.

## 6. Módulos

| Módulo | Responsabilidade |
|---|---|
| cli.py | Argumentos e apresentação do resultado |
| inventory.py | Descoberta recursiva de arquivos |
| hashing.py | Hash SHA-256 em blocos |
| zip_inventory.py | Validação de entradas ZIP, limites e hashes dos membros |
| comparator.py | Comparação reutilizável de inventários e diretórios |
| models.py | Modelos imutáveis de dados, resultados e manifestos |
| manifest.py | Criação, serialização e gravação atômica de manifestos |
| manifest_loader.py | Leitura e validação estrutural de manifestos |
| package_report.py | Serialização e gravação atômica do relatório de pacote |
| report.py | Serialização e gravação atômica do relatório de comparação JSON |
| static_analysis.py | Comparação de indicadores determinísticos recém-introduzidos em arquivos textuais |
| analysis_report.py | Serialização e gravação atômica do relatório de análise estática |
| exceptions.py | Exceções esperadas do domínio |

## 7. Esquema do manifesto

O esquema formal está em docs/manifest.schema.json. A versão inicial usa manifest_schema_version igual a 1.0.

Estrutura conceitual:

- tool: deve ser ThreatDiff.
- manifest_schema_version: versão do esquema do manifesto.
- generated_at: timestamp ISO 8601 com fuso UTC.
- metadata: name, version, vendor e source; todos fornecidos pelo operador e opcionais (string ou null).
- inventory.algorithm: atualmente somente sha256.
- inventory.total_files: quantidade de registros.
- inventory.files: lista ordenada por caminho relativo POSIX; cada registro contém path, sha256 e size_bytes.

O carregador também aplica regras que complementam o JSON Schema: rejeita chaves JSON duplicadas, caminhos absolutos, segmentos ponto ou ponto-ponto, separadores invertidos, sintaxe de drive/stream do Windows, caminhos duplicados ou fora de ordem, hashes malformados, tamanhos negativos e divergência na contagem de arquivos. Campos desconhecidos são rejeitados para evitar interpretação silenciosa de dados incompatíveis.

A validação é estrutural e de consistência interna. Ela não recalcula os hashes sem os arquivos de origem e não autentica o criador ou a procedência do manifesto.

## 8. Decisões e limites

- O runtime não possui dependências de terceiros.
- Python 3.11 ou superior é necessário.
- A comparação é baseada em conteúdo, não em data de modificação.
- Caminhos no inventário e nos relatórios usam separadores /.
- Links simbólicos e arquivos que não sejam regulares são ignorados no inventário de diretórios; raízes simbólicas são rejeitadas.
- Diretórios baseline e candidate da comparação tradicional não podem ser iguais nem um estar dentro do outro.
- Qualquer erro de inventário ou hashing interrompe a comparação. Não é produzido um relatório completo com inventário parcial.
- O relatório de comparação lista somente arquivos alterados; a quantidade de arquivos inalterados permanece no resumo.
- O relatório registra apenas os nomes das raízes, evitando expor caminhos absolutos locais.
- Manifestos e relatórios são gravados atomicamente.
- A inspeção ZIP não extrai nem executa conteúdos. A validação de caminhos reduz risco em relação a destinos de extração, mas não implementa extração nem garante que um pacote seja confiável.
- O limite de tamanho descompactado controla o payload de arquivos; não é um limite para o tamanho físico do arquivo ZIP nem para a memória usada pela biblioteca ao interpretar seu diretório central.
- A ferramenta não valida assinatura digital, autoria ou legitimidade da origem do ZIP.
- A análise estática inicial é baseada em regras por linha e em uma lista fixa de extensões; não interpreta ASTs nem fluxo de dados.
- Um indicador encontrado é uma anomalia para triagem, não confirmação de ameaça. Falsos positivos e contextos legítimos são esperados.
- Arquivos textuais fora das extensões suportadas, não UTF-8, binários ou acima do limite configurado são explicitamente listados como ignorados.

## 9. Interfaces de linha de comando

Criar um manifesto:

    threatdiff baseline create --source ./software/v1.0 --output ./baselines/v1.0.json --name "Example App" --version "1.0"

Validar uma baseline:

    threatdiff baseline validate --manifest ./baselines/v1.0.json

Comparar manifesto com candidate:

    threatdiff compare --baseline-manifest ./baselines/v1.0.json --candidate ./software/v1.1 --output ./reports/v1.1.json

A comparação tradicional continua compatível:

    threatdiff compare --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/comparison.json

Inspecionar um ZIP:

    threatdiff package inspect --archive ./downloads/example.zip --output ./reports/package.json

Analisar alterações com regras estáticas:

    threatdiff analyze --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/static-analysis.json

Limitar o tamanho máximo de cada arquivo textual:

    threatdiff analyze --baseline ./software/v1.0 --candidate ./software/v1.1 --output ./reports/static-analysis.json --max-file-size-bytes 2097152

Personalizar limites (bytes descompactados e quantidade total de entradas):

    threatdiff package inspect --archive ./downloads/example.zip --output ./reports/package.json --max-entries 5000 --max-uncompressed-size 536870912

Os metadados de baseline são declarações do operador. A inspeção ZIP fornece evidências de conteúdo, mas não autentica a origem do pacote.

## 10. Esquemas dos relatórios

O relatório de comparação continua usando schema_version 1.0 e contém:

- tool: nome da ferramenta.
- generated_at: instante UTC em ISO 8601.
- baseline e candidate: nomes das raízes ou identificadores de apresentação.
- complete: indica se a comparação terminou integralmente.
- summary: contagens de cada classificação.
- changes: arquivos adicionados, removidos ou modificados, com hashes e tamanhos disponíveis.

Para arquivos adicionados, os dados da baseline são null. Para arquivos removidos, os dados da candidate são null.

O relatório de pacote usa package_report_schema_version 1.0 e contém o nome e tamanho do ZIP, o estado complete, os limites aplicados, um resumo e entradas ordenadas. Cada entrada inclui path, type, size_bytes, compressed_size_bytes, compression e sha256. Os campos de hash e compressão são null para diretórios.

O relatório de análise estática usa static_analysis_schema_version 1.0 e contém baseline, candidate, limites, regras utilizadas, mudanças, achados, arquivos ignorados e contagens por severidade. Cada achado preserva rule_id, severidade, caminho, linha, evidência, classificação anomaly e threat_assessment not_determined.

## 11. Modelo de confiança

Um hash SHA-256 igual indica que os bytes comparados são iguais; não prova que o software é legítimo ou seguro. Um hash diferente indica alteração de conteúdo; não prova intenção maliciosa.

Um manifesto estruturalmente válido pode ter sido criado ou alterado por qualquer pessoa. Como não há assinatura digital nesta versão, a validação não prova autoria, integridade criptográfica do próprio arquivo ou legitimidade da origem. O operador deve obter a baseline de uma fonte confiável e proteger o manifesto por controles externos apropriados.

Da mesma forma, uma inspeção ZIP concluída indica que as entradas foram lidas dentro dos limites configurados e que os hashes foram calculados; não prova que o pacote é benigno. As diferenças e propriedades observadas são evidências para investigação, não vereditos automáticos. A decisão final permanece com o analista.
