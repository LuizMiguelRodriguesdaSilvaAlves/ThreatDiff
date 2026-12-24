# ThreatDiff — Roadmap

Este roadmap organiza a evolução do ThreatDiff em entregas incrementais. Os itens descrevem objetivos planejados; uma etapa só deve ser marcada como concluída depois de implementada, revisada e validada.

**Estado da V0.1.0:** integrada à main. A suíte automatizada foi executada no Windows (11 aprovados, 1 ignorado e 0 falhas) e no Ubuntu via WSL2 (12 aprovados, 0 ignorados e 0 falhas). O teste de links simbólicos passou no Ubuntu. Também foram executados testes manuais complementares nos dois ambientes. A validação registrada cobre Windows e Ubuntu via WSL2; não equivale a teste em uma instalação Linux independente.

**Estado da V0.2.0:** integrada à main. A suíte automatizada passou no Windows (42 aprovados, 2 ignorados e 0 falhas) e no Ubuntu via WSL2 (44 aprovados, 0 ignorados e 0 falhas). No Windows, os dois testes ignorados dependem de capacidades de criação de links simbólicos e de nomes de arquivos com caractere dois-pontos; ambos os cenários foram executados e aprovados no Ubuntu. Os fluxos manuais de criação, validação, comparação tradicional e comparação via manifesto passaram nos dois ambientes. O teste negativo de Path Traversal foi repetido no Windows com JSON UTF-8 sem BOM e também foi aprovado. A versão foi integrada à main pelo Pull Request #2.

**Estado da V0.3.0:** integrada à `main` pelo Pull Request #3 e validada no Windows e no Ubuntu via WSL2. A suíte automatizada passou no Windows (71 aprovados, 2 ignorados e 0 falhas) e no Ubuntu via WSL2 (73 aprovados, 0 ignorados e 0 falhas). Os testes manuais complementares também foram aprovados, incluindo a rejeição de nomes ZIP com barra invertida gravados diretamente nos cabeçalhos do arquivo. A validação Linux ocorreu via WSL2, não em uma instalação Linux independente.

**Estado da V0.4.0:** branch `v0.4.0` criada a partir da main após a integração da V0.3.0. O motor inicial de análise estática determinística, o comando `analyze`, os relatórios e os testes automatizados foram adicionados. A revisão e a validação da suíte no Windows e no Ubuntu via WSL2 ainda estão pendentes.

## V0.1.0 — Core Diff Engine

**Objetivo:** comparar duas árvores de diretórios e produzir evidências reproduzíveis de integridade.

- [x] Estruturar o pacote Python e a CLI.
- [x] Inventariar arquivos regulares recursivamente.
- [x] Calcular hashes SHA-256 em blocos.
- [x] Não seguir links simbólicos durante o inventário.
- [x] Identificar arquivos adicionados, removidos, modificados e inalterados.
- [x] Gerar resumo no terminal e relatório JSON versionado.
- [x] Tratar falhas de leitura como falha da análise, sem apresentar inventário parcial como completo.
- [x] Criar testes unitários e de integração iniciais.
- [x] Documentar instalação, execução, limitações e formato do relatório.
- [x] Executar a suíte de testes no Windows (11 aprovados, 1 ignorado e 0 falhas).
- [x] Executar a suíte de testes no Ubuntu via WSL2 (12 aprovados, 0 ignorados e 0 falhas).
- [x] Analisar os resultados das suítes; nenhuma falha foi identificada.
- [x] Executar testes manuais complementares de inventário, hashing, comparação e geração de relatórios no Windows e no Ubuntu via WSL2.
- [x] Validar o comportamento em ambiente Linux/Unix-like (Ubuntu via WSL2).
- [x] Executar e aprovar o teste de links simbólicos em ambiente que permite sua criação (Ubuntu via WSL2).

**Fora do escopo:** arquivos ZIP, comparação estrutural de código, regras de detecção, MITRE ATT&CK, OWASP automatizado, IA, API, banco de dados e dashboard.

## V0.2.0 — Baseline Management

**Objetivo:** criar, validar e reutilizar manifestos de inventário como referências de comparação.

- [x] Definir esquema formal de manifesto em docs/manifest.schema.json.
- [x] Exportar baselines a partir de diretórios, incluindo metadados fornecidos pelo operador.
- [x] Importar e validar manifestos antes de reutilizá-los.
- [x] Verificar versão, algoritmo, timestamps, estrutura, hashes, tamanhos, caminhos, duplicatas e contagem de arquivos.
- [x] Comparar um manifesto importado com um diretório candidate.
- [x] Preservar a comparação tradicional entre dois diretórios.
- [x] Gravar manifestos e relatórios atomicamente e impedir que os arquivos de saída contaminem os inventários.
- [x] Documentar o modelo de confiança: hash confirma igualdade de conteúdo, não legitimidade da origem.
- [x] Executar testes automatizados e de regressão no Windows (42 aprovados, 2 ignorados, 0 falhas).
- [x] Executar testes automatizados e de regressão no Ubuntu via WSL2 (44 aprovados, 0 ignorados, 0 falhas).
- [x] Validar manualmente criação, validação, comparação, erros e compatibilidade com a V0.1.0 nos dois ambientes.

**Resultado da validação:** todos os critérios planejados da V0.2.0 foram exercitados nos dois ambientes. O Windows/WSL2 compartilha a máquina física, portanto o resultado Linux é uma validação via WSL2, não uma instalação Linux independente.

## V0.3.0 — Package Analysis

**Objetivo:** inspecionar arquivos ZIP como dados não confiáveis, sem extração ou execução, preservando limites e evidências verificáveis.

- [x] Adicionar suporte inicial a arquivos ZIP por meio do comando package inspect.
- [x] Inspecionar e listar entradas sem executar conteúdo ou gravar membros do arquivo no sistema de arquivos.
- [x] Calcular SHA-256 dos arquivos e registrar tamanho e método de compressão.
- [x] Impor limite configurável de quantidade de entradas (incluindo diretórios).
- [x] Impor limite configurável do tamanho total descompactado, validando metadados e bytes efetivamente lidos.
- [x] Rejeitar caminhos de extração inseguros (absolutos, traversal, separadores invertidos, drive/stream e colisões).
- [x] Rejeitar links simbólicos, entradas especiais, entradas criptografadas e formatos de compressão não suportados.
- [x] Cobrir arquivos malformados, corrupção de CRC e tentativas controladas de ZIP bomb em testes.
- [x] Gerar relatório JSON versionado e gravá-lo atomicamente.
- [x] Documentar limites padrão, limites da biblioteca ZIP, modelo de confiança e uso da CLI.
- [x] Executar testes automatizados e manuais no Windows (71 aprovados, 2 ignorados e 0 falhas).
- [x] Executar testes automatizados e manuais no Ubuntu via WSL2 (73 aprovados, 0 ignorados e 0 falhas).
- [x] Revisar resultados, limitações e regressões antes de integrar à main.

**Resultado da validação:** os testes automatizados passaram nos dois ambientes. No Windows, os dois testes ignorados dependem de limitações do ambiente; no Ubuntu via WSL2, todos os 73 testes passaram. Os testes manuais validaram os fluxos positivos e negativos, inclusive o caminho ZIP com barra invertida nos bytes originais dos cabeçalhos, rejeitado corretamente no Windows. A integração foi realizada pelo Pull Request #3.

**Limites implementados:** 10.000 entradas e 1.073.741.824 bytes (1 GiB) de conteúdo descompactado por padrão. A biblioteca padrão interpreta o diretório central antes que o limite de entradas seja aplicado; o limite não substitui controles de tamanho do arquivo ZIP ou isolamento.

## V0.4.0 — Static Security Analysis

**Objetivo:** aplicar regras determinísticas a mudanças em arquivos selecionados e produzir achados rastreáveis.

- [x] Definir modelo de regras determinísticas com identificador, título, severidade, justificativa, padrão e extensões.
- [x] Analisar arquivos textuais adicionados ou modificados com extensões selecionadas e limite de tamanho configurável.
- [x] Criar achados com severidade, justificativa, caminho, linha e evidência.
- [x] Diferenciar mudança observada (`change`), anomalia identificada por regra (`anomaly`) e ameaça, que permanece não determinada automaticamente.
- [x] Adicionar testes benignos e casos suspeitos controlados.
- [ ] Executar, revisar e validar a suíte automatizada e os fluxos manuais no Windows.
- [ ] Executar, revisar e validar a suíte automatizada e os fluxos manuais no Ubuntu via WSL2.
- [ ] Revisar falsos positivos, limitações, regressões e documentação antes de integrar à main.

**Limites iniciais:** o motor usa regras por linha, extensões permitidas e arquivos UTF-8 com até 1 MiB por padrão. Indicadores são hipóteses para triagem, não vereditos; arquivos ignorados são listados no relatório.

## V0.5.0 — Structural Analysis

- [ ] Selecionar linguagens e formatos suportados inicialmente.
- [ ] Comparar imports, funções e estruturas relevantes.
- [ ] Analisar alterações em dependências declaradas.
- [ ] Preservar referências aos arquivos e trechos de origem.
- [ ] Documentar limites por linguagem e formato.

## V0.6.0 — Threat Intelligence

- [ ] Criar camada de mapeamento de evidências para referências de segurança.
- [ ] Consultar MITRE ATT&CK com contexto e referências verificáveis.
- [ ] Relacionar achados relevantes a OWASP quando aplicável.
- [ ] Tratar mapeamentos como hipóteses de investigação, não como vereditos automáticos.

## V0.7.0 — AI Threat Analysis

- [ ] Avaliar modelos locais por meio do Ollama.
- [ ] Definir entrada e saída estruturadas para a IA.
- [ ] Tratar todo conteúdo analisado como dado não confiável.
- [ ] Impedir execução de comandos e código sugeridos ou encontrados pelo modelo.
- [ ] Exibir explicações e hipóteses com vínculo às evidências.
- [ ] Manter o motor determinístico funcional sem IA.

## V0.8.0 — API e Persistência

- [ ] Definir contratos de integração entre Python e Node.js.
- [ ] Criar API local.
- [ ] Persistir histórico e metadados em SQLite.
- [ ] Implementar validação de entrada e tratamento de erros.

## V0.9.0 — SOC Dashboard

- [ ] Criar interface React.
- [ ] Exibir resumo, diferenças e evidências.
- [ ] Permitir consulta ao histórico.
- [ ] Organizar resultados para triagem SOC.
- [ ] Preparar exportação de relatórios.

## V1.0.0 — Stable Release

- [ ] Revisar arquitetura e segurança.
- [ ] Completar testes unitários, integração e regressão.
- [ ] Validar cenários benignos e suspeitos controlados.
- [ ] Documentar limitações conhecidas e procedimentos.
- [ ] Revisar dependências, licença e processo de distribuição.
- [ ] Publicar a primeira versão estável somente após validação.

## Critério de evolução

Uma versão não deve avançar apenas porque o código foi escrito. A entrega deve ter escopo documentado, testes correspondentes, revisão de segurança proporcional à funcionalidade e limitações conhecidas registradas.
