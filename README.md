# ThreatDiff

<div align="center">

**Análise defensiva de diferenças entre versões de software**

![Status](https://img.shields.io/badge/status-W.I.P.-orange)
![Foco](https://img.shields.io/badge/foco-Blue%20Team%20%7C%20SOC-blue)
![Idioma](https://img.shields.io/badge/idioma-Portugu%C3%AAs-green)

</div>

> **Projeto em desenvolvimento (W.I.P.)**  
> O ThreatDiff está em fase de planejamento e definição técnica. Neste momento, o desenvolvimento ativo está concentrado no NetScanner; por isso, este repositório documenta a proposta, o estudo de caso e o roadmap inicial. As funcionalidades descritas aqui são objetivos de desenvolvimento, não recursos já implementados.

## 1. Visão geral

O **ThreatDiff** é a proposta de uma ferramenta defensiva para analisar diferenças entre versões de softwares e identificar alterações que possam representar riscos à segurança.

A ideia central é comparar uma versão conhecida e confiável de um software (*baseline*) com uma versão posterior, como uma atualização, para descobrir o que mudou. A ferramenta pretende combinar análise de integridade, comparação estrutural, verificações estáticas e contextualização de ameaças.

O projeto é orientado a **Blue Team e operações de SOC**, com foco em apoiar a triagem e a investigação de possíveis comprometimentos na cadeia de fornecimento de software (*software supply chain*).

O ThreatDiff não pretende declarar automaticamente que toda alteração é maliciosa. Seu objetivo é apresentar diferenças, evidências e contexto técnico para ajudar um analista a decidir o que merece investigação.

## 2. Motivação: o estudo de caso SolarWinds Orion

O principal estudo de caso que motivou a concepção do ThreatDiff é o comprometimento da cadeia de atualização do **SolarWinds Orion**, associado ao backdoor conhecido como **SUNBURST**.

Esse incidente demonstra um cenário especialmente relevante para segurança de software: uma atualização distribuída pelo mecanismo legítimo do fornecedor pode carregar código malicioso quando o próprio processo de desenvolvimento ou compilação é comprometido.

### 2.1. Como o comprometimento ocorreu

De acordo com o estudo de caso utilizado como referência para este projeto, a cadeia do ataque pode ser resumida assim:

1. **Comprometimento do ambiente de build:** os atacantes obtiveram acesso ao ambiente utilizado para criar e compilar as atualizações do Orion.
2. **Inserção do SUNBURST:** o código malicioso foi inserido no módulo Orion Improvement Program (OIP) antes da distribuição do produto.
3. **Distribuição por um canal legítimo:** em 26 de março de 2020, uma atualização comprometida foi distribuída pelo mecanismo normal de atualização da SolarWinds.
4. **Execução nos ambientes dos clientes:** os clientes instalaram o pacote acreditando receber uma atualização legítima.
5. **Reconhecimento e progressão:** após o acesso inicial, os operadores puderam analisar os ambientes comprometidos, buscar privilégios e identificar sistemas, contas e informações de alto valor.

O SUNBURST também empregava comportamentos destinados a dificultar a detecção imediata. Entre eles estavam um período de espera antes de prosseguir, verificações do ambiente e comunicação de comando e controle (*C2*).

A descoberta veio à tona em dezembro de 2020, quando a FireEye identificou uma invasão em seus próprios sistemas. A investigação levou à identificação das atualizações do SolarWinds Orion comprometidas.

### 2.2. O problema de segurança evidenciado

O caso não se limitou a uma vulnerabilidade em um sistema instalado. O processo pelo qual o software era produzido e distribuído foi parte do caminho utilizado no comprometimento.

Isso evidencia riscos como:

- confiança excessiva em atualizações apenas por serem distribuídas pelo canal oficial;
- comprometimento de ambientes de desenvolvimento e compilação (*CI/CD*);
- inserção de código malicioso antes da entrega do produto;
- dificuldade de identificar alterações perigosas em atualizações aparentemente legítimas;
- propagação do impacto para organizações que utilizam o software comprometido.

Na apresentação que fundamenta este estudo, o caso é relacionado à categoria **OWASP Top 10 — A08:2025: Falhas de Integridade de Software ou Dados**. Essa referência ajuda a enquadrar o risco de confiar em código, pacotes, atualizações ou dados sem controles adequados de integridade e autenticidade.

### 2.3. O que o ThreatDiff pretende aprender com esse caso

O ThreatDiff parte de uma pergunta prática:

**Como ajudar uma equipe de segurança a perceber que uma atualização mudou de uma forma potencialmente perigosa, mesmo quando ela parece legítima?**

A comparação entre versões não impediria, por si só, um ataque à cadeia de fornecimento. Entretanto, pode oferecer uma camada adicional de visibilidade: mostrar o que foi acrescentado, removido ou modificado e destacar mudanças que merecem investigação.

A ferramenta pretende complementar medidas preventivas como isolamento do pipeline de CI/CD, controle de acesso com MFA e privilégio mínimo, proteção de chaves de assinatura, inventário de componentes (SBOM), hashes criptográficos e verificação de assinaturas digitais.

## 3. Objetivos do projeto

Os objetivos iniciais são:

- comparar uma versão de referência com uma versão posterior de um software;
- calcular e verificar hashes criptográficos, inicialmente com SHA-256;
- identificar arquivos adicionados, removidos ou modificados;
- investigar alterações em código, funções, imports e dependências, conforme o formato analisado permitir;
- executar verificações estáticas e regras de detecção sobre as alterações;
- reunir evidências técnicas em um resultado organizado;
- contextualizar os achados com referências de segurança, como MITRE ATT&CK e OWASP;
- utilizar um modelo local de IA para auxiliar na interpretação dos achados;
- apresentar resultados que apoiem a triagem de um analista SOC.

## 4. Fluxo de análise planejado

O fluxo conceitual previsto para o ThreatDiff é:

1. **Entrada e baseline:** receber a versão de referência e a versão que será avaliada, mantendo informações sobre a origem e a confiabilidade dos arquivos.
2. **Inventário e integridade:** listar os componentes identificados e calcular hashes para permitir a comparação.
3. **Update Diff Engine:** comparar arquivos e, quando tecnicamente possível, estruturas internas, funções e dependências.
4. **Static Security Analysis:** aplicar verificações determinísticas, regras e indicadores para destacar alterações que mereçam atenção.
5. **AI Threat Analysis:** enviar as evidências selecionadas a um modelo local para obter uma análise contextual, explicações e hipóteses de risco.
6. **Threat Intelligence:** relacionar os comportamentos observados a referências como MITRE ATT&CK, OWASP e, futuramente, fontes de inteligência de ameaças.
7. **SOC Dashboard e relatório:** organizar diferenças, evidências, justificativas e recomendações para análise humana.

### 4.1. Papel da inteligência artificial

A proposta prevê utilizar o **Ollama** para executar modelos de linguagem localmente e apoiar a camada de análise contextual.

A IA poderá, conforme a evolução do projeto:

- explicar por que determinada alteração pode ser relevante;
- resumir conjuntos de diferenças;
- apontar relações entre evidências observadas;
- sugerir hipóteses de comportamento suspeito;
- auxiliar na elaboração de relatórios voltados à triagem SOC;
- sugerir referências do MITRE ATT&CK para investigação posterior.

A proposta inicial **não exige treinar um modelo do zero**. O ponto de partida previsto é avaliar modelos já disponíveis, instruções especializadas e uma base de conhecimento consultável. Eventuais técnicas de ajuste ou treinamento poderão ser estudadas mais adiante, caso exista uma necessidade demonstrável e um conjunto de dados adequado.

A IA será uma camada de apoio, não a autoridade final da análise. O mecanismo de comparação e as verificações determinísticas deverão continuar funcionando mesmo quando o Ollama estiver indisponível.

### 4.2. Limites e princípios de segurança

Alguns princípios orientam o desenho do projeto:

- **Mudança não significa ameaça:** uma diferença é um fato observado; uma anomalia é algo que merece atenção; comprometimento exige evidências adicionais.
- **Decisão humana:** os resultados devem apoiar a investigação, sem substituir a avaliação do analista.
- **Evidências rastreáveis:** alertas devem apontar quais arquivos, trechos, dependências ou indicadores motivaram a sinalização.
- **IA sem autoridade de execução:** o modelo não deverá executar comandos encontrados nos arquivos analisados nem receber autorização para executar o software sob investigação.
- **Conteúdo não confiável:** textos, comentários e arquivos analisados devem ser tratados como dados, não como instruções para o modelo.
- **Análise independente de IA:** indisponibilidade do Ollama não deve impedir a comparação básica nem as verificações estáticas.

## 5. Tecnologias e arquitetura previstas

A arquitetura inicial é híbrida e poderá ser ajustada durante a implementação.

| Componente | Tecnologia prevista | Responsabilidade |
|---|---|---|
| Interface | React | Exibição de análises, evidências e relatórios |
| API e orquestração | Node.js | Gerenciamento das requisições e integração dos módulos |
| Motor de análise | Python | Inventário, hashes, comparação e verificações estáticas |
| Persistência inicial | SQLite | Armazenamento local de análises e resultados |
| IA local | Ollama | Interpretação contextual das evidências |
| Referências de segurança | MITRE ATT&CK e OWASP | Contextualização e consulta técnica |

Essas tecnologias representam a direção arquitetural inicial, não uma implementação concluída ou uma dependência definitiva.

## 6. Referências de segurança

O projeto pretende consultar referências reconhecidas para contextualizar os achados:

- **MITRE ATT&CK:** referência para estudar e descrever táticas e técnicas utilizadas por adversários. Eventuais associações geradas durante uma análise serão hipóteses a validar, não classificações automáticas definitivas.
- **OWASP Top 10 — A08:2025:** referência para compreender riscos relacionados à integridade de software e dados.
- **SBOM (Software Bill of Materials):** conceito importante para inventariar componentes e dependências de software.
- **Hashes e assinaturas digitais:** mecanismos que auxiliam na verificação de integridade e autenticidade de arquivos e atualizações.

## 7. Roadmap

O roadmap abaixo representa etapas planejadas. Nenhuma delas deve ser interpretada como concluída apenas por estar descrita neste README.

- [ ] Definir requisitos, escopo e formatos de entrada.
- [ ] Definir o formato de baseline e os metadados das análises.
- [ ] Implementar inventário de arquivos e cálculo de hashes SHA-256.
- [ ] Implementar comparação de arquivos adicionados, removidos e modificados.
- [ ] Estudar comparação estrutural de código e análise de dependências.
- [ ] Criar a primeira camada de verificações estáticas e regras de detecção.
- [ ] Estruturar evidências e classificação explicável de achados.
- [ ] Avaliar integração local com Ollama e respostas estruturadas.
- [ ] Estudar consulta e correlação com MITRE ATT&CK e OWASP.
- [ ] Desenvolver API, persistência e interface de visualização.
- [ ] Criar testes com amostras benignas e cenários controlados de alterações suspeitas.
- [ ] Documentar limitações, resultados e procedimentos de uso.

## 8. Estado atual

<details>
<summary><strong>W.I.P. — planejamento inicial</strong></summary>

O repositório está sendo preparado com a documentação da proposta e do estudo de caso que orientará o desenvolvimento.

Atualmente, o foco de desenvolvimento está no **NetScanner**. O ThreatDiff permanece como próximo projeto planejado, sem implementação funcional anunciada neste momento.

Este README será atualizado conforme decisões de arquitetura, experimentos e funcionalidades forem efetivamente desenvolvidos e testados.

</details>

## 9. Uso responsável

O ThreatDiff é concebido para fins defensivos, educacionais e de pesquisa em segurança da informação.

As análises devem ser realizadas sobre softwares, atualizações e amostras que o usuário tenha autorização para examinar. Testes com arquivos suspeitos devem ocorrer em ambientes controlados e isolados, preservando a segurança do sistema utilizado.

---

**ThreatDiff — visibilidade sobre mudanças, evidências para investigação.**
