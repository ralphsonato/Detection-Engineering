# Detection Engineering

Repositório de estudo e prática em Detection Engineering - escrita e tuning de regras de detecção, engenharia de SIEM, metodologias de threat-informed defense e frameworks aplicados ao contexto de SOC, Purple Team e operações defensivas.

---

# O que é Detection Engineering

Detection Engineering é a disciplina de projetar, escrever, testar e manter regras de detecção, tratando esse trabalho como desenvolvimento de software: toda regra passa por autoria, revisão, teste e validação antes de ir pra produção.

## Alerta vs Detecção

Alerta é só o disparo da regra: ela pontuou em cima de uma condição, e isso pode ser verdadeiro positivo ou falso positivo. Detecção é identificar com precisão, contexto, fidelidade e cobertura que aquele alerta corresponde a um comportamento malicioso real. É a detecção de qualidade que permite investigar e agir sem queimar tempo do SOC com coisa que não é ameaça de verdade.

## Onde o Detection Engineer se encaixa no SOC

Na escada de tier mais usada na área, Nível 1 faz a triagem do alerta e a investigação inicial, Nível 2 é o Incident Responder, responsável pela investigação mais profunda e contenção do incidente, e Nível 3 é o Threat Hunter ou analista sênior, que busca proativamente ameaça ainda não detectada.

O Detection Engineer não é um degrau fixo dessa escada. É uma trilha especializada e proativa, paralela a ela: quem traduz TTPs em regra de detecção executável, convertendo inteligência de ameaça e técnica do MITRE ATT&CK em lógica real no SIEM ou no EDR. Esse papel gerencia o ciclo de vida da regra inteiro (criação, teste, tuning, revisão, aposentadoria), reduz o ruído pro Nível 1 e traduz em cobertura escalável o que o Threat Hunter descobre.

## Habilidades

Técnica e padrão (Sigma, KQL, SPL, YARA-L, Regex, MITRE ATT&CK, scripting em Python), processo (versionamento, Detection as Code, Git, CI/CD, code review, documentação de regra) e conhecimento do adversário (técnica de ataque, evasão, comportamento de malware).


