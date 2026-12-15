# Detectando Scan de Portas com os Logs do pfSense

## Técnica coberta

Essa detecção cobre a técnica T1046 (Network Service Discovery) do MITRE ATT&CK, quando um atacante varre a rede procurando portas e serviços abertos antes de decidir por onde avançar. No contexto da Operação Púrpura, é exatamente o que o Kali faz contra os hosts do segmento LAN depois de atravessar o pfSense.

## Fonte de dados

A detecção usa o sourcetype `pfsense:filterlog`, que já chega parseado pelo TA-pfSense com os campos extraídos (ação, IP de origem, IP de destino, porta de destino, flags TCP, direção).

## Lógica da query

A ideia central é simples: um host legítimo acessa poucas portas de destino em outro host, mas uma ferramenta de scan tenta dezenas ou centenas de portas diferentes num intervalo curto. Então a query agrupa os eventos por par de origem e destino (`src_ip`, `dest_ip`) e conta quantas portas de destino distintas (`dc(dest_port)`) apareceram naquele par. Quando esse número passa de 20, considero que é comportamento de varredura, não tráfego normal.

```spl
index=* sourcetype="pfsense:filterlog" 
| table src_ip, dest_ip dest_port, tcp_flag, action, direction 
| stats values(dest_port) as dest_port, values(action) as action, values(tcp_flag) as tcp_flag, dc(dest_port) as CountPorts by src_ip dest_ip 
| where CountPorts > 20 
| eval dest_port=mvjoin(dest_port, ", ") 
| eval action=mvjoin(action, ", ") 
| eval tcp_flag=mvjoin(tcp_flag, ", ")
| eval id = sha256(src_ip + dest_ip)
```

O `stats` com `values()` junta, pra cada par de origem e destino, todas as portas, ações e flags TCP que apareceram no período, cada uma como um campo multivalor. Como isso fica difícil de ler numa tabela ou num alerta, uso `mvjoin()` pra transformar cada lista multivalor numa única string separada por vírgula. Por fim, o `eval id = sha256(src_ip + dest_ip)` gera um identificador único e determinístico pra cada par de origem e destino, útil pra deduplicar ou correlacionar o mesmo evento de scan em execuções futuras do alerta.

## Validação

Testei a detecção gerando um scan de portas real do Kali (172.16.30.99) contra o Ubuntu Server (172.16.20.100). A query retornou o par de origem e destino com 52 portas distintas, todas com flag SYN e ação allowed, confirmando que a detecção funciona de ponta a ponta, do ataque real até o resultado da query.

<img width="1920" height="991" alt="image" src="https://github.com/user-attachments/assets/838b2a5a-61f1-46c4-8b44-3f3ce18eef13" />


## Configuração do alerta

Depois de validar a query, salvei a busca como alerta no Splunk. A configuração ficou em quatro etapas, nessa ordem.

### 1. Salvando a busca como alerta

Na tela de resultados da busca, abri o menu Save As e escolhi a opção Alert.

<img width="1910" height="965" alt="image" src="https://github.com/user-attachments/assets/a5d7ed10-01c1-4f5e-aecb-d87ccce9d657" />


### 2. Configurações gerais, condições de disparo e throttle

Defini o título do alerta como [T1046] - Possible Port Scan Detected (pfsense), com a permissão em Shared in App para ficar visível para o restante da equipe. O tipo de alerta ficou como Scheduled, rodando via Run on Cron Schedule a cada minuto (*/1 * * * *), com busca sempre nos últimos 15 minutos (Time Range) e expiração de 24 horas.

Na condição de disparo, configurei para disparar quando o número de resultados for maior que 0, com o trigger em For each result, ou seja, cada par de origem e destino que passar do threshold de 20 portas gera um disparo separado. Para evitar repetição do mesmo alerta dentro da janela de busca, habilitei o Throttle usando o campo id (o sha256 gerado na query) como campo de supressão, com Suppress triggering for 1 hour.

<img width="1519" height="784" alt="image" src="https://github.com/user-attachments/assets/4e8a20cd-02a8-47f0-ae9c-8f72281cb852" />

### 3. Ação do alerta

Em Trigger Actions, usei Add Actions para adicionar a ação Add to Triggered Alerts, que registra o disparo na lista de alertas disparados do Splunk.

<img width="1519" height="784" alt="image" src="https://github.com/user-attachments/assets/1ec42cf4-dcfb-4063-949e-f34249437472" />


### 4. Severidade do alerta

Dentro da ação Add to Triggered Alerts, defini a severidade do alerta como Medium.

<img width="1913" height="991" alt="image" src="https://github.com/user-attachments/assets/e63e264f-e4ea-41fc-b787-5c4d3ef15f7b" />


### 5. Disparo automático validado

Com o agendamento rodando a cada minuto, o alerta disparou sozinho, sem precisar rodar a busca na mão. A confirmação apareceu em Activity > Triggered Alerts, com o alerta [T1046] - Possible Port Scan Detected (pfsense), tipo Scheduled, severidade Medium e modo Per Result.

<img width="1912" height="1040" alt="image" src="https://github.com/user-attachments/assets/5cc12412-27cf-45d0-a066-9538c6055eac" />




## Referências

* [eval command examples, documentação do Splunk](https://docs.splunk.com/Documentation/SCS/current/SearchReference/EvalCommandExamples)
* [stats command overview, documentação do Splunk](https://docs.splunk.com/Documentation/SCS/current/SearchReference/StatsCommandOverview)
* [Crontab Guru, gerador de expressões cron](https://crontab.guru/)
* [T1046, Network Service Discovery, MITRE ATT&CK](https://attack.mitre.org/techniques/T1046/)
