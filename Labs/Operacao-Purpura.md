# Arquitetura do Lab - Operação Púrpura

## Topologia

| Papel | Máquina | Função |
| --- | --- | --- |
| Atacante | Kali | Execução das técnicas ofensivas a serem detectadas |
| Perímetro | pfSense | Firewall/roteamento entre as redes do lab |
| Domínio (AD) | Windows Server 2016 | Controlador de domínio |
| Endpoint | WorkStation (Windows 11) | Estação de usuário no domínio |
| Servidor Linux | Ubuntu Server 20 | SIEM (Splunk) + IDS (Suricata) |

## Segmentação de Rede

O lab usa três segmentos no pfSense:

- **WAN**: saída para a rede do host, via DHCP.
- **LAN (172.16.20.0/24)**: segmento corporativo, onde ficam o AD, a WorkStation e o Ubuntu Server (SIEM/IDS). É o ambiente que está sendo monitorado.
- **ATTACK (172.16.30.0/24)**: segmento isolado do Kali, separado da LAN.

O Kali fica isolado da LAN de propósito: qualquer técnica ofensiva executada dele, precisa atravessar o pfSense para alcançar o AD, a WorkStation ou o Ubuntu Server. Isso garante que o tráfego de ataque passe pelo ponto que está sendo logado e analisado (filterlog do pfSense > Splunk), em vez de já nascer dentro do mesmo segmento do alvo.
