# Data card: corpus do laboratório

| Campo | Valor |
| --- | --- |
| Versão e sha256 do MANIFEST | |
| Período de coleta | |
| Alvo | OWASP Juice Shop, versão e hash do snapshot |
| Classes | humano, scanner/script, agente de IA |
| Fontes por classe | agentes (ferramenta, versão, LLM), scanners, pessoas pseudonimizadas |
| Execuções dev / held-out | |
| Camadas | log JSON do proxy, Zeek conn/http.log, pcap |
| Rotulagem | manifesto do Atacante cruzado por IP e janela; execuções descartadas e motivo |
| Vieses conhecidos | um alvo só; LLMs podem conhecer o Juice Shop; poucas pessoas no tráfego humano |
| Licença | CC BY 4.0 (corpus próprio) |
| Uso proibido | treinar ferramentas ofensivas contra alvos não autorizados |
