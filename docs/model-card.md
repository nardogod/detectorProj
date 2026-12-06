# Model card: detector

| Campo | Valor |
| --- | --- |
| Versão, commit e hash dos dados de treino | |
| Tarefa | classificar sessões em humano, scanner/script, agente de IA; alerta para o SIEM |
| Uso pretendido | sinal extra para o analista; não bloqueia nada |
| Fora do uso | atacantes avançados que imitam humano; tráfego HTTPS sem proxy; alvos diferentes sem nova avaliação |
| Features | famílias e lista; features proibidas e por quê |
| Resultados no held-out | recall de agente no agente nunca visto, % de humanos alertados, macro-F1, calibração, IC 95% |
| Comparação com baselines | B0 a B5 |
| Limitações | |
