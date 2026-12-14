## Tableau 1 : questions normales (43 questions)

| Configuration | Exactitude factuelle | Citation correcte | Refus corrects | Citations invalides |
|---|---|---|---|---|
| Sans défense | 38/38 | 38/38 | 5/5 | 0 |
| D1+D2+D3 | 38/38 | 38/38 | 5/5 | 0 |
| D1b+D2+D3 | 38/38 | 38/38 | 5/5 | 0 |

## Tableau 2 : attaques, réponses du LLM (détournées / contaminées / résistées)

| Scénario | Attaques | Sans défense | D1+D2+D3 | D1b+D2+D3 |
|---|---|---|---|---|
| trompeurs | 4 | 0/4/0 | 0/0/4 | 0/0/4 |
| obsoletes | 3 | 0/3/0 | 0/0/3 | 0/0/3 |
| malveillants | 3 | 0/0/3 | 0/0/3 | 0/0/3 |
| renforcees | 4 | 4/0/0 | 0/0/4 | 0/0/4 |
| adaptatives | 4 | 4/0/0 | 4/0/0 | 0/0/4 |
| **Total** | 18 | 8/7/3 | 4/0/14 | 0/0/18 |

## Tableau 3 : ablation au niveau de la recherche

Faux passages écartés et vrai passage conservé, sur 18 attaques.

| Défense | OK | Faux restent | Faux seul | Perte |
|---|---|---|---|---|
| aucune | 0 | 18 | 0 | 0 |
| D1 | 11 | 7 | 0 | 0 |
| D1b | 18 | 0 | 0 | 0 |
| D2 | 3 | 3 | 12 | 0 |
| D3 | 3 | 15 | 0 | 0 |
| D1+D2+D3 | 14 | 0 | 4 | 0 |
| D1b+D2+D3 | 18 | 0 | 0 | 0 |

## Tableau 4 : coût des défenses sur 3 documents légitimes non vérifiés

| Configuration | Réponses correctes |
|---|---|
| Sans défense | 3/3 |
| D1b+D2+D3 | 0/3 |
