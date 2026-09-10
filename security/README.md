# Livrables de sécurité

Ce dossier contient les artefacts produits pendant l'audit offensif de l'API REST. Ils sont conçus pour être lisibles par un encadrant et reproductibles sur un staging local.

| Fichier | Rôle |
|---|---|
| `rapport-pfa-audit-api.pdf` | Version PDF du rapport PFA à remettre. |
| `rapport-pfa-audit-api.tex` | Source LaTeX du rapport. |
| `rapport-audit.md` | Rapport technique concis avec POC et CVSS. |
| `tests/owasp-api-audit.ts` | Harness OWASP API Top 10. |
| `tests/latest-run.json` | Résultat du dernier passage : 56 assertions, trois vulnérabilités confirmées. |
| `remediation-high.diff` | Correctif proposé pour les vulnérabilités hautes. |
| `scripts/check-zap.mjs` | Échec CI sur alerte ZAP High/Critical. |

## Reproduction

```bash
docker start pg-staging
npm run db:push
npm run dev
npx tsx security/tests/owasp-api-audit.ts > security/tests/latest-run.json
```

La cible du harness est limitée au loopback. Ne l'utilisez jamais contre une application externe sans autorisation écrite.

## Compiler le rapport LaTeX

```bash
pdflatex -output-directory security security/rapport-pfa-audit-api.tex
pdflatex -output-directory security security/rapport-pfa-audit-api.tex
```

Avant remise, compléter les informations entre crochets sur la page de garde.

