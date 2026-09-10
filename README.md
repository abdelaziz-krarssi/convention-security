# Convention Security

> Livrables d’audit de sécurité d’une API REST — Projet de fin d’études.

Ce dépôt centralise les résultats de l’audit de sécurité, les preuves de tests, les correctifs proposés et les éléments d’automatisation associés.

## Objectif

L’audit évalue la sécurité de l’API REST selon l’[OWASP API Security Top 10](https://owasp.org/API-Security/), avec une attention particulière portée aux contrôles d’autorisation, à la validation des entrées et à la protection des données.

Les tests ont été conçus pour une instance locale ou de préproduction explicitement autorisée. Aucune cible externe ni donnée réelle ne doit être utilisée.

## Résultats principaux

| Niveau | Constat | Référence OWASP |
| --- | --- | --- |
| Élevé | Modification ou suppression non autorisée de conventions | API1 — Broken Object Level Authorization |
| Élevé | Réaffectation non autorisée de contributions financières | API1 / API3 — BOLA et mass assignment |
| Moyen | Format de numéro de convention insuffisamment validé | API4 — Unrestricted Resource Consumption |

Les détails, les preuves de concept, les scores CVSS et les recommandations sont disponibles dans le [rapport technique](security/rapport-audit.md).

## Contenu du dépôt

```text
.
├── security/
│   ├── rapport-pfa-audit-api.pdf    # Rapport final en PDF
│   ├── rapport-pfa-audit-api.tex    # Source LaTeX du rapport
│   ├── rapport-audit.md             # Analyse technique détaillée
│   ├── remediation-high.diff        # Correctifs proposés
│   ├── scripts/                     # Contrôles automatisés
│   └── tests/                       # Harness OWASP et résultats
├── .github/workflows/security.yml   # Pipeline de sécurité GitHub Actions
└── docker-compose.security.yml      # PostgreSQL local pour les tests
```

## Documents à consulter

- [Rapport final (PDF)](security/rapport-pfa-audit-api.pdf)
- [Rapport technique](security/rapport-audit.md)
- [Résultats du dernier audit](security/tests/latest-run.json)
- [Correctifs de sévérité élevée](security/remediation-high.diff)
- [Guide des livrables](security/README.md)

## Automatisation de sécurité

Le workflow GitHub Actions fourni exécute notamment :

- analyse statique avec Semgrep ;
- vérifications ESLint et `npm audit` ;
- détection de secrets avec Gitleaks ;
- test dynamique OWASP ZAP contre une instance locale.

Il est destiné au dépôt complet de l’API, qui doit inclure le code applicatif, `package.json`, ainsi que les scripts `npm run db:push` et `npm run dev`.

## Reproduction locale

Avant tout test, assurez-vous d’avoir une autorisation explicite et d’utiliser une cible locale :

```bash
docker start pg-staging
npm run db:push
npm run dev
npx tsx security/tests/owasp-api-audit.ts > security/tests/latest-run.json
```

Consultez [`security/README.md`](security/README.md) pour les prérequis et la compilation du rapport LaTeX.

## Confidentialité

Ne publiez jamais de fichiers `.env`, mots de passe, clés API ou jetons d’accès. Utilisez des secrets GitHub Actions et des valeurs de test pour toute exécution automatisée.
