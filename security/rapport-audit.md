# Audit offensif API REST — staging local

Date : 2026-09-10  
Périmètre : `http://127.0.0.1:5000` uniquement ; PostgreSQL local `pg-staging`.  
Comptes : `admin`, `editor`, `viewer` (comptes de seed autorisés). Aucune donnée réelle ni cible externe n'a été utilisée.

## Résumé exécutif

Le harness `security/tests/owasp-api-audit.ts` a exécuté 56 assertions couvrant les 33 routes HTTP effectivement présentes dans le code. Deux failles d'autorisation sont confirmées : un EDITOR peut altérer ou supprimer une convention créée par un ADMIN, et peut déplacer une contribution financière vers une autre convention en envoyant `conventionId`. Une validation insuffisante du format du numéro de convention permet aussi à un EDITOR de rendre les listes et l'export Excel indisponibles.

Les artefacts créés par le test portent le préfixe `audit-` et ont été supprimés automatiquement. Le résultat machine du dernier passage est dans `security/tests/latest-run.json`.

| Sévérité | Référence | Catégorie |
|---|---|---|
| Haute | F-API1-001 | API1: Broken Object Level Authorization |
| Haute | F-API1-002 | API1 / API3: BOLA et mass assignment |
| Moyenne | F-API4-001 | API4: Unrestricted Resource Consumption |

## F-API1-001 — Un EDITOR peut modifier ou supprimer une convention créée par un ADMIN

- **OWASP** : API1:2023 Broken Object Level Authorization (BOLA/IDOR).
- **Routes** : `PUT /api/conventions/:id`, `DELETE /api/conventions/:id`.
- **Sévérité** : **Haute — CVSS 3.1 7.1** (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L`). Un compte EDITOR authentifié suffit, sans interaction ; il peut dégrader fortement l'intégrité et la disponibilité d'une convention tierce.
- **Preuve de concept exécutée** : le harness a créé une convention avec ADMIN, puis a remplacé son identifiant dans les requêtes EDITOR. Réponses obtenues :

```http
PUT /api/conventions/29 HTTP/1.1
Cookie: sid=<cookie-editor>
Content-Type: application/json

{"description":"cross-owner mutation audit-87dfc475","createdBy":"editor_001"}

HTTP/1.1 200 OK
```

```http
DELETE /api/conventions/31 HTTP/1.1
Cookie: sid=<cookie-editor>

HTTP/1.1 200 OK
{"message":"تم حذف الاتفاقية بنجاح"}
```

- **Impact métier** : un éditeur peut falsifier les montants, statuts, partenaires ou décisions d'une convention qu'il n'a pas créée, ou supprimer une convention validée par l'administration. Cela compromet la traçabilité et le suivi financier.
- **Cause** : les routes ne testent que le rôle (`ADMIN` ou `EDITOR`) ; elles ne comparent jamais `convention.createdBy` avec `req.user.id`.
- **Remédiation** : appliquer l'autorisation « ADMIN ou propriétaire » avant chaque écriture et suppression. Le diff proposé est dans `security/remediation-high.diff`.

## F-API1-002 — Réaffectation arbitraire d'une contribution financière

- **OWASP** : API1:2023 Broken Object Level Authorization et API3:2023 Broken Object Property Level Authorization.
- **Route** : `PUT /api/financial-contributions/:id`.
- **Sévérité** : **Haute — CVSS 3.1 7.1** (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L`).
- **Preuve de concept exécutée** : une contribution créée sous la convention de l'EDITOR a été réaffectée à la convention de l'ADMIN par un champ qui ne devrait pas être modifiable.

```http
PUT /api/financial-contributions/4 HTTP/1.1
Cookie: sid=<cookie-editor>
Content-Type: application/json

{"amountPaid":100,"conventionId":29}

HTTP/1.1 200 OK
... "conventionId": 29, "amountPaid": "100.00" ...
```

- **Impact métier** : falsification de l'imputation d'un versement, des montants payés et des tableaux de suivi d'une autre convention. L'anomalie fausse également les statistiques et exports.
- **Cause** : `insertFinancialContributionSchema.partial()` accepte `conventionId` sur la route de mise à jour, et aucune vérification du propriétaire de la convention parente n'est faite.
- **Remédiation** : retirer `conventionId` du schéma de mise à jour public (`omit({ conventionId: true })`) et vérifier l'accès à la convention parente pour `POST`, `PUT` et `DELETE`. Le diff proposé est dans `security/remediation-high.diff`.

## F-API4-001 — Numéro de convention non contraint provoquant un déni de service persistant

- **OWASP** : API4:2023 Unrestricted Resource Consumption.
- **Routes** : `POST /api/conventions`, puis `GET /api/conventions` et `GET /api/conventions/export/excel`.
- **Sévérité** : **Moyenne — CVSS 3.1 4.3** (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L`).
- **Preuve de concept exécutée** : le premier passage a créé avec succès une convention dont le champ `conventionNumber` ne contient pas le format numérique attendu par le tri SQL :

```http
POST /api/conventions HTTP/1.1
Cookie: sid=<cookie-editor>
Content-Type: application/json

{"conventionNumber":"SEC-audit-234a0edd-editor","date":"2026-01-01","description":"security test","status":"draft","year":"2026","session":"security","domain":"audit","sector":"test","decisionNumber":"DEC-audit","contractor":"staging-only"}

HTTP/1.1 201 Created
```

La requête suivante a retourné `500` :

```http
GET /api/conventions?limit=999999&offset=-1 HTTP/1.1
Cookie: sid=<cookie-viewer>

HTTP/1.1 500 Internal Server Error
```

Le log local confirme : `invalid input syntax for type integer: "SEC-audit-234a0edd-admin"` dans le `ORDER BY ... ::int`. L'export Excel a échoué de la même manière. Les enregistrements de test ont été supprimés.
- **Impact métier** : un EDITOR peut rendre les listes et l'export de conventions indisponibles à tous les utilisateurs connectés jusqu'à suppression/correction de la donnée.
- **Remédiation** : valider le format `^[0-9]+/[0-9]{4}$` dans le schéma Zod et rendre le tri SQL tolérant aux valeurs historiques invalides (`NULLIF(regexp_replace(...), '')`).

## Contrôles validés et observations

- **API2** : login sans contournement, cookie `sid` avec `HttpOnly` et `SameSite=Strict`, régénération de session au login, invalidation au logout et TTL absolu de huit heures dans le middleware. `Secure` est absent en développement HTTP et activé en production : comportement attendu du staging local.
- **API3** : les réponses utilisateur n'exposent pas le hash de mot de passe ; `createdBy` est ignoré lors de la création/modification de convention ; `conventionId` est correctement écrasé sur les créations de sous-ressources et correctement omis pour les événements. La mise à jour financière reste vulnérable (F-API1-002).
- **API4** : limite JSON de 1 MiB, limite upload 10 MiB / cinq fichiers et rate limit upload de 30 requêtes / cinq minutes confirmés. La pagination est plafonnée à 5000, mais elle renvoie un tableau brut sans métadonnées ; la limite par défaut de 1000 est à réduire si le volume augmente.
- **API5** : les quatre routes `/api/users` refusent EDITOR/VIEWER (`403`), et les écritures sont refusées au VIEWER sur conventions, uploads, contributions et événements.
- **API6** : aucun endpoint de soumission/validation répétable distinct n'a été trouvé dans les 33 routes ; limites globales par IP et par utilisateur sont actives.
- **API7** : aucune route n'accepte une URL distante ; l'upload traite le binaire local et contrôle extension, magic bytes, taille et nombre de fichiers.
- **API8** : Helmet fournit CSP, HSTS, `X-Content-Type-Options`, anti-clickjacking et désactive `X-Powered-By`. Les erreurs testées ne renvoient pas de stack trace. En développement, `/api/debug` obtient `200` car le fallback Vite renvoie l'application HTML : ce n'est pas un endpoint debug, mais la production doit servir des `404` JSON explicites sous `/api/*`.
- **API9** : aucune version d'API ou route debug déclarée n'a été trouvée dans les routeurs. L'inventaire réel est de **33 routes**, pas 31 ; le pipeline proposé aide à prévenir les écarts d'inventaire.
- **API10** : aucune consommation d'API tierce côté serveur n'a été trouvée.

## Matrice de couverture des 33 routes

| Groupe | Routes couvertes | Principaux scénarios |
|---|---:|---|
| Auth | 3 | login, logout, session, cookie, accès anonyme |
| Utilisateurs | 4 | BFLA ADMIN, projection sans hash, mass assignment |
| Conventions | 4 | BOLA, rôles, pagination, format, mass assignment |
| Documents | 2 | accès croisé, export et injection persistante |
| Statistiques | 8 | accès VIEWER et consommation |
| Uploads | 2 | rôles, taille, magic bytes, suppression |
| Contributions financières | 5 | BOLA parent/enfant, BFLA, mass assignment |
| Événements administratifs | 5 | BOLA parent/enfant, BFLA, mass assignment |

## Commandes rejouables

```bash
# Depuis la racine du projet ; staging local uniquement
docker start pg-staging
npm run db:push
setsid npm run dev </dev/null >/tmp/conventions-staging.log 2>&1 &
npx tsx security/tests/owasp-api-audit.ts > security/tests/latest-run.json
node -e "const x=require('./security/tests/latest-run.json'); console.log(x.findings, x.failed)"
```

Le harness refuse toute valeur `AUDIT_BASE_URL` qui ne pointe pas vers `localhost`, `127.0.0.1` ou `::1`.
