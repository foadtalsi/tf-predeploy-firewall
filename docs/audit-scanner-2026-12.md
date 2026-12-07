# Audit du cœur du scanner — failles et points améliorables

**Périmètre** : `core-py/src/tfpdf` (parseur HCL, AST, moteur de règles, déclaratif, IAM, diff Git, plan JSON, tfvars/Terragrunt, rapports, CLI, licences).
**Version auditée** : 1.9.1 — Python ≥ 3.11, seule dépendance d'exécution PyYAML.
**Méthode** : lecture des ~18 k LOC et exécution de scénarios de contournement réels sur le binaire local. `pytest`, `ruff` et `mypy` sont verts (92 fichiers source).
**Date** : décembre 2026.

> **Cadrage** : aucune faille de type RCE, traversée de répertoire, fuite de fichier hors dépôt ni défaut de chaîne d'approvisionnement n'a été trouvée. Le durcissement est sérieux (packs signés Ed25519, `git` en lecture seule, liens symboliques bloqués, rapports assainis, `yaml.safe_load`, parseur embarqué). **Les failles réelles sont des contournements de détection** : un contributeur peut faire passer du Terraform dangereux et obtenir un rapport vide ou incomplet.

---

## Synthèse

| # | Constat | Type | Sévérité | Référence |
|---|---|---|---|---|
| F1 | Une clé d'objet dynamique fait jeter tout l'objet | Contournement | **Critique** | `parser/hcl.py:190-208` |
| F2 | Mot de passe nommé comme *valeur* (`name = "DB_PASSWORD"`) jamais vu | Contournement | **Critique** | `rules/declarative.py`, `ruledef/rules.py:135` |
| F3 | Corps de `jsonencode`/`templatefile` non analysés pour les secrets | Contournement | **Élevée** | `hcl/ast.py:3`, `parser/hcl.py:139-144` |
| F4 | `iam_wildcard` ne regarde que les attributs de premier niveau (`inline_policy` aveugle) | Contournement | **Élevée** | `rules/iam.py:278-290` |
| F5 | `version_pinning` en regex : un commentaire ou une chaîne suffit à « épingler » | Contournement | **Élevée** | `rules/version_pinning.py:138,189-206` |
| F6 | Un `# tf-firewall-ignore: all` supprime le filet `unparsable_file` | Contournement | **Élevée** | `ignore.py:43-45,66` |
| F7 | `prevent_destroy = var.x` → faux positif **et autofix qui duplique l'attribut** (HCL invalide) | Faux positif + fix cassé | **Élevée** | `rules/lifecycle.py:51-62`, `parser/hcl.py:89-94` |
| F8 | Lecture de fichiers non bornée (full-repo et `git show`) → DoS mémoire | Disponibilité | **Élevée** | `diff/git.py:145-154,167-170,270-302` |
| F9 | `MAX_CALLS_PER_MODULE=16` tronque silencieusement | Contournement | Moyenne | `rules/engine.py:76,314` |
| F10 | Baseline modifiable dans la même PR pour blanchir ses propres findings | Gouvernance | Moyenne | `baseline.py`, `cli/pipeline.py:423-448` |
| F11 | Diff d'attributs : blocs répétés écrasés + profondeur limitée → drift ForceNew raté | Contournement | Moyenne | `rules/changedattrs.py:20-32` |
| F12 | `_find_nested` renvoie `None` dès deux blocs du même type → ForceNew sauté | Contournement | Moyenne | `rules/schema_checks.py:286-312` |
| F13 | Repli texte IAM : `# Action = "*"` en commentaire = faux positif | Faux positif | Moyenne | `rules/iam.py:302-330` |
| F14 | Secrets isolés dans `variable`/`locals`/`output` non signalés | Contournement | Moyenne | `ruledef/rules.py:42` |
| F15 | Échec d'écriture SARIF/CodeQuality/commentaire = simple warning (fail-open) | Opérations | Moyenne | `cli/pipeline.py:472-502` |
| F16 | Exception inattendue → code de sortie 1 = « bloqué » (ambigu) | Robustesse | Faible | `cli/main.py:74-78`, `rules/engine.py:419-423` |

---

## Failles et contournements

### F1 — Clé d'objet dynamique : tout l'objet disparaît du scan — Critique

`_object_values` parcourt les items d'un objet et fait `break` à la première clé non statique ; le `else` du `for` n'ajoute alors pas le bloc (`parser/hcl.py:190-208`). L'objet entier — pas seulement la clé — est ignoré.

```hcl
resource "aws_db_instance" "db" {
  settings = {
    (var.k) = "x"                 # une seule clé dynamique
    password = "hunter2SECRET"    # jamais analysé
  }
}
```

Vérifié : sans la clé dynamique, `hardcoded_credential` sort ; avec, plus rien. Le commentaire du code assume ce choix (« not read at all rather than read in part »), mais c'est un contournement trivial. Il affecte aussi `schema_checks` (attributs inconnus) et toute règle `any_attribute`.

**Correctif** : lire les champs statiques et marquer le bloc `partial=True` ; exposer une note « objet partiellement analysé » ; ne jamais jeter les valeurs littérales présentes.

---

### F2 — Le nom du secret comme *valeur* n'est jamais reconnu — Critique

La règle `hardcoded_credential` apparie les **noms d'attributs** (`password`, `secret_key`…) et les valeurs sous ces noms. Le motif canonique ECS/Kubernetes/Lambda est l'inverse :

```hcl
environment = [{ name = "DB_PASSWORD", value = "hunter2-SuperSecret-123" }]
```

Ici la clé est `value` : aucune règle ne la regarde. Vérifié : zéro finding (idem `kubernetes_deployment` `env { name/value }`). C'est l'un des motifs les plus fréquents en Terraform réel.

**Correctif** : règle dédiée « paire nom/valeur » — quand un objet contient un champ `name`/`key`/`env_name` littéral qui matche le motif credential, inspecter le champ voisin `value`/`val`/`secret_value`. Couvrir `for_each` et `dynamic`.

---

### F3 — Les corps de fonctions ne sont jamais lus — Élevée

Les appels de fonction restent non évalués par choix (`hcl/ast.py:3`). Pour IAM, un repli texte rattrape `jsonencode({...})` ; pour les **secrets**, il n'y a aucun repli :

```hcl
container_definitions = jsonencode([
  { name = "app", environment = [{ name = "DB_PASSWORD", value = "hunter2-SuperSecret-123" }] }
])
```

Vérifié : aucun finding. Même trou pour `yamlencode`, `jsondecode`, `templatefile(...)`.

**Correctif** : évaluer les arguments littéraux des fonctions connues (`jsonencode`, `yamlencode`, `jsondecode`, `templatefile` avec littéraux) et exposer un « non évalué » informatif pour les autres, au lieu du silence.

---

### F4 — `iam_wildcard` ignore les policies imbriquées — Élevée

`IAMWildcardRule.check` n'itère que `resource.attributes` de premier niveau (`rules/iam.py:278-290`) :

```hcl
resource "aws_iam_role" "r" {
  inline_policy {
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }
}
```

Vérifié : aucun finding, alors que la même policy sur `aws_iam_role_policy` (attribut racine) est bien détectée. `inline_policy` est pourtant un motif courant. La doc (`docs/rules.md`) promet que `jsonencode` est jugé statement par statement — la promesse n'est pas tenue sous un bloc.

**Correctif** : parcourir `all_nested_blocks(resource)` et les objets, comme le fait déjà le moteur déclaratif ; ajouter un test `inline_policy`.

---

### F5 — `version_pinning` : regex sur texte brut — Élevée

`_check_required_providers` décode le source en texte, cherche `required_providers` par `str.find`, découpe les accolades à la main, puis teste `if "version" in entry` (`version_pinning.py:138,189-206`). Trois contournements vérifiés :

```hcl
# 1) un commentaire suffit
aws = { source = "hashicorp/aws" }   # version

# 2) une chaîne suffit
aws = { source = "hashicorp/aws-version" }

# 3) un commentaire AVANT le vrai bloc détourne la lecture
# required_providers { aws = { version = "~> 9.0" } }
terraform { required_providers { aws = { source = "hashicorp/aws" } } }
```

Les trois cas produisent zéro `unpinned_version`. À comparer avec `providerversion.constraints_in`, déjà migré sur le parseur HCL : l'incohérence est nette.

**Correctif** : lire `terraform.required_providers` depuis l'AST (comme `providerversion`), pas depuis le texte.

---

### F6 — Le filet de sécurité `unparsable_file` est supprimable — Élevée

`ignore.parse_comments` associe une directive à sa ligne **et la suivante** (`ignore.py:43-45`) et `apply` ne protège aucune catégorie (`ignore.py:66`). Résultat vérifié :

```hcl
resource "aws_s3_bucket" "b" {
# tf-firewall-ignore: all
  this is not valid hcl !!!
}
```

→ zéro finding. Le fichier n'a pas été parsé, mais le seul signal qui le disait a été supprimé. Un contributeur peut donc pousser du HCL volontairement cassé et obtenir un scan « propre ».

**Correctif** : refuser par défaut la suppression de `incomplete_analysis`/`unparsable_file` (opt-in explicite), et toujours compter/afficher les suppressions.

---

### F7 — `prevent_destroy` non résolu : faux positif et autofix invalide — Élevée

`prevent_destroy_value` reste `None` quand l'expression n'est pas littérale (`parser/hcl.py:89-94`), alors que `has_lifecycle_block` vaut `True`. `lifecycle.py:51-62` en déduit « attribut absent » et propose d'**insérer** `prevent_destroy = true`.

Vérifié sur `prevent_destroy = var.protect` :

```
aws_db_instance has a lifecycle block but is missing prevent_destroy = true
FIX:
  lifecycle {
    prevent_destroy = true           <- inséré
    prevent_destroy = var.protect    <- déjà présent
  }
```

Le correctif produit un **attribut dupliqué**, donc du HCL invalide.

**Correctif** : distinguer `absent` / `non résolu` / `false` ; ne jamais générer de fix quand un `prevent_destroy` existe déjà ; re-parser le résultat du fix avant de le proposer.

---

### F8 — Lectures non bornées → déni de service mémoire — Élevée

`engine._terraform_files` borne à 20 000 fichiers × 4 Mio (et **saute silencieusement** au-delà), mais le chemin principal ne l'utilise pas :

- `diff/git.py:145-154` `read_worktree_file` fait `path.read_bytes()` sans limite ;
- `diff/git.py:167-170` `show_file` fait `git show` sans limite ;
- `_walk` (full-repo, `git.py:270-302`) lit **tous** les `.tf` et duplique `base=head`.

Un fichier `.tf` de plusieurs Go dans une PR (ou un monorepo volumineux) fait grossir la mémoire du runner jusqu'à l'OOM. Les caps existants ne protègent que l'indexation des modules.

**Correctif** : budget d'octets total et taille max par blob sur **tous** les chemins, lecture en flux, et note explicite quand un fichier est ignoré pour taille.

---

### F9 — `MAX_CALLS_PER_MODULE=16` tronque silencieusement — Moyenne

`engine.py:76,314` : `found[:MAX_CALLS_PER_MODULE]` après tri par chemin. Le 17ᵉ appelant d'un module local n'est jamais évalué, **sans note**. Un attaquant nomme son dossier pour passer après les 16 autres.

**Correctif** : émettre une note quand la troncature a lieu, et évaluer au moins les appelants sous revue en priorité.

---

### F10 — Baseline modifiable dans la même PR — Moyenne

Le fichier de baseline est versionné et appliqué sans vérifier qu'il a été modifié dans la même PR ; ajouter une entrée pour son propre finding le rend non bloquant (il reste visible, mais le gate passe).

**Correctif** : `--fail-on-baseline-change` — échouer si la PR ajoute une entrée qui accepte un finding introduit par la même PR.

---

### F11 — Diff d'attributs : blocs répétés et profondeur — Moyenne

`_blocks_by_type` fait `{type: block}` (`changedattrs.py:31-32`) : pour des blocs répétés (`ingress` ×N), seul le **dernier** est comparé. Et la profondeur s'arrête à un niveau (`changedattrs.py:20-26`) alors que `schema_checks` va à profondeur arbitraire.

**Correctif** : comparer chaque bloc par identité/index et descendre à profondeur arbitraire pour les contrôles ForceNew.

---

### F12 — `_find_nested` renvoie `None` dès deux blocs du même type — Moyenne

`schema_checks.py:286-312` : `len(candidates) != 1 → None`, donc les changements ForceNew dans des blocs répétés sont silencieusement sautés (choix documenté, mais sous-signalé).

**Correctif** : apparier les blocs par clé/index quand c'est possible, et signaler les cas non appariables plutôt que de les taire.

---

### F13 — Repli texte IAM : faux positif sur commentaire — Moyenne

Quand la policy n'est pas évaluable, le repli regex lit les commentaires. `# Action = "*"` dans un `jsonencode({ Statement = var.statements })` déclenche un faux positif (vérifié).

**Correctif** : retirer les commentaires avant le repli texte, ou s'appuyer sur les tokens du lexer.

---

### F14 — Secrets isolés dans `variable`/`locals`/`output` — Moyenne

`CREDENTIAL_KINDS` vaut `resource/data/module/provider` (`ruledef/rules.py:42`). La valeur est bien résolue **si** elle alimente un attribut au nom credential, mais un secret qui ne fait que transiter (headers, `output`, variable jamais réutilisée) n'est jamais signalé.

**Correctif** : scanner les valeurs littérales des `variable`/`locals`/`output` dont le nom matche le motif credential, avec un finding au niveau de la déclaration.

---

### F15 — Publication des rapports en fail-open — Moyenne

`_publish_reports` n'émet qu'un warning si SARIF/CodeQuality/commentaire échoue (`cli/pipeline.py:472-502`). Un pipeline qui n'enforce que via SARIF peut donc laisser passer une PR.

**Correctif** : code de sortie 2 (erreur de scan) si un rapport demandé n'a pas pu être écrit, ou option `--require-report`.

---

### F16 — Exception inattendue = « bloqué » — Faible

`main` n'attrape que `ConfigError`/`GitError` (`cli/main.py:74-78`) ; une exception interne sort en code 1, identique à « bloqué ». La parsing de la révision de base n'attrape pas `RecursionError` (`rules/engine.py:419-423`).

**Correctif** : catch-all dans `main` renvoyant 2, journalisation de la stack, et `RecursionError` traité comme `too_complex_file` pour la révision de base.

---

## Points améliorables

1. **Cohérence des stratégies de parsing.** Trois approches coexistent : parseur HCL (module pinning, `providerversion`), regex/texte (`version_pinning`, IAM, `_object_values`) et heuristiques d'accolades. Chaque écart est une faille potentielle. Objectif : une seule source de vérité AST, les regex uniquement en repli explicitement marqué.
2. **Le silence n'est pas distingué de « sûr ».** Les troncatures (16 modules, 20 k fichiers, 4 Mio) et les objets partiels devraient alimenter `Result.notes` et les rapports machine, pas seulement stderr.
3. **Taxonomie d'erreurs.** Code 2 pour « erreur interne », catch-all dans `main`, journalisation de la stack. Aujourd'hui un crash est indistinguable d'un blocage.
4. **Autofix : valider avant de proposer.** Re-parser le fichier après application du fix (F7 l'aurait évité), dédupliquer les attributs, et ne jamais réécrire une ligne issue d'une indirection.
5. **Gouvernance des suppressions.** `--show-suppressed`, compteur dans le rapport, raison obligatoire (`# tf-firewall-ignore: cat -- raison`), expiration, et interdiction par défaut des catégories de sécurité (`incomplete_analysis`, `unparsable_file`).
6. **Gouvernance de la baseline.** `--fail-on-baseline-change` : échouer si la PR ajoute une entrée qui accepte un finding introduit par la même PR.
7. **Performance et mémoire.** Paralléliser les fichiers (résultats déterministes), cache adressé par contenu (SHA du blob), budget mémoire global, éviter la duplication `base=head` en full-repo.
8. **Plafond de findings.** Un dépôt pathologique peut produire des millions de findings (mémoire, taille de commentaire, SARIF). Ajouter un cap et une note.
9. **Redaction.** Les messages ne citent pas la valeur du secret (bien), mais `unparsable_file` cite le token fautif ; ajouter un mode `--redact` et vérifier les diagnostics du parseur sur les chaînes non terminées.
10. **Documentation alignée sur le code.** `docs/rules.md` promet le jugement de `jsonencode` et des objets imbriqués ; préciser les limites réelles (`inline_policy`, paires `name/value`, `dynamic`, clés dynamiques) ou les corriger.
11. **Tests de non-régression.** Ajouter un test par contournement F1–F6, F11–F14 (tous reproductibles en quelques lignes) et un test de budget mémoire.
12. **Sortie machine native.** Il n'existe pas de `--format json` des findings (seulement SARIF/CodeQuality/Markdown/terminal). Un JSON stable (fingerprint, règle, sévérité, plage, fix) simplifierait l'intégration CI/IDE.

---

## Plan d'action recommandé

| Priorité | Action | Effort | Impact |
|---|---|---|---|
| **P0** | Corriger F1 (objet partiel), F4 (IAM imbriqué), F5 (AST `required_providers`), F7 (autofix lifecycle) | 2–4 j | Ferme 4 contournements majeurs |
| **P0** | F2/F3 : paires `name/value` + fonctions littérales | 3–5 j | Couvre ECS/K8s/Lambda, le plus gros angle mort |
| **P1** | F6/F10 : suppressions et baseline gouvernées | 2 j | Empêche l'auto-blanchiment |
| **P1** | F8 : budgets mémoire sur tous les chemins | 1–2 j | Évite l'OOM en CI |
| **P1** | F11/F12 : diff profond et blocs répétés | 3 j | Moins de drift raté |
| **P2** | JSON natif, `--stats`, cache incrémental, plan-aware étendu | 2–3 sem. | Adoption CI/IDE et performance |

### Tests à ajouter en priorité

Chacun reproduit un contournement vérifié :

- clé dynamique + secret voisin (F1) ;
- `name = "DB_PASSWORD"` / `value = "..."` (F2) ;
- `jsonencode` contenant un secret (F3) ;
- `inline_policy` wildcard (F4) ;
- `# version` et commentaire avant `terraform` (F5) ;
- `# tf-firewall-ignore: all` sur HCL cassé (F6) ;
- `prevent_destroy = var.x` — le fix ne doit pas être proposé (F7) ;
- budget mémoire sur un fichier volumineux (F8).

---

## Ce qui est déjà solide (à ne pas casser)

- **Durcissement système** : packs signés Ed25519 avec clés épinglées et expiration, cache re-vérifié, `git` en lecture seule (hooks neutralisés), refus des liens sortants, garde de progression du lexer, borne de nesting, `yaml.safe_load`, parseur embarqué.
- **Assainissement des rapports** : échappement Markdown/HTML, fences calculées, suppression des séquences ANSI, marqueurs de fix stables.
- **Honnêteté de couverture** : `unchecked_resources_by_type` remonté dans le terminal, le commentaire, SARIF et Code Quality ; `schema_version_mismatch` bloquant quand un provider épinglé contredit le schéma chargé.
- **Baseline** : matching sans numéro de ligne, version de format, signalement des entrées obsolètes.
- **Qualité** : typage strict, `ruff`/`mypy` propres, tests nombreux (bypass, chemins hostiles, injection de rapport, parité parseur).
