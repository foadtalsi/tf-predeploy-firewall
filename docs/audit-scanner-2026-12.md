# Audit du cœur du scanner — failles et points améliorables

**Périmètre** : `core-py/src/tfpdf` (parseur HCL, AST, moteur de règles, déclaratif, IAM, diff Git, plan JSON, tfvars/Terragrunt, rapports, CLI, licences).
**Version auditée** : 1.9.1 — Python ≥ 3.11, seule dépendance d'exécution PyYAML.
**Méthode** : lecture des ~18 k LOC et exécution de scénarios de contournement réels sur le binaire local. `pytest`, `ruff` et `mypy` sont verts (93 fichiers source).
**Date** : décembre 2026.
**État** : **les 16 failles ont été corrigées dans la v1.9.2** (commit `ea06944`). Les tests de non-régression F1–F16 sont dans `tests/test_audit_f1_f8.py`, `tests/test_audit_f9_f16.py` et `tests/test_improvements.py`.

> **Cadrage** : aucune faille de type RCE, traversée de répertoire, fuite de fichier hors dépôt ni défaut de chaîne d'approvisionnement n'a été trouvée. Le durcissement est sérieux (packs signés Ed25519, `git` en lecture seule, liens symboliques bloqués, rapports assainis, `yaml.safe_load`, parseur embarqué). **Les failles réelles sont des contournements de détection** : un contributeur peut faire passer du Terraform dangereux et obtenir un rapport vide ou incomplet.

---

## Synthèse

| # | Constat | Type | Sévérité | Référence | État |
|---|---|---|---|---|---|
| F1 | Une clé d'objet dynamique fait jeter tout l'objet | Contournement | **Critique** | `parser/hcl.py:190-208` | ✅ Corrigé |
| F2 | Mot de passe nommé comme *valeur* (`name = "DB_PASSWORD"`) jamais vu | Contournement | **Critique** | `rules/declarative.py`, `ruledef/rules.py:135` | ✅ Corrigé |
| F3 | Corps de `jsonencode`/`templatefile` non analysés pour les secrets | Contournement | **Élevée** | `hcl/ast.py:3`, `parser/hcl.py:139-144` | ✅ Corrigé |
| F4 | `iam_wildcard` ne regarde que les attributs de premier niveau (`inline_policy` aveugle) | Contournement | **Élevée** | `rules/iam.py:278-290` | ✅ Corrigé |
| F5 | `version_pinning` en regex : un commentaire ou une chaîne suffit à « épingler » | Contournement | **Élevée** | `rules/version_pinning.py:138,189-206` | ✅ Corrigé |
| F6 | Un `# tf-firewall-ignore: all` supprime le filet `unparsable_file` | Contournement | **Élevée** | `ignore.py:43-45,66` | ✅ Corrigé |
| F7 | `prevent_destroy = var.x` → faux positif **et autofix qui duplique l'attribut** (HCL invalide) | Faux positif + fix cassé | **Élevée** | `rules/lifecycle.py:51-62`, `parser/hcl.py:89-94` | ✅ Corrigé |
| F8 | Lecture de fichiers non bornée (full-repo et `git show`) → DoS mémoire | Disponibilité | **Élevée** | `diff/git.py:145-154,167-170,270-302` | ✅ Corrigé |
| F9 | `MAX_CALLS_PER_MODULE=16` tronque silencieusement | Contournement | Moyenne | `rules/engine.py:76,314` | ✅ Corrigé |
| F10 | Baseline modifiable dans la même PR pour blanchir ses propres findings | Gouvernance | Moyenne | `baseline.py`, `cli/pipeline.py:423-448` | ✅ Corrigé |
| F11 | Diff d'attributs : blocs répétés écrasés + profondeur limitée → drift ForceNew raté | Contournement | Moyenne | `rules/changedattrs.py:20-32` | ✅ Corrigé |
| F12 | `_find_nested` renvoie `None` dès deux blocs du même type → ForceNew sauté | Contournement | Moyenne | `rules/schema_checks.py:286-312` | ✅ Corrigé |
| F13 | Repli texte IAM : `# Action = "*"` en commentaire = faux positif | Faux positif | Moyenne | `rules/iam.py:302-330` | ✅ Corrigé |
| F14 | Secrets isolés dans `variable`/`locals`/`output` non signalés | Contournement | Moyenne | `ruledef/rules.py:42` | ✅ Corrigé |
| F15 | Échec d'écriture SARIF/CodeQuality/commentaire = simple warning (fail-open) | Opérations | Moyenne | `cli/pipeline.py:472-502` | ✅ Corrigé (`--require-report`) |
| F16 | Exception inattendue → code de sortie 1 = « bloqué » (ambigu) | Robustesse | Faible | `cli/main.py:74-78`, `rules/engine.py:419-423` | ✅ Corrigé |

---

## Failles et contournements

### F1 — Clé d'objet dynamique : tout l'objet disparaît du scan — Critique

> **✅ Corrigé (v1.9.2).** `_object_values` ne s'arrête plus à la première clé non statique : il conserve tous les champs littéraux lisibles et marque le bloc `NestedBlock.partial=True`. `engine.run` ajoute une note « partially analysed » avec le fichier, la ligne et l'adresse du bloc. Test : `test_f1_dynamic_object_key_still_scans_static_siblings_and_emits_note`.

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

> **✅ Corrigé (v1.9.2).** Pour `hardcoded_credential`, `DeclarativeRule` remplace le nom effectif d'un attribut `value` / `val` / `secret_value` par la valeur littérale du champ voisin `name` / `key` / `env_name`. Le motif `{ name = "DB_PASSWORD", value = "..." }` d'ECS et le bloc `env { ... }` de Kubernetes sont donc jugés comme s'ils portaient le nom du secret. `helm_release` est exclu, sa règle dédiée couvrant déjà ce cas. Test : `test_f2_name_value_credential_pair_in_ecs_and_kubernetes`.

La règle `hardcoded_credential` apparie les **noms d'attributs** (`password`, `secret_key`…) et les valeurs sous ces noms. Le motif canonique ECS/Kubernetes/Lambda est l'inverse :

```hcl
environment = [{ name = "DB_PASSWORD", value = "hunter2-SuperSecret-123" }]
```

Ici la clé est `value` : aucune règle ne la regarde. Vérifié : zéro finding (idem `kubernetes_deployment` `env { name/value }`). C'est l'un des motifs les plus fréquents en Terraform réel.

**Correctif** : règle dédiée « paire nom/valeur » — quand un objet contient un champ `name`/`key`/`env_name` littéral qui matche le motif credential, inspecter le champ voisin `value`/`val`/`secret_value`. Couvrir `for_each` et `dynamic`.

---

### F3 — Les corps de fonctions ne sont jamais lus — Élevée

> **✅ Corrigé (v1.9.2).** `_unwrap_encoders` traverse `jsonencode`, `yamlencode` et `templatefile` pour exposer leur argument littéral, et `_object_values` décode un `jsondecode("...")` littéral. Les objets et tableaux d'objets ainsi obtenus sont rattachés au modèle et vus par les règles de credentials, y compris sous `templatefile`. Test : `test_f3_jsonencode_yamlencode_jsondecode_and_templatefile_secrets`.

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

> **✅ Corrigé (v1.9.2).** `IAMWildcardRule.check` collecte désormais les attributs de policy de premier niveau **et** ceux de tous les blocs imbriqués via `nested_blocks_with_enclosing(resource)`. La policy d'`inline_policy` est jugée statement par statement comme celle d'`aws_iam_role_policy`. Test : `test_f4_iam_wildcard_detects_nested_inline_policy`.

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

> **✅ Corrigé (v1.9.2).** `_check_required_providers` lit maintenant `terraform { required_providers { ... } }` depuis l'AST (`hcl.parse_config`), parcourt les objets de l'AST et n'accepte comme épinglage que la clé `version` réelle. Un commentaire `# version` ou une chaîne `source = "hashicorp/aws-version"` ne satisfait plus la règle ; le bloc `required_providers` cité dans un commentaire avant le vrai bloc est ignoré. Test : `test_f5_version_pinning_ignores_comments_and_source_strings`.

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

> **✅ Corrigé (v1.9.2).** `ignore.apply_with_count` protège `incomplete_analysis` (qui porte `unparsable_file`) contre la directive générique `all` : il faut nommer explicitement la catégorie, ce qui constitue l'opt-in. Les suppressions sont comptées (`Result.suppressed_count`) et affichées avec `--show-suppressed`. Une raison peut être ajoutée après `--`. Test : `test_f6_inline_ignore_cannot_suppress_unparsable_file`.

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

> **✅ Corrigé (v1.9.2).** `Resource.has_prevent_destroy_attr` distingue désormais l'attribut absent, présent mais non résolu, et littéralement `false`. `MissingLifecycleRule` ne signale plus un `prevent_destroy = var.x` et n'émet aucun fix quand l'attribut existe déjà. En complément, `engine.run` re-parse en mémoire chaque `Fix` proposé (`validate_fix`) et le retire s'il produit du HCL invalide. Test : `test_f7_unresolved_prevent_destroy_does_not_emit_duplicate_autofix`.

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

> **✅ Corrigé (v1.9.2).** `diff/git.py` applique `MAX_FILE_BYTES = 4 MiB` par fichier et `MAX_TOTAL_BYTES = 64 MiB` par parcours complet. `read_worktree_file` vérifie la taille avant de lire ; `show_file` et `_read_at` interrogent `git cat-file -s` avant `git show` ; `_walk` arrête de lire au budget total et consigne un `read_error` explicite au lieu d'ignorer silencieusement. Test : `test_f8_oversized_file_is_refused_without_reading_into_memory`.

`engine._terraform_files` borne à 20 000 fichiers × 4 Mio (et **saute silencieusement** au-delà), mais le chemin principal ne l'utilise pas :

- `diff/git.py:145-154` `read_worktree_file` fait `path.read_bytes()` sans limite ;
- `diff/git.py:167-170` `show_file` fait `git show` sans limite ;
- `_walk` (full-repo, `git.py:270-302`) lit **tous** les `.tf` et duplique `base=head`.

Un fichier `.tf` de plusieurs Go dans une PR (ou un monorepo volumineux) fait grossir la mémoire du runner jusqu'à l'OOM. Les caps existants ne protègent que l'indexation des modules.

**Correctif** : budget d'octets total et taille max par blob sur **tous** les chemins, lecture en flux, et note explicite quand un fichier est ignoré pour taille.

---

### F9 — `MAX_CALLS_PER_MODULE=16` tronque silencieusement — Moyenne

> **✅ Corrigé (v1.9.2).** Les appelants sont triés en plaçant d'abord ceux qui sont sous revue dans la PR, puis limités à `MAX_CALLS_PER_MODULE`. `ScopeCache.truncated_modules` enregistre les modules tronqués et `Result.notes` émet une note avec le nombre d'appelants. Un appelant de la PR ne peut donc plus être écarté par un nom de dossier. Test : `test_f9_module_caller_cap_prioritises_reviewed_caller_and_emits_note`.

`engine.py:76,314` : `found[:MAX_CALLS_PER_MODULE]` après tri par chemin. Le 17ᵉ appelant d'un module local n'est jamais évalué, **sans note**. Un attaquant nomme son dossier pour passer après les 16 autres.

**Correctif** : émettre une note quand la troncature a lieu, et évaluer au moins les appelants sous revue en priorité.

---

### F10 — Baseline modifiable dans la même PR — Moyenne

> **✅ Corrigé (v1.9.2).** `--fail-on-baseline-change` compare la baseline de la révision de tête à celle de `--base-ref` (lue avec `git show`) : si la PR ajoute une entrée qui accepte un finding du scan courant, le scan sort en code 2. Les entrées exactes et les anciennes clés sont couvertes. Test : `test_f10_fail_on_baseline_change_rejects_self_accepted_finding`.

Le fichier de baseline est versionné et appliqué sans vérifier qu'il a été modifié dans la même PR ; ajouter une entrée pour son propre finding le rend non bloquant (il reste visible, mais le gate passe).

**Correctif** : `--fail-on-baseline-change` — échouer si la PR ajoute une entrée qui accepte un finding introduit par la même PR.

---

### F11 — Diff d'attributs : blocs répétés et profondeur — Moyenne

> **✅ Corrigé (v1.9.2).** `changedattrs` regroupe les blocs par type dans une liste, les apparie par index et récurse à profondeur arbitraire (`_diff_block_lists`). Les `ingress` répétés et les attributs imbriqués ne sont plus écrasés. Test : `test_f11_changed_attrs_diffs_repeated_blocks_and_deep_nesting`.

`_blocks_by_type` fait `{type: block}` (`changedattrs.py:31-32`) : pour des blocs répétés (`ingress` ×N), seul le **dernier** est comparé. Et la profondeur s'arrête à un niveau (`changedattrs.py:20-26`) alors que `schema_checks` va à profondeur arbitraire.

**Correctif** : comparer chaque bloc par identité/index et descendre à profondeur arbitraire pour les contrôles ForceNew.

---

### F12 — `_find_nested` renvoie `None` dès deux blocs du même type — Moyenne

> **✅ Corrigé (v1.9.2).** `_find_all_nested` retourne tous les blocs correspondant à un chemin pointé, et `_pair_nested_blocks` les apparie par identité littérale (`name` / `id`) quand elle est unique, sinon par index lorsque les deux listes ont la même longueur. Les changements ForceNew dans un `ebs_block_device` répété sont donc détectés. Test : `test_f12_repeated_nested_blocks_still_detect_forcenew_change`.

`schema_checks.py:286-312` : `len(candidates) != 1 → None`, donc les changements ForceNew dans des blocs répétés sont silencieusement sautés (choix documenté, mais sous-signalé).

**Correctif** : apparier les blocs par clé/index quand c'est possible, et signaler les cas non appariables plutôt que de les taire.

---

### F13 — Repli texte IAM : faux positif sur commentaire — Moyenne

> **✅ Corrigé (v1.9.2).** `_strip_hcl_comments` remplace par des espaces les commentaires `#`, `//` et `/* ... */` situés hors chaînes, en conservant les numéros de ligne, avant tout repli texte. Un `# Action = "*"` ne déclenche donc plus `iam_wildcard`. Test : `test_f13_iam_text_fallback_ignores_commented_wildcard`.

Quand la policy n'est pas évaluable, le repli regex lit les commentaires. `# Action = "*"` dans un `jsonencode({ Statement = var.statements })` déclenche un faux positif (vérifié).

**Correctif** : retirer les commentaires avant le repli texte, ou s'appuyer sur les tokens du lexer.

---

### F14 — Secrets isolés dans `variable`/`locals`/`output` — Moyenne

> **✅ Corrigé (v1.9.2).** `_isolated_block_credentials` scanne les `default` de `variable`, les attributs de `locals` et les `value` d'`output` : si le nom correspond au motif credential et que la valeur est un littéral qui n'est ni un placeholder ni un faux positif, un finding `hardcoded_credential` est émis au niveau de la déclaration. Le doublon avec un finding déjà résolu via `var.x` / `local.x` est évité. Test : `test_f14_isolated_secrets_in_variable_locals_and_output_are_flagged`.

`CREDENTIAL_KINDS` vaut `resource/data/module/provider` (`ruledef/rules.py:42`). La valeur est bien résolue **si** elle alimente un attribut au nom credential, mais un secret qui ne fait que transiter (headers, `output`, variable jamais réutilisée) n'est jamais signalé.

**Correctif** : scanner les valeurs littérales des `variable`/`locals`/`output` dont le nom matche le motif credential, avec un finding au niveau de la déclaration.

---

### F15 — Publication des rapports en fail-open — Moyenne

> **✅ Corrigé (v1.9.2).** `--require-report` transforme tout échec d'écriture SARIF, Code Quality ou de publication du commentaire de PR en `ConfigError`, donc en code de sortie 2. Sans l'option, le comportement historique (warning) reste disponible pour les pipelines qui ne dépendent pas de ces rapports. Test : `test_f15_require_report_exits_2_when_sarif_write_fails`.

`_publish_reports` n'émet qu'un warning si SARIF/CodeQuality/commentaire échoue (`cli/pipeline.py:472-502`). Un pipeline qui n'enforce que via SARIF peut donc laisser passer une PR.

**Correctif** : code de sortie 2 (erreur de scan) si un rapport demandé n'a pas pu être écrit, ou option `--require-report`.

---

### F16 — Exception inattendue = « bloqué » — Faible

> **✅ Corrigé (v1.9.2).** `cli.main` possède un catch-all : traceback complet sur `stderr` puis `_die(...)`, qui renvoie le code 2 (erreur interne) et non 1 (blocage). Côté analyse, `engine.run` attrape `RecursionError` sur la révision de base et émet `too_complex_file` au lieu de laisser l'exception remonter. Test : `test_f16_unexpected_internal_exception_exits_2_not_1`.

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

> **État au 7 décembre 2026** : les actions P0 et P1 ci-dessous sont livrées dans la v1.9.2. Le tableau est conservé comme trace de la priorisation initiale.

| Priorité | Action | Effort | Impact |
|---|---|---|---|
| **P0** | Corriger F1 (objet partiel), F4 (IAM imbriqué), F5 (AST `required_providers`), F7 (autofix lifecycle) | 2–4 j | Ferme 4 contournements majeurs |
| **P0** | F2/F3 : paires `name/value` + fonctions littérales | 3–5 j | Couvre ECS/K8s/Lambda, le plus gros angle mort |
| **P1** | F6/F10 : suppressions et baseline gouvernées | 2 j | Empêche l'auto-blanchiment |
| **P1** | F8 : budgets mémoire sur tous les chemins | 1–2 j | Évite l'OOM en CI |
| **P1** | F11/F12 : diff profond et blocs répétés | 3 j | Moins de drift raté |
| **P2** | JSON natif, `--stats`, cache incrémental, plan-aware étendu | 2–3 sem. | Adoption CI/IDE et performance |

### Tests à ajouter en priorité

Chacun reproduit un contournement vérifié, et tous existent désormais :

- ✅ clé dynamique + secret voisin (F1) ;
- ✅ `name = "DB_PASSWORD"` / `value = "..."` (F2) ;
- ✅ `jsonencode` contenant un secret (F3) ;
- ✅ `inline_policy` wildcard (F4) ;
- ✅ `# version` et commentaire avant `terraform` (F5) ;
- ✅ `# tf-firewall-ignore: all` sur HCL cassé (F6) ;
- ✅ `prevent_destroy = var.x` — le fix n'est pas proposé (F7) ;
- ✅ budget mémoire sur un fichier volumineux (F8).

---

## Suivi de correction

**Version** : 1.9.2 — commit `ea06944` (« Release v1.9.2: security audit fixes (F1-F16)… »), 7 décembre 2026.

| Vérification | Résultat |
|---|---|
| `pytest` | 819 tests, 0 échec (exécuté avec `python -m pytest -q`) |
| `ruff check src tests benchmarks` | aucune erreur |
| `mypy` | aucune erreur (93 fichiers source) |
| Tests de non-régression F1–F8 | `tests/test_audit_f1_f8.py` (8 tests) |
| Tests de non-régression F9–F16 | `tests/test_audit_f9_f16.py` (8 tests) |
| Améliorations liées | `tests/test_improvements.py` (JSON, validation des fixes, suppressions, cap, redaction) |

Les options ajoutées pour les failles de gouvernance et d'opérations sont documentées dans `docs/usage.md` : `--fail-on-baseline-change`, `--require-report`, `--show-suppressed` et `--redact`.

---

## Ce qui est déjà solide (à ne pas casser)

- **Durcissement système** : packs signés Ed25519 avec clés épinglées et expiration, cache re-vérifié, `git` en lecture seule (hooks neutralisés), refus des liens sortants, garde de progression du lexer, borne de nesting, `yaml.safe_load`, parseur embarqué.
- **Assainissement des rapports** : échappement Markdown/HTML, fences calculées, suppression des séquences ANSI, marqueurs de fix stables.
- **Honnêteté de couverture** : `unchecked_resources_by_type` remonté dans le terminal, le commentaire, SARIF et Code Quality ; `schema_version_mismatch` bloquant quand un provider épinglé contredit le schéma chargé.
- **Baseline** : matching sans numéro de ligne, version de format, signalement des entrées obsolètes.
- **Qualité** : typage strict, `ruff`/`mypy` propres, tests nombreux (bypass, chemins hostiles, injection de rapport, parité parseur).
