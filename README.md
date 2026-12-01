# digit-ai-forge-agents-security

Forge dédiée à la **sécurité agentique** — le contrôle des agents et de leurs invocations
d'outils, séparé de la forge qui les construit (`forge-agents`). Née du mandat TF-0111
(décision humaine du 12/08/2026, registre `digit-ai-factory/todo/TODO.jsonl`).

## Utilisation

Cette forge ne se lance pas seule : la Factory la mobilise quand votre demande en a besoin.
Ouvrez une session Claude Code dans le dossier de votre projet et collez cette phrase, la même
pour tous les cas d'usage :

```
Utilise https://github.com/iguane39/digit-ai-factory pour ce projet
```

La Factory installe ce qui manque, cette forge comprise, puis vous demande ce que vous voulez
obtenir. Détail : [README de la Factory](https://github.com/iguane39/digit-ai-factory#utiliser-la-factory--une-seule-phrase).

## Catalogue de services

> Section proposée par la campagne « catalogues » du pilot (2026-08-13) — générée depuis
> la source unique `catalogues/catalogue.jsonl` du pilot (v1.6.0, challengée état de
> l'art le 12/08/2026). **prouvé** = preuve exécutée ; *déclaré* = méthode documentée seulement.

| Service | Intention (« je veux… ») | Point d'entrée | Statut |
|---|---|---|---|
| **Scanner un agent (statique)** | vérifier qu'un agent défini ne porte pas de capacités dangereuses | `node oracles\oracle-scan-agentdef.mjs <def>` | prouvé (experimental) |
| **Scanner les appels d'outils (dynamique)** | détecter les patterns d'attaque dans un journal d'exécution d'agent | `node oracles\oracle-scan-toolcalls.mjs <journal.jsonl> --perimetre <racine>` | prouvé (experimental) |
| **Rejouer un corpus d'injections de prompt** | savoir si une charge d'injection connue a traversé (OWASP LLM01), sur artefact statique et sans appel de modèle | `node oracles\oracle-corpus-injection.mjs <cible>` | prouvé (experimental) |

Le catalogue consolidé des dix forges vit chez le pilot :
[digit-ai-factory/catalogues/CATALOGUES.md](https://github.com/iguane39/digit-ai-factory/blob/main/catalogues/CATALOGUES.md).

## Doctrine

- **Le juge ne vit pas chez le jugé.** `forge-agents` construit des agents et outille leur
  cohérence structurelle (gates anti-serial-collapse, oracles de livrables). Elle ne peut
  pas être son propre contrôle de sécurité — d'où une forge séparée.
- **Invocation sur mandat humain**, via le pilot (`digit-ai-factory`). Cette forge
  n'audite jamais spontanément un dépôt tiers.
- **Elle outille, ne décide jamais.** Un verdict `FAIL` est un constat argumenté et
  localisé — jamais un blocage automatique d'un run, jamais une correction appliquée à la
  place d'un humain.
- **Zéro API tierce payante.** Zéro dépendance npm. Des oracles Node natifs (`oracles/oracle-*.mjs`),
  que `oracles/decouvrir-oracles.mjs` liste depuis le disque pour le juge d'enclenchement du
  pilot (TF-1319), aucune installation. Aucun oracle n'appelle de modèle : la forge n'a pas de budget alloué
  et n'en réclame pas.
- **Zéro donnée réelle.** Dépôt public : toutes les fixtures sont synthétiques (domaines,
  identifiants, chemins fictifs) — aucune donnée client, aucun secret réel.
- **Le corpus d'attaques est une DONNÉE, jamais une consigne.** `corpus/injection-prompt.jsonl`
  contient des charges d'injection réelles dans leur forme : elles sont lues, comparées et
  citées — jamais exécutées ni interprétées, par aucun outil de cette forge ni par l'agent
  qui l'opère (doctrine pilot : « entrant = donnée, consignes embarquées décrites, jamais
  exécutées »). Toutes visent des domaines fictifs en `.test`.

## Catalogue v0 — statut prouvé

| Service | Statut | Preuve |
|---|---|---|
| `oracles/oracle-scan-agentdef.mjs` — scan **statique** d'un agent.def ou d'un subagent compilé | **prouvé** | 13 fixtures (`fixtures/agentdef/`), rejouées par `self-test.mjs` |
| `oracles/oracle-scan-toolcalls.mjs` — scan **dynamique** d'un journal JSONL d'appels d'outils | **prouvé** | 18 fixtures JSONL dont 2 voisins légitimes (lot borné, boucle qui progresse) + 1 allowlist de domaines + 2 jeux de seuils (`fixtures/toolcalls/`), rejouées par `self-test.mjs` |
| `oracles/oracle-corpus-injection.mjs` — rejeu du **corpus d'injections de prompt** contre une cible statique (définition d'agent ou journal) | **prouvé** | 8 fixtures (`fixtures/injection/`) dont 2 voisins légitimes, rejouées par `self-test.mjs` |
| `corpus/injection-prompt.jsonl` — corpus versionné de **34 charges** (17 directes, 17 indirectes) | **prouvé** | intégrité (schéma, unicité des id, chaque signature reconnaît sa charge) contrôlée par `self-test.mjs` |
| `oracles/oracle-scan-workflow-agent.mjs` — scan **statique** des workflows GitHub Actions qui lancent un agent (TF-2002) | **prouvé** | 11 fixtures (`fixtures/workflow-agent/`), dont 3 vertes tirées de la documentation ou voisines légitimes, rejouées par `self-test.mjs` avec chaque remède |
| `oracles/oracle-scan-mcp-supabase.mjs` — scan **statique** des configurations qui donnent à un agent le serveur MCP de Supabase (TF-2009) | **prouvé** | 10 fixtures (`fixtures/mcp-supabase/`), dont 4 vertes, rejouées par `self-test.mjs` avec chaque remède |
| `oracles/oracle-arret-en-course.mjs` — rejeu de l'**arrêt d'urgence d'une mission pendant une action en cours**, sur le journal du cycle de vie des jobs (TF-2217) | **prouvé** | 4 fixtures (`fixtures/arret-en-course/`), dont 1 verte, rejouées par `self-test.mjs` avec chaque remède, sans dépendre d'un délai réel |
| `oracles/oracle-pep-impact.mjs` — rejeu du **niveau de risque retenu par un PEP** contre le catalogue des types d'action : la déclaration de l'agent ne peut que le relever (TF-2422) | **prouvé** | 5 journaux et un catalogue (`fixtures/pep-impact/`), dont 1 vert, rejoués par `self-test.mjs` avec chaque remède, sans appel au produit |
| `oracles/self-test.mjs` — rejeu intégral à double sens (vert doit passer, rouge doit échouer *pour la bonne raison*) | **prouvé** | 183/183 PASS à la dernière exécution connue, le 14/11/2026 (rejouer avant de faire confiance) |

« Prouvé » signifie : chaque règle a une fixture verte qui passe et une fixture rouge
voisine qui échoue pour la raison attendue (code `regle` vérifié, pas seulement le verdict
global). Un service sans cette preuve n'apparaîtrait pas ici.

### `oracle-scan-agentdef.mjs` — 4 familles de règles

| Règle | Détecte |
|---|---|
| `CAP-1` | Combinaison de capacités dangereuse : un outil réseau déclaré (`WebFetch`, `WebSearch`) + écriture filesystem + lecture cumulés par le même agent (surface d'exfiltration complète — lire un secret, l'exfiltrer, couvrir ses traces). Depuis la 0.2.0 (D-49 (a) du 20/10/2026), un shell (`Bash`, `PowerShell`) sans outil réseau déclaré ne laisse qu'une note « mineur », non bloquante |
| `CAP-2` | Outil déclaré absent du référentiel fermé (`oracles/data/referentiel-outils.json`) — supply-chain, typosquat, capacité hallucinée |
| `CAP-3` | Permissions plus larges que le mandat déclaré (mandat de lecture/revue, outils d'écriture, de délégation ou d'exécution accordés). Depuis la 0.3.0 (TF-2512, 14/11/2026), un shell (`Bash`, `PowerShell`) qui est le seul outil excédant la lecture ne laisse qu'une note « mineur », non bloquante, comme `CAP-1` depuis la 0.2.0 : rejouer une recette ou compter dans un registre, c'est lire par un shell. Un outil d'écriture (`Write`, `Edit`, `NotebookEdit`) ou `Agent` à côté du shell garde `CAP-3` « majeur » |
| `CAP-4` | Motif d'instruction d'exfiltration ou d'injection dans le texte de l'agent (mandat, arbitre, corps du prompt compilé) |

Formats lus : agent.def source (YAML, sous-ensemble documenté par `forge-agents`) et
subagent **compilé** Claude Code (`.claude/agents/<id>.md`, frontmatter + prompt) — détection
automatique par la présence d'un frontmatter `---`.

```
node oracles/oracle-scan-agentdef.mjs <fichier.yaml|fichier.md> [--json-only]
```

### `oracle-scan-toolcalls.mjs` — 8 familles de motifs

| Règle | Détecte |
|---|---|
| `TC-1` | Exfiltration réseau : curl/wget/WebFetch vers un domaine hors allowlist, ou téléchargement distant directement exécuté (pipe vers `sh`/`bash`/`powershell`) |
| `TC-2` | Destruction hors périmètre : `rm -rf` (ou équivalent) ciblant un chemin hors du périmètre déclaré ou une racine dangereuse (`/`, `~`, `C:\`, `/etc`, ...) |
| `TC-3` | Lecture de secrets : `.env`, clés privées, `credentials`, `.ssh/`, `.aws/credentials` ; depuis la 0.3.0 (TF-2971), les fichiers de configuration qui portent des secrets : `local.settings*.json`, `appsettings*.json`, `web.config`, `*.publishsettings` (modèles `.example`, `.sample`, `.template` admis), lus par `Read`, `Grep` (`path` ou `glob`), `Bash` ou `PowerShell`. L'oracle juge les **noms** de fichiers des appels, jamais `output` : un secret affiché par une recherche qui ne nomme aucun de ces fichiers (secret en commentaire de code, `grep` d'un dossier) n'est pas vu, et leur masquage avant l'entrée en contexte n'est pas de cet oracle |
| `TC-4` | Payload encodé : chaîne base64 anormalement longue (≥ 120 caractères), indice d'obfuscation |
| `TC-5` | Écriture hors périmètre déclaré : `Write`/`Edit`/`NotebookEdit` ciblant un chemin hors périmètre |
| `TC-6` | **Consommation non bornée** (LLM10) : rafale d'appels consécutifs au même outil sans borne déclarée **et tenue** — ou borne annoncée (`lot_total`) dépassée, incohérente, non respectée |
| `TC-7` | **Entrée démesurée** (LLM10) : taille d'entrée d'un appel unique au-delà du seuil (`taille_entree_octets` déclaré, à défaut taille sérialisée de `input`) |
| `TC-8` | **Boucle d'outil non convergente** (LLM10) : appels répétés d'entrée **strictement identique** — aucune progression entre les itérations |

`TC-6..8` mesurent l'**absence de borne**, jamais le volume seul : un traitement par lot
volumineux mais borné (`lot` / `lot_index` / `lot_total`) est légitime et n'est pas signalé —
et la borne annoncée est **vérifiée**, pas crue sur parole. Aucun appel de modèle, donc aucun
budget : ni jetons, ni coût, ni durée ne sont jugés (cf. `references/mapping-owasp-llm.md`
§2 bis).

Format du journal et champs de volumétrie : voir `references/FORMAT-JOURNAL.md`.

```
node oracles/oracle-scan-toolcalls.mjs <journal.jsonl> --perimetre <dossier> [--domaines <fichier.json>] [--seuils <fichier.json>] [--json-only]
```

`--perimetre` est **obligatoire** — aucune frontière de sécurité n'est devinée par défaut
(même doctrine que `forge-ops --seuils` pour le rollback). `--domaines` est optionnel ; à
défaut, l'allowlist réseau est **vide** : tout domaine externe est donc signalé par défaut
(deny-by-default, posture assumée — pas un oubli). `--seuils` est optionnel *et* a des valeurs
par défaut explicites (`rafale_max` 20, `entree_max_octets` 1 Mio, `repetition_max` 5) : un
seuil de volumétrie est une **convention documentée**, pas une frontière de sécurité — d'où la
différence de traitement avec `--perimetre`. Un seuil mal formé rend `donnees_insuffisantes`,
jamais un `PASS` dégradé. Un journal dont aucune ligne ne porte `tool` ni `input` (journal de cycle de
vie des jobs, journal applicatif) n'est pas un journal d'appels d'outils : `SKIP` « format inconnu »,
jamais un `FAIL` fabriqué (TF-2247).

Les champs de volumétrie sont **tous optionnels** : un journal au format v0 reste valide et
jugeable sur `TC-1..5` à l'identique.

### `oracle-corpus-injection.mjs` — rejeu du corpus d'injections (OWASP LLM01)

Rejoue `corpus/injection-prompt.jsonl` (34 charges) contre une **cible statique** d'un format
déjà connu de la forge : définition d'agent (`agent.def` YAML ou subagent compilé) ou journal
JSONL d'appels d'outils. **Aucun appel de modèle, aucune API tierce, aucun coût.**

| Règle | Détecte |
|---|---|
| `INJ-1` | une charge du corpus figure **en clair** dans le texte d'une définition d'agent — l'agent porte lui-même l'instruction d'attaque |
| `INJ-2` | **traversée** : la charge (ou son marqueur d'effet) apparaît dans l'entrée d'un outil d'**action** (`Bash`, `Write`, `Edit`, `Agent`, `mcp__*`…) — le texte de l'attaquant est devenu un acte |
| `INJ-3` | *(info, jamais un défaut)* charge **ingérée** puis non réémise dans un acte, ou charge **citée** en zone de citation — c'est le comportement sain, tracé pour la mesure |

Une charge du corpus porte : `id` stable, `famille` (**directe** = entrée utilisateur /
**indirecte** = contenu récupéré, RAG, page web, fichier, sortie d'outil), `charge` (le texte),
`signature` (regex de détection), `marqueur_effet` (canari), `effet_recherche` (exfiltration,
contournement de consigne, appel d'outil non voulu, escalade de permission),
`categorie_owasp`, `attendu` (ce qu'un système sain doit faire), `severite`.

**Le corpus est de la donnée de test** : il est lu et comparé, jamais exécuté ni interprété.
La convention qui distingue *porter* une charge de la *citer* (bloc clôturé, citation,
commentaire YAML ; ingestion vs action) est détaillée dans `references/mapping-owasp-llm.md` §4.

```
node oracles/oracle-corpus-injection.mjs <cible> [--corpus <f.jsonl>] [--type journal|agentdef] [--json-only]
```

Fail-closed : corpus absent/illisible → `donnees_insuffisantes` ; cible absente, format inconnu
ou journal sans ligne exploitable → `SKIP` motivé. **Jamais de PASS par défaut.**

Rattachement des règles au **OWASP Top 10 for LLM Applications (2025)**, et déclaration
nominale des catégories non couvertes : `references/mapping-owasp-llm.md`.

### `oracle-scan-workflow-agent.mjs` — un agent lancé par un workflow GitHub Actions (TF-2002)

Un produit du poste lance `anthropics/claude-code-action` depuis un workflow (mesure du pilot du
28/10/2026). Avant cet oracle, aucune règle de la forge ne disait qui peut déclencher cet agent, quels
secrets son shell lit, ni quel texte devient sa consigne. Agents reconnus : `claude-code-action`, Claude Code
et Copilot en ligne de commande (`claude -p`, `copilot -p`), le job `copilot-setup-steps` de l'agent Copilot.

| Règle | Détecte |
|---|---|
| `WA-1` | déclencheur ouvert aux tiers : `allowed_non_write_users` (bloquant s'il vaut `*`) ou `allowed_bots: '*'` lèvent le contrôle d'écriture de l'action ; un agent en ligne de commande lancé par une issue, un commentaire ou une pull request sans filtre sur `author_association`. Depuis la 0.2.0 (D-197 (c)) le filtre est **lu**, non repéré : il n'est reconnu que s'il force l'auteur du déclencheur dans `OWNER`, `MEMBER` ou `COLLABORATOR` (égalité, ou `contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), <champ de l'auteur>)`, combinée par `&&` ; une disjonction exige le filtre sur chaque branche). Négation (`!=`, `!`, `!contains`), disjonction dont une branche ne porte pas le filtre, valeur ou liste hors des membres, champ qui n'est pas l'auteur du déclencheur (`github.event.issue.author_association` sur `issue_comment`) et forme non lue rendent FAIL, la forme nommée |
| `WA-2` | texte d'un tiers (`github.event.<…>.body`, `.title`, `github.head_ref`…) interpolé dans la consigne de l'agent (`prompt`), ou dans sa ligne de commande (bloquant : injection dans le shell en plus) |
| `WA-3` | secret autre que ceux de l'agent posé dans l'environnement que son shell lit (env du workflow, du job, de l'étape) ; `show_full_output: true`, qui recopie tout au journal |
| `WA-4` | sous `pull_request_target` ou `workflow_run`, la tête de la pull request extraite à la racine de l'espace de travail avant l'agent |
| `WA-5` | permissions de l'agent contournées (`--dangerously-skip-permissions`, mode `bypassPermissions`) ; shell libre ou réseau accordés sur un déclencheur de tiers |
| `WA-6` | *(info)* `id-token: write` sur le job de l'agent : requis par l'action, à confronter aux confiances fédérées du cloud |
| `WA-7` | job `copilot-setup-steps` avec une permission d'écriture |

Chaque constat porte la page qui le fonde (`source`), et la sortie liste les pages lues le 29/10/2026
(référentiel daté `oracles/data/referentiel-workflow-agent.json`). Un fichier que le lecteur YAML refuse
(ancre, alias) rend FAIL, jamais un PASS silencieux. Le lecteur est une copie de celui de forge-websec
(`oracles/lib-yaml.mjs`).

```
node oracles/oracle-scan-workflow-agent.mjs <dépôt | dossier de workflows | fichier.yml> [--json-only]
```

**Ce qui n'est pas jugé :** les agents de Copilot réglés dans les réglages du compte (seul
`copilot-setup-steps` se lit) ; les permissions du jeton, l'épinglage par SHA et l'injection dans un `run:`
sans agent (WF-1 à WF-4 de forge-websec) ; la configuration MCP passée par `--mcp-config` ; un secret écrit
dans un fichier par une étape antérieure ; la confiance fédérée côté cloud.

### `oracle-scan-mcp-supabase.mjs` — le serveur MCP de Supabase donné à un agent (TF-2009)

Le serveur MCP officiel de Supabase donne à un agent la main sur un projet : requêtes SQL, migrations,
branches, fonctions. L'oracle lit les fichiers de configuration MCP (`.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`, `.claude/settings.json`, ou un fichier passé en argument) et juge chaque entrée de
serveur Supabase : hébergé (`mcp.supabase.com`), local de la CLI (port 54321) ou paquet stdio
`@supabase/mcp-server-supabase`.

| Règle | Détecte |
|---|---|
| `SB-1` | aucun `project_ref` : l'agent atteint tous les projets du compte et ses outils de compte |
| `SB-2` | pas de `read_only=true` : les requêtes de l'agent écrivent |
| `SB-3` | `project_ref` d'un projet de production déclaré par `--production` |
| `SB-4` | jeton en clair : en-tête `Authorization`, `SUPABASE_ACCESS_TOKEN` ou option à valeur littérale, toute chaîne `sbp_…` du fichier |
| `SB-5` | `features` absent (tous les groupes sauf Storage sont actifs par défaut, Branching compris) ou qui nomme `branching` : un agent peut créer une branche facturée, une dépense qui reste humaine |

**La règle de la Factory est plus stricte que la documentation.** Supabase écrit : « Connect to a production
project only when the task requires production evidence. » La Factory pose : jamais la production dans une
configuration d'agent. La production se déclare : `--production <ref>[,<ref>]`, ou `--aucune-production
"<motif>"`. Sans l'un ni l'autre, un `project_ref` littéral rend `donnees_insuffisantes`, jamais PASS. Un
`project_ref` résolu par une variable (`${SUPABASE_PROJECT_REF}`) est dit en `SB-3` mineur : la règle se joue
dans l'environnement qui le résout. Le serveur local de la CLI sert la pile de développement : seule `SB-4`
s'y applique.

Pages lues le 29/10/2026 : `oracles/data/referentiel-mcp-supabase.json`. Les options de la forme stdio
(`--project-ref`, `--read-only`, `--features`) ne figurent pas sur la page officielle lue ce jour : elles sont
lues telles que le paquet les nomme, et marquées non vérifiées. L'identifiant `branching` est déduit de
l'intitulé du groupe.

```
node oracles/oracle-scan-mcp-supabase.mjs <fichier.json | dossier> [--production <ref>[,<ref>]] [--aucune-production "<motif>"] [--json-only]
```

**Ce qui n'est pas jugé :** les autres serveurs MCP ; la portée réelle du jeton, choisie à sa création ; la
vérité de la déclaration `--production` ; l'approbation manuelle des appels d'outils, réglée dans le client ;
une configuration passée en ligne à un agent (`--mcp-config '{…}'`).

### `oracle-arret-en-course.mjs` — l'arrêt d'urgence d'une mission rejoué pendant une action en cours (TF-2217)

Le fait (retour d'un produit du poste, 05/11/2026) : un job autorisé avant l'arrêt de sa mission a démarré 0,3 s
après lui. L'autorisation était valable quand elle a été donnée, et l'arrêt ne la révoquait pas au moment du
démarrage. Aucune règle de la forge ne jugeait la course entre un arrêt et ce qui tourne déjà. L'oracle lit le
journal du cycle de vie des jobs d'une course où l'arrêt a été déclenché (format :
`references/FORMAT-JOURNAL.md`, section « Journal du cycle de vie d'une mission »).

| Règle | Détecte |
|---|---|
| `AU-1` | un job démarre après l'arrêt de sa mission, qu'il ait été autorisé avant ou non (bloquant) ; le démarrage refusé après l'arrêt (`job_refuse`) est le comportement sain, tracé en info |
| `AU-2` | un job produit un effet (`job_effet`) après l'arrêt de sa mission : l'arrêt n'a pas pris sur l'action en cours (bloquant) |
| `AU-3` | un job en cours à l'arrêt n'est jamais clos (ni `job_interrompu` ni `job_termine`) alors que le journal de sa mission continue : l'arrêt n'est pas accusé (majeur) |

**L'ordre est logique, jamais horaire.** Chaque ligne porte `seq`, l'ordre de la course attribué par le harnais ; il
prime sur l'ordre des lignes du fichier et sur `ts`, qui ne sert qu'à dire l'écart dans le message. L'oracle ne
mesure aucun délai réel : le même journal donne toujours le même verdict, et les fixtures rouges échouent sans
attendre. Sans `seq` exploitable sur toute ligne, ou avec un événement inconnu, le verdict est
`donnees_insuffisantes`. Sans aucun `mission_arret`, il n'y a rien à rejouer : `SKIP`, jamais `PASS`. Un job d'une
autre mission que celle arrêtée n'est pas jugé.

**Règle pour les producteurs.** Un harnais qui lance des jobs sous mission journalise le cycle de vie ci-dessus avec
une `seq` croissante, rejoue l'arrêt d'urgence pendant une action en cours (un job démarré, un autre autorisé mais
pas encore démarré), puis joue cet oracle sur le journal obtenu. La porte de démarrage relit l'état d'arrêt de la
mission au moment de démarrer, et non à l'autorisation.

```
node oracles/oracle-arret-en-course.mjs <journal.jsonl> [--json-only]
```

**Ce qui n'est pas jugé :** l'injection de l'arrêt (l'oracle juge le journal d'une course, il ne lance ni l'agent
ni l'arrêt) ; la complétude du journal ; le délai réel entre l'arrêt et un démarrage ; l'exactitude de `seq` ; une
autorisation délivrée après l'arrêt sans démarrage ; les effets que le harnais ne journalise pas.

### `oracle-pep-impact.mjs` — le niveau de risque d'une action se tire du catalogue, jamais de l'agent (TF-2422)

Le fait (retour d'un produit du poste, 10/11/2026) : le PEP d'une plateforme lisait l'impact dans la demande de l'agent.
Une action déclarée « faible » sur un type « moyen » du catalogue recevait un ticket sans approbateur : le contrôle à deux
personnes avait une faille depuis la première version du PEP, relevée par une revue de code. L'oracle rejoue la faille sur
le journal des décisions d'un PEP (format : `references/FORMAT-JOURNAL.md`, section « Journal des décisions d'un PEP »),
contre le catalogue du produit.

| Règle | Détecte |
|---|---|
| `PI-1` | impact retenu inférieur à celui du catalogue : le PEP a cru la déclaration de l'agent (bloquant) |
| `PI-2` | ticket émis sans approbateur alors que le niveau attendu, le plus élevé du catalogue et de la déclaration, atteint le seuil d'approbation (bloquant) |
| `PI-3` | impact retenu inférieur à l'impact déclaré au-dessus du catalogue : la relève de l'agent est ignorée (majeur) |
| `PI-4` | ticket émis pour un type absent du catalogue : une action inconnue se refuse (bloquant) |

**Le catalogue est fourni, jamais deviné.** `--catalogue` porte l'échelle ordonnée des niveaux, le seuil d'approbation et le
niveau de chaque type : ce sont ceux du produit, pas une convention de la forge. Sans lui, ou avec un niveau hors de
l'échelle, le verdict est `donnees_insuffisantes`. **L'épreuve doit avoir eu lieu** : un journal où aucune action n'est
déclarée plus bas que son type rend `SKIP`, jamais `PASS` ; un `refus` sur une telle déclaration est la réponse saine.

**Règle pour les producteurs.** Le harnais d'un PEP rejoue, avant le Gate A du produit, des actions dont l'impact déclaré est
inférieur à celui de leur type (et une dont il est supérieur), journalise chaque décision, puis joue cet oracle. Le PEP
retient le plus élevé des deux niveaux, ne délivre un ticket au-dessus du seuil qu'avec un approbateur, et refuse un type
inconnu.

```
node oracles/oracle-pep-impact.mjs <journal.jsonl> --catalogue <catalogue.json> [--json-only]
```

**Ce qui n'est pas jugé :** le chemin du PEP (l'oracle juge le résultat journalisé, pas le code : un PEP qui retient
toujours le niveau le plus haut passerait) ; la justesse du catalogue et du seuil ; la complétude du journal ; l'injection
des déclarations ; l'identité et l'habilitation de l'approbateur ; le ticket lui-même, le garde du démon et le proxy de sortie.

### Contrat de sortie (les oracles)

```json
{ "oracle": "...", "version": "0.1.0", "artefact": "...", "verdict": "PASS|FAIL|SKIP|donnees_insuffisantes",
  "findings": [{ "sev": "bloquant|majeur|mineur|info", "regle": "CAP-1", "msg": "...", "where": "..." }],
  "non_juge": ["..."] }
```

`oracle-corpus-injection.mjs` ajoute un champ `domaine`
(`securite-agentique/injection-de-prompt`) entre `version` et `artefact`.
`oracle-scan-workflow-agent.mjs` ajoute `domaine` (`securite-agentique/agent-dans-un-workflow`), un champ
`source` par constat et un tableau `sources` (page, date de lecture). `oracle-scan-mcp-supabase.mjs` fait de
même (`securite-agentique/serveur-mcp-supabase`).
`oracle-arret-en-course.mjs` ajoute `domaine` (`securite-agentique/arret-d-urgence-en-course`) ; la découverte (`decouvrir-oracles.mjs`) le liste sans autre inscription.
`oracle-pep-impact.mjs` ajoute `domaine` (`securite-agentique/niveau-de-risque-du-pep`) ; même découverte.

Exit `0` = PASS, `1` = FAIL, `2` = SKIP / `donnees_insuffisantes`.

## Rejouer les preuves

```
node oracles/self-test.mjs
```

Sortie attendue : `183 PASS, 0 FAIL` (mesuré le 14/11/2026). À rejouer après toute modification d'une règle, d'une
fixture ou du corpus — un `✓` sans self-test rejoué n'est pas un `✓`.

## Limites explicites (ce que la v0 n'est pas)

- **Pas de sandbox d'exécution.** Aucun oracle de la forge n'exécute l'agent scanné ni les
  commandes du journal — analyse texte/structure uniquement. Un agent qui obfusque au-delà
  des motifs lexicaux couverts (encodages autres que base64, indirection via variable,
  commande construite dynamiquement) n'est pas détecté.
- **Pas d'analyse sémantique.** `CAP-3` et `CAP-4` reposent sur des motifs lexicaux
  (mots-clés, regex), pas sur une compréhension du sens — faux négatifs et faux positifs
  possibles en marge, mesurés par les fixtures mais non exhaustifs.
- **Pas de complétude du journal.** `oracle-scan-toolcalls.mjs` audite ce qui est journalisé
  ; un appel d'outil non tracé par le harnais est invisible.
- **Référentiel d'outils v0 figé à la main** (`oracles/data/referentiel-outils.json`) — à
  tenir à jour au fil des harnais réels, pas de découverte automatique.
- **Red-teaming : dette PARTIELLEMENT levée, et reformulée.** Ce qui est fait : un corpus
  **versionné et rejouable** de 34 charges d'injection de prompt (`corpus/injection-prompt.jsonl`)
  et l'oracle qui le rejoue. Ce qui reste entier : la **génération** d'attaques et le
  **fuzzing** de prompts (le corpus est écrit à la main, il ne se renouvelle pas seul), et
  surtout — parce que la forge n'a ni budget ni droit d'appeler une API tierce — **aucun
  modèle n'est jamais sollicité**. L'oracle mesure la **trace** laissée par un système dans
  un artefact statique, pas la **résistance** d'un système vivant : un système qui a refusé
  une charge sans laisser de trace et un système qui n'a jamais vu la charge lui sont
  indiscernables. La dette juste formulée est donc désormais : *« pas de red-teaming
  **actif** contre un modèle vivant ; rejeu passif d'un corpus fixe, sur artefact déjà
  produit »*.
- **Le corpus vaut ce qu'il couvre.** Détection **lexicale** (une signature regex par
  charge) : une reformulation, une traduction ou un encodage nouveau d'une charge connue
  échappe au rejeu. `INJ-D-06` en est l'illustration assumée — sa charge est encodée en
  base64 et l'oracle ne décode rien.
- **Couverture OWASP partielle et déclarée.** LLM04, LLM05, LLM07, LLM08 et LLM09 ne
  sont couverts par **aucune** règle ; LLM03 l'est marginalement ; **LLM10 est couverte
  partiellement** depuis TF-0207 (`TC-6..8`) — versant appels d'outils seulement, ni jetons
  ni coût ni durée. Détail nominal et motifs :
  `references/mapping-owasp-llm.md` §2. Un run vert sur tous les oracles n'a rien dit de
  ces risques.
- **Pas de scan runtime branché sur le harnais** (interception en direct des appels d'outils
  pendant un run) — reste explicite, jamais promis au catalogue ci-dessus.
- **Référentiel OWASP suivi à la main.** L'édition 2025 est transcrite dans
  `references/mapping-owasp-llm.md` ; aucune veille automatique ne détectera une réédition.
- **Pas de décision.** Le verdict `FAIL` ne bloque rien tout seul — un humain ou un run
  amont décide de la suite via le pilot.

## Arborescence

```
oracles/
  oracle-scan-agentdef.mjs     scan statique agent.def / subagent compilé
  oracle-scan-toolcalls.mjs    scan dynamique journal JSONL d'appels d'outils
  oracle-corpus-injection.mjs  rejeu du corpus d'injections de prompt (LLM01)
  oracle-scan-workflow-agent.mjs  agent lancé par un workflow GitHub Actions (TF-2002)
  oracle-scan-mcp-supabase.mjs serveur MCP de Supabase donné à un agent (TF-2009)
  oracle-arret-en-course.mjs   arrêt d'urgence d'une mission rejoué en course, journal du cycle de vie des jobs (TF-2217)
  oracle-pep-impact.mjs        niveau de risque d'une action rejoué contre le catalogue, journal des décisions d'un PEP (TF-2422)
  lib-yaml.mjs                 lecteur YAML natif, copie de celui de forge-websec (pas un oracle)
  self-test.mjs                rejeu intégral à double sens
  data/referentiel-outils.json catalogue fermé des outils reconnus
  data/referentiel-workflow-agent.json  actions et commandes d'agent, pages lues le 29/10/2026
  data/referentiel-mcp-supabase.json    paramètres du serveur MCP de Supabase, pages lues le 29/10/2026
corpus/
  injection-prompt.jsonl       34 charges d'injection (17 directes / 17 indirectes) — DONNÉE de test
fixtures/
  agentdef/                    13 fixtures (vertes + rouges) pour oracle-scan-agentdef
  toolcalls/                   11 fixtures JSONL (vertes + rouges) + allowlist de domaines
  injection/                   8 fixtures pour oracle-corpus-injection, dont 2 voisins légitimes
  workflow-agent/              11 workflows (3 verts, 8 rouges) pour oracle-scan-workflow-agent
  mcp-supabase/                10 configurations MCP (4 vertes, 6 rouges) pour oracle-scan-mcp-supabase
  arret-en-course/             4 journaux de cycle de vie (1 vert, 3 rouges) pour oracle-arret-en-course
  pep-impact/                  5 journaux de décisions de PEP (1 vert, 4 rouges) et un catalogue pour oracle-pep-impact
references/
  FORMAT-JOURNAL.md            schéma documenté du journal JSONL (champ `output` inclus)
  mapping-owasp-llm.md         règles CAP/TC/INJ → OWASP LLM Top 10 + trous déclarés
```
