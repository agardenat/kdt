# Changelog

Toutes les versions publiées de kdt, la plus récente en premier. Chaque entrée reprend le
sujet du commit qui l'a apportée : type, portée, et ce qui change pour qui utilise l'outil.
Le versionnement suit [SemVer](https://semver.org/lang/fr/) et chaque version correspond au
tag `v<version>` qui a déclenché sa publication.

Les entrées jusqu'à la 1.24.0 incluse ont été reconstruites après coup depuis l'historique git :
elles disent ce que chaque version a apporté, pas ce qui en avait été annoncé à l'époque.

## [2.16.0] — 2026-12-28

- **feat(login)** — `kdt login` prépare les sources de secrets dans le terminal : session ouverte ou
  renouvelée, valeurs manquantes demandées et gardées, chaque source vérifiée, kubeconfig de kdt relu.
  Une valeur refusée est effacée et redemandée. Sort en `1` si quelque chose n'est pas prêt.
- **feat(init)** — `kdt init` ajoute à `secrets.env`, en commentaire, les variables `${VAR}` de la
  configuration qui n'y sont pas encore, pour les renseigner d'avance ; `--dry-run` affiche sans
  écrire. Clé `variables` : la description de chacune.
- **feat(secrets)** — un template `kind: secrets` peut déclarer ce que sa source attend de la
  personne : `session`, `asks`, `check`. À l'ouverture d'un contexte à rebond, une valeur manquante
  est demandée et gardée dans la source, au lieu de poser à chaque lancement la question du serveur.
- **fix(jump)** — `kubectl` ne perd plus l'accès au contexte après un refus isolé : un mot de passe
  saisi qui avait déjà ouvert une session était oublié, et effacé de la source, au premier refus d'une
  session de fond ; les sessions suivantes échouaient en « attend une réponse, qui ne se donne qu'à
  l'ouverture du contexte ». Il est maintenant retenté, et abandonné au troisième refus de suite.

## [2.15.0] — 2026-12-27

- **feat(kubeconfig)** — clé `kubeconfig` : kdt peut avoir un kubeconfig à lui, relu à chaque
  démarrage depuis une référence `secret:` (YAML ou base64) et lu avant le kubeconfig standard, qui
  n'est jamais remplacé. Une source injoignable laisse la copie précédente en service et le dit.
  `--check-config` lit aussi la source et donne le nombre de contextes.
- **feat(ctx)** — `kdt-<contexte>` est déclaré pour **tout** contexte ouvert, plus seulement derrière
  un rebond, et devient le contexte courant de kubectl le temps de la session ; le précédent est rendu
  à la sortie. Un user qui ne vient que du kubeconfig de kdt est recopié le temps de la session.
  Clé `kube_context` : `current` (défaut), `declared` (contexte courant inchangé) ou `none`.
  - l'entrée est écrite dans le premier fichier de `KUBECONFIG` qui existe, sinon `~/.kube/config`,
    créé s'il manque ;
  - `kdt` lancé sur un `kdt-<contexte>` (contexte courant ou `--context`) ouvre le contexte d'origine.
- **fix(exec)** — `E` nomme toujours son contexte à `kubectl`, même quand kdt a été lancé sans
  `--context` : le shell ne suit plus un contexte courant changé entre-temps.

## [2.14.1] — 2026-12-04

- **fix(jump)** — un mot de passe expiré n'est plus présenté comme une question de plus : quand le
  serveur impose un changement (`Current Password:`, `(current) UNIX password`, `Password expired`,
  `New password:`…), l'ouverture du rebond s'arrête sur « mot de passe expiré » avec la fin de la
  sortie, et rien n'est saisi ni retenu. Clé `expired` pour adapter la détection.

## [2.14.0] — 2026-12-04

- **feat(config)** — le fichier de configuration peut ne plus contenir ni secret ni commande, et
  être partagé :
  - `${VAR}` dans une valeur, lue dans l'environnement puis dans `secrets.env` à côté du fichier,
    `${VAR:-défaut}` pour une variable facultative ;
    une valeur faite de variables absentes vaut clé absente (le compte est alors demandé), les
    variables absentes et un `secrets.env` lisible par d'autres sont signalés au démarrage ;
  - couche personnelle `local/config.yaml` fusionnée par-dessus (clé par clé, `~` retire, listes
    à `name` fusionnées par nom, `!remove` retire un élément) ; `language` et `hide_top_panel` y
    sont écrits dès que `local/` existe ;
  - templates `kind: jump` et `kind: secrets` dans `templates_dir`, appelés par `template` et
    `params` ; lus seulement s'ils appartiennent à la personne et ne sont inscriptibles par
    personne d'autre, et, si `/etc/kdt/allowed_signers` existe, depuis un clone git au `HEAD`
    signé par une de ses clés, sans fichier modifié ni ajouté.
- **feat(secrets)** — références `secret:<source>:<référence>[#<champ>]` pour `api_key`, le compte
  d'un rebond et ses réponses, lues par une commande de template à la première utilisation,
  gardées en mémoire seulement ; une source avec `store`/`drop` retient ce qui est saisi.
- **feat(jump)** — `answers` répond aux questions d'un rebond depuis un secret, puis depuis la
  valeur retenue (`remember`), puis demande ; une réponse refusée n'est plus essayée et une valeur
  retenue refusée est effacée. `user` accepte une référence, `remember_user` retient le compte
  saisi. Sans rien de tout cela, compte et mot de passe sont demandés comme avant.
- **feat(cli)** — `--check-config` montre la configuration telle que kdt la lit (couche,
  variables, rebonds construits par leurs templates, sources), `--check-secret <référence>` lit une
  référence et n'en donne que la longueur ; code de sortie non nul en cas de problème.

## [2.13.1] — 2026-11-24

- **fix(jump)** — `kubectl --context kdt-<contexte>` ne tombe plus au timeout derrière un bastion
  lent : ses connexions (et celles de `E`) passent devant celles de kdt sur le premier saut, deux
  sessions d'avance lui sont réservées tant que le contexte existe, et une connexion abandonnée
  pendant son attente ne consomme plus de session de bastion.

## [2.13.0] — 2026-11-24

- **feat(jump)** — un contexte joint par rebond est ouvert aux autres outils le temps de la
  session : kdt déclare `kdt-<contexte>` dans le kubeconfig, à travers le même proxy SOCKS5 à jeton
  (`proxy-url`), et `kubectl --context kdt-<contexte>`, `helm`, `flux` joignent le cluster depuis un
  autre terminal. Le nom est affiché dans le bandeau.
  - le cluster d'origine est recopié avec le `proxy-url`, le user est référencé, pas recopié ;
  - les entrées portent une extension `kdt` (pid du processus) : une deuxième instance prend
    `kdt-<contexte>-2`, une entrée sans cette marque n'est jamais écrasée ;
  - retirées en quittant, au `:ctx`, sur `SIGTERM` et à la fermeture du terminal ; celles d'un kdt
    tué sont purgées à la prochaine écriture ; absentes de la liste de `:ctx` ;
  - `jumps[].alias: false` désactive l'écriture ; ces connexions comptent dans `max_sessions`.

## [2.12.0] — 2026-11-23

- **fix(config)** — une erreur dans le fichier de config n'est plus ignorée en silence : kdt
  retombait sur la config par défaut, sans rebonds ni fournisseurs IA, et un contexte joint par
  rebond tentait l'apiserver en direct. Le fichier écarté et la cause s'affichent maintenant sur la
  mire « cluster injoignable » puis dans la barre de messages.
- **feat(jump)** — `command` devient facultatif : sans lui, les lignes de `then` sont tapées dans
  un `sh` local (l'échappement `escape` est ignoré), pour un rebond qui n'est qu'un `ssh` direct.
  Un rebond sans `command` ni `then` échoue seul à l'ouverture de son contexte, sans invalider le
  reste du fichier.

## [2.11.0] — 2026-10-29

- **feat(ns)** — portée sur plusieurs namespaces, comme Rancher et k9s : `:wl a b c` (ou
  `-n a,b,c` au lancement, espaces et virgules indifférents) montre les trois namespaces à la fois.
  Chaque namespace est lu par sa propre liste, en parallèle, jamais par une liste cluster-wide
  filtrée : un utilisateur qui n'a des droits que sur quelques namespaces, un membre de projet
  Rancher par exemple, obtient sa vue sans avoir le droit de lister tout le cluster.
  - la complétion de la palette ne complète que le dernier mot et ne repropose pas les namespaces
    déjà tapés ; après un espace, `Entrée` lance la commande telle quelle ;
  - un namespace inconnu est signalé par un toast, sans casser la liste des autres ;
  - `N` ajoute ou retire le namespace de la ligne à la portée (refusé sur le dernier), `n` la
    remplace par ce seul namespace, `0` revient à tout le cluster ; dans la vue Events, `N` garde
    les nodes du pod ;
  - le bandeau affiche la portée (`a,b +N` au-delà de trois), les titres comptent sous la portée ;
    `:rbac` prend l'union des rôles atteints par les RoleBindings de la portée.

## [2.10.1] — 2026-10-28

- **fix(jump)** — avec `encode: true`, le relais `python3` du dernier saut est tapé en clair
  (`python3 -c '…'`) et non plus en base64 décodé par `exec` : l'historique du shell et l'audit de
  session du saut montrent le script tel qu'il s'exécute, un motif qu'un EDR ne prend plus pour une
  charge masquée.

## [2.10.0] — 2026-10-27

- **feat(jump)** — rebonds : un cluster que seul un hôte de rebond voit garde son entrée dans le
  kubeconfig, et la clé `jumps` du fichier de config dit par où passer. Le premier saut est une
  commande locale qui ouvre un shell (une CLI de bastion, un `ssh`…), les suivants des lignes tapées
  à chaque invite (`then`, `%u` pour le compte) ; au bout, kdt passe le terminal en mode brut et y
  ouvre le flux vers l'apiserver. Le client kube l'emprunte par un proxy SOCKS5 local protégé par
  un jeton, `E` (`kubectl exec`) aussi via `HTTPS_PROXY`, et le certificat reste vérifié contre le
  nom du kubeconfig :
  - compte et mots de passe des sauts demandés une fois, dans une fenêtre de kdt au lancement ou au
    `:ctx`, gardés en mémoire pour les sessions suivantes ; le déroulé des sessions n'est jamais
    montré, la fin de leur sortie seulement quand un saut échoue ;
  - une session par connexion, des sessions de réserve ouvertes d'avance (`spare`), et les premières
    connexions qui attendent la fenêtre au lieu d'ouvrir les leurs ;
  - invite du shell reconnue par `ready`, ou par une sonde tapée quand le terminal se tait — une
    invite décorée sur deux lignes ne bloque plus un saut ;
  - échappement `~` du `ssh` du premier saut compensé ; `encode: true` échappe le flux montant et le
    décode par `python3` sur le dernier saut, pour une CLI qui relaie le terminal par pexpect
    (`interact()` s'arrête au premier octet `0x1d`, et la connexion finissait en
    `tls handshake eof`).
- **feat(config)** — le fichier de config passe en YAML (`~/.config/kdt/config.yaml`) : un
  `config.json` trouvé à sa place est converti au premier lancement, mêmes clés et mêmes
  permissions, et gardé en `config.json.bak`. `L` et `²` ne réécrivent que la ligne de leur clé, les
  commentaires restent.

## [2.9.0] — 2026-10-12

- **feat(storage)** — la vue stockage gagne deux mondes, dans le TUI (`g` fait le tour claims →
  volumes → snapshots → attachments, `:snapshots`/`:vs`, `:attachments`/`:va`) comme dans kdt-web :
  - **snapshots** : VolumeSnapshotClass → VolumeSnapshot → VolumeSnapshotContent, avec les
    snapshots dont la classe est absente et les contenus qu'aucun snapshot ne désigne sous leur
    propre en-tête. Constats : erreur du snapshot, pas prêt au-delà de 10 min, contenu lié absent
    (plus restaurable), classe introuvable, claim source supprimée, contenu orphelin (`Retain` :
    toujours chez le fournisseur), suppression retenue par un finalizer, deux classes par défaut
    pour un pilote, pilote absent des CSIDriver. Sans les CRD `snapshot.storage.k8s.io`, le monde
    le dit au lieu de s'afficher vide ;
  - **attachments** : nœud → VolumeAttachment, l'en-tête du nœud comptant ses emplacements par
    pilote contre `CSINode.allocatable` (plein ou à 80 % signalé). Un VolumeAttachment en
    suppression dont le PV a disparu est un **fantôme** : son finalizer attend un détachement qui ne
    peut plus se faire, et le constat dit si `attached=true` impose de vérifier le disque chez le
    fournisseur avant de retirer le finalizer. Aussi : échec d'attachement ou de détachement, pas
    attaché au-delà de 5 min, nœud ou PV absent.

  Fantômes et contenus orphelins en `Retain` remontent dans les constats du cluster, visibles
  depuis tous les mondes. Le filtre `f` et la recherche `/` gardent l'en-tête de chaque ligne
  retenue.
- **fix(storage)** — TUI, monde volumes : les PV sans `storageClassName` (ou nommant une classe
  absente) ont leur en-tête « (classe absente) », comme dans kdt-web. Ils s'ajoutaient jusqu'ici
  à la suite des volumes de la dernière classe, au même retrait, et s'y lisaient comme rattachés.

## [2.8.2] — 2026-10-06

- **fix(web)** — vue Velero : le contenu d'un backup se déplie par le `▸` placé devant son nom,
  comme le pli d'un Schedule, ou par `Espace` sur la ligne. La pastille « ⊞ contenu » qui le
  faisait jusqu'ici suivait le nom, et un nom de backup horodaté la poussait hors de la colonne
  NAME, où elle n'était ni visible ni cliquable.

## [2.8.1] — 2026-10-06

- **fix(velero)** — le contenu d'un backup (`+`, ou le pli dans kdt-web) et le log du run (`l`) se
  lisent quand la BackupStorageLocation pointe un stockage interne au cluster
  (`s3Url: http://minio.velero.svc.cluster.local:9000`). L'URL signée par velero n'étant pas
  joignable depuis le poste, kdt la relit par un port-forward vers un pod prêt du Service désigné,
  en gardant l'en-tête `Host` couvert par la signature. Demande `pods/portforward` dans le
  namespace du Service ; si ce repli échoue aussi, le message `publicUrl` d'avant s'affiche, avec
  les deux erreurs.

## [2.8.0] — 2026-10-06

- **feat(rancher-backup)** — un Backup récurrent se déplie sur ses archives : `Espace` dans le TUI,
  le pli de la ligne dans kdt-web. L'opérateur ne crée aucun objet par run, chaque run est un
  fichier : kdt le lit par un `ls` exécuté dans le pod de l'opérateur (`pods/exec` dans son
  namespace) sur le montage du volume `pv-storage`, et seulement tant qu'un Backup est déplié. Une
  archive est rattachée par son nom `<backup>-<uid>-<horodatage>.tar.gz[.enc]`, la plus récente
  d'abord, avec son âge, sa taille, son chiffrement, et `Latest` sur `status.filename`, la cible de
  la restauration. Les archives sur S3 ne sont pas listées : une note le dit sous le Backup.

## [2.7.0] — 2026-10-05

- **feat(rancher-backup)** — vue `:rancher-backup` (alias `:rbackup`, `:bro`, `:resourcesets` ;
  `:rancher-restore` ouvre sur les Restores) pour rancher/backup-restore-operator, dans le TUI et
  dans kdt-web. Trois mondes par `g` : Backups (type, schedule, dernier succès, prochain run,
  rétention effective, stockage, chiffrement), Restores, ResourceSets ; l'âge du dernier backup
  réussi est dans le titre. L'échec se lit sur `Reconciling`, l'opérateur laissant `Ready=True` hérité
  du dernier succès. Constats : run récurrent manqué, opérateur absent ou sans pod prêt, ResourceSet
  inexistante, Secret de chiffrement absent ou sans clé `encryption-provider-config.yaml`, Backup non
  chiffré dont la ResourceSet retient des Secrets, aucun stockage, expression régulière refusée,
  Restore en échec. `o` sur un Backup : backup ponctuel calqué sur lui, ou restauration de sa
  dernière archive réussie (`prune: true`). `Ctrl-D` sur un Backup rappelle qu'aucune archive n'est
  supprimée. Dans kdt-web, la vue n'apparaît au rail que si `resources.cattle.io` est servi.

- **feat(nodes)** — colonne `INTERNAL-IP` dans la liste des nœuds, TUI et kdt-web, et `/` y cherche.

## [2.6.0] — 2026-09-28

- **feat(k8ssandra)** — la vue suit un K8ssandra multi-cluster. Sur un data plane, qui n'a pas de
  `K8ssandraCluster`, les `CassandraDatacenter`, leurs pods et leur ring n'avaient aucun parent et
  n'apparaissaient pas : ils sont désormais groupés sous un en-tête « data plane ». Sur le control
  plane, un datacenter déclaré avec un `k8sContext` s'affiche sous son `K8ssandraCluster` (`dc →`),
  avec l'état que k8ssandra-operator recopie et les nodes que le ring local entend par gossip ; ces
  lignes n'offrent aucune action, `y`/`e`/`Ctrl-D` n'y trouvent rien, puisque l'objet est sur
  l'autre cluster.

- **feat(k8ssandra)** — une `CassandraTask` en cours montre sa progression pod par pod : source d'un
  rebuild (`rebuild ← dc1`), pods traités sur le total, pod en cours, pods en échec. Lue dans
  l'annotation `control.k8ssandra.io/job-<uid>` que cass-operator pose sur les pods (vérifié sur
  1.15) ou dans `status.podStatuses` des versions récentes. Le datacenter porte la même note, car il
  reste `Ready` pendant tout un rebuild. Le node en cours affiche son streaming : pairs encore en
  session et volume de ces sessions, à côté de sa charge, sans pourcentage — en 3.11 les compteurs
  « reçus » de `netstats` ne sont pas cumulatifs et le total ne couvre que les sessions ouvertes.

- **fix(k8ssandra)** — le panneau `s` d'un node lit enfin `netstats` : pair, opération et volumes à
  recevoir et à envoyer par session, au lieu du JSON brut d'une réponse jamais observée jusque-là.

## [2.5.0] — 2026-09-27

- **feat(ai)** — le prompt de l'analyse IA (TUI `i`, kdt-web, rapport PDF `X`) s'ouvre sur un
  bloc `## Cluster` : version Kubernetes et distribution (k3s, RKE2, k0s, EKS, GKE, AKS, OpenShift,
  minikube, Talos, kind), nodes (kubelet, runtime, OS, architecture, `providerID`), add-ons lus aux
  groupes d'API servis avec leur version préférée, IngressClass et StorageClass avec la classe par
  défaut. Pour un évènement, la chaîne de propriétaires de l'objet (Pod → ReplicaSet → Deployment…)
  et ce qui gère sa racine : Flux Kustomization ou HelmRelease, réconciliation Flux désactivée,
  Application Argo CD, release Helm. Le prompt système en tire une règle : commandes et
  `apiVersion` conformes au cluster, jamais un composant absent, et pour un objet géré par
  GitOps ou Helm la correction dans la source suivie de la commande de resynchronisation plutôt
  qu'un `kubectl patch` écrasé à la réconciliation suivante.

## [2.4.0] — 2026-09-27

- **feat(web)** — la vue **Namespaces** rejoint kdt-web : les colonnes de `:ns`, la phase et son
  ton, labels et annotations dans le panneau, et « voir ses évènements » dans le menu d'une ligne,
  qui restreint la portée et ouvre les évènements comme `Entrée`. Un refus de lister les namespaces
  se dit au lieu de se rendre comme un cluster vide.

- **feat(web)** — la vue **Vulnérabilités** rejoint kdt-web : la ligne Kubernetes en tête quelle que
  soit la portée, les images de la portée au-dessus du plancher de sévérité, les mêmes colonnes et
  la même cible de patch. Les CVE d'une image se relisent sur son seul rapport à la sélection, et
  l'analyse IA reçoit cet enregistrement complet. Sans Trivy Operator, une bande le dit et la ligne
  Kubernetes reste.

- **refactor(vuln, namespaces)** — le modèle de lignes (`VulnRow`, `vuln_rows`), les
  enregistrements, le ton d'une sévérité, la cible de patch et le ton d'une phase de namespace
  quittent `ui.rs` pour `kdt::vulnerabilities` et `kdt::namespaces` ; `fetch_vulnerabilities` et
  `fetch_namespaces_view` ne sont plus que la couche qui dépose `vulnerabilities_inventory` et
  `namespaces_inventory`.

- **fix(vuln, namespaces)** — le détail d'une image et du risque Kubernetes (`pas de fix`,
  `(aucune)`, `cible patch`, `→ monter vers`), la colonne `→ TARGET` (`fixables`) et le titre de la
  vue Namespaces (`erreur`, `chargement`) étaient en français dans les deux langues : ils passent
  par la table de langue. Une cible de patch non résolue (réseau coupé) n'est plus peinte en vert,
  et l'enregistrement d'une image aux seules CVE basses n'est plus un avertissement.

- **feat(web)** — la vue **Reflector** rejoint kdt-web, avec les trois mondes du TUI : sources et
  leurs destinations, miroirs à plat, orphelins. Mêmes colonnes et mêmes verdicts, l'arbre replié
  par défaut, le filtre « problèmes » qui garde la source au-dessus d'une destination en échec.
  L'absence du contrôleur est dans la barre et les constats du cluster ont leur ligne. « voir la
  source » fait le saut de `s`, et le menu d'une ligne porte « forcer la re-réflexion » quand elle
  peut bouger quelque chose ; le serveur relit l'inventaire et rebâtit le plan depuis la ligne.

- **refactor(reflector)** — le modèle de lignes (`ReflWorld`, `ReflRow`, `build_refl_view`), les
  enregistrements synthétiques, le ton d'un statut et le plan d'un forçage quittent `ui.rs` pour
  `kdt::reflector`, et `fetch_reflector` n'est plus que la couche qui dépose `reflector_inventory`.

- **fix(reflector)** — un orphelin s'affichait `orphelin` / `ORPHAN` dans les deux langues, et son
  enregistrement parlait français quelle que soit la langue choisie : les trois libellés passent
  par la table de langue.

- **feat(web)** — la vue **Argo CD** rejoint kdt-web, avec les quatre mondes du TUI : Applications,
  ApplicationSets, AppProjects, dépôts et clusters. Mêmes colonnes, mêmes verdicts : `sync Unknown`
  en rouge et le health qu'il rend périmé en gris, jamais en vert ; `automated.enabled: false` lu
  comme une politique manuelle ; un project ouvert à tout se lit `*` et `*/*`. L'installation
  (namespace découvert, UI, période de comparaison, namespaces honorés, composants) a sa bande sous
  la barre, et ses constats — controller à terre, Applications que rien ne pilote — leur ligne. Le
  menu d'une Application porte refresh, hard refresh, sync, sync + prune et, pendant une opération,
  terminate ; le serveur relit la phase avant d'arrêter quoi que ce soit.

- **refactor(argocd)** — les tons, cellules dérivées et enregistrements de la vue quittent `ui.rs`
  pour `kdt::argocd`, et `fetch_argocd` n'est plus que la couche qui dépose `argocd_inventory` :
  le TUI et kdt-web rendent le même verdict de la même Application.

- **fix(web)** — l'avertissement d'une confirmation de menu (`sync + prune`, révocation d'une session
  Rancher) s'affichait dans le gris des autres paragraphes ; il reprend la couleur d'avertissement.

- **feat(web)** — la vue **K8ssandra** rejoint kdt-web, avec les trois mondes du TUI : ring,
  sauvegardes Medusa, opérations. Mêmes colonnes (`NAMESPACE NAME KIND STATE INFO DUR AGE ALERT`),
  mêmes verdicts : un run partiel est un échec, l'âge de la dernière sauvegarde qui couvre tous les
  nodes est dans la barre, et les constats du cluster (aucune sauvegarde restaurable, schémas
  divergents, ring non lu) ont leur ligne. Le panneau du haut ouvre à la demande le log du container
  qui explique la ligne, `tpstats`/`compactionstats`/`netstats` et les snapshots d'un node, les
  repairs d'un Reaper et la sortie d'un Job `nodetool`. Le menu d'une ligne porte les écritures du
  TUI — run immédiat, restauration d'une sauvegarde complète (nom du backup à retaper), tâches Medusa
  et cass-operator, `nodetool` — relues et bâties côté serveur à partir de la ligne.

- **refactor(k8ssandra)** — le modèle de lignes de la vue (`K8cRow`, `build_k8c_rows`), ses états,
  ses actions et ses enregistrements quittent `ui.rs` pour `kdt::k8ssandra` : le TUI et kdt-web
  parcourent le même arbre. La liste blanche de la saisie `nodetool` vit avec le Job qu'elle protège
  et se vérifie aussi sur une ligne entière.

- **feat(web)** — la vue NetPol de kdt-web devient la vue **Réseau**, avec les trois mondes du TUI :
  Services, Ingress, policies. Services : `TYPE`, `CLUSTER-IP`, `EXTERNAL-IP`, `PORTS`,
  `ENDPOINTS` prêts/total, et une case pour ranger sous chaque Service les pods de ses
  EndpointSlices, prêts ou non. Ingress : classe, hosts, routes, Secrets TLS colorés selon ce
  qu'ils portent, une case pour ranger les Ingress sous leur IngressClass, et « voir le Secret »
  vers la vue Secrets. Le détail d'un Ingress reprend le bloc TLS du panneau Status du TUI. Les
  Secrets TLS sont relus à chaque rafraîchissement (une minute), sans cache partagé entre comptes.
  Le port-forward reste propre au TUI.

- **fix(services)** — la colonne `ENDPOINTS` ne peint plus en rouge un `0/0` qui n'en est pas un :
  un Service `ExternalName` affiche `—`, et des EndpointSlices illisibles (refus RBAC) affichent
  `?`, en gris, au lieu d'un Service sans backend.

## [2.3.0] — 2026-09-25

- **feat(ingress)** — la colonne `TLS` de la vue Ingress nomme le **Secret** de chaque entrée
  `spec.tls[]` au lieu d'un simple `TLS`, et `(défaut)` pour une entrée sans `secretName`. Chaque
  Secret est lu et coloré selon ce qu'il porte : échéance du certificat de `tls.crt` (mêmes paliers
  que la vue Secrets), Secret absent, clé `tls.crt` manquante ou certificat illisible, host de
  l'entrée absent des SAN (un wildcard ne couvre qu'un niveau). Un Secret que le RBAC refuse de lire
  reste gris, sans verdict. Les lectures sont gardées 60 s (15 s pour un Secret en défaut), la liste
  se rafraîchissant toutes les 5 s.

- **feat(ingress)** — le panneau Status d'un Ingress détaille chaque entrée TLS : Secret et hosts,
  CN et émetteur, échéance, hosts hors SAN, ou la raison pour laquelle rien n'a pu être lu. Il sert
  aussi aux événements d'Ingress de la vue principale.

- **feat(ingress)** — `s` ouvre la vue Secrets sur le premier Secret référencé par l'Ingress. Le
  curseur s'y pose une fois la liste rechargée ; `s` depuis la vue Certs profite du même mécanisme
  et ne rate plus sa cible à la première visite de la vue Secrets.

- **fix(ingress)** — NAME, TLS et ROUTES se partagent la place que laissent les colonnes fixes, et
  les noms trop longs sont élidés au milieu au lieu d'être coupés en fin de colonne.

## [2.2.0] — 2026-09-25

- **feat(web)** — dans les vues en arbre de kdt-web (Workloads groupé, Flux, RBAC, Certs,
  Kyverno, Velero, Storage/Volumes), la case de sélection se pose **juste devant l'objet**, après
  son pli, et suit l'indentation au lieu de rester dans une colonne à gauche de tout. Les tables
  plates gardent leur colonne ; une vue qui bascule entre arbre et liste suit le mode affiché.

- **feat(web)** — cocher une branche coche ses feuilles **quand la suppression du parent les
  emporte** : un workload et ses pods, un Certificate et sa chaîne CertificateRequest → Order →
  Challenge. Les enfants s'affichent cochés et grisés, et seul le parent part à la suppression
  groupée — le compte de la barre dit ce qui sera réellement supprimé. Cocher tous les pods ne
  coche pas leur workload, qui passe seulement en indéterminé. Les arbres de références — Flux,
  RBAC, Issuer → Certificate, StorageClass → PV, Schedule → Backup — ne cascadent pas : y cocher
  une branche ne coche qu'elle.

## [2.1.0] — 2026-09-24

- **feat(ctx)** — `:ctx` change de contexte kubeconfig **sans quitter kdt**. Sans argument, la
  palette liste les contextes ; la complétion cherche le texte tapé n'importe où dans le nom (un
  ARN EKS se vise par sa fin). Le nouveau contexte passe par l'écran de connexion, la session en
  cours restant intacte derrière : `q` y revient, `Entrée` entre quand même dans un cluster
  injoignable. kdt repart ensuite sur la vue évènements, tous namespaces ; les port-forwards
  ouverts sont fermés et le kubeconfig n'est pas modifié.

## [2.0.2] — 2026-09-24

- **fix(hooks)** — dans la vue `:hooks` du TUI, les touches que la barre du bas annonce
  **répondent enfin** : `y` (YAML), `e` (édition), `h` (touch), `Ctrl-D` (suppression), `c`
  (copie du panneau de détail), `/` (recherche) et `:` (palette). Sur une ligne de webhook
  d'admission elles visent sa configuration Validating ou Mutating, sur une ligne de conversion
  la CRD, sur une ligne `apiservices` l'APIService. `Shift` + flèches fait aussi défiler le
  panneau du haut, comme dans les autres vues.

## [2.0.1] — 2026-09-23

- **fix(web)** — les tables de kdt-web **se taillent sur leur contenu** et cessent de déborder.
  Chaque colonne portait jusqu'ici un plafond en caractères qu'elle prenait toujours, que le
  contenu le remplisse ou non : une colonne `NS` de vingt caractères pour des namespaces qui en
  font six, et une table plus large que l'écran dans presque toutes les vues depuis que le corps
  est passé à 14 px. La table est désormais **une seule grille** dont chaque ligne reprend les
  pistes (`subgrid`), ce qui permet enfin de mesurer une colonne sur le contenu de **toutes** les
  lignes à la fois : elle prend la largeur de ce qu'elle montre, sans dépasser son plafond, et les
  lignes restent alignées sur leur en-tête par construction.

- **fix(web)** — la colonne de texte d'une table — message, détail, verdict, alertes —
  **s'enroule sur deux lignes** au lieu d'élider dès qu'elle manque de place. C'est elle qui reçoit
  la largeur restante ; au-delà de deux lignes, la suite se lit dans le panneau de détail.

- **fix(web)** — une fenêtre trop étroite fait **défiler** la table plutôt que d'écraser toutes ses
  colonnes en une suite d'ellipses. Chaque table déclare un plancher, calculé depuis son propre
  gabarit ; passé ce plancher, les deux colonnes de gestes restent épinglées, ce pour quoi elles
  l'ont toujours été.

## [2.0.0] — 2026-09-23

Le majeur sort de sa série de pré-versions. Ce qu'il marque n'a pas changé depuis `beta.1` — le
dépôt porte deux binaires, `kdt` le TUI et `kdt-web` l'interface web, adossés au même métier — mais
ce qui manquait pour s'en servir est là : **seize vues** répondent dans kdt-web, là où `beta.1` en
annonçait dix et disait que « le reste n'existe pas », et le **support de kdt-identity** couvre les
trois `credentialMode` et les trois `authMode`, portail compris, dans les deux clients.

**Rien de ce que fait le TUI ne change.** Une mise à jour depuis la 1.26 ne retire rien : le majeur
dit la refonte du dépôt et l'arrivée d'un second client, pas une rupture d'usage. Ce que les
pré-versions ont ajouté est listé dans leurs sections, de `beta.1` à `rc.13`.

Ce qui reste à porter est nommé plutôt que passé sous silence : **Argo CD** figure au rail de kdt-web mais y est
encore désactivée, et le TUI reste le seul des deux à la servir. Côté kdt-identity, `authMode: ldap`
est lu et rendu par les deux clients sans avoir été éprouvé contre un annuaire d'entreprise réel.

- **feat(hooks)** — la vue `:hooks`, et les trois surfaces que l'apiserver appelle réunies dans un
  onglet : les **webhooks d'admission** (validating et mutating), les **CRD** qui confient leur
  conversion à un webhook, et les **APIService agrégées**. Trois mondes par `g`, un seul fetch pour
  les trois — un même Service en backe souvent plusieurs, et il n'est interrogé qu'une fois.

  Le point commun est le service backing, résolu jusqu'à ses EndpointSlices : le namespace
  existe-t-il, le Service existe-t-il, porte-t-il un endpoint `ready`. Un backend que kdt n'a pas
  pu interroger est dit **non interrogé**, jamais en panne : inventer une panne d'admission pousse
  à supprimer un contrôle qui fonctionne.

  Une ligne d'admission est un **webhook nommé**, pas une configuration. Kyverno déclare
  `validate.kyverno.svc-fail` et `validate.kyverno.svc-ignore` dans un seul objet, avec des
  `failurePolicy` opposées ; et c'est le nom de l'entrée que l'apiserver met dans
  `failed calling webhook "…"`, donc celui qu'on cherche. Les gestes génériques agissent sur la
  configuration qui la porte, et le panneau de détail écrit ce que la suppression emporterait.

  Les constats vont du refus d'écriture (`failurePolicy=Fail` et service muet) à la règle
  attrape-tout `*/*/*` sans exclusion des namespaces système, au `caBundle` expiré, absent ou
  illisible, au `sideEffects` qui interdit le dry-run, au hook qui gouverne le namespace de son
  propre service — celui qu'on ne peut plus redéployer s'il tombe. Le monde conversion nomme le
  coût qui surprend : un backend mort casse `kubectl get <cr>`, **lecture comprise**. Le monde
  apiservices ne liste que les agrégées, compte les locales, et reprend le `reason` de l'apiserver
  verbatim.

  `P` bascule le `failurePolicy` d'un webhook : JSON patch avec un `test` sur son nom, jamais un
  merge qui remplacerait le tableau, et `add` plutôt que `replace` parce qu'une entrée qui
  n'écrit pas le champ se verrait refuser un `replace`. Portée cluster, donc geste armé avant de
  partir : la note du menu nomme la configuration, l'entrée visée, et dit ce qui cesse d'être
  refusé — « ni ce qu'il refusait à tort, ni ce qu'il refusait à raison ».

- **feat(web)** — la même vue dans kdt-web, seizième du rail : `GET /api/v1/hooks` rend les trois
  mondes d'un coup, `POST /api/v1/hooks/failure-policy` porte la bascule.

- **refactor(repair, diagnostic)** — les deux lectures partielles des webhooks qui existaient
  reposent désormais sur `hooks.rs`, source unique. `Ctrl-R` garde son repli — une configuration,
  rapportée sur son pire webhook, parce que sa sortie est une cible de suppression — et son
  comportement à l'identique. Les deux étapes de diagnostic lisent un seul inventaire au lieu de
  deux listes, et leur compteur ajoute les backends injoignables aux `failurePolicy=Fail` : un
  webhook fail-closed dont le service ne répond pas n'est plus un avertissement mais une erreur.

## [2.0.0-rc.13] — 2026-09-22

- **feat(web)** — la vue **Diagnostic**, quinzième et dernière du rail. Elle déroule la séquence
  du `D` du TUI — les vingt-cinq étapes, dans le même ordre, avec les mêmes verdicts — et chaque
  étape arrive au fil de l'eau : elle apparaît en « … » puis se referme sur son statut, avec la
  commande `kubectl` équivalente et ses constats. Le flux est du SSE, comme le drain : une
  séquence qui lit les logs de plusieurs pods dure, et une seule réponse à la fin aurait laissé le
  navigateur devant un sablier alors que la liste du TUI, elle, se remplit. Un filtre ne garde que
  `Warn` et `Err`, le champ de recherche cherche dans les titres, les commandes et les constats, et
  `i` envoie le diagnostic entier au modèle plutôt qu'une étape — le texte à plat voyage avec la
  fin du flux, le serveur ne gardant rien entre deux requêtes.

- **feat(diagnostic)** — l'étape kdt-identity dit désormais ce que le déploiement **remet**, ce
  qu'aucun objet du cluster ne porte : le `credentialMode` et la fenêtre de révocation qui va avec,
  lue à la bonne source — la durée de ce qui est émis en `certificate` et `oidc`, `proxy.cacheTtl`
  en `proxy`, où y lire le TTL du jeton ferait de trente secondes sept jours.

  En `proxy` s'ajoute ce que le mode coûte, et que rien ne signale ailleurs : kdt-identity est sur
  le chemin de **chaque** `kubectl` lancé avec un kubeconfig remis. Les replicas prêts du portail
  y valent donc verdict — aucun prêt est une erreur (tous ces `kubectl` échouent alors que le
  cluster, lui, répond), une partie seulement un avertissement, et le replica unique que le chart
  installe par défaut un avertissement aussi, puisque chaque mise à jour, éviction ou drain coupe
  `kubectl` pour tout le monde le temps du remplacement. S'y ajoutent l'adresse que visent les
  kubeconfig, la CA qu'ils épinglent le cas échéant — un renouvellement par une autre autorité les
  invaliderait tous d'un coup — et le nombre de ceux qui sont en cours. Hors `proxy`, des jetons de
  kubeconfig encore comptés disent que le mode a changé sous eux : ils n'ouvrent plus rien, et qui
  en détient un reçoit un refus sans explication — rapporté en Info, comme le constat que la vue
  `:identity` pose déjà sur la ligne, pour que les deux ne pèsent pas le même fait différemment.

- **refactor(diagnostic)** — `run_diagnostic` et `format_diagnostic_for_ai` prennent la table de
  chaînes en argument au lieu de lire `lang::active()`. Le global convenait à un TUI, qui n'a
  qu'une langue à la fois ; un serveur répond à plusieurs personnes dont rien ne dit qu'elles
  lisent la même, et elles auraient partagé celle posée en dernier. Dans le TUI, la langue est
  fixée au lancement de la séquence — ce qu'elle était déjà en pratique.

## [2.0.0-rc.12] — 2026-09-22

- **fix(web)** — le texte de kdt-web se lit. Quatre causes se cumulaient, et aucune seule
  n'expliquait tout : le `body` forçait `-webkit-font-smoothing: antialiased`, qui coupe le rendu
  sous-pixel sous X11 et Wayland et vidait les fûts de leur densité ; IBM Plex Sans, dont la
  hauteur d'x fait qu'elle se lit plus petite que son corps ; un corps de 13 px avec un plancher à
  10 px pour les libellés en capitales ; et `--dim`, le ton des en-têtes de colonnes et des
  raccourcis du rail, à 3,26:1 sur le fond clair. Le lissage est retiré, la fonte sans empattement
  est désormais Inter, le corps passe à 14 px sur des lignes de 34, et `--dim` repasse au-dessus de
  4,5:1 dans les deux thèmes.

- **fix(web)** — les polices sont **embarquées dans le bundle** au lieu d'être tirées de
  fonts.googleapis.com. Une console d'exploitation tourne derrière un proxy d'entreprise ou sur un
  réseau fermé : la feuille de style ne répondait pas, la page tombait en repli système, et les
  tailles restaient calées pour une fonte qui n'était pas là. Elles arrivent maintenant par le même
  serveur que le reste de l'interface.

- **fix(web)** — les colonnes d'une ligne en gras ne se décalent plus de leur en-tête. Les gabarits
  sont écrits en `ch`, et le `ch` d'une fonte variable se mesure sur la graisse en vigueur : les
  quatre vues qui mettaient une ligne entière en gras — Workloads, Kyverno, RBAC — élargissaient
  ainsi leurs propres pistes de 4,5 %, soit 17 px de dérive en bout de table. La graisse se pose
  désormais sur les cellules, jamais sur la grille.

- **fix(web)** — les tailles de police ne sont plus écrites règle par règle mais viennent de sept
  jetons `--fs-*`. La densité de l'interface se règle en un endroit, et une vue ne peut plus sortir
  du barème sans qu'on le voie.

## [2.0.0-rc.11] — 2026-09-22

- **fix(web)** — `/healthz` reste servi **à la racine** quand kdt-web est servi sous un chemin.
  En rc.10 il partait sous le chemin avec le reste : la sonde du kubelet, qui frappe le pod
  directement et ne connaît pas l'adresse publique, recevait un 404 et le pod était tué en
  boucle. La sonde répond désormais aux deux endroits.

## [2.0.0-rc.10] — 2026-09-22

- **feat(web)** — kdt-web ouvre ses sessions face à un portail en **mode `proxy`**. Jusqu'ici il ne
  savait demander qu'un certificat ou un jeton OIDC : sur un déploiement en proxy — le défaut de
  kdt-identity depuis 1.4 — la connexion échouait, le mode annoncé par le portail n'étant même pas
  un mot qu'il comprenait. Il demande désormais son accès sur `/api/v1/proxy` (kdt-identity 1.5.0)
  et parle au cluster à travers le proxy, sous l'identité de la personne connectée comme dans les
  autres modes.

  Deux propriétés viennent avec le mode, et elles valent mieux que ce qu'elles remplacent : les
  groupes sont relus à chaque requête, donc un retrait s'applique tout de suite, et `revoke` coupe
  l'accès de kdt-web sous `proxy.cacheTtl` — un certificat de dix minutes le laissait travailler
  jusqu'à son expiration.

- **feat(web)** — kdt-web se sert **sous un chemin**, pour partager l'hôte du portail : un seul nom
  à publier, un seul certificat. `webUrl: https://kdt.example.com/web` suffit — routes, assets et
  cookie s'y bornent, et le chart pose `ingress.path` en accord, qu'il refuse de laisser diverger.
  La page reçoit sa racine à l'instant d'être servie, par un `<base href>` : le bundle reste
  construit une fois et déployé n'importe où, là où une base figée à la compilation aurait demandé
  une image par chemin.

## [2.0.0-rc.9] — 2026-09-21

- **feat(identity)** — `:identity` lit le **mode `proxy`** de kdt-identity 1.4, qui en est le
  nouveau défaut. Le portail y remet un kubeconfig ne portant qu'un jeton et l'adresse de
  kdt-identity, lequel vérifie ce jeton à chaque requête puis relaie à l'apiserver en
  impersonation : `kubectl` le lit sans rien installer, et il cesse de fonctionner dès que l'accès
  est coupé.

  La conséquence pour cette vue est la **fenêtre de révocation**, qui n'est plus le TTL de ce qui
  est remis. Le jeton d'un kubeconfig téléchargé vit sept jours par défaut, et cela ne dit rien du
  délai : chaque requête relit le compte et ses groupes derrière un cache. kdt affiche donc
  `proxy.cacheTtl` — trente secondes — et jamais le TTL du jeton, qui ferait paraître une
  révocation sans effet pendant une semaine.

  Le panneau nomme le reste de ce qui ne se lit sur aucun objet : l'adresse que porte le kubeconfig
  remis, recomposée comme l'amont la compose et **tue dès qu'une moitié manque** — une demi-adresse
  ne joint rien ; la durée du jeton ; l'autorité épinglée quand `proxy.caSecret` est posé ; et la
  contrepartie du mode, kdt-identity sur le chemin de chaque requête. La ligne
  `portal.kubeconfigDownload` ne s'y affiche pas : le téléchargement y existe **et** se révoque, il
  n'y a pas d'exception à signaler — la peindre en jaune comme en mode certificat dirait le
  contraire de ce qui est vrai.

- **feat(identity)** — les sessions portent un **usage** depuis kdt-identity 1.4, et le panneau les
  partage : `2 ouvertes · dont 1 kubeconfig téléchargé`. Un poste qui renouvelle et un fichier
  parti dans la nature ne sont pas la même chose à retirer, et le total seul ne dit pas lequel des
  deux court dehors. Une entrée sans `kind` vient d'un Secret écrit avant 1.4, que l'amont lit en
  `refresh` : kdt fait pareil plutôt que d'inventer un usage inconnu. Des jetons de kubeconfig
  trouvés sur un déploiement qui n'est plus en `proxy` sont signalés — ils n'ouvrent plus rien, et
  **SESS** les compterait sinon comme de l'accès vivant.

- **fix(identity)** — la commande d'installation proposée par `o` part du **dépôt Helm** publié
  (`helm repo add kdt …`, `helm upgrade --install`) au lieu d'un `git clone`, qui installait ce que
  `main` portait ce jour-là. Elle ne pose pas `credentialMode` : le mode est celui du chart, et en
  épingler un ici distribuerait une installation qui n'est pas celle de l'amont.

- **fix(web)** — la suite de tests de kdt-web recompile : la fixture de `NodeSummary` n'avait pas
  suivi les sept champs ajoutés en rc.7 et rc.8.

## [2.0.0-rc.8] — 2026-09-18

- **feat(nodes)** — la liste des nodes porte aussi les **sommes réservées** de chaque machine :
  `CPU req/lim` et `MEM req/lim`, à côté de ce qui est consommé. La consommation seule ne dit pas
  si un node prendra le prochain pod — c'est la réservation que le scheduler regarde — et un node à
  10 % de CPU consommé peut être plein à 90 % de réservations. Les limites, elles, disent le
  sur-engagement : 471 % veut dire que le node devrait servir près de cinq fois ce qu'il a si tout
  le monde prenait son dû. Kubernetes ne publie ces sommes nulle part : elles se recalculent depuis
  les pods de chaque node, comme le fait déjà le panneau de détail, et les deux affichent donc les
  mêmes chiffres. Cette lecture portant sur tous les pods du cluster, elle est gardée quinze
  secondes (le disque, lui, une minute), et kdt-web ne la demande qu'une fois sur trois
  rafraîchissements (`?reserved=1`).

## [2.0.0-rc.7] — 2026-09-18

- **feat(nodes)** — la liste des nodes porte les **trois taux d'occupation** de chaque machine :
  `CPU` et `MEM` face à son propre allocatable (metrics-server, une lecture pour tout le cluster) et
  `DISK`, la racine de son kubelet. Il fallait jusque-là ouvrir un node pour savoir lequel était
  plein. Un tiret marque ce qui n'a pas été mesuré — metrics-server muet, kubelet injoignable — et
  jamais un zéro, qui se lirait comme une machine au repos ; les tons sont ceux du bandeau pour CPU
  et mémoire, et celui du seuil d'éviction du kubelet pour le disque. Le disque coûtant **un appel
  par node** là où le reste de la liste tient en deux lectures, il est gardé une minute : le TUI
  peint sa liste sans l'attendre et la complète derrière, et kdt-web ne le demande qu'une fois par
  minute (`?disk=1`) tout en gardant la dernière valeur connue entre-temps.

## [2.0.0-rc.6] — 2026-09-18

- **feat(nodes)** — la vue Nodes montre le **disque** du node, que ni l'objet `Node` ni
  metrics-server ne mesurent : il est lu chez le kubelet par le proxy de l'apiserver
  (`/api/v1/nodes/<node>/proxy/stats/summary`, droit `nodes/proxy`). `nodefs` — la racine du
  kubelet, celle qui se remplit de logs, d'`emptyDir` et de couches inscriptibles — `imagefs` et
  `containerfs` quand le runtime le distingue, chacun avec ses inodes, comparés au seuil d'éviction
  **par défaut** du kubelet : 10 % libres pour `nodefs`, 15 % pour `imagefs`, 5 % d'inodes. Suivent
  les pods qui écrivent le plus. Le bloc apparaît dans le panneau de détail d'un node et dans la vue
  usage (`u`), qui en porte une ligne de cumul, ainsi que dans l'export PDF et le prompt de l'IA. Un
  kubelet muet ou un refus RBAC est écrit comme tel : un disque qu'on n'a pas lu n'est pas un disque
  sain. Même bloc dans kdt-web, avec les mêmes seuils et les mêmes constats, descendus du serveur.

- **feat(diagnostic)** — une étape **Répartition des replicas** : pour chaque Deployment et
  StatefulSet multi-replica, combien de pods vivants partagent un node. Un Deployment à trois
  replicas tous posés sur le même node ne dit rien — ses pods sont `Ready`, son rollout est terminé
  — et la perte de ce node emporte le service. L'écart se mesure à la répartition qu'un scheduler
  équilibré aurait produite, donc six replicas à deux par node ne signalent rien ; les nodes
  éligibles sont ceux qui sont `Ready`, non cordonnés, qui satisfont le `nodeSelector` et dont les
  taints sont tolérées, pour ne pas reprocher à un workload de n'être que là où il pouvait aller. Le
  constat nomme ce que le template demandait : rien, une `podAntiAffinity` seulement `preferred`, ou
  une règle dure malgré laquelle un node en porte plusieurs. Une règle dure avec plus de replicas que
  de nodes éligibles est signalée aussi : ces pods ne seront jamais placés.

- **feat(k8ssandra)** — une colonne `DUR` donne la **durée** de tout ce qui commence et finit : run
  Medusa, backup catalogué, restauration, `MedusaTask`, `CassandraTask`, Job `nodetool`. L'état dit
  qu'un run a réussi, pas si la fenêtre de sauvegarde a tenu, ni depuis combien de temps une
  réparation tourne. La durée est aussi dans le panneau de détail et dans ce que l'IA reçoit. Sans
  `startTime`, la cellule reste vide plutôt que d'afficher un `0s` qui se lirait comme instantané.

## [2.0.0-rc.5] — 2026-09-16

- **feat(web)** — le menu `☰` d'une ligne passe en **fin de ligne**, dans sa propre colonne, et la
  colonne est épinglée à droite : accroché devant l'identifiant, il coupait la colonne qui
  distingue les lignes entre elles ; posé au bout sans être épinglé, il serait sorti de l'écran dès
  qu'une table déborde. La case de sélection est épinglée à gauche pour la même raison. Une table
  plus large que la fenêtre défile désormais sous ses deux colonnes de gestes, qui restent à
  l'écran.

- **feat(web)** — le « tout sélectionner », le compte de lignes cochées et le menu des actions
  groupées quittent l'en-tête de la table pour la **barre horizontale de la vue** : ils commandent
  toute la table, ils n'ont donc à défiler avec aucune ligne — ni vers le bas, ni vers la droite.
  Dans une vue à plusieurs mondes, « tout sélectionner » ne porte que sur la table affichée.

## [2.0.0-rc.4] — 2026-09-15

- **feat(web)** — les gestes qui visent une ligne sont **sur la ligne** : un menu `☰` en tête de
  chaque ligne porte les cinq gestes génériques de kdt (`y`, `e`, `h`, `Ctrl-D`, `i`) et ce que la
  vue ajoute pour ce kind — scale, cordon, réconciliation, restauration. La barre au-dessus de la
  table ne garde que ce qui ne vise aucune ligne, et il n'y a plus à sélectionner d'abord pour
  agir ensuite. Le menu est rendu hors de la table : une cellule découpe ce qui dépasse, c'est ce
  qui élide les noms trop longs, et un menu posé dedans ne se verrait pas.

- **feat(web)** — une **colonne de cases** ouvre la sélection multiple, et son en-tête porte le
  menu des actions groupées : aujourd'hui la suppression. Chaque objet garde son propre préflight
  et son propre garde-fou — un constat grave exige toujours de retaper le nom de l'objet concerné,
  pas un compte global — et l'écriture se fait objet par objet, chaque ligne montrant où elle en
  est. Un échec laisse le panneau ouvert sur son erreur et se relance sans resupprimer ce qui est
  déjà passé. Les lignes de container n'ont pas de case : un container n'est pas un objet de
  l'API, et le supprimer reviendrait à supprimer son pod sans le dire.

  Corrige au passage un décalage qui précédait ce changement : les lignes de pod de la vue
  Workloads n'émettaient pas de cellule pour la colonne `NAMESPACE`, et toute la ligne était
  décalée d'une colonne par rapport à son en-tête.

## [2.0.0-rc.3] — 2026-09-15

- **fix(web)** — les overlays des cinq gestes génériques (`y`, `e`, `Ctrl-D`, `i`, et l'overlay
  propre d'une vue comme le drain d'un node) ne s'affichent plus comme un onglet de plus dans le
  panneau du haut : ils remplacent la table, dans le panneau du bas — un YAML ou un éditeur se
  lisaient mal dans une bande de 300 px. `InspectPanel` ne garde que ses quatre onglets propres
  (`Detail`, `Logs`, `Status`, `Related`) ; `ViewBody`, posé autour de la table de chaque vue,
  décide seul de la substitution et referme sur `Échap` ou sa croix, comme avant.

  Corrige au passage le rappel automatique de l'analyse IA à chaque rafraîchissement de la vue :
  sa clé de mémoïsation incluait l'horodatage du `EventRecord`, qui vaut `Timestamp::now()` côté
  serveur pour tout objet synthétique (Flux, RBAC, Velero, Kyverno, Storage, certs, nodes…) — donc
  réécrit à chaque poll même quand rien n'avait changé côté cluster. La clé retient désormais
  l'identité de l'objet seule, comme le fait déjà `record.ts` pour les autres onglets du panneau.

## [2.0.0-rc.2] — 2026-09-09

- **feat(identity, web)** — les vues `:identity` et sa jumelle web suivent kdt-identity 1.3 : un
  **fournisseur OpenID Connect** peut être ce qui authentifie, à côté de l'annuaire. `authMode` a
  désormais trois valeurs, et le second axe n'est plus « l'annuaire ou rien » — les deux sources
  fédérées sont lues, nommées et jugées chacune avec ses propres faits.

  La colonne **SRC** dit `oidc` là où l'objet dit `oidc` : les deux sources ne sont jamais fondues
  en un mot commun, parce que celle qui gouverne un compte décide d'où il se corrige. Le détail
  d'un compte fédéré nomme la valeur épinglée que l'amont revérifie à chaque connexion — le DN ou
  le sujet du jeton —, lue dans l'annotation de sa **propre** source et jamais dans celle de
  l'autre : un DN relu comme un sujet de jeton épinglerait un compte sur une valeur que rien ne
  vérifie.

  Le panneau décrit le fournisseur avec ses faits à lui : émetteur, nom, identifiant
  d'application, claims surchargés, et la table `oidcAuth.groupMappings` claim par claim. L'accès
  à l'API du fournisseur (`oidcAuth.graph`) est dit **y compris quand il est absent**, parce que
  cette absence est un comportement et non un détail manquant : sans lui rien n'est relu, le
  contrôleur ne désactive aucun compte, et l'amont plafonne `refreshTtl` à 24 h. kdt ne rend alors
  **aucun** délai de relecture — un délai court et pas de relecture du tout ne se lisent pas
  pareil, et un compte fédéré désactivé dit dans ce cas que seule une main a pu le faire.

  Trois écarts s'ajoutent à ceux que le mode ldap avait apportés : un compte **local** sous un
  fournisseur (le mot de passe y est refusé à trois endroits chez l'amont), un compte gouverné par
  **l'autre source** que celle qui authentifie (l'amont refuse la connexion plutôt que d'adopter un
  compte qui ne vient pas de sa source), et le constat de désactivation ci-dessus. Le diagnostic
  suit, avec la même distinction entre « relu toutes les 15 minutes » et « jamais relu ».

- **chore(release, web)** — le chart de kdt-web est publié dans un **dépôt Helm** :
  `helm repo add kdt https://agardenat.github.io/helm-charts`, puis
  `helm upgrade --install kdt-web kdt/kdt-web`. Plus de copie du dépôt avant d'installer. Le job
  `chart` de `release.yml` y dépose l'archive sur le même tag `v*` que l'image, à la version du
  tag, et reconstruit l'index ; kdt-identity publie le sien au même endroit. Les pré-versions y
  figurent sans devenir ce qui s'installe : Helm ne retient une version instable que si `--devel`
  ou un `--version` explicite la demande.

## [2.0.0-rc.1] — 2026-09-09

La vue `:identity` et son portage web suivent kdt-identity 1.2 : l'annuaire d'entreprise peut être
ce qui authentifie, et la vue le dit — dans les deux clients.

- **feat(identity, web)** — le **mode d'authentification** apparaît comme ce qu'il est chez
  l'amont : un **second axe**, indépendant du mode de délivrance. `credentialMode` dit ce que le
  portail remet, `authMode` qui il reconnaît, les quatre combinaisons sont valides, et kdt les lit
  toutes les deux dans l'environnement du pod contrôleur. Variable absente ⇒ rien n'est affirmé,
  exactement comme pour la délivrance : c'est aussi ce à quoi ressemble un déploiement antérieur à
  1.2.

  En `ldap`, la vue porte l'URL de l'annuaire, le profil, la racine de recherche, le délai de
  relecture et la table `ldap.groupMappings` telle qu'elle est déclarée, DN par DN. Une table
  illisible n'est pas une table vide : elle **tait** les constats qui en dépendent, au lieu de les
  rendre tous faux.

  Une colonne **SRC** apparaît dans les deux mondes dès qu'un annuaire est en jeu, et seulement
  alors — le cluster s'authentifie contre lui, ou un objet en porte encore le label. Elle se lit sur
  le label `identity.kdt.sh/source`, avec le test de l'amont et rien d'autre : ni le nom du compte,
  ni la forme de son adresse ne font conclure quoi que ce soit. Le détail d'un compte fédéré ajoute
  son **DN épinglé**, celui que l'amont revérifie à chaque connexion pour que deux identifiants
  normalisés vers le même nom ne finissent pas sur le même compte.

  Quatre écarts qu'aucun objet ne dit seul sont désormais nommés, dans les lignes, dans le panneau
  et dans le diagnostic : un compte **local** dans un déploiement `ldap` — plus personne ne peut s'y
  connecter, et `invite` refuse de s'exécuter ; un compte **fédéré** dans un déploiement `local` —
  il n'a ni mot de passe ni TOTP ; un group marqué `source=ldap` **absent de la table** — plus rien
  ne l'alimente ; un group **déclaré dans la table sans le label** — le contrôleur laisse ses
  membres intacts et se contente de le journaliser. Les groups de la table qui n'existent pas encore
  sont listés sans être blâmés : chacun naît à la première connexion d'un de ses membres.

  Les écritures ne changent pas de nature pour autant. L'invitation, que l'amont refuse en `ldap`,
  est éteinte côté web et expliquée côté TUI plutôt que tentée. L'appartenance d'un group alimenté
  par l'annuaire reste possible : elle aboutit, et c'est la relecture suivante qui la défait — le
  menu le dit, sans présenter comme bloquant ce qui ne l'est pas.

## [2.0.0-beta.6] — 2026-09-08

Trois défauts d'usage de kdt-web, et le même dans le TUI : des colonnes qui ne tombaient pas en
face de leur en-tête, des panneaux qui se refermaient sous les yeux à chaque rafraîchissement, et
un message d'erreur qui disait deux fois la même chose avant de disparaître trop vite.

- **fix(web)** — les colonnes de **toutes** les tables tombent en face de leur en-tête. Les
  gabarits sont écrits en `ch`, et un `ch` se mesure sur la police de la ligne : l'en-tête en
  10,5 px donnait des colonnes plus étroites que le corps en 12,5 px, et l'écart s'accumulait de
  colonne en colonne — jusqu'à vingt-huit pixels sur `CONTAINER`, qui passait à *gauche* de son
  titre. La typographie de l'en-tête se pose désormais sur les cellules, et la ligne d'en-tête
  porte le liseré de sévérité du corps, en transparent, pour partir des deux mêmes pixels.
- **fix(web)** — dans la table d'usage d'un node, la dernière colonne se mesurait sur son contenu :
  une ligne aux constats plus longs volait la largeur à la colonne souple d'avant elle, et les
  lignes se décalaient les unes par rapport aux autres.
- **fix(web, nodes)** — une seule colonne souple dans la table d'usage, et c'est la dernière.
  `POD` prenait toute la largeur d'un écran large, et le nom du pod restait seul à gauche d'un vide
  qui le séparait du container qu'il porte. Même correction dans la vue `u` du TUI, où `NS`, `POD`
  et `CONTAINER` se taillent maintenant sur ce qu'elles ont à montrer.
- **fix(web)** — `Related`, `Status` et `Logs` ne se vident plus à chaque passe de la vue. Une
  lecture reconstruit ses enregistrements, l'objet visé n'a pas bougé pour autant : le panneau se
  rafraîchit sans repasser par « Recherche… », et les sections dépliées de `Related` restent
  ouvertes.
- **fix(web)** — l'édition et la suppression ne rechargent plus par-dessus la saisie en cours. Le
  texte tapé dans `e` et le nom retapé pour confirmer un `Ctrl-D` étaient effacés toutes les vingt
  secondes par le rafraîchissement de la liste. Le YAML, lui, ne se redessine plus sous les yeux.
- **fix(web)** — un message d'**échec** ne s'efface plus tout seul au bout de huit secondes : il
  reste jusqu'au geste suivant, et un clic le referme. Un succès garde son minuteur, il n'y a rien
  à y relire. Le message tient sur une ligne et s'élide, texte entier dans l'infobulle.
- **fix(velero)** — l'inventaire d'un backup injoignable ne dit plus deux fois la même phrase.
  `publicUrl` était nommé par le téléchargement *et* par son appelant ; il ne l'est plus que par
  celui qui sait ce qu'il téléchargeait, et seulement quand c'est bien l'endpoint interne qui a
  fait échouer la lecture. L'URL signée y perd sa signature — cent caractères de query qui
  noyaient le seul nom d'hôte qui compte.

## [2.0.0-beta.5] — 2026-09-08

La vue **Nodes** arrive dans kdt-web, quatorzième vue et la première dont un geste **prend du
temps** : le drain d'un node se lit en flux plutôt que d'attendre une réponse deux minutes.

- **feat(web)** — vue **Nodes**, les deux écrans de `:nodes`. L'inventaire d'abord — `READY`, rôles,
  version, âge, et les alertes avec `Cordoned` en tête, parce que c'est la seule de la liste qui
  soit un geste et non un symptôme. Puis l'**usage par container** du node sélectionné, ce que `u`
  ouvre dans le TUI : les six quantités, les constats de dimensionnement (`noMemLim`, `cpuOver!!`,
  `OOMrisk`…), le tri qui garde les containers de la plateforme en dernier, et le cumul
  user / système / total dans le panneau du haut.
- **feat(web)** — **cordon et uncordon**, qui passent tout de suite comme dans kdt. Le menu n'offre
  que ce qui changerait quelque chose : un node cordonné propose `uncordon`. L'état courant est
  **relu côté serveur** avant d'écrire, pour qu'un node déjà dans l'état demandé soit répondu sans
  écriture — et non sur la foi de ce que la page affichait.
- **feat(web)** — le **drain**, avec les garde-fous de kdt : ce qui partirait, ce qui resterait, les
  budgets qui refuseront, et les pods que rien ne recréerait. Un constat grave exige de retaper le
  nom du node. La réponse est **en flux** (SSE) : un pod qu'un `PodDisruptionBudget` retient est
  réessayé pendant deux minutes, et le panneau montre pendant ce temps les évincés, les retenus et
  les échecs. Fermer l'overlay coupe le flux, jamais le drain.
- **security(web)** — les garde-fous sont **rejoués côté serveur juste avant d'évincer**, et la
  confirmation forte y est revérifiée : entre l'ouverture du panneau et le clic, le node a pu se
  vider, se remplir, ou perdre le budget qui le protégeait — et un garde-fou qui ne vit que dans la
  page se contourne en postant la requête à la main.
- **refactor(events, nodeops)** — les verdicts de la vue quittent `ui.rs` pour le métier : le ton
  d'une ligne de node et sa liste d'alertes, les onze constats de dimensionnement d'un container,
  les trois ordres de tri, le cumul user/système, et la rédaction des constats de drain. Les deux
  interfaces lisent désormais les mêmes règles au lieu d'en avoir chacune une copie.
- **fix(web)** — le ton `info` n'était défini dans aucun contenu du panneau du haut : une valeur au
  palier intermédiaire s'y peignait comme du texte ordinaire, donc comme une valeur calme.

## [2.0.0-beta.4] — 2026-09-08

L'analyse par une IA — le `i` de kdt — arrive dans kdt-web, en **cinquième geste générique** :
offerte dans les treize vues, sur la ligne sélectionnée, avec la configuration réglable depuis
l'application.

- **feat(web)** — bouton d'analyse dans la barre d'actions de toutes les vues, réponse **en flux**
  dans le panneau du haut (markdown rendu, blocs de commande copiables), et l'analyse qui survit au
  changement d'onglet ou de vue : y revenir relit ce qui a été écrit au lieu de rappeler le modèle.
- **feat(web)** — deux mondes de fournisseurs, qui coexistent. Ceux du déploiement viennent de
  `KDT_WEB_AI_PROVIDERS` — même forme que le tableau `providers` du fichier de configuration de kdt
  — et **leur clé ne sort jamais du pod** : le navigateur n'en apprend que le nom, le modèle et
  l'hôte joint. Ceux qu'une personne déclare depuis le réglage vivent **dans son navigateur** et
  accompagnent chaque requête ; le serveur ne les conserve pas.
- **feat(chart)** — `ai.providers` (posé dans un Secret) ou `ai.existingSecret`, et
  `ai.allowCustom`, qui décide si un navigateur peut nommer son propre endpoint. Une variable mal
  formée est refusée **au démarrage**, pas à la première analyse.
- **security(web)** — un endpoint nommé par un navigateur fait émettre une requête sortante au pod :
  `https` exigé, adresses de bouclage, privées et de lien-local refusées — ce qui écarte au passage
  le service de métadonnées du cloud. Un nom qui résout vers l'intérieur passerait : c'est le risque
  résiduel que `ai.allowCustom=false` retire.
- **refactor(ai)** — la construction du prompt quitte `ui.rs`, où la feature `tui` la rendait
  inatteignable pour kdt-web : les deux interfaces envoient désormais le même prompt, et la table de
  langue est passée en argument au lieu d'être lue dans un global de processus.

## [2.0.0-beta.3] — 2026-09-08

Trois vues de plus dans kdt-web — **capacité, stockage et network policies** — qui portent le
compte à treize. Elles ne font que constater : aucune n'écrit, et les quatre gestes génériques
(YAML, édition, touch, suppression) suffisent à agir sur l'objet d'une ligne.

- **feat(web)** — vue **capacité**, les trois mondes de `:capacity` : les nodes et ce que leur
  perte coûterait (simulation first-fit, avec les pods qui n'auraient nulle part où aller et
  pourquoi), le dimensionnement des workloads, et le `ResourceQuota` qui refusera le prochain
  déploiement. Sans metrics-server la colonne « consommé » reste vide au lieu d'afficher des zéros.
- **feat(web)** — vue **stockage**, les deux mondes de `:storage` : les claims et ce qui les
  empêche de se lier, puis les volumes rangés sous la classe qui les provisionne. Les octets qui
  dorment en `Released` et les constats du cluster — pas de classe par défaut, ou deux — sont dans
  une bande au-dessus de la table. Une liste de pods refusée ne se lit jamais comme « rien ne
  monte cette claim ».
- **feat(web)** — vue **network policies** : les `NetworkPolicy` natives avec leur verdict de
  posture par direction, et les CRD Cilium/Calico rendues factuellement — aucun verdict, parce que
  le défaut allow/deny de chaque moteur n'est pas celui du natif.
- **refactor** — les verdicts que le rendu du TUI portait encore descendent dans les modules
  métier : la tension d'un taux, le ton d'une phase, le mot d'une perte de node, l'effet d'une
  direction, et les enregistrements synthétiques des trois vues. Le TUI et kdt-web lisent
  désormais les mêmes fonctions ; deux implémentations auraient fini par peindre deux couleurs du
  même objet.

## [2.0.0-beta.2] — 2026-09-07

- **fix(ci)** — la `2.0.0-beta.1` n'a livré que son image : les deux jobs de binaires cherchaient
  `kdt-web` là où ils venaient de construire `kdt`, et se sont arrêtés avant de publier quoi que
  ce soit. Depuis que le dépôt est un workspace, `cargo metadata --no-deps` rend deux paquets, et
  `.packages[0]` n'est pas celui de la racine. Le nom est désormais désigné par son manifeste, et
  l'étape échoue franchement si elle ne le trouve pas plutôt que d'exporter une variable vide.

## [2.0.0-beta.1] — 2026-09-07

Le dépôt porte désormais deux binaires : `kdt`, le TUI, inchangé, et `kdt-web`, une interface web
qui parle au même métier. Le majeur marque cette refonte du dépôt, **pas une rupture d'usage** :
rien de ce que fait le TUI ne change, et une mise à jour depuis la 1.26 ne retire rien.

`beta.1` dit l'état réel de `kdt-web` : dix vues répondent, il se déploie par son image et son
chart, et il tourne. Le reste n'existe pas.

- **refactor** — kdt devient une bibliothèque en plus d'un binaire, sans qu'aucun fichier bouge.
  C'est ce qui permet à `kdt-web` de réutiliser les modules métier au lieu d'en copier les règles :
  les verdicts sont ce que kdt apporte, et deux implémentations divergeraient. Les trois modules
  qui dessinent dans un terminal — `ui`, `splash`, `glyphs` — passent derrière la feature `tui`,
  active par défaut, pour qu'un serveur ne compile pas `ratatui`.

- **feat(web)** — `kdt-web` s'authentifie par le flow d'autorisation de kdt-identity 1.0 : il
  n'a jamais accès au mot de passe ni au code TOTP, et obtient un droit de session que `revoke` et
  `spec.disabled` ferment comme celui d'un poste.

  Chaque requête est servie avec **le credential de la personne connectée** : l'apiserver voit
  `kdt:alice` et ses groupes, donc le RBAC du cluster s'applique tel quel. Le compte de service du
  pod n'a besoin d'aucun droit sur les ressources — c'est ce qui distingue kdt-web d'un tableau de
  bord classique, et ce qui fait qu'obtenir l'exécution de code dedans n'ouvre aucun accès.

  Le droit de session vit en mémoire, jamais sur disque ni dans un `Secret`. Un redémarrage le
  perd et chacun se reconnecte ; en échange, il n'existe aucun fichier contenant de quoi agir au
  nom de tout le monde. Corollaire assumé pour l'instant : **une seule réplique**.

- **feat(web)** — première vue : les évènements, dans la portée de namespaces demandée. Un refus
  de l'apiserver est rendu tel quel plutôt que traduit en liste vide, qui ferait croire à un
  cluster calme.

  Mêmes colonnes et même ordre que le TUI, et le même panneau d'inspection **au-dessus** de la
  table — `Logs`, `Status`, `Related`, les trois onglets de `DetailTab`. Repliable comme le `²`
  de kdt, et redimensionnable à la poignée, au double-clic ou au clavier : le web a une souris,
  le terminal n'en a pas.

- **feat(web)** — la vue Flux : l'arbre de dépendances GitOps, tel que le TUI le résout. Les
  arêtes — `dependsOn`, `status.helmChart`, `spec.sourceRef` — sont calculées par `kdt` et le
  navigateur n'en reçoit que le résultat : il n'a pas de quoi s'en rebâtir un qui différerait.
  Repliable, avec le décompte de ce qu'un pli cache (`✗3 ↻1`), et les branches qui mènent à un
  problème s'ouvrent d'elles-mêmes puis se referment une fois l'incident réglé.

  Le badge `no-prune` marque la Kustomization qui laisse survivre ce qui a disparu de git — c'est
  l'écart à la norme qui se signale, jamais la norme. `⊞` déplie ce qu'une Kustomization a
  appliqué, avec l'état vivant de chaque objet.

  Les leviers de kdt sont là : `reconcile`, `+source`, `sync racine`, et sur une HelmRelease
  `forcer l'upgrade` et `réarmer`. La bascule `suspend`/`resume` décide sa direction sur l'objet
  vivant et non sur le tableau affiché, qui a jusqu'à un rafraîchissement de retard. La phrase que
  kdt rédige est rendue telle quelle — un refus dit pourquoi, il ne devient pas une panne.

  L'arbre n'a pas de portée, comme dans kdt : le filtrer par namespace lui ferait perdre ses
  arêtes, la `GitRepository` de `flux-system` étant le parent de presque tout. La barre de portée
  le dit au lieu de filtrer en silence.

- **feat(web)** — la vue Workloads : les workloads du namespace, leurs pods, et les containers de
  chaque pod. Le rattachement d'un pod à son workload est celui de kdt — remontée des
  `ownerReferences` avec résolution ReplicaSet → Deployment — et le navigateur n'en reçoit que le
  résultat. Les pods orphelins ferment la marche plutôt que de disparaître.

  Chaque kind se compte comme il doit : répliques pour un Deployment, pods programmés pour un
  DaemonSet, complétions pour un Job — dont le verdict se lit sur les conditions, les compteurs ne
  distinguant pas un Job qui tourne d'un Job qui a renoncé. `spec.replicas` reste le seul témoin
  qu'un kind se scale, donc `scale` n'est pas proposé sur un DaemonSet ni sur un Job.

  `scale`, `restart` et `recycle` vivent sur la ligne qu'ils visent. `recycle` prévient de ce
  qu'il risque : une remontée en échec laisse le workload à zéro, et la réponse le dit.

- **feat(web)** — les vues Secrets et ConfigMaps, voisines et opposées sur un point. Une ConfigMap
  est du texte en clair : ses valeurs arrivent avec la ligne. Un Secret n'envoie **rien** — ni ses
  valeurs, ni son manifeste, qui les contient. Les révéler est une requête nommée, secret par
  secret, tracée côté serveur.

  C'est la règle du TUI — masqué par défaut, remis à masqué quand la sélection change — portée sur
  un média où « ne pas afficher » ne suffit plus : sur une page, il faut ne pas envoyer. Une liste
  qui porterait les valeurs les ferait traverser le réseau toutes les dix secondes, pour tous les
  secrets de la portée, et les laisserait dans l'onglet réseau des devtools.

  Les secrets TLS sont triés par urgence, l'échéance colorée par bande (expiré, moins de 15 jours,
  moins de 30), avec l'émetteur, les SAN, le `Certificate` cert-manager qui les produit et les
  Ingress qui les consomment. La clé privée n'est jamais lue.

- **feat(web)** — la vue certs : la chaîne cert-manager, du point d'ancrage jusqu'au Secret servi.
  Issuer → Certificate → CertificateRequest → Order → Challenge, puis le Secret produit et les
  Ingress qui le référencent. Un certificat qui expire ne dit pas pourquoi ; la chaîne, si.

  Les constats sont ceux de kdt et arrivent rédigés : un `dns-01` qui traîne au-delà du délai de
  propagation, un `http-01` que le solveur n'a pas publié, un Order invalide qui porte l'échec
  d'autorisation, un issuer cassé qui condamne tout ce qui pend dessous, un renouvellement échu
  sans rien en vol, un Secret absent derrière un Certificate `Ready`, un keystore demandé qui n'a
  jamais atterri. La chaîne d'un Certificate sain se replie d'elle-même, celle d'un Certificate en
  panne s'ouvre — et jamais contre un pli posé à la main.

  Les deux leviers suivent : `renouveler` force la ré-émission, `relancer ACME` supprime la
  demande en cours pour en faire repartir une neuve. La relance n'est offerte que s'il y a une
  demande vivante, et **jamais sous quota ACME** — y réessayer ne fait que brûler ce qui reste.

  Les Secrets sont relus dans la même portée pour la feuille de chaîne et pour ces constats. Une
  lecture refusée les laisse **muets** plutôt que d'affirmer une absence : un Secret illisible
  n'est pas un Secret manquant.

  Les deux vues se passent la main dans les deux sens, comme dans le TUI : d'une chaîne vers le
  Secret qu'elle produit, où le certificat est décodé et les valeurs se révèlent, et d'un Secret
  vers le Certificate qui l'émet — la chaîne visée s'ouvrant même si elle est saine, sans quoi le
  saut se poserait sur une ligne repliée.

- **feat(web)** — les trois gestes que kdt porte sur n'importe quel objet arrivent sur le web, dans
  toutes les vues : lire son YAML, l'éditer, l'horodater. Ils vivent dans la barre qui sépare les
  deux panneaux, et ce qu'ils ouvrent s'affiche dans le panneau du haut — c'est la disposition du
  web, là où le TUI n'a que `y`, `e` et `h`.

  L'édition garde les deux questions de kdt, posées avant d'écrire : *ce changement va-t-il
  survivre ?* — un objet appliqué par Flux, Argo ou Helm est remis en place à la réconciliation
  suivante — et *l'apiserver l'acceptera-t-il ?* Puis le tri des changements : ce que l'apiserver
  possède et ignorera, ce qu'il fige et refusera, ce qui ferait pointer le document vers un autre
  objet. Aucune de ces réponses ne bloque quoi que ce soit, et l'annulation reste la sortie par
  défaut. L'écriture est un PUT, comme `kubectl edit` : l'apiserver refuse si l'objet a bougé.

  L'horodatage inscrit **la personne connectée** comme auteur, pas le compte du pod : l'intérêt de
  l'annotation est de dire qui a demandé.

- **refactor** — la vue certs du TUI et celle du web lisent les mêmes règles : le libellé `READY`
  et son ton, le glyphe, ce qu'une ligne vise, les keystores qu'elle demande, le filtre à trois
  états — qui garde les ancêtres de ce qu'il retient — et les deux conversions en enregistrement
  d'évènement descendent de `ui.rs` dans `certmanager.rs`. La sonde qui déposait son inventaire
  dans un état partagé gagne une jumelle qui le rend, et les deux actions une forme qui répond au
  lieu de publier un toast. Les phrases des garde-fous d'édition quittent `ui.rs` pour `edit.rs`
  pour la même raison : un garde-fou qui se dirait autrement d'un côté et de l'autre serait un
  garde-fou de moins.

- **feat(web)** — le rail ne montre que les vues que ce cluster peut servir : sans Argo CD,
  pas d'onglet Argo CD. La sonde est un seul appel — la liste des groupes d'API — couvert par
  `system:discovery`, donc elle aboutit sans droit particulier.

  Un apiserver injoignable et un cluster sans add-on ne donnent **pas** la même réponse : sonde en
  échec, le rail n'écarte rien. Une vue qui disparaît est un message, et il serait faux.

- **refactor** — sept règles de la vue Workloads qui jugeaient le cluster depuis `ui.rs` — le ton
  d'un statut de pod, celui de la ligne, celui d'un container, l'étiquette et le ton du statut d'un
  workload, la lecture des redémarrages, le rattachement d'un pod à son workload — descendent dans
  `pods.rs`, avec les trois conversions en `EventRecord`. Deux verdicts jusque-là implicites y sont
  nommés : `is_scalable` et `is_restartable`.

- **refactor** — la vue Flux du TUI et celle du web lisent les mêmes règles : l'étiquette `READY`
  et son ton, le ton de la ligne — qui n'est pas le même, une ressource suspendue étant éteinte
  sur sa ligne et jaune sur son étiquette — la lecture de `no-prune`, et la conversion d'une
  ressource Flux en enregistrement d'évènement descendent de `ui.rs` dans `flux.rs`. Les trois
  sondes qui déposaient leur résultat dans un état partagé — inventaire Flux, inventaire d'une
  Kustomization, logs des controllers — gagnent une jumelle qui le rend, comme `pod_logs` avant
  elles : une requête HTTP veut une réponse, pas un état à redessiner.

- **refactor** — trois règles qui jugeaient le cluster vivaient dans `ui.rs`, donc derrière la
  feature `tui` et hors de portée de kdt-web : `is_critical_reason` — celle qui sépare un
  `CrashLoopBackOff` d'une sonde qui a hoqueté — descend dans `events.rs` avec le verdict à trois
  niveaux qu'elle produit, et `pod_logs`/`object_status` rendent désormais leur résultat au lieu
  de le déposer dans l'état que le TUI redessine. Une seule implémentation de chaque, appelée des
  deux côtés : deux interfaces qui jugent séparément finissent par ne plus dire la même chose du
  même évènement.

- **fix(tui)** — la colonne `CNT` des évènements tronquait : quatre caractères pour un compte qui
  s'écrit `x1232`, donc précisément l'évènement qui se répète — celui qu'on veut voir — perdait
  ses chiffres de droite. Six désormais.

- **change(tui)** — la colonne `TIME` des évènements devient `AGE` : `12:34:56` demandait de
  calculer soi-même la fraîcheur d'une ligne, `3m` la donne. Le panneau de détail suit, et la
  colonne se resserre de huit caractères à cinq.

- **feat(web)** — la vue identity : les comptes et les groups locaux de kdt-identity, avec les sept
  colonnes du TUI. La phase `Locked` est celle que kdt établit depuis le Secret de credentials — le
  contrôleur ne l'écrit jamais — et la colonne SESS dit si un compte tient un accès en ce moment,
  donc s'il y a quelque chose à révoquer.

  Les deux silences ne se lisent pas comme des zéros : un Secret de sessions illisible donne `?`,
  un compte sans session donne `—`, et les deux erreurs de lecture — credentials et sessions —
  voyagent séparément parce qu'elles taisent une colonne chacune.

  Le mode de délivrance est dit une fois, au niveau de la vue : c'est lui qui rend la colonne SESS
  lisible, en disant combien de temps un accès survit à sa révocation. Variable absente, rien
  n'est affirmé — l'amont défaute à `certificate`, mais l'absence décrit aussi un déploiement 0.1
  qui ne révoque rien. Le téléchargement de kubeconfig, seul accès que ni `revoke` ni
  `spec.disabled` n'atteignent, est signalé là et jamais comme un badge par ligne.

  Les sept écritures suivent : créer un compte ou un group depuis l'un ou l'autre monde, activer et
  désactiver, l'appartenance — toujours en JSON patch, jamais en merge, qui remplacerait
  `spec.members` en entier — inviter et fermer les sessions. Ces deux dernières sont des commandes
  lancées dans le pod contrôleur, que le serveur localise **lui-même** par les labels du chart : un
  nom de pod venu du navigateur ferait d'un `exec` une cible choisie par l'appelant. La sortie de
  `revoke` devient la réponse telle quelle, et le lien et le code d'une invitation n'existent que
  dans cette réponse-là.

- **feat(web)** — la vue Rancher : le couple *(identité Rancher `u-…`, identité réelle)* sans
  ouvrir Rancher, en quatre mondes — comptes, accès, projects, tokens — avec toutes les colonnes du
  TUI. Un compte `local` se signale parce qu'aucun départ de l'annuaire ne le révoque, un principal
  opaque est montré tel quel plutôt que déguisé en nom, et le rôle global que Rancher pose sur tout
  compte se lit comme de l'arrière-plan.

  Le monde des tokens montre d'abord les réglages de TTL qui les gouvernent : sur un cluster dont
  `kubeconfig-default-token-ttl-minutes` vaut `0`, c'est le titre et non une note de bas de page.
  Un token sans portée vaut sur tous les clusters gérés *et* sur l'API Rancher, un token sans
  expiration ne s'éteint jamais : les deux se signalent.

  Les quatre écritures — émettre un token, changer sa durée de vie, le révoquer, régler un
  setting — sont refusées sur un cluster downstream, où les objets d'identité sont des répliques.
  Le compte visé par une émission est **relu côté serveur** : le token porte le `userPrincipal`
  reconstruit depuis le principal réel, et un principal fourni par l'appelant ferait émettre un
  credential au nom de quelqu'un d'autre. Le credential rendu n'existe que dans cette réponse.

- **feat(web)** — la vue Kyverno : la jointure que Kyverno ne fait pas lui-même — une policy, ses
  règles et les ressources qui échouent dessus. Un `PolicyReport` ne nomme la policy et la règle
  que par des chaînes, et les rapports d'un Deployment ne citent que les règles `autogen-*` que
  Kyverno a dérivées : celles-ci sont dans l'arbre, marquées comme telles. La jointure se lit dans
  les deux sens — *que casse cette policy ?* et *qu'est-ce qui ne va pas dans ce namespace ?*

  Une policy saine referme ses règles, une policy en peine les ouvre, et un pli posé à la main
  gagne toujours : le verdict vient du serveur, le navigateur ne fait que le suivre.

  La bande de santé dit ce qu'aucune ligne ne dirait : Kyverno peut avoir tous ses controllers
  verts et **n'intercepter rien du tout** si aucun webhook n'est enregistré. La file des
  `UpdateRequest` y figure aussi — muette partout ailleurs, une file bloquée ne laissant ni
  PolicyReport ni refus d'admission — avec les policies qui la tiennent lorsqu'elle ne se draine
  plus, et le levier qui la vide.

  Les refus d'admission ont leur section, et ils n'existent nulle part ailleurs : la ressource
  refusée n'a jamais existé, donc aucun rapport ne la décrit — seul un Event en garde la trace.
  Les évènements illisibles laissent la section muette plutôt que d'affirmer qu'il n'y a eu aucun
  refus.

- **feat(web)** — la vue RBAC : non pas la liste des liaisons, que `kubectl get rolebindings -A`
  donne déjà, mais le **score** et le **graphe**. Un Role seul n'accorde rien tant qu'il n'est pas
  lié, et le même ClusterRole est anodin en RoleBinding namespacée et critique en
  ClusterRoleBinding : la sévérité se calcule par liaison, à partir des règles résolues, des sujets
  et du namespace — celle de kdt, pas une seconde règle écrite dans le navigateur.

  Les quatre lectures du TUI sont là : la liste d'audit, l'identité et tout ce qu'elle cumule, la
  liaison dépliée, et le rôle — la seule qui montre un ClusterRole re-accordé namespace par
  namespace comme **un** nœud, avec ce qu'il agrège et ce qu'il alimente. Un pli porte sur le nœud
  et non sur la ligne : un ClusterRole atteint par deux liaisons se replie d'un seul geste.

  L'attribution dit qui a posé l'objet, et ne range pas Kyverno, Rancher, les défauts du cluster ni
  les gestionnaires d'add-ons avec les grants orphelins : ils posent des objets sans passer par
  kubectl, ils sont attribués. Une liste de ServiceAccounts illisible n'autorise aucun « ce compte
  n'existe pas » — la vue le dit et se tait, plutôt que de montrer un graphe troué sans prévenir.

  La portée resserre ce qui est **montré**, jamais ce qui est **lu** : une arête d'agrégation ou un
  « personne ne lie ce rôle » calculés sur une liste partielle seraient faux. C'est la seule vue en
  graphe qui accepte une portée, et la règle de ce qu'un namespace contient — ses RoleBindings,
  plus les liaisons accordées à ses ServiceAccounts — est celle de kdt.

- **feat(web)** — la vue Velero, qui répond à la seule question qu'on pose à un système de
  sauvegarde : *si le cluster brûle maintenant, qu'est-ce qui revient ?* La réponse est éparpillée
  sur six kinds et deux silences, et c'est ce que la vue rassemble.

  Un backup `PartiallyFailed` n'est pas une nuance de succès : il est rouge, à côté de `Failed`,
  parce qu'il est allé au bout **sans** tout capturer. Un Schedule qui cesse de se déclencher ne
  laisse ni Event, ni condition, ni compteur de runs manqués — kdt réévalue le cron lui-même, et
  c'est ce calcul-là qui remplit la colonne EXPIRE. Un namespace qui porte un PVC qu'aucun schedule
  ne couvre est nommé au-dessus de la table : rien d'autre sur le cluster ne le dit.

  Le contenu d'un backup se déplie à la demande — namespaces, kinds, objets — et se télécharge
  depuis le stockage objet, jamais avec la liste. Il n'y a **pas de repli** : un bucket injoignable
  est rapporté comme tel, jamais rendu comme un backup qui n'aurait rien capturé. Chaque objet
  capturé porte son GVK réel, donc les gestes génériques ouvrent l'objet **vivant** — la question
  qu'on se pose devant un backup est justement s'il existe encore et s'il ressemble encore à ce qui
  a été pris.

  Le log d'un run est là, avec sa source : l'URL signée pointe l'adresse que *le cluster* utilise,
  et quand elle n'est pas joignable les lignes viennent du controller — partielles, et dites comme
  telles plutôt que lues comme un log complet.

  Les quatre écritures suivent : lancer un run depuis un schedule, mettre en pause ou reprendre,
  restaurer — tout, ou à la carte par namespaces, kinds, namespace cible et labels — et supprimer.
  La suppression passe par un `DeleteBackupRequest` et non par l'objet : supprimer le Backup ne
  supprime rien, le contrôleur de synchronisation le recrée depuis le bucket une minute plus tard.
  Le template d'un schedule et l'UID d'un backup sont **relus sur le cluster** : un spec ou un UID
  venu du navigateur ferait agir sur autre chose que ce que la ligne montre. Écraser les objets
  vivants demande de retaper le nom du backup, et une liste de namespaces vidée est refusée — elle
  restaurerait tout, l'inverse de ce qu'elle demande.

- **feat(web)** — le `Ctrl-D` de kdt arrive sur le web, dans toutes les vues : les garde-fous
  d'abord — déployé par un moteur GitOps, point d'entrée GitOps, cascade d'un Namespace ou d'une
  CRD, propriétaire qui recrée, namespace système, données persistantes, backup velero ou Medusa
  que supprimer l'objet ne supprime pas — puis la confirmation.

  Aucun constat ne bloque : ils décident **combien** la confirmation coûte. Un constat grave, ou
  une vérification qui n'a pas pu conclure, exige de retaper le nom de l'objet — et le serveur le
  revérifie, parce qu'un garde-fou qui ne vivrait que dans la page se contournerait en postant la
  requête à la main. Les garde-fous sont rejoués avant d'écrire plutôt que repris de la réponse
  précédente : entre les deux requêtes, l'objet a pu passer sous la main d'un moteur GitOps.

  La sortie par défaut ne supprime rien, comme dans kdt où `Entrée` annule : c'est le bouton
  d'annulation qui prend le focus, et celui qui supprime est une cible distincte, à distance.

- **feat(web)** — le bandeau du cluster arrive dans la barre du haut : le nom du cluster, la
  version de l'apiserver, ses nodes prêts et la pression CPU/mémoire. C'est ce que kdt affiche sur
  la deuxième ligne de son en-tête, avec les mêmes paliers d'occupation — descendus dans
  `events.rs` pour que les deux interfaces peignent la même couleur du même taux.

  Le nom vient de `KDT_WEB_CLUSTER`, sinon du contexte visé, sinon de l'hôte de l'apiserver, dont
  l'adresse complète accompagne le nom : c'est elle qui rend un mauvais cluster évident.

  Ce qui n'a pas été lu n'est pas affiché : sans le droit de lister les nodes, il n'y a ni compte
  de nodes ni allocation, et le bandeau le dit par un tiret au lieu d'un `0/0 ready` vert qui
  affirmerait un cluster sain que personne n'a regardé. Le TUI corrige la même affirmation.

- **fix(web)** — les listes déroulantes ne se refermaient qu'en recliquant sur le bouton qui les
  avait ouvertes : un clic à côté les laissait ouvertes, par-dessus ce qu'on voulait atteindre.
  Le clic hors du menu le referme désormais partout — sélecteur de portée et menus d'actions des
  cinq vues — et `Échap` aussi, sans replier le panneau derrière.

- **fix(web)** — le sélecteur de portée ne proposait rien : il fallait connaître le nom du
  namespace et le taper sans faute, une faute rendant une vue vide qu'on lit comme un cluster vide.
  Il liste désormais les namespaces et resserre la liste à la frappe, les choisis en tête avec de
  quoi les retirer.

  La saisie libre reste, et c'est la porte de sortie : lister les namespaces demande un droit
  cluster-scoped que beaucoup n'ont pas tout en travaillant dans un namespace qu'ils nomment très
  bien. Un refus laisse donc le champ utilisable et dit pourquoi il ne propose rien — il ne se
  rend pas comme une liste vide.

- **fix(web)** — le panneau du haut restait accroché à la sélection : il apparaissait au premier
  clic et repartait au suivant, décalant la table de 300 px sous le curseur. Il reste désormais en
  place tant qu'il est déplié — sans sélection il montre son cadre et l'invite — et c'est le pli,
  que la personne commande et que kdt retient, qui décide de sa présence. Sélectionner une ligne ne
  le déplie plus ; les commandes de la barre, celles qui révèlent un contenu, si.

- **fix(web)** — YAML, Éditer et Supprimer avaient chacun deux boutons : un dans la barre
  d'actions, un onglet permanent dans le panneau, sans que rien ne dise lequel faisait quoi. Ce
  sont des **overlays** dans kdt — on les ouvre et on les ferme — donc leur onglet n'existe plus
  que tant qu'on y est, porte sa croix, et `Échap` le referme avant de replier le panneau. Un
  overlay dont la cible disparaît retombe sur ce qui reste lisible.

- **refactor** — les vues identity et Rancher du TUI et celles du web lisent les mêmes règles : le
  ton d'une phase, celui d'une invitation périmée, celui de la colonne des sessions, le constat
  qu'un group ne donne aucun droit, le compte `local` qu'aucun annuaire ne révoque, le token
  éternel, la portée vide, le réglage à zéro minute, et les sept conversions en enregistrement
  d'évènement descendent de `ui.rs` dans `identity.rs` et `rancher.rs`. Les deux sondes qui
  déposaient leur inventaire dans un état partagé gagnent une jumelle qui le rend, et les phrases
  des garde-fous de suppression quittent `ui.rs` pour `delete.rs`.

- **fix(ci)** — un tag de pré-version ne publiait pas ce qu'il annonçait : `action-gh-release` a
  `prerelease` à `false` par défaut, sans détection SemVer, et le job Homebrew n'avait aucune
  condition — une `v2.0.0-beta.1` aurait été marquée « dernière version » et poussée dans la
  formule du tap, basculant tout le monde sur une alpha.

- **feat(web)** — kdt-web se déploie : une image `ghcr.io/agardenat/kdt-web` construite par le
  workflow de release sur le même tag `v*` que les binaires, et un chart `deploy/helm/kdt-web`.
  Jusqu'ici, ce qui tournait quelque part ne correspondait à rien de publié.

  L'image est `FROM scratch` — le binaire musl, le bundle du front, les racines TLS, rien d'autre.
  kdt-web détient les credentials des personnes connectées : un shell dans le conteneur suffirait
  à les lire, et il n'y en a pas.

  Le chart n'a **aucun `rbac.yaml`**, et c'est sa propriété principale : le compte de service
  n'est visé par aucun Role ni ClusterRole, parce que chaque requête part avec le credential de
  la personne connectée. Il refuse ce qui ne pourrait pas fonctionner — un `webUrl` en clair ou
  terminé par un `/`, que le portail rejetterait au retour, et une seconde réplique, qui
  servirait une requête sur deux depuis un processus qui ne connaît pas le visiteur.

- **docs** — le README, dans les deux langues, dit ce qu'est kdt-web : les dix vues, l'identité de
  la personne connectée à chaque requête, les deux prérequis côté kdt-identity, et la commande
  d'installation du chart. Le dépôt livrait un second binaire dont sa page d'accueil ne disait rien.

- **fix(web)** — un lien profond répondait « page manquante » : `/events` servait bien
  l'interface, mais avec un code 404. Le navigateur affichait la page, et la supervision, les
  caches et les journaux de l'ingress voyaient une page absente à chaque ouverture. Le repli de
  la SPA répond désormais 200.

## [1.26.0] — 2026-09-05

- **feat(identity)** — vue `:identity` : comptes et groups locaux de kdt-identity, avec la colonne
  RIGHTS qui dit ce que le système ne dit nulle part — un group que rien ne référence authentifie
  ses membres et ne leur accorde rien, alors que tous les objets réconcilient
- **feat(identity)** — `o` invite : `kdt-identity-server invite` exécuté nativement dans le pod
  contrôleur (localisé par ses labels, pas par le nom `<release>-controller` que `fullnameOverride`
  change), sortie capturée et jamais rendue au terminal. Le lien et le code s'affichent une seule
  fois et se copient **séparément** : ils sont faits pour voyager par deux canaux différents
- **feat(identity)** — création de user et de group, `spec.disabled`, et appartenance par sélecteur.
  L'appartenance est toujours un JSON patch, jamais un merge : un merge patch remplace
  `spec.members` en entier et efface les autres membres
- **feat(identity)** — les deux créations sont proposées depuis les deux mondes : un `KdtGroup` se
  crée en regardant le compte qu'il doit porter, sans passer par `g` et une sélection vide. La vue
  bascule sur le monde de l'objet créé et se pose sur sa ligne
- **feat(identity)** — la phase `Locked` est établie par kdt depuis le Secret de credentials, que le
  contrôleur ne renseigne jamais dans le status ; la colonne INVITE distingue un compte jamais
  invité d'une invitation en cours ou expirée
- **feat(identity)** — alignement sur kdt-identity 1.0 : colonne **SESS**, le nombre de sessions de
  renouvellement ouvertes lues dans le Secret `kdt-identity-oidc-<user>`. C'est la seule colonne qui
  dise si un compte tient un accès en ce moment, donc s'il y a quelque chose à révoquer — et `?`
  n'est pas `0`, un Secret illisible ne dit pas que personne n'est connecté
- **feat(identity)** — `o` **fermer les sessions** : `kdt-identity-server revoke` exécuté dans le pod
  contrôleur par le même chemin que l'invitation. Sa sortie devient le toast telle quelle — combien
  de sessions fermées, sous quel délai s'arrête le reste — plutôt qu'une reformulation par kdt
- **feat(identity)** — le **mode de délivrance** (`certificate` / `oidc`) est lu dans l'environnement
  du pod contrôleur et dit une fois dans le titre, avec la fenêtre de révocation qu'il implique.
  Variable absente ⇒ aucune affirmation : c'est aussi ce à quoi ressemble un déploiement antérieur à
  1.0. Le détail ajoute le droit de session et, en mode certificat, l'état de
  `portal.kubeconfigDownload` — le seul accès que ni `revoke` ni `spec.disabled` n'atteignent
- **change(identity)** — `spec.disabled` ne se décrit plus comme « les certificats déjà émis vivent
  jusqu'à leur expiration » : depuis 1.0 le contrôleur ferme les sessions et l'accès s'arrête au
  prochain renouvellement. Un compte désactivé qui garde des sessions est désormais un warning — le
  contrôleur ne réconcilie pas ce compte
- **feat(diagnostic)** — module kdt-identity : groups sans binding, members sans compte, comptes
  verrouillés. Absent du cluster ⇒ Info
- **feat(delete)** — supprimer un `KdtUser` annonce que son nom restera dans les `members` des
  groups qui le citent
- **change(palette)** — `users`, `user`, `identities`, `identites` ouvrent désormais `:identity` et
  non plus `:rancher`, qui garde `ranch` et `cattle` : chaque vue est nommée par sa source, et
  celle-ci est la seule que kdt peut écrire

## [1.25.0] — 2026-09-02

- **feat(k8ssandra)** — `x` sur un node : commande `nodetool` libre lancée dans un Job qui survit à la fermeture de kdt
- **feat(rbac)** — SOURCE nomme Kyverno et Rancher, RISK ne garde que le pire constat
- **docs(changelog)** — CHANGELOG reconstruit depuis v1.0.0, et les notes de release publiées à partir de sa section

## [1.24.0] — 2026-09-02

- **feat(rbac)** — `:rbac <ns>` cible un namespace sans amputer le graphe lu
- **feat(rancher)** — `h` touche un Project, seule écriture de la vue et seulement sur le cluster local
- **feat(ui)** — `:cm kube-system` — la palette ouvre une vue déjà scopée sur un namespace
- **fix(ui)** — la palette ne dessine plus les évènements derrière la vue rancher

## [1.23.0] — 2026-09-01

- **feat(ui)** — le pli du panneau du haut (`²`) survit à la session
- **fix(ui)** — la ligne sélectionnée garde son contraste quel que soit le thème du terminal
- **fix(workloads)** — un Job terminé annonce ses complétions et son verdict, un DaemonSet son effectif

## [1.22.1] — 2026-09-01

- **feat(ui)** — le curseur parcourt la liste, elle ne défile qu'aux extrémités
- **feat(ui)** — `²` replie le panneau du haut pour laisser toute la place à la table
- **fix(flux)** — la chaîne Helm rejoint l'arbre, `a` déplie ce qui réconcilie et un pli annonce ce qu'il cache
- **fix(ui)** — `²` rejoint la liste des glyphes approuvés du garde-fou
- **fix(workloads)** — `:workloads` ouvre l'arbre (Jobs compris), `:pods` la liste plate, et un kind non listable est nommé

## [1.22.0] — 2026-08-24

- **feat(argocd)** — vue `:argocd` — sync et health côte à côte, le `Unknown` qui périme le vert, sets, projects et repos

## [1.21.0] — 2026-08-18

- **feat(svc)** — port-forward des Services ouvert par kdt lui-même, sans kubectl

## [1.20.7] — 2026-08-18

- **feat(nodes)** — annotations, labels et taints du nœud en fin de panneau, dans la partie visible du détail
- **fix(ui)** — le panneau de détail comptait ses lignes avant wrap et laissait son dernier bloc hors cadre

## [1.20.6] — 2026-08-18

- **feat(ui)** — le nom de nœud trop long garde son début et sa fin au lieu d'être coupé à la fin
- **style(ui)** — la colonne NODE s'élargit jusqu'à la place disponible avant d'élider

## [1.20.5] — 2026-08-17

- **fix(ui)** — la ligne sélectionnée grossissait au lieu de laisser défiler son message

## [1.20.4] — 2026-08-17

- **fix(flux)** — z annonce « resume » quand la ressource est déjà suspendue, et le badge marque le no-prune au lieu du prune

## [1.20.3] — 2026-08-17

- **fix(k8ssandra)** — le panneau S/l/m restait accroché à la vue, gardant le snapshot du nœud précédent

## [1.20.2] — 2026-08-14

- **fix(connexion)** — l'IPv4 essayée avant l'IPv6 quand le DNS renvoie les deux, contre le NAT64 qui avale le handshake TLS
- **docs** — README recentré sur l'usage — vues, touches et détections, sans argumentaire

## [1.20.1] — 2026-08-14

- **feat(rancher)** — portée du token en colonne, et la famille déduite quand Rancher ne la nomme pas

## [1.20.0] — 2026-08-14

- **feat(rancher)** — monde tokens avec les settings de TTL, émission/révocation par `o`, et le nom lisible d'une identité opaque en ligne
- **feat(rancher)** — vue `:rancher` — l'identité réelle derrière chaque `u-…`, l'access, les projects et les tokens, en lecture seule
- **docs(rancher)** — documenter le monde tokens, les settings de TTL et les écritures de `o`

## [1.19.1] — 2026-08-13

- **fix(namespace)** — `n` et `0` restent sur la vue courante au lieu de retomber sur les events

## [1.19.0] — 2026-08-13

- **feat(workloads)** — niveau container sous le pod — dépliage `x`, shell `E` et logs ciblés sur le container choisi
- **fix(workloads)** — le dépliage des containers passe sur `Espace`, la touche de pliage local des six autres vues

## [1.18.0] — 2026-08-13

- **feat(k8ssandra)** — snapshots par node via listsnapshots, taille réellement récupérable, et backupType vide qui ne casse plus le déclenchement manuel
- **feat(certs)** — keystores JKS/PKCS12 dans la vue certs, badge de ligne et vérification des fichiers réellement écrits dans le Secret

## [1.17.1] — 2026-08-13

- **fix(ui)** — Shift+flèches pilote le panneau du haut dans toutes les vues, via un arm global au lieu de seize copies par mode

## [1.17.0] — 2026-08-12

- **feat(k8ssandra)** — vue Cassandra/Medusa/Reaper, RPO par couverture de nodes, ring lu via l'API de management, actions backup/restore/task

## [1.16.0] — 2026-08-11

- **feat(reflector)** — arbre replié par défaut, portée allowed vide en Info (permission ≠ action), purge des destinations seulement permises, wrap du panneau de détail
- **feat(diag)** — étend le diagnostic aux modules flux/cert-manager/kyverno (UR)/velero/stockage/capacité/rbac/reflector

## [1.15.0] — 2026-08-11

- **feat(netpol)** — vue network policies (natives + CRDs Cilium/Calico) en 3e monde réseau, verdict posture ingress/egress

## [1.14.0] — 2026-08-11

- **feat(ns)** — vue namespaces à part entière (liste + yaml/touch/edit/delete, Entrée pour entrer dans le ns), remplace le picker modal

## [1.13.0] — 2026-08-10

- **feat(velero)** — verdict dégradé exploitable, garde-fou Ctrl-D backup en cours, scroll Shift+↑↓

## [1.12.1] — 2026-08-10

- **perf(kyverno)** — purge des requests bloquées en parallèle

## [1.12.0] — 2026-08-10

- **feat(kyverno)** — backlog des UpdateRequest visible et purge sur P

## [1.11.0] — 2026-07-31

- **feat(velero)** — inspection du contenu d'un backup et restauration à la carte

## [1.10.1] — 2026-07-31

- **feat(velero)** — vue :velero — backups, schedules avec cron évalué, restaurations, locations et opérations
- **refactor(ui)** — 'l' pour les logs partout, 'L' pour la bascule de langue

## [1.10.0] — 2026-07-30

- **feat** — mire de connexion au démarrage et prompt IA resserré
- **docs(readme)** — allègement du README et version anglaise

## [1.9.1] — 2026-07-29

- **fix(i18n)** — littéraux français en UI anglaise et bandeaux Kyverno illisibles
- **docs(readme)** — films de démonstration VHS — GIF de tête et un par vue

## [1.9.0] — 2026-07-28

- **feat(rbac)** — arbre complet — roles, ClusterRoles agrégés, templates et ServiceAccounts en nœuds, 4 orientations

## [1.8.2] — 2026-07-28

- **fix(deps)** — RUSTSEC — crossbeam-epoch 0.9.20, quinn-proto 0.11.16, quick-xml 0.41 via plist
- **fix(security)** — fichier d'édition en O_EXCL et timeouts sur les flux dl.k8s.io
- **chore(lang)** — purge de 30 clés de traduction orphelines, garde dead_code réactivée

## [1.8.1] — 2026-07-28

- **feat(i18n)** — interface réellement bilingue, jargon k8s en anglais des deux côtés

## [1.8.0] — 2026-07-27

- **feat(reflector)** — vue `:reflector` — dire ce que reflector fait, et ce qu'il tait

## [1.7.0] — 2026-07-27

- **feat(flux)** — déblocage `Ctrl-R` — nommer ce qui coince, proposer le contre-coup
- **fix(repair)** — rendre la confirmation suivable, et ne pas dire bloquant ce qui ne l'est pas
- **docs** — remettre le README au niveau du code
- **chore** — supprimer le fichier TODO, vide depuis sa création

## [1.6.0] — 2026-07-26

- **feat(capacity)** — vue `:capacity` — la marge de manœuvre, pas l'usage
- **feat(nodes)** — cordon/uncordon/drain à garde-fous, shell `E`, et recherche dans la vue Nodes
- **feat(storage)** — vue `:storage` / `:pv` — pourquoi un PVC ne se lie pas
- **feat(search)** — recherche `/` dans toutes les vues, et logs `previous`/container/suivi
- **feat(kyverno)** — vue `:kyverno` — policies, règles appliquées et refus d'admission
- **docs(touch)** — la barre annonce `h  toucher l'objet` dans la vue évènements

## [1.5.0] — 2026-07-25

- **feat(touch)** — touche `h` — annotation horodatée pour relancer l'admission
- **feat(edit)** — touche `e` — édition d'objet dans $EDITOR avec garde-fous
- **fix(delete)** — Ctrl-D — la réponse par défaut est « non »

## [1.4.0] — 2026-07-25

- **feat(certs)** — module cert-manager — remontée de la chaîne d'émission
- **feat(delete)** — touche `Ctrl-D` — suppression d'objet avec garde-fous GitOps
- **feat(yaml)** — touche `y` — manifeste de l'objet courant, brut ou neat
- **feat(footer)** — raccourcis regroupés par famille sur les 2 lignes
- **fix(ui)** — glyphes à chasse fixe — fin de bordure droite alignée
- **refactor(lint)** — zéro warning clippy sur toutes les cibles

## [1.3.2] — 2026-07-09

- **feat(footer)** — grille 2 lignes équilibrée + tri des pods stable

## [1.3.1] — 2026-07-08

- publication technique : aucun changement de code

## [1.3.0] — 2026-07-07

- **feat(ai)** — réponse IA en streaming SSE (affichage au fil de l'eau)
- **feat(palette)** — navigation ↑/↓ dans le menu ':'

## [1.2.0] — 2026-06-27

- **feat(svc)** — vue Services/Ingress + vue pods par défaut avec toggle

## [1.1.6] — 2026-06-24

- **feat(workloads)** — vue unifiée workloads+pods avec logs agrégés
- **feat(secrets,configmaps)** — vues Secrets (TLS) et ConfigMaps
- **feat(vuln)** — vue vulnérabilités (images Trivy + version k8s) et OCI HelmRepository en N/A
- **feat(flux)** — message d'échec lisible et copie de la zone de détail

## [1.1.5] — 2026-06-22

- **build(release)** — bottle Homebrew macOS + formule macOS-only

## [1.1.4] — 2026-06-21

- **feat(ai)** — compaction du prompt et budget de contexte par fournisseur
- **docs(license)** — ajout de la licence Apache-2.0
- **ci(release)** — formula Homebrew multi-plateforme + rubrique Installation

## [1.1.3] — 2026-06-21

- **feat(rbac,flux,pods)** — volet sécurité RBAC, inventaire Flux en arbre, métriques pods k9s

## [1.1.2] — 2026-06-20

- **feat(pods,flux,ns)** — menus d'actions, scale, et filtre ns direct
- **feat(pods)** — vue :pods, bascule vers l'objet d'origine, scale/restart

## [1.1.0] — 2026-06-20

- **feat(flux)** — réconciliation, suspend, logs controllers, inventaire & arbre
- **docs(code, ci)** — commente le code, note sécurité, publie rpm/deb/tarball Linux

## [1.0.3] — 2026-06-19

- **fix(ui)** — résout le vrai nom du contexte/cluster depuis le kubeconfig

## [1.0.2] — 2026-06-19

- **feat(ui)** — palette de commandes, vue FluxCD et bandeau cluster
- **feat(ui)** — unifie la vue évènements avec défilement live navigable
- **feat(packaging, ui)** — add packaging scripts & provider copy feedback

## [1.0.0] — 2026-05-18

- **feat(ai)** — add multi‑provider configuration and UI selector
- **refactor(enrich)** — strip Kubernetes noise from JSON output
- **docs(readme)** — add project overview and usage guide
- **chore(ci)** — separate Homebrew update job and fix tap & URL
- **chore(ci)** — add write permission for contents in release workflow
- **chore(ci)** — rename workflow directory to .github/workflows
- **chore(ci)** — add macOS universal binary release workflow
- **chore(gitignore)** — add .claude to ignore list


[1.25.0]: https://github.com/agardenat/kdt/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/agardenat/kdt/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/agardenat/kdt/compare/v1.22.1...v1.23.0
[1.22.1]: https://github.com/agardenat/kdt/compare/v1.22.0...v1.22.1
[1.22.0]: https://github.com/agardenat/kdt/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/agardenat/kdt/compare/v1.20.7...v1.21.0
[1.20.7]: https://github.com/agardenat/kdt/compare/v1.20.6...v1.20.7
[1.20.6]: https://github.com/agardenat/kdt/compare/v1.20.5...v1.20.6
[1.20.5]: https://github.com/agardenat/kdt/compare/v1.20.4...v1.20.5
[1.20.4]: https://github.com/agardenat/kdt/compare/v1.20.3...v1.20.4
[1.20.3]: https://github.com/agardenat/kdt/compare/v1.20.2...v1.20.3
[1.20.2]: https://github.com/agardenat/kdt/compare/v1.20.1...v1.20.2
[1.20.1]: https://github.com/agardenat/kdt/compare/v1.20.0...v1.20.1
[1.20.0]: https://github.com/agardenat/kdt/compare/v1.19.1...v1.20.0
[1.19.1]: https://github.com/agardenat/kdt/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/agardenat/kdt/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/agardenat/kdt/compare/v1.17.1...v1.18.0
[1.17.1]: https://github.com/agardenat/kdt/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/agardenat/kdt/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/agardenat/kdt/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/agardenat/kdt/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/agardenat/kdt/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/agardenat/kdt/compare/v1.12.1...v1.13.0
[1.12.1]: https://github.com/agardenat/kdt/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/agardenat/kdt/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/agardenat/kdt/compare/v1.10.1...v1.11.0
[1.10.1]: https://github.com/agardenat/kdt/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/agardenat/kdt/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/agardenat/kdt/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/agardenat/kdt/compare/v1.8.2...v1.9.0
[1.8.2]: https://github.com/agardenat/kdt/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/agardenat/kdt/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/agardenat/kdt/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/agardenat/kdt/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/agardenat/kdt/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/agardenat/kdt/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/agardenat/kdt/compare/v1.3.2...v1.4.0
[1.3.2]: https://github.com/agardenat/kdt/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/agardenat/kdt/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/agardenat/kdt/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/agardenat/kdt/compare/v1.1.6...v1.2.0
[1.1.6]: https://github.com/agardenat/kdt/compare/v1.1.5...v1.1.6
[1.1.5]: https://github.com/agardenat/kdt/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/agardenat/kdt/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/agardenat/kdt/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/agardenat/kdt/compare/v1.1.0...v1.1.2
[1.1.0]: https://github.com/agardenat/kdt/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/agardenat/kdt/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/agardenat/kdt/compare/v1.0.0...v1.0.2
[1.0.0]: https://github.com/agardenat/kdt/releases/tag/v1.0.0
