# kdt — Kubernetes Diagnostic Tools

TUI Rust pour surveiller les évènements Kubernetes en temps réel, inspecter le cluster vue par
vue, lancer un diagnostic, exporter un rapport PDF et demander une analyse à une IA.

📖 [English version](README.en.md) · 🗒️ [Changelog](CHANGELOG.md)

![kdt en action : flux d'évènements live, arbre FluxCD, marge de capacité, policies Kyverno et arbre RBAC](demo/hero.gif)

## Installation

### Homebrew (macOS et Linux x86_64)

```bash
brew install agardenat/kdt/kdt
```

Binaire universel macOS (Apple Silicon + Intel) ou binaire statique Linux x86_64 selon la
plateforme. Linux arm64 n'est pas distribué via Homebrew.

### Paquets Linux (x86_64)

```bash
sudo dpkg -i kdt_<version>_amd64.deb      # Debian / Ubuntu
sudo rpm -i kdt-<version>-1.x86_64.rpm    # RHEL / Fedora / openSUSE
```

### Binaire pré-compilé

Archives sur la page [Releases](https://github.com/agardenat/kdt/releases) :

```bash
tar xzf kdt-linux-x86_64.tar.gz   # ou kdt-macos-universal.tar.gz
sudo install -m 0755 kdt /usr/local/bin/kdt
```

### Depuis les sources

```bash
cargo build --release   # → target/release/kdt
```

### Mise à jour

Homebrew — `brew update` rafraîchit le tap, sans quoi `upgrade` ne voit pas la nouvelle version :

```bash
brew update
brew upgrade agardenat/kdt/kdt
```

Paquets et archives : réinstaller la nouvelle version par-dessus l'ancienne avec les mêmes
commandes que ci-dessus. `kdt --version` donne la version en place.

## Utilisation

```bash
kdt [OPTIONS]
kdt login
kdt init [--dry-run]
```

`kdt init` prépare `secrets.env` depuis les variables de la configuration (voir « Variables »).
`kdt login` prépare les sources de secrets, dans le terminal et sans ouvrir l'interface (voir
« Secrets »).

| Option | Description | Défaut |
|---|---|---|
| `-n, --namespace <NS>` | Namespace(s) à surveiller, séparés par des virgules | tous |
| `-A, --all-namespaces` | Tous les namespaces | — |
| `--context <CTX>` | Contexte kubeconfig ; un `kdt-<contexte>` ouvre son contexte d'origine | contexte courant |
| `--buffer-size <N>` | Taille du buffer d'évènements | `5000` |

La connexion utilise le kubeconfig standard, `proxy-url` compris, et celui de kdt s'il est
configuré (voir « Kubeconfig de kdt »). Quand le DNS renvoie à la fois
de l'IPv4 et de l'IPv6 pour l'API server, l'IPv4 est essayée d'abord. L'application démarre sur la
vue évènements.

## Palette de commandes (`:`)

`:` ouvre une invite façon k9s : `Tab` complète, `Entrée` valide, `Esc` annule. Toute vue dont les
lignes sont des objets namespacés accepte un namespace en argument (`:cm kube-system`, `:pods
istio-system`, `:certs prod`) — marquées `[ns]` ci-dessous ; `all` (ou `*`/`0`) cible tous les
namespaces. Plusieurs namespaces se tapent à la suite, séparés par des espaces ou des virgules
(`:wl app app-db monitoring`) : la complétion ne porte que sur le dernier mot et n'en repropose pas
un déjà tapé, et un nom absent du cluster est signalé. Chaque namespace est lu par sa propre liste,
jamais par une liste cluster-wide filtrée, ce qui marche avec des droits limités à ces namespaces.
La portée ainsi choisie devient celle de la session, affichée dans le bandeau `ns=`. Sur une
ligne, `n` remplace la portée par le namespace de la ligne, `N` l'y ajoute ou l'en retire (sauf
dans la vue évènements, où `N` reste les nodes du pod), `0` revient à tout le cluster. Les vues cluster (`nodes`, `capacity`, `pv`, `rancher`, `identity`) et celles construites en graphe entre
namespaces (`flux`, `reflector`, `argocd`, `kyverno`) n'acceptent pas d'argument et le disent
si on leur en donne un. `rbac` prend un namespace tout en continuant de lire tout le cluster : la
portée choisit les lignes affichées, pas ce qui est lu (voir la vue RBAC).

| Commande | Alias | Vue |
|---|---|---|
| `events [ns]` | `ev`, `event` | Évènements |
| `namespace [ns]` | `ns`, `namespaces` | Sélecteur de namespace |
| `workloads [ns]` | `wl`, `pods`, `po`, `deploy` | Workloads / Pods |
| `nodes` | `no`, `node` | Nodes |
| `flux` | `fl`, `ks`, `hr` | FluxCD |
| `flux-logs` | `logs`, `fluxlogs` | Logs agrégés des controllers Flux |
| `rbac [ns]` | `rb`, `roles`, `bindings`, `sec` | RBAC |
| `vuln [ns]` | `cve`, `cves`, `vulns` | Vulnérabilités |
| `secrets [ns]` | `secret`, `se`, `tls` | Secrets et certificats TLS |
| `certs [ns]` | `certificates`, `issuers`, `challenges`, `acme` | cert-manager |
| `kyverno` | `ky`, `policies`, `polr`, `cpol`, `admission` | Kyverno |
| `reflector` | `refl`, `mirror`, `miroir` | Reflector |
| `rancher-backup` | `rbackup`, `bro`, `resourcesets` | rancher-backup, côté Backups |
| `rancher-restore` | `rrestore`, `rrestores` | rancher-backup, côté Restores |
| `velero [ns]` | `vel`, `backup`, `backups`, `schedules` | Velero, côté backups et schedules |
| `restores [ns]` | `restore`, `restauration` | Velero, côté restaurations |
| `bsl [ns]` | `backupstoragelocation`, `backuprepositories` | Velero, côté stockage et dépôts |
| `k8ssandra [ns]` | `k8c`, `cassandra`, `cass`, `datacenter` | K8ssandra / Cassandra, côté ring |
| `medusa [ns]` | `med`, `medusabackup`, `cassbackup` | K8ssandra, côté sauvegardes Medusa |
| `reaper [ns]` | `rea`, `repair`, `réparation` | K8ssandra, côté opérations et Reaper |
| `rancher` | `ranch`, `cattle` | Rancher, côté comptes et identités |
| `projects` | `project`, `proj` | Rancher, côté projects et namespaces |
| `tokens` | `token`, `apikey`, `kubeconfigs` | Rancher, côté jetons |
| `argocd` | `argo`, `acd`, `apps`, `applications` | Argo CD, côté Applications |
| `appsets` | `appset`, `applicationsets` | Argo CD, côté ApplicationSets |
| `appprojects` | `appproject`, `appproj` | Argo CD, côté AppProjects |
| `argorepos` | `argorepo`, `argoclusters` | Argo CD, côté repositories et clusters enregistrés |
| `identity` | `id`, `ident`, `users`, `identities`, `comptes` | kdt-identity, côté comptes locaux |
| `groups` | `group`, `kdtgroup`, `kdtgroups` | kdt-identity, côté groups |
| `configmaps [ns]` | `cm`, `config` | ConfigMaps |
| `services [ns]` | `svc`, `service` | Services / Endpoints |
| `forward` | `pf`, `portforward`, `tunnels` | Port-forwards en cours (superposé à la vue courante) |
| `ingress [ns]` | `ing`, `ingressclass` | Ingress / IngressClass |
| `netpol [ns]` | `np`, `networkpolicies`, `cilium`, `calico` | NetworkPolicies (natives, Cilium, Calico) |
| `hooks` | `webhooks`, `wh`, `vwc`, `mwc`, `admissionwebhooks` | Webhooks d'admission (validating + mutating) |
| `conversion` | `crdconversion`, `convert` | CRD qui convertissent par webhook |
| `apiservice` | `apisvc`, `aggregated`, `agg` | APIService agrégées |
| `storage [ns]` | `stockage`, `pvc`, `claims` | Stockage, côté demandes (PVC → PV) |
| `pv` | `sc`, `storageclass`, `persistentvolume` | Stockage, côté volumes (SC → PV) |
| `snapshots [ns]` | `vs`, `volumesnapshots`, `vsc`, `vsclass` | Stockage, snapshots CSI (VolumeSnapshotClass → VolumeSnapshot → contenu) |
| `attachments` | `va`, `volumeattachments`, `csinodes` | Stockage, attachements CSI (nœud → VolumeAttachment) |
| `capacity` | `cap`, `marge`, `headroom` | Capacité, côté nœuds |
| `quota [ns]` | `quotas`, `rq`, `resourcequota` | Capacité, côté quotas |
| `ctx [contexte]` | `context`, `cluster`, `kubectx` | Changer de contexte kubeconfig (voir ci-dessous) |
| `quit` | `q` | Quitter |

`:ctx` sans argument liste les contextes du kubeconfig (`KUBECONFIG` fusionné comme kubectl),
précédés de ceux du kubeconfig de kdt s'il est configuré ; la
complétion cherche le texte tapé n'importe où dans le nom, ce qui permet de viser un ARN EKS par sa
fin. Le contexte choisi passe par l'écran de connexion du démarrage, la session en cours restant
intacte derrière : `q` y revient, `Entrée` entre quand même dans un cluster injoignable. Une fois
le changement fait, kdt repart sur la vue évènements de tous les namespaces du nouveau cluster ;
les port-forwards ouverts sont fermés. Le contexte courant de kubectl suit (voir « Contexte
`kdt-<contexte>` »), et `E` (shell) vise le contexte affiché.

## Raccourcis

### Communs à toutes les vues

| Touche | Action |
|---|---|
| `↑` `↓` `PgUp` `PgDn` | Navigation |
| `Enter` | Détail plein écran (ou plier/déplier dans un arbre) |
| `Shift-↑/↓`, `g` / `G` | Scroll du panneau de détail |
| `²` (ou `=`) | Masquer / réafficher le panneau du haut : la table prend tout l'écran (état conservé d'une session à l'autre) |
| `/` | Recherche (voir plus bas) |
| `y` | YAML de l'objet sélectionné (`t` : neat ↔ brut) |
| `e` / `h` / `Ctrl-D` | Éditer / toucher / supprimer l'objet (garde-fous) |
| `i` | Panneau IA |
| `c` | Copier la vue (OSC 52, fonctionne à travers SSH) |
| `L` / `m` | Langue FR/EN · fournisseur IA suivant |
| `F5` | Rafraîchir |
| `:` | Palette de commandes |
| `Esc` | Retour (retire d'abord la recherche active) |
| `q` / `Ctrl-C` | Quitter |

### Propres à chaque vue

| Vue | Touches |
|---|---|
| Évènements | `s` geler le défilement · `Tab` onglet Logs/Status/Related · `a`/`w`/`x` filtre All/Warnings/Errors · `p`/`C`/`f` logs run précédent/container/suivi · `n`/`0` filtre namespace · `N` nodes du pod · `E` shell · `D` diagnostic · `X` export PDF |
| Workloads | `t` liste ↔ arbre · `Space` (ou `→`/`←`) déplier le pod en containers · `s` scale · `r` rescale/recyclage/restart · `E` shell · `p`/`C`/`f` logs · `n`/`N`/`0` namespace |
| Nodes | `u` vue usage · `s` tri · `o` cordon/uncordon/drain · `p`/`P` export PDF |
| Capacité | `g` monde (nœuds → workloads → quotas) · `f` problèmes seulement · `n`/`N`/`0` namespace (mondes workloads et quotas) |
| FluxCD | `r` menu réconciliation · `Ctrl-R` déblocage · `z` suspend/reprise · `t` table ↔ arbre · `Space` plier/déplier · `a` suivi auto des branches en cours ou en échec · `←`/`→` faire défiler le message de la ligne sélectionnée (`Home` remet à zéro) · `l` logs de tous les controllers · `Tab` onglet Logs/Status/Related/Inventory |
| Vulnérabilités | `f` seuil de sévérité (tous → HIGH+ → CRIT) · `n`/`N`/`0` namespace |
| cert-manager | `Space` plier/déplier · `t` arbre ↔ liste · `←`/`→` faire défiler le message · `f` ALL/PROBLEMS/IN-FLIGHT · `s` aller au Secret · `r` renouveler, relancer ACME · `n`/`N`/`0` namespace |
| Kyverno | `Space` plier/déplier · `t` par policy ↔ par ressource · `←`/`→` faire défiler le message · `f` ALL/PROBLEMS/ENFORCE · `P` actions (purge des `UpdateRequest` bloqués) |
| Reflector | `Space` plier/déplier · `g` sources → miroirs → orphelins · `f` ALL/PROBLEMS · `s` aller à la source · `r` forcer la re-réflexion |
| rancher-backup | `Espace` plier/déplier les archives d'un Backup récurrent · `g` backups → restores → resourcesets · `f` ALL/PROBLEMS · `o` backup maintenant, restaurer la dernière archive |
| Velero | `g` backups → restaurations → stockage · `t` regroupement · `f` filtre · `+`/`-` contenu du backup · `o` actions · `l` log du run · `n`/`N`/`0` namespace |
| K8ssandra | `Space` plier/déplier · `g` cluster → sauvegardes → opérations · `f` ALL/PROBLEMS · `l` logs du container fautif · `s` stats du node (tpstats, compactionstats, netstats) ou repairs Reaper · `S` snapshots du node (listsnapshots) · `x` commande nodetool en Job · `o` actions |
| Rancher | `g` users → access → projects → tokens · `f` ALL/PROBLEMS · `o` actions (émettre un token, changer un TTL, révoquer, régler un setting) · `h` touch sur un Project · `e` et `Ctrl-D` volontairement absents |
| Argo CD | `g` apps → sets → projects → repos · `f` ALL/PROBLEMS · `r` actions (refresh, hard refresh, sync, sync + prune, terminate) |
| kdt-identity | `g` users ↔ groups · `f` ALL/PROBLEMS · `o` actions (inviter, fermer les sessions, désactiver/réactiver, appartenance, créer, copier le subject) · dans l'overlay d'invitation : `l` copier le lien, `c` copier le code |
| RBAC | `Space` plier/déplier · `t` plat → par sujet → par binding → par rôle · `f` plancher de sévérité · `o` saut vers l'objet Flux gérant · `n`/`N`/`0` namespace |
| Réseau | `g` services → ingress → netpol · `t` regroupement (services/ingress) · `f` port-forward du Service · `F` port-forwards en cours · `s` Secret TLS de l'Ingress · `n`/`N`/`0` namespace |
| Hooks | `g` admission → conversion → apiservices · `t` webhooks sous leur configuration (admission) · `←`/`→` lire le verdict qui déborde · `P` basculer `failurePolicy` |
| Stockage | `g` claims → volumes → snapshots → attachments · `t` imbrication parent/enfant · `f` problèmes seulement · `n`/`N`/`0` namespace |
| Diagnostic | `r` relancer · `p`/`P` export PDF |
| YAML | `t` neat ↔ brut · `c` copier · `r` recharger |

Dans la vue évènements, le curseur **suit** le flux par défaut (indicateur `↻`) ; remonter dans la
liste l'ancre sur un évènement précis, `Esc` réactive le suivi.

### Recherche (`/`)

Disponible partout, insensible à la casse, et **conservée en changeant de vue**. Le bandeau
affiche toujours la requête et son effet (`/coredns  (3)`).

- **table** : ne garde que les lignes correspondantes (namespace, nom, kind, reason, message, plus
  ce qui identifie la vue : sujets RBAC, images, clés — jamais les valeurs — des secrets) ;
- **panneau texte** (logs, diagnostic, IA, YAML) : surligne et saute d'une occurrence à l'autre
  avec `Ctrl-N` / `Ctrl-P`, position affichée (`/glob  (3/500)`).

## Les vues

- **Évènements** — watch des `Event`. `a`/`w`/`x` filtrent All / Warnings / Errors, `s` gèle le
  défilement, `Tab` change d'onglet dans le panneau de détail (Logs / Status / Related). Côté logs :
  `p` affiche le run précédent du container (seul endroit où subsistent les logs d'un pod en
  `CrashLoopBackOff`), `C` change de container, `f` suit en continu. `N` liste les nodes du pod,
  `E` ouvre un shell, `D` lance le diagnostic, `X` exporte le PDF.
- **Workloads** — arbre workloads → pods (Deployment, StatefulSet, DaemonSet, Job ; l'arbre montre
  aussi les Jobs terminés et les workloads scalés à 0), ou liste plate des pods avec `t` — `:pods`
  ouvre directement la liste plate, `:workloads` l'arbre. `Space`, `→` et `←` déplient un pod en ses containers (init, réguliers,
  éphémères) : état, consommation face à *leurs* requests/limits, âge du dernier démarrage. Les
  actions visent le workload même depuis la ligne d'un de ses pods : `s` scale, `r` rescale /
  recyclage / restart. Sur une ligne container, `E` ouvre un shell dans ce container et l'onglet
  Logs s'y restreint automatiquement. `n`/`0` changent de namespace.
- **Nodes** — liste, détail, usage CPU/mémoire/disque (`u`), tri (`s`), export PDF (`p`/`P`). La
  liste répond pour chaque nœud aux trois questions qu'on lui pose — ce qui est **réservé**, ce qui
  est **permis**, ce qui est **consommé** — en sept colonnes : `CPU req/lim/use`, `MEM req/lim/use`
  et `DISK`, toutes rapportées à l'allocatable du nœud, à côté de son `INTERNAL-IP`. Les sommes `req`/`lim` sont celles des pods
  qu'il porte (Kubernetes ne les publie nulle part), un `lim` au-delà de 100 % disant simplement
  que le nœud est sur-engagé. Un tiret marque ce qui n'a pas été mesuré plutôt qu'un zéro. Le détail donne conditions, capacity/allocatable, disque, system info,
  adresses, réservations et OOM récents, puis annotations, labels et taints en fin de panneau — la
  partie affichée quand le curseur change de nœud.
  - Le disque vient du résumé du kubelet (`/api/v1/nodes/<node>/proxy/stats/summary`, droit
    `nodes/proxy`) : ni l'objet `Node` ni metrics-server ne le mesurent. Il coûte **un appel par
    nœud**, et les sommes réservées **une lecture de tous les pods** du cluster, là où le reste de
    la liste tient en deux lectures : le disque est donc gardé une minute et les sommes quinze
    secondes, alors que la liste se rafraîchit toutes les cinq secondes. `nodefs` (racine du
    kubelet : logs, `emptyDir`, couches inscriptibles), `imagefs` (images du runtime) et
    `containerfs` quand le runtime le distingue, chacun avec ses inodes, comparé au seuil
    d'éviction **par défaut** du kubelet — 10 % libres pour `nodefs`, 15 % pour `imagefs`, 5 %
    d'inodes. Suivent les pods qui écrivent le plus (`ephemeral-storage` et volumes mesurés). Un
    refus ou un kubelet muet est écrit comme tel : un disque non lu n'est pas un disque sain. `o` ouvre les opérations : cordon, uncordon, drain. Le drain affiche un rapport avant toute éviction : pods
  qu'aucun contrôleur ne recréera, PDB qui refuseront, pods sans place ailleurs, `emptyDir` perdus,
  pods statiques.
- **Capacité** (`:capacity`, `:quota`) — trois mondes par `g`, `f` ne garde que les problèmes.
  - *nœuds* : simulation de la perte d'un nœud (first-fit, plus gros pod d'abord, sur les requests,
    en respectant taints, `nodeSelector` et node affinity `required`) et pods sans point de chute ;
  - *workloads* : pods sans requests (invisibles au scheduler), pods surdimensionnés, pods au
    plafond de leur limite ;
  - *quotas* : `ResourceQuota` proches de refuser la prochaine création.

  ![Vue capacité](demo/capacity.gif)

- **FluxCD** — inventaire cluster-wide, arbre de dépendances (`t`), objets appliqués et leur état
  live (onglet Inventory), logs des controllers (`l`, ou `:flux-logs` pour l'agrégat). L'arbre suit
  les dépendances réelles, chaîne Helm comprise : HelmRepository → HelmChart (celui que
  `status.helmChart` désigne) → HelmRelease. Un nœud plié annonce ce qu'il cache — `✗n` échecs,
  `↻n` réconciliations en cours. `a` règle le suivi automatique : par défaut les branches qui
  réconcilient ou qui échouent se déplient seules et se replient une fois revenues à Ready, les plis
  posés à la main étant conservés en dessous. `z` suspend / reprend. `r` ouvre le menu de réconciliation : ressource, `--with-source`, sync racine, plus force
  upgrade et reset sur une HelmRelease. `Ctrl-R` ouvre le déblocage : kdt tire des pistes du message
  du contrôleur, les vérifie contre le cluster et propose l'action correspondante — supprimer un
  webhook orphelin, retirer des finalizers, `resetAt` puis `forceAt` sur une release Helm bloquée en
  pending.

  ![Vue FluxCD](demo/flux.gif)

- **Vulnérabilités** — CVE par image depuis les `VulnerabilityReport` de **Trivy Operator** (score
  CVSS, nombre de CVE corrigibles) et risque sur la version de Kubernetes elle-même (feed officiel,
  dernier patch de la mineure comme cible, badge `EOL`). `f` règle le seuil (tous → HIGH+ → CRIT).
  Sans Trivy Operator, seule la partie version k8s s'affiche.
- **cert-manager** (`:certs`) — chaîne d'émission Issuer → Certificate → CertificateRequest → Order
  → Challenge → Secret servi. `Space` plie/déplie (chaînes saines repliées, chaînes en échec
  dépliées), `t` bascule arbre/liste, `f` filtre ALL / PROBLEMS / IN-FLIGHT, `s` saute au Secret,
  `r` renouvelle ou relance le challenge ACME. Détections : propagation DNS incomplète, challenge
  non présenté, rate limit ACME, renouvellement en retard, Secret désynchronisé, keystore
  JKS/PKCS12 demandé mais absent du Secret, truststore absent, `passwordSecretRef` introuvable.
- **Kyverno** — policies et rapports joints : un rapport nomme sa règle par une chaîne, la vue va
  chercher la règle correspondante dans la policy. `t` bascule par policy / par ressource, `Space`
  plie/déplie, `f` filtre ALL / PROBLEMS / ENFORCE, `P` ouvre le menu d'actions (purge des
  `UpdateRequest` bloqués en Pending/Failed). Sont affichés : les règles `autogen-*` (celles que
  nomment les rapports), la distinction entre `fail` (la ressource viole) et `error` (la règle ne
  s'évalue pas — bug de policy), les refus d'admission (absents des rapports, présents seulement
  sous forme d'Event), le backlog d'`UpdateRequest` et le compteur des webhooks
  `kyverno-resource-*` (à zéro, Kyverno n'intercepte plus rien).

  ![Vue Kyverno](demo/kyverno.gif)

- **Reflector** ([kubernetes-reflector](https://github.com/emberstack/kubernetes-reflector)) —
  sources, miroirs et orphelins par `g`, `f` filtre ALL / PROBLEMS, `s` saute à la source, `r` force
  la re-réflexion. Détections : namespace bloqué par un objet homonyme, miroir modifié à la main
  (reflector ne compare que `reflected-version`, jamais le contenu), portée réelle des regex ancrées
  (liste vide = tous les namespaces), miroirs en attente de la copie.
- **rancher-backup** ([backup-restore-operator](https://github.com/rancher/backup-restore-operator))
  — Backups, Restores et ResourceSets par `g`, `f` filtre ALL / PROBLEMS, l'âge du dernier backup
  réussi dans le titre. L'échec se lit sur la condition `Reconciling` : l'opérateur laisse `Ready=True`
  hérité du dernier succès et n'en réécrit que le message. Détections : run récurrent manqué
  (`nextSnapshotAt` dépassé d'une heure, l'opérateur ne le réécrivant qu'au succès), opérateur absent
  ou sans pod prêt, ResourceSet inexistante, Secret de chiffrement absent ou sans clé
  `encryption-provider-config.yaml`, Backup non chiffré dont la ResourceSet retient des Secrets
  (en clair dans l'archive), ni `storageLocation` ni stockage par défaut, expression régulière
  refusée dans une ResourceSet, Restore en échec (réessayée tant que l'objet existe). KEEP donne la
  rétention effective (`10*` quand `retentionCount` est absent ; un Backup ponctuel n'est jamais
  purgé). `o` sur un Backup crée un Backup ponctuel calqué sur lui, ou une Restore de sa dernière
  archive réussie (`prune: true`, le défaut de l'opérateur). `Ctrl-D` sur un Backup rappelle
  qu'aucune archive n'est supprimée. Un Backup récurrent ne crée aucun objet par run : `Espace` le
  déplie sur ses archives, lues par un `ls` exécuté dans le pod de l'opérateur (`pods/exec` dans son
  namespace) sur le montage du volume `pv-storage`. Une archive appartient au Backup quand son nom
  est `<backup>-<uid>-<horodatage>.tar.gz[.enc]` ; la plus récente d'abord, avec son âge, sa taille,
  et `Latest` sur `status.filename`, la cible de la restauration. Les archives sur S3 ne sont pas
  listées. La lecture n'a lieu que tant qu'un Backup est déplié.
- **RBAC** — liste plate d'audit par défaut, trois orientations d'arbre par `t` (par sujet, par
  binding, par rôle), `f` règle le plancher de sévérité, `o` saute à l'objet Flux gérant. La
  sévérité est calculée **par binding** : un Role seul est inerte, et le même ClusterRole est anodin
  en RoleBinding, critique en ClusterRoleBinding. Affiche les ClusterRoles-templates rebindés
  namespace par namespace, la composition des rôles agrégés (`admin`, `edit`, `view`), les bindings
  nommant un ServiceAccount inexistant, les rôles que personne ne lie.

  La colonne `SOURCE` attribue chaque binding à ce qui l'a posé : Flux (Kustomization ou
  HelmRelease, avec la source Git/OCI/Helm chaînée), Helm, Argo CD, une règle `generate` Kyverno
  (`kyverno:<policy>`), un binding projeté par Rancher (`rancher:<binding>`), les défauts RBAC de
  l'API server (`rbac-defaults`), un addon manager (`addon:<by>`), un contrôleur propriétaire,
  `kubectl`. Un binding ne reste `unmanaged` que si rien ne le revendique ; seuls `unmanaged`,
  `kubectl` et un simple ownerRef portent le constat « hors GitOps ». `RISK` affiche le constat le
  plus grave et le nombre des autres (`impersonate +8`) ; la liste complète est dans le panneau du
  haut.

  `:rbac <ns>` (ou `n` sur une ligne, `0` pour revenir au cluster) restreint la vue à un namespace ;
  plusieurs namespaces (`:rbac a b`, `N`) en font l'union.
  Tout le cluster reste lu — sinon une arête d'agrégation, un compte de template ou un « rôle que
  personne ne lie » serait faux — et la portée ne décide que des lignes affichées : les RoleBindings
  du namespace, et les bindings cluster (ClusterRoleBinding compris) accordés à un ServiceAccount de
  ce namespace. Un ClusterRoleBinding qui ne nomme que des comptes d'ailleurs n'est pas listé. Les
  compteurs du titre suivent la portée, qui est rappelée par `ns=` dans ce même titre.

  ![Vue RBAC](demo/rbac.gif)

- **Velero** (`:velero`, `:restores`, `:bsl`) — backups et schedules, restaurations, locations et
  dépôts.
  - `PartiallyFailed` est compté comme un échec.
  - Le cron des schedules est évalué par kdt : schedule qui ne tourne plus (velero ne le signale
    nulle part, il ne crée simplement pas de backup), TTL plus court que la période du cron,
    location indisponible, dépôt kopia sans maintenance, namespaces à PVC que plus aucun schedule ne
    couvre.
  - `o` : lancer un backup depuis un schedule, mettre en pause, restaurer, supprimer un backup via
    une `DeleteBackupRequest` (supprimer l'objet ne supprime rien, la resynchronisation le recrée).
    `l` récupère le log du run.
  - `+` déplie le contenu réel du backup — namespaces, puis types, puis objets. *Restaurer
    (options)* s'en sert pour préremplir un `Restore` restreint : namespaces à cocher, remapping
    vers un autre namespace, filtre par type et par labels, choix entre ignorer et écraser
    l'existant. Velero ne cible pas un objet par son nom : la sélection s'arrête au type.
  - Le contenu et le log du run sont lus par l'URL que velero signe sur `spec.config.s3Url`. Quand
    elle désigne un Service du cluster (`<svc>.<ns>.svc…`, cas de MinIO installé dans le cluster)
    et que le poste ne la joint pas, kdt la lit par un port-forward vers un pod de ce Service, ce
    qui demande `pods/portforward` dans son namespace.
- **K8ssandra / Cassandra** (`:k8ssandra`, `:medusa`, `:reaper`) — trois mondes par `g` : ring du
  cluster, sauvegardes Medusa, opérations et Reaper. `f` filtre ALL / PROBLEMS, `Space` plie/déplie,
  `l` ouvre les logs du container fautif. La colonne `DUR` donne la durée de tout ce qui commence et
  finit — run Medusa, backup catalogué, restauration, `MedusaTask`, `CassandraTask`, Job `nodetool` :
  l'écart entre `startTime` et `finishTime`, ou le temps écoulé depuis le départ quand rien n'a
  encore fini. Sans `startTime`, la cellule reste vide plutôt que d'afficher `0s`.
  - Le titre du monde sauvegardes affiche l'âge de la dernière sauvegarde couvrant **tous les
    nodes** du datacenter, un run partiel comptant comme un échec. Détections : schedule dont le
    `lastExecution`/`nextSchedule` reste propre alors que le run a échoué, CronJob de purge terminé
    en vert sans rien purger, runs réussis absents du catalogue (`MedusaTask sync` non exécutée).
    Une restauration arrête le datacenter, ce qui est annoncé avant de la lancer.
  - Multi-cluster : sur un data plane, qui n'a pas de `K8ssandraCluster`, les datacenters locaux
    sont groupés sous un en-tête « data plane ». Sur le control plane, un datacenter déclaré avec un
    `k8sContext` s'affiche sous son `K8ssandraCluster` (`dc →`) : état recopié par
    k8ssandra-operator et nodes vus par le ring local, sans aucune action — ses pods et ses tâches
    sont sur l'autre cluster.
  - Une `CassandraTask` en cours affiche sa progression pod par pod (`rebuild ← dc1 · 2/5`) et le
    pod en cours, lues dans l'annotation de job que cass-operator pose sur les pods ou dans
    `status.podStatuses` selon sa version. Le datacenter porte la même note, puisqu'il reste `Ready`
    pendant tout un rebuild. Le node en cours affiche ce qu'il streame : pairs encore en session et
    volume de ces sessions, face à sa charge. Aucun pourcentage : en 3.11 les compteurs « reçus » de
    `netstats` ne sont pas cumulatifs.
  - Le ring vient de l'API de management du container `cassandra`, atteinte par le proxy de pod de
    l'apiserver (ni port-forward, ni `kubectl`, ni exec) : `nodetool status` et `describecluster` en
    données typées — état UN/DN, load, tokens, accord de schéma. La jointure pod ↔ entrée de ring se
    fait sur l'adresse, pas sur le `hostID` de `status.nodeStatuses` : ce champ périme, la vue le
    signale quand les deux divergent.
  - `s` : `tpstats`, `compactionstats` et `netstats` du node sélectionné (repairs Reaper dans le
    monde opérations). `S` : `listsnapshots`, replié par tag, avec les deux tailles — le poids total
    (répertoire de hard links, partagé avec les SSTables vivantes) et `True size`, seul espace rendu
    par la suppression du tag. Sur un node 3.11, qui ne date pas ses snapshots, la date des tags
    `truncated-`/`dropped-` est lue dans le tag lui-même.
  - `o` : sauvegarder maintenant, restaurer, purger ou resynchroniser le catalogue Medusa, et les
    `CassandraTask` (cleanup, upgradesstables, compaction, scrub, restart roulant).
  - `x` sur un node : commande `nodetool` libre (`garbagecollect -g ROW -j 1 <keyspace> <table>`,
    `flush`, `tablestats`…), lancée dans un Job qui continue après la fermeture de kdt. La ligne est
    saisie puis confirmée. Le Job est construit à partir du pod et de son `CassandraDatacenter` :
    image du container `cassandra`, hôte `<pod>.<all-pods-service>`, `--ssl` et `-u/-pw` seulement
    si `additional-jvm-opts` les demande, keystores repris des volumes du pod, identifiants
    référencés dans le secret superuser (jamais recopiés). Ce qui n'a pas pu être lu est annoncé
    (JMX local, magasin introuvable, secret absent) au lieu d'être deviné. Les Jobs apparaissent en
    tête du monde opérations, `l` affiche leur sortie, `Ctrl-D` les supprime ; sinon ils expirent au
    bout de 24 h.
- **Rancher** (`:rancher`, `:projects`, `:tokens`) — quatre mondes par `g`, `f` filtre ALL /
  PROBLEMS. Lecture seule sauf `o` et `h` (touch, sur un Project de ce cluster uniquement) ; `e` et
  `Ctrl-D` sont absents.
  - *users* : l'identifiant Rancher (`u-4oivhvq2jk`, celui que portent les RoleBindings et les logs
    d'audit) et l'identité réelle en regard — CN d'un DN LDAP/AD, `uid` FreeIPA — lus dans les
    objets `User` et `UserAttribute`, avec le provider, les groupes d'annuaire, les global roles et
    la date du dernier rafraîchissement des groupes.
  - *access* : les trois sortes de binding fondues en une liste sujet → rôle → portée ; le binding
    que Rancher pose sur tout compte est trié en dernier.
  - *projects* : namespaces, membres, owners, quota.
  - *tokens* : d'abord les settings de durée de vie — `auth-token-max-ttl-minutes` (le plafond),
    `kubeconfig-default-token-ttl-minutes`, `auth-user-session-ttl-minutes` — avec la valeur en
    force, le défaut d'origine et lequel des deux s'applique (Rancher lit `0` comme « pas
    d'expiration »). Puis les tokens, avec la colonne `SCOPE` (`clusterName` vide = tous les
    clusters gérés *et* l'API Rancher ; renseigné = ce cluster seulement) et la colonne `KIND` :
    `kubeconfig` (un par téléchargement), `session` (la connexion — la révoquer déconnecte), `api`
    (clé créée dans *Account & API Keys*, sans label et `isDerived`), `provisioning`, `telemetry`.
  - Sur un cluster **downstream**, les CRD Rancher existent mais sont vides : la vue le dit et
    bascule sur ce que l'agent a projeté, les RoleBindings étiquetés du binding Rancher qui les a
    créés. Les groupes y apparaissent en clair (DN complet), les comptes restent des `u-…` que rien
    sur ce cluster ne résout, et chaque ligne le déclare.
  - `o`, sur le cluster local uniquement (refusé et expliqué sur un downstream) : **émettre un
    token** pour le compte sélectionné (objet `Token` calqué sur ceux de Rancher — mêmes labels,
    `isDerived`, `userPrincipal` reconstruit — secret de 54 caractères tiré de `/dev/urandom`,
    affiché une seule fois et écrit nulle part), **changer le TTL** d'un token, **le révoquer**
    (supprimer l'objet `Token` est la seule révocation réelle), **régler un setting** de durée de
    vie. Ce sont les mêmes objets qu'un `kubectl apply` à la main ; kdt n'ajoute aucun privilège.
- **kdt-identity** (`:identity`, `:groups`) — comptes et groups locaux de cluster
  (`identity.kdt.sh/v1alpha1`, CRD `KdtUser` et `KdtGroup`, tous deux cluster-scoped). Le composant
  vit dans son propre dépôt : [github.com/agardenat/kdt-identity](https://github.com/agardenat/kdt-identity).
  Deux mondes par `g`, `f` filtre ALL / PROBLEMS. Quand `identity.kdt.sh` est absent, la vue le
  dit — et renvoie vers `:rancher` si Rancher répond sur ce cluster.
  - *users* : nom, email, phase, groups, invitation, sessions, âge. La phase vient de `status.phase`, sauf
    `Locked` que kdt établit lui-même : le contrôleur ne l'écrit jamais, l'état de verrouillage vit
    dans le Secret de credentials. La colonne INVITE dit ce que la phase `Pending` ne distingue pas,
    un compte jamais invité d'une invitation en cours, et signale celle qui a expiré. **SESS**
    compte les sessions de renouvellement ouvertes, lues dans le Secret `kdt-identity-oidc-<user>` :
    c'est la seule colonne qui dit si le compte tient un accès en ce moment, donc s'il y a quelque
    chose à révoquer. `?` n'est pas `0` — un Secret illisible ne dit pas que personne n'est
    connecté. Un compte désactivé qui garde des sessions ouvertes est signalé en jaune : depuis 1.0
    le contrôleur les ferme lui-même, les trouver ouvertes dit qu'il ne réconcilie pas ce compte.
  - *groups* : membres résolus, membres inconnus (`status.unknownMembers`, ceux que le contrôleur
    journalise à chaque réconciliation), et **RIGHTS** — le nombre de RoleBindings et
    ClusterRoleBindings qui visent `status.subject`. Un `—` jaune y signale un group que rien ne
    référence : ses membres s'authentifient et prennent des 403 partout, alors que tout réconcilie.
    Le détail nomme chaque binding et le rôle qu'il accorde.
  - kdt lit le Secret `kdt-identity-cred-<user>` **par son nom, jamais en `list`** — le Role du
    chart retire délibérément ce verbe pour empêcher l'énumération des comptes — et n'en tire que
    trois faits non secrets : expiration de l'invitation en cours, verrouillage, nombre d'échecs.
    Un refus RBAC est annoncé une fois dans le titre, pas répété en tirets sur chaque ligne. Le
    Secret de sessions est lu de la même façon, et son échec est annoncé séparément : les deux
    lectures taisent des colonnes différentes.
  - Le **mode de délivrance** est une propriété du déploiement, pas d'une ligne : `proxy`,
    `certificate` ou `oidc`, lu dans l'environnement du pod contrôleur
    (`KDT_IDENTITY_CREDENTIAL_MODE`) et dit une fois dans le titre avec la fenêtre de révocation
    qu'il implique (`<= 30s` en proxy, `<= 10m` en certificat, `<= 5m` en OIDC). Variable absente ⇒
    kdt n'affirme rien : c'est aussi ce à quoi ressemble un déploiement antérieur à 1.0, qui ne
    révoque pas. Le panneau de détail ajoute le droit de session (`refreshTtl`) et, en mode
    certificat seulement, l'état de `portal.kubeconfigDownload` — le seul accès que ni `revoke` ni
    `spec.disabled` n'atteignent.
  - En **`proxy`** (défaut du chart depuis kdt-identity 1.4), la fenêtre de révocation n'est pas le
    TTL de ce qui est remis : le jeton d'un kubeconfig téléchargé vit des jours, mais chaque requête
    passe par kdt-identity qui relit le compte et ses groupes derrière un cache. kdt lit donc
    `proxy.cacheTtl` (`KDT_IDENTITY_PROXY_CACHE_TTL`) et non le TTL du jeton — y lire le second
    ferait de trente secondes sept jours. Le panneau ajoute l'adresse que porte le kubeconfig remis
    (`<proxy.url ou portalUrl>/k8s/<clusterName>`, tue si l'une des deux moitiés manque : une
    demi-adresse ne joint rien), la durée du jeton, l'autorité épinglée si `proxy.caSecret` est
    posé, et la contrepartie du mode — kdt-identity est sur le chemin de chaque requête, son
    indisponibilité coupe ces kubeconfigs, pas ceux des administrateurs. La ligne
    `portal.kubeconfigDownload` ne s'y affiche pas : le téléchargement y existe **et** se révoque,
    il n'y a pas d'exception à signaler.
  - Les sessions portent un **usage** depuis 1.4, `refresh` ou `kubeconfig`, et le panneau les
    partage : `2 ouvertes · dont 1 kubeconfig téléchargé`. Un poste qui renouvelle et un fichier
    parti dans la nature ne sont pas la même chose à retirer. Une entrée sans `kind` est celle d'un
    Secret écrit avant 1.4, que l'amont lit en `refresh` — kdt fait pareil. Des jetons de kubeconfig
    ouverts sur un déploiement qui n'est plus en `proxy` sont signalés : ils n'ouvrent plus rien, et
    **SESS** les compterait sinon comme de l'accès vivant.
  - Le **mode d'authentification** est un second axe, indépendant du précédent : `authMode: local`,
    `ldap` ou `oidc`, lu dans la même variable d'environnement du pod contrôleur
    (`KDT_IDENTITY_AUTH_MODE`), dit qui le portail **reconnaît** là où `credentialMode` dit ce
    qu'il **remet**. Toutes les combinaisons existent. Variable absente ⇒ kdt n'affirme rien, comme
    pour la délivrance : c'est aussi ce à quoi ressemble un déploiement antérieur à 1.2. Le titre
    porte le mode dès qu'il n'est pas `local`, et le panneau décrit la source avec ses propres
    faits :
    - en `ldap`, l'URL de l'annuaire, le profil, la racine de recherche, le délai de relecture
      (`ldap.resync`) et la table `ldap.groupMappings` telle qu'elle est déclarée, DN par DN ;
    - en `oidc`, l'émetteur, le nom du fournisseur, l'identifiant d'application, les claims
      surchargés (épinglage, groupes) et la table `oidcAuth.groupMappings`, claim par claim. L'accès
      à l'API du fournisseur (`oidcAuth.graph`) est dit **y compris quand il est absent** : sans
      lui, rien n'est relu, le contrôleur ne désactive aucun compte, et `refreshTtl` est plafonné à
      24 h par l'amont. kdt ne rend alors **aucun** délai de relecture plutôt qu'un délai court.
  - Une colonne **SRC** apparaît dans les deux mondes dès qu'une source extérieure est en jeu — le
    cluster s'authentifie contre elle, ou un objet en porte encore le label. Elle vaut `ldap` ou
    `oidc` selon ce que le label `identity.kdt.sh/source` marque, `—` ailleurs, et rien d'autre
    n'est déduit : ni le nom, ni la forme de l'adresse. Les deux sources ne sont jamais fondues en
    un mot commun : celle qui gouverne un compte décide d'où il se corrige. Le détail d'un compte
    fédéré ajoute la **valeur épinglée** que l'amont revérifie à chaque connexion — le DN
    (`identity.kdt.sh/ldap-dn`) ou le sujet du jeton (`identity.kdt.sh/oidc-subject`), lu dans
    l'annotation de sa propre source et jamais dans celle de l'autre.
  - Les écarts qu'un mode fédéré crée et qu'aucun objet ne dit seul : un compte **local** dans un
    déploiement `ldap` ou `oidc` (plus personne ne peut s'y connecter, et `invite` refuse de
    s'exécuter), un compte **fédéré** dans un déploiement `local` (ni mot de passe ni TOTP, il faut
    l'inviter), un compte gouverné par **l'autre source** que celle qui authentifie (l'amont refuse
    la connexion plutôt que d'adopter le compte), un group marqué comme fédéré **absent de la
    table** (plus rien ne l'alimente), un group **déclaré dans la table sans le label** (le
    contrôleur laisse ses membres intacts et se contente de le journaliser). Un compte fédéré
    désactivé nomme la relecture qui a pu le faire — et, en `oidc` sans accès à l'API, dit que seule
    une main a pu le désactiver. Les groups de la table qui n'existent pas encore sont listés sans
    être blâmés : chacun naît à la première connexion d'un de ses membres. Une table illisible tait
    ces constats plutôt que de se lire comme une table vide.
  - `o` : **inviter** (voir plus bas), **fermer les sessions** (`kdt-identity-server revoke` dans le
    pod contrôleur : déconnecte tous les postes, le compte reste habilité et peut rouvrir une
    session — c'est `spec.disabled` qui coupe), **désactiver / réactiver** (`spec.disabled` : le
    contrôleur ferme les sessions et le portail refuse la connexion, l'accès en cours s'arrête au
    prochain renouvellement), **appartenance**
    (sélecteur : depuis un compte il coche ses groups, depuis un group il coche ses comptes ; sur
    un group alimenté depuis la source d'identité, l'écriture aboutit puis la source la défait à la
    relecture ou à la connexion suivante, et l'entrée du menu le dit),
    **créer** un user ou un group, **copier le subject** RBAC tel que le contrôleur le publie. Les
    deux créations sont proposées depuis les deux mondes, et la vue bascule sur le monde de l'objet
    créé pour se poser dessus. Sur un cluster sans kdt-identity, `o` propose de **copier la séquence
    d'installation**, préremplie avec le contexte courant et le `server` du kubeconfig ; kdt
    n'installe rien lui-même.

- **Argo CD** (`:argocd`, `:appsets`, `:appprojects`, `:argorepos`) — quatre mondes par `g`, `f`
  filtre ALL / PROBLEMS.
  - *apps* : chaque `Application` avec **ses deux états côte à côte**, `sync` et `health`. Un
    `sync: Unknown` signale que le controller n'a pas pu construire l'état désiré (credential git
    expiré, dépôt Helm injoignable, plugin en erreur) : le `health` affiché à côté a été calculé
    *avant* l'échec, et la vue le dit et le grise au lieu de le montrer en vert. La colonne `POLICY`
    lit `syncPolicy.automated` tel qu'il se comporte — `automated: { enabled: false }` est un
    auto-sync déclaré et éteint, affiché `manual`. Puis le project, la destination (nom du cluster
    enregistré, pas son URL), la revision, le nombre de resources hors sync, la dernière opération
    et son âge, et l'âge de la dernière comparaison.
  - Le panneau de détail donne le diagnostic **avant** l'inventaire : conditions Argo (`*Error` en
    rouge, `OrphanedResourceWarning` en info — c'est un réglage du project), opération en échec avec
    son message et son nombre de tentatives, project inexistant, destination absente des clusters
    enregistrés, absence de comparaison depuis plus de trois périodes (`timeout.reconciliation` lu
    dans `argocd-cm`), et la présence ou non du finalizer de cascade — c'est-à-dire si supprimer
    l'Application supprime aussi ce qu'elle a déployé. Suivent les resources hors état attendu,
    l'historique des revisions déployées et les images.
  - *sets* : `ApplicationSet` avec ses generators, les Applications qu'il a réellement générées
    (lues par `ownerReferences`), leur état, `syncPolicy.applicationsSync`,
    `preserveResourcesOnDeletion`, `goTemplate` et les conditions du controller.
  - *projects* : `AppProject` avec le nombre d'Applications, `sourceRepos` (`*` affiché comme tel),
    destinations, listes de resources autorisées/interdites, sync windows, et les roles avec la
    distinction lecture / écriture calculée sur le verbe de chaque policy Casbin.
  - *repos* : les repositories, credentials templates et clusters, qui ne sont pas des CRD mais des
    `Secret` étiquetés `argocd.argoproj.io/secret-type`. kdt en décode l'**adressage** (url, nom,
    type, project, portée) et déduit la méthode d'authentification de la **présence** des clés —
    aucun credential n'est lu. La colonne `USED` compte les Applications qui s'y réfèrent.
  - Sans lien avec un CRD : la ligne du haut du panneau nomme l'installation (namespace découvert
    via `argocd-cm`, URL de l'UI, période de comparaison, état des composants) et signale les
    Applications posées hors des namespaces que le controller honore (`application.namespaces`).
  - `r` : **refresh** et **hard refresh** (annotation `argocd.argoproj.io/refresh`), **sync** et
    **sync + prune** (champ `.operation`, sans revision figée : le controller résout le
    `targetRevision` de l'Application), **terminate** quand une opération tourne. Ce sont les
    écritures que fait le CLI `argocd` ; kdt n'ajoute aucun privilège.
- **Réseau** (`:services`, `:ingress`, `:netpol`) — trois mondes par `g` : Services/Endpoints,
  Ingress/IngressClass, NetworkPolicies. Les policies natives sont affichées avec leur cible, leurs
  `policyTypes` et l'effet par direction : `Deny` (direction gouvernée, aucune règle n'autorise),
  `AllowAll` (`from`/`to` vide), `Selective` (pairs explicites), `Unaffected` (direction hors
  `policyTypes`). Les CRD Cilium et Calico sont listées telles quelles, sans verdict.
  - La colonne `TLS` d'un Ingress nomme le Secret de chaque entrée `spec.tls[]`, `(défaut)` pour
    une entrée sans `secretName`. Chaque Secret est lu (60 s de cache, 15 s s'il manque) et coloré
    selon ce qu'il porte : échéance du certificat de `tls.crt`, Secret absent, clé `tls.crt`
    manquante ou illisible, host de l'entrée absent des SAN. Un Secret que le RBAC refuse de lire
    reste gris, sans verdict. Le panneau Status détaille chaque entrée ; `s` ouvre la vue Secrets
    sur le premier Secret référencé.
- **Hooks** (`:hooks`, `:conversion`, `:apiservice`) — trois mondes par `g`, un seul appel pour les
  trois : les webhooks d'admission, les CRD en `spec.conversion.strategy: Webhook`, et les APIService
  agrégées. Le point commun est le service backing, résolu jusqu'à ses EndpointSlices : le namespace
  existe-t-il, le Service existe-t-il, porte-t-il un endpoint `ready`. Un backend que kdt n'a pas pu
  interroger est dit « non interrogé », jamais en panne.
  - Une ligne d'admission est un **webhook nommé**, pas une configuration : `failurePolicy`,
    `rules`, `timeoutSeconds` et `clientConfig` sont par entrée, et c'est ce nom que l'apiserver met
    dans `failed calling webhook "..."`. Les gestes génériques (`y`, `e`, `Ctrl-D`) agissent sur la
    configuration qui la porte, et le panneau de détail le dit.
  - Les constats vont du refus d'écriture (`failurePolicy=Fail` + service muet) à la règle
    attrape-tout `*/*/*` sans exclusion système, au `caBundle` expiré ou absent, au `sideEffects`
    qui interdit le dry-run, au hook qui gouverne le namespace de son propre service.
  - Monde conversion : les versions servies, celle de stockage, et le coût qu'une panne a ici —
    `kubectl get <cr>` échoue, **lecture comprise**.
  - Monde apiservices : seules les agrégées (`spec.service` non nul) sont listées, les locales sont
    comptées ; la condition `Available` est reprise avec le `reason` de l'apiserver, verbatim.
  - `P` bascule le `failurePolicy` d'un webhook (JSON patch avec un `test` sur son nom, jamais un
    merge qui remplacerait le tableau). Portée cluster, donc confirmation armée : la note du menu
    nomme la configuration, l'entrée visée, et dit ce qui cesse d'être refusé.
- **Port-forward** (`f` sur un Service, `F` ou `:forward` pour la liste) — tunnel ouvert par kdt
  lui-même, sans `kubectl` : le formulaire liste les ports du Service, propose le même numéro en
  port local (`0` en prend un libre au hasard), `Entrée` démarre ou arrête. L'écoute est sur
  `127.0.0.1` et la colonne `FORWARD` de la table indique le port local (`→ :8080`, `+n` s'il y en
  a plusieurs). La cible est résolue par les EndpointSlices : le premier endpoint **ready**, et le
  port du conteneur qu'il déclare (un `targetPort` nommé est donc suivi). Les cas refusés sont
  nommés : Service `ExternalName`, port non-TCP, aucun endpoint, aucun endpoint ready. La liste `F`
  donne le pod atteint, l'état, le nombre de connexions ouvertes et servies, et `d` arrête. Les
  tunnels vivent dans le processus kdt : ils suivent les changements de vue et de namespace, et
  disparaissent avec lui.
- **Stockage** (`:storage`, `:pv`, `:snapshots`, `:attachments`) — quatre mondes par `g` (PVC → PV,
  SC → PV, VolumeSnapshotClass → VolumeSnapshot → VolumeSnapshotContent, nœud → VolumeAttachment),
  `t` imbrique parent/enfant, `f` ne garde que les problèmes (en gardant l'en-tête de chaque ligne
  retenue), `n`/`0` changent de namespace. Les objets sans parent ont leur propre en-tête : PV et
  snapshots dont la classe est absente, contenus de snapshot qu'aucun VolumeSnapshot ne désigne.
  Détections :
  - claims et volumes : StorageClass introuvable, aucune classe par défaut (ou deux),
    `WaitForFirstConsumer` en attente d'un pod, classe sans provisioner, `ProvisioningFailed`
    laissé par le provisioner (son message prime), PV `Released`, `reclaimPolicy: Delete` rappelé
    sur le PVC, PVC `RWO` monté par plusieurs pods ;
  - snapshots (CRD `snapshot.storage.k8s.io/v1`, absence signalée et non traitée en erreur) :
    erreur du snapshot, pas prêt au-delà de 10 min, contenu lié absent (plus restaurable), classe
    introuvable, claim source supprimée, contenu orphelin (`Retain` : toujours chez le
    fournisseur), suppression retenue par un finalizer, plusieurs classes par défaut pour un même
    pilote, pilote absent des CSIDriver, classe étiquetée pour velero ;
  - attachements : VolumeAttachment fantôme (suppression demandée, PV disparu, finalizer qui
    attend un détachement impossible — avec `attached=true`, vérifier le disque chez le
    fournisseur avant de retirer le finalizer), échec d'attachement ou de détachement, pas attaché
    au-delà de 5 min, nœud ou PV absent, emplacements d'attachement d'un nœud pleins ou à 80 %
    (comptés contre `CSINode.allocatable`).
- **Secrets / ConfigMaps** — inventaires, avec l'expiration des certificats TLS et leurs
  consommateurs. Les deux vues suivent la portée namespace de la session (`:cm <ns>`, `n`/`0`) et
  ne listent alors que ce namespace.
- **Diagnostic** (`D`) — batterie de vérifications : santé de l'API, version, nodes, namespaces
  système, pods de `kube-system`, CoreDNS, CNI, webhooks validating et mutating, Rancher, pods en
  erreur, répartition des replicas, PV, stockage, capacité, Flux, cert-manager, Kyverno, Velero,
  Reflector, Argo CD, kdt-identity, K8ssandra, RBAC, warnings récents. Un module absent du cluster
  est rapporté en Info. `r` relance, `p`/`P` exportent en PDF.
  - *Répartition des replicas* : pour chaque Deployment et StatefulSet multi-replica, combien de
    pods vivants partagent un nœud. L'écart se mesure à la répartition qu'un scheduler équilibré
    aurait produite (`ceil(replicas / nœuds éligibles)`), donc six replicas à deux par nœud ne
    signalent rien ; tous les replicas sur un seul nœud alors qu'il en existait d'autres est un
    `Danger`. Les nœuds éligibles sont ceux qui sont `Ready`, non cordonnés, qui satisfont le
    `nodeSelector` et dont les taints sont tolérées — un workload qui n'avait qu'un nœud où aller
    n'est pas mal réparti. Le constat nomme ce que le template demandait : rien, une
    `podAntiAffinity` seulement `preferred` (que le scheduler abandonne plutôt que de laisser un
    pod `Pending`), ou une règle dure malgré laquelle un nœud en porte plusieurs. Une règle dure
    avec plus de replicas que de nœuds éligibles est signalée aussi : ces pods ne seront jamais
    placés. Les `nodeAffinity` en expressions ne sont pas évaluées, et les nœuds illisibles font
    décrire sans juger.
  - *kdt-identity* : au-delà de l'annuaire — comptes, groups, bindings, sessions — l'étape dit ce
    que le déploiement **remet**, qu'aucun objet ne porte. Le `credentialMode` et la fenêtre de
    révocation qui va avec, lue à la bonne source : la durée de ce qui est émis en `certificate` et
    `oidc`, `proxy.cacheTtl` en `proxy` — y lire le TTL du jeton ferait de trente secondes sept
    jours. En `proxy` s'ajoute ce que le mode coûte et que rien d'autre ne signale : kdt-identity
    est sur le chemin de **chaque** `kubectl` lancé avec un kubeconfig remis, donc les replicas
    prêts du portail y valent verdict — aucun prêt est une erreur, et le replica unique du chart un
    avertissement, puisque chaque mise à jour coupe `kubectl` pour tout le monde le temps du
    remplacement. L'adresse que visent les kubeconfig, la CA qu'ils épinglent le cas échéant, et
    le nombre de ceux qui sont en cours complètent le constat. Hors `proxy`, des jetons de
    kubeconfig encore comptés disent que le mode a changé sous eux : ils n'ouvrent plus rien.
- **Extraction** (`X`) — rapport PDF complet de l'état du cluster dans `~/Downloads`.
- **IA** (`i`) — envoie le contexte courant à une API compatible OpenAI ; la réponse est streamée
  (SSE) et s'affiche au fil de l'eau. `L` relance dans l'autre langue, `m` change de fournisseur.

## Écrire dans le cluster

Toute la navigation est en **lecture seule**. Les seules écritures sont celles qu'une touche
déclenche explicitement, et elles passent par des garde-fous.

| Touche | Écriture | Garde-fous |
|---|---|---|
| `e` | `PUT` complet, verrouillé sur le `resourceVersion` | **Avant** : objet GitOps réécrit au prochain reconcile, spec tenue par un contrôleur, `can-i update` refusé, objet en cours de suppression, spec figée après création. **Après** : chaque champ modifié classé *appliqué* / *ignoré* / *rejeté par l'API* |
| `Ctrl-D` | `delete` en propagation *background* | GitOps, point d'entrée GitOps (Kustomization/HelmRelease/Application), `Namespace` et CRD (cascade), `ownerReferences`, namespace système, finalizers |
| `h` | Merge patch de deux annotations | Aucun |
| `o` (Nodes) | Patch `spec.unschedulable`, puis évictions | Rapport de drain complet avant la moindre éviction |
| `r` / `z` | Reconcile, suspend, scale, restart, renew | Confirmation armée dans le menu |
| `Ctrl-R` | Suppression d'une config d'admission, retrait de finalizers | Saisie du nom exact de l'objet |
| `r` (Argo CD) | Annotation `argocd.argoproj.io/refresh`, champ `.operation`, `status.operationState.phase` | Confirmation armée dans le menu ; le prune est une entrée distincte, jamais une option cochée |
| `o` (Rancher) | Création d'un `Token`, patch de son `.ttl`, suppression d'un `Token`, patch d'un `Setting` | Confirmation armée, puis saisie dont l'unité est affichée ; refusé sur un cluster downstream ; le secret émis n'est montré qu'une fois et n'est écrit nulle part |
| `o` (identity) | Création d'un `KdtUser` / `KdtGroup`, patch de `spec.disabled`, JSON patch sur `spec.members`, exec de `kdt-identity-server invite` et `revoke` dans le pod contrôleur | Confirmation armée ; l'appartenance est **toujours** un JSON patch (un merge patch remplacerait le tableau et effacerait les autres membres), le retrait est gardé par un `test` sur la valeur ; le lien et le code d'invitation ne sont montrés qu'une fois et ne sont écrits nulle part |

**Aucun avertissement ne bloque**, mais **la réponse par défaut est non** : `Entrée` et `Esc`
annulent, seule la touche qui a ouvert le panneau avance vers l'écriture. Un constat ⛔ (`e`,
`Ctrl-D`, drain) impose de **retaper le nom exact** de l'objet pour passer outre.

### Détails utiles

- **`e`** — éditeur choisi dans l'ordre `$KDT_EDITOR`, `$KUBE_EDITOR`, `$VISUAL`, `$EDITOR`, sinon
  `vi` (arguments acceptés : `KDT_EDITOR="nvim -u NONE"`). Le fichier temporaire est en `0600` (un
  `Secret` y transite) et effacé à la fermeture. Un YAML invalide ou un refus de l'API renvoie dans
  l'éditeur avec le tampon intact.
- **`h`** — pose `kdt.io/touched-at` (horodatage à la **milliseconde**, nécessaire : un patch qui
  ne change rien n'incrémente pas le `resourceVersion`, donc n'appelle aucun webhook) et
  `kdt.io/touched-by`. Sert à refaire traverser l'admission : réévaluer une policy Kyverno, réveiller
  un contrôleur. **Sans confirmation** — dans la vue évènements, où le curseur suit le flux, geler
  (`s`) avant de toucher ; le bandeau nomme toujours l'objet effectivement touché.
- **Ciblage** — dans la vue évènements, `y`/`e`/`h`/`Ctrl-D` visent l'objet **dont parle
  l'évènement** (son `involvedObject`), jamais l'Event. Dans Kyverno, une ligne de violation vise la
  **ressource fautive**, une ligne de policy vise la policy.
- **`E`** — shell dans un pod : kdt **rend le terminal à `kubectl exec -it`** puis le reprend, comme
  `e` le rend à `$EDITOR`. C'est la seule fonction qui dépend d'un binaire externe ; son absence est
  dite avant que l'écran ne soit rendu.
- **Inviter (kdt-identity)** — `kdt-identity-server invite` a besoin de la configuration et du
  magasin de credentials de l'opérateur : elle ne s'exécute que dans le pod contrôleur. kdt le
  localise par ses labels (`app.kubernetes.io/name=kdt-identity`, `component=controller`) et non par
  le nom `<release>-controller`, que `fullnameOverride` change. L'exécution est **native** (websocket
  de l'API, pas `kubectl`) et la commande passe en argv : l'image est `FROM scratch`, elle n'a ni
  shell ni `PATH`. La sortie est capturée, jamais rendue au terminal — le lien et le code
  atterriraient sinon dans le scrollback et l'historique tmux, ce que kdt-identity s'interdit
  par ailleurs en ne les journalisant pas.
  Le lien et le code s'affichent dans un overlay modal, une seule fois, et **se copient séparément**
  (`l` et `c`) : ils sont faits pour voyager par deux canaux différents, le code de vive voix, et un
  presse-papier portant les deux annulerait cette séparation. Si kdt n'a pas su reconnaître les deux
  champs dans la sortie, il affiche celle-ci telle quelle et n'offre que la copie intégrale (`y`) —
  il n'annonce jamais un code qu'il n'a pas trouvé. La durée de validité se saisit, préremplie sur
  le défaut du serveur (`72h`).
- **Fermer les sessions (kdt-identity)** — `kdt-identity-server revoke <user>` passe par le même
  chemin, pour la même raison : la commande a besoin du magasin de sessions de l'opérateur. Sa
  sortie n'a rien de secret et devient le toast tel quel — combien de sessions ont été fermées, et
  sous quel délai s'arrête l'accès qui ne l'a pas été. kdt ne la reformule pas. Le geste déconnecte
  les postes ; il ne retire aucun droit, et le compte peut rouvrir une session tout de suite. Couper
  quelqu'un, c'est `spec.disabled`.

## Configuration

Fichier YAML optionnel, cherché dans l'ordre : `$KDT_CONFIG` (ou `$KEV_CONFIG`),
`$XDG_CONFIG_HOME/kdt/config.yaml`, `~/.config/kdt/config.yaml`.

Le fichier était en JSON jusqu'à la 2.9 : un `config.json` trouvé à la place du `config.yaml`
attendu est converti au premier lancement (mêmes clés, mêmes permissions) et mis de côté en
`config.json.bak`. Un `$KDT_CONFIG` qui finit en `.json` reste lu en JSON.

```yaml
language: fr
active_provider: openai
providers:
  - name: openai
    base_url: https://api.openai.com/v1
    api_key: sk-...
    model: gpt-4o
    context_window: 128000
  - name: local
    base_url: http://localhost:11434/v1
    api_key: ollama
    model: qwen2.5-coder
```

`m` fait défiler les fournisseurs à chaud ; l'actif est affiché dans le bandeau IA (`[FR · openai]`).
Les clés à plat `openai_base_url` / `openai_api_key` / `openai_model` et les variables
d'environnement restent prises en charge comme fournisseur `default`.

`context_window` est la fenêtre du modèle **en tokens**. Renseignée, kdt borne le prompt pour qu'il
tienne dedans : ~4096 tokens réservés à la réponse, puis remplissage par priorité (évènement et
status d'abord, logs, puis contexte) en omettant les sections de plus basse priorité, ce qui est
signalé dans le prompt. La valeur n'est jamais transmise à l'API. Derrière un proxy multi-modèles,
déclarer la fenêtre du **plus petit** modèle atteignable.

La clé `hide_top_panel` retient le dernier pli du panneau du haut (`²`) : elle est réécrite seule à
chaque appui, comme `language`, et relit l'interface dans le même état à la session suivante.

### Couche personnelle

`local/config.yaml`, à côté du fichier de configuration, est fusionné par-dessus.

- Mappings fusionnés clé par clé ; `~` retire une clé.
- Listes d'éléments qui portent tous un `name` (`providers`, `jumps`, `secrets`) fusionnées élément
  par élément ; un élément marqué `!remove` est retiré. Les autres listes sont remplacées.
- Une couche illisible est ignorée et signalée ; le fichier principal reste lu.
- Dès que le répertoire `local/` existe, `language` et `hide_top_panel` y sont écrits.

```yaml
language: en
providers:
  - name: openai
    model: gpt-4o-mini
jumps:
  - !remove {name: dc2}
  - name: lab
    contexts: [lab]
    then: [exec ssh -t -e none lab-01.example]
```

### Variables

`${NOM}` dans une valeur prend la valeur de la variable d'environnement `NOM`, à défaut celle de
`secrets.env` à côté du fichier de configuration (`NOM=valeur` ou `export NOM=valeur`, guillemets
facultatifs, `#` en début de ligne pour un commentaire). La substitution se fait sur les valeurs déjà
lues : une variable n'apporte jamais de structure YAML. `${NOM:-défaut}` rend une variable
facultative : `défaut` (vide pour `${NOM:-}`) si elle est absente, jamais signalée. `$${` donne un
`${` littéral ; les autres `$` restent tels quels.

- Une valeur faite de variables toutes absentes vaut clé absente : un `user: ${ACCOUNT}` sans
  `ACCOUNT` fait demander le compte, un `api_key` vide laisse le fournisseur sans clé.
- Les variables absentes sont nommées sur la mire et dans le pied de page au démarrage, sans valeur.
- Un `secrets.env` lisible par d'autres comptes est signalé (`chmod 600`).
- `kdt init` ajoute à `secrets.env`, créé en `600` s'il manque, une ligne `# export NOM=` en
  commentaire pour chaque variable de la configuration (couche personnelle comprise) qui n'y est pas
  encore. Les lignes présentes, commentées ou non, ne sont jamais modifiées. `--dry-run` affiche sans
  écrire. La clé `variables` du fichier de configuration donne la description écrite au-dessus de
  chaque ligne ; à défaut, le nom des éléments qui s'en servent.

```yaml
providers:
  - name: openai
    base_url: https://api.openai.com/v1
    api_key: ${OPENAI_KEY}
variables:
  OPENAI_KEY: clé d'API du compte de l'équipe
```

### Secrets

Une valeur `secret:<source>:<référence>[#<champ>]` est lue par une **source de secrets** à sa
première utilisation (clé d'API à la première requête, compte ou mot de passe d'un rebond à
l'ouverture du contexte), gardée en mémoire le temps du processus, jamais écrite ni journalisée.

```yaml
secrets:
  - name: store
    template: my-store
    params: {addr: https://store.example}
providers:
  - name: openai
    api_key: secret:store:team/ai#openai
```

Une source est un template `kind: secrets` (voir « Templates ») :

```yaml
name: my-store
kind: secrets
params:
  addr: {type: string, required: true}
secrets:
  command: [my-secret-tool, get, "{{ref}}", "--field={{field}}"]
  env: {TOOL_ADDR: "{{addr}}"}
  timeout: 30
  default_field: password
  store: [my-secret-tool, put, "{{ref}}", "--field={{field}}"]
  drop: [my-secret-tool, delete, "{{ref}}"]
```

- `command` est lancé sans shell ; sa sortie standard, moins le saut de ligne final, est la valeur.
  `{{ref}}` et `{{field}}` sont les deux moitiés de la référence (`default_field` si elle n'a pas de
  `#`), `{{reference}}` la référence entière.
- En cas d'échec, le message reprend la source, la référence et la dernière ligne de la sortie
  d'erreur, jamais la sortie standard.
- `store` (facultatif) écrit une valeur, reçue sur l'entrée standard ; `drop` (facultatif) efface
  l'entrée. Une source qui les a peut retenir ce qui est saisi pour un rebond (`remember`).

Une source peut aussi déclarer ce qu'elle attend de la personne ; les trois clés sont facultatives :

```yaml
secrets:
  session:
    check: [my-secret-tool, whoami]
    open: [my-secret-tool, login]
  asks:
    - label: mon mot de passe
      read: [my-secret-tool, get, me]
      store: [my-secret-tool, put, me]
      drop: [my-secret-tool, delete, me]
  check: [my-secret-tool, ping]
```

- `session` : la connexion dont la source dépend. `open` est lancé sur le terminal par `kdt login`,
  même si la session est valable : c'est à la commande de ne rien faire, ou de renouveler.
- `asks` : les valeurs sans lesquelles la source ne lit rien. `read` échoue ou ne rend rien quand la
  valeur manque ; `store` la reçoit sur l'entrée standard ; `drop` (facultatif) l'efface.
- `check` : la source répond-elle ? Le code de sortie 3 veut dire que la valeur demandée est refusée :
  elle est effacée et redemandée, trois essais au plus. Tout autre échec la laisse en place.

`kdt login` ouvre les sessions, demande et garde les valeurs absentes, vérifie chaque source, puis
relit le kubeconfig de kdt. Il sort en `1` si quelque chose n'est pas prêt. À l'ouverture d'un
contexte à rebond, la fenêtre demande et garde de même les valeurs absentes des sources du rebond,
si leur session est valable ; `Entrée` passe, et la question du serveur est alors posée.

### Templates

Un template est un fichier `*.yaml` du répertoire `templates_dir` (défaut : `templates/` à côté du
fichier de configuration, `~/` accepté) : un bloc de configuration paramétré, appelé par `template` et
`params`. Des templates peuvent y être ajoutés.

```yaml
name: bastion-hop
kind: jump
params:
  host: {type: string, required: true}
  hops: {type: list, default: []}
  sessions: {type: int, default: 12}
jump:
  command: [bastion-cli, connect, "{{host}}"]
  then: ["exec ssh -t -e none -l %u {{hops}}"]
  max_sessions: "{{sessions}}"
```

```yaml
jumps:
  - name: dc2
    contexts: [prod-dc2]
    template: bastion-hop
    params: {host: jump-01, hops: [admin-02.dc2.example]}
```

- `kind` : `jump` (corps sous `jump:`, les clés d'une entrée de `jumps`) ou `secrets` (corps sous
  `secrets:`, voir « Secrets »).
- `params` : `type` parmi `string`, `list`, `int`, `bool` ; `default`, `required`. Un paramètre
  inconnu, absent alors que requis ou du mauvais type est une erreur.
- `{{param}}` est remplacé par la valeur ; une chaîne d'une liste qui cite un paramètre `list` donne
  une chaîne par élément (aucune pour une liste vide) ; une chaîne qui n'est qu'un `{{param}}` entier
  ou booléen prend son type. `{{template_dir}}` est le répertoire du template, en absolu.
- Les clés écrites dans l'entrée l'emportent sur celles du template.
- Une entrée dont le template ne s'applique pas est signalée, et le rebond refuse de s'ouvrir.

Avant de lire un template, kdt vérifie que le répertoire et chaque fichier vous appartiennent, ne sont pas des liens symboliques et ne sont inscriptibles par personne
d'autre. Si `/etc/kdt/allowed_signers` existe (appartenant à root, non inscriptible par d'autres),
le répertoire doit en plus se trouver dans un clone git dont le `HEAD` est signé par une clé SSH de
ce fichier (format `allowed_signers` de `ssh-keygen`, vérifié par `git verify-commit`), sans aucun
fichier modifié, ajouté ou ignoré. Sinon aucun template n'est lu, et la raison est affichée.

### Kubeconfig de kdt

La clé `kubeconfig` donne à kdt un kubeconfig à lui, lu avant le kubeconfig standard (`KUBECONFIG`,
sinon `~/.kube/config`), qui n'est jamais remplacé.

```yaml
kubeconfig:
  source: secret:store:team/kube#kubeconfig
```

| Clé | Rôle | Défaut |
|---|---|---|
| `path` | Fichier de kdt, `~/` accepté ; refusé si c'est le kubeconfig standard | `kubeconfig` à côté du fichier de configuration |
| `source` | Référence `secret:` (voir « Secrets ») relue à chaque démarrage : YAML ou base64 | — |

- Au démarrage, la source est lue, vérifiée (au moins un contexte) et écrite dans `path` (600) si
  elle a changé. Une source illisible, ou muette 5 s, laisse la copie précédente en service, avec la
  raison sur la mire et dans le pied de page. Sans copie, l'attente est celle de la source.
- Un contexte est cherché dans le fichier de kdt, puis dans le kubeconfig standard, et lu entièrement
  dans celui qui le déclare : deux users de même nom ne se mélangent pas.
- Sans `--context`, le contexte ouvert est le contexte courant du kubeconfig standard, à défaut celui
  du fichier de kdt.

### Contexte `kdt-<contexte>`

Tant que kdt tourne, le kubeconfig standard déclare `kdt-<contexte>` et en fait le contexte courant :
`kubectl get pods`, `helm`, `flux`… lancés depuis un autre terminal visent le cluster affiché. Le nom
est dans le bandeau (`kubectl kdt-prod-dc2`).

| `kube_context` | Effet |
|---|---|
| `current` (défaut) | `kdt-<contexte>` déclaré et contexte courant |
| `declared` | déclaré, contexte courant inchangé (`kubectl --context kdt-<contexte>`) |
| `none` | rien n'est écrit |

- **Fichier** : le premier de `KUBECONFIG` qui existe, sinon `~/.kube/config`, créé (600) s'il manque.
  Il est réécrit sous le verrou `<fichier>.lock` de kubectl ; comme avec `kubectl config`, ses
  commentaires sont perdus.
- **Contenu** : le cluster d'origine est recopié. Le user est référencé s'il vient du kubeconfig
  standard ; il est recopié s'il vient du fichier de kdt, et le kubeconfig est alors fermé aux autres
  comptes.
- **Propriété** : les entrées portent une extension `kdt` (pid du processus) et kdt ne touche qu'à
  celles-là. Une deuxième instance sur le même contexte prend `kdt-<contexte>-2`, et ainsi de suite ;
  un nom déjà pris par une entrée sans cette marque est laissé tel quel.
- **Retrait** : en quittant, au `:ctx`, sur `SIGTERM` et à la fermeture du terminal ; après un
  `kill -9`, à la prochaine écriture de kdt. Le contexte courant d'avant est rendu, sauf si un autre a
  été choisi entre-temps. Avec plusieurs instances, la dernière ouverte l'emporte et chaque sortie rend
  la main à la précédente.
- Les `kdt-…` ne sont pas proposés par `:ctx`.

### Rebonds

Un cluster que seul un hôte de rebond voit garde son entrée dans le kubeconfig : la clé `jumps`
dit par où passer pour l'atteindre. Le premier saut est une commande locale qui ouvre un shell sur
l'hôte de rebond (une CLI de bastion, un `ssh`…) ; les suivants sont des lignes tapées à l'invite de
chaque shell. Au bout de la chaîne, kdt passe le terminal en mode brut et y lance `nc` vers
l'apiserver : le client kube emprunte ce flux par un proxy SOCKS5 local, et le certificat est
vérifié contre le nom du kubeconfig.

```yaml
jumps:
  - name: dc2
    contexts: [prod-dc2]
    command: [bastion-cli, connect, jump-01]
    then:
      - exec ssh -t -e none -l %u admin-02.dc2.example
```

| Clé | Rôle | Défaut |
|---|---|---|
| `name` | Nom du rebond, repris dans les messages | — |
| `contexts` | Contextes du kubeconfig joints par ce rebond (nom exact) | `[]` |
| `command` | Premier saut : programme et arguments, lancé dans un pseudo-terminal ; absent, les lignes de `then` sont tapées dans un `sh` local (échappement `escape` ignoré) | `sh` local |
| `then` | Sauts suivants : une ligne tapée à chaque invite, dans l'ordre, `%u` = compte | `[]` |
| `user` | Compte que `%u` remplace dans `then` ; absent, il est demandé une fois sur le terminal | — |
| `encode` | Échappe le flux montant et le décode par `python3` sur le dernier saut, à la place de `connect` | `false` |
| `connect` | Ce qui ouvre le flux sur le dernier saut ; `%h`, `%p` = hôte et port de l'apiserver | `nc %h %p` |
| `ready` | Expression régulière de l'invite du shell, lue sur la dernière ligne | `[$#] ?$` |
| `prompt` | Expression régulière d'une question à poser (mot de passe, code) | mot de passe, phrase de passe, code |
| `expired` | Expression régulière d'un changement de mot de passe imposé : la session s'arrête sur « mot de passe expiré » au lieu de poser la question | `Current Password`, `(current) … password`, `password expired`, `New password:`… |
| `escape` | Caractère d'échappement du `ssh` du premier saut, `none` s'il n'en a pas | `~` |
| `open_timeout` | Délai d'ouverture d'une session, en secondes, hors saisie | `120` |
| `spare` | Sessions ouvertes d'avance jusqu'à l'invite finale | `2` |
| `max_sessions` | Sessions ouvertes en même temps | `12` |
| `alias` | `false` : pas de `kdt-<contexte>` pour les contextes de ce rebond | `true` |
| `answers` | Réponses tirées d'un secret : `match` (expression régulière sur la question), `secret`, `remember` (voir **Réponses**) | `[]` |
| `remember_user` | Référence où le compte saisi est retenu, et relu quand `user` est absent | — |
| `template`, `params` | Entrée construite depuis un template `kind: jump` (voir « Templates ») | — |

- **Une session par connexion** : un terminal ne porte qu'un flux, chaque connexion TCP du client en
  consomme une. Les sessions de réserve rendent une nouvelle connexion immédiate ; elles sont
  réouvertes en tâche de fond à mesure qu'elles servent.
- **Contexte `kdt-<contexte>`** : celui d'un contexte à rebond passe par le même proxy (`proxy-url`) ;
  voir « Contexte `kdt-<contexte>` ».
- **Priorité aux commandes** : les sessions s'ouvrent une à une, et un login de bastion peut
  prendre plusieurs secondes ; kdt seul en réclame une dizaine en démarrant. Les connexions de
  `kdt-<contexte>` et de `E` passent devant les siennes, et deux sessions d'avance leur sont
  réservées tant que le contexte existe (une commande `kubectl` ouvre deux connexions) : une
  commande isolée part sans attendre de login. Une connexion abandonnée pendant son attente ne
  coûte plus de session. Toutes comptent dans `max_sessions` : au plafond, une connexion attend
  qu'une session se libère, d'où un `max_sessions` plus large que le défaut pour s'en servir.
- **Compte** : un `%u` dans une ligne de `then` est remplacé par `user` (valeur ou référence
  `secret:`), à défaut par celui retenu sous `remember_user`, à défaut par un compte demandé une
  fois, en clair, dans la fenêtre d'ouverture, avant la première session ; un compte saisi est
  écrit sous `remember_user`. Il ne passe que s'il a la forme d'un nom de compte (lettres,
  chiffres, `. _ @ -`), et reste en mémoire comme les réponses. Une référence illisible fait
  demander le compte, avec la raison.
- **Réponses** : une question reconnue par `prompt` et par le `match` d'une entrée de `answers`
  est remplie depuis `secret`, à défaut depuis `remember`, à défaut demandée ; ce qui est saisi est
  écrit sous `remember`. Une réponse suivie de la même question est refusée : elle n'est plus
  essayée, et une réponse retenue refusée est effacée (`drop` de la source). Une réponse qui a déjà
  ouvert une session survit à un refus isolé : la session est retentée, et la réponse n'est
  abandonnée qu'au troisième refus de suite. Un secret illisible
  fait poser la question, avec la raison. Un secret n'est jamais tapé ailleurs qu'en réponse à une
  question : `then` n'en contient pas.
- **Questions** : une question reconnue par `prompt` (et le compte de `%u`) est posée dans une
  fenêtre de kdt, saisie masquée pour un secret, au lancement ou à l'ouverture du contexte par
  `:ctx` ; la fenêtre montre le saut en cours, jamais ce que les sessions affichent. La réponse
  reste en mémoire pour la durée de kdt et répond aux mêmes questions des sessions suivantes ; une
  question nouvelle en tâche de fond fait échouer la session, et l'erreur reprend la fin de sa
  sortie. `Échap` abandonne, `r` réessaie après un échec.
- **Invite du shell** : `ready` reconnaît une invite qui finit par `$` ou `#`. Pour une invite
  décorée, sur deux lignes, kdt tape une sonde (`printf` d'un marqueur) dès que le terminal se tait
  sans poser de question : le marqueur revenu dit que le shell écoute.
- **Échappement ssh** : le `ssh` du premier saut a normalement un terminal, donc l'échappement `~`
  actif ; kdt double chaque `~` en début de ligne, la séquence que ssh transmet comme un `~` seul.
  Les sauts de `then` doivent couper le leur (`ssh -e none`), un seul niveau se compense.
- **`encode`** : une CLI de bastion qui pilote son `ssh` par pexpect (saisie du mot de passe) relaie
  le terminal par `interact()`, qui s'arrête au premier octet `0x1d` reçu — un flux TLS en envoie
  dès sa poignée de main, et la connexion finit en `tls handshake eof`. Avec `encode: true`, kdt
  échappe les octets de contrôle, `~` et `!` du flux montant, et un relais `python3` tapé sur le
  dernier saut les décode avant l'apiserver ; le flux descendant reste brut. Le script du relais est
  tapé en clair entre apostrophes (`python3 -c '…'`), lisible tel quel dans l'historique et l'audit de
  session du dernier saut. Il faut `python3` sur le dernier saut, son absence est nommée.
- **`connect`** : son premier mot est cherché par `command -v` sur le dernier saut, son absence est
  nommée. Sans `nc`, `ncat %h %p` ou `socat - TCP:%h:%p` conviennent.
- **`E`** (`kubectl exec`) passe par le même proxy, via `HTTPS_PROXY` ; un `proxy-url` dans le
  kubeconfig prendrait le pas chez `kubectl`, et kdt l'ignore pour un contexte à rebond.

### Langue

Toute l'interface est bilingue (panneaux, diagnostics, rapports PDF, prompts). L'ordre de choix :
clé `language` du fichier de config, puis la locale système (`LC_ALL`, `LC_MESSAGES`, `LANG`,
`LANGUAGE` — `fr*` donne le français, le reste l'anglais), sinon le français.

`L` bascule à chaud, y compris à l'intérieur d'une vue, et réécrit **la seule clé `language`** du
fichier de config (le reste, commentaires et permissions compris, est laissé tel quel). Le jargon Kubernetes reste
en anglais des deux côtés (`pod`, `node`, `taint`, `requests`…), comme les en-têtes de colonnes.

### Variables d'environnement

| Variable | Rôle |
|---|---|
| `OPENAI_API_KEY` | Clé API IA |
| `OPENAI_BASE_URL` / `OPENAI_API_BASE` | Endpoint compatible OpenAI |
| `OPENAI_MODEL` | Modèle |
| `OPENAI_CONTEXT_WINDOW` | Fenêtre de contexte du fournisseur `default` |
| `KDT_KUBECTL` | Binaire utilisé par `E` (défaut : `kubectl` dans le `PATH`) |
| `KDT_EXEC_SHELL` | Commande passée à `sh -c` par `E` (défaut : `bash` s'il existe, sinon `sh`) |
| `KDT_CONFIG` / `KEV_CONFIG` | Chemin du fichier de config |
| `KDT_LOG` / `KEV_LOG` | Chemin du fichier de log |
| `RUST_LOG` | Filtre de logs (`warn` par défaut) |

## Sécurité / confidentialité

- **Données envoyées à l'IA** : `i` et `X` transmettent le contexte cluster courant — message de
  l'évènement, **logs du pod** (jusqu'à 200 lignes), status, ressources liées, et le cadre du
  cluster : version et distribution, nodes (kubelet, runtime, OS, `providerID`), add-ons lus aux
  groupes d'API servis, IngressClass et StorageClass, chaîne de propriétaires de l'objet et son
  gestionnaire (Flux, Argo CD, Helm). Les logs peuvent
  contenir des secrets : n'utiliser que des endpoints de confiance. Seules les métadonnées de
  bookkeeping sont retirées, pas les données applicatives.
- **Endpoint** : un `base_url` en `http://` envoie la clé et le payload en clair. Préférer `https://`
  ou un endpoint local.
- **Clé API** : en clair dans le fichier de config — `chmod 600`. Elle n'est jamais journalisée.
- **Accès cluster** : lecture seule sauf les écritures listées plus haut, toutes refusées par l'API
  si le kubeconfig n'en a pas le droit. Deux shell-out, à la demande : `$EDITOR` (`e`) et
  `kubectl exec -it` (`E`).
- **Rebonds** : la commande de `command` et les lignes de `then` sont lancées telles qu'écrites.
  Le proxy SOCKS5 local écoute sur `127.0.0.1` et exige un jeton tiré au lancement, sans quoi
  n'importe quel processus local emprunterait le rebond ; les réponses aux questions ne vivent
  qu'en mémoire. Avec `alias` (défaut), ce jeton est écrit dans le kubeconfig, dans le `proxy-url`
  de `kdt-<contexte>`, le temps de la session : qui lit ce fichier emprunte le rebond, comme il
  emprunte déjà les credentials qu'il contient. L'hôte de l'apiserver n'est tapé dans le shell distant que s'il a la forme d'un
  nom d'hôte ou d'une adresse.
- **Rendu PDF** : le contenu IA est échappé avant évaluation comme markup Typst, les blocs de code
  passent par `raw()` — pas d'injection possible.

## L'interface web (bêta)

`kdt-web` sert les mêmes vues dans un navigateur, adossé à
[kdt-identity](https://github.com/agardenat/kdt-identity) pour l'authentification. Vingt-deux
vues répondent — évènements, namespaces, workloads, nodes, Flux, Argo CD, Velero, K8ssandra,
capacité, stockage, Secrets/ConfigMaps, reflector, certificats, RBAC, Kyverno, vulnérabilités,
identity, Rancher, rancher-backup, réseau, hooks, diagnostic — avec
les cinq gestes qui portent sur n'importe quel objet : YAML, édition, touch, suppression, analyse IA.

**La vue Argo CD** porte les quatre mondes de `:argocd` / `:appsets` / `:appprojects` /
`:argorepos` : Applications, ApplicationSets, AppProjects, dépôts et clusters enregistrés (des
`Secret` étiquetés, que la ligne désigne comme tels). Mêmes colonnes et mêmes verdicts que le TUI :
`sync Unknown` en rouge et son health en gris, `automated.enabled: false` lu comme une politique
manuelle. L'installation — namespace découvert par `argocd-cm`, URL, période de comparaison,
namespaces honorés, composants — a sa ligne sous la barre, ses constats aussi. Le menu d'une
Application reprend les écritures de `r` : refresh, hard refresh, sync, sync + prune, et terminate
pendant une opération ; chacune se confirme, et le serveur relit la phase avant un terminate.

**La vue K8ssandra** porte les trois mondes de `:k8ssandra` / `:medusa` / `:reaper` : le ring
(clusters, datacenters, nodes), les sauvegardes Medusa (schedules et leurs runs, runs sans schedule,
catalogue, restaurations), les opérations (Jobs `nodetool`, Reaper, tâches cass-operator et Medusa).
Le groupe « data plane », les datacenters d'un autre contexte (sans case ni menu) et la progression
des `CassandraTask` y sont les mêmes que dans le TUI.
La barre donne l'âge de la dernière sauvegarde qui couvre tous les nodes, et les constats qui valent
pour tout le cluster ont leur ligne sous la barre. Le panneau du haut ouvre à la demande ce que `l`,
`m` et `S` ouvrent dans le TUI : le log du container qui explique la ligne (`cassandra` ou `medusa`),
`tpstats`/`compactionstats`/`netstats` et les snapshots d'un node, les repairs d'un Reaper, la sortie
d'un Job `nodetool`. Le menu d'une ligne reprend les écritures du TUI : lancer un run depuis un
schedule, restaurer une sauvegarde complète (le nom du backup se retape, la restauration arrête le
datacenter), tâches Medusa et cass-operator sur un datacenter, `nodetool` sur un node. Le serveur
relit la ligne avant d'écrire et c'est elle qui bâtit l'objet ; la commande `nodetool` y est
revérifiée contre la même liste de caractères que le TUI.

**La vue Reflector** porte les trois mondes de `:reflector` : l'arbre des sources et de leurs
destinations, replié par défaut, les miroirs à plat, les orphelins. Mêmes colonnes
(`NAMESPACE NAME KIND ROLE STATE VERSION AGE ALERT`) et mêmes verdicts : `DIVERGENT` et `BLOQUÉ` en
rouge, le filtre « problèmes » qui garde une source au-dessus d'une destination en échec. L'absence
du contrôleur est dans la barre, et les constats qui ne tiennent à aucune source ont leur ligne sous
elle. « voir la source » fait le saut de `s`. Le menu d'une source ou d'un miroir porte « forcer la
re-réflexion », offert seulement quand elle peut bouger quelque chose ; le serveur relit
l'inventaire et c'est la ligne relue qui décide quel miroir vider et s'il faut horodater la source.
La vue n'a pas de portée de namespace : une source et ses miroirs vivent dans des namespaces
différents.

**La vue Rancher Backup** porte les trois mondes de `:rancher-backup` : Backups, Restores,
ResourceSets, avec les colonnes du TUI (`NAME TYPE SCHEDULE LAST NEXT KEEP STORAGE ENC STATE ALERT`
pour les Backups) et les mêmes verdicts. L'âge du dernier backup réussi et l'état de l'opérateur sont
dans la barre, les constats d'installation sur leur ligne sous elle. Le menu d'un Backup porte
« backup maintenant » et « restaurer la dernière archive », chacun confirmé, « annuler » focalisé ;
le serveur relit le Backup et c'est son spec et son `status.filename` du moment qui bâtissent
l'objet, jamais un nom de fichier reçu de la page. Le pli d'un Backup récurrent déplie ses archives
sur le PV, comme `Espace` dans le TUI. Elle n'apparaît au rail que si le groupe
`resources.cattle.io` est servi, et n'a pas de portée de namespace : les trois kinds sont
cluster-scoped.

**La vue Namespaces** porte les colonnes de `:ns` (`NAME STATUS ORIGIN AGE`), `Terminating` en
jaune, et dans le panneau la phase, l'origine, les labels et les annotations. Le menu d'une ligne
ajoute « voir ses évènements » aux gestes génériques : il restreint la portée à ce namespace et ouvre
les évènements, comme `Entrée`. La vue n'a pas de portée de namespace.

**La vue Vulnérabilités** porte les colonnes de `:vuln` (`SEV NAMESPACE COMPONENT VERSION CRIT HIGH
MED LOW → TARGET AGE`) : la ligne Kubernetes en tête, qui reste quelle que soit la portée, puis les
images scannées de la plus grave à la moins grave, avec le plancher de sévérité de `f` (tout,
`HIGH+`, `CRIT`). Sans Trivy Operator, la vue ne montre que la ligne Kubernetes et le dit. Les CVE
d'une image ne voyagent pas avec la liste : le panneau relit son seul `VulnerabilityReport` à la
sélection. Comme dans le TUI, une ligne n'offre ni YAML, ni édition, ni touch, ni suppression —
seulement l'analyse IA. Le risque de la version Kubernetes (dernier patch de la mineure, fenêtre de
support, feed officiel des CVE) est gardé un quart d'heure par le serveur, pour tout le monde : il ne
dépend que de la version et de sources publiques.

**La vue Réseau** porte les trois mondes de la vue réseau du TUI : Services (et leurs endpoints),
Ingress (et leurs IngressClass), policies. Une case range les endpoints sous leur Service ou les
Ingress sous leur classe, comme `t`. La colonne `ENDPOINTS` affiche `?` quand les EndpointSlices ne
sont pas lisibles, et `—` pour un Service `ExternalName`. La colonne `TLS` et le détail d'un Ingress
reprennent l'état de chaque Secret TLS, et « voir le Secret » ouvre la vue Secrets dessus, comme
`s`. Le port-forward (`f`/`F`) reste propre au TUI.

**La vue Nodes** porte les deux écrans de `:nodes` : l'inventaire — `INTERNAL-IP`, `READY`, rôles, version, âge,
les sept taux `CPU req/lim/use`, `MEM req/lim/use`, `DISK` et les alertes, `Cordoned` en tête — et l'usage par container du node sélectionné, avec ses six
quantités, ses constats de dimensionnement (`noMemLim`, `cpuOver!!`, `OOMrisk`…), le cumul
user / système / total et le disque du node lu chez son kubelet (`nodefs`, `imagefs`, inodes, et les
pods qui écrivent le plus). Les trois gestes du menu `o` y sont : cordon et uncordon passent tout de
suite, le drain ouvre d'abord ses garde-fous — ce qui partirait, ce qui resterait, les budgets qui
refuseront — puis s'exécute au fil de l'eau. Un constat grave y demande de retaper le nom du node,
et le serveur rejoue les garde-fous juste avant d'évincer.

**La vue Diagnostic** déroule la séquence du `D` du TUI, étape par étape : chacune apparaît en
« … » puis se referme sur son verdict, avec la commande `kubectl` équivalente et les mêmes constats
— ceux de `kdt::diagnostic`, calculés côté serveur. Une étape refusée dit que **vous** n'avez pas le
droit de la lire, jamais qu'il n'y a rien. Un filtre ne garde que `Warn` et `Err`, et `i` envoie le
diagnostic entier au modèle, pas une étape.

**Chaque requête part avec le credential de la personne connectée** : l'apiserver voit son nom et
ses groupes, et le RBAC du cluster s'applique tel quel. Le compte de service du pod n'a aucun droit
sur les ressources, et le chart n'installe ni Role ni ClusterRole.

Deux prérequis, sans lesquels personne ne peut se connecter : kdt-identity **1.1.0 ou plus**, qui
porte le flow d'autorisation — **1.5.0 ou plus** en `credentialMode: proxy`, qui remet un accès de
proxy à une application — et la valeur `webUrl` renseignée dans son chart avec l'adresse publique
de kdt-web.

```bash
helm repo add kdt https://agardenat.github.io/helm-charts
helm repo update
```

Le même dépôt porte `kdt/kdt-identity`.

```bash
helm upgrade --install kdt-web kdt/kdt-web -n kdt-web --create-namespace \
    --set webUrl=https://kdt.example.com \
    --set portalUrl=https://identity.example.com \
    --set clusterName=<nom du cluster> \
    --set ingress.enabled=true --set ingress.host=kdt.example.com
```

**L'analyse par une IA** — le `i` de kdt — est offerte dans toutes les vues, sur la ligne visée :
elle est dans le menu `☰` de la ligne, à côté des quatre autres gestes, et la réponse
s'écrit au fil de l'eau dans le panneau du bas, à la place de la table. Le prompt est le même que celui du TUI, assemblé
côté serveur à partir de ce que **votre** credential a pu lire — status, logs, évènements de
l'objet, objets liés.

Deux façons de déclarer un fournisseur, qui coexistent :

- **par le déploiement** — un JSON `[{"name": …, "base_url": …, "api_key": …, "model": …,
  "context_window": …}]`, la même forme que le tableau `providers` du fichier de configuration de
  kdt. Il est posé dans un Secret (`ai.providers`, ou `ai.existingSecret` pour un Secret déjà en
  place) et lu dans `KDT_WEB_AI_PROVIDERS`. **La clé ne sort jamais du pod** : le navigateur n'en
  connaît que le nom, le modèle et l'hôte joint ;
- **depuis l'interface** — le bouton ✨ de la barre du haut ouvre le réglage, où chacun déclare son
  endpoint et sa clé. Elles restent **dans le navigateur** et accompagnent chaque analyse ; le
  serveur ne les conserve pas. `ai.allowCustom=false` (`KDT_WEB_AI_ALLOW_CUSTOM`) ferme cette voie
  et n'offre que les fournisseurs du déploiement.

Un endpoint nommé par un navigateur fait émettre une requête sortante **au pod** : kdt-web exige
`https` et refuse les adresses de bouclage, privées et de lien-local. Un nom qui résout vers
l'intérieur du cluster passerait, lui — c'est le risque résiduel que `allowCustom: false` retire.

**Sous le même hôte que le portail.** `webUrl` peut porter un chemin, et kdt-web se sert alors
dessous — routes, assets et cookie s'y bornent, sans rien d'autre à déclarer :

```bash
helm upgrade --install kdt-web kdt/kdt-web -n kdt-web --create-namespace \
    --set webUrl=https://kdt.example.com/web \
    --set portalUrl=https://kdt.example.com \
    --set ingress.enabled=true --set ingress.host=kdt.example.com --set ingress.path=/web
```

Un seul nom à publier, un seul certificat. Le chart refuse un `ingress.path` qui ne serait pas
celui de `webUrl`. Deux Ingress qui se partagent un hôte peuvent demander quelque chose au
contrôleur — les ressources *mergeable* de NGINX Ingress Controller, une `VirtualServer` ailleurs :
c'est de son côté que ça se règle, pas du chart.

Image : `ghcr.io/agardenat/kdt-web:<version>`. Le chart refuse ce qui ne pourrait pas fonctionner —
une `webUrl` en clair, un ingress sans TLS, une seconde réplique — parce que le cookie de session
porte `Secure` et que les sessions vivent en mémoire du processus.

Conception, découpage et arbitrages : [docs/kdt-web.md](docs/kdt-web.md).

## Développement

```bash
cargo build --release                 # target/release/kdt
cargo build --release -p kdt-web      # le serveur web, second binaire du workspace
packaging/build-deb.sh                # → dist/kdt_<version>_amd64.deb
packaging/build-rpm.sh                # → dist/x86_64/kdt-<version>-1.x86_64.rpm
packaging/build-all.sh                # les deux
```

Le dépôt est un workspace : le paquet racine est `kdt`, le TUI, et `crates/web` est `kdt-web`, qui
réutilise les modules métier au lieu d'en copier les règles. Les scripts de packaging ne
construisent que le TUI ; kdt-web se distribue par son image, dont la recette est le `Dockerfile`
à la racine, et son front vit dans `web/` (React, Vite, TypeScript — `npm run build`).

Profil release : `lto = thin`, `codegen-units = 1`, `panic = abort`, symboles strippés, allocateur
`mimalloc`. Une cible musl statique est configurée (`target/x86_64-unknown-linux-musl`), c'est elle
que les paquets embarquent. Les scripts de packaging tournent sans root, écrivent dans `dist/` et
lisent nom et version depuis `Cargo.toml` ; prérequis `dpkg-deb` / `rpmbuild`.

Logs applicatifs : `$KDT_LOG`, `$XDG_STATE_HOME/kdt/kdt.log`, `~/.local/state/kdt/kdt.log`, sinon
`/tmp/kdt.log`. Rapports PDF : `~/Downloads/kdt-extract-<contexte>-<timestamp>.pdf`.

### Modules (`src/`)

| Module | Rôle |
|---|---|
| `main.rs` · `cli.rs` · `config.rs` | Bootstrap, arguments (clap), fichier de configuration |
| `ui.rs` | TUI ratatui : modes, rendu, clavier |
| `events.rs` · `nodefs.rs` | Watcher d'évènements, logs, status, nœuds, usage, et le disque d'un nœud lu chez son kubelet |
| `pods.rs` · `svc.rs` · `configmaps.rs` | Workloads, Services/Ingress, ConfigMaps |
| `portfwd.rs` | Port-forward des Services (résolution EndpointSlice, écoute locale) |
| `flux.rs` · `repair.rs` | FluxCD (inventaire, reconcile, arbre) et déblocage `Ctrl-R` |
| `rbac.rs` · `secrets.rs` · `certmanager.rs` | RBAC scoré, Secrets/TLS, chaîne cert-manager |
| `kyverno.rs` · `reflector.rs` · `vulnerabilities.rs` | Kyverno, Reflector, CVE |
| `velero.rs` | Velero : backups, schedules (cron évalué), restaurations, locations |
| `rancherbackup.rs` | rancher-backup : Backups (échec lu sur `Reconciling`, run manqué), Restores, ResourceSets |
| `argocd.rs` | Argo CD : Applications, ApplicationSets, AppProjects, repositories et clusters |
| `rancher.rs` | Rancher : comptes et identités réelles, bindings, projects, tokens et settings de TTL |
| `identity.rs` | kdt-identity : comptes et groups locaux, invitation par exec dans le pod contrôleur |
| `k8ssandra.rs` · `mgmtapi.rs` · `nodetool.rs` | K8ssandra/Medusa/Reaper, l'API de management Cassandra via le proxy apiserver, et `nodetool` lancé en Job |
| `storage.rs` | PVC / PV / StorageClass et règles de diagnostic |
| `csi.rs` | Snapshots CSI et VolumeAttachments, emplacements d'attachement par nœud |
| `yaml.rs` · `edit.rs` · `delete.rs` · `touch.rs` | YAML, édition, suppression, touch |
| `diagnostic.rs` · `spread.rs` · `extract.rs` · `pdf.rs` | Diagnostic, répartition des replicas, extraction, rendu Typst |
| `enrich.rs` · `ai.rs` | Contexte lié à un évènement, client OpenAI |
| `jump.rs` | Rebonds : sessions en pseudo-terminal, proxy SOCKS5 local à jeton |
| `secretref.rs` · `login.rs` · `init.rs` | Références `secret:` et leurs sources, `kdt login`, `kdt init` |
| `lang.rs` · `clip.rs` | Table de chaînes FR/EN, presse-papier OSC 52 |

Stack : Rust 2021 · `kube` 3.1 (rustls, socks5) · `k8s-openapi` 0.27 · `ratatui` 0.30 · `tokio` ·
`reqwest` · `typst` 0.14.

## Licence

[Apache 2.0](LICENSE).
