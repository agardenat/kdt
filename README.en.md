# kdt — Kubernetes Diagnostic Tools

A Rust TUI to watch Kubernetes events live, inspect the cluster view by view, run a diagnostic,
export a PDF report and ask an AI for an analysis.

📖 [Version française](README.md) · 🗒️ [Changelog](CHANGELOG.md) (in French, like the commits)

![kdt in action: live event stream, FluxCD tree, capacity headroom, Kyverno policies and RBAC tree](demo/hero.gif)

## Install

### Homebrew (macOS and Linux x86_64)

```bash
brew install agardenat/kdt/kdt
```

Serves the macOS universal binary (Apple Silicon + Intel) or the static Linux x86_64 binary
depending on the platform. Linux arm64 is not distributed through Homebrew.

### Linux packages (x86_64)

```bash
sudo dpkg -i kdt_<version>_amd64.deb      # Debian / Ubuntu
sudo rpm -i kdt-<version>-1.x86_64.rpm    # RHEL / Fedora / openSUSE
```

### Pre-built binary

Archives on the [Releases](https://github.com/agardenat/kdt/releases) page:

```bash
tar xzf kdt-linux-x86_64.tar.gz   # or kdt-macos-universal.tar.gz
sudo install -m 0755 kdt /usr/local/bin/kdt
```

### From source

```bash
cargo build --release   # → target/release/kdt
```

### Upgrade

Homebrew — `brew update` refreshes the tap, without which `upgrade` does not see the new version:

```bash
brew update
brew upgrade agardenat/kdt/kdt
```

Packages and archives: install the new version over the old one with the same commands as above.
`kdt --version` reports what is in place.

## Usage

```bash
kdt [OPTIONS]
kdt login
kdt init [--dry-run]
```

`kdt init` prepares `secrets.env` from the variables of the configuration (see "Variables").
`kdt login` gets the secret sources ready, in the terminal and without opening the interface (see
"Secrets").

| Option | Description | Default |
|---|---|---|
| `-n, --namespace <NS>` | Namespace(s) to watch, comma-separated | all |
| `-A, --all-namespaces` | All namespaces | — |
| `--context <CTX>` | kubeconfig context; a `kdt-<context>` opens the context it stands for | current context |
| `--buffer-size <N>` | Event buffer size | `5000` |

Connects through the standard kubeconfig, `proxy-url` included, and kdt's own when one is configured
(see "kdt's own kubeconfig"). When DNS returns both IPv4 and IPv6 for the API server, IPv4 is tried
first. The app starts on the events view.

## Command palette (`:`)

`:` opens a k9s-style prompt: `Tab` completes, `Enter` runs, `Esc` cancels. Every view whose rows are
namespaced objects takes a namespace argument (`:cm kube-system`, `:pods istio-system`, `:certs
prod`) — marked `[ns]` below; `all` (or `*`/`0`) targets every namespace. Several namespaces are
typed one after the other, separated by spaces or commas (`:wl app app-db monitoring`): completion
only works on the last word and does not offer one already typed again, and a name the cluster does
not have is reported. Each namespace is read by its own list, never by a cluster-wide list filtered
afterwards, which works with rights limited to those namespaces. The scope picked this way becomes
the session scope, shown in the `ns=` banner. On a row, `n` replaces the scope with the row's
namespace, `N` adds it to the scope or takes it out (except in the events view, where `N` stays the
pod's nodes), `0` goes back to the whole cluster. The cluster-scoped views (`nodes`,
`capacity`, `pv`, `rancher`, `identity`) and those built as a graph across namespaces (`flux`,
`reflector`, `argocd`, `kyverno`) take no argument, and say so if given one. `rbac` takes a namespace
while still reading the whole cluster: the scope picks the rows that are drawn, not what is read (see
the RBAC view).

| Command | Aliases | View |
|---|---|---|
| `events [ns]` | `ev`, `event` | Events |
| `namespace [ns]` | `ns`, `namespaces` | Namespace picker |
| `workloads [ns]` | `wl`, `pods`, `po`, `deploy` | Workloads / Pods |
| `nodes` | `no`, `node` | Nodes |
| `flux` | `fl`, `ks`, `hr` | FluxCD |
| `flux-logs` | `logs`, `fluxlogs` | Aggregated Flux controller logs |
| `rbac [ns]` | `rb`, `roles`, `bindings`, `sec` | RBAC |
| `vuln [ns]` | `cve`, `cves`, `vulns` | Vulnerabilities |
| `secrets [ns]` | `secret`, `se`, `tls` | Secrets and TLS certificates |
| `certs [ns]` | `certificates`, `issuers`, `challenges`, `acme` | cert-manager |
| `kyverno` | `ky`, `policies`, `polr`, `cpol`, `admission` | Kyverno |
| `reflector` | `refl`, `mirror`, `miroir` | Reflector |
| `rancher-backup` | `rbackup`, `bro`, `resourcesets` | rancher-backup, Backups side |
| `rancher-restore` | `rrestore`, `rrestores` | rancher-backup, Restores side |
| `velero [ns]` | `vel`, `backup`, `backups`, `schedules` | Velero, backups and schedules |
| `restores [ns]` | `restore`, `restauration` | Velero, restores |
| `bsl [ns]` | `backupstoragelocation`, `backuprepositories` | Velero, storage and repositories |
| `k8ssandra [ns]` | `k8c`, `cassandra`, `cass`, `datacenter` | K8ssandra / Cassandra, ring side |
| `medusa [ns]` | `med`, `medusabackup`, `cassbackup` | K8ssandra, Medusa backup side |
| `reaper [ns]` | `rea`, `repair`, `repairs` | K8ssandra, operations and Reaper |
| `rancher` | `ranch`, `cattle` | Rancher, accounts and identities |
| `projects` | `project`, `proj` | Rancher, projects and namespaces |
| `tokens` | `token`, `apikey`, `kubeconfigs` | Rancher, tokens |
| `argocd` | `argo`, `acd`, `apps`, `applications` | Argo CD, Applications side |
| `appsets` | `appset`, `applicationsets` | Argo CD, ApplicationSets side |
| `appprojects` | `appproject`, `appproj` | Argo CD, AppProjects side |
| `argorepos` | `argorepo`, `argoclusters` | Argo CD, registered repositories and clusters |
| `identity` | `id`, `ident`, `users`, `identities`, `comptes` | kdt-identity, local accounts |
| `groups` | `group`, `kdtgroup`, `kdtgroups` | kdt-identity, groups |
| `configmaps [ns]` | `cm`, `config` | ConfigMaps |
| `services [ns]` | `svc`, `service` | Services / Endpoints |
| `forward` | `pf`, `portforward`, `tunnels` | Running port-forwards (over the current view) |
| `ingress [ns]` | `ing`, `ingressclass` | Ingress / IngressClass |
| `netpol [ns]` | `np`, `networkpolicies`, `cilium`, `calico` | NetworkPolicies (native, Cilium, Calico) |
| `hooks` | `webhooks`, `wh`, `vwc`, `mwc`, `admissionwebhooks` | Admission webhooks (validating + mutating) |
| `conversion` | `crdconversion`, `convert` | CRDs converting through a webhook |
| `apiservice` | `apisvc`, `aggregated`, `agg` | Aggregated APIServices |
| `storage [ns]` | `stockage`, `pvc`, `claims` | Storage, claim side (PVC → PV) |
| `pv` | `sc`, `storageclass`, `persistentvolume` | Storage, volume side (SC → PV) |
| `snapshots [ns]` | `vs`, `volumesnapshots`, `vsc`, `vsclass` | Storage, CSI snapshots (VolumeSnapshotClass → VolumeSnapshot → content) |
| `attachments` | `va`, `volumeattachments`, `csinodes` | Storage, CSI attachments (node → VolumeAttachment) |
| `capacity` | `cap`, `marge`, `headroom` | Capacity, node side |
| `quota [ns]` | `quotas`, `rq`, `resourcequota` | Capacity, quota side |
| `ctx [context]` | `context`, `cluster`, `kubectx` | Switch kubeconfig context (see below) |
| `quit` | `q` | Quit |

`:ctx` without an argument lists the kubeconfig's contexts (`KUBECONFIG` merged the way kubectl
does), after those of kdt's own kubeconfig when one is configured; completion matches the typed text anywhere in the name, so an EKS ARN can be picked by its
end. The chosen context goes through the startup connection screen while the current session stays
intact behind it: `q` goes back to it, `Enter` goes in even if the cluster is unreachable. Once
switched, kdt starts over on the events view of all namespaces of the new cluster; open
port-forwards are closed. kubectl's current context follows (see "The `kdt-<context>` context"), and
`E` (shell) targets the context on screen.

## Keys

### Everywhere

| Key | Action |
|---|---|
| `↑` `↓` `PgUp` `PgDn` | Navigate |
| `Enter` | Full-screen detail (or fold/unfold in a tree) |
| `Shift-↑/↓`, `g` / `G` | Scroll the detail pane |
| `²` (or `=`) | Hide / show the top pane: the table takes the whole screen (kept across sessions) |
| `/` | Search (see below) |
| `y` | YAML of the selected object (`t`: neat ↔ raw) |
| `e` / `h` / `Ctrl-D` | Edit / touch / delete the object (guardrails) |
| `i` | AI pane |
| `c` | Copy the view (OSC 52, works over SSH) |
| `L` / `m` | Language FR/EN · next AI provider |
| `F5` | Refresh |
| `:` | Command palette |
| `Esc` | Back (clears the active search first) |
| `q` / `Ctrl-C` | Quit |

### Per view

| View | Keys |
|---|---|
| Events | `s` freeze scrolling · `Tab` Logs/Status/Related tab · `a`/`w`/`x` All/Warnings/Errors filter · `p`/`C`/`f` logs previous run/container/follow · `n`/`0` namespace filter · `N` nodes of the pod · `E` shell · `D` diagnostic · `X` PDF export |
| Workloads | `t` list ↔ tree · `Space` (or `→`/`←`) unfold the pod into its containers · `s` scale · `r` rescale/recycle/restart · `E` shell · `p`/`C`/`f` logs · `n`/`N`/`0` namespace |
| Nodes | `u` usage view · `s` sort · `o` cordon/uncordon/drain · `p`/`P` PDF export |
| Capacity | `g` world (nodes → workloads → quotas) · `f` problems only · `n`/`N`/`0` namespace (workloads and quotas worlds) |
| FluxCD | `r` reconcile menu · `Ctrl-R` unblock · `z` suspend/resume · `t` table ↔ tree · `Space` fold/unfold · `a` auto-reveal of the branches reconciling or failing · `←`/`→` pan the message of the selected row (`Home` resets it) · `l` logs of every controller · `Tab` Logs/Status/Related/Inventory tab |
| Vulnerabilities | `f` severity floor (all → HIGH+ → CRIT) · `n`/`N`/`0` namespace |
| cert-manager | `Space` fold/unfold · `t` tree ↔ list · `←`/`→` pan the message · `f` ALL/PROBLEMS/IN-FLIGHT · `s` jump to the Secret · `r` renew, restart ACME · `n`/`N`/`0` namespace |
| Kyverno | `Space` fold/unfold · `t` by policy ↔ by resource · `←`/`→` pan the message · `f` ALL/PROBLEMS/ENFORCE · `P` actions (purge stuck `UpdateRequest`s) |
| Reflector | `Space` fold/unfold · `g` sources → mirrors → orphans · `f` ALL/PROBLEMS · `s` jump to the source · `r` force re-reflection |
| rancher-backup | `Space` fold/unfold a recurring Backup's archives · `g` backups → restores → resourcesets · `f` ALL/PROBLEMS · `o` backup now, restore the last archive |
| Velero | `g` backups → restores → storage · `t` grouping · `f` filter · `+`/`-` backup contents · `o` actions · `l` run log · `n`/`N`/`0` namespace |
| K8ssandra | `Space` fold/unfold · `g` cluster → backups → operations · `f` ALL/PROBLEMS · `l` log of the container at fault · `s` node stats (tpstats, compactionstats, netstats) or Reaper repairs · `S` node snapshots (listsnapshots) · `x` nodetool command as a Job · `o` actions |
| Rancher | `g` users → access → projects → tokens · `f` ALL/PROBLEMS · `o` actions (issue a token, change a TTL, revoke, set a setting) · `h` touch a Project · `e` and `Ctrl-D` deliberately absent |
| Argo CD | `g` apps → sets → projects → repos · `f` ALL/PROBLEMS · `r` actions (refresh, hard refresh, sync, sync + prune, terminate) |
| kdt-identity | `g` users ↔ groups · `f` ALL/PROBLEMS · `o` actions (invite, close the sessions, disable/enable, membership, create, copy the subject) · in the invitation overlay: `l` copies the link, `c` copies the code |
| RBAC | `Space` fold/unfold · `t` flat → by subject → by binding → by role · `f` severity floor · `o` jump to the managing Flux object · `n`/`N`/`0` namespace |
| Network | `g` services → ingress → netpol · `t` grouping (services/ingress) · `f` port-forward the Service · `F` running port-forwards · `s` the Ingress TLS Secret · `n`/`N`/`0` namespace |
| Hooks | `g` admission → conversion → apiservices · `t` webhooks under their configuration (admission) · `←`/`→` read the verdict past the edge · `P` flip `failurePolicy` |
| Storage | `g` claims → volumes → snapshots → attachments · `t` parent/child nesting · `f` problems only · `n`/`N`/`0` namespace |
| Diagnostic | `r` re-run · `p`/`P` PDF export |
| YAML | `t` neat ↔ raw · `c` copy · `r` reload |

In the events view the cursor **follows** the stream by default (`↻` indicator); moving up anchors
it on a specific event, `Esc` resumes following.

### Search (`/`)

Available everywhere, case-insensitive, and **kept across view changes**. The status bar always
shows the query and its effect (`/coredns  (3)`).

- **table**: keeps only matching rows (namespace, name, kind, reason, message, plus whatever
  identifies the view: RBAC subjects, images, keys — never values — of secrets);
- **text pane** (logs, diagnostic, AI, YAML): highlights matches and jumps between them with
  `Ctrl-N` / `Ctrl-P`, position shown (`/glob  (3/500)`).

## The views

- **Events** — watches `Event` objects. `a`/`w`/`x` filter All / Warnings / Errors, `s` freezes
  scrolling, `Tab` cycles the detail tabs (Logs / Status / Related). Logs: `p` shows the container's
  previous run (the only place the logs of a `CrashLoopBackOff` pod survive), `C` switches
  container, `f` follows. `N` lists the nodes of the pod, `E` opens a shell, `D` runs the
  diagnostic, `X` exports the PDF.
- **Workloads** — workload → pod tree (Deployment, StatefulSet, DaemonSet, Job; the tree also shows
  finished Jobs and workloads scaled to 0), or flat pod list with `t` — `:pods` opens the flat list
  directly, `:workloads` the tree. `Space`, `→` and `←` unfold a pod into its containers (init, regular, ephemeral):
  state, usage against *their own* requests/limits, age of the last start. Actions target the
  workload even from one of its pod rows: `s` scale, `r` rescale / recycle / restart. On a container
  row, `E` opens a shell in that container and the Logs tab narrows to it. `n`/`0` change namespace.
- **Nodes** — list, detail, CPU/memory/disk usage (`u`), sort (`s`), PDF export (`p`/`P`). The list
  answers, for every node, the three questions one asks of it — what is **reserved**, what is
  **allowed**, what is **used** — in seven columns: `CPU req/lim/use`, `MEM req/lim/use` and
  `DISK`, all against the node's own allocatable, next to its `INTERNAL-IP`. The `req`/`lim` sums are those of the pods it
  carries (Kubernetes publishes them nowhere), and a `lim` above 100% simply says the node is
  over-committed. A dash marks what was not measured rather than a zero. The detail panel gives conditions, capacity/allocatable, disk, system info, addresses,
  reservations and recent OOM kills, then annotations, labels and taints at its end — what is on
  screen when the cursor moves to another node.
  - The disk comes from the kubelet's own summary (`/api/v1/nodes/<node>/proxy/stats/summary`, which
    needs `nodes/proxy`): neither the `Node` object nor metrics-server measures it. It costs **one
    call per node**, and the reserved sums **one read of every pod** in the cluster, where the rest
    of the list takes two reads: the disk is therefore kept for a minute and the sums for fifteen
    seconds, while the list itself refreshes every five seconds. `nodefs` (the
    kubelet root: logs, `emptyDir`, writable layers), `imagefs` (runtime images) and `containerfs`
    where the runtime separates it, each with its inodes, against the kubelet's **default** eviction
    thresholds — 10% free for `nodefs`, 15% for `imagefs`, 5% of inodes. Then the pods writing the
    most (`ephemeral-storage` and measured volumes). A refusal or a silent kubelet is written as
    such: a disk that was not read is not a healthy disk. `o` opens the operations: cordon, uncordon, drain. The drain prints a report before any eviction: pods no
  controller will recreate, PDBs that will refuse, pods with no room elsewhere, `emptyDir` data
  lost, static pods.
- **Capacity** (`:capacity`, `:quota`) — three worlds through `g`, `f` keeps problems only.
  - *nodes*: node-loss simulation (first-fit, largest pod first, on requests, honouring taints,
    `nodeSelector` and `required` node affinity) and the pods with nowhere to land;
  - *workloads*: pods with no requests (invisible to the scheduler), oversized pods, pods at their
    own limit;
  - *quotas*: `ResourceQuota`s about to refuse the next creation.

  ![Capacity view](demo/capacity.gif)

- **FluxCD** — cluster-wide inventory, dependency tree (`t`), applied objects with their live state
  (Inventory tab), controller logs (`l`, or `:flux-logs` for the aggregate). The tree follows the
  real dependencies, Helm chain included: HelmRepository → HelmChart (the one `status.helmChart`
  names) → HelmRelease. A folded node announces what it hides — `✗n` failures, `↻n` reconciles in
  flight. `a` sets the automatic reveal: by default the branches that reconcile or fail unfold on
  their own and fold back once they return to Ready, the folds set by hand being kept underneath.
  `z` suspends / resumes.
  `r` opens the reconcile menu: resource, `--with-source`, root sync, plus force upgrade and reset
  on a HelmRelease. `Ctrl-R` opens the unblock flow: kdt derives leads from the controller message,
  confirms each one against the cluster and offers the matching action — delete an orphaned webhook,
  strip finalizers, `resetAt` then `forceAt` on a Helm release stuck in pending.

  ![FluxCD view](demo/flux.gif)

- **Vulnerabilities** — per-image CVEs from **Trivy Operator** `VulnerabilityReport`s (CVSS score,
  number of fixable CVEs) and the risk on the Kubernetes version itself (official feed, latest patch
  of the minor as target, `EOL` badge). `f` sets the severity floor (all → HIGH+ → CRIT). Without
  Trivy Operator, only the k8s version part is shown.
- **cert-manager** (`:certs`) — issuance chain Issuer → Certificate → CertificateRequest → Order →
  Challenge → served Secret. `Space` folds/unfolds (healthy chains start folded, failing ones
  unfolded), `t` switches tree/list, `f` filters ALL / PROBLEMS / IN-FLIGHT, `s` jumps to the
  Secret, `r` renews or restarts the ACME challenge. Detections: incomplete DNS propagation,
  challenge not presented, ACME rate limit, late renewal, Secret out of sync, JKS/PKCS12 keystore
  requested but absent from the Secret, missing truststore, unresolvable `passwordSecretRef`.
- **Kyverno** — policies joined to reports: a report names its rule with a plain string, and the
  view goes and reads the matching rule in the policy. `t` switches by policy / by resource, `Space`
  folds/unfolds, `f` filters ALL / PROBLEMS / ENFORCE, `P` opens the action menu (purge the
  `UpdateRequest`s stuck in Pending/Failed). Shown here: the `autogen-*` rules (the ones reports
  name), the difference between `fail` (the resource violates) and `error` (the rule cannot evaluate
  — a policy bug), admission denials (absent from reports, present only as Events), the
  `UpdateRequest` backlog, and the `kyverno-resource-*` webhook count (at zero, Kyverno intercepts
  nothing at all).

  ![Kyverno view](demo/kyverno.gif)

- **Reflector** ([kubernetes-reflector](https://github.com/emberstack/kubernetes-reflector)) —
  sources, mirrors and orphans through `g`, `f` filters ALL / PROBLEMS, `s` jumps to the source, `r`
  forces re-reflection. Detections: namespace blocked by a same-named object, mirror edited by hand
  (reflector only compares `reflected-version`, never the content), the real scope of the anchored
  regexes (an empty list means all namespaces), mirrors still waiting for the copy.
- **rancher-backup** ([backup-restore-operator](https://github.com/rancher/backup-restore-operator))
  — Backups, Restores and ResourceSets through `g`, `f` filters ALL / PROBLEMS, the age of the last
  successful backup in the title. Failure is read on the `Reconciling` condition: the operator keeps
  `Ready=True` from the last success and only rewrites its message. Detections: missed recurring
  run (`nextSnapshotAt` passed by an hour, the operator only rewriting it on success), operator
  missing or without a ready pod, nonexistent ResourceSet, encryption Secret missing or without an
  `encryption-provider-config.yaml` key, unencrypted Backup whose ResourceSet selects Secrets (stored
  in clear in the archive), neither `storageLocation` nor default storage, rejected regular
  expression in a ResourceSet, failing Restore (retried for as long as the object exists). KEEP
  gives the effective retention (`10*` when `retentionCount` is unset; a one-time Backup is never
  pruned). `o` on a Backup creates a one-time Backup modelled on it, or a Restore of its last
  successful archive (`prune: true`, the operator default). `Ctrl-D` on a Backup points out that no
  archive is deleted. A recurring Backup creates no object per run: `Space` unfolds it onto its
  archives, read by an `ls` run in the operator pod (`pods/exec` in its namespace) on the mount of
  the `pv-storage` volume. An archive belongs to the Backup when its name is
  `<backup>-<uid>-<timestamp>.tar.gz[.enc]`; newest first, with its age, its size, and `Latest` on
  `status.filename`, the restore target. Archives on S3 are not listed. The read only happens while
  a Backup is unfolded.
- **RBAC** — flat audit list by default, three tree orientations through `t` (by subject, by
  binding, by role), `f` sets the severity floor, `o` jumps to the managing Flux object. Severity is
  computed **per binding**: a Role alone is inert, and the same ClusterRole is harmless in a
  RoleBinding and critical in a ClusterRoleBinding. Shows template ClusterRoles rebound namespace by
  namespace, the composition of aggregated roles (`admin`, `edit`, `view`), bindings naming a
  non-existent ServiceAccount, and roles nobody binds.

  The `SOURCE` column attributes every binding to whatever applied it: Flux (Kustomization or
  HelmRelease, with the Git/OCI/Helm source chained), Helm, Argo CD, a Kyverno `generate` rule
  (`kyverno:<policy>`), a binding projected by Rancher (`rancher:<binding>`), the API server's own
  RBAC defaults (`rbac-defaults`), an addon manager (`addon:<by>`), an owning controller, or
  `kubectl`. A binding stays `unmanaged` only when nothing claims it; only `unmanaged`, `kubectl`
  and a bare ownerRef carry the "outside GitOps" finding. `RISK` shows the worst finding and how
  many others there are (`impersonate +8`); the full list is in the top panel.

  `:rbac <ns>` (or `n` on a row, `0` to go back to the cluster) narrows the view to one namespace;
  several namespaces (`:rbac a b`, `N`) give their union.
  The whole cluster is still read — otherwise an aggregation edge, a template count or a "nobody
  binds this role" claim would be wrong — and the scope only decides which rows are drawn: the
  RoleBindings of that namespace, and the cluster bindings (ClusterRoleBinding included) granted to a
  ServiceAccount of that namespace. A ClusterRoleBinding naming only accounts from elsewhere is left
  out. The title's counts follow the scope, which the same title states as `ns=`.

  ![RBAC view](demo/rbac.gif)

- **Velero** (`:velero`, `:restores`, `:bsl`) — backups and schedules, restores, locations and
  repositories.
  - `PartiallyFailed` is counted as a failure.
  - kdt evaluates the schedule cron itself: a schedule that stopped firing (velero reports it
    nowhere, it simply creates no backup), a TTL shorter than the cron period, an unavailable
    location, a kopia repository with no maintenance, namespaces holding PVCs that no schedule
    covers any more.
  - `o`: run a backup from a schedule, pause it, restore, delete a backup through a
    `DeleteBackupRequest` (deleting the object deletes nothing, the next sync brings it back). `l`
    fetches the run log.
  - `+` unfolds what the backup actually holds — namespaces, then kinds, then objects. *Restore
    (options)* uses it to prefill a narrowed `Restore`: namespaces to tick, remapping into another
    namespace, a filter by kind and by label, and the choice between skipping and overwriting what
    already exists. Velero cannot target an object by name: the selection stops at the kind.
- **K8ssandra / Cassandra** (`:k8ssandra`, `:medusa`, `:reaper`) — three worlds through `g`: cluster
  ring, Medusa backups, operations and Reaper. `f` filters ALL / PROBLEMS, `Space` folds/unfolds,
  `l` opens the log of the container at fault. The `DUR` column gives the duration of everything that
  starts and finishes — Medusa run, catalogued backup, restore, `MedusaTask`, `CassandraTask`,
  `nodetool` Job: the gap between `startTime` and `finishTime`, or the time elapsed since it started
  when nothing has finished yet. With no `startTime` the cell stays empty rather than showing `0s`.
  - The backup world's title shows the age of the last backup covering **every node** of the
    datacenter, a partial run counting as a failure. Detections: a schedule whose
    `lastExecution`/`nextSchedule` stays clean although the run failed, a purge CronJob completing
    green while purging nothing, successful runs missing from the catalogue (the `sync` MedusaTask
    never ran). A restore stops the datacenter, which is stated before it is started.
  - Multi-cluster: on a data plane, which has no `K8ssandraCluster`, the local datacenters are
    grouped under a "data plane" heading. On the control plane, a datacenter declared with a
    `k8sContext` is shown under its `K8ssandraCluster` (`dc →`): status mirrored by
    k8ssandra-operator and nodes as the local ring sees them, with no action at all — its pods and
    tasks are on the other cluster.
  - A running `CassandraTask` shows its pod-by-pod progress (`rebuild ← dc1 · 2/5`) and the pod
    being processed, read from the job annotation cass-operator puts on the pods or from
    `status.podStatuses` depending on its version. The datacenter carries the same note, since it
    stays `Ready` throughout a rebuild. The node being processed shows what it streams: peers still
    in session and the volume of those sessions, next to its load. No percentage: on 3.11 the
    `netstats` "received" counters are not cumulative.
  - The ring comes from the `cassandra` container's management API, reached through the apiserver
    pod proxy (no port-forward, no `kubectl`, no exec): `nodetool status` and `describecluster` as
    typed data — UN/DN state, load, tokens, schema agreement. A pod is joined to its ring entry on
    the address, not on the `hostID` in `status.nodeStatuses`: that field goes stale, and the view
    says so when the two disagree.
  - `s`: `tpstats`, `compactionstats` and `netstats` for the selected node (Reaper repairs in the
    operations world). `S`: `listsnapshots`, folded per tag, with both sizes — the total (a
    directory of hard links, shared with the live SSTables) and `True size`, the only space deleting
    the tag gives back. On a 3.11 node, which does not date its snapshots, the date of
    `truncated-`/`dropped-` tags is read from the tag itself.
  - `o`: back up now, restore, purge or resync the Medusa catalogue, and the `CassandraTask` jobs
    (cleanup, upgradesstables, compaction, scrub, rolling restart).
  - `x` on a node: a free `nodetool` command (`garbagecollect -g ROW -j 1 <keyspace> <table>`,
    `flush`, `tablestats`…), run in a Job that carries on after kdt is closed. The line is typed,
    then confirmed. The Job is built from the pod and its `CassandraDatacenter`: the `cassandra`
    container's image, the `<pod>.<all-pods-service>` host, `--ssl` and `-u/-pw` only when
    `additional-jvm-opts` asks for them, the keystores taken from the pod's own volumes, the
    credentials referenced from the superuser secret (never copied). What could not be read is
    stated (local JMX, a store with no volume, a missing secret) instead of guessed. The Jobs are
    listed at the top of the operations world, `l` shows their output and `Ctrl-D` deletes them;
    otherwise they expire after 24 h.
- **Rancher** (`:rancher`, `:projects`, `:tokens`) — four worlds through `g`, `f` filters ALL /
  PROBLEMS. Read-only apart from `o` and `h` (touch, on a Project of this cluster only); `e` and
  `Ctrl-D` are absent.
  - *users*: the Rancher id (`u-4oivhvq2jk`, the one RoleBindings and audit logs carry) and the real
    identity next to it — the CN of an LDAP/AD distinguished name, the FreeIPA `uid` — read from the
    `User` and `UserAttribute` objects, with the provider, the directory groups, the global roles
    and when those groups were last refreshed.
  - *access*: the three binding kinds collapsed into one subject → role → scope list; the binding
    Rancher gives every account is sorted last.
  - *projects*: namespaces, members, owners, quota.
  - *tokens*: first the lifetime settings — `auth-token-max-ttl-minutes` (the ceiling),
    `kubeconfig-default-token-ttl-minutes`, `auth-user-session-ttl-minutes` — with the value in
    force, the shipped default and which of the two applies (Rancher reads `0` as "no expiry"). Then
    the tokens, with a `SCOPE` column (`clusterName` empty = every managed cluster *and* the Rancher
    API; set = that cluster only) and a `KIND` column: `kubeconfig` (one per download), `session`
    (the login itself — revoking it signs the account out), `api` (a key made in *Account & API
    Keys*, with no label and `isDerived`), `provisioning`, `telemetry`.
  - On a **downstream** cluster the Rancher CRDs exist and are empty: the view says so and falls
    back on what the agent projected, the RoleBindings labelled with the Rancher binding that
    created them. Groups appear in clear text (the full DN), accounts stay `u-…` ids nothing on this
    cluster can resolve, and every row declares it.
  - `o`, on the local cluster only (refused with a reason on a downstream): **issue a token** for
    the selected account (a `Token` object shaped like the ones Rancher creates — same labels,
    `isDerived`, reconstructed `userPrincipal` — with a 54-character secret from `/dev/urandom`,
    shown once and written nowhere), **change the TTL** of a token, **revoke** it (deleting the
    `Token` object is the only real revocation), **set** a lifetime setting. These are the same
    objects one would `kubectl apply` by hand; kdt adds no privilege.
- **kdt-identity** (`:identity`, `:groups`) — local cluster accounts and groups
  (`identity.kdt.sh/v1alpha1`, the `KdtUser` and `KdtGroup` CRDs, both cluster-scoped). The
  component lives in its own repository:
  [github.com/agardenat/kdt-identity](https://github.com/agardenat/kdt-identity). Two worlds
  through `g`, `f` filters ALL / PROBLEMS. When `identity.kdt.sh` is absent the view says so — and
  points at `:rancher` when Rancher does answer on this cluster.
  - *users*: name, email, phase, groups, invitation, sessions, age. The phase comes from `status.phase`,
    except `Locked`, which kdt establishes itself: the controller never writes it, and the lockout
    lives in the credential Secret. The INVITE column says what the `Pending` phase cannot tell
    apart — an account never invited from an invitation in flight — and flags the ones that
    expired. **SESS** counts the open renewal sessions, read from the `kdt-identity-oidc-<user>`
    Secret: it is the only column that says whether the account is holding an access right now, and
    therefore whether there is anything to revoke. `?` is not `0` — a Secret that cannot be read
    does not say nobody is connected. A disabled account still holding sessions is coloured amber:
    since 1.0 the controller closes them itself, so finding them open says it is not reconciling
    that account.
  - *groups*: resolved members, unknown members (`status.unknownMembers`, the ones the controller
    logs on every reconciliation), and **RIGHTS** — the number of RoleBindings and
    ClusterRoleBindings targeting `status.subject`. A yellow `—` there marks a group nothing
    references: its members authenticate and then get 403 everywhere, while everything reconciles.
    The detail names each binding and the role it grants.
  - kdt reads the `kdt-identity-cred-<user>` Secret **by name, never with `list`** — the chart's
    Role deliberately withholds that verb so accounts cannot be enumerated — and takes only three
    non-secret facts from it: when the pending invitation expires, whether the account is locked,
    and how many attempts failed. An RBAC refusal is stated once in the title, not repeated as a
    dash on every row. The sessions Secret is read the same way, and its failure is stated
    separately: the two reads silence different columns.
  - The **delivery mode** is a property of the deployment, not of a row: `proxy`, `certificate` or
    `oidc`, read from the controller pod's environment (`KDT_IDENTITY_CREDENTIAL_MODE`) and stated
    once in the title with the revocation window it implies (`<= 30s` for the proxy, `<= 10m` for
    certificates, `<= 5m` for OIDC). Variable absent ⇒ kdt claims nothing: that is also what a
    pre-1.0 deployment looks like, and it revokes nothing. The detail panel adds the session grant
    (`refreshTtl`) and, in certificate mode only, the state of `portal.kubeconfigDownload` — the one
    access neither `revoke` nor `spec.disabled` reaches.
  - In **`proxy`** (the chart's default since kdt-identity 1.4), the revocation window is not the
    TTL of what is handed out: the token a downloaded kubeconfig carries lives days, but every
    request goes through kdt-identity, which re-reads the account and its groups behind one cache.
    kdt therefore reads `proxy.cacheTtl` (`KDT_IDENTITY_PROXY_CACHE_TTL`) and not the token's TTL —
    reading the latter would turn thirty seconds into seven days. The panel adds the address the
    kubeconfig points at (`<proxy.url or portalUrl>/k8s/<clusterName>`, silent when either half is
    missing: half an address reaches nothing), the token's own term, the pinned authority when
    `proxy.caSecret` is set, and the one cost of the mode — kdt-identity sits on the path of every
    request, and its outage takes these kubeconfigs down, not the administrators'. The
    `portal.kubeconfigDownload` line does not appear there: the download exists **and** revokes, so
    there is no exception to flag.
  - Sessions carry a **usage** since 1.4, `refresh` or `kubeconfig`, and the panel splits them:
    `2 open · 1 of them a downloaded kubeconfig`. A laptop renewing and a file out in the wild are
    not the same thing to take away. An entry with no `kind` comes from a Secret written before 1.4,
    which upstream reads as `refresh` — so does kdt. Kubeconfig tokens found on a deployment that is
    no longer in `proxy` are named: they open nothing any more, and **SESS** would otherwise count
    them as live access.
  - The **authentication mode** is a second axis, independent of the first: `authMode: local`,
    `ldap` or `oidc`, read from the same controller pod environment (`KDT_IDENTITY_AUTH_MODE`), says
    who the portal **recognises** where `credentialMode` says what it **hands out**. Every
    combination exists. Variable absent ⇒ kdt claims nothing, as for delivery: that is also what a
    pre-1.2 deployment looks like. The title carries the mode as soon as it is not `local`, and the
    panel describes the source with its own facts:
    - in `ldap`, the directory URL, the profile, the search base, the re-read delay (`ldap.resync`)
      and the `ldap.groupMappings` table as it is declared, DN by DN;
    - in `oidc`, the issuer, the provider name, the application id, the overridden claims (pinning,
      groups) and the `oidcAuth.groupMappings` table, claim by claim. Access to the provider API
      (`oidcAuth.graph`) is stated **including when it is absent**: without it nothing is re-read,
      the controller disables no account, and upstream caps `refreshTtl` at 24h. kdt then shows
      **no** re-read delay rather than a short one.
  - A **SRC** column appears in both worlds as soon as a source outside the cluster is involved —
    the cluster authenticates against it, or some object still carries its label. It reads `ldap` or
    `oidc` on what the `identity.kdt.sh/source` label marks and `—` elsewhere; nothing else is
    inferred, neither from the name nor from the shape of the address. The two sources are never
    merged into one shared word: the one that governs an account decides where it is fixed. The
    detail of a federated account adds the **pinned value** upstream re-checks at every sign-in —
    the DN (`identity.kdt.sh/ldap-dn`) or the token subject (`identity.kdt.sh/oidc-subject`), read
    from the annotation of its own source and never from the other's.
  - The gaps a federated mode creates that no object states on its own: a **local** account in an
    `ldap` or `oidc` deployment (nobody can sign in as it, and `invite` refuses to run), a
    **federated** account in a `local` deployment (neither password nor TOTP, it must be invited),
    an account governed by **the other source** than the one authenticating (upstream refuses the
    sign-in rather than adopt it), a group marked as federated and **absent from the table**
    (nothing feeds it any more), and a group **declared in the table without the label** (the
    controller leaves its members alone and merely logs it). A disabled federated account names the
    re-read that may have done it — and, in `oidc` without the API access, says that only a hand
    could have. Groups from the table that do not exist yet are listed without being blamed: each is
    born at the first sign-in of one of its members. An unreadable table silences those findings
    rather than reading as an empty one.
  - `o`: **invite** (see below), **close the sessions** (`kdt-identity-server revoke` in the
    controller pod: logs every machine out, the account stays entitled and can open a session
    again — cutting it off is `spec.disabled`), **disable / enable** (`spec.disabled`: the
    controller closes the sessions and the portal refuses the login, access in flight stops at the
    next renewal), **membership** (a picker:
    from an account it ticks its groups, from a group it ticks its accounts; on a group fed from the
    identity source the write lands and the source undoes it at the next re-read or sign-in, and the
    menu entry says so),
    **create** a user or a
    group, **copy the RBAC subject** as the controller publishes it. Both creations are offered from
    both worlds, and the view moves to the world of the object it just made and lands on it. On a
    cluster with no kdt-identity, `o` offers to **copy the install sequence**, prefilled with the
    current context and the kubeconfig's `server`; kdt installs nothing itself.

- **Argo CD** (`:argocd`, `:appsets`, `:appprojects`, `:argorepos`) — four worlds through `g`, `f`
  filters ALL / PROBLEMS.
  - *apps*: every `Application` with **both of its states side by side**, `sync` and `health`. A
    `sync: Unknown` says the controller could not build the desired state at all (an expired git
    credential, an unreachable Helm repository, a failing plugin): the `health` next to it was
    computed *before* the failure, so the view says so and dims it instead of showing it green. The
    `POLICY` column reads `syncPolicy.automated` as it behaves — `automated: { enabled: false }` is
    auto-sync declared and off, shown as `manual`. Then the project, the destination (the registered
    cluster's name, not its url), the revision, how many resources are out of sync, the last
    operation with its age, and the age of the last comparison.
  - The detail panel gives the diagnosis **before** the inventory: Argo conditions (`*Error` in red,
    `OrphanedResourceWarning` as information — it is a project setting), a failed operation with its
    message and retry count, a project that does not exist, a destination absent from the registered
    clusters, no comparison for more than three periods (`timeout.reconciliation` read from
    `argocd-cm`), and whether the cascade finalizer is present — that is, whether deleting the
    Application also deletes what it deployed. Then the resources not in their expected state, the
    history of deployed revisions, and the images.
  - *sets*: `ApplicationSet` with its generators, the Applications it actually generated (read
    through `ownerReferences`) and their state, `syncPolicy.applicationsSync`,
    `preserveResourcesOnDeletion`, `goTemplate`, and the controller's conditions.
  - *projects*: `AppProject` with its Application count, `sourceRepos` (a `*` shown as such),
    destinations, allowed/denied resource lists, sync windows, and the roles with a read/write
    distinction computed from the verb of each Casbin policy.
  - *repos*: repositories, credentials templates and clusters, which are not CRDs but `Secret`s
    labelled `argocd.argoproj.io/secret-type`. kdt decodes their **addressing** (url, name, type,
    project, scope) and infers the authentication method from which keys **exist** — no credential
    is read. The `USED` column counts the Applications referring to them.
  - Unrelated to any CRD: the top of the panel names the install (namespace discovered through
    `argocd-cm`, UI url, comparison period, component readiness) and reports Applications living
    outside the namespaces the controller honours (`application.namespaces`).
  - `r`: **refresh** and **hard refresh** (the `argocd.argoproj.io/refresh` annotation), **sync** and
    **sync + prune** (the `.operation` field, with no pinned revision: the controller resolves the
    Application's own `targetRevision`), and **terminate** while an operation is running. These are
    the writes the `argocd` CLI performs; kdt adds no privilege of its own.
- **Network** (`:services`, `:ingress`, `:netpol`) — three worlds through `g`: Services/Endpoints,
  Ingress/IngressClass, NetworkPolicies. Native policies are shown with their target, their
  `policyTypes` and the effect per direction: `Deny` (direction governed, no rule allows anything),
  `AllowAll` (empty `from`/`to`), `Selective` (explicit peers), `Unaffected` (direction not in
  `policyTypes`). Cilium and Calico CRDs are listed as they are, with no verdict.
  - An Ingress's `TLS` column names the Secret of each `spec.tls[]` entry, `(default)` for an
    entry without `secretName`. Each Secret is read (60 s cache, 15 s when missing) and coloured
    by what it holds: expiry of the `tls.crt` certificate, missing Secret, missing or unreadable
    `tls.crt` key, entry host outside the SANs. A Secret RBAC refuses to read stays grey, with no
    verdict. The Status panel details each entry; `s` opens the Secrets view on the first
    referenced Secret.
- **Hooks** (`:hooks`, `:conversion`, `:apiservice`) — three worlds through `g`, off one call: the
  admission webhooks, the CRDs in `spec.conversion.strategy: Webhook`, and the aggregated
  APIServices. What they share is the backing service, resolved down to its EndpointSlices: does the
  namespace exist, does the Service exist, does it carry a `ready` endpoint. A backend kdt could not
  query is said to be unchecked, never down.
  - An admission row is a **named webhook**, not a configuration: `failurePolicy`, `rules`,
    `timeoutSeconds` and `clientConfig` all live per entry, and that name is what the API server
    puts in `failed calling webhook "..."`. The generic gestures (`y`, `e`, `Ctrl-D`) act on the
    configuration holding it, and the detail panel says so.
  - Findings run from the write refusal (`failurePolicy=Fail` with a silent service) to the
    catch-all `*/*/*` rule with no system-namespace exclusion, the expired or absent `caBundle`, the
    `sideEffects` that forbids dry-run, and the hook governing the namespace its own service lives in.
  - Conversion world: the served versions, the storage one, and what an outage costs here —
    `kubectl get <cr>` fails, **reads included**.
  - APIServices world: only the aggregated ones (`spec.service` set) are listed, the local ones are
    counted; the `Available` condition carries the API server's own `reason`, verbatim.
  - `P` flips a webhook's `failurePolicy` (JSON patch with a `test` on its name, never a merge that
    would replace the array). Cluster-wide, so the gesture is armed before it runs: the menu note
    names the configuration, the entry, and what stops being refused.
- **Port-forward** (`f` on a Service, `F` or `:forward` for the list) — the tunnel is opened by kdt
  itself, with no `kubectl`: the form lists the Service ports, offers the same number as the local
  port (`0` takes any free one), `Enter` starts or stops. It listens on `127.0.0.1`, and the table's
  `FORWARD` column shows the local port (`→ :8080`, `+n` when there is more than one). The target is
  resolved through the EndpointSlices: the first **ready** endpoint, and the container port it
  declares (so a named `targetPort` is followed). What cannot be forwarded is named: `ExternalName`
  Service, non-TCP port, no endpoint, no ready endpoint. The `F` list gives the pod reached, the
  state, the connections open and served, and `d` stops one. The tunnels live inside the kdt
  process: they survive a change of view or namespace, and go away with it.
- **Storage** (`:storage`, `:pv`, `:snapshots`, `:attachments`) — four worlds through `g` (PVC →
  PV, SC → PV, VolumeSnapshotClass → VolumeSnapshot → VolumeSnapshotContent, node →
  VolumeAttachment), `t` nests parent/child, `f` keeps problems only (keeping the header of every
  row it keeps), `n`/`0` change namespace. Objects without a parent get their own header: PVs and
  snapshots whose class is missing, snapshot contents no VolumeSnapshot references. Detections:
  - claims and volumes: missing StorageClass, no default class (or two), `WaitForFirstConsumer`
    waiting on a pod, class with no provisioner, a `ProvisioningFailed` left by the provisioner
    (its message wins), `Released` PVs, `reclaimPolicy: Delete` surfaced on the PVC, `RWO` PVCs
    mounted by several pods;
  - snapshots (`snapshot.storage.k8s.io/v1` CRDs, their absence stated rather than treated as an
    error): snapshot error, not ready past 10 min, bound content missing (no longer restorable),
    unknown class, deleted source claim, orphan content (`Retain`: still at the provider),
    deletion held by a finalizer, several default classes for one driver, driver missing from the
    CSIDrivers, class labelled for velero;
  - attachments: ghost VolumeAttachment (deletion requested, PV gone, a finalizer waiting for a
    detach that can no longer happen — with `attached=true`, check the disk at the provider before
    removing the finalizer), attach or detach error, not attached past 5 min, missing node or PV, a
    node's attach slots full or at 80 % (counted against `CSINode.allocatable`).
- **Secrets / ConfigMaps** — inventories, with TLS certificate expiry and their consumers. Both
  views follow the session namespace scope (`:cm <ns>`, `n`/`0`) and then list that namespace only.
- **Diagnostic** (`D`) — a battery of checks: API health, version, nodes, system namespaces,
  `kube-system` pods, CoreDNS, CNI, validating and mutating webhooks, Rancher, failing pods, replica
  placement, PVs, storage, capacity, Flux, cert-manager, Kyverno, Velero, Reflector, Argo CD,
  kdt-identity, K8ssandra, RBAC, recent warnings. A module absent from the cluster is reported as
  Info. `r` re-runs, `p`/`P` export the PDF.
  - *Replica placement*: for every multi-replica Deployment and StatefulSet, how many live pods
    share a node. The gap is measured against the spread a balanced scheduler would have produced
    (`ceil(replicas / eligible nodes)`), so six replicas two per node report nothing; every replica
    on a single node while others were available is a `Danger`. Eligible nodes are those that are
    `Ready`, not cordoned, that satisfy the `nodeSelector` and whose taints are tolerated — a
    workload that had only one node to go to is not badly spread. The finding names what the
    template asked for: nothing, a `podAntiAffinity` that is only `preferred` (which the scheduler
    drops rather than leave a pod `Pending`), or a hard rule that one node carries several replicas
    despite. A hard rule with more replicas than eligible nodes is reported too: those pods will
    never be placed. Expression-based `nodeAffinity` is not evaluated, and unreadable nodes make it
    describe without judging.
  - *kdt-identity*: beyond the directory — accounts, groups, bindings, sessions — the step states
    what the deployment **hands out**, which no object carries. The `credentialMode` and the
    revocation window that goes with it, read from the right source: the lifetime of what is issued
    under `certificate` and `oidc`, `proxy.cacheTtl` under `proxy` — reading the token's TTL there
    would turn thirty seconds into seven days. Under `proxy` comes what the mode costs, and nothing
    else reports it: kdt-identity is then on the path of **every** `kubectl` run with a handed-out
    kubeconfig, so the portal's ready replicas carry a verdict — none ready is an error, and the
    chart's single replica a warning, since every upgrade takes `kubectl` away from everyone for the
    length of the swap. The address the kubeconfigs point at, the CA they pin if any, and how many
    are live complete the picture. Outside `proxy`, kubeconfig tokens still counted say the mode was
    changed under them: they open nothing any more.
- **Extract** (`X`) — full PDF report of the cluster state into `~/Downloads`.
- **AI** (`i`) — sends the current context to an OpenAI-compatible API; the answer is streamed (SSE)
  and rendered as it arrives. `L` re-runs it in the other language, `m` switches provider.

## Writing to the cluster

All navigation is **read-only**. The only writes are the ones a key explicitly triggers, and they go
through guardrails.

| Key | Write | Guardrails |
|---|---|---|
| `e` | Full `PUT`, locked on `resourceVersion` | **Before**: GitOps-owned object that the next reconcile will overwrite, spec held by a controller, `can-i update` denied, object being deleted, spec frozen after creation. **After**: every changed field classified *applied* / *ignored* / *rejected by the API* |
| `Ctrl-D` | `delete` with *background* propagation | GitOps ownership, GitOps entry point (Kustomization/HelmRelease/Application), `Namespace` and CRD (cascade), `ownerReferences`, system namespace, finalizers |
| `h` | Merge patch of two annotations | None |
| `o` (Nodes) | `spec.unschedulable` patch, then evictions | Full drain report before a single eviction |
| `r` / `z` | Reconcile, suspend, scale, restart, renew | Armed confirmation inside the menu |
| `Ctrl-R` | Delete an admission config, strip finalizers | Type the object's exact name |
| `r` (Argo CD) | The `argocd.argoproj.io/refresh` annotation, the `.operation` field, `status.operationState.phase` | Armed confirmation in the menu; prune is its own entry, never a checkbox |
| `o` (Rancher) | Create a `Token`, patch its `.ttl`, delete a `Token`, patch a `Setting` | Armed confirmation, then an entry whose unit is shown; refused on a downstream cluster; the issued secret is shown once and written nowhere |
| `o` (identity) | Create a `KdtUser` / `KdtGroup`, patch `spec.disabled`, JSON patch on `spec.members`, exec `kdt-identity-server invite` and `revoke` in the controller pod | Armed confirmation; membership is **always** a JSON patch (a merge patch would replace the array and drop the other members), and a removal is guarded by a `test` on the value; the invitation link and code are shown once and written nowhere |

**No warning blocks**, but **the default answer is no**: `Enter` and `Esc` both cancel, and only the
key that opened the pane moves towards the write. A ⛔ finding (`e`, `Ctrl-D`, drain) requires
**retyping the object's exact name** to override.

### Worth knowing

- **`e`** — editor picked in order: `$KDT_EDITOR`, `$KUBE_EDITOR`, `$VISUAL`, `$EDITOR`, else `vi`
  (arguments allowed: `KDT_EDITOR="nvim -u NONE"`). The temp file is `0600` (a `Secret` passes
  through it) and wiped when the pane closes. Invalid YAML or an API refusal sends you back to the
  editor with the buffer intact.
- **`h`** — sets `kdt.io/touched-at` (**millisecond** timestamp, and it matters: a patch that
  changes nothing doesn't bump `resourceVersion`, so it calls no webhook) and `kdt.io/touched-by`.
  Used to push an object back through admission: re-evaluate a Kyverno policy, wake a controller.
  **No confirmation** — in the events view, where the cursor follows the stream, freeze it (`s`)
  before touching; the status bar always names the object actually touched.
- **Targeting** — in the events view, `y`/`e`/`h`/`Ctrl-D` act on the object the **event is about**
  (its `involvedObject`), never on the Event. In Kyverno, a violation row targets the **offending
  resource**, a policy row targets the policy.
- **`E`** — shell into a pod: kdt **hands the terminal to `kubectl exec -it`** and takes it back
  afterwards, exactly as `e` hands it to `$EDITOR`. It is the only feature depending on an external
  binary, and a missing one is reported before the screen is given away.
- **Inviting (kdt-identity)** — `kdt-identity-server invite` needs the operator's own configuration
  and credential store: it only runs inside the controller pod. kdt locates that pod by its labels
  (`app.kubernetes.io/name=kdt-identity`, `component=controller`) rather than by the
  `<release>-controller` name, which `fullnameOverride` changes. The exec is **native** (the API's
  websocket, not `kubectl`) and the command is passed as argv: the image is `FROM scratch` and has
  neither a shell nor a `PATH`. The output is captured, never handed to the terminal — the link and
  the code would otherwise land in the scrollback and the tmux history, which is exactly what
  kdt-identity avoids elsewhere by never logging them.
  The link and the code appear in a modal overlay, once, and are **copied separately** (`l` and
  `c`): they are meant to travel through two different channels, the code by voice, and one
  clipboard holding both would undo that separation. If kdt could not recognise the two fields in
  the output, it shows that output as-is and offers only the whole-output copy (`y`) — it never
  announces a code it did not find. The validity is typed, prefilled with the server's own default
  (`72h`).
- **Closing the sessions (kdt-identity)** — `kdt-identity-server revoke <user>` goes through the
  same path for the same reason: the command needs the operator's own session store. Its output
  holds nothing secret and becomes the toast verbatim — how many sessions it closed, and within
  what window the access it did not close stops. kdt does not paraphrase it. The gesture logs
  machines out; it withdraws no entitlement, and the account can open a session again right away.
  Cutting someone off is `spec.disabled`.

## Configuration

Optional YAML file, looked up in order: `$KDT_CONFIG` (or `$KEV_CONFIG`),
`$XDG_CONFIG_HOME/kdt/config.yaml`, `~/.config/kdt/config.yaml`.

The file was JSON up to 2.9: a `config.json` found where `config.yaml` is expected is converted at
the first launch (same keys, same permissions) and set aside as `config.json.bak`. A `$KDT_CONFIG`
ending in `.json` is still read as JSON.

```yaml
language: en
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

`m` cycles through providers at runtime; the active one shows in the AI status bar (`[EN · openai]`).
The flat `openai_base_url` / `openai_api_key` / `openai_model` keys and the environment variables are
still supported as a `default` provider.

`context_window` is the model's window **in tokens**. When set, kdt bounds the prompt to fit: ~4096
tokens reserved for the answer, then the prompt is filled by priority (event and status first, logs,
then context), dropping the lowest-priority sections and saying so in the prompt. The value is never
sent to the API. Behind a multi-model proxy, declare the window of the **smallest** reachable model.

The `hide_top_panel` key remembers the last fold of the top pane (`²`): it is rewritten on its own
at every keypress, like `language`, and brings the interface back in the same state next session.

### Personal layer

`local/config.yaml`, next to the config file, is merged over it.

- Mappings merged key by key; `~` removes a key.
- Lists whose items all carry a `name` (`providers`, `jumps`, `secrets`) merged item by item; an
  item tagged `!remove` is removed. Other lists are replaced.
- An unreadable layer is ignored and reported; the main file is still read.
- Once the `local/` directory exists, `language` and `hide_top_panel` are written there.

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

`${NAME}` in a value takes the value of the environment variable `NAME`, failing that the one in
`secrets.env` next to the config file (`NAME=value` or `export NAME=value`, quotes optional, `#` at
the start of a line for a comment). Substitution happens on values already parsed: a variable never
brings YAML structure. `${NAME:-default}` makes a variable optional: `default` (empty for
`${NAME:-}`) when it is unset, never reported. `$${` gives a literal `${`; any other `$` stays as
is.

- A value made only of variables that are all unset counts as an absent key: a `user: ${ACCOUNT}`
  without `ACCOUNT` has the account asked, an empty `api_key` leaves the provider without a key.
- Unset variables are named on the startup screen and in the footer at startup, never a value.
- A `secrets.env` readable by other accounts is reported (`chmod 600`).
- `kdt init` adds to `secrets.env`, created as `600` when missing, a commented out `# export NAME=`
  line for each variable of the configuration (personal layer included) that is not there yet. Lines
  already there, commented out or not, are never changed. `--dry-run` shows without writing. The
  `variables` key of the config file gives the description written above each line, failing that the
  names of the entries that use it.

```yaml
providers:
  - name: openai
    base_url: https://api.openai.com/v1
    api_key: ${OPENAI_KEY}
variables:
  OPENAI_KEY: API key of the team's account
```

### Secrets

A value `secret:<source>:<reference>[#<field>]` is read by a **secret source** when first used (an
API key at the first request, a jump's account or password when the context is opened), kept in
memory for the life of the process, never written nor logged.

```yaml
secrets:
  - name: store
    template: my-store
    params: {addr: https://store.example}
providers:
  - name: openai
    api_key: secret:store:team/ai#openai
```

A source is a `kind: secrets` template (see "Templates"):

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

- `command` runs without a shell; its standard output, minus the final newline, is the value.
  `{{ref}}` and `{{field}}` are the two halves of the reference (`default_field` when it has no
  `#`), `{{reference}}` the whole reference.
- On failure, the message names the source, the reference and the last line of standard error,
  never standard output.
- `store` (optional) writes a value, received on standard input; `drop` (optional) deletes the
  entry. A source that has them can keep what is typed for a jump (`remember`).

A source can also declare what it expects from the person; all three keys are optional:

```yaml
secrets:
  session:
    check: [my-secret-tool, whoami]
    open: [my-secret-tool, login]
  asks:
    - label: my password
      read: [my-secret-tool, get, me]
      store: [my-secret-tool, put, me]
      drop: [my-secret-tool, delete, me]
  check: [my-secret-tool, ping]
```

- `session`: the login the source depends on. `open` is run on the terminal by `kdt login`, even when
  the session is good: doing nothing, or renewing, is up to the command.
- `asks`: the values without which the source reads nothing. `read` fails or returns nothing when the
  value is missing; `store` receives it on standard input; `drop` (optional) deletes it.
- `check`: does the source answer? Exit code 3 means the value asked for is refused: it is deleted and
  asked again, three attempts at most. Any other failure leaves it in place.

`kdt login` opens the sessions, asks for and keeps the missing values, checks each source, then reads
kdt's own kubeconfig again. It exits with `1` when something is not ready. When a context behind a
jump is opened, the window likewise asks for and keeps the values missing from the jump's sources, if
their session is good; `Enter` skips, and the server's question is then asked.

### Templates

A template is a `*.yaml` file in the `templates_dir` directory (default: `templates/` next to the
config file, `~/` accepted): a parameterised block of configuration, called by `template` and
`params`. Templates can be added there.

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

- `kind`: `jump` (body under `jump:`, the keys of a `jumps` entry) or `secrets` (body under
  `secrets:`, see "Secrets").
- `params`: `type` among `string`, `list`, `int`, `bool`; `default`, `required`. An unknown
  parameter, a required one missing, or one of the wrong type is an error.
- `{{param}}` is replaced by the value; a string in a list that names a `list` parameter gives one
  string per element (none for an empty list); a string that is only an integer or boolean
  `{{param}}` takes its type. `{{template_dir}}` is the template's directory, absolute.
- Keys written in the entry win over the template's.
- An entry whose template cannot be applied is reported, and the jump refuses to open.

Before reading a template, kdt checks that the directory and each file belong to you, are not symbolic links and are writable by nobody else. If `/etc/kdt/allowed_signers`
exists (owned by root, not writable by others), the directory must also sit in a git clone whose
`HEAD` is signed by an SSH key of that file (`ssh-keygen` `allowed_signers` format, checked with
`git verify-commit`), with no file modified, added or ignored. Otherwise no template is read, and
the reason is shown.

### kdt's own kubeconfig

The `kubeconfig` key gives kdt a kubeconfig of its own, read before the standard one (`KUBECONFIG`,
else `~/.kube/config`), which is never replaced.

```yaml
kubeconfig:
  source: secret:store:team/kube#kubeconfig
```

| Key | Role | Default |
|---|---|---|
| `path` | kdt's file, `~/` accepted; refused if it is the standard kubeconfig | `kubeconfig` next to the config file |
| `source` | `secret:` reference (see "Secrets") read again at every start: YAML or base64 | — |

- At startup the source is read, checked (at least one context) and written to `path` (600) if it
  changed. A source that cannot be read, or stays silent for 5 s, leaves the previous copy in use,
  with the reason on the startup screen and in the footer. Without a copy, kdt waits for the source.
- A context is looked up in kdt's file, then in the standard kubeconfig, and read entirely from the
  one that declares it: two users with the same name do not mix.
- Without `--context`, the context opened is the standard kubeconfig's current context, failing that
  the one of kdt's file.

### The `kdt-<context>` context

While kdt runs, the standard kubeconfig declares `kdt-<context>` and makes it the current context:
`kubectl get pods`, `helm`, `flux`… run from another terminal target the cluster on screen. The name
is in the banner (`kubectl kdt-prod-dc2`).

| `kube_context` | Effect |
|---|---|
| `current` (default) | `kdt-<context>` declared and current |
| `declared` | declared, current context unchanged (`kubectl --context kdt-<context>`) |
| `none` | nothing is written |

- **File**: the first of `KUBECONFIG` that exists, else `~/.kube/config`, created (600) when missing.
  It is rewritten under kubectl's `<file>.lock`; as with `kubectl config`, its comments are lost.
- **Content**: the original cluster is copied. The user is referenced when it comes from the standard
  kubeconfig; it is copied when it comes from kdt's file, and the kubeconfig is then closed to other
  accounts.
- **Ownership**: the entries carry a `kdt` extension (pid of the process) and kdt touches only those.
  A second instance on the same context takes `kdt-<context>-2`, and so on; a name already taken by an
  entry without that mark is left alone.
- **Removal**: on quitting, on `:ctx`, on `SIGTERM` and when the terminal closes; after a `kill -9`,
  the next time kdt writes. The previous current context is restored, unless another one was chosen
  meanwhile. With several instances, the last one opened wins, and each exit hands back to the
  previous one.
- The `kdt-…` contexts are not offered by `:ctx`.

### Jump hosts

A cluster that only a jump host can see keeps its kubeconfig entry: the `jumps` key says how to get
there. The first hop is a local command that opens a shell on the jump host (a bastion CLI, an
`ssh`…); the next ones are lines typed at each shell prompt. At the end of the chain kdt switches
the terminal to raw mode and runs `nc` to the API server there: the kube client goes through that
stream via a local SOCKS5 proxy, and the certificate is checked against the kubeconfig's name.

```yaml
jumps:
  - name: dc2
    contexts: [prod-dc2]
    command: [bastion-cli, connect, jump-01]
    then:
      - exec ssh -t -e none -l %u admin-02.dc2.example
```

| Key | Role | Default |
|---|---|---|
| `name` | Name of the jump, used in messages | — |
| `contexts` | Kubeconfig contexts reached through this jump (exact name) | `[]` |
| `command` | First hop: program and arguments, run in a pseudo-terminal; absent, the `then` lines are typed into a local `sh` (`escape` ignored) | local `sh` |
| `then` | Next hops: one line typed at each prompt, in order, `%u` = account | `[]` |
| `user` | Account that `%u` stands for in `then`; when absent it is asked once on the terminal | — |
| `encode` | Escape the upstream and decode it with `python3` on the last hop, instead of `connect` | `false` |
| `connect` | What opens the stream on the last hop; `%h`, `%p` = API server host and port | `nc %h %p` |
| `ready` | Regular expression of the shell prompt, matched on the last line | `[$#] ?$` |
| `prompt` | Regular expression of a question to ask (password, code) | password, passphrase, code |
| `expired` | Regular expression of a forced password change: the session stops on "password expired" instead of asking | `Current Password`, `(current) … password`, `password expired`, `New password:`… |
| `escape` | Escape character of the first hop's `ssh`, `none` if it has none | `~` |
| `open_timeout` | Time allowed to open a session, in seconds, typing excluded | `120` |
| `spare` | Sessions opened ahead of time, up to the final prompt | `2` |
| `max_sessions` | Sessions open at the same time | `12` |
| `alias` | `false`: no `kdt-<context>` for the contexts of this jump | `true` |
| `answers` | Answers taken from a secret: `match` (regular expression on the question), `secret`, `remember` (see **Answers**) | `[]` |
| `remember_user` | Reference where the typed account is kept, and read back when `user` is absent | — |
| `template`, `params` | Entry built from a `kind: jump` template (see "Templates") | — |

- **One session per connection**: a terminal carries a single stream, so each TCP connection of the
  client uses one. Spare sessions make a new connection immediate; they are reopened in the
  background as they get used.
- **Account**: a `%u` in a `then` line is replaced by `user` (a value or a `secret:` reference),
  failing that by the one kept under `remember_user`, failing that by an account asked once, in
  clear, in the opening window, before the first session; a typed account is written under
  `remember_user`. It only goes through if it has the shape of an account name (letters, digits,
  `. _ @ -`), and stays in memory like the answers. An unreadable reference has the account asked,
  with the reason.
- **Answers**: a question matched by `prompt` and by the `match` of an `answers` entry is filled
  from `secret`, failing that from `remember`, failing that asked; what is typed is written under
  `remember`. An answer followed by the same question is refused: it is not tried again, and a kept
  answer that is refused is deleted (the source's `drop`). An answer that already opened a session
  survives an isolated refusal: the session is tried again, and the answer is given up only at the
  third refusal in a row. An unreadable secret has the question
  asked, with the reason. A secret is never typed anywhere but in answer to a question: `then`
  holds none.
- **Questions**: a question matched by `prompt` (and the `%u` account) is asked in a kdt window,
  input hidden for a secret, when kdt starts or when the context is opened with `:ctx`; the window
  shows the hop being reached, never what the sessions print. The answer stays in memory for as long
  as kdt runs and answers the same questions of later sessions; a new question in the background
  fails the session, and the error carries the end of its output. `Esc` abandons, `r` retries after
  a failure.
- **Shell prompt**: `ready` recognises a prompt ending in `$` or `#`. For a decorated prompt over two
  lines, kdt types a probe (`printf` of a marker) as soon as the terminal goes quiet without asking
  anything: the marker coming back says the shell is listening.
- **ssh escape**: the first hop's `ssh` normally has a terminal, hence an active `~` escape; kdt
  doubles every `~` at the start of a line, the sequence ssh forwards as a single `~`. The hops in
  `then` must turn theirs off (`ssh -e none`): only one level is compensated.
- **`encode`**: a bastion CLI that drives its `ssh` through pexpect (to type the password) relays the
  terminal with `interact()`, which stops at the first `0x1d` byte it receives — a TLS stream sends
  one during its handshake, and the connection ends in `tls handshake eof`. With `encode: true`, kdt
  escapes the control bytes, `~` and `!` of the upstream, and a `python3` relay typed on the last
  hop decodes them before the API server; the downstream stays raw. The relay script is typed in clear
  between single quotes (`python3 -c '…'`), readable as is in the shell history and session audit of
  the last hop. `python3` is needed on the last hop, and its absence is named.
- **`connect`**: its first word is looked up with `command -v` on the last hop, and its absence is
  named. Without `nc`, `ncat %h %p` or `socat - TCP:%h:%p` will do.
- **`E`** (`kubectl exec`) goes through the same proxy, via `HTTPS_PROXY`; a `proxy-url` in the
  kubeconfig would take precedence for `kubectl`, and kdt ignores it for a jump context.

### Language

The whole UI is bilingual (panes, diagnostics, PDF reports, prompts). Selection order: the
`language` config key, then the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE` — `fr*`
gives French, anything else English), else French.

`L` switches at runtime, even inside a view, and rewrites **only the `language` key** of the config
file (everything else, comments and permissions included, is left alone). Kubernetes jargon stays in English on
both sides (`pod`, `node`, `taint`, `requests`…), as do column headers.

### Environment variables

| Variable | Role |
|---|---|
| `OPENAI_API_KEY` | AI API key |
| `OPENAI_BASE_URL` / `OPENAI_API_BASE` | OpenAI-compatible endpoint |
| `OPENAI_MODEL` | Model |
| `OPENAI_CONTEXT_WINDOW` | Context window of the `default` provider |
| `KDT_KUBECTL` | Binary used by `E` (default: `kubectl` from `PATH`) |
| `KDT_EXEC_SHELL` | Command passed to `sh -c` by `E` (default: `bash` if present, else `sh`) |
| `KDT_CONFIG` / `KEV_CONFIG` | Config file path |
| `KDT_LOG` / `KEV_LOG` | Log file path |
| `RUST_LOG` | Log filter (`warn` by default) |

## Security / privacy

- **Data sent to the AI**: `i` and `X` transmit the current cluster context — event message, **pod
  logs** (up to 200 lines), status, related resources, and the cluster frame: version and
  distribution, nodes (kubelet, runtime, OS, `providerID`), add-ons read from the served API groups,
  IngressClasses and StorageClasses, the object's owner chain and its manager (Flux, Argo CD, Helm). Logs may contain secrets: use trusted
  endpoints only. Only bookkeeping metadata is stripped, not application data.
- **Endpoint**: an `http://` `base_url` sends the key and the payload in the clear. Prefer `https://`
  or a local endpoint.
- **API key**: stored in clear text in the config file — `chmod 600`. It is never logged.
- **Cluster access**: read-only apart from the writes listed above, all of which the API refuses if
  the kubeconfig isn't allowed. Two shell-outs, both on demand: `$EDITOR` (`e`) and
  `kubectl exec -it` (`E`).
- **Jump hosts**: the `command` and the `then` lines are run as written. The local SOCKS5 proxy
  listens on `127.0.0.1` and requires a token drawn at startup, or any local process could use the
  jump; answers to questions only live in memory. The API server host is only typed into the
  remote shell if it has the shape of a host name or an address.
- **PDF rendering**: AI content is escaped before being evaluated as Typst markup, and code blocks
  go through `raw()` — no injection possible.

## The web interface (beta)

`kdt-web` serves the same views in a browser, backed by
[kdt-identity](https://github.com/agardenat/kdt-identity) for authentication. Twenty-two views
are live — events, namespaces, workloads, nodes, Flux, Argo CD, Velero, K8ssandra, capacity,
storage, Secrets/ConfigMaps, reflector, certificates, RBAC, Kyverno, vulnerabilities, identity,
Rancher, rancher-backup, network, hooks, diagnostic —
along with the five gestures that apply to any object: YAML, edit, touch, delete, AI analysis.

**The Argo CD view** carries the four worlds of `:argocd` / `:appsets` / `:appprojects` /
`:argorepos`: Applications, ApplicationSets, AppProjects, registered repositories and clusters
(labelled `Secret`s, which the row points at as such). Same columns and same verdicts as the TUI:
`sync Unknown` in red and its health greyed out, `automated.enabled: false` read as a manual policy.
The install — namespace discovered through `argocd-cm`, UI url, comparison period, honoured
namespaces, components — has its own line under the bar, and so do its findings. An Application's
menu carries the writes of `r`: refresh, hard refresh, sync, sync + prune, and terminate while an
operation runs; each one is confirmed, and the server re-reads the phase before a terminate.

**The Rancher Backup view** carries the three worlds of `:rancher-backup`: Backups, Restores,
ResourceSets, with the TUI's columns (`NAME TYPE SCHEDULE LAST NEXT KEEP STORAGE ENC STATE ALERT`
for Backups) and the same verdicts. The age of the last successful backup and the operator's state
sit in the bar, installation findings on their own line under it. A Backup's menu carries "backup
now" and "restore the last archive", each confirmed, with "cancel" focused; the server re-reads the
Backup, and its current spec and `status.filename` build the object — never a file name received
from the page. A recurring Backup's fold unfolds its archives on the PV, like `Space` in the TUI. It
only appears in the rail when the `resources.cattle.io` group is served, and has
no namespace scope: the three kinds are cluster-scoped.

**The K8ssandra view** carries the three worlds of `:k8ssandra` / `:medusa` / `:reaper`: the ring
(clusters, datacenters, nodes), Medusa backups (schedules and their runs, runs with no schedule,
catalogue, restores), operations (`nodetool` Jobs, Reaper, cass-operator and Medusa tasks). The
"data plane" group, datacenters on another context (no checkbox, no menu) and `CassandraTask`
progress are the same as in the TUI. The bar
shows the age of the last backup covering every node, and cluster-wide findings get their own line
below it. The top panel opens on demand what `l`, `m` and `S` open in the TUI: the log of the
container that explains the row (`cassandra` or `medusa`), a node's `tpstats`/`compactionstats`/
`netstats` and snapshots, a Reaper's repairs, a `nodetool` Job's output. A row's menu carries the
TUI writes: run a backup from a schedule, restore a complete backup (the backup name is typed again;
a restore stops the datacenter), Medusa and cass-operator tasks on a datacenter, `nodetool` on a
node. The server reads the row again before writing and the row builds the object; the `nodetool`
command is checked there against the same character list as the TUI.

**The Network view** carries the three worlds of the TUI network view: Services (and their
endpoints), Ingress (and their IngressClasses), policies. A checkbox lists the endpoints under their
Service or the Ingresses under their class, like `t`. The `ENDPOINTS` column shows `?` when the
EndpointSlices cannot be read, and `—` for an `ExternalName` Service. The `TLS` column and the
Ingress detail carry the state of each TLS Secret, and "show Secret" opens the Secrets view on it,
like `s`. Port-forwarding (`f`/`F`) stays TUI-only.

**The Nodes view** carries both screens of `:nodes`: the inventory — `INTERNAL-IP`, `READY`, roles, version, age,
the seven `CPU req/lim/use`, `MEM req/lim/use` and `DISK` rates and the alerts, `Cordoned` first — and the per-container usage of the selected node, with its six
quantities, its sizing findings (`noMemLim`, `cpuOver!!`, `OOMrisk`…), the user / system / total
tally and the node's disk as its kubelet reports it (`nodefs`, `imagefs`, inodes, and the pods
writing the most). The three gestures of the `o` menu are there: cordon and uncordon go straight through, while
the drain first shows its guard-rails — what would move, what would stay, which budgets will refuse
— then runs as a live stream. A severe finding asks for the node name to be typed again, and the
server replays the guard-rails right before it evicts.

**The Diagnostic view** runs the TUI's `D` sequence step by step: each one appears as "…" then
closes on its verdict, with the equivalent `kubectl` command and the same findings — those of
`kdt::diagnostic`, computed server-side. A refused step says **you** are not allowed to read it,
never that there is nothing there. A filter keeps `Warn` and `Err` only, and `i` sends the whole
diagnostic to the model, not one step.

**Every request carries the credential of the person signed in**: the apiserver sees their name and
groups, and the cluster's RBAC applies as-is. The pod's service account has no rights on any
resource, and the chart installs neither Role nor ClusterRole.

Two prerequisites, without which nobody can sign in: kdt-identity **1.1.0 or later**, which carries
the authorization flow — **1.5.0 or later** under `credentialMode: proxy`, which hands an
application its proxy access — and its chart's `webUrl` value set to the public address of kdt-web.

```bash
helm repo add kdt https://agardenat.github.io/helm-charts
helm repo update
```

The same repository carries `kdt/kdt-identity`.

```bash
helm upgrade --install kdt-web kdt/kdt-web -n kdt-web --create-namespace \
    --set webUrl=https://kdt.example.com \
    --set portalUrl=https://identity.example.com \
    --set clusterName=<cluster name> \
    --set ingress.enabled=true --set ingress.host=kdt.example.com
```

**AI analysis** — kdt's `i` — is offered in every view, on the row it targets: it sits in that
row's `☰` menu next to the other four gestures, and the answer streams into the bottom panel, in
place of the table. The prompt is
the TUI's, assembled server-side from what **your** credential could read — the object's status,
logs and events, and related objects.

Two ways to declare a provider, side by side:

- **from the deployment** — a JSON `[{"name": …, "base_url": …, "api_key": …, "model": …,
  "context_window": …}]`, the same shape as the `providers` array in kdt's config file. It goes into
  a Secret (`ai.providers`, or `ai.existingSecret` for one already in place) and is read from
  `KDT_WEB_AI_PROVIDERS`. **The key never leaves the pod**: the browser only learns its name, model
  and the host it reaches;
- **from the interface** — the ✨ button in the top bar opens the settings, where anyone declares
  their own endpoint and key. Those stay **in the browser** and travel with each analysis; the
  server does not keep them. `ai.allowCustom=false` (`KDT_WEB_AI_ALLOW_CUSTOM`) closes that door and
  offers only the deployment's providers.

An endpoint named by a browser makes the **pod** issue an outbound request: kdt-web requires `https`
and refuses loopback, private and link-local addresses. A name that resolves inside the cluster
would pass — that is the residual risk `allowCustom: false` removes.

**Under the portal's own host.** `webUrl` may carry a path, and kdt-web then serves itself below
it — routes, assets and cookie all stay there, with nothing else to declare:

```bash
helm upgrade --install kdt-web kdt/kdt-web -n kdt-web --create-namespace \
    --set webUrl=https://kdt.example.com/web \
    --set portalUrl=https://kdt.example.com \
    --set ingress.enabled=true --set ingress.host=kdt.example.com --set ingress.path=/web
```

One name to publish, one certificate. The chart refuses an `ingress.path` that is not `webUrl`'s.
Two Ingress resources sharing a host may need something from the controller — NGINX Ingress
Controller's *mergeable* resources, a `VirtualServer` elsewhere: that is settled on its side, not
in the chart.

Image: `ghcr.io/agardenat/kdt-web:<version>`. The chart refuses what could not work — a plaintext
`webUrl`, an ingress without TLS, a second replica — because the session cookie is `Secure` and
sessions live in the process's memory.

Design, split and trade-offs: [docs/kdt-web.md](docs/kdt-web.md).

## Development

```bash
cargo build --release                 # target/release/kdt
cargo build --release -p kdt-web      # the web server, the workspace's second binary
packaging/build-deb.sh                # → dist/kdt_<version>_amd64.deb
packaging/build-rpm.sh                # → dist/x86_64/kdt-<version>-1.x86_64.rpm
packaging/build-all.sh                # both
```

The repository is a workspace: the root package is `kdt`, the TUI, and `crates/web` is `kdt-web`,
which reuses the domain modules instead of copying their rules. The packaging scripts build the TUI
only; kdt-web ships as an image, whose recipe is the `Dockerfile` at the root, and its front-end
lives in `web/` (React, Vite, TypeScript — `npm run build`).

Release profile: `lto = thin`, `codegen-units = 1`, `panic = abort`, stripped symbols, `mimalloc`
allocator. A static musl target is configured (`target/x86_64-unknown-linux-musl`) and is what the
packages ship. The packaging scripts need no root, write into `dist/`, and read name and version
from `Cargo.toml`; they require `dpkg-deb` / `rpmbuild`.

Application logs: `$KDT_LOG`, `$XDG_STATE_HOME/kdt/kdt.log`, `~/.local/state/kdt/kdt.log`, else
`/tmp/kdt.log`. PDF reports: `~/Downloads/kdt-extract-<context>-<timestamp>.pdf`.

### Modules (`src/`)

| Module | Role |
|---|---|
| `main.rs` · `cli.rs` · `config.rs` | Bootstrap, arguments (clap), config file |
| `ui.rs` | ratatui TUI: modes, rendering, keyboard |
| `events.rs` · `nodefs.rs` | Event watcher, logs, status, nodes, usage, and a node's disk read from its kubelet |
| `pods.rs` · `svc.rs` · `configmaps.rs` | Workloads, Services/Ingress, ConfigMaps |
| `portfwd.rs` | Service port-forward (EndpointSlice resolution, local listener) |
| `flux.rs` · `repair.rs` | FluxCD (inventory, reconcile, tree) and the `Ctrl-R` unblock |
| `rbac.rs` · `secrets.rs` · `certmanager.rs` | Scored RBAC, Secrets/TLS, cert-manager chain |
| `kyverno.rs` · `reflector.rs` · `vulnerabilities.rs` | Kyverno, Reflector, CVEs |
| `velero.rs` | Velero: backups, schedules (cron evaluated), restores, locations |
| `rancherbackup.rs` | rancher-backup: Backups (failure read on `Reconciling`, missed runs), Restores, ResourceSets |
| `argocd.rs` | Argo CD: Applications, ApplicationSets, AppProjects, repositories and clusters |
| `rancher.rs` | Rancher: accounts and their real identities, bindings, projects, tokens and TTL settings |
| `identity.rs` | kdt-identity: local accounts and groups, invitation by exec into the controller pod |
| `k8ssandra.rs` · `mgmtapi.rs` · `nodetool.rs` | K8ssandra/Medusa/Reaper, the Cassandra management API through the apiserver proxy, and `nodetool` run as a Job |
| `storage.rs` | PVC / PV / StorageClass and their diagnostic rules |
| `csi.rs` | CSI snapshots and VolumeAttachments, per-node attach slots |
| `yaml.rs` · `edit.rs` · `delete.rs` · `touch.rs` | YAML, edit, delete, touch |
| `diagnostic.rs` · `spread.rs` · `extract.rs` · `pdf.rs` | Diagnostic, replica placement, extraction, Typst rendering |
| `enrich.rs` · `ai.rs` | Context related to an event, OpenAI client |
| `jump.rs` | Jump hosts: pseudo-terminal sessions, token-protected local SOCKS5 proxy |
| `secretref.rs` · `login.rs` · `init.rs` | `secret:` references and their sources, `kdt login`, `kdt init` |
| `lang.rs` · `clip.rs` | FR/EN string table, OSC 52 clipboard |

Stack: Rust 2021 · `kube` 3.1 (rustls, socks5) · `k8s-openapi` 0.27 · `ratatui` 0.30 · `tokio` ·
`reqwest` · `typst` 0.14.

## License

[Apache 2.0](LICENSE).
