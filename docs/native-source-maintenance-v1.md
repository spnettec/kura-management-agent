# Native source maintenance v1 — narrow candidate

## Java bridge upgrade on an unchanged Core

An initialized, unbound Agent with its remote channel off can upgrade its Java
bridge while its paired Core stays installed and stopped. Use the original
initialization ID, a maintenance ID and the reviewed hash of the private
Root-owned mode-0600 Agent archive.

```sh
/usr/sbin/kura-agent-setup prepare-unbound-java-bridge-update \
  --initialization-id "$initialization_id" --request-id "$maintenance_id" \
  --package "$agent_deb" --sha256 "$agent_sha256"
```

Package admission and completion verify the same Root and boot, installed Core
version, loader, vendor unit and last Main start time. The new archive keeps the
bridge's loader protocol and fixed identity. Its exact prior and incoming
bridge digests are recorded in the immutable source history. Use the usual
source-update status command with the original IDs to inspect the outcome.

## Paired Core and Networking upgrade with an existing local peer

The Root setup command can carry an existing schema 2 local authorization to two
newer companion packages. It accepts the reviewed legacy Networking drop-in
when migrating to the capability-free drop-in, and accepts subsequent upgrades
that retain the exact capability-free drop-in. A subsequent upgrade can keep
the identical Core unit. Core capabilities cannot expand. The
installed Agent must already support the operation. It retains the original
Agent identity, Java adapter, Core loader, UID/GID, membership, AES credential and
authorization receipt. It requires stopped Main and Native Agent units and the
same Root and boot. Without enrollment options it accepts the empty, unbound
profile with its remote channel off.
When a read-only material authorization already exists, also pass
`--preserve-material-authorization "$material_authorization_id"` with the
original grant ID. Stop and drain both enrollment sockets before preparation.
The original material grant, private relay grant and receipts retain their
bytes and file identities.

For an unbound gateway that already has a local remote-switch grant, pass
`--preserve-remote-switch-authorization "$remote_switch_authorization_id"`
with the original grant ID. Its publication must be complete and the remote
channel must be OFF. The intent pins the original grant and receipts along
with the unbound runtime state.

Prepare with the original initialization ID, one maintenance ID, and the
reviewed SHA-256 of each protected Root-owned mode-0600 archive.

```sh
/usr/sbin/kura-agent-setup prepare-kura-companion-update \
  --initialization-id "$initialization_id" --request-id "$maintenance_id" \
  --core-package "$core_deb" --core-sha256 "$core_sha256" \
  --networking-package "$networking_deb" --networking-sha256 "$networking_sha256"
```

For a gateway with a complete first binding, add both
`--preserve-material-authorization "$material_authorization_id"` and
`--preserve-enrollment "$enrollment_request_id"`. The latter is the original
Core enrollment request UUID from the identity receipt. Turn the remote channel
off through its existing control flow before stopping the services. The
controller checks the retained Core and Agent certificate/key material and
reads an authenticated copy of the existing SQLite database and any WAL with
the exact installed agent inspector. The intent pins both inventories before
upgrading. The same inventories must match when completing maintenance. The
original remote-switch and transport proofs are retained when present. An
unresolved execution remains in its original record and is never dispatched
by this command. Pending or replacement enrollment and configuration-write
authority still require their existing maintenance or recovery procedure.

The enrolled path requires an incoming Core that can hand off the original
`data/` directory in the same physical release home. Core atomically exchanges
it with the empty incoming directory and publishes a signed record bound to
the original directory, Root, boot and incoming maintainer. Completion
accepts the recorded ctime from the exchange while requiring the original
inode, all other directory fields and every descendant fingerprint.
Older Core packages that copy the directory are refused before preparation.

The durable intent pins both installed and incoming versions, archive checksums,
maintainer scripts and the expected Main and drop-in. The pending intent guards
Native startup. Configure Core first, followed by Networking under their normal
package-manager workflows. Use `source-update-status` with the same IDs after an
interruption to inspect the pending or published record. Review actual dpkg state
before continuing either package operation. Once both packages are configured,
use `complete-source-update` with the same IDs. Completion authenticates the
installed pair and publishes the two new fingerprints alongside the original
authorization history. Starting either unit remains an explicit operation.

## Retained removal of an unbound Agent with a local Kura peer

Keep Main, Agent and the enrollment sockets stopped. Disable Agent and both
socket units. Keep the remote channel OFF and retain the installed Agent deb
with its original SHA-256. Run preparation with the original initialization ID
and the one maintenance UUID for this removal.

```sh
/usr/sbin/kura-agent-setup prepare-retained-local-peer-removal \
  --initialization-id "$initialization_id" --request-id "$maintenance_id" \
  --package "$installed_agent_deb" --sha256 "$installed_agent_sha256"
```

Preparation requires the paired Core and its original local peer. It pins
any existing local material and remote-switch authorizations, their receipts
and the unbound runtime inventory. Use ordinary dpkg remove or purge, then
unpack and configure the same archive. Use `retained-removal-status` with the
original IDs after the Agent tools are reinstalled. For a different Agent
release, finish the original reinstall and use paired source maintenance.
Existing enrollment or business records use their corresponding retained
maintenance entry point.

## 2026-11-18 same-E retained business installation

The explicit retained-business action has now completed one same-E installed
upgrade under original source requestb479b232…. Seventy-two stopped assets and
the original encrypted business record were exact; explicit starts and a new
acknowledged ON purpose restored the original identity/channel. Current Native
is29323/UID997/cap0/NNP1, Core29609 retains its11/13caps/NNP0 obligation. The
installation baseline had no WAL; unresolved/nonempty-WAL installation and the
full matrix remain pending. See the updated
[business maintenance contract](native-retained-business-source-v1.md).

## 2026-11-18 retained encrypted business candidate

The explicit retained-business path and mandatory original initialization ID
for public source commands are documented in
[retained business source maintenance](native-retained-business-source-v1.md).
Its Root/crypto/read-only checks pass in the stated scopes. Actual same-E
business source upgrade and the full GUI/provider/platform matrix remain pending.
The earlier empty-business subsets below keep their original restrictions.

## 2026-11-18 retained first identity: same-E installed subset

Codefd771f1/81c1e9b adds a separate
prepare-enrolled-material-kura-source-update action. It requires the original
local/material authorities, stopped Core/native and inactive/drained sockets,
remote OFF, empty business tables and one complete first identity. Ordinary,
initial-material and local-only actions keep refusing real enrollment data.
It never creates a CSR, completes an identity, changes permission scope, repairs
ownership, removes candidates or reinitializes a runtime. Renewal/multiple/
legacy/business/UNKNOWN state needs its separate reviewed flow.

The read-only inventory binds the original Core context, one CSR/stage, native
pointer/candidate/completion receipts and their independently copied files.
Exact fields/types, modes/owners/links, unknown files, original hashes, matching
key/public key/CSR/certificate subject and expiry are checked. OpenSSL receives
private input on stdin with a fixed sanitized environment and only public output.
Snapshots include all retained bytes and recorded inode/owner/group/mode/link/
size/mtime/ctime. The original summary and complete snapshot digest enter the
immutable source intent/result. Dropped summaries or changed pending intent
refuse admission/publication. Source completion remains tied to its original ID;
original local/material proofs are not rewritten. The controller's actual setup
lock now returns BUSY immediately without entering profile checks.

Python227:225 pass/2 historical exported fixtures excluded, including17 new
retained-state methods. The earlier210/10/226 selections overlap. Tests cover
pending/partial/multiple states, unsafe files, key/receipt/context drift, wrong
endpoint/expiry, remote ON/WAL/writer refusal, interrupted original publication,
lost summary and changed source intent. These are isolated Linux filesystem/
crypto/controller fixtures, not the full running fault matrix. Read-only same-E
candidate inspection separately matched32 original files before maintenance.

Fresh Git source built81c1e9b package0.1.0~native202611171614.81c1e9b-1,
SHA c5744ad706291f1c238b8e9e1de0f0f90f46baa46ce696c53dc6370bf1b0a22d,
source manifest0ce25b5d…9de9da. The unchanged protocol was freshly repackaged
from its declared Git commit1c5842a; protocol/workspace manifest/lock match current
Git and checksum61163caf…e70c2. It remains locally supplied, not formally
published. The unchanged bridge3e0a432a…a5eb9 came read-only from current paired
E runtime, not an old intermediate. Locked/offline release ELF334a3fb8…53877c
and unit1a1579c7…736ca stay unchanged; four generated controls compile.

Initial transport was refused by OCI argument size before Python started; the
following readonly probe found no staged helper. Failure receipts remain. Folder
absence and unchanged Main PIDs were confirmed, then the same source operation
df26b4ab-9b0a-434f-a8d3-1168cc63f954 continued using a bounded stdin header and
binary stream. It prepared and installed once, APPLIED without auto-start.
All56 stopped retained assets, original20 identity files/Core6/local proof7/
material proof5 and key/recovery/NM processes are exact. Original CSR7c3361b3…,
candidate42e96468… and identity receipt SHAcdbe13d4…ddfe4e remain unchanged;
original init/peer/material authorities stay APPLIED/READY. Only code bindings
advance: native identity2ab18274…a2ede0, relay pair9e624dd7…e7dc and operational
grant eaa87820…013bd, with every permission/UID/path/UUID unchanged.

Explicit starts restore native12359/ticks19860202 UID/GID997/groups996,997,
five cap sets0/NNP1/NRestarts0; Core12644/ticks19860220 retains11/13 caps/NNP0
obligation. Key4714/recovery4640/NM4668 keep their original identities. All20
identity files/32 inspected materials and selected original private files are
exact after startup. agent/kura=true, native7 business tables and Root operations/
startups0, remote revision148047bd… unchanged/OFF. Current-password GWT relogin
and original scoped CSR/binding read succeed; total CSR/stage/bind/registration
dispatches remain1 each, page errors0. No source-publication fault was injected
in E; that interruption remains fixture-only evidence.

At16:18 UTC original3/private38/data6/processes7, personal25, reserved C9/processes/
counts and D29/Main3135 remain exact;18 repos clean before documentation and full
frozen12 ledger hash unchanged. See console retained-enrollment-source-checkpoint.json
and retained-enrollment-source-review-20261118.md. Next: independent native Root
remote-switch authority and product UI, actual mTLS/heartbeat/readonly task,
retained renewal/business/UNKNOWN/legacy migration, typed brokers/Core caps and
the complete six-component/provider/launcher/install/upgrade/remove/purge/restore/
R017/resource/platform matrix. All12 parents stay internal pending; only original3
external boundaries remain deferred. No old UNKNOWN/new ID/foreign-Root query,
reserved C change, closed key/900s replay, active runtime cleanup, push or JDK27.

## Historical empty-profile subset

2026-11-17. Source/filesystem/command checks and the same-fixture installed
upgrade/native Main subset below pass. Full mode/platform/GUI acceptance remains pending.
This is code-only maintenance for the proven empty, unbound native profile, not
legacy migration, general state recovery, or completed R017 GUI delivery.

The first installed native candidate retains its original failed pre-start in
case E. systemd's `+` executes a Root helper but leaves TemporaryFileSystem mounts
in effect. A separate readonly diagnostic passed with fixed
`nsenter --mount=/proc/1/ns/mnt --root=/proc/1/root --wd=/` around the existing
Root inspector. The candidate unit now applies this context to that one command.
Main keeps its dedicated identity, empty capability sets, NNP and filesystem masks.
All paths/commands are fixed; no caller-chosen PID, namespace or command is used.

`prepare-source-update --request-id ORIGINAL_UUID --package ROOT_PRIVATE_DEB
--sha256 REVIEWED_SHA256` is a Root backend operation. It first requires current
exact code/unit/source pairing, inactive original profiles, initial disabled
configuration, exactly the original three state files, the original generation
and zero rows in the seven business tables. Only observed empty Root0755 legacy
mountpoints are recognized; real legacy data, credentials/grants and other state
require their separate maintenance flow. The DB/plan key/init receipt/continuity
fingerprints are captured without resetting or adopting anything.

Incoming archives must have exactly the 23 code/doc/metadata payloads and four
paired maintainer scripts, Root ancestors/files and exact modes. Configuration,
state, symlinks, extra control hooks or data paths are refused before dpkg.
Native/public/publisher metadata and every mapped source are checked; the Java
adapter and Core loader metadata must retain their exact existing pair. Each
maintainer body and lifecycle is authenticated against its source manifest.
Embedding uses the actual top-level AST main guard; a matching string inside a
source literal does not truncate privileged code.

The controller takes the package-manager frontend/backend locks, rechecks current
source/data, then publishes the original global intent before per-operation
records. A fixed runtime mask blocks agent starts. The exact previous installed
prerm is authenticated and retained privately before an atomic replacement with
the incoming paired guard. This explicit bootstrap is needed because the first
unreleased native candidate refused every initialized profile in its old prerm.
It does not hide data or bypass an UNKNOWN business guard. A controller verified
from the incoming cohort is required to bootstrap that first candidate; its old
installed wrapper does not provide the new action. This backend is not the
finished graphical maintenance workflow.

Some native releases also carried an unused legacy NM package assignment in the
maintainer header. The installed version, binary digest and bridge digest must
all match that assignment before the reviewed maintenance controller can accept
the old script. Newly built native packages use only the native package header.
If the installed controller refuses the historical header, verify the incoming
archive against its independently reviewed SHA-256, extract its controller and
adjacent `setup.py` to a Root-private staging directory, and use that cohort's
`/usr/bin/python3 -I /path/to/runtime_setup.py prepare-source-update` entry
with the original initialization UUID and reviewed archive. The installed
controller, maintainer scripts and state remain in place until the usual
maintenance checks have admitted the original transaction.

Native prerm/preinst accept only the pending original source pair, matching target
version and exact unchanged state. Postinst verifies all installed incoming code
and data again, then publishes new public code pins plus a separate immutable
source-pair result/current pointer. Only the three code pins may change; UID/GIDs,
paths and authority stay exact. The historical initialization receipt is never
rewritten. Every later startup validates the entire bounded source-pair chain
back to that original receipt. Interrupted publication preserves the original
intent and only missing, independently proven local publication steps can resume;
it does not resend tasks, initialize again or start units. Missing history or a
lost pending marker with incomplete records blocks startup and another ID.

The narrow operation refuses bound/running/business-bearing profiles and leaves
full native/legacy upgrades, UNKNOWN migrations, credential continuity, general
backup/restore, removal/purge and GUI authorization/activation internal pending.
It does not repair the unchanged Root-agent isolation defect in older live scenes.
The complete six-component/provider/launcher/platform matrix and twelve frozen
parents remain open; only the original three external deferred groups apply.

Current checks: expanded Python158 total,156 pass and2 explicitly excluded old
export fixtures. Eleven source-maintenance methods cover previous/incoming
maintainer authenticity, code/data boundaries, original admission/publication,
interruption/resume, lost marker/history, wrong pair/version/mask and a real busy
package-manager lock. Counts overlap earlier selections. Actual first native
Main and its namespace subset subsequently passed in the retained case E.

## Same original case E acceptance

Code `e06139b` produced package `0.1.0~native20261117.e06139b-1`, SHA256
`a478cb78f8ddf795467b5847e37c72942c419c14eda4297d719a8e24ccb2fea1`.
231 exported source files were checked; all201 Rust build inputs were unchanged,
and an actual fresh release build reproduced ELF `f6d0920f…72a1`.
The four generated maintainer scripts compile.

Original source operation `26ea376c-81ff-4cdd-b8b9-3ebfcc7c4105` prepared once in
the existing `a60111a6…44414` environment. The new Root controller was copied from
and checked against the incoming package before bootstrapping its old installed
prerm. Readonly preflight authenticated both complete script cohorts, Java/loader
pair and six original inputs. Preparation masked the inactive unit; the one dpkg
dispatch admitted that same pair, upgraded in place and published the immutable
history. Original status is APPLIED/unitStarted=false; mask/pending are gone.
DB, key, marker, original init receipt, env and continuity fingerprints remain
exact. Initialization `24560864-f974-46aa-940a-0a97ad926118` is still APPLIED/READY;
it was not replayed or rewritten. The original pre-start failure stays recorded.

The original first-start purpose then continued after the paired fix. Main795/
ticks18465663 is active, NRestarts0, UID/GID997 with groups996/997, all five
capability sets zero and NNP1. Local `agent.status` reports available; Kura is
absent and no identity/channel is bound. This started before Java was installed,
so Java/Core were not dependencies of standalone agent startup.

Public synthetic probes in the actual Main mount namespace, using its exact
UID/GID, cap0/NNP1 and legitimate reader group, cannot read a Root0600 public file
directly (hidden), through a UID0/cap0/NNP1 peer's process root (EACCES), or connect
to a Root0600 public-only socket (EACCES). Private env/admin paths stay hidden.
The Root public positive control succeeds; owned workers/files are removed. No
real Core key/HMAC, business CSR or old command is opened/sent. Core itself is
not installed here, so this is not actual Core key/provider or OSGi acceptance.

OpenJDK21.0.13 was installed only afterward in this new fixture for the actual
packaged Java policy probe. A freshly compiled Java21 test probe loads the
installed adapter JAR as UID65534/cap0 with the control group: it accepts the real
UID997/native-group server and rejects a conflicting Root property. No business
frame or Kura registration is sent. A Docker archive-copy attempt into /run failed
before execution; the same test intent used checked public file bytes via exec,
with the failure preserved. Main PID/ticks/capabilities remain unchanged.

Runtime creates its own disabled remote record, empty network/firewall/recovery
directories and zero-byte locks; all seven business tables remain zero and the
original native generation remains1. These observed runtime assets need a typed
continuity/maintenance inventory before general upgrades. This first operation
was deliberately limited to the pre-run empty state; do not relax it or delete
runtime files to pass another source update. Complete retained upgrade, Root
authorization/delegation, Core/OSGi, provider/launcher/resource/platform and GUI
rows remain internal pending.

## Initial runtime inventory increment

The source controller now recognizes the exact owned assets traced to native
`Remote::open`, `Network::open`, recovery/firewall constructors and system-change
guard. It permits the original disabled `installation` remote decision with its
canonical revision, known empty directories, zero-byte original locks, empty WAL
and bounded original SHM. All files/directories require the exact native UID/GID,
private modes, regular/single-link files and no unreviewed paths. Directory and
file byte/metadata fingerprints are retained across source publication. Existing
runtime writer locks must be independently available; no lock is recreated.

A missing remote decision alongside runtime evidence is a recovery condition.
Nonempty WAL is refused before the immutable main-database read; empty main DB
must never conceal a WAL containing unknown work. Existing recovery receipts,
network journals, changed/enabled decisions, bound credentials or other state
stay outside this narrow inventory. Nothing is deleted, adopted, chmod/chowned
or regenerated to obtain admission. This is not general running/bound maintenance
or a complete state-loss/recovery guarantee.

Expanded Python163 total:161 pass,2 historical export fixtures excluded. Five new
methods cover unchanged initial-runtime source publication, nonempty WAL refusal,
missing original decision, real recovery/changed decision refusal and an actual
orphan writer flock. These overlap earlier checks. This increment is not yet
installed in case E at the time of its source commit; the already running E
retains package e06139b/Main795 while the next paired cohort is prepared.

## Same-runtime inventory acceptance and uninstalled Core loader pairing

Package `0.1.0~native20261117.fb6e0d7-1`, SHA256
`d0512e1ad90186d901127d15dc5eb5cc15ef13e68a52031fba5814cc356ea098`,
was installed in the same case E after one explicit stop of Main795. Original
source operation `a0365464-e8be-4b84-ae58-66b75e170deb` prepared/dispatched
once and is APPLIED. All16 stopped assets retain their byte/recorded metadata
fingerprints, including directories, disabled remote revision and existing locks.
Normal database shutdown removed its SQLite auxiliaries before the stopped
baseline; no maintenance code deleted or repaired them. Both earlier source and
initialization originals remain APPLIED; init readiness is READY. The installer
left the unit stopped. Explicit start produced Main1344/startTicks18631684,
UID/GID997, groups996/997, all five cap sets0, NNP1, NRestarts0; original env,
init receipt, native marker, plan key and remote record remain exact. Core absent,
remote disabled, no business command or credential work was replayed.

Core's old optional loader recognizes only package-v1 and skips native package-v2.
The Core increment accepts exactly one valid Root v1 or v2 marker, refuses an
ambiguous/dangling/invalid marker and retains exact loader/JAR/metadata pairing.
For v2 it also requires Root group and0644 marker/metadata/JAR. Core remains
independent if the optional pair is unavailable. Ten disposable Linux loader
checks pass, with filesystem/classpath fixtures explicitly not OSGi acceptance.

A separate `prepare-uninstalled-core-loader-update` action is added to the
native Root source controller. It can change only the Core loader digest in the
otherwise identical Java bridge metadata, retaining the exact JAR and its
identity. It requires absent Core package/residual status, absent Core units,
absent installed/archived Kura directories and absent key/recovery state; only a
known empty Root0755 /etc/kura mountpoint is admitted. The checks repeat under
package-manager locks, at old-package admission and incoming publication. An
ordinary source action still refuses Java/Core pair changes. An installed Core
requires a separate joint cohort flow; it is never repinned by this action.

The Root original intent and immutable result retain both loader pairs. Source
history verifies the current bridge against that transition while retaining the
original initialization and its authority. A Core appearing after preparation
blocks admission/publication, preserves the original UNKNOWN and all data. This
new action has not yet been installed or dispatched at this documentation point.

Final combined Python selection:168 methods,166 pass and2 historical export fixtures
excluded. Five new source-method cases exercise explicit action/absence, package
residue/units, immutable transition history, Core appearing between stages and
unchanged adapter identity. Earlier metadata-buffer and filesystem-fixture unit
probe failures remain retained. Counts overlap prior selections.

## Actual loader transition and current Core combination

The separate original `a06216e8-949a-4d83-9a18-cf4933698bb4` prepared/dispatched
once in E and is APPLIED. Package `0.1.0~native20261117.2b2ed3c-1` SHA256
`5abe5411cec7eb4dbd72ab419ae7b57819120226dcd0920f6717131e77269982`,
source manifest `6fdb31f39c5af0f08b296b680f1ad627cd17b5add406dccaff87824860bed33d`.
Java JAR remains3e0a432a…a5eb9; loader pin becomes
`547a54ef690cb38f4895bfd659883c32a0003addb53bd633a236daffc706b033`.
All16 stopped assets and five original private files remain exact; original
initialization/source history is APPLIED/READY. The installer did not start the
unit; explicit start produced Main1562/startTicks18708735, UID/GID997,
groups996/997, all five cap sets0, NNP1, NRestarts0. Dpkg's downgrade warning is
retained: these WIP hash suffixes sort lexically, not chronologically. This is an
explicit reviewed empty-state code transition, not a formal monotonic release
or general downgrade/migration acceptance; future candidate versions need a
monotonic timestamp before the hash.

Current Core50855bc was built from a detached Git checkpoint. The initial tar
export build could not supply Git metadata and failed before packaging; that
failure remains. Fresh current Core Java artifacts were built without touching
active targets; only loader/test files differ from their compiled source cohort.
The actual Core package version is6.0.0~git202611171018.50855bc-1; its filename
uses the explicit native version, so the control version is authoritative.
Package SHA2561dcda2d3d5e8beda60f21d088a6056a8d02b97130c846689c8b8b3b0835faacf;
233 archived JARs and loader are Root-owned without group/other write, and all
four shell controls parse. The host archive-copy preserved501:20 ownership;
its attempted correction timed out and the unchanged original copy is retained.
A direct reviewed stream created a separate Root600 canonical package under the
same original install intent; no runtime data was chowned/adopted.

First Core install/start succeeded alongside the unchanged native Main. Core
Main4976/startTicks18777309 is UID996/GID989 with its existing11 ambient/13
bounding capabilities and NNP0 obligation still open. Root key Main4714 and
recovery Main4640 retain cap0/NNP1; six initial Core private files and five native
originals remain exact. Root operations/startups remain0. NM starts with Core;
no NM/cloud-init/physical takeover is established. The native adapter is present
in the actual /proc/4976/root/tmp/.kura generated config, not the packaged
framework template. Bundle216 and DS53 are ACTIVE, with ConfigurationService,
revision and CryptoService bindings; this is actual OSGi acceptance of this
subset. The initial bare telnet probes did not complete negotiation; a real
client and the existing bounded negotiation helper established the actual result.

Local native status remains agentAvailable=true/kuraAvailable=false: Kura has
not received the explicit UID/control-group grant. No CSR, material/relay grant,
remote activation or old key acceptance was dispatched. Root loader repinning
now refuses the installed Core. Continue its typed local grant, material/channel
and privileged brokers, general retained/joint upgrades and R017/full matrix.

## Typed local Kura peer increment, not yet deployed

The fixed Root CLI authorize-kura-peer accepts only the original UUID. It resolves
packaged kurad, distinct native/Core UID and primary groups, installed Core status,
exact Root unit without unknown drop-ins, loader/JAR metadata and original native
identity/initialization. Both daemons must be explicitly stopped. This primitive
admits only the same initial unbound native state, with remote/channel flags0.
It adds kurad to the fixed native control group and changes only AGENT_KURA_UID
in the Root environment. It does not start a unit or write credentials.

The Root global intent precedes per-operation records and the one fixed gpasswd
dispatch. Repeated authorize only reads original status. A lost reply is UNKNOWN;
complete-kura-peer never calls gpasswd, and can publish only after independently
observing the exact intended membership and unchanged original state/source.
Original env, incoming env, state, Core pairing and initialization are retained.
Result/current pointer/public grant/final publication receipt precede clearing the
pending marker. Lost pending/history refuses startup/new IDs; publication resumes
only known missing/identical files under the same original UUID. Closed publication
fate remains APPLIED with currentReadiness=REFUSED on current drift or lost current
pointer. An unacknowledged partial publication remains UNKNOWN.

Runtime Root inspection checks current OS account/group, Core pairing and immutable
proof. Rust independently requires the Root0644 fixed public grant for a real Kura
UID, matching native identity hash, exact UID/control group, original initialization,
Core unit and Java/loader metadata; unbound MAX UID cannot bypass a retained grant.
Strict JSON rejects duplicate/unknown/noninteger authority, Root/native UID aliases
and inconsistent hashes. Native cap0/NNP1 and exact Core/GWT Root peers remain.
Ordinary source updates refuse an authorized peer until its joint flow exists.

Combined Python177 methods:175 pass,2 historical export fixtures excluded; nine
local authorization methods cover lost dispatch replies/publication/pointers,
changed state/source/membership, Root/native alias, custom unit/running Core and
historical fate/readiness. A later focused nine-method check covers unavailable
systemd inspection. Rust identity5, native continuity1 and enrollment/renewal30
ordinary checks pass;4 privileged interoperability cases are explicitly unexecuted.
Counts overlap prior selections. These are filesystem/model checks at this point;
actual native package/Root authorization/registered bridge acceptance remains next.

## Actual local Kura peer acceptance

Code d50ac967c2d4e3a761c532e8ecf1af64db772d08 was exported self-contained and
freshly built with locked offline Rust1.95 in47.60s. Native package
0.1.0~native202611171341.d50ac96-1 SHA256
9ec93dd11d94361fb8e7293d2e75a42ecaa0d642de3b6fdfba4243f1e55a1c2c,
ELF0eaa860538eb07b737f1b3a0ca5d773e2bb53fdcb358276b2040ea38e5350942,
source7e4cd09d4be0efe0b3893c5118860b997fdf22f4498380accc1bbb06814631a4.
Unit1a1579c7…736ca, JAR3e0a432a…a5eb9 and loader547a54ef…6b033 stay exact;
four generated scripts compile. Monotonic timestamp precedes hash in version.

Same-E code operation3c04982b-655b-4ef5-9348-e730472df73f prepared/dispatched
once, APPLIED. Sixteen stopped assets remained exact; Core4976 continued running
while only native Main1562 was stopped. Installer kept native stopped, and the
original initialization24560864… remains APPLIED/READY. No closed operation was
replayed, no new state generation was created.

After readonly account/cohort preflight and one explicit Core stop, original peer
operation25abd835-cf55-4871-929d-87abee746024 was dispatched once, APPLIED/READY,
unitStarted=false, remoteEnabled=false. Fixed kurad UID996/GID989 joined only
native control group997; only AGENT_KURA_UID changed fromMAX to996. The fifteen
stopped assets outside this authorized env change and six Core private files
remained exact. Original env/current env and immutable Root intent/result/pointer/
public grant/final publication receipt are retained; pending marker is gone.

Explicit start of native before Core succeeded. Native Main5719/startTicks18960007,
UID/GID997, groups996/997, all five cap sets0, NNP1, NRestarts0. Core Main5994/
startTicks18960028, UID996/GID989, groups20/987/989/997; existing11 ambient/13
bounding caps and NNP0 still require the typed privilege work. Key4714 and
recovery4640 retained their original identities. The first readonly agent.status
returned agentAvailable=true/kuraAvailable=true. Adapter bundle216 and DS53
remain ACTIVE. An unrelated UID65534/cap0 with socket control group997 connected
but received EOF before any frame, proving group access does not replace the
exact UID check. No fake registration or business request was sent.

Native original marker/plan key/remote/init receipt four files and Core six private
files remain exact after startup. Env's recorded new fingerprint matches the
original authorization proof. Root operations/startups remain0. Material/identity
pointer/remote channel are absent. The live ordinary source gate refuses this
now-authorized peer; preserving and evolving its source/authority proof needs the
explicit joint maintenance flow next. Do not delete grants, reset state, revoke/
recreate the role, or weaken pair checks to upgrade. All frozen parents and full
provider/launcher/install/remove/restore/GUI/resource/platform rows remain open.

## Explicit local-peer joint source evolution, not yet deployed

A separate prepare-local-kura-source-update action admits only an already sealed
local Kura peer, with both Main units stopped, original exact env/no credentials,
known initial runtime and zero business rows, unchanged JAR/loader/Core unit and
membership. Ordinary source and absent-Core loader actions remain separate and
refuse this authority. Package/code ownership, full source/script/target version
checks, original initialization and state inventory are unchanged.

The new source intent/result carries previous/incoming public peer plus the exact
original authorization result hash. Every permission field and original grant UUID
is identical; only nativeIdentitySha256 changes to the canonical previous/next
native identities. The source history walks backward to the immutable original
peer result. The original grant result, env backups, current authorization pointer
and final publication receipt are never rewritten. Its original public hash remains
anchored to the original result; current public code binding advances separately.
Rust's existing Root/current identity check continues to enforce the new binding.

Admission and publication recheck exact original authority, Core context, env,
membership and unchanged stopped state. Source/peer current publication can resume
only known missing/identical files under the same original source intent, without
reinstall or regrant. Lost code history refuses current readiness while retaining
historical grant APPLIED. No env flag, credential, permission, group, unit start or
initial generation is changed by code evolution. Initialized/authorized profiles
with TLS, actual retained business/UNKNOWN or other authority still need their own
joint flow; this scope is not a general migration.

Expanded Python185:183 pass,2 historical export fixtures excluded. Eight joint
cases cover two evolutions back to the same grant, immutable original files and
pointer, normal/running-Core refusal, permission/env/Core drift, lost history and
publication interruption/completion. A focused eight-case run additionally checks
original byte/inode/owner/mode/link/size/time fingerprints. Counts overlap earlier
selections. The live E still runs d50ac96 at this source documentation point.

## Actual local-authority source evolution

Code85784f27dc1dce70f83dd38ceb55606ac1d0cef4 produced package
0.1.0~native202611171404.85784f2-1 SHA256
fbe47c5ac0ff79f68cb59e3b06e7b20bdcdefc96d72f1094297b4b9cce363647,
sourcea97000e14856ec7725b74cc06e2574df369f80528cdddbe6ee5ff565b8910cf5.
All210 selected compiled Rust/vendor inputs match the previous fresh d50ac96
build; ELF0eaa8605…350942, unit1a1579c7…736ca, JAR3e0a432a…a5eb9 and
loader547a54ef…6b033 are unchanged. Four generated scripts compile.

Same-E joint source862826c6-67a3-4cf8-baf8-70d964f50cd6 prepared/dispatched
once after explicit stops of Core5994 and native5719. It is APPLIED and left both
units stopped. All16 stopped assets, Core6 private files and original7 grant
files/current pointer retain exact byte/inode/owner/mode/link/size/time fingerprints.
Original grant25abd835-cf55-4871-929d-87abee746024 remains APPLIED/READY;
its original result SHA806ae2905e854993139beb1da111019be93917ad3ab1cfb988f30a14e625147e
and all permission fields remain exact. No gpasswd/regrant or env change occurred.
Only nativeIdentitySha256 advanced from8609c04e…5d2b7 to
6394f9b97b4fd19f72f192c6e2e7b552717fbfaa04c5897735c8d1d83e02f1e2;
source result ties this transition to the immutable original authorization.
Original init24560864… remains APPLIED/READY. Mask/pending are gone.

Explicit native then Core start gives native Main6574/ticks19080145, UID/GID997,
groups996/997, five cap sets0, NNP1, NRestarts0. Core Main6849/ticks19080165,
UID996/GID989, groups20/987/989/997, existing11/13 caps/NNP0 obligation retained.
Key4714/recovery4640/NM4668 identities unchanged. First readonly status shows
agentAvailable=true/kuraAvailable=true. Native5 current private (including the
already authorized env), Core6 private and original7 grant fingerprints remain
exact after startup; Root operations/startups0. Scope stays local-only with no
material/relay/channel authorization. Continue separate material authority and
typed brokers; general credential/business/UNKNOWN migration and all twelve
parents/full matrix remain internal pending. No old business acceptance replay.

## Independent staged-material authorization increment, not yet deployed

Root authorize-enrollment-reader records a separate original UUID/capability for
the fixed staged source and endpoints. It requires the sealed local peer and exact
publisher source/meta/unit plus complete native relay metadata, fixed distinct
UID/control/reader roles and original source identity. An existing source leaf
must already be Kura-owned0700 with its primary group; a missing source is allowed
without creating/adopting data. Core may remain active; native must be stopped.
No env/local-grant change, CSR/key generation, channel enable or automatic start.

A global original intent precedes Root records/private relay grant/public capability/
result/current/final publication receipt. Partial outcomes remain UNKNOWN, another
UUID is refused, completion fills only original missing/identical files. Historical
fate/readiness stay separate. The private Root600 relay grant and Root0644 public
capability bind original local grant/source, exact source UID, dedicated agent/
control/reader group and publisher/native metadata hashes. The sealed original env
and local grant remain unchanged. Existing material capability refuses the local-
only source action; its broader retained authority evolution is still pending.

Rust independently reads the protected fixed material capability, rejecting all
unknown/duplicate/noninteger/role/path/remote-enable drift. Native enrollment paths
come from this grant and native env cannot supply an unsealed capability. Legacy
explicit behavior remains scoped to legacy. AgentRelay requires material grant.
Root pair metadata is checked independently; receiver crypto/FD checks remain.

Publisher same-UID supplementary groups previously left other /run IPC visible.
Its namespace now masks /run, retaining the inherited socket and readonly staged
bind only; missing stage bind returns readonly refusal on request without a Kura
startup dependency. A public-only systemd namespace clone used actual Kura UID996,
GID989/groups20/987/989/997 with effective/permitted/inheritable/bounding caps0 and
NNP1. Bound public sentinel readable, opening writable returnedEROFS30, another
public IPC path ENOENT2, /proc EACCES13. No real Core key/HMAC/material opened.
The first probe treated PermissionError from exists() as failure; same probe ID
continued with explicit EACCES expectation, preserving the failure. This is a
synthetic namespace subset, not production staged-material/crypto acceptance.

Python193:191 pass,2 historical export fixtures excluded;8 material methods
cover original env/peer/state, interrupted private publication, lost marker,
public/private/pair drift, unsupported maintenance, active Core and nonadoption.
Rust identity/material7, continuity1, enrollment/renewal30 ordinary pass,4 privileged
interoperability cases unexecuted; counts overlap. Runtime helper/config startup,
actual native package, independent Root grant and socket activation remain next.

The first same-E material preflight refused before any authorization intent:
the real Core home is its packaged Root-owned version link, while agent-owned
path() deliberately rejects every link. The source-only correction admits only
one Root/root-owned direct versioned sibling under the protected /opt/eclipse
parent; Core unit/loader pairing remains required. Real data and stage entries
must be nonlink Kura-owned0700 directories if present. Neither is created,
adopted or repaired, and agent-owned path() remains unchanged. Tests cover the
actual link layout, existing private data, escaped/unprivileged aliases and a
data link. The failed preflight remains evidence; no material UUID was issued.

## Actual native material authority and missing-stage refusal

Code3ed06c2 package0.1.0~native202611171428.3ed06c2-1 was installed through
same-E source66c36d19-a573-41a9-879b-e0a159355f16. The readonly material
preflight then found the packaged home-link mismatch above, before authority.
Code269cfb3961a8fa6097ee3d0f5f7847272d699a3f corrects this path check;
Python197:195 pass,2 historical export fixtures excluded. Four new tests cover
the actual alias/data boundaries. Rust identity/material7, continuity1 and
enrollment/renewal30 ordinary pass from3ed06c2 remain applicable: the correction
changes only Root Python/tests/docs; a fresh locked offline release still builds
ELF334a3fb8756a9ba3068fa3c3b3e3039790c816e965a6b740ea7f08a06553877c.
Four generated package controls compile. Counts overlap;4 privileged Rust
interoperability cases remain unexecuted.

Current package0.1.0~native202611171436.269cfb3-1 SHA
277883c73928fed02f1432368aef7eba88637c21f4838ea2b19736a9ac1675f1,
sourcee40ca661ccbd66dc4341bcf6d87c1cb7e6b56a9f28fd634a87bf7a363fb69173,
was installed through original source d620ab81-d170-4260-b711-a563c9d65391.
Each source operation prepared/dispatched once and is APPLIED. Both preserve16
stopped assets, Core6 private and original7 local-grant assets with exact bytes
and recorded metadata. No reinitialization/regrant or permission/env change.
Original local grant25abd835… remains APPLIED/READY, original initialization
24560864… APPLIED/READY. Its current native code binding alone advances to
7532c71192d0d8de92d5a4a8577fd5f5425772ad57bb6e63a0e7d76739e4216c.

Material13d50bed-dab2-412c-90ed-73d634258fb9 authorized once, APPLIED/READY,
remoteEnabled=false/unitStarted=false. Its seven original proof/config/public
assets are retained. Root relay config is0600; public capability0644. No source
directory, CSR/key/certificate/identity or channel is created. Explicit socket
enable/start and explicit native/Core start follow publication separately.

Native Main7887/ticks19257379 runs UID/GID997/groups996/997, five cap sets0,
NNP1/NRestarts0. Core Main8162/ticks19257403 UID996/GID989/groups20/987/989/997
retains its11/13 caps/NNP0 obligation. Key4714/recovery4640/NM4668 are unchanged.
Agent status reports agent=true/kura=true; bundle216/DS53 ACTIVE with existing
ConfigurationService/revision/CryptoService bindings. Native6 selected private,
Core6 and original7 local-grant fingerprints remain exact after startup.
Root operations/startups0; stage source still absent.

Readonly probe fd40ad54-b4e5-4fb5-9563-7bebf9221191 traverses actual enabled
socket units. Correct UID997/cap0/NNP1 receives REFUSED/no FDs for absent stage;
UID65534 with the reader group receives REFUSED/no FDs, and direct publisher
access from agent UID is EACCES13. Publisher accepts exactly one connection per
authorized query; wrong UID is refused before upstream. Root private socket
is0:0/0600, public relay0:996/0660. Earlier probe failures assumed JSON without
the existing length header and an incorrect health socket name; both are kept.
Same readonly probe ID continued, using the actual frame and protected native
descriptor endpoint. No business/CSR/old UNKNOWN operation was dispatched.

This proves missing-stage/role refusal and startup with a native material grant,
not positive production CSR/crypto/channel acceptance. Existing material authority
still refuses local-only source evolution; its original-proof joint maintenance
must be implemented next without deleting/regranting the capability. Core least
privilege, typed brokers, retained credential/business/UNKNOWN migration, complete
cohort/install/remove/purge/restore/GUI/provider/launcher/platform rows and all12
frozen parents remain internal pending; only the original3 external boundaries
remain deferred. No original fixture or closed key acceptance was replayed.

## Original material authority joint source maintenance, not yet deployed

prepare-material-kura-source-update is a separate Root action for the sealed
local+material capability with known initial native state and no staged source.
Core/native must be stopped; both material sockets must be inactive and drained.
An existing staged source, credentials, real business/UNKNOWN or other retained
state still requires its separate full flow. Ordinary/local-only/absent-Core
actions keep refusing material authority. No env, group, grant UUID, permission,
enable decision or original initialization is changed. The package/source/target
version/code ownership and Java/Core pair checks remain exact.

Original material intent, private original relay-grant copy, result/current pointer
and final receipt remain immutable. Current public capability and operational
Root600 relay config advance only their native/publisher/relay code hashes and
canonical relay hash under the new source intent. Every permission field is
identical. Source proof carries previous/incoming material publications and the
original result hash, alongside the original local-peer transition. Root history
walks both bindings back to their original grants. Native/local history without
material history cannot justify a material publication. Root and Rust still check
the current exact source/roles; historical APPLIED is separate from readiness.

Admission/publication recheck original grant hashes, retained state, fixed Core/
env/group context, stopped/drained units and exact previous/incoming publications.
Publication keeps startup masked until current native/peer/material/private config
are present. complete-source-update fills only the admitted original publication
under the same UUID/package locks; it does not reinstall, regrant, dispatch a
business operation, mark a package configured or start/enable units. Existing
identical publications are not rewritten. Missing admission or another UUID is
refused. The first focused run exposed use of the old public peer code hash during
new-code publication; material context now derives code identity from the checked
installed descriptor. Initial failures are retained, not counted as passing.

Python210:208 pass/2 historical export fixtures excluded, including13 new methods:
original data and local7/material5 proof metadata, exact permission scope, two
evolutions back to original grants, local-only/active Core/undrained socket/staged
data refusal, permission/private-grant/original-hash drift, missing material-only
history, unadmitted completion, and interruptions after private/public publication.
Rust fields are unchanged; its prior7/1/30 selections remain scoped evidence,
4 privileged interoperability cases unexecuted. Actual package/build/maintenance
and live socket/peer restoration remain next. No closed key acceptance is replayed.

## Actual original-material source evolution

Codea3b13ea2cc04fb66d094068d2b4f1f6062c73aa3 produced fresh locked/offline
package0.1.0~native202611171450.a3b13ea-1 SHA
d4077f2bf699337b9f4dba1b686bc48e030d6aa54c4d328865990ade6679f8fa,
sourceffae6895ff765f259420419ec772f1bba99c2576fa5956c9a14cdc45c5244e66.
ELF334a3fb8…53877c/unit1a1579c7…736ca/JAR3e0a432a…a5eb9/
loader547a54ef…6b033 remain unchanged;4 generated controls compile.
The host bootstrap initially collided with a source-export receipt filename;
exclusive creation refused before Root dispatch. That receipt/failure remains.
The distinct upgrade intent then dispatched only the reviewed Root helpers.

Same-E source76dc94bb-fc6f-4ee3-9990-0f8809437fd3 prepared/installed once,
APPLIED after explicit Core/native/socket stops and zero active connections.
Sixteen stopped assets, Core6 private, original local proof7, original material
proof5 and two socket-enable symlink byte/metadata/link fingerprints are exact.
Material original result SHA4247575e3b7488881e06b631df04be880eb6c0686ab0d000c43b0d1f53593dbc
is unchanged. Its original13d50bed… and peer25abd835…/init24560864… remain
APPLIED/READY. No regrant, env/group/permission/enable decision or data change.
Only current public/native code binding and operational Root relay config advance
under the source proof. Native identity becomes
042573458093cd341c802cb6a99aa50c3adb9e4276959f4ba2117e421a103e82;
native metadataf575ee8c…7ba7e8, relay config2f6fad08…b44143, publisher
metadata5f0736e0…658b59 unchanged. Pending/mask absent; installer starts nothing.

Explicit socket/native/Core starts restore native Main9001/ticks19348899,
UID/GID997/groups996/997, five cap sets0/NNP1/NRestarts0, and Core9276/
ticks19348922 UID996/GID989/groups20/987/989/997, existing11/13 caps/NNP0.
Key4714/recovery4640/NM4668 identities remain exact. Both sockets retain enabled/
listening state, no active connections. First readonly agent.status is agent=true/
kura=true, bundle216/DS53 ACTIVE. Native6 selected private/Core6/original local7/
material5/current material2 remain exact after startup. Seven native business
tables and Root operations/startups remain0; material stage is absent and remote
disabled. Live complete/publication interruption was not injected; only the
scoped fixture covers those failures. Positive production stage/crypto/channel,
real retained material/TLS/business/UNKNOWN migration and the full matrix/all12
parents remain internal pending, with only the original3 external deferrals.

## Installed Core loader maintenance

Use `prepare-installed-core-loader-update` when an initialized native Agent
already has a local Kura peer and the next Core release changes the loader
digest with the same Java bridge JAR. The candidate Core must use the same
packaged Main unit and runtime home. The operation preserves the existing
local peer, remote-switch delegation, and any staged-material authorization
for an unbound gateway. It also preserves remote OFF. For a bound gateway,
turn off the remote connection through GWT before stopping the services,
then add `--preserve-enrollment "$current_enrollment_request"` to preparation.
Use the current enrollment request UUID from that gateway. Preparation checks
the original certificate and binding lineage and inspects a protected copy of
the existing execution database and WAL under the native Agent UID.
For a renewed identity, preparation and package admission authenticate past
renewals against the original published peer. The approved intent records that
lineage. After unpacking the new Agent, publication checks the recorded lineage
against the original operation and candidate files before changing the public
peer. This keeps the old public peer available until the new source proof is
ready.

Stage the reviewed Agent and Core Debian archives in a private Root-owned
directory and verify both against the reviewed release checksums. Extract the
new Agent archive to a separate private review directory. The reviewed
`runtime_setup.py` and its adjacent `setup.py` provide the preparation
entry point before the newer Agent is installed.

```sh
systemctl stop kura.service kura-management-agent-v2.service \
  kura-management-agent-enrollment.socket kura-management-enrollment-reader.socket
python3 -I -B "$review/usr/lib/kura-management-agent/runtime_setup.py" \
  prepare-installed-core-loader-update --request-id "$operation" \
  --initialization-id "$initialization" --package "$agent_deb" \
  --sha256 "$agent_sha256" --core-package "$core_deb" --core-sha256 "$core_sha256"
dpkg --unpack "$core_deb"
dpkg --configure kura-core
dpkg --unpack "$agent_deb"
dpkg --configure kura-management-agent
kura-agent-setup source-update-status --request-id "$operation" \
  --initialization-id "$initialization"
```

Preparation records the original Root, boot, permissions, releases, and
unchanged state before installing a persistent maintenance mask for the Agent.
The same Root can resume after systemd PID 1 restarts while the original Linux
boot and signed Core fence remain in scope. Stop and drain the two material
sockets again if systemd activated them during that restart. The Agent package
requires the reviewed Core package, installed maintainer hashes, and original
signed capture, READY, broker resume, and configured receipts before it admits
the new loader. For retained enrollment, it also verifies the signed exchange
of the original Core data directory and compares the original credential and
business inventory at admission and publication. After `APPLIED`, the
maintenance mask is removed and both units remain stopped until the
administrator starts the Agent and then Core. Reopen the remote connection
explicitly and verify the original registration from the center.
Keep the original operation, archives, and receipts for any interrupted step.
