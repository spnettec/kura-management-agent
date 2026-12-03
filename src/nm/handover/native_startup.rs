//! Root admission for the installed native Agent's original startup child.
//! The unit jobs are dispatched here; the unprivileged Agent supplies bounded
//! observations from the registered JVM without receiving filesystem authority.
use super::*;
use crate::local::Local;
use crate::nm::{broker, coordinator::Coordinator, writer_broker};
use crate::system_change::{Guard, Subsystem};
use crate::system_control::{Unit, inspect_unit};
use tokio::net::UnixStream;
use yofc_management_protocol::{LocalFrame, read_frame, write_frame};

const ACTOR: &str = "local-uid:0";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const BINARY: &str = "/usr/bin/yofc-management-agent";
const AGENT: &str = "kura-management-agent-v2.service";
const METHOD: &str = "network.nm.writer.startup.observe";
pub(in crate::nm) const PROFILE: &str = "/etc/kura-startup/nm-native-ownership-profile.json";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    main_pid: i32,
    query: Query,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Query {
    Roles {},
    DrainedRoles {},
    Association { spec: roles::StartupSpec },
    Owner {},
    Registration { instance: uuid::Uuid, epoch: u64 },
}

pub(crate) async fn observe(local: &Local, params: Value) -> Result<Value> {
    let Request { main_pid, query } = serde_json::from_value(params)
        .context("INVALID_ARGUMENT: fixed native startup observation")?;
    ensure!(main_pid > 1, "INVALID_ARGUMENT: installed Kura Main PID required");
    let domain = |code| anyhow::anyhow!("CONFLICT: registered Kura startup witness unavailable ({code})");
    if let Query::Registration { instance, epoch } = query {
        local.require_native_startup_registration(instance, epoch, main_pid).await.map_err(domain)?;
        return Ok(json!(true));
    }
    let current = local.network_roles().await.map_err(domain)?;
    local.require_network_writer_peer(&current, main_pid).await.map_err(domain)?;
    let result = match query {
        Query::Roles {} => serde_json::to_value(&current)?,
        Query::DrainedRoles {} => serde_json::to_value(local.network_role_fence().await.map_err(domain)?)?,
        Query::Association { spec } => {
            spec.validate()?;
            serde_json::to_value(local.network_startup_association(spec.parameters()).await.map_err(domain)?)?
        }
        Query::Owner {} => serde_json::to_value(local.network_owner().await.map_err(domain)?)?,
        Query::Registration { .. } => unreachable!("registration checks are local and do not call the JVM"),
    };
    local.require_network_writer_peer(&current, main_pid).await.map_err(domain)?;
    Ok(result)
}

struct Registered {
    runtime: tokio::runtime::Handle,
    agent: Unit,
}

impl Registered {
    fn new() -> Result<Self> {
        let agent = inspect_unit(Path::new(SYSTEMCTL), AGENT)?;
        ensure!(agent.running() && agent.pid > 1, "CONFLICT: installed native Agent Main unavailable");
        Self::require_program(agent.pid)?;
        Ok(Self { runtime: tokio::runtime::Handle::current(), agent })
    }

    fn require_program(pid: u32) -> Result<()> {
        let proc = PathBuf::from(format!("/proc/{pid}/exe"));
        let actual = fs::metadata(&proc)?;
        let installed = fs::symlink_metadata(BINARY)?;
        ensure!(fs::read_link(&proc)? == Path::new(BINARY) && installed.is_file()
            && installed.uid() == 0 && installed.mode() & 0o022 == 0
            && (actual.dev(), actual.ino()) == (installed.dev(), installed.ino()),
            "FORBIDDEN: registered native Agent is outside the installed executable");
        Ok(())
    }

    fn read<T: serde::de::DeserializeOwned>(&self, query: Query, deadline: Instant) -> Result<T> {
        let systemctl = Path::new(SYSTEMCTL);
        let main = inspect_unit(systemctl, "kura.service")?;
        ensure!(main.running() && main.pid > 1 && inspect_unit(systemctl, AGENT)? == self.agent,
            "CONFLICT: original Agent or current Core Main unavailable");
        Self::require_program(self.agent.pid)?;
        let remaining = deadline.checked_duration_since(Instant::now())
            .context("TIMEOUT: original registered startup observation deadline")?;
        let payload = Request { main_pid: i32::try_from(main.pid)?, query };
        let result = self.runtime.block_on(tokio::time::timeout(remaining.min(Duration::from_secs(25)), async {
            let mut socket = UnixStream::connect(crate::runtime_identity::SOCKET).await
                .context("UNSUPPORTED: installed native Agent control socket unavailable")?;
            let peer = socket.peer_cred()?;
            let pid = i32::try_from(self.agent.pid)?;
            ensure!(peer.pid() == Some(pid), "FORBIDDEN: actual installed native Agent Main socket required");
            broker::service_client(pid, peer.uid())?;
            let request = LocalFrame {
                version: 1, kind: "request".into(), request_id: uuid::Uuid::new_v4().to_string(),
                method: METHOD.into(), params: Some(serde_json::to_value(payload)?), result: None, error: None,
            };
            write_frame(&mut socket, &request).await?;
            let response = read_frame(&mut socket).await?;
            ensure!(response.version == 1 && response.kind == "response" && response.method == METHOD
                && response.request_id == request.request_id && response.error.is_none(),
                "CONFLICT: registered native startup observation refused ({})",
                response.error.as_deref().unwrap_or("PROTOCOL_MISMATCH"));
            response.result.context("CONFLICT: registered native startup observation is missing")
        })).context("TIMEOUT: registered native startup observation")??;
        ensure!(inspect_unit(systemctl, "kura.service")? == main && inspect_unit(systemctl, AGENT)? == self.agent,
            "CONFLICT: service invocation changed during startup observation");
        Ok(serde_json::from_value(result)?)
    }
}

impl roles::Source for Registered {
    fn raw(&self, deadline: Instant) -> Result<roles::Observation> {
        self.read(Query::Roles {}, deadline)
    }
    fn read(&self, deadline: Instant) -> Result<roles::Observation> {
        self.read(Query::DrainedRoles {}, deadline)
    }
    fn association(&self, spec: &roles::StartupSpec, deadline: Instant) -> Result<roles::StartupAssociation> {
        self.read(Query::Association { spec: spec.clone() }, deadline)
    }
    fn owner(&self, deadline: Instant) -> Result<roles::Owner> {
        self.read(Query::Owner {}, deadline)
    }
    fn owner_still_registered(&self, owner: &roles::Owner, deadline: Instant) -> Result<()> {
        let (instance, epoch) = owner.registration();
        ensure!(self.read::<bool>(Query::Registration { instance, epoch }, deadline)?,
            "CONFLICT: original owner registration changed");
        Ok(())
    }
    fn association_still_registered(&self, association: &roles::StartupAssociation, deadline: Instant) -> Result<()> {
        let (instance, epoch) = association.registration();
        ensure!(self.read::<bool>(Query::Registration { instance, epoch }, deadline)?,
            "CONFLICT: original startup registration changed");
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Approval {
    confirmation_token: String,
    startup_confirmation_token: Option<String>,
    stopped_nat_review: Option<Value>,
}

impl Approval {
    fn read(require_child: bool, require_nat_review: bool) -> Result<Self> {
        let mut raw = Vec::new();
        let limit = if require_nat_review {4096} else {1024};
        std::io::stdin().take(limit + 1).read_to_end(&mut raw)?;
        ensure!(raw.len() <= limit as usize, "RESOURCE_EXHAUSTED: native startup approval bounds");
        let approval: Self = serde_json::from_slice(&raw)
            .context("INVALID_ARGUMENT: original native startup approval fields")?;
        ensure!(hex(&approval.confirmation_token, 32)
            && approval.startup_confirmation_token.as_ref().is_some_and(|value| hex(value, 32)) == require_child
            && (require_child || approval.startup_confirmation_token.is_none())
            && approval.stopped_nat_review.is_some() == require_nat_review,
            "INVALID_ARGUMENT: original native startup approval shape");
        Ok(approval)
    }
}

pub(crate) async fn run(args: &[String]) -> Result<Value> {
    ensure!(unsafe { libc::geteuid() } == 0 && std::env::current_exe()? == Path::new(BINARY),
        "FORBIDDEN: installed Root native startup executable required");
    let [operation, phase, rest @ ..] = args else {
        anyhow::bail!("INVALID_ARGUMENT: original operation and fixed native startup phase required");
    };
    let id = template::operation(operation)?;
    let method = match phase.as_str() {
        "retired-handback-source-fd" | "retired-handback-source" | "original" | "seal" | "stopped-source"
        | "stopped-nat-review" | "stopped-nat-apply" | "stopped-nat-original" | "retire" | "retirement-original" | "retired-inverse-review"
        | "retired-inverse-prepare" | "retired-inverse-apply" | "retired-inverse-original"
        | "handback-release-review" | "handback-release-prepare" | "handback-release-original" | "handback-release-apply" | "handback-archive" => None,
        "prepare" => Some("network.nm.ownership.startup.prepare"),
        "verify" => Some("network.nm.ownership.startup.verify"),
        "stop" => Some("network.nm.ownership.startup.stop"),
        "publish" => Some("network.nm.ownership.startup.publish"),
        "start" => Some("network.nm.ownership.startup.start"),
        "complete" => Some("network.nm.ownership.startup.complete"),
        "activate" => Some("network.nm.ownership.activate"),
        _ => anyhow::bail!("INVALID_ARGUMENT: fixed native startup phase required"),
    };
    let archive = phase == "handback-archive";
    let inverse_digest = matches!(phase.as_str(), "retired-inverse-prepare" | "retired-inverse-apply");
    let borrowed = phase == "retired-handback-source-fd";
    let handback = phase == "retired-handback-source" || borrowed;
    let release = matches!(phase.as_str(), "handback-release-review" | "handback-release-prepare" | "handback-release-original" | "handback-release-apply");
    let release_digest = matches!(phase.as_str(), "handback-release-prepare" | "handback-release-apply");
    let stopped_nat = matches!(phase.as_str(), "stopped-nat-review" | "stopped-nat-apply" | "stopped-nat-original");
    let review_required = matches!(phase.as_str(), "stopped-nat-apply" | "stopped-nat-original");
    let release_arguments = if release {
        let [matrix, restore, expected @ ..] = rest else {
            anyhow::bail!("INVALID_ARGUMENT: original NM and Core recovery IDs required");
        };
        ensure!(expected.len() == usize::from(release_digest)
            && expected.first().is_none_or(|sha| hex(sha, 64)), "INVALID_ARGUMENT: approved release review SHA-256 required");
        Some((template::operation(matrix)?, handback_release::restore_id(restore)?.to_owned(), expected.first().cloned()))
    } else { None };
    ensure!(release || rest.len() == usize::from(phase == "seal" || handback || inverse_digest || stopped_nat || archive) + usize::from(borrowed),
        "INVALID_ARGUMENT: unexpected native startup arguments");
    let expected = if inverse_digest || archive {
        ensure!(hex(&rest[0], 64), "INVALID_ARGUMENT: expected a reviewed SHA-256");
        Some(rest[0].clone())
    } else { None };
    let descriptor = if borrowed { Some(rest[1].parse::<i32>().context("INVALID_ARGUMENT: original lock descriptor")?) } else { None };
    let phase = phase.clone();
    let rest_id = rest.first().cloned();
    let request = rest.first().map(PathBuf::from);
    tokio::task::spawn_blocking(move || {
        let approval = Approval::read(matches!(phase.as_str(), "verify" | "stop" | "publish" | "start" | "complete"), review_required)?;
        let root = writer_broker::writer_root()?.context("UNSUPPORTED: original native NM writer Root is absent")?;
        let store = Store::new(root);
        if archive {
            let guard = Guard::acknowledge_original_firewall_boot(root)?;
            return history::archive(root, id, &approval.confirmation_token, expected.as_deref().unwrap(), &guard, || {
                guard.require_archive_source(root)?;
                let coordinator = Coordinator::observer(broker::open_reviewed_scope()?, root);
                coordinator.require_retirement_children_settled(Instant::now() + Duration::from_secs(20))
            });
        }
        if phase == "handback-release-original" {
            let _guard = Guard::observe_existing_shared_for(root, Duration::from_secs(3))?;
            let (matrix, restore, _) = release_arguments.as_ref().unwrap();
            if let Some(receipt) = history::original_release(root, id, &approval.confirmation_token, *matrix, restore)? {
                return Ok(receipt);
            }
        }
        {
            let guard = if let Some(fd) = descriptor {
                Guard::borrowed_retired_inverse(root, fd)?
            } else if inverse_digest || handback || release {
                Guard::acquire_existing_for(root, Subsystem::RetiredInverse, Duration::from_secs(3))?
            } else if review_required {
                Guard::acquire_existing_for(root, Subsystem::Firewall, Duration::from_secs(3))?
            } else if phase == "retire" {
                Guard::acquire_existing_for(root, Subsystem::NmOwnership, Duration::from_secs(3))?
            } else {
                Guard::observe_existing_shared_for(root, Duration::from_secs(3))?
            };
            let (journal, plan) = store.load()?.context("NOT_FOUND: original native NM startup parent")?;
            Store::authorize(&journal, &approval.confirmation_token, &plan, ACTOR)?;
            ensure!(journal.operation_id == id, "FORBIDDEN: original native NM startup operation required");
            if phase == "original" {
                return store.status();
            }
            if phase == "retirement-original" {
                return store.retirement_original(&journal, &plan);
            }
            if let Some((matrix, restore, expected)) = release_arguments {
                let retired = store.retirement_original(&journal, &plan)?;
                guard.require_original_exclusive(root)?;
                if phase == "handback-release-original" {
                    let plan = store.release_original(id, matrix, &restore, &retired)?;
                    if let Some(execution) = store.release_execution(id)? {
                        return Ok(execution.completed(&store)?.unwrap_or_else(|| json!({
                            "state":"NM_HANDBACK_RELEASE_IN_PROGRESS","operationId":id,
                            "reviewSha256":plan["reviewSha256"],"agentOwnerGrant":false
                        })));
                    }
                    return Ok(plan);
                }
                let review_source = || {
                    let transfer = plan.baseline.native_transfer.as_ref().context("CONFLICT: original native transfer missing")?;
                    let mut coordinator = Coordinator::observer(broker::open_reviewed_scope()?, root);
                    coordinator.use_native_startup_profile();
                    let source = store.handback_source(root, &retired, transfer, &coordinator, matrix)?;
                    let review = store.review_release(&journal, &plan, matrix, &restore, &retired, &source)?;
                    Ok::<_, anyhow::Error>((review, source))
                };
                if phase == "handback-release-apply" {
                    let prepared = store.release_original(id, matrix, &restore, &retired)?;
                    return store.apply_release(&guard, &journal, prepared, expected.as_deref().unwrap(), || {
                        let (review, source) = review_source()?;
                        let (_, inverse, _, _) = store.handback_inverse(root, &retired)?;
                        ensure!(source["currentInverseSha256"] == digest(&inverse)?,
                            "CONFLICT: original inverse changed after release review");
                        Ok((review, inverse["readback"].clone()))
                    });
                }
                let (review, _) = review_source()?;
                guard.require_original_exclusive(root)?;
                if let Some(expected) = expected {
                    return store.prepare_release(id, review, &expected);
                }
                return Ok(json!({"reviewSha256":digest(&review)?,"review":review}));
            }
            if phase == "stopped-nat-original" {
                let matrix = template::operation(rest_id.as_deref().context("INVALID_ARGUMENT: archived NM operation required")?)?;
                guard.require_original_exclusive(root)?;
                return initialization::producer::observation::stopped_nat_original(root, id, matrix,
                    &approval.confirmation_token, approval.stopped_nat_review.as_ref().unwrap());
            }
            if handback {
                let matrix = template::operation(rest_id.as_deref().context("INVALID_ARGUMENT: original NM transaction required")?)?;
                let retired = store.retirement_original(&journal, &plan)?;
                let transfer = plan.baseline.native_transfer.as_ref().context("CONFLICT: original native transfer missing")?;
                let mut coordinator = Coordinator::observer(broker::open_reviewed_scope()?, root);
                coordinator.use_native_startup_profile();
                let source = store.handback_source(root, &retired, transfer, &coordinator, matrix)?;
                ensure!(retired == store.retirement_original(&journal, &plan)?, "CONFLICT: retirement changed during handback observation");
                guard.require_original_exclusive(root)?;
                return Ok(source);
            }
            if phase.starts_with("retired-inverse-") {
                let retired = store.retirement_original(&journal, &plan)?;
                if phase == "retired-inverse-original" { return store.inverse_original(root, &retired); }
                let transfer = plan.baseline.native_transfer.as_ref().context("CONFLICT: original native transfer missing")?;
                let mut coordinator = Coordinator::observer(broker::open_reviewed_scope()?, root);
                coordinator.use_native_startup_profile();
                if phase == "retired-inverse-apply" {
                    return store.apply_inverse(root, &guard, &retired, transfer, &coordinator, expected.as_deref().unwrap());
                }
                let mut review = retired_inverse::review(&coordinator, transfer, &retired)?;
                ensure!(retired == store.retirement_original(&journal, &plan)?, "CONFLICT: retirement changed during inverse review");
                if phase == "retired-inverse-prepare" {
                    guard.require_original_exclusive(root)?;
                    return store.prepare_inverse(&retired, review, expected.as_deref().unwrap());
                }
                review["reviewSha256"] = json!(digest(&review)?);
                return Ok(review);
            }
            store.require_unretired()?;
            if phase == "stopped-source" || phase == "retire" || stopped_nat {
                let mut coordinator = Coordinator::observer(broker::open_reviewed_scope()?, root);
                coordinator.use_native_startup_profile();
                if stopped_nat {
                    let matrix = template::operation(rest_id.as_deref().context("INVALID_ARGUMENT: archived NM operation required")?)?;
                    let reviewed = approval.stopped_nat_review.as_ref().map(|review| (&guard, approval.confirmation_token.as_str(), review));
                    return coordinator.stopped_nat(id, matrix, reviewed);
                }
                if phase == "retire" {
                    let source = coordinator.review_stopped_retirement(id)?;
                    guard.require_original_exclusive(root)?;
                    return store.retire_native(&journal, &plan, source);
                }
                return coordinator.review_stopped_source(id);
            }
            store.native_epoch(&journal).context("OUTCOME_UNKNOWN: original native startup physical epoch unavailable")?
                .require(&native::epoch::Epoch::capture()?)?;
        }
        let registered = Arc::new(Registered::new()?);
        let mut coordinator = Coordinator::observer(broker::open_reviewed_scope()?, root);
        coordinator.use_native_startup_profile();
        coordinator.set_role_source(registered.clone());
        if let Some(request) = request {
            return seal(&store, root, &coordinator, registered.as_ref(), id, &approval.confirmation_token, request);
        }
        let mut params = json!({"operationId":id,"confirmationToken":approval.confirmation_token});
        if let Some(child) = approval.startup_confirmation_token {
            params["startupConfirmationToken"] = json!(child);
        }
        coordinator.ownership_request(method.context("INVALID_ARGUMENT: native startup phase")?, params, ACTOR)
    }).await?
}

fn seal(store: &Store, root: &Path, coordinator: &Coordinator, source: &Registered,
    id: uuid::Uuid, token: &str, request: PathBuf) -> Result<Value> {
    use crate::nm::roles::Source;
    let deadline = Instant::now() + Duration::from_secs(45);
    let old = source.raw(deadline)?;
    let unit = inspect_unit(Path::new(SYSTEMCTL), "kura.service")?;
    let _guard = Guard::acquire_existing_for(root, Subsystem::NmOwnership, Duration::from_secs(3))?;
    let original = store.requirements(id, token, ACTOR)?;
    ensure!(!original.recovering() && old == original.baseline.roles,
        "CONFLICT: the original fenced JVM must authorize the startup source");
    startup::require_no_native_child(&store.root, id)?;
    let recheck = || {
        ensure!(store.requirements(id, token, ACTOR)? == original,
            "CONFLICT: original startup parent changed while sealing");
        ensure!(source.read::<bool>(Query::Registration { instance: old.agent_instance, epoch: old.bridge_epoch }, deadline)?,
            "CONFLICT: original Core registration changed while sealing");
        coordinator.verify_delegated_backend(&original.baseline, deadline)
    };
    recheck()?;
    let retained = history::ordinary_profile(root, false)?;
    crate::recovery::ordinary_profile::seal_live_nm_source(request, PathBuf::from(PROFILE), &unit, retained.as_deref(), recheck)
}
