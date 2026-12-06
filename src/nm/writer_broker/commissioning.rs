//! A registered Kura produces the source and ciphertext. The privileged
//! coordinator records the one-time export intent and validates the live backend.
use super::*;
use crate::nm::{broker, coordinator::Coordinator, roles};
use std::sync::Arc;

const ACTOR: &str = "local-uid:0";

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Command {
    Review {},
    Prepare {
        operation_id: Uuid,
        source_digest: String,
    },
    Original {
        operation_id: Uuid,
    },
    ArmFence {
        operation_id: Uuid,
        confirmation_token: String,
        kura_pid: i32,
    },
    NativeApply { operation_id: Uuid, confirmation_token: String },
    NativeOriginal { operation_id: Uuid },
    Initialize { operation_id: Uuid, confirmation_token: String },
    InitializationOriginal { operation_id: Uuid },
}

impl Command {
    fn requires_drain(&self) -> bool {
        matches!(self, Self::NativeApply { .. } | Self::Initialize { .. } | Self::InitializationOriginal { .. })
    }
    pub(super) fn may_write(&self) -> bool {
        !matches!(self, Self::Review {})
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::Review {} => Ok(()),
            Self::Original { operation_id } | Self::NativeOriginal { operation_id }
                | Self::InitializationOriginal { operation_id } if !operation_id.is_nil() => Ok(()),
            Self::Prepare {
                operation_id,
                source_digest,
            } if !operation_id.is_nil()
                && source_digest.len() == 64
                && source_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
            {
                Ok(())
            }
            Self::ArmFence { operation_id, confirmation_token, kura_pid }
                if !operation_id.is_nil()
                    && *kura_pid > 1
                    && valid_confirmation_token(confirmation_token) =>
            {
                Ok(())
            }
            Self::NativeApply { operation_id, confirmation_token }
                | Self::Initialize { operation_id, confirmation_token }
                if !operation_id.is_nil() && valid_confirmation_token(confirmation_token) => Ok(()),
            _ => anyhow::bail!("INVALID_ARGUMENT: original NM handover identity or source digest"),
        }
    }
}

fn valid_confirmation_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RegisteredSource {
    roles: roles::Observation,
    firewall: roles::FirewallSource,
    origin: Option<roles::Origin>,
    drained: bool,
}

impl RegisteredSource {
    async fn read(local: &crate::local::Local) -> Result<Self> {
        // The code stays UNSUPPORTED; the message names the step and keeps the
        // authored validation text (a bare "source unavailable" hid the cause
        // of the late-device refusals for many rounds).
        let domain = |step: &str, refusal: &crate::local::Refusal| {
            anyhow::anyhow!(
                "UNSUPPORTED: registered Kura handover source unavailable ({step}: {})",
                refusal.detail()
            )
        };
        let roles = local
            .network_roles_detailed()
            .await
            .map_err(|refusal| domain("Kura network roles", &refusal))?;
        let firewall = local
            .network_firewall_source_detailed(&roles)
            .await
            .map_err(|refusal| domain("Kura firewall source", &refusal))?;
        let origin = local
            .network_firewall_origin_detailed(&roles)
            .await
            .map_err(|refusal| domain("Kura firewall origin", &refusal))?;
        let stable = local
            .network_roles_detailed()
            .await
            .map_err(|refusal| domain("Kura network roles (second read)", &refusal))?
            == roles
            && local
                .network_firewall_source_detailed(&roles)
                .await
                .map_err(|refusal| domain("Kura firewall source (second read)", &refusal))?
                == firewall
            && local
                .network_firewall_origin_detailed(&roles)
                .await
                .map_err(|refusal| domain("Kura firewall origin (second read)", &refusal))?
                == origin;
        ensure!(
            stable,
            "CONFLICT: registered Kura handover source changed"
        );
        let snapshot = Self {
            roles,
            firewall,
            origin,
            drained: false,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    fn validate(&self) -> Result<()> {
        self.roles.validate()?;
        self.firewall.require(&self.roles)?;
        if let Some(origin) = &self.origin {
            ensure!(
                origin.stored(&self.roles)? == self.firewall,
                "CONFLICT: registered Kura model and stored firewall source differ"
            );
        }
        Ok(())
    }
}

impl roles::Source for RegisteredSource {
    fn read(&self, _: Instant) -> Result<roles::Observation> {
        Ok(self.roles.clone())
    }

    fn legacy_drain(&self, roles: &roles::Observation, _: Uuid, _: &str, _: Instant) -> Result<()> {
        ensure!(self.drained && roles == &self.roles, "CONFLICT: original registered Java writer drain absent");
        Ok(())
    }

    fn firewall_source(
        &self,
        roles: &roles::Observation,
        _: Instant,
    ) -> Result<roles::FirewallSource> {
        ensure!(
            roles == &self.roles,
            "CONFLICT: different original registered role source"
        );
        Ok(self.firewall.clone())
    }

    fn firewall_origin(
        &self,
        roles: &roles::Observation,
        _: Instant,
    ) -> Result<Option<roles::Origin>> {
        ensure!(
            roles == &self.roles,
            "CONFLICT: different original registered role source"
        );
        Ok(self.origin.clone())
    }
}

fn observe_original(
    root: &Path, store: &crate::nm::handover::Store, operation: Uuid, actor: &str,
) -> Result<Option<Value>> {
    let _guard = Guard::observe_existing_shared_for(root, Duration::from_secs(2))?;
    if let Some(archived) = crate::nm::handover::history::original(root, operation)? {
        return Ok(Some(archived));
    }
    if let Some(current) = store.original(operation, actor)? {
        return Ok(Some(current));
    }
    crate::nm::handover::template::Transfer::new(root).require_original_recovery(operation, actor)?;
    Ok(None)
}

pub(super) fn worker(
    command: Command,
    source: Option<RegisteredSource>,
    lock: &File,
    uid: u32,
) -> Result<Value> {
    command.validate()?;
    let root = writer_root()?.context("UNSUPPORTED: provision the native NM writer Root first")?;
    if let Command::Original { operation_id } = &command
        && source.is_none()
    {
        let store = crate::nm::handover::Store::new(root);
        return Ok(observe_original(root, &store, *operation_id, ACTOR)?.unwrap_or(Value::Null));
    }
    let mut coordinator =
        Coordinator::observer(broker::open_reviewed_scope()?, root).with_native_loan(lock, uid)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    ensure!(source.is_none() == matches!(command, Command::NativeOriginal { .. }),
        "INVALID_ARGUMENT: registered Kura source does not match the handover action");
    if let Some(source) = source {
        source.validate()?;
        ensure!(command.requires_drain() == source.drained, "CONFLICT: inconsistent original Java drain witness");
        coordinator.set_role_source(Arc::new(source));
    }
    match command {
        Command::Review {} => {
            coordinator.ownership_status(json!({"includePreparationSource": true}))
                .inspect_err(|error| {
                    if let Some(detail) = crate::network::diagnostic(error) {
                        eprintln!("Native NM handover review refused: {detail}");
                    }
                })
        }
        Command::Prepare {
            operation_id,
            source_digest,
        } => {
            let (_, nonce) =
                coordinator.begin_template_export(operation_id, &source_digest, ACTOR, deadline)?;
            Ok(json!({"exportToken": nonce}))
        }
        Command::Original { operation_id } => {
            coordinator.finish_delegation_plan(operation_id, ACTOR, deadline)
        }
        Command::ArmFence { operation_id, confirmation_token, .. } => {
            coordinator.arm_native_root_fence(operation_id, &confirmation_token, deadline)
        }
        Command::NativeApply { operation_id, confirmation_token } => {
            coordinator.apply_native_writer_effect(operation_id, &confirmation_token, ACTOR, deadline)
        }
        Command::Initialize { operation_id, confirmation_token } => {
            coordinator.initialize_native_writer(operation_id, Some(&confirmation_token), ACTOR, deadline)
        }
        Command::InitializationOriginal { operation_id } => {
            coordinator.initialize_native_writer(operation_id, None, ACTOR, deadline)
        }
        Command::NativeOriginal { operation_id } => coordinator.observe_native_writer_effect(operation_id, ACTOR, deadline),
    }
}

pub(super) fn deposit(
    chunk: Value,
    instance: Uuid,
    epoch: u64,
    lock: &File,
    uid: u32,
) -> Result<Value> {
    let root = writer_root()?.context("UNSUPPORTED: original native NM writer Root is absent")?;
    let guard = Guard::acquire(root, Subsystem::NmOwnership)?;
    guard.require_original_exclusive(root)?;
    Guard::verify_native_writer_descriptor(lock, uid)?;
    crate::nm::handover::template::Transfer::new(root).deposit(chunk, instance, epoch)
}

pub(crate) async fn deposit_template(chunk: Value, instance: Uuid, epoch: u64) -> Result<Value> {
    exchange(Request::Deposit {
        chunk,
        instance,
        epoch,
    })
    .await
}

pub(crate) async fn commission(local: &crate::local::Local, params: Value) -> Result<Value> {
    // Every refusal below is reported to the caller as a bare code. Record the
    // authored domain detail on stderr so the operator journal explains it.
    let result = commission_inner(local, params).await;
    if let Err(error) = &result {
        // The operator journal always gets the complete cause; a withheld
        // INTERNAL cause names the journal that holds it.
        eprintln!("Native NM handover request refused: {error:#}");
        if crate::network::diagnostic(error).is_none() {
            eprintln!(
                "Native NM handover request refusal detail is withheld from the caller; the native NM writer journal has the originating cause"
            );
        }
    }
    result
}

async fn commission_inner(local: &crate::local::Local, params: Value) -> Result<Value> {
    let command: Command = serde_json::from_value(params)
        .context("INVALID_ARGUMENT: typed native NM handover request")?;
    command.validate()?;
    if matches!(command, Command::NativeOriginal { .. }) {
        return exchange(Request::Commission { command, source: None }).await;
    }
    if let Command::Original { operation_id } = &command {
        let observed = exchange(Request::Commission {
            command: Command::Original { operation_id: *operation_id }, source: None,
        }).await?;
        // Only a matching retained export without a published plan needs the
        // current registered source. A missing or foreign ID is already refused.
        if !observed.is_null() {
            return Ok(observed);
        }
    }
    let mut source = RegisteredSource::read(local).await?;
    if command.requires_drain() {
        let drain = local.network_role_fence().await
            .map_err(|code| anyhow::anyhow!("CONFLICT: registered Kura writer drain unavailable ({code})"))?;
        ensure!(drain == source.roles, "CONFLICT: registered Kura source changed before writer drain");
        source.drained = true;
        let result = exchange(Request::Commission { command, source: Some(Box::new(source)) }).await?;
        ensure!(local.network_role_fence().await.ok().as_ref() == Some(&drain),
            "OUTCOME_UNKNOWN: original Kura drain changed during the native ownership phase");
        return Ok(result);
    }
    if let Command::ArmFence { kura_pid, .. } = &command {
        let pid = *kura_pid;
        let roles = source.roles.clone();
        local.require_network_writer_peer(&roles, pid).await
            .map_err(|code| anyhow::anyhow!("{code}: current registered Kura Main"))?;
        let armed = exchange(Request::Commission { command, source: Some(Box::new(source)) }).await?;
        local.require_network_writer_peer(&roles, pid).await
            .map_err(|_| anyhow::anyhow!("OUTCOME_UNKNOWN: Kura registered peer changed after the original fence arm"))?;
        return Ok(armed);
    }
    if matches!(&command, Command::Review {}) {
        let result = exchange(Request::Commission {
            command, source: Some(Box::new(source.clone())),
        }).await?;
        if result["state"] == "HANDBACK_RELEASED" {
            ensure!(RegisteredSource::read(local).await? == source,
                "CONFLICT: registered ordinary Kura source changed during recommission review");
        }
        return Ok(result);
    }
    let Command::Prepare { operation_id, .. } = &command else {
        return exchange(Request::Commission {
            command,
            source: Some(Box::new(source)),
        })
        .await;
    };
    let operation_id = *operation_id;
    let started = exchange(Request::Commission {
        command,
        source: Some(Box::new(source.clone())),
    })
    .await?;
    let token = started["exportToken"]
        .as_str()
        .context("OUTCOME_UNKNOWN: original export intent is unresolved")?;
    // The original intent is durable. Release the native OS lock before the
    // Java exporter calls back to deposit fragments under the same lock.
    let _ = local
        .network_template_export(
            operation_id.to_string(),
            source.roles.source_revision().into(),
            token.into(),
            source.roles.agent_instance,
            source.roles.bridge_epoch,
            source.firewall.parameters()?,
        )
        .await;
    let after = RegisteredSource::read(local)
        .await
        .context("OUTCOME_UNKNOWN: review the original export after Kura registers")?;
    exchange(Request::Commission {
        command: Command::Original { operation_id },
        source: Some(Box::new(after)),
    })
    .await
    .context("OUTCOME_UNKNOWN: query the original template export")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_original_lookup_only_needs_live_source_for_the_exact_unpublished_export() {
        use crate::nm::handover::{Baseline, ProfileBinding, Store, template::Transfer};

        let root = std::env::temp_dir().join(format!("nm-original-lookup-{}", Uuid::new_v4()));
        drop(Guard::observe(&root).unwrap());
        let installed = root.join("installed");
        crate::durable::directory(&installed).unwrap();
        let store = Store::relocated(&root, installed.join("network-owner-agent"));
        let operation = Uuid::new_v4();
        let other = Uuid::new_v4();
        let observation = roles::Observation::new(Uuid::new_v4(), 1, json!({
            "schemaVersion":1,"pid":roles::PID,"revision":"ordinary",
            "interfaces":[{"id":"eth0","type":"ETHERNET","ipv4Status":"netIPv4StatusEnabledWAN","natEnabled":null}]
        })).unwrap();
        let baseline = Baseline {
            source_digest: "a".repeat(64),
            roles: observation,
            profiles: vec![ProfileBinding { interface: "eth0".into(), profile_uuid: None, origin_cas: None }],
            firewall_digest: "b".repeat(64),
            automatic_nat: Value::Null,
            firewall_source: None,
            firewall_fence: None,
            native_transfer: None,
        };

        let error = observe_original(&root, &store, operation, ACTOR).unwrap_err();
        assert!(error.to_string().starts_with("NOT_FOUND"));
        Transfer::new(&root).start(operation, ACTOR.into(), baseline.clone()).unwrap();
        let export_journal = root.join("nm-template/transaction.json");
        let before = std::fs::read(&export_journal).unwrap();
        assert!(observe_original(&root, &store, operation, ACTOR).unwrap().is_none());
        assert!(observe_original(&root, &store, other, ACTOR).is_err());
        assert!(observe_original(&root, &store, operation, "other-actor").is_err());
        assert_eq!(std::fs::read(&export_journal).unwrap(), before);

        let prepared = store.plan(operation, ACTOR.into(), baseline.clone()).unwrap();
        let token = prepared["confirmationToken"].as_str().unwrap();
        store.fence(token, ACTOR, || Ok(baseline.clone())).unwrap();
        store.activate(token, ACTOR, |_| Ok(())).unwrap();
        let ownership = root.join("nm-ownership/transaction.json");
        let published = std::fs::read(&ownership).unwrap();
        let observed = observe_original(&root, &store, operation, ACTOR).unwrap().unwrap();
        assert_eq!(observed["state"], "COMMITTED");
        assert_eq!(observed["operationId"], json!(operation));
        assert_eq!(observed["confirmationToken"], prepared["confirmationToken"]);
        assert_eq!(std::fs::read(&ownership).unwrap(), published);
        assert_eq!(std::fs::read(&export_journal).unwrap(), before);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn commissioning_inputs_cannot_supply_a_role_source_or_export_again() {
        let id = Uuid::new_v4();
        let request =
            json!({"action": "prepare", "operationId": id, "sourceDigest": "a".repeat(64)});
        let command = serde_json::from_value::<Command>(request.clone()).unwrap();
        assert!(command.validate().is_ok());
        let mut forgery = request;
        forgery["source"] = json!({"roles": []});
        assert!(serde_json::from_value::<Command>(forgery).is_err());
        let bad = serde_json::from_value::<Command>(
            json!({"action":"original","operationId":Uuid::nil()}),
        )
        .unwrap();
        assert!(bad.validate().is_err());
        assert!(
            serde_json::from_value::<Command>(json!({"action":"export","operationId":id})).is_err()
        );
    }

    #[test]
    fn native_arm_requires_one_operation_token_and_main_without_a_caller_source() {
        let id = Uuid::new_v4();
        let arm = json!({"action":"armFence","operationId":id,"confirmationToken":"a".repeat(32),"kuraPid":310});
        let command: Command = serde_json::from_value(arm.clone()).unwrap();
        assert!(command.validate().is_ok() && command.may_write());
        for (field, value) in [("kuraPid", json!(1)), ("confirmationToken", json!("wrong")),
            ("operationId", json!(Uuid::nil()))] {
            let mut invalid = arm.clone();
            invalid[field] = value;
            assert!(serde_json::from_value::<Command>(invalid).unwrap().validate().is_err());
        }
        let mut forged = arm;
        forged["source"] = json!({});
        assert!(serde_json::from_value::<Command>(forged).is_err());
    }

    #[test]
    fn native_effects_require_an_internal_drain_and_original_reads_cannot_reapply() {
        let id = Uuid::new_v4();
        for action in ["nativeApply", "initialize"] {
            let input = json!({"action":action,"operationId":id,"confirmationToken":"a".repeat(32)});
            let command: Command = serde_json::from_value(input.clone()).unwrap();
            assert!(command.validate().is_ok() && command.requires_drain());
            let mut forged = input;
            forged["drained"] = json!(true);
            assert!(serde_json::from_value::<Command>(forged).is_err());
        }
        let original: Command = serde_json::from_value(json!({"action":"nativeOriginal","operationId":id})).unwrap();
        assert!(!original.requires_drain());
        assert!(serde_json::from_value::<Command>(json!({"action":"nativeOriginal","operationId":id,"confirmationToken":"a".repeat(32)})).is_err());
    }
}
