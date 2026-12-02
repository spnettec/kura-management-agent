use super::super::*;
use std::path::PathBuf;

#[test]
#[ignore = "requires a dedicated wired NetworkManager fixture on Linux"]
fn typed_mutations_use_the_real_wired_profile_and_checkpoint() -> Result<()> {
    // The coordinator's in-test delegation and nft source isolate this test
    // from Kura ownership. All profile/checkpoint calls use the real system bus.
    let root = PathBuf::from(std::env::var("KURA_NM_WIRED_TEST_ROOT")?);
    let interface = std::env::var("KURA_NM_WIRED_TEST_INTERFACE")?;
    ensure!(
        root.starts_with("/srv") && !root.exists(),
        "fresh fixture root required"
    );
    let wire: Arc<dyn Wire> = Arc::new(Busctl { address: None });
    let config = json!({"schemaVersion":1,"interfaces":[interface],"writeEnabled":true});
    let observation = Nm::for_test(
        json!({"schemaVersion":1,"interfaces":[interface]}),
        wire.clone(),
        &root,
    )?;
    let capture = || observation.capture(Instant::now() + Duration::from_secs(5));
    let (_, devices) = capture()?;
    let original = devices[0]
        .active_profile
        .as_ref()
        .context("active Ethernet fixture")?;
    ensure!(
        original.wired_shape && original.flags == 0 && !original.unsaved,
        "persistent wired fixture required"
    );
    addresses(&original.settings, "192.0.2.10")?;
    addresses(&original.applied, "192.0.2.10")?;
    let original_uuid = &original.uuid;
    crate::durable::directory(&root)?;
    let nm = Nm::for_test(config, wire, &root)?;
    let engine = nm.engine.as_ref().unwrap();

    for (address, rollback, terminal) in [
        ("192.0.2.20", true, "ROLLED_BACK"),
        ("192.0.2.30", false, "COMMITTED"),
    ] {
        let (source, _) = engine.capture_source(Instant::now() + Duration::from_secs(5))?;
        let prepared = engine.prepare(json!({
            "sourceDigest":source["sourceDigest"],
            "confirmSeconds":90,
            "changes":[{"interface":interface,"ipv4":{"method":"manual",
                "addresses":[{"address":address,"prefix":24}],"gateway":null,
                "dns":[],"ignoreAutoDns":true,"ignoreAutoRoutes":true}}],
        }))?;
        let apply = engine.apply()?;
        assert_eq!(apply["state"], "WAIT_CONFIRM");
        let (_, applied) = capture()?;
        let profile = applied[0]
            .active_profile
            .as_ref()
            .context("edited profile missing")?;
        assert_eq!(&profile.uuid, original_uuid);
        assert_eq!((profile.flags, profile.unsaved), (0, false));
        addresses(&profile.settings, address)?;
        addresses(&profile.applied, address)?;

        let input = json!({"token":prepared["token"]});
        let settled = if rollback {
            engine.rollback(input)?
        } else {
            engine.confirm(input)?
        };
        assert_eq!(settled["state"], terminal);
        assert!(transaction::admission(&root)?);
        let (_, final_devices) = capture()?;
        let final_profile = final_devices[0]
            .active_profile
            .as_ref()
            .context("settled profile missing")?;
        let expected = if rollback { "192.0.2.10" } else { address };
        addresses(&final_profile.settings, expected)?;
        addresses(&final_profile.applied, expected)?;
        eprintln!(
            "NetworkManager operation {} -> {terminal}, stored and applied {expected}/24",
            settled["operationId"]
        );
        engine.archive()?;
    }
    Ok(())
}

fn addresses(settings: &Value, address: &str) -> Result<()> {
    let ipv4 = &settings["ipv4"];
    ensure!(
        ipv4["method"]["data"] == "manual"
            && ipv4["address-data"]["data"]
                == json!([
                    {"address":{"type":"s","data":address},"prefix":{"type":"u","data":24}}
                ])
            && ipv4["gateway"].is_null(),
        "unexpected fixture addresses or gateway"
    );
    Ok(())
}

#[test]
#[ignore = "requires the original wired rollback fixture, operation and running system bus"]
fn recover_original_dispatched_wired_rollback() -> Result<()> {
    let root = PathBuf::from(std::env::var("KURA_NM_WIRED_TEST_ROOT")?);
    let interface = std::env::var("KURA_NM_WIRED_TEST_INTERFACE")?;
    let operation = uuid::Uuid::parse_str(&std::env::var("KURA_NM_WIRED_TEST_OPERATION")?)?;
    ensure!(
        root.starts_with("/srv") && root.is_dir(),
        "original fixture root required"
    );
    let (contents, _) = crate::durable::read(&root.join("nm/transaction.json"), 1 << 20)?;
    let journal: transaction::Journal = serde_json::from_slice(&contents)?;
    ensure!(
        journal.operation_id == operation
            && journal.state == transaction::State::RollbackRunning
            && journal.rollback_dispatched,
        "original dispatched rollback required"
    );
    let wire: Arc<dyn Wire> = Arc::new(Busctl { address: None });
    let nm = Nm::for_test(
        json!({"schemaVersion":1,"interfaces":[interface],"writeEnabled":true}),
        wire,
        &root,
    )?;
    let engine = nm.engine.as_ref().unwrap();
    assert_eq!(engine.recover()?["state"], "ROLLED_BACK");
    assert!(transaction::admission(&root)?);
    assert_eq!(
        engine.status()?["transaction"]["operationId"],
        operation.to_string()
    );
    eprintln!("Original operation {operation} verified and settled after dispatch");
    Ok(())
}
