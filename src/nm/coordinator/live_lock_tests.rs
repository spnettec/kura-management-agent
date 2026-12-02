use super::*;

#[test]
#[ignore = "requires a dedicated wired NetworkManager fixture on Linux"]
fn replaced_lock_preserves_the_original_intent_and_real_network() -> Result<()> {
    let root = PathBuf::from(std::env::var("KURA_NM_WIRED_TEST_ROOT")?);
    let interface = std::env::var("KURA_NM_WIRED_TEST_INTERFACE")?;
    ensure!(
        root.starts_with("/srv") && !root.exists(),
        "fresh fixture root required"
    );
    let wire: Arc<dyn Wire> = Arc::new(Busctl { address: None });
    let config = json!({"schemaVersion":1,"interfaces":[interface],"writeEnabled":true});
    crate::durable::directory(&root)?;
    let nm = Nm::for_test(config, wire, &root)?;
    let engine = nm.engine.as_ref().unwrap();
    let observation = || {
        engine
            .source
            .capture(Instant::now() + Duration::from_secs(5))
    };
    let (baseline, devices) = observation()?;
    let profile = devices[0]
        .active_profile
        .as_ref()
        .context("wired fixture not active")?;
    ensure!(
        profile.wired_shape
            && !profile.unsaved
            && profile.flags == 0
            && profile.settings["ipv4"]["method"]["data"] == "manual"
            && profile.settings["ipv4"]["address-data"]["data"]
                == json!([
                    {"address":{"type":"s","data":"192.0.2.10"},"prefix":{"type":"u","data":24}}
                ])
            && profile.settings["ipv4"]["gateway"].is_null(),
        "dedicated persistent fixture required"
    );
    let (source, _) = engine.capture_source(Instant::now() + Duration::from_secs(5))?;
    let prepared = engine.prepare(json!({
        "sourceDigest":source["sourceDigest"],
        "confirmSeconds":90,
        "changes":[{"interface":interface,"ipv4":{"method":"manual",
            "addresses":[{"address":"192.0.2.20","prefix":24}],"gateway":null,
            "dns":[],"ignoreAutoDns":true,"ignoreAutoRoutes":true}}],
    }))?;
    let checkpoints = || engine.checkpoints(Instant::now() + Duration::from_secs(5));
    assert!(checkpoints()?.is_empty());
    let held = Guard::acquire(&root, Subsystem::Nm)?;
    std::fs::rename(root.join("system-change.lock"), root.join("original.lock"))?;
    let replacement = Guard::observe(&root)?;
    let error = engine.apply_inner(&held).unwrap_err();
    assert_eq!(
        error.to_string(),
        "CONFLICT: original system-change lock replaced"
    );
    assert!(checkpoints()?.is_empty());
    assert_eq!(observation()?.0, baseline);
    drop(replacement);
    drop(held);
    let again = engine.apply().unwrap_err();
    assert!(again.to_string().starts_with("OUTCOME_UNKNOWN"), "{again}");
    let status = engine.status()?;
    assert_eq!(
        status["transaction"]["operationId"],
        prepared["operationId"]
    );
    assert_eq!(status["transaction"]["state"], "CHECKPOINT_INTENT");
    assert_eq!(status["admission"], "unresolved");
    assert!(checkpoints()?.is_empty());
    assert_eq!(observation()?.0, baseline);
    eprintln!(
        "Original operation {} remained unresolved; real NetworkManager source and checkpoints unchanged",
        prepared["operationId"]
    );
    Ok(())
}
