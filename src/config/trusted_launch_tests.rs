use serde_json::{Value, json};

use super::Manifest;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const LEGACY: &str = include_str!("../../examples/hello.yaml");

fn pinned() -> Value {
    let (canonical, _) = Manifest::parse(LEGACY).unwrap().canonical().unwrap();
    let mut document: Value = serde_json::from_str(&canonical).unwrap();
    document["spec"]["execution"]["trustedLaunch"] = json!({"version": 1, "payloadSha256": DIGEST});
    document
}

#[test]
fn trusted_launch_v1_validates_the_pinned_job_and_retains_its_exact_digest() {
    let mut document = pinned();
    for kind in ["ScheduledJob", "OneShotJob"] {
        document["kind"] = json!(kind);
        let manifest = Manifest::parse(&document.to_string()).unwrap();
        assert_eq!(
            manifest
                .spec
                .execution
                .trusted_launch
                .unwrap()
                .payload_sha256,
            DIGEST
        );
        assert_eq!(manifest.spec.timeout_seconds, 5);
    }
}

#[test]
fn trusted_launch_owner_required_version_pins_a_distinct_revision() {
    let mut document = pinned();
    let (version_one, old_hash) = Manifest::parse(&document.to_string())
        .unwrap()
        .canonical()
        .unwrap();
    document["spec"]["execution"]["trustedLaunch"]["version"] = json!(2);
    let manifest = Manifest::parse(&document.to_string()).unwrap();
    assert!(
        manifest
            .spec
            .execution
            .trusted_launch
            .as_ref()
            .unwrap()
            .requires_owner()
    );
    let (version_two, new_hash) = manifest.canonical().unwrap();
    assert_ne!(old_hash, new_hash);
    assert_eq!(
        version_one.replacen(
            "\"trustedLaunch\":{\"version\":1,",
            "\"trustedLaunch\":{\"version\":2,",
            1
        ),
        version_two
    );
}

#[test]
fn owner_required_version_refuses_one_shot_workloads() {
    let mut document = pinned();
    document["kind"] = json!("OneShotJob");
    assert!(Manifest::parse(&document.to_string()).is_ok());
    document["spec"]["execution"]["trustedLaunch"]["version"] = json!(2);
    assert!(Manifest::parse(&document.to_string()).is_err());
}

#[test]
fn trusted_launch_rejects_malformed_opt_in_instead_of_treating_it_as_absent() {
    for malformed in [
        json!(null),
        json!(false),
        json!([1, DIGEST]),
        json!({}),
        json!({"version": 1}),
        json!({"payloadSha256": DIGEST}),
        json!({"version": "1", "payloadSha256": DIGEST}),
        json!({"version": 1.0, "payloadSha256": DIGEST}),
        json!({"version": 3, "payloadSha256": DIGEST}),
        json!({"version": 1, "payloadSha256": 123}),
        json!({"version": 1, "payloadSha256": DIGEST, "extra": true}),
        json!({"version": 1, "payloadSha256": &DIGEST[1..]}),
        json!({"version": 1, "payloadSha256": format!("{DIGEST}0")}),
        json!({"version": 1, "payloadSha256": DIGEST.to_uppercase()}),
        json!({"version": 1, "payloadSha256": format!("{}g", &DIGEST[1..])}),
        json!({"version": 1, "payloadSha256": format!("{}\n", &DIGEST[1..])}),
        json!({"version": 1, "payloadSha256": "é".repeat(32)}),
    ] {
        let mut document = pinned();
        document["spec"]["execution"]["trustedLaunch"] = malformed;
        assert!(
            Manifest::parse(&document.to_string()).is_err(),
            "accepted {document}"
        );
    }
    let duplicate = pinned()
        .to_string()
        .replace("\"version\":1", "\"version\":2,\"version\":1");
    assert!(Manifest::parse(&duplicate).is_err());
}

#[test]
fn trusted_launch_rejects_legacy_aliases_that_canonical_pinned_manifests_omit() {
    for (alias, value) in [
        (
            "restart",
            json!({"policy":"invalid", "maxAttempts":1, "windowSeconds":60}),
        ),
        ("shutdown", json!({"graceSeconds":901})),
        ("restart", Value::Null),
        ("shutdown", Value::Null),
    ] {
        let mut document = pinned();
        document["spec"][alias] = value;
        assert!(
            Manifest::parse(&document.to_string()).is_err(),
            "accepted noncanonical spec.{alias}"
        );
    }
}

#[test]
fn trusted_launch_rejects_unsupported_job_profiles_before_runtime() {
    let probe = json!({"command":"/bin/true", "intervalSeconds":1, "timeoutSeconds":1});
    for (path, value) in [
        ("/kind", json!("Service")),
        ("/spec/owner", json!("api")),
        (
            "/spec/retry",
            json!({"maxAttempts":1,"policy":"idempotent"}),
        ),
        (
            "/spec/retry",
            json!({"maxAttempts":2,"policy":"start_rejected"}),
        ),
        ("/spec/execution/limits/memoryBytes", json!(1024)),
        ("/spec/execution/limits/cpuSeconds", json!(1)),
        ("/spec/execution/limits/processes", json!(1)),
        ("/spec/execution/limits/openFiles", json!(32)),
        ("/spec/service/readiness", probe.clone()),
        ("/spec/service/liveness", probe),
    ] {
        let mut document = pinned();
        *document.pointer_mut(path).unwrap() = value;
        assert!(
            Manifest::parse(&document.to_string()).is_err(),
            "accepted {path}: {document}"
        );
        document["spec"]["execution"]
            .as_object_mut()
            .unwrap()
            .remove("trustedLaunch");
        assert!(
            Manifest::parse(&document.to_string()).is_ok(),
            "fixture also invalid without opt-in: {path}"
        );
    }
}

#[test]
fn trusted_launch_rejects_external_adapters_that_are_valid_without_opt_in() {
    for execution in [
        json!({"adapter":"docker", "command":"/bin/true", "docker":{"image":format!("fixture@sha256:{DIGEST}"),"user":"1000:1000","network":"none","memoryBytes":1048576,"pidsLimit":2}}),
        json!({"adapter":"systemd", "systemd":{"unit":"fixture.service"}}),
    ] {
        let mut document = pinned();
        let opt_in = document["spec"]["execution"]["trustedLaunch"].clone();
        document["spec"]["execution"] = execution;
        assert!(Manifest::parse(&document.to_string()).is_ok());
        document["spec"]["execution"]["trustedLaunch"] = opt_in;
        assert!(Manifest::parse(&document.to_string()).is_err());
    }
}
