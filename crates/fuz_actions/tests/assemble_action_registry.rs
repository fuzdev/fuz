//! `assemble_action_registry`'s order: the mounted specs, then the `extra`
//! factory's (over the app, built only when there is one), then the
//! `final_specs` factory's over the whole list, then the compile.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::FutureExt;
use fuz_actions::server::{
    AppBackendSpec, BrowserGateSpec, StartupError, assemble_action_registry,
};
use fuz_actions::{ActionSpec, public_no_db_spec};
use fuz_http::InputShape;
use serde_json::Value;

const SPEC: AppBackendSpec = AppBackendSpec {
    session_cookie_name: "__Host-assemble_registry_session",
    migration_namespaces: &[],
    expected_schema_json: None,
    audit_sse: None,
    browser_gates: BrowserGateSpec::DEFAULT,
};

fn spec(method: &'static str) -> ActionSpec {
    public_no_db_spec(method, InputShape::Object, |_params, _ctx| {
        async { Ok(Value::Null) }.boxed()
    })
}

#[tokio::test]
async fn mounts_extra_then_final_over_the_whole_list() {
    let backend = fuz_testing::inert_app_backend(&SPEC, "http://localhost");
    let registry = assemble_action_registry(
        vec![spec("app_method")],
        &backend,
        || Arc::new("the app"),
        Some(Box::new(|app: Arc<&'static str>, _runtime| {
            assert_eq!(*app, "the app");
            Ok(vec![spec("extra_method")])
        })),
        Some(Box::new(|specs: &[ActionSpec]| {
            let methods: Vec<_> = specs.iter().map(|s| s.method).collect();
            assert_eq!(methods, ["app_method", "extra_method"]);
            vec![spec("final_method")]
        })),
    )
    .expect("the registry compiles");
    let mut methods: Vec<_> = registry.methods().collect();
    methods.sort_unstable();
    assert_eq!(methods, ["app_method", "extra_method", "final_method"]);
}

#[tokio::test]
async fn builds_no_app_without_an_extra_factory() {
    let backend = fuz_testing::inert_app_backend(&SPEC, "http://localhost");
    let built = AtomicBool::new(false);
    let registry = assemble_action_registry::<()>(
        vec![spec("app_method")],
        &backend,
        || {
            built.store(true, Ordering::Relaxed);
            Arc::new(())
        },
        None,
        None,
    )
    .expect("the registry compiles");
    assert!(!built.load(Ordering::Relaxed));
    assert_eq!(registry.methods().collect::<Vec<_>>(), ["app_method"]);
}

#[tokio::test]
async fn refuses_a_duplicate_the_final_factory_adds() {
    let backend = fuz_testing::inert_app_backend(&SPEC, "http://localhost");
    let error = assemble_action_registry::<()>(
        vec![spec("app_method")],
        &backend,
        || Arc::new(()),
        None,
        Some(Box::new(|_specs: &[ActionSpec]| vec![spec("app_method")])),
    )
    .expect_err("a duplicate method refuses the compile");
    assert!(matches!(error, StartupError::ActionRegistry(_)), "{error}");
}
