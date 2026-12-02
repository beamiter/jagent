use jagent::planning::{
    AgentRole, PlanError, PlanTask, PlanTaskId, TaskPlan, MAX_PLAN_JSON_BYTES, MAX_PLAN_TASKS,
};
use std::collections::BTreeSet;

fn id(name: &str) -> PlanTaskId {
    PlanTaskId::new(name).unwrap()
}
fn task(name: &str, dependencies: &[&str]) -> PlanTask {
    PlanTask::new(
        id(name),
        AgentRole::Coding,
        format!("Work on {name}"),
        dependencies.iter().map(|name| id(name)).collect(),
    )
    .unwrap()
}
fn set(names: &[&str]) -> BTreeSet<PlanTaskId> {
    names.iter().map(|name| id(name)).collect()
}
fn ready(plan: &TaskPlan, completed: &[&str], in_flight: &[&str]) -> Vec<String> {
    plan.ready_tasks(&set(completed), &set(in_flight))
        .unwrap()
        .iter()
        .map(|task| task.id().as_str().to_owned())
        .collect()
}

#[test]
fn diamond_projects_parallel_candidates_and_verified_dependencies() {
    let plan = TaskPlan::new(vec![
        task("review", &["code", "test"]),
        task("code", &["design"]),
        task("test", &["design"]),
        task("design", &[]),
    ])
    .unwrap();
    assert_eq!(ready(&plan, &[], &[]), ["design"]);
    assert_eq!(ready(&plan, &[], &["design"]), Vec::<String>::new());
    assert_eq!(ready(&plan, &["design"], &[]), ["code", "test"]);
    assert_eq!(ready(&plan, &["design"], &["code"]), ["test"]);
    assert_eq!(ready(&plan, &["design", "code"], &[]), ["test"]);
    assert_eq!(ready(&plan, &["design", "code", "test"], &[]), ["review"]);
    assert!(ready(&plan, &["design", "code", "test", "review"], &[]).is_empty());
}

#[test]
fn failed_task_can_be_rescheduled_without_unlocking_dependents() {
    let plan = TaskPlan::new(vec![task("build", &[]), task("verify", &["build"])]).unwrap();
    assert!(ready(&plan, &[], &["build"]).is_empty());
    assert_eq!(ready(&plan, &[], &[]), ["build"]);
    assert_eq!(ready(&plan, &["build"], &[]), ["verify"]);
}

#[test]
fn contradictory_recovery_snapshots_cannot_unlock_follow_up_work() {
    let plan = TaskPlan::new(vec![
        task("build", &[]),
        task("verify", &["build"]),
        task("review", &["verify"]),
    ])
    .unwrap();
    assert_eq!(
        plan.ready_tasks(&set(&["build"]), &set(&["build"])),
        Err(PlanError::ConflictingProjectionState(id("build")))
    );
    for (completed, in_flight) in [(&["verify"][..], &[][..]), (&[][..], &["verify"][..])] {
        assert_eq!(
            plan.ready_tasks(&set(completed), &set(in_flight)),
            Err(PlanError::UnverifiedProjectionDependency {
                task: id("verify"),
                dependency: id("build"),
            })
        );
    }
}

#[test]
fn graph_errors_are_rejected_before_projection() {
    assert_eq!(
        TaskPlan::new(vec![task("a", &[]), task("a", &[])]),
        Err(PlanError::DuplicateTask(id("a")))
    );
    assert_eq!(
        TaskPlan::new(vec![task("a", &["missing"])]),
        Err(PlanError::MissingDependency {
            task: id("a"),
            dependency: id("missing")
        })
    );
    assert_eq!(
        TaskPlan::new(vec![task("a", &["b"]), task("b", &["a"])]),
        Err(PlanError::Cycle)
    );
    assert_eq!(
        PlanTask::new(id("a"), AgentRole::Review, "Review", vec![id("a")]),
        Err(PlanError::SelfDependency(id("a")))
    );
    assert!(matches!(
        PlanTask::new(id("a"), AgentRole::Testing, "Test", vec![id("b"), id("b")]),
        Err(PlanError::DuplicateDependency { .. })
    ));
}

#[test]
fn role_and_identity_round_trip_preserve_order() {
    let roles = [
        AgentRole::Architect,
        AgentRole::Research,
        AgentRole::Coding,
        AgentRole::Testing,
        AgentRole::Review,
        AgentRole::Optimization,
    ];
    let tasks = roles
        .iter()
        .enumerate()
        .map(|(index, &role)| {
            PlanTask::new(id(&format!("task:{index}")), role, "Work", Vec::new()).unwrap()
        })
        .collect();
    let plan = TaskPlan::new(tasks).unwrap();
    let encoded = plan.to_json().unwrap();
    let restored = TaskPlan::from_json(&encoded).unwrap();
    assert_eq!(plan, restored);
    assert_eq!(ready(&plan, &[], &[]), ready(&restored, &[], &[]));
}

#[test]
fn version_duplicate_fields_and_unvalidated_snapshots_fail_closed() {
    let valid = r#"{"schema_version":1,"tasks":[{"id":"a","role":"coding","description":"work","dependencies":[]}]}"#;
    assert!(TaskPlan::from_json(valid).is_ok());
    assert_eq!(
        TaskPlan::from_json(&valid.replace("\"schema_version\":1", "\"schema_version\":2")),
        Err(PlanError::UnsupportedVersion(2))
    );
    assert_eq!(
        TaskPlan::from_json(&valid.replace("\"id\":\"a\"", "\"id\":\"a\",\"id\":\"b\"")),
        Err(PlanError::InvalidJson)
    );
    assert_eq!(
        TaskPlan::from_json(&valid.replace("\"id\":\"a\"", "\"id\":\" \"")),
        Err(PlanError::InvalidTaskId)
    );
    assert_eq!(
        TaskPlan::from_json(&valid.replace("\"dependencies\":[]", "\"dependencies\":[\"a\"]")),
        Err(PlanError::SelfDependency(id("a")))
    );
    assert_eq!(
        TaskPlan::from_json(&" ".repeat(MAX_PLAN_JSON_BYTES + 1)),
        Err(PlanError::JsonTooLarge)
    );
}

#[test]
fn bounds_and_unknown_runtime_task_ids_are_explicit() {
    assert_eq!(
        PlanTaskId::new("bad\nidentifier"),
        Err(PlanError::InvalidTaskId)
    );
    assert_eq!(PlanTaskId::new(" "), Err(PlanError::InvalidTaskId));
    assert_eq!(
        TaskPlan::new(
            (0..=MAX_PLAN_TASKS)
                .map(|index| task(&index.to_string(), &[]))
                .collect()
        ),
        Err(PlanError::TooManyTasks)
    );
    let plan = TaskPlan::new(vec![task("a", &[])]).unwrap();
    assert_eq!(
        plan.ready_tasks(&set(&["stale"]), &set(&[])),
        Err(PlanError::UnknownProjectionTask(id("stale")))
    );
    assert_eq!(
        plan.ready_tasks(&set(&[]), &set(&["stale"])),
        Err(PlanError::UnknownProjectionTask(id("stale")))
    );
    assert!(TaskPlan::new(Vec::new())
        .unwrap()
        .ready_tasks(&set(&[]), &set(&[]))
        .unwrap()
        .is_empty());
}
