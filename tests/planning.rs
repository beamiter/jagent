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

#[test]
fn worker_limit_counts_all_running_tasks_and_preserves_ready_order() {
    let plan = TaskPlan::new(vec![
        task("review", &["code", "test"]),
        task("code", &["design"]),
        task("test", &["design"]),
        task("design", &[]),
        task("docs", &[]),
    ])
    .unwrap();
    let completed = set(&["design"]);
    let running = set(&["docs"]);
    for limit in [0, 1] {
        assert!(plan
            .ready_tasks_with_limit(&completed, &running, limit)
            .unwrap()
            .is_empty());
    }
    let next = plan
        .ready_tasks_with_limit(&completed, &running, 2)
        .unwrap();
    assert_eq!(next, [&plan.tasks()[1]]);
    for limit in [3, usize::MAX] {
        assert_eq!(
            plan.ready_tasks_with_limit(&completed, &running, limit),
            plan.ready_tasks(&completed, &running)
        );
    }
    // Reproject after one worker finishes. The unverified test still blocks review.
    assert_eq!(
        plan.ready_tasks_with_limit(&set(&["design", "code"]), &running, 2)
            .unwrap(),
        [&plan.tasks()[2]]
    );
}

#[test]
fn worker_limit_still_validates_the_entire_runtime_snapshot() {
    let plan = TaskPlan::new(vec![
        task("first", &[]),
        task("second", &[]),
        task("last", &["second"]),
    ])
    .unwrap();
    for (completed, running) in [
        (set(&["obsolete"]), set(&[])),
        (set(&["last"]), set(&[])),
        (set(&[]), set(&["last"])),
        (set(&["second"]), set(&["second"])),
    ] {
        let expected = plan.ready_tasks(&completed, &running).unwrap_err();
        for limit in [0, 1, 2] {
            assert_eq!(
                plan.ready_tasks_with_limit(&completed, &running, limit)
                    .unwrap_err(),
                expected
            );
        }
    }
}

#[test]
fn plan_json_rejects_excess_items_without_accepting_a_truncated_prefix() {
    for malformed in [
        r#"{"schema_version":1}"#,
        r#"{"schema_version":1,"tasks":null}"#,
        r#"{"schema_version":1,"tasks":[{"id":"a","role":"coding","description":"work"}]}"#,
        r#"{"schema_version":1,"tasks":[{"id":"a","role":"coding","description":"work","dependencies":null}]}"#,
    ] {
        assert_eq!(TaskPlan::from_json(malformed), Err(PlanError::InvalidJson));
    }
    let mut wire = serde_json::json!({"schema_version": 1, "tasks": (0..MAX_PLAN_TASKS)
        .map(|i| task(&format!("task-{i}"), &[])).collect::<Vec<_>>()});
    let full = TaskPlan::from_json(&wire.to_string()).unwrap();
    assert_eq!(full.tasks().len(), MAX_PLAN_TASKS);
    wire["tasks"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(task("extra", &[])));
    assert_eq!(
        TaskPlan::from_json(&wire.to_string()),
        Err(PlanError::TooManyTasks)
    );

    let mut deps = serde_json::json!({"schema_version": 1, "tasks": [task("only", &[])]});
    deps["tasks"][0]["dependencies"] = serde_json::json!(vec!["a"; MAX_PLAN_TASKS]);
    assert!(matches!(
        TaskPlan::from_json(&deps.to_string()),
        Err(PlanError::DuplicateDependency { .. })
    ));
    deps["tasks"][0]["dependencies"] = serde_json::json!(vec!["a"; 100_000]);
    assert_eq!(
        TaskPlan::from_json(&deps.to_string()),
        Err(PlanError::TooManyDependencies(id("only")))
    );
}

#[test]
fn canonical_json_limit_counts_escape_expansion_exactly() {
    let mut tasks = (0..42)
        .map(|i| {
            PlanTask::new(
                id(&i.to_string()),
                AgentRole::Review,
                "\u{1}".repeat(4096),
                vec![],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let last = |description: String| {
        PlanTask::new(id("tail"), AgentRole::Review, description, vec![]).unwrap()
    };
    tasks.push(last("x".into()));
    let initial = TaskPlan::new(tasks.clone()).unwrap().to_json().unwrap();
    let needed = MAX_PLAN_JSON_BYTES - initial.len() + 1;
    let description = "\u{1}".repeat(needed / 6) + &"x".repeat(needed % 6);
    *tasks.last_mut().unwrap() = last(description.clone());
    let plan = TaskPlan::new(tasks.clone()).unwrap();
    let encoded = plan.to_json().unwrap();
    assert_eq!(encoded.len(), MAX_PLAN_JSON_BYTES);
    assert_eq!(TaskPlan::from_json(&encoded).unwrap(), plan);
    *tasks.last_mut().unwrap() = last(description + "x");
    assert_eq!(TaskPlan::new(tasks), Err(PlanError::JsonTooLarge));
}
