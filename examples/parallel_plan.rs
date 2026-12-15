//! Project a two-worker schedule from a host-owned progress snapshot.
//! This fixture starts no workers and grants no command approvals.
use jagent::planning::{PlanError, PlanTaskId, TaskPlan};
use std::collections::BTreeSet;

fn main() -> Result<(), PlanError> {
    let plan = TaskPlan::from_json(
        r#"{
            "schema_version": 1,
            "tasks": [
                {"id":"code","role":"coding","description":"Implement change","dependencies":[]},
                {"id":"tests","role":"testing","description":"Write regression tests","dependencies":[]},
                {"id":"docs","role":"coding","description":"Update guide","dependencies":[]},
                {"id":"review","role":"review","description":"Review patch","dependencies":["code","tests","docs"]}
            ]
        }"#,
    )?;
    let code = PlanTaskId::new("code")?;
    let tests = PlanTaskId::new("tests")?;
    let docs = PlanTaskId::new("docs")?;
    let mut completed = BTreeSet::new();
    let mut running = BTreeSet::from([code.clone()]);

    // On resume, one worker is already busy. Only one new task fits.
    let next = plan.ready_tasks_with_limit(&completed, &running, 2)?;
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].id(), &tests);

    // Simulate admission. The host must record it before asking again.
    running.insert(tests.clone());
    assert!(plan
        .ready_tasks_with_limit(&completed, &running, 2)?
        .is_empty());

    // Once the host verifies the code change, the next slot goes to docs.
    running.remove(&code);
    completed.insert(code);
    let next = plan.ready_tasks_with_limit(&completed, &running, 2)?;
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].id(), &docs);
    running.insert(docs.clone());

    // Tests failed. Release their slot without marking them complete.
    running.remove(&tests);
    running.remove(&docs);
    completed.insert(docs);
    let retry = plan.ready_tasks_with_limit(&completed, &running, 2)?;
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].id(), &tests);

    // Only a verified retry unlocks review.
    completed.insert(tests);
    let ready = plan.ready_tasks_with_limit(&completed, &running, 2)?;
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].id().as_str(), "review");
    Ok(())
}

#[test]
fn schedule_respects_capacity_and_verification() -> Result<(), PlanError> {
    main()
}
