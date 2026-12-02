//! Deterministic dependency planning for caller-owned Agent sessions.
//!
//! A ready task is a scheduling candidate. The caller still creates or resumes
//! its AgentSession, obtains approvals, executes, and verifies the result.
//! Completion and in-flight sets come from that authority on every projection.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

pub const PLAN_SCHEMA_VERSION: u32 = 1;
pub const MAX_PLAN_TASKS: usize = 256;
pub const MAX_PLAN_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_PLAN_TASK_ID_BYTES: usize = 192;
pub const MAX_PLAN_DESCRIPTION_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PlanTaskId(String);

impl PlanTaskId {
    pub fn new(value: impl Into<String>) -> Result<Self, PlanError> {
        let value = value.into();
        if value.trim().is_empty()
            || value.len() > MAX_PLAN_TASK_ID_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(PlanError::InvalidTaskId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlanTaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Architect,
    Research,
    Coding,
    Testing,
    Review,
    Optimization,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlanTask {
    id: PlanTaskId,
    role: AgentRole,
    description: String,
    dependencies: Vec<PlanTaskId>,
}

impl PlanTask {
    pub fn new(
        id: PlanTaskId,
        role: AgentRole,
        description: impl Into<String>,
        dependencies: Vec<PlanTaskId>,
    ) -> Result<Self, PlanError> {
        let description = description.into();
        if description.trim().is_empty() || description.len() > MAX_PLAN_DESCRIPTION_BYTES {
            return Err(PlanError::InvalidDescription(id));
        }
        if dependencies.len() > MAX_PLAN_TASKS {
            return Err(PlanError::TooManyDependencies(id));
        }
        let mut seen = BTreeSet::new();
        for dependency in &dependencies {
            if dependency == &id {
                return Err(PlanError::SelfDependency(id));
            }
            if !seen.insert(dependency) {
                return Err(PlanError::DuplicateDependency {
                    task: id,
                    dependency: dependency.clone(),
                });
            }
        }
        Ok(Self {
            id,
            role,
            description,
            dependencies,
        })
    }

    pub fn id(&self) -> &PlanTaskId {
        &self.id
    }
    pub fn role(&self) -> AgentRole {
        self.role
    }
    pub fn description(&self) -> &str {
        &self.description
    }
    pub fn dependencies(&self) -> &[PlanTaskId] {
        &self.dependencies
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskPlan {
    schema_version: u32,
    tasks: Vec<PlanTask>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidTaskId,
    InvalidDescription(PlanTaskId),
    TooManyTasks,
    TooManyDependencies(PlanTaskId),
    DuplicateTask(PlanTaskId),
    DuplicateDependency {
        task: PlanTaskId,
        dependency: PlanTaskId,
    },
    SelfDependency(PlanTaskId),
    MissingDependency {
        task: PlanTaskId,
        dependency: PlanTaskId,
    },
    Cycle,
    UnknownProjectionTask(PlanTaskId),
    ConflictingProjectionState(PlanTaskId),
    UnverifiedProjectionDependency {
        task: PlanTaskId,
        dependency: PlanTaskId,
    },
    UnsupportedVersion(u32),
    InvalidJson,
    JsonTooLarge,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTaskId => f.write_str("invalid or oversized task identifier"),
            Self::InvalidDescription(id) => write!(f, "invalid or oversized description for {id}"),
            Self::TooManyTasks => f.write_str("task plan exceeds task limit"),
            Self::TooManyDependencies(id) => write!(f, "dependency limit exceeded for {id}"),
            Self::DuplicateTask(id) => write!(f, "duplicate task {id}"),
            Self::DuplicateDependency { task, dependency } => {
                write!(f, "duplicate dependency {dependency} in {task}")
            }
            Self::SelfDependency(id) => write!(f, "task {id} depends on itself"),
            Self::MissingDependency { task, dependency } => {
                write!(f, "task {task} has missing dependency {dependency}")
            }
            Self::Cycle => f.write_str("task plan contains a dependency cycle"),
            Self::UnknownProjectionTask(id) => write!(f, "projection contains unknown task {id}"),
            Self::ConflictingProjectionState(id) => {
                write!(f, "task {id} is both completed and in flight")
            }
            Self::UnverifiedProjectionDependency { task, dependency } => {
                write!(
                    f,
                    "task {task} was admitted before dependency {dependency} was verified"
                )
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported task plan schema {version}")
            }
            Self::InvalidJson => f.write_str("invalid task plan JSON"),
            Self::JsonTooLarge => f.write_str("task plan JSON exceeds byte limit"),
        }
    }
}
impl std::error::Error for PlanError {}

impl TaskPlan {
    pub fn new(tasks: Vec<PlanTask>) -> Result<Self, PlanError> {
        if tasks.len() > MAX_PLAN_TASKS {
            return Err(PlanError::TooManyTasks);
        }
        let mut indices = BTreeMap::new();
        for (index, task) in tasks.iter().enumerate() {
            if indices.insert(&task.id, index).is_some() {
                return Err(PlanError::DuplicateTask(task.id.clone()));
            }
        }
        let mut remaining = vec![0; tasks.len()];
        let mut dependents = vec![Vec::new(); tasks.len()];
        for (index, task) in tasks.iter().enumerate() {
            remaining[index] = task.dependencies.len();
            for dependency in &task.dependencies {
                let Some(&parent) = indices.get(dependency) else {
                    return Err(PlanError::MissingDependency {
                        task: task.id.clone(),
                        dependency: dependency.clone(),
                    });
                };
                dependents[parent].push(index);
            }
        }
        let mut ready: VecDeque<_> = remaining
            .iter()
            .enumerate()
            .filter_map(|(index, &count)| (count == 0).then_some(index))
            .collect();
        let mut visited = 0;
        while let Some(index) = ready.pop_front() {
            visited += 1;
            for &dependent in &dependents[index] {
                remaining[dependent] -= 1;
                if remaining[dependent] == 0 {
                    ready.push_back(dependent);
                }
            }
        }
        if visited != tasks.len() {
            return Err(PlanError::Cycle);
        }
        let plan = Self {
            schema_version: PLAN_SCHEMA_VERSION,
            tasks,
        };
        if serde_json::to_vec(&plan)
            .map_err(|_| PlanError::InvalidJson)?
            .len()
            > MAX_PLAN_JSON_BYTES
        {
            return Err(PlanError::JsonTooLarge);
        }
        Ok(plan)
    }

    pub fn tasks(&self) -> &[PlanTask] {
        &self.tasks
    }

    /// Preserve declaration order. A failed, cancelled or unverified task must
    /// remain absent from `completed`; dependent tasks will remain blocked.
    /// Reject contradictory runtime snapshots before offering more work.
    pub fn ready_tasks(
        &self,
        completed: &BTreeSet<PlanTaskId>,
        in_flight: &BTreeSet<PlanTaskId>,
    ) -> Result<Vec<&PlanTask>, PlanError> {
        let known: BTreeSet<_> = self.tasks.iter().map(|task| &task.id).collect();
        for id in completed.iter().chain(in_flight) {
            if !known.contains(id) {
                return Err(PlanError::UnknownProjectionTask(id.clone()));
            }
        }
        let mut ready = Vec::new();
        for task in &self.tasks {
            let complete = completed.contains(&task.id);
            let running = in_flight.contains(&task.id);
            if complete && running {
                return Err(PlanError::ConflictingProjectionState(task.id.clone()));
            }
            let blocked = task.dependencies.iter().find(|id| !completed.contains(*id));
            match (complete || running, blocked) {
                (true, Some(dependency)) => {
                    return Err(PlanError::UnverifiedProjectionDependency {
                        task: task.id.clone(),
                        dependency: dependency.clone(),
                    });
                }
                (false, None) => ready.push(task),
                _ => {}
            }
        }
        Ok(ready)
    }

    pub fn to_json(&self) -> Result<String, PlanError> {
        serde_json::to_string(self).map_err(|_| PlanError::InvalidJson)
    }

    pub fn from_json(json: &str) -> Result<Self, PlanError> {
        if json.len() > MAX_PLAN_JSON_BYTES {
            return Err(PlanError::JsonTooLarge);
        }
        crate::validate_no_duplicate_members(json.as_bytes())
            .map_err(|_| PlanError::InvalidJson)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireTask {
            id: String,
            role: AgentRole,
            description: String,
            dependencies: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WirePlan {
            schema_version: u32,
            tasks: Vec<WireTask>,
        }
        let wire: WirePlan = serde_json::from_str(json).map_err(|_| PlanError::InvalidJson)?;
        if wire.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanError::UnsupportedVersion(wire.schema_version));
        }
        if wire.tasks.len() > MAX_PLAN_TASKS {
            return Err(PlanError::TooManyTasks);
        }
        let tasks = wire
            .tasks
            .into_iter()
            .map(|task| {
                PlanTask::new(
                    PlanTaskId::new(task.id)?,
                    task.role,
                    task.description,
                    task.dependencies
                        .into_iter()
                        .map(PlanTaskId::new)
                        .collect::<Result<_, _>>()?,
                )
            })
            .collect::<Result<_, _>>()?;
        Self::new(tasks)
    }
}
