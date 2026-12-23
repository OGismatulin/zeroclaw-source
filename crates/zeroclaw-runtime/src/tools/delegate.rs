use crate::agent::dispatcher::{ToolDispatcher, XmlToolDispatcher};
use crate::agent::loop_::{
    LoopKnobs, ResolvedAgentExecution, ResolvedIo, ResolvedModelAccess, ResolvedRuntimeKnobs,
    TOOL_LOOP_SESSION_KEY, ToolLoop, apply_text_tool_prompt_policy,
};
use crate::agent::prompt::{PromptContext, SystemPromptBuilder};
use crate::approval::ApprovalManager;
use crate::observability::traits::{Observer, ObserverEvent, ObserverMetric};
use crate::security::SecurityPolicy;
use crate::security::policy::ToolOperation;
use async_trait::async_trait;
use parking_lot::RwLock;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use zeroclaw_api::tool::{Tool, ToolOutput, ToolResult};
use zeroclaw_config::schema::{
    AliasedAgentConfig, Config, DelegateExecutionMode, DelegateToolConfig, ModelProviderConfig,
    ResolvedRuntime, RiskProfileConfig, RuntimeProfileConfig, SkillBundleConfig,
};
use zeroclaw_log::Instrument as _;
use zeroclaw_memory::Memory;
use zeroclaw_providers::{self, ChatMessage, ModelProvider, ProviderDispatch};
use zeroclaw_tools::memory_export::MemoryExportTool;
use zeroclaw_tools::memory_forget::MemoryForgetTool;
use zeroclaw_tools::memory_purge::MemoryPurgeTool;
use zeroclaw_tools::memory_recall::MemoryRecallTool;
use zeroclaw_tools::memory_store::MemoryStoreTool;

fn current_tool_loop_session_key() -> Option<String> {
    TOOL_LOOP_SESSION_KEY.try_with(Clone::clone).ok().flatten()
}

fn invalid_semantic_completion_error(agent_name: &str) -> String {
    crate::agent::turn::outcome::semantic_empty_terminal_completion_message(Some(agent_name))
}

fn delegate_failure_error(agent_name: &str, error: &anyhow::Error) -> String {
    if let Some(terminal) = error.chain().find_map(|source| {
        source.downcast_ref::<zeroclaw_providers::ReliableProviderTerminalFailure>()
    }) {
        // Reliable's aggregate is the durable retry diagnostic for delegated
        // task records; other typed terminal failures use the delivery projection.
        // fork(#23): the aggregate rides beneath the typed record as context.
        // fork(#85): the provider's own sentence goes first, the Jira notice
        // truncates at 300 characters. A 5xx body stays out (upstream #9544).
        let rendered = format!("{error:#}");
        let server_fault = terminal.kind()
            == zeroclaw_providers::ReliableProviderTerminalFailureKind::ProviderServer;
        return match terminal
            .detail()
            .filter(|detail| !server_fault && !rendered.contains(detail))
        {
            Some(detail) => format!("Agent '{agent_name}' failed: {detail} — {rendered}"),
            None => format!("Agent '{agent_name}' failed: {rendered}"),
        };
    }

    crate::agent::turn::outcome::terminal_completion_error_message(error, Some(agent_name))
        .unwrap_or_else(|| format!("Agent '{agent_name}' failed: {error}"))
}

async fn scope_delegate_session_key<F>(session_key: Option<String>, future: F) -> F::Output
where
    F: std::future::Future,
{
    TOOL_LOOP_SESSION_KEY.scope(session_key, future).await
}

/// Serializable result of a background delegate task.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BackgroundDelegateResult {
    pub task_id: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_sha256: Option<String>,
    pub status: BackgroundTaskStatus,
    pub output: Option<String>,
    pub error: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
    /// Liveness heartbeat, populated ON READ by `check_result`/`list_results`
    /// from the `{task_id}.progress.json` sidecar when the task is still
    /// running. Never written into `{task_id}.json` by the task itself
    /// (stays `None` there → skipped), so it cannot race the final write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Status of a background delegate task.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundTaskStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackgroundResultState {
    Running,
    Completed,
    Failed,
    Cancelled,
    Lost,
    TimedOut,
}

impl BackgroundResultState {
    fn from_file_status(status: &BackgroundTaskStatus) -> Self {
        match status {
            BackgroundTaskStatus::Running => Self::Running,
            BackgroundTaskStatus::Completed => Self::Completed,
            BackgroundTaskStatus::Failed => Self::Failed,
            BackgroundTaskStatus::Cancelled => Self::Cancelled,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Lost => "lost",
            Self::TimedOut => "timed_out",
        }
    }

    fn is_success(self) -> bool {
        self == Self::Completed
    }

    fn is_pending(self) -> bool {
        self == Self::Running
    }

    fn is_failure(self) -> bool {
        !matches!(self, Self::Running | Self::Completed)
    }
}

pub struct DelegateTool {
    agents: Arc<HashMap<String, AliasedAgentConfig>>,
    security: Arc<SecurityPolicy>,
    /// Global credential (from config.api_key) used when an agent has none set.
    global_credential: Option<String>,
    /// ModelProvider runtime options inherited from root config.
    provider_runtime_options: zeroclaw_providers::ModelProviderRuntimeOptions,
    /// Depth at which this tool instance lives in the delegation chain.
    depth: u32,
    /// Parent tool registry for agentic sub-agents.
    parent_tools: Arc<RwLock<Vec<Arc<dyn Tool>>>>,
    /// Runtime adapter used to build target-owned registries for independent
    /// agentic delegation.
    runtime: Option<Arc<dyn crate::platform::RuntimeAdapter>>,
    /// Inherited multimodal handling config for sub-agent loops.
    multimodal_config: zeroclaw_config::schema::MultimodalConfig,
    /// Global delegate tool config providing default timeout values.
    delegate_config: DelegateToolConfig,
    /// Workspace directory inherited from the root agent context.
    workspace_dir: PathBuf,
    /// Cancellation token for cascade control of background tasks.
    cancellation_token: CancellationToken,
    /// Optional memory instance for namespace isolation on delegate agents.
    memory: Option<Arc<dyn Memory>>,
    /// nested model provider map for brain resolution.
    providers_models: Arc<HashMap<String, HashMap<String, ModelProviderConfig>>>,
    /// named risk profiles for delegation depth and timeout resolution.
    risk_profiles: Arc<HashMap<String, RiskProfileConfig>>,
    /// named runtime profiles for agentic/tools/iteration resolution.
    runtime_profiles: Arc<HashMap<String, RuntimeProfileConfig>>,
    /// named skill bundles for skills-directory resolution.
    skill_bundles: Arc<HashMap<String, SkillBundleConfig>>,
    /// Optional handle to the loaded root config used to resolve delegate
    /// reachability, target mode, and per-target `SecurityPolicy` at delegate
    /// time. When unset (legacy unit-test constructors), DelegateTool falls
    /// back to using `self.security` for the spawned inner DelegateTool.
    root_config: Option<Arc<Config>>,
    /// The daemon's shared live-config handle, when the registry that built
    /// this tool had one. `root_config` above is a *snapshot* taken at
    /// construction; every nested registry this tool builds must additionally
    /// receive this handle so the target's per-execution resolvers (plugin
    /// `[plugins.entries.config]`, `send_via` peer-group authority) follow
    /// config reloads and credential rotation instead of the startup snapshot.
    /// `None` for one-shot / non-daemon callers, which keep the documented
    /// snapshot fallback.
    live_config: Option<Arc<RwLock<Config>>>,
    /// Alias of the agent that owns this DelegateTool. Excluded from the
    /// advertised roster so an agent is never offered itself as a
    /// delegation target. Empty when unset (legacy unit-test constructors).
    caller_alias: String,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ResearchDispatch {
    action: String,
    run_id: String,
    attempt: u8,
    prepared_task_id: String,
}

impl ResearchDispatch {
    fn parse(args: &serde_json::Value) -> Option<Self> {
        let request: Self = serde::Deserialize::deserialize(args).ok()?;
        (request.action == "launch_research"
            && (1..=3).contains(&request.attempt)
            && Self::valid_id(&request.run_id)
            && Self::valid_id(&request.prepared_task_id))
        .then_some(request)
    }

    fn valid_id(raw: &str) -> bool {
        uuid::Uuid::parse_str(raw).is_ok_and(|id| id.hyphenated().to_string() == raw)
    }

    fn matches(&self, response: &serde_json::Value) -> bool {
        response["run_id"] == self.run_id
            && response["attempt"] == self.attempt
            && response["prepared_task_id"] == self.prepared_task_id
    }

    fn receipt(&self, status: &str, task_id: Option<&str>, error: Option<&str>) -> ToolResult {
        let mut output = json!({"status": status, "run_id": self.run_id, "attempt": self.attempt, "prepared_task_id": self.prepared_task_id});
        if let Some(id) = task_id {
            output["delegate_task_id"] = json!(id);
        }
        if let Some(code) = error {
            output["error_code"] = json!(code);
        }
        ToolResult {
            success: status != "rejected",
            output: ToolOutput::json(output),
            error: None,
        }
    }

    async fn helper(
        &self,
        shell: &dyn Tool,
        timeout: u64,
        subcommand: &str,
        task_id: Option<&str>,
    ) -> Option<(bool, serde_json::Value)> {
        let mut command = format!(
            "python3 skills/jira/scripts/jira_analysis_run.py {subcommand} --run-id {} --attempt {} --prepared-task-id {}",
            self.run_id, self.attempt, self.prepared_task_id
        );
        if let Some(id) = task_id {
            command.push_str(" --task-id ");
            command.push_str(id);
        }
        use super::shell::NATIVE_EXIT_CODE;
        let (result, code) = NATIVE_EXIT_CODE
            .scope(std::cell::Cell::new(None), async {
                let result = shell
                    .execute(
                        json!({"command": command, "approved": false, "timeout_secs": timeout}),
                    )
                    .await;
                (result, NATIVE_EXIT_CODE.with(std::cell::Cell::get))
            })
            .await;
        let result = result.ok()?;
        if !matches!((result.success, code), (true, Some(0)) | (false, Some(1))) {
            return None;
        }
        if result.output.len() > 64 * 1024 {
            return None;
        }
        let response = serde_json::from_str(result.output.as_str()).ok()?;
        self.matches(&response)
            .then_some((result.success, response))
    }

    fn launch_args(response: &serde_json::Value) -> Option<(&str, &str, &str)> {
        let call = response["delegate_call"].as_object()?;
        let agent = call.get("agent")?.as_str()?;
        let prompt = call.get("prompt")?.as_str()?;
        let sha = response["expected_prompt_sha256"].as_str()?;
        (call.len() == 3
            && call.get("background")?.as_bool()?
            && !agent.is_empty()
            && response["agent"] == agent
            && response["kind"]
                .as_str()
                .is_some_and(|kind| !kind.is_empty() && response["phase"] == kind)
            && response["requested_model"]
                .as_str()
                .is_some_and(|model| !model.trim().is_empty())
            && !prompt.is_empty()
            && prompt.trim() == prompt
            && format!("{:x}", Sha256::digest(prompt.as_bytes())) == sha)
            .then_some((agent, prompt, sha))
    }
}

enum BackgroundLaunch {
    RefusedBeforeSpawn(anyhow::Result<ToolResult>),
    FailedUncertain(anyhow::Error),
    Launched {
        task_id: String,
        prompt_sha256: String,
    },
}

enum BackgroundFailure {
    Cancelled,
    Failed(String),
}

struct BackgroundTaskOwner {
    token: Option<CancellationToken>,
    settlement: tokio::sync::Mutex<()>,
}

struct BackgroundTaskLease {
    task_id: String,
    owner: Option<Arc<BackgroundTaskOwner>>,
}

impl BackgroundTaskLease {
    fn owner(&self) -> &BackgroundTaskOwner {
        self.owner.as_deref().expect("lease owner remains present")
    }
}

impl Drop for BackgroundTaskLease {
    fn drop(&mut self) {
        let mut owners = DelegateTool::background_task_cancels().lock();
        let lease_owner = self.owner.take().expect("lease owner remains present");
        let same_owner = owners
            .get(&self.task_id)
            .is_some_and(|owner| Arc::ptr_eq(owner, &lease_owner));
        drop(lease_owner);
        if same_owner
            && owners
                .get(&self.task_id)
                .is_some_and(|owner| Arc::strong_count(owner) == 1)
        {
            owners.remove(&self.task_id);
        }
        drop(owners);
        #[cfg(test)]
        {
            let barrier = background_lease_drop_hook()
                .lock()
                .as_ref()
                .filter(|(task_id, _)| task_id == &self.task_id)
                .map(|(_, barrier)| Arc::clone(barrier));
            if let Some(barrier) = barrier {
                barrier.wait();
            }
        }
    }
}

#[cfg(test)]
type BackgroundLeaseDropHook = parking_lot::Mutex<Option<(String, Arc<std::sync::Barrier>)>>;

#[cfg(test)]
fn background_lease_drop_hook() -> &'static BackgroundLeaseDropHook {
    static HOOK: std::sync::OnceLock<BackgroundLeaseDropHook> = std::sync::OnceLock::new();
    HOOK.get_or_init(|| parking_lot::Mutex::new(None))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DelegateAdmission {
    /// This call entered through the user-visible `delegate` tool and must run
    /// caller-side tool authorization plus target reachability checks.
    Required,
    Prevalidated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DelegateAction {
    Delegate,
    LaunchResearch,
    CheckResult,
    ListResults,
    CancelTask,
    AwaitSessions,
}

impl DelegateAction {
    const ALL: [Self; 6] = [
        Self::Delegate,
        Self::LaunchResearch,
        Self::CheckResult,
        Self::ListResults,
        Self::CancelTask,
        Self::AwaitSessions,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Delegate => "delegate",
            Self::LaunchResearch => "launch_research",
            Self::CheckResult => "check_result",
            Self::ListResults => "list_results",
            Self::CancelTask => "cancel_task",
            Self::AwaitSessions => "await_sessions",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|action| action.as_str() == value)
    }

    fn schema_values() -> Vec<&'static str> {
        Self::ALL.into_iter().map(Self::as_str).collect()
    }

    fn usage() -> String {
        Self::schema_values().join("/")
    }
}

pub(crate) struct IndependentTargetTools {
    pub(crate) tools: crate::tools::scoped::ScopedToolRegistry,
    /// The deferred-MCP + pinned-resources system-prompt section (empty unless
    /// the target has granted MCP bundles under deferred loading).
    deferred_section: String,
    /// Live handle to the deferred-MCP activated set (Some only when a deferred
    /// `tool_search` tool was registered), threaded into the sub-agent turn loop.
    activated_handle: Option<Arc<std::sync::Mutex<crate::tools::ActivatedToolSet>>>,
    workspace_dir: PathBuf,
    skills: Vec<crate::skills::Skill>,
}

impl DelegateTool {
    /// Canonical tool name. Referenced by `REENTRANT_AGENT_TOOLS` so a
    /// rename cannot desync the two.
    pub const NAME: &'static str = "delegate";
    const MAX_AWAIT_SESSIONS_TIMEOUT: Duration = Duration::from_secs(120);
    const MAX_AWAIT_SESSION_TASK_IDS: usize = 128;
    const INDEPENDENT_ALWAYS_ASK_DOC_REF: &'static str =
        "ZeroClaw docs, \"Delegation & SubAgents\" > \"What's not supported\"";

    pub fn new(
        agents: HashMap<String, AliasedAgentConfig>,
        global_credential: Option<String>,
        security: Arc<SecurityPolicy>,
    ) -> Self {
        Self::new_with_options(
            agents,
            global_credential,
            security,
            zeroclaw_providers::ModelProviderRuntimeOptions::default(),
        )
    }

    pub fn new_with_options(
        agents: HashMap<String, AliasedAgentConfig>,
        global_credential: Option<String>,
        security: Arc<SecurityPolicy>,
        provider_runtime_options: zeroclaw_providers::ModelProviderRuntimeOptions,
    ) -> Self {
        Self {
            agents: Arc::new(agents),
            security,
            global_credential,
            provider_runtime_options,
            depth: 0,
            parent_tools: Arc::new(RwLock::new(Vec::new())),
            runtime: None,
            multimodal_config: zeroclaw_config::schema::MultimodalConfig::default(),
            delegate_config: DelegateToolConfig::default(),
            workspace_dir: PathBuf::new(),
            cancellation_token: CancellationToken::new(),
            memory: None,
            providers_models: Arc::new(HashMap::new()),
            risk_profiles: Arc::new(HashMap::new()),
            runtime_profiles: Arc::new(HashMap::new()),
            skill_bundles: Arc::new(HashMap::new()),
            root_config: None,
            live_config: None,
            caller_alias: String::new(),
        }
    }

    /// Create a DelegateTool for a sub-agent (with incremented depth).
    /// When sub-agents eventually get their own tool registry, construct
    /// their DelegateTool via this method with `depth: parent.depth + 1`.
    pub fn with_depth(
        agents: HashMap<String, AliasedAgentConfig>,
        global_credential: Option<String>,
        security: Arc<SecurityPolicy>,
        depth: u32,
    ) -> Self {
        Self::with_depth_and_options(
            agents,
            global_credential,
            security,
            depth,
            zeroclaw_providers::ModelProviderRuntimeOptions::default(),
        )
    }

    pub fn with_depth_and_options(
        agents: HashMap<String, AliasedAgentConfig>,
        global_credential: Option<String>,
        security: Arc<SecurityPolicy>,
        depth: u32,
        provider_runtime_options: zeroclaw_providers::ModelProviderRuntimeOptions,
    ) -> Self {
        Self {
            agents: Arc::new(agents),
            security,
            global_credential,
            provider_runtime_options,
            depth,
            parent_tools: Arc::new(RwLock::new(Vec::new())),
            runtime: None,
            multimodal_config: zeroclaw_config::schema::MultimodalConfig::default(),
            delegate_config: DelegateToolConfig::default(),
            workspace_dir: PathBuf::new(),
            cancellation_token: CancellationToken::new(),
            memory: None,
            providers_models: Arc::new(HashMap::new()),
            risk_profiles: Arc::new(HashMap::new()),
            runtime_profiles: Arc::new(HashMap::new()),
            skill_bundles: Arc::new(HashMap::new()),
            root_config: None,
            live_config: None,
            caller_alias: String::new(),
        }
    }

    /// Attach parent tools used to build sub-agent allowlist registries.
    pub fn with_parent_tools(mut self, parent_tools: Arc<RwLock<Vec<Arc<dyn Tool>>>>) -> Self {
        self.parent_tools = parent_tools;
        self
    }

    /// Attach the runtime adapter used to build target-owned tools for
    /// independent agentic delegation.
    pub fn with_runtime(mut self, runtime: Arc<dyn crate::platform::RuntimeAdapter>) -> Self {
        self.runtime = Some(runtime);
        self
    }

    /// Attach multimodal configuration for sub-agent tool loops.
    pub fn with_multimodal_config(
        mut self,
        config: zeroclaw_config::schema::MultimodalConfig,
    ) -> Self {
        self.multimodal_config = config;
        self
    }

    /// Attach global delegate tool configuration for default timeout values.
    pub fn with_delegate_config(mut self, config: DelegateToolConfig) -> Self {
        self.delegate_config = config;
        self
    }

    /// Return a shared handle to the parent tools list.
    /// Callers can push additional tools (e.g. MCP wrappers) after construction.
    pub fn parent_tools_handle(&self) -> Arc<RwLock<Vec<Arc<dyn Tool>>>> {
        Arc::clone(&self.parent_tools)
    }

    /// Attach the workspace directory for system prompt enrichment.
    pub fn with_workspace_dir(mut self, workspace_dir: PathBuf) -> Self {
        self.workspace_dir = workspace_dir;
        self
    }

    fn agent_workspace(&self, agent_alias: &str) -> Option<PathBuf> {
        self.root_config
            .as_ref()
            .map(|cfg| cfg.agent_workspace_dir(agent_alias))
    }

    /// Attach a cancellation token for cascade control of background tasks.
    /// When the token is cancelled, all background sub-agents are aborted.
    pub fn with_cancellation_token(mut self, token: CancellationToken) -> Self {
        self.cancellation_token = token;
        self
    }

    /// Return the cancellation token for external cascade control.
    pub fn cancellation_token(&self) -> &CancellationToken {
        &self.cancellation_token
    }

    /// Attach memory for namespace isolation on delegate agents.
    pub fn with_memory(mut self, memory: Arc<dyn Memory>) -> Self {
        self.memory = Some(memory);
        self
    }

    /// Attach nested model provider map for brain resolution.
    pub fn with_providers_models(
        mut self,
        m: HashMap<String, HashMap<String, ModelProviderConfig>>,
    ) -> Self {
        self.providers_models = Arc::new(m);
        self
    }

    /// Attach risk profiles for depth/timeout resolution.
    pub fn with_risk_profiles(mut self, m: HashMap<String, RiskProfileConfig>) -> Self {
        self.risk_profiles = Arc::new(m);
        self
    }

    /// Attach runtime profiles for agentic/tools/iteration resolution.
    pub fn with_runtime_profiles(mut self, m: HashMap<String, RuntimeProfileConfig>) -> Self {
        self.runtime_profiles = Arc::new(m);
        self
    }

    /// Attach skill bundles for skills-directory resolution.
    pub fn with_skill_bundles(mut self, m: HashMap<String, SkillBundleConfig>) -> Self {
        self.skill_bundles = Arc::new(m);
        self
    }

    /// Attach the loaded root config so DelegateTool can resolve delegate
    /// reachability, target mode, and per-target `SecurityPolicy` from the
    /// canonical agent config at delegate time.
    pub fn with_root_config(mut self, config: Arc<Config>) -> Self {
        self.root_config = Some(config);
        self
    }

    /// Attach the daemon's shared live-config handle alongside
    /// [`Self::with_root_config`].
    ///
    /// `with_root_config` supplies the snapshot this tool reads synchronously
    /// (reachability, target mode, per-target policy). This supplies the handle
    /// that every *nested* registry built for a delegated target needs so its
    /// per-execution resolvers follow reloads. Passing `None` is the documented
    /// one-shot behavior and keeps the snapshot fallback; dropping the handle
    /// when the caller has one silently pins delegated plugin tools to startup
    /// config for the parent's whole lifetime.
    pub fn with_live_config(mut self, live_config: Option<Arc<RwLock<Config>>>) -> Self {
        self.live_config = live_config;
        self
    }

    /// Set the owning agent's alias so it can be excluded from the
    /// advertised delegation roster (an agent must never delegate to
    /// itself).
    pub fn with_caller_alias(mut self, alias: impl Into<String>) -> Self {
        self.caller_alias = alias.into();
        self
    }

    pub(crate) fn policy_for_target(
        &self,
        target_alias: &str,
    ) -> anyhow::Result<Arc<SecurityPolicy>> {
        let Some(config) = self.root_config.as_ref() else {
            return Ok(Arc::clone(&self.security));
        };
        if !self.security.delegation_policy.permits() {
            let remediation = if self.security.risk_profile_name.trim().is_empty() {
                "set the caller risk profile's delegation_policy mode = \"allow\"".to_string()
            } else {
                format!(
                    "set [risk_profiles.{}].delegation_policy mode = \"allow\"",
                    self.security.risk_profile_name
                )
            };
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({
                        "target_agent": target_alias,
                        "caller_alias": self.caller_alias,
                        "caller_risk_profile": self.security.risk_profile_name,
                    })),
                "delegate refused: caller delegation_policy forbids delegation"
            );
            return Err(anyhow::Error::msg(format!(
                "delegation is forbidden for caller {:?} by risk profile {:?} \
                 delegation_policy; {remediation}",
                self.caller_alias, self.security.risk_profile_name
            )));
        }

        // Resolve reachability and execution mode through `Config` so
        // admission follows the same canonical roster advertised to callers.
        let Some(target_mode) = config.delegate_target_mode(&self.caller_alias, target_alias)
        else {
            let error = self.unreachable_target_error(config, target_alias);
            let caller_profile = config
                .agents
                .get(&self.caller_alias)
                .map(|agent| agent.risk_profile.trim())
                .unwrap_or_default();
            let target_profile = config
                .agents
                .get(target_alias)
                .map(|agent| agent.risk_profile.trim())
                .unwrap_or_default();
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({
                        "target_agent": target_alias,
                        "caller_alias": self.caller_alias,
                        "caller_risk_profile": caller_profile,
                        "target_risk_profile": target_profile,
                    })),
                "delegate refused: target not in caller's reachable set"
            );
            return Err(anyhow::Error::msg(error));
        };

        let mut target_policy = SecurityPolicy::for_agent(config, target_alias).map_err(|e| {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({
                        "target_agent": target_alias,
                        "caller_alias": self.caller_alias,
                        "error": format!("{}", e),
                    })),
                "delegate: could not resolve target's security policy"
            );
            anyhow::Error::msg(format!(
                "could not resolve security policy for delegate target {target_alias:?}: {e}"
            ))
        })?;

        if target_mode == DelegateExecutionMode::Bounded {
            target_policy.tracker = self.security.tracker.clone();

            if self.security.risk_profile_name == target_policy.risk_profile_name {
                target_policy.workspace_dir = self.security.workspace_dir.clone();
            }
        }

        Ok(Arc::new(target_policy))
    }

    fn unreachable_target_error(&self, config: &Config, target_alias: &str) -> String {
        let Some(caller) = config.agents.get(&self.caller_alias) else {
            return format!(
                "delegate target {target_alias:?} is not reachable because caller {:?} \
                 is not present in the loaded agents config",
                self.caller_alias
            );
        };

        let Some(target) = config.agents.get(target_alias) else {
            return format!(
                "delegate target {target_alias:?} is not reachable from {:?}: \
                 no agent with that alias exists in the loaded config",
                self.caller_alias
            );
        };

        let explicitly_configured = caller
            .delegates
            .iter()
            .any(|target| target.agent().trim() == target_alias);

        if !target.enabled {
            return format!(
                "delegate target {target_alias:?} is not reachable from {:?}: \
                 the target agent is disabled",
                self.caller_alias
            );
        }

        let caller_profile = caller.risk_profile.trim();
        let target_profile = target.risk_profile.trim();
        if caller.delegate_same_risk_profile
            && !explicitly_configured
            && !caller_profile.is_empty()
            && !target_profile.is_empty()
            && caller_profile != target_profile
        {
            return format!(
                "delegate target {target_alias:?} is not reachable from {:?}: \
                 different risk profile (caller uses {caller_profile:?}, target uses \
                 {target_profile:?}). delegate_same_risk_profile only reaches agents \
                 with the same risk profile; add an explicit [agents.{}].delegates \
                 entry with the intended mode, or change one agent's risk_profile.",
                self.caller_alias, self.caller_alias
            );
        }

        if !caller.delegate_same_risk_profile && !explicitly_configured {
            return format!(
                "delegate target {target_alias:?} is not reachable from {:?}: \
                 delegate_same_risk_profile is disabled and the target is not listed \
                 in [agents.{}].delegates",
                self.caller_alias, self.caller_alias
            );
        }

        format!(
            "delegate target {target_alias:?} is not reachable from {:?}; \
             add it to [agents.{}].delegates or share a risk profile with \
             delegate_same_risk_profile enabled",
            self.caller_alias, self.caller_alias
        )
    }

    fn mode_for_target(&self, target_alias: &str) -> DelegateExecutionMode {
        self.root_config
            .as_ref()
            .and_then(|config| config.delegate_target_mode(&self.caller_alias, target_alias))
            .unwrap_or(DelegateExecutionMode::Bounded)
    }

    fn independent_always_ask_refusal(&self, target_alias: &str) -> Option<ToolResult> {
        let config = self.root_config.as_ref()?;
        if config.delegate_target_mode(&self.caller_alias, target_alias)
            != Some(DelegateExecutionMode::Independent)
        {
            return None;
        }

        let target_agent = config.agents.get(target_alias)?;
        let target_risk_profile = target_agent.risk_profile.trim();
        if target_risk_profile.is_empty() {
            return None;
        }

        let profile = config.risk_profiles.get(target_risk_profile)?;
        let always_ask_entries: Vec<String> = profile
            .always_ask
            .iter()
            .map(|entry| entry.trim())
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect();
        if always_ask_entries.is_empty() {
            return None;
        }
        let always_ask_label = always_ask_entries.join(", ");

        ::zeroclaw_log::record!(
            WARN,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                .with_attrs(::serde_json::json!({
                    "error_key": "delegate.independent_always_ask_unsupported",
                    "caller_alias": self.caller_alias,
                    "target_agent": target_alias,
                    "target_risk_profile": target_risk_profile,
                    "always_ask": always_ask_entries.clone(),
                })),
            "delegate refused: independent target has always_ask entries"
        );

        Some(ToolResult {
            success: false,
            output: ToolOutput::default(),
            error: Some(format!(
                "delegate target {target_alias:?} cannot run in independent mode from {:?}: \
                 risk profile {target_risk_profile:?} has always_ask entries ({}). \
                 See {}.",
                self.caller_alias,
                always_ask_label,
                Self::INDEPENDENT_ALWAYS_ASK_DOC_REF
            )),
        })
    }

    fn build_target_provider(
        &self,
        model_provider: &str,
        provider_type: &str,
        credential: Option<&str>,
    ) -> anyhow::Result<(Box<dyn ModelProvider>, String, String)> {
        if let Some(config) = self.root_config.as_deref()
            && let Some((family, alias)) = model_provider.split_once('.')
        {
            let mut options =
                zeroclaw_providers::provider_runtime_options_for_alias(config, family, alias);
            if options.zeroclaw_dir.is_none() {
                options.zeroclaw_dir = self.provider_runtime_options.zeroclaw_dir.clone();
            }
            // D2: wrap in ReliableModelProvider (same harness as the
            // orchestrator) so a transient transport error gets same-provider
            // retry instead of killing the subagent on the first blip. The
            // `_for_alias` builder does NOT call `with_model_fallbacks`, so the
            // analyst failure-domain is preserved — no cross-provider collapse
            // into deepseek. `api_url = None` keeps the prior behavior (the
            // URI is resolved from the alias config).
            // fork(#27): keep the alias resilient builder with codex zeroclaw_dir inheritance instead of
            // upstream's build_session_model_provider; model_routes still route as upstream does.
            // The alias model comes from the root config, as upstream's builder reads it.
            let model = config
                .providers
                .models
                .find(family, alias)
                .and_then(|entry| entry.model.as_deref())
                .map(str::trim)
                .filter(|model| !model.is_empty())
                .map_or_else(|| self.resolve_brain(model_provider).2, str::to_string);
            let provider = if config.model_routes.is_empty() {
                zeroclaw_providers::create_resilient_model_provider_for_alias(
                    config,
                    family,
                    alias,
                    credential,
                    None,
                    &config.reliability,
                    &options,
                )?
            } else {
                zeroclaw_providers::create_routed_model_provider_with_options(
                    config,
                    model_provider,
                    credential,
                    None,
                    &config.reliability,
                    &config.model_routes,
                    &model,
                    &options,
                )?
            };
            return Ok((provider, model_provider.to_string(), model));
        }
        // Bare-name fall-through (no dotted alias / no root_config). NOTE:
        // `create_resilient_model_provider_with_options` DOES apply the global
        // `[reliability] model_fallbacks` map, which would collapse a failing
        // provider into deepseek. That is fine here because analysts always
        // use dotted aliases and therefore hit the `_for_alias` branch above
        // (which does NOT call `with_model_fallbacks`). Do NOT unify the two
        // branches onto this fallback-collapse path — it would erase the
        // analyst failure-domain separation.
        let reliability = self
            .root_config
            .as_deref()
            .map(|c| c.reliability.clone())
            .unwrap_or_default();
        let provider = zeroclaw_providers::create_resilient_model_provider_with_options(
            provider_type,
            credential,
            None,
            &reliability,
            &self.provider_runtime_options,
        )?;
        let (_, _, model, _) = self.resolve_brain(model_provider);
        Ok((provider, provider_type.to_string(), model))
    }

    async fn memory_for_target_agent(
        &self,
        agent_name: &str,
    ) -> anyhow::Result<Option<Arc<dyn Memory>>> {
        let Some(config) = self.root_config.as_deref() else {
            return Ok(self.memory.clone());
        };

        let api_key = config
            .resolved_model_provider_for_agent(agent_name)
            .and_then(|(_, _, cfg)| cfg.api_key.as_deref());
        zeroclaw_memory::create_memory_for_agent(config, agent_name, api_key)
            .await
            .map(Some)
    }

    fn memory_tools_for_target(
        memory: Arc<dyn Memory>,
        security: Arc<SecurityPolicy>,
    ) -> Vec<Box<dyn Tool>> {
        vec![
            Box::new(MemoryStoreTool::new(memory.clone(), security.clone())),
            Box::new(MemoryRecallTool::new(memory.clone())),
            Box::new(MemoryForgetTool::new(memory.clone(), security.clone())),
            Box::new(MemoryExportTool::new(memory.clone())),
            Box::new(MemoryPurgeTool::new(memory, security)),
        ]
    }

    pub(crate) async fn independent_agentic_tools_for_target(
        &self,
        agent_name: &str,
        target_policy: Arc<SecurityPolicy>,
    ) -> anyhow::Result<IndependentTargetTools> {
        let config = self
            .root_config
            .as_ref()
            .ok_or_else(|| anyhow::Error::msg("independent delegation requires root config"))?;
        let runtime =
            self.runtime.as_ref().cloned().ok_or_else(|| {
                anyhow::Error::msg("independent delegation requires runtime adapter")
            })?;
        let risk_profile = config
            .risk_profile_for_agent(agent_name)
            .cloned()
            .ok_or_else(|| {
                anyhow::Error::msg(format!(
                    "Agent '{agent_name}' is agentic but its risk profile is not configured"
                ))
            })?;
        let memory = self
            .memory_for_target_agent(agent_name)
            .await?
            .ok_or_else(|| {
                anyhow::Error::msg(format!(
                    "Failed to initialize memory for independent delegate target '{agent_name}'"
                ))
            })?;
        let composio_key = if config.composio.enabled {
            config.composio.api_key.as_deref()
        } else {
            None
        };
        let composio_entity_id = if config.composio.enabled {
            Some(config.composio.entity_id.as_str())
        } else {
            None
        };
        let target_api_key = config
            .resolved_model_provider_for_agent(agent_name)
            .and_then(|(_, _, provider)| provider.api_key.as_deref());

        let all_tools_result = crate::tools::all_tools_with_runtime(
            Arc::clone(config),
            &target_policy,
            &risk_profile,
            agent_name,
            runtime.clone(),
            memory,
            composio_key,
            composio_entity_id,
            &config.browser,
            &config.http_request,
            &config.web_fetch,
            &target_policy.workspace_dir,
            &config.agents,
            target_api_key,
            config,
            None,
            false,
            None,
            None,
            None,
            // The delegated target's registry is built once, here, but its
            // plugin tools and `send_via` authority resolve per execution. They
            // must resolve against the daemon's shared handle, not the
            // `root_config` snapshot this DelegateTool captured at
            // construction - otherwise a reload or credential rotation is
            // invisible to every delegated plugin tool for the parent's whole
            // lifetime. `None` only when the parent registry itself had no live
            // handle (one-shot callers), which keeps the snapshot fallback.
            self.live_config.clone(),
        );

        let target_workspace = config.agent_workspace_dir(agent_name);
        let skills = crate::skills::load_skills_for_agent_from_config(config, agent_name);

        let assembled = crate::tools::scoped::ScopedToolRegistry::assemble(
            crate::tools::scoped::ScopedAssembly {
                config,
                agent_alias: agent_name,
                security: &target_policy,
                built: all_tools_result,
                skills: &skills,
                runtime,
                caller_allowed: None,
                connect_mcp: true,
                connect_peripherals: false,
                exclude_memory: false,
                acp_delivery: false,
                list_deferred_mcp_specs: false,
                emit_assembly_logs: true,
                // Delegate: targets are short-lived independent chat
                // sessions with no cross-turn reuse contract, so the
                // per-call `connect_all` is the correct choice. The
                // daemon heartbeat worker is the only `mcp_registry`
                // supplier.
                mcp_registry: None,
            },
        )
        .await;
        // Independent delegation injects one combined MCP prompt block: the harness
        // composes the deferred tool-search listing with any pinned MCP resources, so
        // this can no longer silently lose pinned resources the way a raw-field
        // destructure could (see `ScopedAssembled::combined_mcp_prompt_section`).
        let deferred_section = assembled.combined_mcp_prompt_section();
        let crate::tools::scoped::ScopedAssembled {
            mut registry,
            activated_handle,
            ..
        } = assembled;
        // Strip the delegate tool from the ALREADY-sealed registry via the
        // `retain` mutator - no unseal/reseal round-trip through a raw `Vec`.
        // Same set removed as before (`tool.name() != Self::NAME`).
        registry.retain(|tool| tool.name() != Self::NAME);
        Ok(IndependentTargetTools {
            tools: registry,
            deferred_section,
            activated_handle,
            workspace_dir: target_workspace,
            skills,
        })
    }

    /// Resolve `model_provider` ("type.alias") → (provider_type, credential, model, temperature).
    fn resolve_brain(&self, model_provider: &str) -> (String, Option<String>, String, Option<f64>) {
        if let Some((type_key, alias_key)) = model_provider.split_once('.')
            && let Some(alias_map) = self.providers_models.get(type_key)
            && let Some(cfg) = alias_map.get(alias_key)
        {
            return (
                type_key.to_string(),
                if cfg.requires_openai_auth {
                    cfg.api_key.clone()
                } else {
                    cfg.api_key
                        .clone()
                        .or_else(|| self.global_credential.clone())
                },
                cfg.model.clone().unwrap_or_default(),
                cfg.temperature,
            );
        }
        let type_key = model_provider
            .split_once('.')
            .map_or(model_provider, |(t, _)| t);
        (
            type_key.to_string(),
            self.global_credential.clone(),
            String::new(),
            None,
        )
    }

    /// Resolve max delegation depth from the named runtime profile (default: 3).
    fn resolve_max_depth(&self, runtime_profile: &str) -> u32 {
        if runtime_profile.is_empty() {
            return 3;
        }
        self.runtime_profiles
            .get(runtime_profile)
            .map(|p| p.max_delegation_depth)
            .filter(|&d| d > 0)
            .unwrap_or(3)
    }

    /// Resolve per-call delegation timeout from the named runtime profile.
    fn resolve_delegation_timeout(&self, runtime_profile: &str) -> Option<u64> {
        if runtime_profile.is_empty() {
            return None;
        }
        self.runtime_profiles
            .get(runtime_profile)
            .and_then(|p| p.delegation_timeout_secs)
    }

    /// Resolve agentic run timeout from the named runtime profile.
    fn resolve_agentic_timeout_secs(&self, runtime_profile: &str) -> Option<u64> {
        if runtime_profile.is_empty() {
            return None;
        }
        self.runtime_profiles
            .get(runtime_profile)
            .and_then(|p| p.agentic_timeout_secs)
    }

    /// Resolve agentic mode flag from the named runtime profile (default: false).
    fn resolve_agentic(&self, runtime_profile: &str) -> bool {
        if runtime_profile.is_empty() {
            return false;
        }
        self.runtime_profiles
            .get(runtime_profile)
            .map(|p| p.agentic)
            .unwrap_or(false)
    }

    fn resolve_loop_runtime(
        &self,
        agent_alias: &str,
        agent_config: &AliasedAgentConfig,
    ) -> ResolvedRuntime {
        if let Some(root_config) = self.root_config.as_ref()
            && let Some(resolved_config) = root_config.resolved_agent_config(agent_alias)
        {
            return resolved_config.resolved;
        }

        let mut resolved = agent_config.resolved.clone();
        resolved.final_response_min_chars = agent_config.final_response_min_chars;

        if let Some(profile) = self
            .runtime_profiles
            .get(agent_config.runtime_profile.as_str())
        {
            if profile.max_tool_iterations > 0 {
                resolved.max_tool_iterations = profile.max_tool_iterations;
            }
            if let Some(max_context_tokens) = profile.max_context_tokens {
                resolved.max_context_tokens = max_context_tokens;
            }
            if let Some(parallel_tools) = profile.parallel_tools {
                resolved.parallel_tools = parallel_tools;
            }
            if let Some(max_tool_result_chars) = profile.max_tool_result_chars {
                resolved.max_tool_result_chars = max_tool_result_chars;
            }
            resolved.strict_tool_parsing = profile.strict_tool_parsing;
            resolved.context_compression = profile.context_compression.clone();
            resolved.history_pruning = profile.history_pruning.clone();
        }

        resolved
    }

    fn resolve_tool_policy(&self, risk_profile: &str) -> Option<SecurityPolicy> {
        if risk_profile.is_empty() {
            return None;
        }

        let profile = self.risk_profiles.get(risk_profile)?;
        Some(SecurityPolicy {
            allowed_tools: if profile.allowed_tools.is_empty() {
                None
            } else {
                Some(profile.allowed_tools.clone())
            },
            excluded_tools: if profile.excluded_tools.is_empty() {
                None
            } else {
                Some(profile.excluded_tools.clone())
            },
            ..SecurityPolicy::default()
        })
    }

    fn delegate_admits_with_mcp(policy: &SecurityPolicy, name: &str) -> bool {
        let denied = policy
            .excluded_tools
            .as_ref()
            .is_some_and(|list| list.iter().any(|t| t == name));
        if denied {
            return false;
        }
        match policy.allowed_tools.as_ref() {
            None => true,
            Some(list) if list.is_empty() => false,
            Some(list) => list.iter().any(|t| t == name) || name.contains("__"),
        }
    }

    /// Resolve every configured skill bundle alias to its directory.
    /// Empty list / no matches → caller falls back to the workspace default.
    fn resolve_skill_bundle_dirs(&self, bundle_aliases: &[String]) -> Vec<String> {
        bundle_aliases
            .iter()
            .filter(|a| !a.is_empty())
            .filter_map(|a| self.skill_bundles.get(a).and_then(|b| b.directory.clone()))
            .collect()
    }

    /// Directory where background delegate results are stored.
    fn results_dir(&self) -> PathBuf {
        self.workspace_dir.join("delegate_results")
    }

    async fn write_result_atomic(
        result_path: &Path,
        result: &BackgroundDelegateResult,
    ) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec_pretty(result)?;
        let tmp_path = result_path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
        tokio::fs::write(&tmp_path, &bytes).await?;
        tokio::fs::rename(&tmp_path, result_path).await?;
        Ok(())
    }

    async fn settle_background_result(
        result_path: &Path,
        mut result: BackgroundDelegateResult,
        owner: &BackgroundTaskOwner,
    ) -> anyhow::Result<bool> {
        let _guard = owner.settlement.lock().await;
        let current: BackgroundDelegateResult =
            serde_json::from_slice(&tokio::fs::read(result_path).await?)?;
        if current.status != BackgroundTaskStatus::Running {
            return Ok(false);
        }
        if owner
            .token
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            result.status = BackgroundTaskStatus::Cancelled;
            result.output = None;
            result.error = Some("Cancelled by parent session".into());
        }
        Self::write_result_atomic(result_path, &result).await?;
        if let Some(cp) = crate::control_plane::control_plane() {
            let cp_status = match result.status {
                BackgroundTaskStatus::Completed => crate::control_plane::TaskStatus::Completed,
                BackgroundTaskStatus::Failed => crate::control_plane::TaskStatus::Failed,
                BackgroundTaskStatus::Cancelled => crate::control_plane::TaskStatus::Cancelled,
                BackgroundTaskStatus::Running => crate::control_plane::TaskStatus::Running,
            };
            let _ = cp
                .store
                .update_status(
                    &result.task_id,
                    cp_status,
                    result.output.clone(),
                    result.error.clone(),
                )
                .await;
        }
        Ok(true)
    }

    /// Validate that a user-provided task_id is a valid UUID to prevent
    /// path traversal attacks (e.g. `../../etc/passwd`).
    fn validate_task_id(task_id: &str) -> Result<(), String> {
        if uuid::Uuid::parse_str(task_id).is_err() {
            return Err(format!("Invalid task_id '{task_id}': must be a valid UUID"));
        }
        Ok(())
    }
}

#[async_trait]
impl Tool for DelegateTool {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn description(&self) -> &str {
        "Delegate a subtask to a specialized agent. Use when: a task benefits from a different model \
         (e.g. fast summarization, deep reasoning, code generation). The sub-agent runs a single \
         prompt by default; with agentic=true it can iterate with a filtered tool-call loop. \
         Supports background execution (returns a task_id immediately), batched background waits \
         (await_sessions), and parallel execution (runs multiple agents concurrently)."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        let delegation_permitted = self.security.delegation_policy.permits();
        let caller_profile = self.security.risk_profile_name.as_str();
        let mut agent_names: Vec<String> = if !delegation_permitted {
            Vec::new()
        } else if let Some(config) = self.root_config.as_ref() {
            config.reachable_delegate_targets(&self.caller_alias)
        } else {
            let mut names: Vec<String> = self
                .agents
                .iter()
                .filter(|(name, _)| name.as_str() != self.caller_alias.as_str())
                .filter(|(_, cfg)| cfg.risk_profile.trim() == caller_profile)
                .map(|(name, _)| name.clone())
                .collect();
            names.sort_unstable();
            names
        };
        agent_names.sort_unstable();
        agent_names.dedup();
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "action": {
                    "type": "string",
                    "enum": DelegateAction::schema_values(),
                    "description": "Action to perform. Default: 'delegate'. Use 'check_result' to \
                                    retrieve a background task result, 'await_sessions' to wait for \
                                    multiple background results, 'list_results' to list all background \
                                    tasks, 'cancel_task' to cancel a running background task.",
                    "default": DelegateAction::Delegate.as_str()
                },
                "run_id": {"type": "string", "format": "uuid"},
                "prepared_task_id": {"type": "string", "format": "uuid"},
                "attempt": {"type": "integer", "minimum": 1, "maximum": 3},
                "agent": {
                    "type": "string",
                    "minLength": 1,
                    "description": format!(
                        "Name of the agent to delegate to. Available: {}",
                        if agent_names.is_empty() {
                            "(none configured)".to_string()
                        } else {
                            agent_names.join(", ")
                        }
                    )
                },
                "prompt": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The task/prompt to send to the sub-agent"
                },
                "context": {
                    "type": "string",
                    "description": "Optional context to prepend (e.g. relevant code, prior findings)"
                },
                "background": {
                    "type": "boolean",
                    "description": "When true, the sub-agent runs in a background tokio task and \
                                    returns a task_id immediately. Results are stored to \
                                    workspace/delegate_results/{task_id}.json.",
                    "default": false
                },
                "parallel": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Array of agent names to run concurrently with the same prompt. \
                                    Returns all results when all agents complete. Cannot be combined \
                                    with 'background'."
                },
                "task_id": {
                    "type": "string",
                    "description": "Task ID for check_result/cancel_task actions (returned by \
                                    background delegation)."
                },
                "task_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": Self::MAX_AWAIT_SESSION_TASK_IDS,
                    "description": "Task IDs for await_sessions."
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": Self::MAX_AWAIT_SESSIONS_TIMEOUT.as_millis(),
                    "description": "Maximum milliseconds for await_sessions to wait before returning partial results. Capped at 120000."
                }
            },
            "required": []
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        let action_value = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| DelegateAction::Delegate.as_str());
        let Some(action) = DelegateAction::parse(action_value) else {
            return Ok(ToolResult {
                success: false,
                output: String::new().into(),
                error: Some(format!(
                    "Unknown action '{action_value}'. Use {}.",
                    DelegateAction::usage()
                )),
            });
        };

        match action {
            DelegateAction::LaunchResearch => return Ok(self.launch_research(&args).await),
            DelegateAction::CheckResult => return self.handle_check_result(&args).await,
            DelegateAction::ListResults => return self.handle_list_results().await,
            DelegateAction::CancelTask => return self.handle_cancel_task(&args).await,
            DelegateAction::AwaitSessions => return self.handle_await_sessions(&args).await,
            DelegateAction::Delegate => {}
        }

        // --- Parallel mode ---
        if let Some(parallel_agents) = args.get("parallel").and_then(|v| v.as_array()) {
            return self.execute_parallel(parallel_agents, &args).await;
        }

        // --- Single-agent delegation (synchronous or background) ---
        let agent_name = args
            .get("agent")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .ok_or_else(|| {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"param": "agent"})),
                    "tool argument validation failed"
                );

                anyhow::Error::msg("Missing 'agent' parameter")
            })?;

        if agent_name.is_empty() {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some("'agent' parameter must not be empty".into()),
            });
        }

        let prompt = args
            .get("prompt")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .ok_or_else(|| {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"param": "prompt"})),
                    "tool argument validation failed"
                );

                anyhow::Error::msg("Missing 'prompt' parameter")
            })?;

        if prompt.is_empty() {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some("'prompt' parameter must not be empty".into()),
            });
        }

        let background = args
            .get("background")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if background {
            return self.execute_background(agent_name, prompt, &args).await;
        }

        // --- Synchronous delegation (original path) ---
        self.execute_sync(agent_name, prompt, &args).await
    }
}

impl DelegateTool {
    /// Original synchronous delegation path (extracted for reuse).
    async fn execute_sync(
        &self,
        agent_name: &str,
        prompt: &str,
        args: &serde_json::Value,
    ) -> anyhow::Result<ToolResult> {
        self.execute_sync_with_admission(agent_name, prompt, args, DelegateAdmission::Required)
            .await
    }

    async fn execute_sync_with_admission(
        &self,
        agent_name: &str,
        prompt: &str,
        args: &serde_json::Value,
        admission: DelegateAdmission,
    ) -> anyhow::Result<ToolResult> {
        // Keep target recovery metadata local: the parent channel scope belongs to its own model call.
        let (result, fallback) = zeroclaw_providers::reliable::scope_provider_fallback(async {
            let result = self
                .execute_sync_with_admission_inner(agent_name, prompt, args, admission)
                .await;
            let fallback = zeroclaw_providers::reliable::take_last_provider_fallback_attribution();
            (result, fallback)
        })
        .await;

        let mut result = result?;
        if result.success
            && let Some(fallback) = fallback
        {
            let agentic = self
                .agents
                .get(agent_name)
                .is_some_and(|config| self.resolve_agentic(&config.runtime_profile));
            let warning =
                crate::i18n::get_required_cli_string("delegate-provider-fallback-warning");
            let header_key = if agentic {
                "delegate-provider-fallback-header-agentic"
            } else {
                "delegate-provider-fallback-header"
            };
            let header = crate::i18n::get_required_cli_string_with_args(
                header_key,
                &[
                    ("agent", agent_name),
                    ("requested_provider", &fallback.requested_candidate),
                    ("requested_model", &fallback.fallback.requested_model),
                    ("actual_provider", &fallback.actual_candidate),
                    ("actual_model", &fallback.fallback.actual_model),
                ],
            );
            // Successful delegate results are always headed by one generated line. Re-rendering
            // it here keeps the caller-visible provenance accurate without exposing rejected
            // provider diagnostics, endpoints, or credentials.
            let rendered = result
                .output
                .split_once('\n')
                .map_or(result.output.as_str(), |(_, rendered)| rendered);
            result.output = format!("{header}\n{rendered}\n\n{warning}").into();
        }
        Ok(result)
    }

    async fn execute_sync_with_admission_inner(
        &self,
        agent_name: &str,
        prompt: &str,
        args: &serde_json::Value,
        admission: DelegateAdmission,
    ) -> anyhow::Result<ToolResult> {
        let context = args
            .get("context")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");

        // Look up agent config
        let agent_config = match self.agents.get(agent_name) {
            Some(cfg) => cfg,
            None => {
                let available: Vec<&str> =
                    self.agents.keys().map(|s: &String| s.as_str()).collect();
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "Unknown agent '{agent_name}'. Available agents: {}",
                        if available.is_empty() {
                            "(none configured)".to_string()
                        } else {
                            available.join(", ")
                        }
                    )),
                });
            }
        };

        // Resolve profile references
        let max_depth = self.resolve_max_depth(&agent_config.runtime_profile);
        let (legacy_provider_type, credential, _, temperature) =
            self.resolve_brain(&agent_config.model_provider);
        let agentic = self.resolve_agentic(&agent_config.runtime_profile);

        // Check recursion depth (immutable — set at construction, incremented for sub-agents)
        if self.depth >= max_depth {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "Delegation depth limit reached ({depth}/{max}). \
                     Cannot delegate further to prevent infinite loops.",
                    depth = self.depth,
                    max = max_depth
                )),
            });
        }

        if admission == DelegateAdmission::Required {
            if let Err(error) = self
                .security
                .enforce_tool_operation(ToolOperation::Act, "delegate")
            {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(error),
                });
            }

            if let Err(e) = self.policy_for_target(agent_name) {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!("{e:#}")),
                });
            }
            if let Some(refusal) = self.independent_always_ask_refusal(agent_name) {
                return Ok(refusal);
            }
        }

        // Create model_provider for this agent
        let (model_provider, provider_type, model) = match self.build_target_provider(
            &agent_config.model_provider,
            &legacy_provider_type,
            credential.as_deref(),
        ) {
            Ok(provider) => provider,
            Err(e) => {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "Failed to create model_provider '{legacy_provider_type}' for agent '{agent_name}': {e}"
                    )),
                });
            }
        };

        // Build the message
        let full_prompt = if context.is_empty() {
            prompt.to_string()
        } else {
            format!("[Context]\n{context}\n\n[Task]\n{prompt}")
        };

        // Agentic mode: run full tool-call loop with allowlisted tools.
        if agentic {
            return self
                .execute_agentic_with_admission(
                    agent_name,
                    agent_config,
                    &provider_type,
                    &model,
                    &*model_provider,
                    &full_prompt,
                    temperature,
                    admission,
                )
                .await;
        }

        // Build enriched system prompt for non-agentic sub-agent.
        let enriched_system_prompt = self.build_enriched_system_prompt(
            agent_name,
            agent_config,
            &model,
            &[],
            &self.workspace_dir,
            false,
            None,
            None,
        );
        let system_prompt_ref = enriched_system_prompt.as_deref();

        // Wrap the model_provider call in a timeout to prevent indefinite blocking
        let timeout_secs = self
            .resolve_delegation_timeout(&agent_config.runtime_profile)
            .unwrap_or(self.delegate_config.timeout_secs);
        let dispatcher = ProviderDispatch::from_ref(&*model_provider);
        let result = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            dispatcher.chat_with_system(system_prompt_ref, &full_prompt, &model, temperature),
        )
        .await;

        let result = match result {
            Ok(inner) => inner,
            Err(_elapsed) => {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "Agent '{agent_name}' timed out after {timeout_secs}s"
                    )),
                });
            }
        };

        Ok(Self::render_non_agentic_result(
            agent_name,
            &provider_type,
            &model,
            result,
        ))
    }

    fn render_non_agentic_result(
        agent_name: &str,
        provider_type: &str,
        model: &str,
        result: anyhow::Result<String>,
    ) -> ToolResult {
        match result {
            Ok(response)
                if zeroclaw_api::model_provider::strip_think_tags(&response).is_empty() =>
            {
                ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(invalid_semantic_completion_error(agent_name)),
                }
            }
            Ok(response) => ToolResult {
                success: true,
                output: format!("[Agent '{agent_name}' ({provider_type}/{model})]\n{response}",)
                    .into(),
                error: None,
            },
            Err(e) => ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(delegate_failure_error(agent_name, &e)),
            },
        }
    }
}

impl DelegateTool {
    // ── Background Execution ────────────────────────────────────────

    /// Spawn a sub-agent in a background tokio task. Returns a task_id immediately.
    /// The result is persisted to `workspace/delegate_results/{task_id}.json`.
    async fn execute_background(
        &self,
        agent_name: &str,
        prompt: &str,
        args: &serde_json::Value,
    ) -> anyhow::Result<ToolResult> {
        match self.start_background(agent_name, prompt, Some(args)).await {
            BackgroundLaunch::Launched { task_id, .. } => Ok(ToolResult {
                success: true,
                output: format!(
                    "Background task started for agent '{agent_name}'.\n\
                 task_id: {task_id}\n\
                 Use action='check_result' with task_id='{task_id}' to retrieve the result."
                )
                .into(),
                error: None,
            }),
            BackgroundLaunch::RefusedBeforeSpawn(result) => result,
            BackgroundLaunch::FailedUncertain(error) => Err(error),
        }
    }

    pub(crate) fn research_observed_arguments(
        args: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        ResearchDispatch::parse(args).map(|request| json!(request))
    }

    pub(crate) fn research_policy_rejection(args: &serde_json::Value) -> ToolResult {
        match ResearchDispatch::parse(args) {
            Some(request) => request.receipt("rejected", None, Some("policy_denied")),
            None => ToolResult {
                success: false,
                output: ToolOutput::json(json!({"status":"rejected","error_code":"invalid_args"})),
                error: None,
            },
        }
    }

    async fn launch_research(&self, args: &serde_json::Value) -> ToolResult {
        use zeroclaw_api::attribution::{Role, ToolKind, ToolProvenance};

        let Some(request) = ResearchDispatch::parse(args) else {
            return Self::research_policy_rejection(args);
        };
        let p = &self.security;
        if !crate::agent::tool_execution::research_shell_allowed()
            || !p.is_tool_allowed("shell")
            || !p.is_tool_allowed("delegate")
            || !p.delegation_policy.permits()
            || p.enforce_tool_operation(ToolOperation::Act, "delegate")
                .is_err()
            || self.workspace_dir.as_os_str().is_empty()
            || self.workspace_dir != p.workspace_dir
        {
            return request.receipt("rejected", None, Some("policy_denied"));
        }
        let contains_shell = |names: &[String]| {
            names
                .iter()
                .any(|name| matches!(name.as_str(), "*" | "shell"))
        };
        if contains_shell(&p.always_ask)
            || (p.autonomy == crate::security::AutonomyLevel::Supervised
                && !contains_shell(&p.auto_approve))
        {
            return request.receipt("rejected", None, Some("approval_required"));
        }
        let Some(shell) = self
            .parent_tools
            .read()
            .iter()
            .find(|t| {
                t.name() == "shell"
                    && t.role() == Role::Tool(ToolKind::Shell)
                    && t.tool_provenance() == ToolProvenance::Native
            })
            .cloned()
        else {
            return request.receipt("rejected", None, Some("policy_denied"));
        };
        let timeout = if p.shell_timeout_secs == 0 {
            60
        } else {
            p.shell_timeout_secs.min(60)
        };
        let Some((success, response)) = request
            .helper(shell.as_ref(), timeout, "claim-research-dispatch", None)
            .await
        else {
            return request.receipt("rejected", None, Some("helper_failure"));
        };
        match (success, response["status"].as_str()) {
            (true, Some("claimed")) => {}
            (true, Some("pending_reconcile")) => {
                return request.receipt("pending_reconcile", None, None);
            }
            (true, Some("already_bound")) => {
                if let Some(id) = response["delegate_task_id"]
                    .as_str()
                    .filter(|id| ResearchDispatch::valid_id(id))
                {
                    return request.receipt("already_bound", Some(id), None);
                }
                return request.receipt("rejected", None, Some("helper_failure"));
            }
            (false, Some("rejected")) => {
                let code = response["error_code"]
                    .as_str()
                    .filter(|code| {
                        matches!(
                            *code,
                            "run_inactive"
                                | "slot_not_found"
                                | "slot_closed"
                                | "reservation_expired"
                                | "source_conflict"
                                | "prompt_tampered"
                                | "slot_metadata_conflict"
                        )
                    })
                    .unwrap_or("helper_failure");
                return request.receipt("rejected", None, Some(code));
            }
            _ => return request.receipt("rejected", None, Some("helper_failure")),
        }
        let outcome = match ResearchDispatch::launch_args(&response) {
            Some((agent, prompt, expected)) => {
                match self.start_background(agent, prompt, None).await {
                    BackgroundLaunch::Launched {
                        task_id,
                        prompt_sha256,
                    } if prompt_sha256 == expected => Ok(task_id),
                    BackgroundLaunch::RefusedBeforeSpawn(_) => Err("launch_refused"),
                    _ => return request.receipt("pending_reconcile", None, None),
                }
            }
            None => Err("integrity_failure"),
        };
        let id = match outcome {
            Ok(id) => id,
            Err(code) => {
                let recorded = request
                    .helper(shell.as_ref(), timeout, "record-research-no-launch", None)
                    .await;
                let recorded = matches!(recorded, Some((true, ref body)) if body["status"] == "no_launch_recorded");
                return request.receipt(
                    "rejected",
                    None,
                    Some(if recorded { code } else { "helper_failure" }),
                );
            }
        };
        let results = self.results_dir();
        let dispatch = request.clone();
        let launched = id.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        zeroclaw_spawn::spawn!(async move {
            let result = dispatch
                .helper(
                    shell.as_ref(),
                    timeout,
                    "bind-research-dispatch",
                    Some(&launched),
                )
                .await;
            let status = match result {
                Some((true, ref body))
                    if body["delegate_task_id"] == launched && body["status"] == "bound" =>
                {
                    "bound"
                }
                Some((true, ref body))
                    if body["delegate_task_id"] == launched
                        && body["status"] == "already_bound" =>
                {
                    "already_bound"
                }
                Some((false, ref body))
                    if body["status"] == "rejected"
                        && body["error_code"] == "run_inactive"
                        && Self::cancel_background_task(&results, &launched)
                            .await
                            .is_ok_and(|r| r.success) =>
                {
                    "cancelled"
                }
                _ => "pending_reconcile",
            };
            let _ = tx.send(status);
        });
        request.receipt(rx.await.unwrap_or("pending_reconcile"), Some(&id), None)
    }

    async fn start_background(
        &self,
        agent_name: &str,
        prompt: &str,
        legacy_args: Option<&serde_json::Value>,
    ) -> BackgroundLaunch {
        // Validate agent exists and check depth/security before spawning
        let agent_config = match self.agents.get(agent_name) {
            Some(cfg) => cfg.clone(),
            None => {
                let available: Vec<&str> =
                    self.agents.keys().map(|s: &String| s.as_str()).collect();
                return BackgroundLaunch::RefusedBeforeSpawn(Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "Unknown agent '{agent_name}'. Available agents: {}",
                        if available.is_empty() {
                            "(none configured)".to_string()
                        } else {
                            available.join(", ")
                        }
                    )),
                }));
            }
        };

        let max_depth = self.resolve_max_depth(&agent_config.runtime_profile);
        if self.depth >= max_depth {
            return BackgroundLaunch::RefusedBeforeSpawn(Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "Delegation depth limit reached ({depth}/{max}).",
                    depth = self.depth,
                    max = max_depth
                )),
            }));
        }

        if legacy_args.is_some()
            && let Err(error) = self
                .security
                .enforce_tool_operation(ToolOperation::Act, "delegate")
        {
            return BackgroundLaunch::RefusedBeforeSpawn(Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(error),
            }));
        }

        let target_policy = match self.policy_for_target(agent_name) {
            Ok(p) => p,
            Err(e) => {
                return BackgroundLaunch::RefusedBeforeSpawn(Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!("{e:#}")),
                }));
            }
        };
        if let Some(refusal) = self.independent_always_ask_refusal(agent_name) {
            return BackgroundLaunch::RefusedBeforeSpawn(Ok(refusal));
        }

        // Runaway backstop: refuse a new background delegation once too many are already in
        // flight (each is a full agent loop). The in-flight set is the live cancel-token map.
        if Self::at_background_capacity(
            Self::background_task_cancels()
                .lock()
                .values()
                .filter(|owner| owner.token.is_some())
                .count(),
            Self::MAX_CONCURRENT_BACKGROUND_DELEGATIONS,
        ) {
            return BackgroundLaunch::RefusedBeforeSpawn(Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "Too many background delegations in flight (limit {}). Wait for some to \
                     finish (check_result) or cancel one (cancel_task) before starting more.",
                    Self::MAX_CONCURRENT_BACKGROUND_DELEGATIONS
                )),
            }));
        }

        let task_id = uuid::Uuid::new_v4().to_string();
        let results_dir = self.results_dir();
        if let Err(error) = tokio::fs::create_dir_all(&results_dir).await {
            return BackgroundLaunch::RefusedBeforeSpawn(Err(error.into()));
        }

        let context = legacy_args
            .and_then(|args| args.get("context"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let full_prompt = if context.is_empty() {
            prompt.to_string()
        } else {
            format!("[Context]\n{context}\n\n[Task]\n{prompt}")
        };

        let prompt_sha256 = format!("{:x}", Sha256::digest(full_prompt.as_bytes()));
        let launch_sha256 = prompt_sha256.clone();
        let started_at = chrono::Utc::now().to_rfc3339();
        let agent_name_owned = agent_name.to_string();

        // Write initial "running" status
        let initial_result = BackgroundDelegateResult {
            task_id: task_id.clone(),
            agent: agent_name_owned.clone(),
            prompt_sha256: Some(prompt_sha256.clone()),
            status: BackgroundTaskStatus::Running,
            output: None,
            error: None,
            started_at: started_at.clone(),
            finished_at: None,
            updated_at: None,
        };
        let result_path = results_dir.join(format!("{task_id}.json"));
        let child_token = self.cancellation_token.child_token();
        let owner = match Self::register_background_task_owner(&task_id, child_token.clone()) {
            Ok(owner) => owner,
            Err(error) => return BackgroundLaunch::FailedUncertain(error),
        };
        let initial_guard = owner.owner().settlement.lock().await;
        if let Err(error) = Self::write_result_atomic(&result_path, &initial_result).await {
            return BackgroundLaunch::FailedUncertain(error);
        }

        // EPIC-A supervision: register the task in the durable control-plane BEFORE the
        // spawn, so a crash between here and the spawn is recoverable by the reaper. A
        // no-op when not running under a booted daemon (the plane is absent).
        if let Some(cp) = crate::control_plane::control_plane() {
            let created = cp
                .store
                .create(crate::control_plane::TaskRecord {
                    id: task_id.clone(),
                    kind: crate::control_plane::TaskKind::Delegate,
                    agent: agent_name_owned.clone(),
                    status: crate::control_plane::TaskStatus::Running,
                    owner_pid: std::process::id(),
                    owner_boot_id: cp.boot_id.clone(),
                    heartbeat_at: None,
                    depth: self.depth,
                    parent_id: None,
                    originator_route: None,
                    delivered: false,
                    idem_key: None,
                    principal_id: None,
                    started_at: started_at.clone(),
                    finished_at: None,
                })
                .await;
            if let Err(error) = created
                && legacy_args.is_none()
            {
                let failed = BackgroundDelegateResult {
                    status: BackgroundTaskStatus::Failed,
                    finished_at: Some(chrono::Utc::now().to_rfc3339()),
                    error: Some("Background registration failed".into()),
                    ..initial_result
                };
                let _ = Self::write_result_atomic(&result_path, &failed).await;
                return BackgroundLaunch::FailedUncertain(error);
            }
        }

        drop(initial_guard);

        let agents = Arc::clone(&self.agents);
        let security = target_policy;
        let global_credential = self.global_credential.clone();
        let provider_runtime_options = self.provider_runtime_options.clone();
        // Monotonic descent: was `self.depth` (verbatim copy), which left the
        // `self.depth >= max_depth` check inert — a chain of background delegations never
        // escalated depth. Matches the documented `with_depth(parent.depth + 1)` intent.
        // Behavior change: deep background re-delegation now saturates at `max_delegation_depth`.
        let depth = self.depth + 1;
        let parent_tools = Arc::clone(&self.parent_tools);
        let runtime = self.runtime.clone();
        let multimodal_config = self.multimodal_config.clone();
        let delegate_config = self.delegate_config.clone();
        let workspace_dir = self.workspace_dir.clone();
        let task_id_clone = task_id.clone();
        let providers_models = Arc::clone(&self.providers_models);
        let risk_profiles = Arc::clone(&self.risk_profiles);
        let runtime_profiles = Arc::clone(&self.runtime_profiles);
        let skill_bundles = Arc::clone(&self.skill_bundles);
        let root_config = self.root_config.clone();
        // Carried, not dropped: the background task rebuilds a DelegateTool that
        // will construct its own nested registries.
        let live_config = self.live_config.clone();
        let caller_alias = self.caller_alias.clone();
        let memory = self.memory.clone();
        let parent_session_key = current_tool_loop_session_key();
        let __zc_delegate_alias = agent_name_owned.clone();

        // Token registration is handled by upstream's process-global
        // `background_task_cancels()` map (inserted above, #8217) — fork #20's
        // per-instance `background_tasks` registry was removed as redundant.
        let progress_path = results_dir.join(format!("{task_id}.progress.json"));
        let hb_started_at = started_at.clone();

        zeroclaw_spawn::spawn!(
            scope_delegate_session_key(parent_session_key, async move {
                let inner = DelegateTool {
                    agents,
                    security,
                    global_credential,
                    provider_runtime_options,
                    depth,
                    parent_tools,
                    runtime,
                    multimodal_config,
                    delegate_config,
                    workspace_dir: workspace_dir.clone(),
                    cancellation_token: child_token.clone(),
                    memory,
                    providers_models,
                    risk_profiles,
                    runtime_profiles,
                    skill_bundles,
                    root_config,
                    live_config,
                    caller_alias,
                };

                let args_inner = json!({
                    "agent": agent_name_owned,
                    "prompt": full_prompt,
                });

                // Liveness heartbeat: while the task runs, periodically stamp
                // `updated_at` into the {task_id}.progress.json sidecar (atomic
                // temp+rename). Writes ONLY the sidecar — never the result file
                // — so it cannot race the final write. `check_result` /
                // `list_results` merge it on read to prove the task is alive.
                let hb_cancel = CancellationToken::new();
                let hb_handle = {
                    let hb_cancel = hb_cancel.clone();
                    let hb_path = progress_path.clone();
                    let hb_started = hb_started_at.clone();
                    zeroclaw_spawn::spawn!(async move {
                        loop {
                            tokio::select! {
                                () = hb_cancel.cancelled() => break,
                                () = tokio::time::sleep(Duration::from_secs(15)) => {
                                    let snap = json!({
                                        "updated_at": chrono::Utc::now().to_rfc3339(),
                                        "started_at": hb_started,
                                    })
                                    .to_string();
                                    let tmp = hb_path.with_extension("json.tmp");
                                    if tokio::fs::write(&tmp, &snap).await.is_ok() {
                                        let _ = tokio::fs::rename(&tmp, &hb_path).await;
                                    }
                                }
                            }
                        }
                    })
                };

                // Race the delegation against cancellation
                let outcome = tokio::select! {
                    () = child_token.cancelled() => {
                        Err(BackgroundFailure::Cancelled)
                    }
                    result = Box::pin(inner.execute_sync_with_admission(
                        &agent_name_owned,
                        &full_prompt,
                        &args_inner,
                        DelegateAdmission::Prevalidated,
                    )) => {
                        match result {
                            Ok(tool_result) => {
                                if tool_result.success {
                                    Ok(tool_result.output.into_string())
                                } else {
                                    Err(BackgroundFailure::Failed(tool_result.error.unwrap_or_else(|| "Unknown error".into())))
                                }
                            }
                            Err(e) if crate::agent::turn::is_tool_loop_cancelled(&e) => Err(BackgroundFailure::Cancelled),
                            Err(e) => Err(BackgroundFailure::Failed(e.to_string())),
                        }
                    }
                };

                // Task reached a terminal state: stop the heartbeat and remove
                // the sidecar so check_result/list_results stop reporting stale
                // liveness for a finished task.
                hb_cancel.cancel();
                let _ = hb_handle.await;
                let _ = tokio::fs::remove_file(&progress_path).await;

                let finished_at = chrono::Utc::now().to_rfc3339();
                let final_result = match outcome {
                    Ok(output) => BackgroundDelegateResult {
                        task_id: task_id_clone.clone(),
                        agent: agent_name_owned,
                        prompt_sha256: Some(prompt_sha256.clone()),
                        status: BackgroundTaskStatus::Completed,
                        output: Some(output),
                        error: None,
                        started_at,
                        finished_at: Some(finished_at),
                        updated_at: None,
                    },
                    Err(failure) => {
                        let (status, err) = match failure {
                            BackgroundFailure::Cancelled => (BackgroundTaskStatus::Cancelled, "Cancelled by parent session".to_string()),
                            BackgroundFailure::Failed(err) => (BackgroundTaskStatus::Failed, err),
                        };
                        BackgroundDelegateResult {
                            task_id: task_id_clone.clone(),
                            agent: agent_name_owned,
                            prompt_sha256: Some(prompt_sha256.clone()),
                            status,
                            output: None,
                            error: Some(err),
                            started_at,
                            finished_at: Some(finished_at),
                            updated_at: None,
                        }
                    }
                };

                let result_path = results_dir.join(format!("{}.json", task_id_clone));
                if DelegateTool::settle_background_result(&result_path, final_result, owner.owner()).await.is_err() {
                    ::zeroclaw_log::record!(ERROR,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                            .with_outcome(::zeroclaw_log::EventOutcome::Failure),
                        "delegate terminal result settlement failed");
                }
            })
            .instrument(::zeroclaw_log::attribution_span!(
                &crate::agent::AgentAttribution(__zc_delegate_alias.as_str())
            ))
        );

        BackgroundLaunch::Launched {
            task_id,
            prompt_sha256: launch_sha256,
        }
    }

    // ── Parallel Execution ──────────────────────────────────────────

    /// Run multiple agents concurrently with the same prompt.
    async fn execute_parallel(
        &self,
        parallel_agents: &[serde_json::Value],
        args: &serde_json::Value,
    ) -> anyhow::Result<ToolResult> {
        let prompt = args
            .get("prompt")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .ok_or_else(|| {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"param": "prompt"})),
                    "tool argument validation failed"
                );

                anyhow::Error::msg("Missing 'prompt' parameter for parallel execution")
            })?;

        if prompt.is_empty() {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some("'prompt' parameter must not be empty".into()),
            });
        }

        let agent_names: Vec<String> = parallel_agents
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();

        if agent_names.is_empty() {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some("'parallel' array must contain at least one agent name".into()),
            });
        }

        // Validate all agents exist before starting any
        for name in &agent_names {
            if !self.agents.contains_key(name) {
                let available: Vec<&str> =
                    self.agents.keys().map(|s: &String| s.as_str()).collect();
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!(
                        "Unknown agent '{name}' in parallel list. Available: {}",
                        if available.is_empty() {
                            "(none configured)".to_string()
                        } else {
                            available.join(", ")
                        }
                    )),
                });
            }
        }

        for name in &agent_names {
            // Validate the whole fan-out before any spawn. A single blocked
            // target should fail the entire parallel request rather than
            // launching a partial set of child agents and then reporting mixed
            // results.
            if let Err(e) = self.policy_for_target(name) {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!("{e:#}")),
                });
            }
            if let Some(refusal) = self.independent_always_ask_refusal(name) {
                return Ok(refusal);
            }
        }

        let parent_receipt_scope = crate::agent::tool_receipts::TOOL_LOOP_RECEIPT_CONTEXT
            .try_with(Clone::clone)
            .ok()
            .flatten();
        let parent_session_key = current_tool_loop_session_key();

        // Spawn all agents concurrently
        let mut handles = Vec::with_capacity(agent_names.len());
        for agent_name in &agent_names {
            let agents = Arc::clone(&self.agents);
            let security = Arc::clone(&self.security);
            let global_credential = self.global_credential.clone();
            let provider_runtime_options = self.provider_runtime_options.clone();
            // Monotonic descent on the parallel path — was `self.depth` (verbatim copy),
            // leaving the `>= max_depth` check inert (see the background path above).
            // Behavior change: deep parallel re-delegation now saturates at `max_delegation_depth`.
            let depth = self.depth + 1;
            let parent_tools = Arc::clone(&self.parent_tools);
            let runtime = self.runtime.clone();
            let multimodal_config = self.multimodal_config.clone();
            let delegate_config = self.delegate_config.clone();
            let workspace_dir = self.workspace_dir.clone();
            let cancellation_token = self.cancellation_token.child_token();
            let agent_name = agent_name.clone();
            let prompt = prompt.to_string();
            let args_clone = args.clone();
            let providers_models = Arc::clone(&self.providers_models);
            let risk_profiles = Arc::clone(&self.risk_profiles);
            let runtime_profiles = Arc::clone(&self.runtime_profiles);
            let skill_bundles = Arc::clone(&self.skill_bundles);
            let receipt_scope = parent_receipt_scope.clone();
            let root_config = self.root_config.clone();
            // Carried, not dropped: each fan-out task rebuilds a DelegateTool
            // that will construct its own nested registries.
            let live_config = self.live_config.clone();
            let caller_alias = self.caller_alias.clone();
            let session_key = parent_session_key.clone();
            let memory = self.memory.clone();
            let __zc_delegate_alias = agent_name.clone();

            handles.push(zeroclaw_spawn::spawn!(
                async move {
                    let inner = DelegateTool {
                        agents,
                        security,
                        global_credential,
                        provider_runtime_options,
                        depth,
                        parent_tools,
                        runtime,
                        multimodal_config,
                        delegate_config,
                        workspace_dir,
                        cancellation_token,
                        memory,
                        providers_models,
                        risk_profiles,
                        runtime_profiles,
                        skill_bundles,
                        root_config,
                        live_config,
                        caller_alias,
                    };
                    let agent_name_for_return = agent_name.clone();
                    let result = scope_delegate_session_key(session_key, async move {
                        crate::agent::tool_receipts::TOOL_LOOP_RECEIPT_CONTEXT
                            .scope(receipt_scope, async move {
                                Box::pin(inner.execute_sync(&agent_name, &prompt, &args_clone))
                                    .await
                            })
                            .await
                    })
                    .await;
                    (agent_name_for_return, result)
                }
                .instrument(::zeroclaw_log::attribution_span!(
                    &crate::agent::AgentAttribution(__zc_delegate_alias.as_str())
                ))
            ));
        }

        // Collect all results
        let mut outputs = Vec::with_capacity(handles.len());
        let mut all_success = true;

        for handle in handles {
            match handle.await {
                Ok((agent_name, Ok(tool_result))) => {
                    if !tool_result.success {
                        all_success = false;
                    }
                    outputs.push(format!(
                        "--- {agent_name} (success={}) ---\n{}{}",
                        tool_result.success,
                        tool_result.output,
                        tool_result
                            .error
                            .map(|e| format!("\nError: {e}"))
                            .unwrap_or_default()
                    ));
                }
                Ok((agent_name, Err(e))) => {
                    all_success = false;
                    outputs.push(format!("--- {agent_name} (success=false) ---\nError: {e}"));
                }
                Err(e) => {
                    all_success = false;
                    outputs.push(format!("--- [join error] ---\n{e}"));
                }
            }
        }

        Ok(ToolResult {
            success: all_success,
            output: format!(
                "[Parallel delegation: {} agents]\n\n{}",
                agent_names.len(),
                outputs.join("\n\n")
            )
            .into(),
            error: if all_success {
                None
            } else {
                Some("One or more parallel agents failed".into())
            },
        })
    }

    // ── Result Retrieval ────────────────────────────────────────────

    async fn reconciled_loss_label(
        task_id: &str,
        file_status: &BackgroundTaskStatus,
    ) -> Option<&'static str> {
        let cp = crate::control_plane::control_plane()?;
        Self::reconciled_loss_label_with(task_id, file_status, cp.store.as_ref()).await
    }

    /// Store-injected core of [`Self::reconciled_loss_label`] — kept separate from the
    /// process-global accessor so it is unit-testable against an in-memory store.
    async fn reconciled_loss_label_with(
        task_id: &str,
        file_status: &BackgroundTaskStatus,
        store: &dyn crate::control_plane::TaskRegistry,
    ) -> Option<&'static str> {
        if *file_status != BackgroundTaskStatus::Running {
            return None;
        }
        match store.get(task_id).await.ok().flatten()?.status {
            crate::control_plane::TaskStatus::Lost => Some("lost"),
            crate::control_plane::TaskStatus::TimedOut => Some("timed_out"),
            _ => None,
        }
    }

    async fn read_background_result(
        &self,
        task_id: &str,
    ) -> anyhow::Result<Option<BackgroundDelegateResult>> {
        let result_path = self.results_dir().join(format!("{task_id}.json"));
        let content = match tokio::fs::read_to_string(&result_path).await {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let result = serde_json::from_str(&content)?;
        Ok(Some(result))
    }

    async fn background_result_view(
        task_id: &str,
        result: BackgroundDelegateResult,
    ) -> anyhow::Result<(BackgroundResultState, serde_json::Value)> {
        if let Some(label) = Self::reconciled_loss_label(task_id, &result.status).await {
            let state = match label {
                "lost" => BackgroundResultState::Lost,
                "timed_out" => BackgroundResultState::TimedOut,
                _ => BackgroundResultState::from_file_status(&result.status),
            };
            return Ok((
                state,
                json!({
                    "task_id": task_id,
                    "agent": result.agent,
                    "status": label,
                    "started_at": result.started_at,
                    "note": "the owning daemon exited or the task exceeded its max runtime; \
                             reconciled by the supervision reaper",
                }),
            ));
        }
        let state = BackgroundResultState::from_file_status(&result.status);
        Ok((state, serde_json::to_value(result)?))
    }

    fn task_ids_from_args(args: &serde_json::Value) -> anyhow::Result<Vec<String>> {
        let values = args
            .get("task_ids")
            .and_then(|value| value.as_array())
            .ok_or_else(|| anyhow::Error::msg("Missing 'task_ids' parameter for await_sessions"))?;
        if values.len() > Self::MAX_AWAIT_SESSION_TASK_IDS {
            return Err(anyhow::Error::msg(format!(
                "'task_ids' must contain no more than {} task ids",
                Self::MAX_AWAIT_SESSION_TASK_IDS
            )));
        }
        let mut task_ids = Vec::with_capacity(values.len());
        let mut seen = HashSet::with_capacity(values.len());
        for value in values {
            let Some(task_id) = value.as_str() else {
                return Err(anyhow::Error::msg("'task_ids' must contain only strings"));
            };
            Self::validate_task_id(task_id).map_err(anyhow::Error::msg)?;
            if !seen.insert(task_id) {
                return Err(anyhow::Error::msg(format!(
                    "Duplicate task_id '{task_id}' in task_ids"
                )));
            }
            task_ids.push(task_id.to_string());
        }
        if task_ids.is_empty() {
            return Err(anyhow::Error::msg(
                "'task_ids' must contain at least one task id",
            ));
        }
        Ok(task_ids)
    }

    fn await_timeout(args: &serde_json::Value) -> anyhow::Result<Duration> {
        let Some(value) = args.get("timeout_ms") else {
            return Ok(Duration::from_millis(30_000));
        };
        let Some(timeout_ms) = value.as_u64() else {
            return Err(anyhow::Error::msg("'timeout_ms' must be an integer"));
        };
        let timeout = Duration::from_millis(timeout_ms);
        if timeout > Self::MAX_AWAIT_SESSIONS_TIMEOUT {
            return Err(anyhow::Error::msg(format!(
                "'timeout_ms' must be no more than {}",
                Self::MAX_AWAIT_SESSIONS_TIMEOUT.as_millis()
            )));
        }
        Ok(timeout)
    }

    /// Retrieve the result of a background delegate task by task_id.
    async fn handle_check_result(&self, args: &serde_json::Value) -> anyhow::Result<ToolResult> {
        let task_id = args
            .get("task_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"param": "task_id"})),
                    "tool argument validation failed"
                );

                anyhow::Error::msg("Missing 'task_id' parameter for check_result")
            })?;

        if let Err(e) = Self::validate_task_id(task_id) {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(e),
            });
        }

        let Some(result) = self.read_background_result(task_id).await? else {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!("No result found for task_id '{task_id}'")),
            });
        };

        // fork DV-34312 poll-throttle (CARRIED onto the v0.8.3 seam): when the
        // task is still `Running`, long-poll up to `check_result_long_poll_secs`
        // (0 = off → immediate return) instead of returning at once. Each
        // `check_result` is one full LLM iteration of the caller; without this,
        // an orchestrator polling a slow sub-agent every ~5s drains its
        // `max_iterations` before launching downstream work (the coordinator
        // died mid-poll, one minute before the analyst finished, DV-34312). We
        // re-read the flat result each tick and return EARLY on any terminal /
        // reconciled-loss state; `Running` is returned only once the window
        // elapses.
        //
        // NB: upstream's newer `await` action (`handle_await_sessions`) is the
        // multi-task wait primitive and gives equivalent wait-without-burn
        // semantics; this long-poll is retained because the live jira
        // coordinator still polls via `check_result`. See task-6 report — drop
        // this (and the `check_result_long_poll_secs` schema field) once that
        // coordinator migrates to `await`.
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(self.delegate_config.check_result_long_poll_secs);
        const POLL_TICK: Duration = Duration::from_secs(5);
        let mut result = result;
        loop {
            // Capture the task's own failure text before `result` is consumed by
            // `background_result_view` (which overlays reconciled-loss).
            let file_error = result.error.clone();
            let (state, value) = Self::background_result_view(task_id, result).await?;

            // Fresh flat-result view FIRST: a task that just wrote an
            // authoritative terminal state (or a reconciled loss) wins over the
            // wait. Only `Completed` is success; other terminals are tool errors.
            if !state.is_pending() {
                let success = state.is_success();
                return Ok(ToolResult {
                    success,
                    output: serde_json::to_string_pretty(&value)?.into(),
                    error: if success {
                        None
                    } else if let Some(error) = file_error {
                        Some(error)
                    } else if state.is_failure() {
                        Some(format!(
                            "background task is {} and will not complete",
                            state.as_str()
                        ))
                    } else {
                        None
                    },
                });
            }

            // Still `Running`. Once the long-poll window is exhausted (or it is
            // disabled, deadline == now), return Running surfacing the FRESHEST
            // sidecar heartbeat (fork #20: growing updated_at = alive vs stuck).
            if tokio::time::Instant::now() >= deadline {
                let mut value = value;
                let progress_path = self.results_dir().join(format!("{task_id}.progress.json"));
                if let Ok(p) = tokio::fs::read_to_string(&progress_path).await
                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(&p)
                    && let Some(ts) = v.get("updated_at").and_then(|x| x.as_str())
                {
                    value["updated_at"] = json!(ts);
                }
                // fork(#20): a still-running poll is a SUCCESSFUL query ("in
                // progress"), NOT a tool error — pushing weak orchestrators to
                // cancel a healthy sub-agent is exactly the failure we avoid.
                return Ok(ToolResult {
                    success: true,
                    output: serde_json::to_string_pretty(&value)?.into(),
                    error: None,
                });
            }

            // Wait one tick, never overshooting the deadline.
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::sleep(POLL_TICK.min(remaining)).await;

            // Re-read for the next tick; a vanished result file ends the wait.
            let Some(next) = self.read_background_result(task_id).await? else {
                return Ok(ToolResult {
                    success: false,
                    output: ToolOutput::default(),
                    error: Some(format!("No result found for task_id '{task_id}'")),
                });
            };
            result = next;
        }
    }

    async fn handle_await_sessions(&self, args: &serde_json::Value) -> anyhow::Result<ToolResult> {
        let task_ids = match Self::task_ids_from_args(args) {
            Ok(task_ids) => task_ids,
            Err(error) => {
                return Ok(ToolResult {
                    success: false,
                    output: String::new().into(),
                    error: Some(error.to_string()),
                });
            }
        };
        let timeout = match Self::await_timeout(args) {
            Ok(timeout) => timeout,
            Err(error) => {
                return Ok(ToolResult {
                    success: false,
                    output: String::new().into(),
                    error: Some(error.to_string()),
                });
            }
        };
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            let mut results = Vec::new();
            let mut pending = Vec::new();
            let mut missing = Vec::new();
            let mut failed = Vec::new();

            for task_id in &task_ids {
                let Some(result) = self.read_background_result(task_id).await? else {
                    missing.push(task_id.clone());
                    continue;
                };
                let (state, value) = Self::background_result_view(task_id, result).await?;
                if state.is_pending() {
                    pending.push(task_id.clone());
                } else if state.is_failure() {
                    failed.push(task_id.clone());
                }
                results.push(value);
            }

            let waiting = !pending.is_empty() || !missing.is_empty();
            let timed_out = waiting && tokio::time::Instant::now() >= deadline;
            if !waiting || timed_out {
                let completed = results
                    .iter()
                    .filter(|result| result.get("status") == Some(&json!("completed")))
                    .count();
                let success = missing.is_empty() && pending.is_empty() && failed.is_empty();
                let error = if success {
                    None
                } else if timed_out && !failed.is_empty() {
                    Some("one or more background tasks failed; pending or missing remain".into())
                } else if timed_out {
                    Some("one or more background tasks are still pending or missing".into())
                } else {
                    Some("one or more background tasks failed or were cancelled".into())
                };
                let status = if timed_out { "timeout" } else { "complete" };
                let mut full = json!({
                    "status": status,
                    "completed": completed,
                    "pending": pending,
                    "missing": missing,
                    "failed": failed,
                    "results": results,
                });
                let output = if success {
                    ToolOutput::json(full)
                } else {
                    let display = serde_json::to_string_pretty(&full)?;
                    if let Some(map) = full.as_object_mut() {
                        map.remove("results");
                    }
                    ToolOutput::json_with_text(full, display)
                };
                return Ok(ToolResult {
                    success,
                    output,
                    error,
                });
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// List all background delegate task results.
    async fn handle_list_results(&self) -> anyhow::Result<ToolResult> {
        let results_dir = self.results_dir();
        if !results_dir.exists() {
            return Ok(ToolResult {
                success: true,
                output: "No background delegate results found.".into(),
                error: None,
            });
        }

        let mut entries = tokio::fs::read_dir(&results_dir).await?;
        let mut results = Vec::new();

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            // Skip the heartbeat sidecars; only result files deserialize here
            // (they'd fail the parse guard anyway, this just avoids the read).
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".progress.json"))
            {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Ok(content) = tokio::fs::read_to_string(&path).await
                && let Ok(result) = serde_json::from_str::<BackgroundDelegateResult>(&content)
            {
                // Surface the reconciled loss state (lost/timed_out) for a task whose flat
                // file still says `Running` but whose owning daemon died / timed out.
                let status =
                    match Self::reconciled_loss_label(&result.task_id, &result.status).await {
                        Some(label) => json!(label),
                        None => json!(result.status),
                    };
                // fork(#20): build a mutable row so the heartbeat sidecar overlay
                // below can add `updated_at` before pushing.
                let mut row = json!({
                    "task_id": result.task_id,
                    "agent": result.agent,
                    "status": status,
                    "started_at": result.started_at,
                    "finished_at": result.finished_at,
                });
                // Surface heartbeat for still-running tasks (alive vs stuck).
                if result.status == BackgroundTaskStatus::Running {
                    let pp = results_dir.join(format!("{}.progress.json", result.task_id));
                    if let Ok(p) = tokio::fs::read_to_string(&pp).await
                        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&p)
                        && let Some(ts) = v.get("updated_at").and_then(|x| x.as_str())
                    {
                        row["updated_at"] = json!(ts);
                    }
                }
                results.push(row);
            }
        }

        if results.is_empty() {
            return Ok(ToolResult {
                success: true,
                output: "No background delegate results found.".into(),
                error: None,
            });
        }

        Ok(ToolResult {
            success: true,
            output: serde_json::to_string_pretty(&results)?.into(),
            error: None,
        })
    }

    fn background_task_cancels()
    -> &'static parking_lot::Mutex<HashMap<String, Arc<BackgroundTaskOwner>>> {
        static M: std::sync::OnceLock<
            parking_lot::Mutex<HashMap<String, Arc<BackgroundTaskOwner>>>,
        > = std::sync::OnceLock::new();
        M.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
    }

    fn register_background_task_owner(
        task_id: &str,
        token: CancellationToken,
    ) -> anyhow::Result<BackgroundTaskLease> {
        let mut owners = Self::background_task_cancels().lock();
        if owners.contains_key(task_id) {
            return Err(anyhow::Error::msg("background task owner already exists"));
        }
        let owner = Arc::new(BackgroundTaskOwner {
            token: Some(token),
            settlement: tokio::sync::Mutex::new(()),
        });
        owners.insert(task_id.to_string(), Arc::clone(&owner));
        Ok(BackgroundTaskLease {
            task_id: task_id.to_string(),
            owner: Some(owner),
        })
    }

    fn background_task_owner(task_id: &str) -> BackgroundTaskLease {
        let mut owners = Self::background_task_cancels().lock();
        let owner = owners
            .entry(task_id.to_string())
            .or_insert_with(|| {
                Arc::new(BackgroundTaskOwner {
                    token: None,
                    settlement: tokio::sync::Mutex::new(()),
                })
            })
            .clone();
        BackgroundTaskLease {
            task_id: task_id.to_string(),
            owner: Some(owner),
        }
    }

    /// Runaway backstop: the maximum number of background delegations allowed in flight at
    /// once across the process. Each is a full agent loop, so this guards against a model
    /// (or a runaway loop) spawning unbounded background agent runs; normal use stays well
    /// under it.
    const MAX_CONCURRENT_BACKGROUND_DELEGATIONS: usize = 128;

    /// Pure predicate for the runaway backstop — separated from the live token-map read so
    /// it is unit-testable. `cap == 0` disables the backstop.
    fn at_background_capacity(in_flight: usize, cap: usize) -> bool {
        cap != 0 && in_flight >= cap
    }

    /// Cancel a running background task by task_id.
    async fn handle_cancel_task(&self, args: &serde_json::Value) -> anyhow::Result<ToolResult> {
        let task_id = args
            .get("task_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"param": "task_id"})),
                    "tool argument validation failed"
                );

                anyhow::Error::msg("Missing 'task_id' parameter for cancel_task")
            })?;

        if let Err(e) = Self::validate_task_id(task_id) {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(e),
            });
        }

        Self::cancel_background_task(&self.results_dir(), task_id).await
    }

    async fn cancel_background_task(
        results_dir: &Path,
        task_id: &str,
    ) -> anyhow::Result<ToolResult> {
        let owner = Self::background_task_owner(task_id);
        let _guard = owner.owner().settlement.lock().await;
        let result_path = results_dir.join(format!("{task_id}.json"));
        if !result_path.exists() {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!("No task found for task_id '{task_id}'")),
            });
        }

        // Read current status
        let content = tokio::fs::read_to_string(&result_path).await?;
        let mut result: BackgroundDelegateResult = serde_json::from_str(&content)?;

        if result.status != BackgroundTaskStatus::Running {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "Task '{task_id}' is not running (status: {:?})",
                    result.status
                )),
            });
        }

        // Real cancellation via upstream's process-global token map (#8217):
        // signalling the registered token cascades into the task's
        // `tokio::select!`, which settles it as Cancelled and actually stops the
        // sub-agent burning provider/VM. Unlike fork #20's per-instance
        // registry, the global map can cancel a task spawned by an earlier turn
        // / before a daemon respawn. Falls back to file-marking when the task
        // already settled (token absent).
        let aborted = owner
            .owner()
            .token
            .as_ref()
            .inspect(|token| token.cancel())
            .is_some();

        result.status = BackgroundTaskStatus::Cancelled;
        result.error = Some(if aborted {
            "Cancelled by user request".into()
        } else {
            "Cancelled by user request (marked; process not reachable)".into()
        });
        result.finished_at = Some(chrono::Utc::now().to_rfc3339());
        Self::write_result_atomic(&result_path, &result).await?;

        // Reconcile the durable supervision registry so the supervised view agrees.
        if let Some(cp) = crate::control_plane::control_plane() {
            let _ = cp
                .store
                .update_status(
                    task_id,
                    crate::control_plane::TaskStatus::Cancelled,
                    None,
                    Some("cancelled by user request".into()),
                )
                .await;
        }

        Ok(ToolResult {
            success: true,
            output: if aborted {
                format!("Task '{task_id}' cancelled: the running task was aborted.").into()
            } else {
                format!("Task '{task_id}' marked cancelled (it had already settled).").into()
            },
            error: None,
        })
    }

    /// Cancel all background tasks (cascade control).
    /// Call this when the parent session ends.
    pub fn cancel_all_background_tasks(&self) {
        self.cancellation_token.cancel();
    }

    fn compose_independent_system_prompt(
        base: Option<String>,
        mut deferred_section: String,
        native_tools: bool,
        strict_tool_parsing: bool,
    ) -> Option<String> {
        let mut ignored_tool_descs: Vec<(&str, &str)> = Vec::new();
        apply_text_tool_prompt_policy(
            native_tools,
            strict_tool_parsing,
            &mut ignored_tool_descs,
            &mut deferred_section,
        );
        if deferred_section.is_empty() {
            return base;
        }
        match base {
            Some(mut p) => {
                p.push_str("\n\n");
                p.push_str(&deferred_section);
                Some(p)
            }
            None => Some(deferred_section),
        }
    }

    fn build_enriched_system_prompt(
        &self,
        agent_alias: &str,
        agent_config: &AliasedAgentConfig,
        model_name: &str,
        sub_tools: &[Box<dyn Tool>],
        workspace_dir: &Path,
        sends_native_tool_specs: bool,
        skills_override: Option<&[crate::skills::Skill]>,
        shell_security: Option<&SecurityPolicy>,
    ) -> Option<String> {
        let mut resolved_agent_config = agent_config.clone();
        resolved_agent_config.resolved = self.resolve_loop_runtime(agent_alias, agent_config);
        let agent_config = &resolved_agent_config;

        let resolved_skills: Vec<crate::skills::Skill>;
        let skills: &[crate::skills::Skill] = match skills_override {
            Some(s) => s,
            None => {
                let bundle_dirs = self.resolve_skill_bundle_dirs(&agent_config.skill_bundles);
                resolved_skills = if bundle_dirs.is_empty() {
                    let default_dir = crate::skills::skills_dir(workspace_dir);
                    crate::skills::load_skills_from_directory(&default_dir, false).0
                } else {
                    bundle_dirs
                        .into_iter()
                        .flat_map(|dir| {
                            crate::skills::load_skills_from_directory(
                                &workspace_dir.join(dir),
                                false,
                            )
                            .0
                        })
                        .collect()
                };
                &resolved_skills
            }
        };

        let empty_tools: &[Box<dyn Tool>] = &[];
        let expose_text_tools =
            sends_native_tool_specs || !agent_config.resolved.strict_tool_parsing;
        let prompt_tools = if expose_text_tools {
            sub_tools
        } else {
            empty_tools
        };
        let has_shell = prompt_tools.iter().any(|t| t.name() == "shell");
        let shell_policy = if has_shell {
            crate::agent::system_prompt::shell_policy_block(
                shell_security
                    .map(SecurityPolicy::prompt_summary)
                    .as_deref(),
            )
        } else {
            String::new()
        };

        let shell_profile = self.runtime.as_ref().and_then(|r| r.shell_profile());

        // Build structured operational context using SystemPromptBuilder sections.
        let dispatcher_instructions = if sends_native_tool_specs || prompt_tools.is_empty() {
            String::new()
        } else {
            XmlToolDispatcher.prompt_instructions(prompt_tools)
        };
        let ctx = PromptContext {
            workspace_dir,
            agent_workspace_dir: workspace_dir,
            model_name,
            tools: prompt_tools,
            skills,
            // fork(#43): the delegate prompt honours the SAME effective mode
            // that gates `read_skill` registration (`tools/mod.rs`
            // effective_skills_prompt_mode). Upstream hardcodes Full here
            // (v0.8.3/v0.8.4), so a `[skills] prompt_injection_mode =
            // "compact"` config gave every delegate BOTH the on-demand loader
            // and the full inlined corpus: 60 x SKILL.md = 1_002_384 bytes
            // ~= 250_600 tokens of system floor, above the compaction budget of
            // every model in the jira roster (247_099 codex / 140_000 glm).
            // `None` (legacy unit-test constructors without a root config)
            // keeps the previous Full default.
            skills_prompt_mode: self
                .root_config
                .as_ref()
                .map(|config| config.effective_skills_prompt_mode(agent_alias))
                .unwrap_or(zeroclaw_config::schema::SkillsPromptInjectionMode::Full),
            identity_config: None,
            interaction: None,
            dispatcher_instructions: &dispatcher_instructions,
            sends_native_tool_specs: sends_native_tool_specs && !prompt_tools.is_empty(),
            security_summary: None,
            autonomy_level: crate::security::AutonomyLevel::default(),
            shell_profile,
        };

        let builder = SystemPromptBuilder::default()
            .add_section(Box::new(crate::agent::prompt::ToolsSection))
            .add_section(Box::new(crate::agent::prompt::SafetySection))
            .add_section(Box::new(crate::agent::prompt::ShellSection))
            .add_section(Box::new(crate::agent::prompt::SkillsSection))
            .add_section(Box::new(crate::agent::prompt::WorkspaceSection))
            .add_section(Box::new(crate::agent::prompt::RuntimeSection))
            .add_section(Box::new(crate::agent::prompt::DateTimeSection));

        let mut enriched = builder.build(&ctx).unwrap_or_default();

        if !shell_policy.is_empty() {
            enriched.push_str(&shell_policy);
            enriched.push_str("\n\n");
        }

        if let Some(target_workspace) = self.agent_workspace(agent_alias) {
            let identity_files = [
                "AGENTS.md",
                "SOUL.md",
                "IDENTITY.md",
                "USER.md",
                "BOOTSTRAP.md",
            ];
            for filename in identity_files {
                let path = target_workspace.join(filename);
                if let Ok(contents) = std::fs::read_to_string(&path) {
                    let trimmed = contents.trim();
                    if !trimmed.is_empty() {
                        enriched.push_str(trimmed);
                        enriched.push_str("\n\n");
                    }
                }
            }
        }

        let trimmed = enriched.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    #[cfg(test)]
    async fn execute_agentic(
        &self,
        agent_name: &str,
        agent_config: &AliasedAgentConfig,
        provider_type: &str,
        model: &str,
        model_provider: &dyn ModelProvider,
        full_prompt: &str,
        temperature: Option<f64>,
    ) -> anyhow::Result<ToolResult> {
        self.execute_agentic_with_admission(
            agent_name,
            agent_config,
            provider_type,
            model,
            model_provider,
            full_prompt,
            temperature,
            DelegateAdmission::Required,
        )
        .await
    }

    async fn execute_agentic_with_admission(
        &self,
        agent_name: &str,
        agent_config: &AliasedAgentConfig,
        provider_type: &str,
        model: &str,
        model_provider: &dyn ModelProvider,
        full_prompt: &str,
        temperature: Option<f64>,
        admission: DelegateAdmission,
    ) -> anyhow::Result<ToolResult> {
        let Some(tool_policy) = self.resolve_tool_policy(&agent_config.risk_profile) else {
            return Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "Agent '{agent_name}' is agentic but risk_profile '{}' is not configured",
                    agent_config.risk_profile
                )),
            });
        };

        let target_policy = match admission {
            DelegateAdmission::Required => match self.policy_for_target(agent_name) {
                Ok(policy) => policy,
                Err(e) => {
                    return Ok(ToolResult {
                        success: false,
                        output: ToolOutput::default(),
                        error: Some(format!("{e:#}")),
                    });
                }
            },
            DelegateAdmission::Prevalidated => Arc::clone(&self.security),
        };
        let target_mode = self.mode_for_target(agent_name);
        let prompt_policy = match target_mode {
            DelegateExecutionMode::Independent => Arc::clone(&target_policy),
            DelegateExecutionMode::Bounded => Arc::clone(&self.security),
        };
        // Independent delegates are fresh, non-interactive target turns. Give the
        // nested loop a fresh manager from the target profile so prompt-required
        // tools fail closed before dispatch; built-in shell remains ungated here
        // and receives approved=false for its own command-policy enforcement.
        let approval_manager = if target_mode == DelegateExecutionMode::Independent {
            self.root_config
                .as_ref()
                .and_then(|config| config.risk_profile_for_agent(agent_name))
                .map(ApprovalManager::for_non_interactive)
        } else {
            None
        };
        // Deferred-MCP side-channels for an INDEPENDENT target: its sub-agent turn must
        // inject the deferred-tools prompt section and thread the activated set, exactly as
        // a fresh target turn does. Bounded delegation leaves these empty (it starts from
        // the parent's already-built registry, not the target's assembled one).
        let mut sub_deferred_section = String::new();
        let mut sub_activated: Option<Arc<std::sync::Mutex<crate::tools::ActivatedToolSet>>> = None;
        // For an INDEPENDENT target, build the sub-agent's system prompt (skills, identity)
        // from the TARGET's workspace, not the caller's - so skill *prompt* content matches
        // the skill *tools* assembled above. `None` for bounded delegation, which keeps the
        // caller's `self.workspace_dir`.
        let mut sub_workspace: Option<PathBuf> = None;
        // The target's canonical skills (Some for independent), so the prompt's SkillsSection
        // describes exactly the assembled skill tools rather than the local bundle resolver's
        // narrower view. None for bounded delegation (local resolution).
        let mut sub_skills: Option<Vec<crate::skills::Skill>> = None;
        let sub_tools: crate::tools::scoped::ScopedToolRegistry = match target_mode {
            DelegateExecutionMode::Independent => {
                match self
                    .independent_agentic_tools_for_target(agent_name, Arc::clone(&target_policy))
                    .await
                {
                    Ok(independent) => {
                        sub_deferred_section = independent.deferred_section;
                        sub_activated = independent.activated_handle;
                        sub_workspace = Some(independent.workspace_dir);
                        sub_skills = Some(independent.skills);
                        independent.tools
                    }
                    Err(e) => {
                        return Ok(ToolResult {
                            success: false,
                            output: ToolOutput::default(),
                            error: Some(format!(
                                "Failed to initialize independent delegate tools for target '{agent_name}': {e:#}"
                            )),
                        });
                    }
                }
            }
            DelegateExecutionMode::Bounded => {
                let needs_memory_tools = {
                    let parent_tools = self.parent_tools.read();
                    parent_tools.iter().any(|tool| {
                        self.security.is_tool_allowed(tool.name())
                            && zeroclaw_tools::MEMORY_TOOL_NAMES.contains(&tool.name())
                            && Self::delegate_admits_with_mcp(&tool_policy, tool.name())
                    })
                };
                let mut target_memory_tools: HashMap<String, Box<dyn Tool>> = if needs_memory_tools
                {
                    match self.memory_for_target_agent(agent_name).await {
                        Ok(Some(memory)) => Self::memory_tools_for_target(memory, target_policy)
                            .into_iter()
                            .map(|tool| (tool.name().to_string(), tool))
                            .collect(),
                        Ok(None) => HashMap::new(),
                        Err(e) => {
                            return Ok(ToolResult {
                                success: false,
                                output: ToolOutput::default(),
                                error: Some(format!(
                                    "Failed to initialize memory for delegate target '{agent_name}': {e:#}"
                                )),
                            });
                        }
                    }
                } else {
                    HashMap::new()
                };

                // Build the bounded tool set exactly as before: the parent's
                // tools, filtered by the caller's own `is_tool_allowed` +
                // `delegate_admits_with_mcp`, with the target's memory tools
                // substituted in. The `parent_tools` read guard is scoped to
                // this block so it drops BEFORE the `assemble().await` below - a
                // parking_lot guard held across an await would make the delegate
                // future `!Send`.
                let filtered: Vec<Box<dyn Tool>> = {
                    let parent_tools = self.parent_tools.read();
                    parent_tools
                        .iter()
                        .filter(|tool| tool.name() != Self::NAME)
                        .filter(|tool| self.security.is_tool_allowed(tool.name()))
                        .filter(|tool| Self::delegate_admits_with_mcp(&tool_policy, tool.name()))
                        .map(|tool| {
                            target_memory_tools.remove(tool.name()).unwrap_or_else(|| {
                                Box::new(ToolArcRef::new(tool.clone())) as Box<dyn Tool>
                            })
                        })
                        .collect()
                };
                // Seal the already-filtered set through the one assembly seam.
                // The policy is `SecurityPolicy::default()` (no allow/deny
                // lists), so `assemble`'s built-in filter is a provable identity
                // over `filtered`: it drops nothing the delegate filter kept.
                // Re-applying `self.security` here would double-filter and could
                // REGRESS delegate scoping, so it is deliberately NOT reused. No
                // peripherals / MCP / skills / memory-strip. A default config is
                // load-bearing here: the caller's config could synthesize pipeline
                // tools and violate the bounded parent-registry ceiling.
                let bounded_default_config = Config::default();
                let bounded_security = Arc::new(SecurityPolicy::default());
                let assembled_bounded = crate::tools::scoped::ScopedToolRegistry::assemble(
                    crate::tools::scoped::ScopedAssembly {
                        config: &bounded_default_config,
                        agent_alias: agent_name,
                        security: &bounded_security,
                        built: crate::tools::AllToolsResult::from_prebuilt_tools(filtered),
                        // Empty is load-bearing: bounded children inherit no target skill
                        // tools, and a non-empty list would make this default policy active.
                        skills: &[],
                        runtime: Arc::new(crate::platform::NativeRuntime::new()),
                        caller_allowed: None,
                        connect_mcp: false,
                        connect_peripherals: false,
                        exclude_memory: false,
                        acp_delivery: false,
                        list_deferred_mcp_specs: false,
                        emit_assembly_logs: false,
                        mcp_registry: None,
                    },
                )
                .await;
                assembled_bounded.registry
            }
        };

        let loop_runtime = self.resolve_loop_runtime(agent_name, agent_config);
        let native_tools = model_provider
            .capabilities_for_model(model)
            .native_tool_calling;

        // Independent delegates execute as target-owned turns, so their thinking policy
        // must override the parent task-local scope for the child loop. Bounded delegates
        // deliberately retain the caller's turn context.
        let thinking_params = (target_mode == DelegateExecutionMode::Independent).then(|| {
            crate::agent::thinking::apply_thinking_level_with_config(
                loop_runtime.thinking.default_level,
                &loop_runtime.thinking,
            )
        });
        let effective_temperature = thinking_params.as_ref().map_or(temperature, |params| {
            temperature.map(|value| {
                crate::agent::thinking::clamp_temperature(value + params.temperature_adjustment)
            })
        });

        // Build enriched system prompt with tools, skills, workspace, datetime context.
        // Independent delegation builds it from the TARGET's workspace (`sub_workspace`), so
        // the skill prompt content matches the target's skill tools; bounded delegation
        // keeps the caller's `self.workspace_dir`.
        let prompt_workspace = sub_workspace.as_deref().unwrap_or(&self.workspace_dir);
        let enriched_system_prompt = self.build_enriched_system_prompt(
            agent_name,
            agent_config,
            model,
            &sub_tools,
            prompt_workspace,
            native_tools,
            sub_skills.as_deref(),
            Some(prompt_policy.as_ref()),
        );
        // Independent delegates surface the target's deferred MCP tools the way a fresh
        // target turn does. See `compose_independent_system_prompt`: it applies the turn
        // engine's text-tool prompt policy to the deferred section (so a non-native strict
        // target suppresses it, exactly as a fresh turn would) and then appends it.
        let enriched_system_prompt = Self::compose_independent_system_prompt(
            enriched_system_prompt,
            sub_deferred_section,
            native_tools,
            loop_runtime.strict_tool_parsing,
        );
        let enriched_system_prompt = match (
            enriched_system_prompt,
            thinking_params
                .as_ref()
                .and_then(|params| params.system_prompt_prefix.as_deref()),
        ) {
            (Some(prompt), Some(prefix)) => Some(format!("{prefix}\n\n{prompt}")),
            (None, Some(prefix)) => Some(prefix.to_string()),
            (prompt, None) => prompt,
        };

        let mut history = Vec::new();
        if let Some(system_prompt) = enriched_system_prompt.as_ref() {
            history.push(ChatMessage::system(system_prompt.clone()));
        }
        history.push(ChatMessage::user(full_prompt.to_string()));

        let noop_observer = NoopObserver;

        let agentic_timeout_secs = self
            .resolve_agentic_timeout_secs(&agent_config.runtime_profile)
            .unwrap_or(self.delegate_config.agentic_timeout_secs);
        let receipt_scope = crate::agent::tool_receipts::TOOL_LOOP_RECEIPT_CONTEXT
            .try_with(Clone::clone)
            .ok()
            .flatten();
        let receipt_generator = receipt_scope.as_ref().map(|s| &s.generator);
        let collected_receipts = receipt_scope.as_ref().map(|s| s.collector.as_ref());
        let turn_id = uuid::Uuid::new_v4().to_string();
        let delegate_attr_span =
            ::zeroclaw_log::attribution_span!(&crate::agent::AgentAttribution(agent_name));
        let delegate_scope_span = {
            let _attr_guard = delegate_attr_span.enter();
            ::zeroclaw_log::info_span!(
                target: "zeroclaw_log_internal_scope",
                "zeroclaw_scope",
                risk_profile = %agent_config.risk_profile,
                runtime_profile = %agent_config.runtime_profile,
            )
        };
        // Declared before the loop future so cancellation drops the live child first.
        let mut unfinished = scopeguard::guard(
            Some((::zeroclaw_log::Action::Cancel, "turn_cancelled")),
            |terminal| {
                delegate_scope_span.in_scope(|| {
                    if let Some((action, message)) = terminal {
                        ::zeroclaw_log::record!(
                            INFO,
                            ::zeroclaw_log::Event::new(module_path!(), action)
                                .with_category(::zeroclaw_log::EventCategory::Agent)
                                .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                                .with_attrs(json!({"trace_id": turn_id})),
                            message
                        );
                    }
                })
            },
        );
        let mut final_attrs = json!({"trace_id": turn_id, "model": model});
        // fork(#52): a receiver makes the turn stream, so compat providers hit the
        // idle timeout instead of the whole-response one; the drain ends with the sender.
        let stream_sink = model_provider.delegate_turns_should_stream().then(|| {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::agent::turn::DraftEvent>(64);
            zeroclaw_spawn::spawn!(async move { while rx.recv().await.is_some() {} });
            tx
        });
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let loop_knobs = LoopKnobs::default();
        let total_timeout = Duration::from_secs(agentic_timeout_secs);
        let started_at = tokio::time::Instant::now();
        let hard_deadline = started_at + total_timeout;
        let history_pruning_max_tokens = (loop_runtime.history_pruning.enabled
            && loop_runtime.history_pruning.max_tokens > 0)
            .then_some(loop_runtime.history_pruning.max_tokens);
        // fork(#79): invocation-local context compaction + pre-timeout work deadline.
        let delegate_control = crate::agent::turn::DelegateRunControl::new(
            total_timeout,
            started_at,
            loop_runtime.context_compression.clone(),
            loop_runtime.max_context_tokens,
            history_pruning_max_tokens,
        );
        let tool_loop = ToolLoop {
            final_response_min_chars: loop_runtime.final_response_min_chars,
            sop_reassembly: None,
            exec: ResolvedAgentExecution::resolve(
                ResolvedModelAccess {
                    model_provider,
                    provider_name: provider_type,
                    model,
                    temperature: effective_temperature,
                },
                ResolvedIo {
                    tools_registry: &sub_tools,
                    observer: &noop_observer,
                    silent: true,
                    approval: approval_manager.as_ref(),
                    multimodal_config: &self.multimodal_config,
                    // Full config so the delegated sub-agent's vision route
                    // resolves the configured `vision_model_provider`'s alias
                    // options (the `vision` override, endpoint URI, credentials),
                    // exactly as the parent turn does. `None` only on the
                    // configless test builder (`root_config` unset).
                    config: self.root_config.as_deref(),
                    hooks: None,
                    // Thread the target's deferred-MCP activated set so `tool_search`
                    // can activate the target's deferred tools mid-turn (Some only for
                    // an independent target with granted deferred-MCP bundles).
                    activated_tools: sub_activated.as_ref(),
                    model_switch_callback: None,
                    receipt_generator,
                },
                ResolvedRuntimeKnobs {
                    max_tool_iterations: loop_runtime.max_tool_iterations,
                    excluded_tools: &[],
                    dedup_exempt_tools: tool_policy.excluded_tools.as_deref().unwrap_or(&[]),
                    pacing: &pacing,
                    strict_tool_parsing: loop_runtime.strict_tool_parsing,
                    parallel_tools: loop_runtime.parallel_tools,
                    max_tool_result_chars: loop_runtime.max_tool_result_chars,
                    // Keep delegate subagent context pruning aligned with top-level
                    // agents instead of preserving the old disabled-by-zero path.
                    // Model-aware: analysts on deepseek-v4-flash (800K window) get their
                    // real window instead of the profile's max_context_tokens fallback.
                    context_token_budget: loop_runtime.effective_context_budget_for_model(model),
                    knobs: &loop_knobs,
                },
            ),
            history: &mut history,
            channel_name: "delegate",
            channel_reply_target: None,
            cancellation_token: Some(self.cancellation_token.child_token()),
            on_delta: stream_sink,
            shared_budget: None,
            // TODO thread from parent in future
            channel: None,
            collected_receipts,
            event_tx: None,
            steering: None,
            new_messages_out: None,
            image_cache: None,
            // Phase 1: stamp Internal/Trusted. Per-transport
            // stamping lands in a later phase.
            memory: None,
            ingress: zeroclaw_api::ingress::IngressContext::sub_turn(),
            agent_alias: Some(agent_name),
            parent_agent_alias: None,
            turn_id: &turn_id,
            delegate_control: Some(delegate_control),
        };
        let loop_future = Box::pin(crate::agent::turn::run_tool_call_loop_with_final_trace(
            tool_loop,
            Some(&mut final_attrs),
        ));
        let loop_future = loop_future
            .instrument(delegate_scope_span.clone())
            .instrument(delegate_attr_span);
        let execution = async {
            if agentic_timeout_secs == 0 {
                tokio::time::timeout(Duration::ZERO, loop_future).await
            } else {
                tokio::time::timeout_at(hard_deadline, loop_future).await
            }
        };
        let result = match thinking_params {
            Some(params) => {
                zeroclaw_api::NATIVE_THINKING_OVERRIDE
                    .scope(params.native_thinking, execution)
                    .await
            }
            None => execution.await,
        };

        match &result {
            Ok(Ok(response)) if !response.trim().is_empty() => {
                *unfinished = None;
                delegate_scope_span
                    .in_scope(|| crate::agent::turn::record_turn_final_response(final_attrs));
            }
            Ok(Err(e)) if crate::agent::turn::is_tool_loop_cancelled(e) => {}
            _ => *unfinished = Some((::zeroclaw_log::Action::Fail, "turn_error")),
        }
        match result {
            Ok(Err(e))
                if admission == DelegateAdmission::Prevalidated
                    && crate::agent::turn::is_tool_loop_cancelled(&e) =>
            {
                Err(e)
            }
            Ok(Ok(response)) if response.trim().is_empty() => Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(invalid_semantic_completion_error(agent_name)),
            }),
            Ok(Ok(response)) => Ok(ToolResult {
                success: true,
                output: format!(
                    "[Agent '{agent_name}' ({provider_type}/{model}, agentic)]\n{response}",
                )
                .into(),
                error: None,
            }),
            Ok(Err(e)) => Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(delegate_failure_error(agent_name, &e)),
            }),
            Err(_) => Ok(ToolResult {
                success: false,
                output: ToolOutput::default(),
                error: Some(format!(
                    "Agent '{agent_name}' timed out after {agentic_timeout_secs}s"
                )),
            }),
        }
    }
}

struct ToolArcRef {
    inner: Arc<dyn Tool>,
}

impl ToolArcRef {
    fn new(inner: Arc<dyn Tool>) -> Self {
        Self { inner }
    }
}

impl ::zeroclaw_api::attribution::Attributable for ToolArcRef {
    fn role(&self) -> ::zeroclaw_api::attribution::Role {
        self.inner.role()
    }
    fn alias(&self) -> &str {
        self.inner.alias()
    }
    fn tool_provenance(&self) -> ::zeroclaw_api::attribution::ToolProvenance {
        self.inner.tool_provenance()
    }
}

#[async_trait]
impl Tool for ToolArcRef {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn description(&self) -> &str {
        self.inner.description()
    }

    fn parameters_schema(&self) -> serde_json::Value {
        self.inner.parameters_schema()
    }

    fn output_schema(&self) -> Option<serde_json::Value> {
        self.inner.output_schema()
    }

    fn param_domains(&self) -> Vec<(&'static str, ::zeroclaw_api::tool::OptionDomain)> {
        self.inner.param_domains()
    }

    // Forward `spec()` so inner overrides keep their `Arc`-shared parameter
    // schemas; the trait default would rebuild the spec from
    // `parameters_schema()`, deep-cloning MCP schemas every loop iteration.
    fn spec(&self) -> zeroclaw_api::tool::ToolSpec {
        self.inner.spec()
    }

    fn invocation_triggers(&self) -> Vec<String> {
        self.inner.invocation_triggers()
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        self.inner.execute(args).await
    }
}

struct NoopObserver;

impl Observer for NoopObserver {
    fn record_event(&self, _event: &ObserverEvent) {}

    fn record_metric(&self, _metric: &ObserverMetric) {}

    fn name(&self) -> &str {
        "noop"
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    include!("delegate/research_seam.rs");
    use super::*;
    use crate::platform::{NativeRuntime, RuntimeAdapter};
    use crate::security::{AutonomyLevel, SecurityPolicy};
    use crate::tools::{MemoryRecallTool, MemoryStoreTool};
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;
    use tokio::time::{Instant, sleep};
    use zeroclaw_config::scattered_types::{ThinkingConfig, ThinkingLevel};
    use zeroclaw_config::schema::{
        Config, CustomModelProviderConfig, DEFAULT_DELEGATE_AGENTIC_TIMEOUT_SECS,
        DEFAULT_DELEGATE_TIMEOUT_SECS, DelegateExecutionMode, DelegateTargetConfig,
        ModelProviderConfig, ModelRouteConfig,
    };
    use zeroclaw_memory::{AgentScopedMemory, SqliteMemory};
    use zeroclaw_providers::{
        ChatRequest, ChatResponse, ReliableProviderTerminalFailure,
        ReliableProviderTerminalFailureKind, ToolCall,
    };

    zeroclaw_api::mock_tool_attribution!(EchoTool, FakeMcpTool, BlockingCancellationTool);

    #[tokio::test]
    async fn reconciled_loss_label_surfaces_registry_truth() {
        use crate::control_plane::{
            SqliteTaskStore, TaskKind, TaskRecord, TaskRegistry, TaskStatus,
        };
        let store = SqliteTaskStore::new_in_memory().unwrap();
        let rec = |id: &str, status: TaskStatus| TaskRecord {
            id: id.into(),
            kind: TaskKind::Delegate,
            agent: "main".into(),
            status,
            owner_pid: 0,
            owner_boot_id: "b".into(),
            heartbeat_at: None,
            depth: 0,
            parent_id: None,
            originator_route: None,
            delivered: false,
            idem_key: None,
            principal_id: None,
            started_at: "2026-06-21T00:00:00Z".into(),
            finished_at: None,
        };
        store.create(rec("lost", TaskStatus::Lost)).await.unwrap();
        store
            .create(rec("timed", TaskStatus::TimedOut))
            .await
            .unwrap();
        store
            .create(rec("alive", TaskStatus::Running))
            .await
            .unwrap();

        // Flat file says Running + registry reconciled to a loss state → surface the loss.
        assert_eq!(
            DelegateTool::reconciled_loss_label_with(
                "lost",
                &BackgroundTaskStatus::Running,
                &store
            )
            .await,
            Some("lost")
        );
        assert_eq!(
            DelegateTool::reconciled_loss_label_with(
                "timed",
                &BackgroundTaskStatus::Running,
                &store
            )
            .await,
            Some("timed_out")
        );
        // Registry still Running → nothing to overlay.
        assert_eq!(
            DelegateTool::reconciled_loss_label_with(
                "alive",
                &BackgroundTaskStatus::Running,
                &store
            )
            .await,
            None
        );
        // The flat file already wrote a terminal state → it is authoritative, no overlay.
        assert_eq!(
            DelegateTool::reconciled_loss_label_with(
                "lost",
                &BackgroundTaskStatus::Completed,
                &store
            )
            .await,
            None
        );
        // Unknown task → None.
        assert_eq!(
            DelegateTool::reconciled_loss_label_with(
                "missing",
                &BackgroundTaskStatus::Running,
                &store
            )
            .await,
            None
        );
    }

    #[tokio::test]
    async fn background_cancel_token_aborts_and_clears() {
        let token = CancellationToken::new();
        let key = "test-cancel-unique-1";
        let owner = DelegateTool::register_background_task_owner(key, token.clone()).unwrap();
        let waiter = DelegateTool::background_task_owner(key);
        waiter.owner().token.as_ref().unwrap().cancel();
        assert!(token.is_cancelled());
        drop(owner);
        assert!(
            DelegateTool::background_task_cancels()
                .lock()
                .contains_key(key)
        );
        drop(waiter);
        assert!(
            !DelegateTool::background_task_cancels()
                .lock()
                .contains_key(key)
        );
    }

    #[test]
    fn background_capacity_backstop() {
        assert!(!DelegateTool::at_background_capacity(0, 128));
        assert!(!DelegateTool::at_background_capacity(127, 128));
        assert!(DelegateTool::at_background_capacity(128, 128));
        assert!(DelegateTool::at_background_capacity(200, 128));
        // cap 0 disables the backstop
        assert!(!DelegateTool::at_background_capacity(10_000, 0));
    }

    struct DelegateTestRuntime;

    impl RuntimeAdapter for DelegateTestRuntime {
        fn name(&self) -> &str {
            "delegate-test-runtime"
        }

        fn has_filesystem_access(&self) -> bool {
            true
        }

        fn storage_path(&self) -> PathBuf {
            std::env::temp_dir()
        }

        fn supports_long_running(&self) -> bool {
            false
        }

        fn shell_dialect(&self) -> crate::platform::ShellDialect {
            crate::platform::ShellDialect::Posix
        }

        fn build_shell_command(
            &self,
            command: &str,
            workspace_dir: &Path,
        ) -> anyhow::Result<tokio::process::Command> {
            let mut cmd = tokio::process::Command::new("echo");
            cmd.arg(command);
            cmd.current_dir(workspace_dir);
            Ok(cmd)
        }
    }

    fn test_security() -> Arc<SecurityPolicy> {
        Arc::new(SecurityPolicy::default())
    }

    fn security_allowing() -> Arc<SecurityPolicy> {
        Arc::new(SecurityPolicy {
            delegation_policy: zeroclaw_config::autonomy::DelegationPolicy {
                mode: zeroclaw_config::autonomy::DelegationMode::Allow,
            },
            ..SecurityPolicy::default()
        })
    }

    fn sample_agents() -> HashMap<String, AliasedAgentConfig> {
        let mut agents = HashMap::new();
        agents.insert(
            "researcher".to_string(),
            AliasedAgentConfig {
                model_provider: "ollama.researcher".into(),
                ..Default::default()
            },
        );
        agents.insert(
            "coder".to_string(),
            AliasedAgentConfig {
                model_provider: "openrouter.coder".into(),
                ..Default::default()
            },
        );
        agents
    }

    async fn wait_for_terminal_background_result(
        workspace: &Path,
        task_id: &str,
    ) -> BackgroundDelegateResult {
        let result_path = workspace
            .join("delegate_results")
            .join(format!("{task_id}.json"));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_result = None;

        loop {
            if let Ok(content) = std::fs::read_to_string(&result_path)
                && let Ok(result) = serde_json::from_str::<BackgroundDelegateResult>(&content)
            {
                if result.status != BackgroundTaskStatus::Running {
                    return result;
                }
                last_result = Some(result);
            }

            if Instant::now() >= deadline {
                panic!(
                    "Background task {task_id} did not finish before timeout; last result: {last_result:?}"
                );
            }

            sleep(Duration::from_millis(50)).await;
        }
    }

    fn background_result(
        task_id: &str,
        status: BackgroundTaskStatus,
        output: Option<&str>,
        error: Option<&str>,
    ) -> BackgroundDelegateResult {
        let finished_at = if status == BackgroundTaskStatus::Running {
            None
        } else {
            Some("2026-06-29T12:00:01Z".to_string())
        };
        BackgroundDelegateResult {
            task_id: task_id.to_string(),
            agent: "researcher".to_string(),
            prompt_sha256: None,
            status,
            output: output.map(str::to_string),
            error: error.map(str::to_string),
            started_at: "2026-06-29T12:00:00Z".to_string(),
            finished_at,
            updated_at: None,
        }
    }

    fn write_background_result(workspace: &Path, result: &BackgroundDelegateResult) {
        let results_dir = workspace.join("delegate_results");
        std::fs::create_dir_all(&results_dir).unwrap();
        std::fs::write(
            results_dir.join(format!("{}.json", result.task_id)),
            serde_json::to_vec_pretty(result).unwrap(),
        )
        .unwrap();
    }

    #[derive(Default)]
    struct EchoTool;

    #[async_trait]
    impl Tool for EchoTool {
        fn name(&self) -> &str {
            "echo_tool"
        }

        fn description(&self) -> &str {
            "Echoes the `value` argument."
        }

        fn parameters_schema(&self) -> serde_json::Value {
            serde_json::json!({
                "type": "object",
                "properties": {
                    "value": {"type": "string"}
                },
                "required": ["value"]
            })
        }

        async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
            let value = args
                .get("value")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            Ok(ToolResult {
                success: true,
                output: format!("echo:{value}").into(),
                error: None,
            })
        }
    }

    struct OneToolThenFinalModelProvider;

    #[async_trait]
    impl ModelProvider for OneToolThenFinalModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            let has_tool_message = request.messages.iter().any(|m| m.role == "tool");
            if has_tool_message {
                Ok(ChatResponse {
                    text: Some("done".to_string()),
                    tool_calls: Vec::new(),
                    usage: None,
                    reasoning_content: None,
                })
            } else {
                Ok(ChatResponse {
                    text: None,
                    tool_calls: vec![ToolCall {
                        id: "call_1".to_string(),
                        name: "echo_tool".to_string(),
                        arguments: "{\"value\":\"ping\"}".to_string(),
                        extra_content: None,
                    }],
                    usage: None,
                    reasoning_content: None,
                })
            }
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for OneToolThenFinalModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "OneToolThenFinalModelProvider"
        }
    }

    #[derive(Default)]
    struct IndependentRiskPolicyModelProvider {
        tool_messages: std::sync::Mutex<Vec<String>>,
    }

    impl IndependentRiskPolicyModelProvider {
        fn tool_messages(&self) -> Vec<String> {
            self.tool_messages.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ModelProvider for IndependentRiskPolicyModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            let tool_messages: Vec<String> = request
                .messages
                .iter()
                .filter(|message| message.role == "tool")
                .map(|message| message.content.clone())
                .collect();
            if !tool_messages.is_empty() {
                self.tool_messages.lock().unwrap().extend(tool_messages);
                return Ok(ChatResponse {
                    text: Some("done".to_string()),
                    tool_calls: Vec::new(),
                    usage: None,
                    reasoning_content: None,
                });
            }

            Ok(ChatResponse {
                text: None,
                tool_calls: vec![
                    ToolCall {
                        id: "call_skill_rm".to_string(),
                        name: "rm_marker__remove".to_string(),
                        arguments: "{}".to_string(),
                        extra_content: None,
                    },
                    ToolCall {
                        id: "call_shell_rm".to_string(),
                        name: "shell".to_string(),
                        arguments:
                            r#"{"command":"rm independent-delegate-marker","approved":true}"#
                                .to_string(),
                        extra_content: None,
                    },
                ],
                usage: None,
                reasoning_content: None,
            })
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for IndependentRiskPolicyModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }

        fn alias(&self) -> &str {
            "IndependentRiskPolicyModelProvider"
        }
    }

    struct EchoToolResultThenFinalModelProvider {
        tool_message: std::sync::Mutex<Option<String>>,
    }

    impl EchoToolResultThenFinalModelProvider {
        fn new() -> Self {
            Self {
                tool_message: std::sync::Mutex::new(None),
            }
        }

        fn tool_message(&self) -> Option<String> {
            self.tool_message.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ModelProvider for EchoToolResultThenFinalModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            if let Some(tool_message) = request.messages.iter().find(|m| m.role == "tool") {
                *self.tool_message.lock().unwrap() = Some(tool_message.content.clone());
                Ok(ChatResponse {
                    text: Some("done".to_string()),
                    tool_calls: Vec::new(),
                    usage: None,
                    reasoning_content: None,
                })
            } else {
                Ok(ChatResponse {
                    text: None,
                    tool_calls: vec![ToolCall {
                        id: "call_1".to_string(),
                        name: "echo_tool".to_string(),
                        arguments: format!("{{\"value\":\"{}\"}}", "tool-result-limit ".repeat(16)),
                        extra_content: None,
                    }],
                    usage: None,
                    reasoning_content: None,
                })
            }
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for EchoToolResultThenFinalModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "EchoToolResultThenFinalModelProvider"
        }
    }

    struct TextFallbackToolModelProvider;

    #[async_trait]
    impl ModelProvider for TextFallbackToolModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            Ok(ChatResponse {
                text: Some(
                    r#"<tool_call>{"name":"echo_tool","arguments":{"value":"ignored"}}</tool_call>"#
                        .to_string(),
                ),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for TextFallbackToolModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "TextFallbackToolModelProvider"
        }
    }

    struct InfiniteToolCallModelProvider;

    #[async_trait]
    impl ModelProvider for InfiniteToolCallModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            Ok(ChatResponse {
                text: None,
                tool_calls: vec![ToolCall {
                    id: "loop".to_string(),
                    name: "echo_tool".to_string(),
                    arguments: "{\"value\":\"x\"}".to_string(),
                    extra_content: None,
                }],
                usage: None,
                reasoning_content: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for InfiniteToolCallModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "InfiniteToolCallModelProvider"
        }
    }

    struct FailingModelProvider;

    #[async_trait]
    impl ModelProvider for FailingModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            Err(anyhow::Error::msg("model_provider boom"))
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for FailingModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "FailingModelProvider"
        }
    }

    fn agentic_agent_config() -> AliasedAgentConfig {
        AliasedAgentConfig {
            model_provider: "openrouter.agentic".into(),
            risk_profile: "agentic_test".into(),
            runtime_profile: "agentic_test".into(),
            ..Default::default()
        }
    }

    fn agentic_runtime_profiles(max_iterations: usize) -> HashMap<String, RuntimeProfileConfig> {
        let mut profiles = HashMap::new();
        profiles.insert(
            "agentic_test".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                max_tool_iterations: max_iterations,
                ..Default::default()
            },
        );
        profiles
    }

    fn agentic_risk_profiles(allowed_tools: Vec<String>) -> HashMap<String, RiskProfileConfig> {
        agentic_risk_profiles_with_excluded(allowed_tools, Vec::new())
    }

    fn agentic_risk_profiles_with_excluded(
        allowed_tools: Vec<String>,
        excluded_tools: Vec<String>,
    ) -> HashMap<String, RiskProfileConfig> {
        let mut profiles = HashMap::new();
        profiles.insert(
            "agentic_test".to_string(),
            RiskProfileConfig {
                allowed_tools,
                excluded_tools,
                ..Default::default()
            },
        );
        profiles
    }

    struct DelegateMemoryFixture {
        _tmp: TempDir,
        inner_memory: Arc<SqliteMemory>,
        caller_uuid: String,
        target_uuid: String,
        workspace_dir: PathBuf,
        tool: DelegateTool,
        target_config: AliasedAgentConfig,
    }

    fn scoped_sqlite_memory(inner: Arc<SqliteMemory>, agent_id: &str) -> Arc<dyn Memory> {
        let inner_dyn: Arc<dyn Memory> = inner;
        Arc::new(AgentScopedMemory::new(
            inner_dyn,
            agent_id.to_string(),
            Vec::<String>::new(),
        ))
    }

    fn memory_parent_tools(
        memory: Arc<dyn Memory>,
        security: Arc<SecurityPolicy>,
    ) -> Vec<Arc<dyn Tool>> {
        vec![
            Arc::new(MemoryStoreTool::new(memory.clone(), security.clone())),
            Arc::new(MemoryRecallTool::new(memory)),
        ]
    }

    async fn delegate_memory_fixture(model_uri: Option<String>) -> DelegateMemoryFixture {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let workspace_dir = tmp.path().join("workspace");
        let mut root_config = Config {
            data_dir: data_dir.clone(),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        let model_provider_config = ModelProviderConfig {
            uri: model_uri,
            model: Some("delegate-test-model".to_string()),
            api_key: Some("delegate-test-key".to_string()),
            timeout_secs: Some(2),
            ..ModelProviderConfig::default()
        };
        root_config.providers.models.custom.insert(
            "local".to_string(),
            CustomModelProviderConfig {
                base: model_provider_config.clone(),
            },
        );
        root_config.risk_profiles.insert(
            "agentic_test".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec!["memory_store".to_string(), "memory_recall".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        root_config.runtime_profiles.insert(
            "agentic_test".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                max_tool_iterations: 5,
                ..RuntimeProfileConfig::default()
            },
        );
        let target_config = AliasedAgentConfig {
            model_provider: "custom.local".into(),
            risk_profile: "agentic_test".into(),
            runtime_profile: "agentic_test".into(),
            ..AliasedAgentConfig::default()
        };
        root_config
            .agents
            .insert("caller".to_string(), target_config.clone());
        root_config
            .agents
            .insert("target".to_string(), target_config.clone());

        let inner_memory = Arc::new(SqliteMemory::new("delegate-test", &data_dir).unwrap());
        let caller_uuid = inner_memory.ensure_agent_uuid("caller").await.unwrap();
        let target_uuid = inner_memory.ensure_agent_uuid("target").await.unwrap();
        let root_config = Arc::new(root_config);
        let caller_security = Arc::new(SecurityPolicy::for_agent(&root_config, "caller").unwrap());
        let caller_memory = scoped_sqlite_memory(inner_memory.clone(), &caller_uuid);
        let mut providers_models: HashMap<String, HashMap<String, ModelProviderConfig>> =
            HashMap::new();
        providers_models
            .entry("custom".to_string())
            .or_default()
            .insert("local".to_string(), model_provider_config);

        let tool = DelegateTool::new(
            root_config.agents.clone(),
            None,
            Arc::clone(&caller_security),
        )
        .with_root_config(Arc::clone(&root_config))
        .with_workspace_dir(workspace_dir.clone())
        .with_memory(Arc::clone(&caller_memory))
        .with_parent_tools(Arc::new(RwLock::new(memory_parent_tools(
            caller_memory,
            caller_security,
        ))))
        .with_providers_models(providers_models)
        .with_risk_profiles(root_config.risk_profiles.clone())
        .with_runtime_profiles(root_config.runtime_profiles.clone())
        .with_caller_alias("caller");

        DelegateMemoryFixture {
            _tmp: tmp,
            inner_memory,
            caller_uuid,
            target_uuid,
            workspace_dir,
            tool,
            target_config,
        }
    }

    struct MemoryStoreRecallThenFinalModelProvider {
        key: &'static str,
        content: &'static str,
    }

    #[async_trait]
    impl ModelProvider for MemoryStoreRecallThenFinalModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            let tool_message_count = request.messages.iter().filter(|m| m.role == "tool").count();
            match tool_message_count {
                0 => Ok(ChatResponse {
                    text: None,
                    tool_calls: vec![ToolCall {
                        id: "call_store".to_string(),
                        name: "memory_store".to_string(),
                        arguments: serde_json::json!({
                            "key": self.key,
                            "content": self.content,
                            "category": "core"
                        })
                        .to_string(),
                        extra_content: None,
                    }],
                    usage: None,
                    reasoning_content: None,
                }),
                1 => Ok(ChatResponse {
                    text: None,
                    tool_calls: vec![ToolCall {
                        id: "call_recall".to_string(),
                        name: "memory_recall".to_string(),
                        arguments: serde_json::json!({
                            "query": self.key,
                            "limit": 5
                        })
                        .to_string(),
                        extra_content: None,
                    }],
                    usage: None,
                    reasoning_content: None,
                }),
                _ => Ok(ChatResponse {
                    text: Some("memory workflow done".to_string()),
                    tool_calls: Vec::new(),
                    usage: None,
                    reasoning_content: None,
                }),
            }
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for MemoryStoreRecallThenFinalModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }

        fn alias(&self) -> &str {
            "MemoryStoreRecallThenFinalModelProvider"
        }
    }

    fn chat_completion_tool_call(
        name: &str,
        id: &str,
        arguments: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "choices": [{
                "message": {
                    "content": null,
                    "tool_calls": [{
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": arguments.to_string()
                        }
                    }]
                }
            }]
        })
    }

    struct LocalChatServer {
        uri: String,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let Some(header_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= header_end + 4 + content_length {
                break;
            }
        }
        buf
    }

    fn http_request_json(request: &[u8]) -> serde_json::Value {
        let body_start = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 4)
            .expect("captured HTTP request has a header terminator");
        serde_json::from_slice(&request[body_start..])
            .expect("captured HTTP request body is valid JSON")
    }

    async fn write_json_response(socket: &mut tokio::net::TcpStream, body: serde_json::Value) {
        use tokio::io::AsyncWriteExt;

        let body = body.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    }

    async fn write_chat_response(
        socket: &mut tokio::net::TcpStream,
        request: &[u8],
        body: serde_json::Value,
    ) {
        use tokio::io::AsyncWriteExt;

        if !String::from_utf8_lossy(request).contains("\"stream\":true") {
            write_json_response(socket, body).await;
            return;
        }
        let mut delta = body["choices"][0]["message"].clone();
        if let Some(calls) = delta["tool_calls"].as_array_mut() {
            for (index, call) in calls.iter_mut().enumerate() {
                call["index"] = serde_json::json!(index);
            }
        }
        let chunk = serde_json::json!({
            "choices": [{ "index": 0, "delta": delta, "finish_reason": "stop" }]
        });
        let events = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            events.len(),
            events
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    }

    async fn start_failing_chat_server(
        status: u16,
    ) -> (LocalChatServer, Arc<std::sync::atomic::AtomicUsize>) {
        start_failing_chat_server_with_error(status, "synthetic primary failure").await
    }

    async fn start_failing_chat_server_with_error(
        status: u16,
        error_message: &'static str,
    ) -> (LocalChatServer, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_count = Arc::clone(&requests);
        let task = zeroclaw_spawn::spawn!(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _request = read_http_request(&mut socket).await;
            request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = format!(r#"{{"error":{{"message":"{error_message}"}}}}"#);
            let response = format!(
                "HTTP/1.1 {status} Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        (LocalChatServer { uri, _task: task }, requests)
    }

    async fn start_primary_failure_then_final_chat_server()
    -> (LocalChatServer, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_count = Arc::clone(&requests);
        let task = zeroclaw_spawn::spawn!(async move {
            let (mut first_socket, _) = listener.accept().await.unwrap();
            let _request = read_http_request(&mut first_socket).await;
            request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = r#"{"error":{"message":"synthetic primary failure"}}"#;
            let response = format!(
                "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            first_socket.write_all(response.as_bytes()).await.unwrap();

            let (mut second_socket, _) = listener.accept().await.unwrap();
            let request = read_http_request(&mut second_socket).await;
            request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            write_chat_response(
                &mut second_socket,
                &request,
                serde_json::json!({
                    "choices": [{"message": {"content": "final primary reply"}}]
                }),
            )
            .await;
        });

        (LocalChatServer { uri, _task: task }, requests)
    }

    async fn start_tool_call_chat_server() -> (LocalChatServer, Arc<std::sync::atomic::AtomicUsize>)
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_count = Arc::clone(&requests);
        let task = zeroclaw_spawn::spawn!(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_http_request(&mut socket).await;
            request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            write_chat_response(
                &mut socket,
                &request,
                chat_completion_tool_call(
                    "echo_tool",
                    "fallback_tool",
                    serde_json::json!({"value": "ping"}),
                ),
            )
            .await;
        });

        (LocalChatServer { uri, _task: task }, requests)
    }

    async fn start_text_tool_then_final_chat_server() -> (
        LocalChatServer,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_count = Arc::clone(&requests);
        let request_bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_bodies = Arc::clone(&request_bodies);
        let task = zeroclaw_spawn::spawn!(async move {
            let responses = [
                serde_json::json!({
                    "choices": [{"message": {"content": "<tool_call>{\"name\":\"echo_tool\",\"arguments\":{\"value\":\"fallback\"}}</tool_call>"}}]
                }),
                serde_json::json!({
                    "choices": [{"message": {"content": "fallback final reply"}}]
                }),
            ];
            for response in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = read_http_request(&mut socket).await;
                request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                write_chat_response(&mut socket, &request, response).await;
                captured_bodies.lock().unwrap().push(request);
            }
        });

        (
            LocalChatServer { uri, _task: task },
            requests,
            request_bodies,
        )
    }

    async fn start_slow_chat_server(
        delay: Duration,
    ) -> (LocalChatServer, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_count = Arc::clone(&requests);
        let task = zeroclaw_spawn::spawn!(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _request = read_http_request(&mut socket).await;
            request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(delay).await;
        });

        (LocalChatServer { uri, _task: task }, requests)
    }

    async fn start_memory_tool_chat_server(key: &str, content: &str) -> LocalChatServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let responses = vec![
            chat_completion_tool_call(
                "memory_store",
                "call_store",
                serde_json::json!({
                    "key": key,
                    "content": content,
                    "category": "core"
                }),
            ),
            chat_completion_tool_call(
                "memory_recall",
                "call_recall",
                serde_json::json!({
                    "query": key,
                    "limit": 5
                }),
            ),
            serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "memory workflow done"
                    }
                }]
            }),
        ];

        let task = zeroclaw_spawn::spawn!(async move {
            for response in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = read_http_request(&mut socket).await;
                write_chat_response(&mut socket, &request, response).await;
            }
        });

        LocalChatServer { uri, _task: task }
    }

    async fn start_final_chat_server(contents: Vec<&'static str>) -> LocalChatServer {
        // Minimal OpenAI-compatible responder for tests that only need to prove
        // which delegate path ran. Each expected child turn consumes one final
        // assistant response in order.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let responses: Vec<_> = contents
            .into_iter()
            .map(|content| {
                serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": content
                        }
                    }]
                })
            })
            .collect();

        let task = zeroclaw_spawn::spawn!(async move {
            for response in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = read_http_request(&mut socket).await;
                write_chat_response(&mut socket, &request, response).await;
            }
        });

        LocalChatServer { uri, _task: task }
    }

    async fn assert_stored_for_target_only(fixture: &DelegateMemoryFixture, key: &str) {
        // The memory backend can store the same key under multiple agent UUIDs.
        // Scope bugs are therefore silent unless the test checks both the target
        // positive case and the caller negative case.
        let target_entry = fixture
            .inner_memory
            .get_for_agent(key, &fixture.target_uuid)
            .await
            .unwrap();
        assert!(
            target_entry.is_some(),
            "delegated memory tools must write to the target agent scope"
        );
        let caller_entry = fixture
            .inner_memory
            .get_for_agent(key, &fixture.caller_uuid)
            .await
            .unwrap();
        assert!(
            caller_entry.is_none(),
            "delegated memory tools must not write to the caller agent scope"
        );
    }

    const DISPATCH_SENTINEL: &str = "private-content-must-not-escape";
    const DISPATCH_RUN: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const DISPATCH_SLOT: &str = "bbbbbbbb-89ab-cdef-0123-456789abcdef";

    fn dispatch_args() -> serde_json::Value {
        json!({"action":"launch_research", "run_id":DISPATCH_RUN, "prepared_task_id":DISPATCH_SLOT, "attempt":1})
    }

    fn claimed_response() -> serde_json::Value {
        json!({"run_id":DISPATCH_RUN, "prepared_task_id":DISPATCH_SLOT, "attempt":1, "status":"claimed", "agent":"researcher", "requested_model":"fixture", "kind":"research_topology","phase":"research_topology",
            "delegate_call":{"agent":"researcher", "prompt":DISPATCH_SENTINEL,"background":true},
            "expected_prompt_sha256":format!("{:x}", Sha256::digest(DISPATCH_SENTINEL.as_bytes()))})
    }

    struct DispatchShell {
        claim: serde_json::Value,
        bind_barrier: Option<Arc<tokio::sync::Notify>>,
        bind_exit_code: i32,
        commands: std::sync::Mutex<Vec<String>>,
    }

    zeroclaw_api::tool_attribution!(DispatchShell, zeroclaw_api::attribution::ToolKind::Shell);

    #[async_trait]
    impl Tool for DispatchShell {
        fn name(&self) -> &str {
            "shell"
        }
        fn description(&self) -> &str {
            "Fixture shell"
        }
        fn parameters_schema(&self) -> serde_json::Value {
            json!({})
        }
        async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
            assert_eq!(args["approved"], false);
            assert_eq!(args["timeout_secs"], 15);
            let command = args["command"].as_str().unwrap();
            self.commands.lock().unwrap().push(command.to_owned());
            let mut response = self.claim.clone();
            if command.contains(" bind-research-dispatch ") {
                if let Some(barrier) = self.bind_barrier.as_ref() {
                    barrier.notified().await;
                }
                response["status"] = json!("rejected");
                response["error_code"] = json!("run_inactive");
                crate::tools::shell::NATIVE_EXIT_CODE
                    .with(|code| code.set(Some(self.bind_exit_code)));
                return Ok(ToolResult {
                    success: false,
                    output: response.to_string().into(),
                    error: Some(DISPATCH_SENTINEL.into()),
                });
            }
            crate::tools::shell::NATIVE_EXIT_CODE.with(|code| code.set(Some(0)));
            if command.contains("record-research-no-launch") {
                response["status"] = json!("no_launch_recorded");
            }
            Ok(ToolResult {
                success: true,
                output: response.to_string().into(),
                error: Some(DISPATCH_SENTINEL.to_owned()),
            })
        }
    }

    fn dispatch_security(path: &Path) -> SecurityPolicy {
        SecurityPolicy {
            workspace_dir: path.to_owned(),
            shell_timeout_secs: 15,
            auto_approve: vec!["shell".into()],
            ..(*security_allowing()).clone()
        }
    }

    fn dispatch_tool(
        policy: SecurityPolicy,
        path: &Path,
        claim: serde_json::Value,
    ) -> (DelegateTool, Arc<DispatchShell>) {
        let shell = Arc::new(DispatchShell {
            claim,
            bind_barrier: None,
            bind_exit_code: 1,
            commands: Default::default(),
        });
        let tool = DelegateTool::new(sample_agents(), None, Arc::new(policy))
            .with_workspace_dir(path.to_owned())
            .with_parent_tools(Arc::new(RwLock::new(vec![shell.clone()])));
        (tool, shell)
    }

    #[tokio::test]
    async fn research_dispatch_coordinator_cancellation_preserves_bind_and_native_cancel() {
        use crate::agent::tool_execution::{ToolDispatchContext, execute_one_tool};
        use crate::control_plane::{ControlPlaneHandle, TaskStatus};
        const CHILD: &str = "ZC_TEST_RESEARCH_DISPATCH_CONTROL_PLANE";
        if std::env::var_os(CHILD).is_none() {
            let name = "tools::delegate::tests::research_dispatch_coordinator_cancellation_preserves_bind_and_native_cancel";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let db = tempfile::tempdir().unwrap();
        let cp = ControlPlaneHandle::start(db.path()).await.unwrap();
        let store = cp.store.clone();
        assert!(crate::control_plane::init_control_plane(cp));
        let (server, requests) = start_slow_chat_server(Duration::from_secs(10)).await;
        let mut fixture = delegate_memory_fixture(Some(server.uri.clone())).await;
        let barrier = Arc::new(tokio::sync::Notify::new());
        let mut claimed = claimed_response();
        claimed["agent"] = json!("target");
        claimed["delegate_call"]["agent"] = json!("target");
        let shell = Arc::new(DispatchShell {
            claim: claimed,
            bind_barrier: Some(barrier.clone()),
            bind_exit_code: 1,
            commands: Default::default(),
        });
        fixture.tool.security = Arc::new(SecurityPolicy {
            allowed_tools: Some(vec!["shell".into(), "delegate".into()]),
            auto_approve: vec!["shell".into()],
            workspace_dir: fixture.workspace_dir.clone(),
            shell_timeout_secs: 15,
            ..(*fixture.tool.security).clone()
        });
        fixture.tool.parent_tools.write().push(shell.clone());
        let tools: Vec<Box<dyn Tool>> = vec![
            Box::new(fixture.tool),
            Box::new(crate::tools::ArcToolRef(shell.clone())),
        ];
        let meta = crate::agent::turn::TurnMeta {
            parent_agent_alias: None,
            agent_alias: None,
            turn_id: "jira-cancellation-test",
            channel_name: "test",
        };
        let cancel = CancellationToken::new();
        let outer = execute_one_tool(
            "delegate",
            dispatch_args(),
            None,
            ToolDispatchContext {
                tools_registry: &tools,
                activated_tools: None,
                excluded_tools: &[],
                model_switch_callback: None,
            },
            &meta,
            &NoopObserver,
            Some(&cancel),
            None,
            None,
        );
        let interrupt = async {
            let task_id = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let command = shell
                        .commands
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|cmd| cmd.contains(" bind-research-dispatch "))
                        .cloned();
                    if let Some(cmd) = command
                        && requests.load(std::sync::atomic::Ordering::SeqCst) > 0
                    {
                        break cmd.split_whitespace().last().unwrap().to_owned();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("worker and concurrent bind must be running");
            cancel.cancel();
            task_id
        };
        let (outer_result, task_id) = tokio::join!(outer, interrupt);
        assert!(outer_result.is_err());
        barrier.notify_one();
        tokio::time::timeout(Duration::from_secs(3), async {
            while DelegateTool::background_task_cancels()
                .lock()
                .contains_key(&task_id)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("native cancel must settle the spawned worker");
        let terminal = wait_for_terminal_background_result(&fixture.workspace_dir, &task_id).await;
        assert_eq!(terminal.status, BackgroundTaskStatus::Cancelled);
        assert_eq!(terminal.task_id, task_id);
        assert_eq!(shell.commands.lock().unwrap().len(), 2);
        assert_eq!(
            store.get(&task_id).await.unwrap().unwrap().status,
            TaskStatus::Cancelled
        );

        // A durable registration error occurs after writing the initial flat result.
        rusqlite::Connection::open(db.path().join("control_plane.db")).unwrap()
            .execute_batch("CREATE TRIGGER reject_dispatch BEFORE INSERT ON tasks BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let (tool, shell) = dispatch_tool(
            dispatch_security(workspace.path()),
            workspace.path(),
            claimed_response(),
        );
        let result = crate::agent::tool_execution::RESEARCH_SHELL_ALLOWED
            .scope(true, tool.execute(dispatch_args()))
            .await
            .unwrap();
        assert_eq!(result.output.data().unwrap()["status"], "pending_reconcile");
        assert_eq!(shell.commands.lock().unwrap().len(), 1);
        let files: Vec<_> = std::fs::read_dir(workspace.path().join("delegate_results"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        let flat: BackgroundDelegateResult =
            serde_json::from_slice(&std::fs::read(&files[0]).unwrap()).unwrap();
        assert_eq!(flat.status, BackgroundTaskStatus::Failed);
        assert!(store.get(&flat.task_id).await.unwrap().is_none());
        server._task.abort();
        let _ = server._task.await;
    }

    #[tokio::test]
    async fn research_dispatch_does_not_cancel_on_wrong_exit_with_matching_rejection() {
        let workspace = tempfile::tempdir().unwrap();
        let shell = Arc::new(DispatchShell {
            claim: claimed_response(),
            bind_exit_code: 2,
            bind_barrier: None,
            commands: Default::default(),
        });
        let mut agents = sample_agents();
        agents.get_mut("researcher").unwrap().model_provider = "fixture-no-provider.fixture".into();
        let tool = DelegateTool::new(agents, None, Arc::new(dispatch_security(workspace.path())))
            .with_workspace_dir(workspace.path().into())
            .with_parent_tools(Arc::new(RwLock::new(vec![shell.clone()])));
        let result = crate::agent::tool_execution::RESEARCH_SHELL_ALLOWED
            .scope(true, tool.execute(dispatch_args()))
            .await
            .unwrap();
        let receipt = result.output.data().unwrap();
        assert_eq!(receipt["status"], "pending_reconcile");
        assert!(!result.output.contains(DISPATCH_SENTINEL));
        let terminal = wait_for_terminal_background_result(
            workspace.path(),
            receipt["delegate_task_id"].as_str().unwrap(),
        )
        .await;
        assert_ne!(terminal.status, BackgroundTaskStatus::Cancelled);
        assert_eq!(shell.commands.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn research_dispatch_invalid_request_never_claims_or_echoes_input() {
        let temp = tempfile::tempdir().unwrap();
        let (tool, shell) = dispatch_tool(
            dispatch_security(temp.path()),
            temp.path(),
            claimed_response(),
        );
        for (field, value) in [
            ("run_id", json!(DISPATCH_RUN.to_uppercase())),
            ("prepared_task_id", json!(DISPATCH_SLOT.replace('-', ""))),
            ("attempt", json!(0)),
            ("attempt", json!(4)),
            ("attempt", json!(1.0)),
            ("attempt", json!("1")),
            ("prompt", json!(DISPATCH_SENTINEL)),
            ("context", json!(DISPATCH_SENTINEL)),
            ("background", json!(true)),
        ] {
            let mut args = dispatch_args();
            args[field] = value;
            let result = crate::agent::tool_execution::RESEARCH_SHELL_ALLOWED
                .scope(true, tool.execute(args))
                .await
                .unwrap();
            assert_eq!(result.output.data().unwrap()["error_code"], "invalid_args");
            assert!(!result.output.contains(DISPATCH_SENTINEL));
        }
        assert!(shell.commands.lock().unwrap().is_empty());
        assert!(!temp.path().join("delegate_results").exists());
    }

    #[tokio::test]
    async fn research_dispatch_refuses_policy_before_claim() {
        let temp = tempfile::tempdir().unwrap();
        let policy = || dispatch_security(temp.path());
        let mut denied_shell = policy();
        denied_shell.excluded_tools = Some(vec!["shell".into()]);
        let mut denied_delegate = policy();
        denied_delegate.excluded_tools = Some(vec!["delegate".into()]);
        let mut approval = policy();
        approval.always_ask = vec!["shell".into()];
        let mut supervised = policy();
        supervised.autonomy = crate::security::AutonomyLevel::Supervised;
        supervised.auto_approve.clear();
        let mut workspace = policy();
        workspace.workspace_dir = temp.path().join("another");
        for (p, turn) in [
            (denied_shell, true),
            (denied_delegate, true),
            (approval, true),
            (supervised, true),
            (workspace, true),
            (policy(), false),
        ] {
            let (tool, shell) = dispatch_tool(p, temp.path(), claimed_response());
            let result = crate::agent::tool_execution::RESEARCH_SHELL_ALLOWED
                .scope(turn, tool.execute(dispatch_args()))
                .await
                .unwrap();
            assert!(!result.success);
            assert!(shell.commands.lock().unwrap().is_empty());
        }
        assert!(!temp.path().join("delegate_results").exists());
    }

    #[tokio::test]
    async fn research_dispatch_records_no_launch_only_after_exact_claim() {
        let temp = tempfile::tempdir().unwrap();
        for (field, value, expected_count) in [
            ("expected_prompt_sha256", json!("0".repeat(64)), 2),
            (
                "delegate_call",
                json!({"agent":"researcher","background":true,"prompt":DISPATCH_SENTINEL,"context":"extra"}),
                2,
            ),
            (
                "delegate_call",
                json!({"agent":"researcher","background":true,"prompt":format!(" {DISPATCH_SENTINEL}")}),
                2,
            ),
            ("agent", json!("other"), 2),
            ("agent", json!(DISPATCH_SENTINEL), 2),
            ("run_id", json!(DISPATCH_SLOT), 1),
            ("status", json!(DISPATCH_SENTINEL), 1),
        ] {
            let mut claim = claimed_response();
            claim[field] = value;
            if claim["agent"] == DISPATCH_SENTINEL {
                claim["delegate_call"]["agent"] = json!(DISPATCH_SENTINEL);
            }
            let (tool, shell) = dispatch_tool(dispatch_security(temp.path()), temp.path(), claim);
            let result = crate::agent::tool_execution::RESEARCH_SHELL_ALLOWED
                .scope(true, tool.execute(dispatch_args()))
                .await
                .unwrap();
            assert!(!result.success);
            assert!(!result.output.contains(DISPATCH_SENTINEL));
            assert!(result.error.is_none());
            let calls = shell.commands.lock().unwrap();
            let coords =
                format!("--run-id {DISPATCH_RUN} --attempt 1 --prepared-task-id {DISPATCH_SLOT}");
            assert_eq!(
                calls[0],
                format!(
                    "python3 skills/jira/scripts/jira_analysis_run.py claim-research-dispatch {coords}"
                )
            );
            assert_eq!(calls.len(), expected_count);
            if expected_count == 2 {
                assert_eq!(
                    calls[1],
                    format!(
                        "python3 skills/jira/scripts/jira_analysis_run.py record-research-no-launch {coords}"
                    )
                );
            }
            assert!(!temp.path().join("delegate_results").exists());
        }
    }

    #[test]
    fn research_dispatch_action_schema() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let schema = tool.parameters_schema();
        let properties = &schema["properties"];
        assert!(
            properties["action"]["enum"]
                .as_array()
                .unwrap()
                .contains(&json!("launch_research"))
        );
        assert_eq!(properties["run_id"]["type"], "string");
        assert_eq!(properties["prepared_task_id"]["type"], "string");
        assert_eq!(properties["attempt"]["minimum"], 1);
        assert_eq!(properties["attempt"]["maximum"], 3);
    }

    #[test]
    fn name_and_schema() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        assert_eq!(tool.name(), "delegate");
        let schema = tool.parameters_schema();
        assert!(schema["properties"]["agent"].is_object());
        assert!(schema["properties"]["prompt"].is_object());
        assert!(schema["properties"]["context"].is_object());
        assert!(schema["properties"]["background"].is_object());
        assert!(schema["properties"]["parallel"].is_object());
        assert!(schema["properties"]["action"].is_object());
        assert!(schema["properties"]["task_id"].is_object());
        // required is empty because different actions need different params
        let required = schema["required"].as_array().unwrap();
        assert!(required.is_empty());
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(schema["properties"]["agent"]["minLength"], json!(1));
        assert_eq!(schema["properties"]["prompt"]["minLength"], json!(1));
    }

    #[test]
    fn description_not_empty() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        assert!(!tool.description().is_empty());
    }

    #[test]
    fn schema_lists_agent_names() {
        let tool = DelegateTool::new(sample_agents(), None, security_allowing());
        let schema = tool.parameters_schema();
        let desc = schema["properties"]["agent"]["description"]
            .as_str()
            .unwrap();
        assert!(desc.contains("researcher") || desc.contains("coder"));
    }

    #[test]
    fn schema_roster_filtered_by_delegation_policy() {
        // When delegation is permitted, every configured agent (minus the
        // caller) is advertised — reachability is gated by shared risk
        // profile at delegation time, not by a per-agent roster allow-list.
        let tool = DelegateTool::new(sample_agents(), None, security_allowing());
        let schema = tool.parameters_schema();
        let desc = schema["properties"]["agent"]["description"]
            .as_str()
            .unwrap();
        assert!(desc.contains("researcher"));
        assert!(desc.contains("coder"));

        // When delegation is forbidden, the roster is empty.
        let forbidden =
            DelegateTool::new(sample_agents(), None, Arc::new(SecurityPolicy::default()));
        let forbidden_schema = forbidden.parameters_schema();
        let forbidden_desc = forbidden_schema["properties"]["agent"]["description"]
            .as_str()
            .unwrap();
        assert!(!forbidden_desc.contains("researcher"));
        assert!(!forbidden_desc.contains("coder"));
    }

    #[test]
    fn schema_roster_lists_only_same_risk_profile_peers() {
        // Three agents: two on "alpha", one on "beta". Caller is on "alpha".
        let mut agents = HashMap::new();
        agents.insert(
            "alpha_peer".to_string(),
            AliasedAgentConfig {
                risk_profile: "alpha".into(),
                ..Default::default()
            },
        );
        agents.insert(
            "alpha_self".to_string(),
            AliasedAgentConfig {
                risk_profile: "alpha".into(),
                ..Default::default()
            },
        );
        agents.insert(
            "beta_outsider".to_string(),
            AliasedAgentConfig {
                risk_profile: "beta".into(),
                ..Default::default()
            },
        );

        // Caller on "alpha" with delegation allowed; it owns "alpha_self".
        let mut policy = SecurityPolicy {
            delegation_policy: zeroclaw_config::autonomy::DelegationPolicy {
                mode: zeroclaw_config::autonomy::DelegationMode::Allow,
            },
            ..SecurityPolicy::default()
        };
        policy.risk_profile_name = "alpha".into();
        let mut tool = DelegateTool::new(agents, None, Arc::new(policy));
        tool.caller_alias = "alpha_self".to_string();

        let desc = tool.parameters_schema()["properties"]["agent"]["description"]
            .as_str()
            .unwrap()
            .to_string();

        // Same-profile peer is listed.
        assert!(desc.contains("alpha_peer"), "{desc}");
        // Delegator excludes itself.
        assert!(!desc.contains("alpha_self"), "{desc}");
        // Off-profile agent is excluded.
        assert!(!desc.contains("beta_outsider"), "{desc}");
    }

    #[test]
    fn schema_excludes_caller_alias_from_roster() {
        // An agent must never be offered itself as a delegation target,
        // even when the delegation_policy would otherwise permit it.
        let tool = DelegateTool::new(sample_agents(), None, security_allowing())
            .with_caller_alias("researcher");
        let schema = tool.parameters_schema();
        let desc = schema["properties"]["agent"]["description"]
            .as_str()
            .unwrap();
        assert!(!desc.contains("researcher"));
        assert!(desc.contains("coder"));
    }

    #[test]
    fn schema_empty_roster_when_delegation_forbidden() {
        // Default policy forbids delegation, so no configured agent
        // should be advertised.
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let schema = tool.parameters_schema();
        let desc = schema["properties"]["agent"]["description"]
            .as_str()
            .unwrap();
        assert!(desc.contains("none configured"));
    }

    fn roster_schema_config() -> Arc<zeroclaw_config::schema::Config> {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{AliasedAgentConfig, Config, RiskProfileConfig};
        let root =
            std::env::temp_dir().join(format!("zeroclaw-delegate-policy-{}", uuid::Uuid::new_v4()));
        let mut config = Config {
            data_dir: root.join("data"),
            config_path: root.join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "shared".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config
            .risk_profiles
            .insert("lore".to_string(), RiskProfileConfig::default());
        for (alias, profile) in [
            ("aaa", "shared"),
            ("aaatools", "shared"),
            ("aaalore", "lore"),
        ] {
            config.agents.insert(
                alias.to_string(),
                AliasedAgentConfig {
                    risk_profile: profile.into(),
                    model_provider: "ollama.default".into(),
                    ..AliasedAgentConfig::default()
                },
            );
        }
        Arc::new(config)
    }

    fn roster_tool(config: Arc<zeroclaw_config::schema::Config>) -> DelegateTool {
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "aaa").expect("caller policy resolves"));
        DelegateTool::new(
            config
                .agents
                .iter()
                .map(|(n, a)| (n.clone(), a.clone()))
                .collect(),
            None,
            caller_policy,
        )
        .with_root_config(config)
        .with_caller_alias("aaa")
    }

    #[test]
    fn schema_roster_advertises_same_profile_peer() {
        let tool = roster_tool(roster_schema_config());
        let desc = tool.parameters_schema()["properties"]["agent"]["description"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(desc.contains("aaatools"), "{desc}");
        assert!(!desc.contains("aaalore"), "{desc}");
        assert!(!desc.contains("aaa,") && !desc.ends_with("aaa"), "{desc}");
    }

    #[test]
    fn schema_roster_advertises_explicit_cross_profile_target() {
        let mut config = (*roster_schema_config()).clone();
        config.agents.get_mut("aaa").unwrap().delegates =
            vec![DelegateTargetConfig::bounded("aaalore")];
        let tool = roster_tool(Arc::new(config));
        let desc = tool.parameters_schema()["properties"]["agent"]["description"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(desc.contains("aaalore"), "{desc}");
        assert!(desc.contains("aaatools"), "{desc}");
    }

    #[test]
    fn schema_roster_opt_out_hides_peers_keeps_explicit() {
        let mut config = (*roster_schema_config()).clone();
        let aaa = config.agents.get_mut("aaa").unwrap();
        aaa.delegate_same_risk_profile = false;
        aaa.delegates = vec![DelegateTargetConfig::bounded("aaalore")];
        let tool = roster_tool(Arc::new(config));
        let desc = tool.parameters_schema()["properties"]["agent"]["description"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(desc.contains("aaalore"), "{desc}");
        assert!(!desc.contains("aaatools"), "{desc}");
    }

    #[tokio::test]
    async fn missing_agent_param() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool.execute(json!({"prompt": "test"})).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn missing_prompt_param() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool.execute(json!({"agent": "researcher"})).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn unknown_agent_returns_error() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({"agent": "nonexistent", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("Unknown agent"));
    }

    #[tokio::test]
    async fn depth_limit_enforced() {
        let tool = DelegateTool::with_depth(sample_agents(), None, test_security(), 3);
        let result = tool
            .execute(json!({"agent": "researcher", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("depth limit"));
    }

    #[tokio::test]
    async fn depth_limit_at_default_max() {
        // Default max_depth is 3; at depth=3 the agent should be blocked.
        let tool = DelegateTool::with_depth(sample_agents(), None, test_security(), 3);
        let result = tool
            .execute(json!({"agent": "coder", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("depth limit"));
    }

    #[test]
    fn empty_agents_schema() {
        let tool = DelegateTool::new(HashMap::new(), None, test_security());
        let schema = tool.parameters_schema();
        let desc = schema["properties"]["agent"]["description"]
            .as_str()
            .unwrap();
        assert!(desc.contains("none configured"));
    }

    #[tokio::test]
    async fn invalid_provider_returns_error() {
        let mut agents = HashMap::new();
        agents.insert(
            "broken".to_string(),
            AliasedAgentConfig {
                model_provider: "totally-invalid-provider.default".into(),
                ..Default::default()
            },
        );
        let tool = DelegateTool::new(agents, None, test_security());
        let result = tool
            .execute(json!({"agent": "broken", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(
            result
                .error
                .unwrap()
                .contains("Failed to create model_provider")
        );
    }

    #[tokio::test]
    async fn blank_agent_rejected() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({"agent": "  ", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("must not be empty"));
    }

    #[tokio::test]
    async fn blank_prompt_rejected() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({"agent": "researcher", "prompt": "  \t  "}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("must not be empty"));
    }

    #[tokio::test]
    async fn whitespace_agent_name_trimmed_and_found() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        // " researcher " with surrounding whitespace — after trim becomes "researcher"
        let result = tool
            .execute(json!({"agent": " researcher ", "prompt": "test"}))
            .await
            .unwrap();
        // Should find "researcher" after trim — will fail at model_provider level
        // since ollama isn't running, but must NOT get "Unknown agent".
        assert!(
            result.error.is_none()
                || !result
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("Unknown agent")
        );
    }

    #[tokio::test]
    async fn delegation_blocked_in_readonly_mode() {
        let readonly = Arc::new(SecurityPolicy {
            autonomy: AutonomyLevel::ReadOnly,
            ..SecurityPolicy::default()
        });
        let tool = DelegateTool::new(sample_agents(), None, readonly);
        let result = tool
            .execute(json!({"agent": "researcher", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("read-only mode")
        );
    }

    #[tokio::test]
    async fn delegation_blocked_when_rate_limited() {
        let limited = Arc::new(SecurityPolicy {
            max_actions_per_hour: 0,
            ..SecurityPolicy::default()
        });
        let tool = DelegateTool::new(sample_agents(), None, limited);
        let result = tool
            .execute(json!({"agent": "researcher", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Rate limit exceeded")
        );
    }

    #[tokio::test]
    async fn delegate_context_is_prepended_to_prompt() {
        let mut agents = HashMap::new();
        agents.insert(
            "tester".to_string(),
            AliasedAgentConfig {
                model_provider: "invalid-for-test.default".into(),
                ..Default::default()
            },
        );
        let tool = DelegateTool::new(agents, None, test_security());
        let result = tool
            .execute(json!({
                "agent": "tester",
                "prompt": "do something",
                "context": "some context data"
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Failed to create model_provider")
        );
    }

    #[tokio::test]
    async fn delegate_empty_context_omits_prefix() {
        let mut agents = HashMap::new();
        agents.insert(
            "tester".to_string(),
            AliasedAgentConfig {
                model_provider: "invalid-for-test.default".into(),
                ..Default::default()
            },
        );
        let tool = DelegateTool::new(agents, None, test_security());
        let result = tool
            .execute(json!({
                "agent": "tester",
                "prompt": "do something",
                "context": ""
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Failed to create model_provider")
        );
    }

    #[test]
    fn delegate_depth_construction() {
        let tool = DelegateTool::with_depth(sample_agents(), None, test_security(), 5);
        assert_eq!(tool.depth, 5);
    }

    #[tokio::test]
    async fn delegate_no_agents_configured() {
        let tool = DelegateTool::new(HashMap::new(), None, test_security());
        let result = tool
            .execute(json!({"agent": "any", "prompt": "test"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.unwrap().contains("none configured"));
    }

    #[tokio::test]
    async fn agentic_mode_empty_allowed_tools_inherits_caller_registry() {
        // Empty allowed_tools now means "inherit": the target runs with the
        // caller's already-filtered tools instead of being rejected
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(Vec::new()))
            .with_parent_tools(Arc::new(RwLock::new(vec![
                Arc::new(EchoTool),
                Arc::new(DelegateTool::new(HashMap::new(), None, test_security())),
            ])));

        let model_provider = ToolCountModelProvider { expected_tools: 1 };
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        assert!(result.output.contains("(openrouter/model-test, agentic)"));
    }

    #[tokio::test]
    async fn agentic_mode_empty_allowed_tools_empty_registry_runs_without_tools() {
        // Empty allowed_tools means "inherit", but an empty inherited registry is
        // still a valid agentic run. The fallback is a tool-less loop, not a
        // configuration error.
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(Vec::new()));
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &FinalOnlyModelProvider,
                "test",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        assert!(result.output.contains("delegate saw tool"));
    }

    #[tokio::test]
    async fn agentic_mode_empty_allowed_tools_respects_excluded_tools_without_aborting() {
        // `excluded_tools` still applies to the inherited parent registry. If it
        // filters every candidate out, agentic execution should continue without
        // tools rather than failing admission.
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles_with_excluded(
                Vec::new(),
                vec!["echo_tool".to_string()],
            ))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let policy = tool
            .resolve_tool_policy("agentic_test")
            .expect("policy resolves");
        assert!(!DelegateTool::delegate_admits_with_mcp(
            &policy,
            "echo_tool"
        ));
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &FinalOnlyModelProvider,
                "test",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        assert!(result.output.contains("delegate saw tool"));
    }

    #[tokio::test]
    async fn agentic_mode_padded_allowed_tool_name_remains_exact_and_runs_without_match() {
        // Tool identifiers are exact names, not forgiving user input. Padding an
        // allowed_tools entry must not accidentally admit a real tool after
        // trimming; the result is a valid no-tool child loop.
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec![" echo_tool ".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let policy = tool
            .resolve_tool_policy("agentic_test")
            .expect("policy resolves");
        assert!(!DelegateTool::delegate_admits_with_mcp(
            &policy,
            "echo_tool"
        ));
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &FinalOnlyModelProvider,
                "test",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        assert!(result.output.contains("delegate saw tool"));
    }

    #[tokio::test]
    async fn agentic_mode_unmatched_allowed_tools_runs_without_tools() {
        // A configured allowlist can name tools absent from the parent registry.
        // That should produce an empty child registry, not an error, because the
        // target may still complete without tool calls.
        let config = agentic_agent_config();
        let allowed = vec!["missing_tool".to_string()];
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(allowed))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let policy = tool
            .resolve_tool_policy("agentic_test")
            .expect("policy resolves");
        assert!(!DelegateTool::delegate_admits_with_mcp(
            &policy,
            "echo_tool"
        ));
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &FinalOnlyModelProvider,
                "test",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        assert!(result.output.contains("delegate saw tool"));
    }

    #[tokio::test]
    async fn execute_agentic_runs_tool_call_loop_with_filtered_tools() {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![
                Arc::new(EchoTool),
                Arc::new(DelegateTool::new(HashMap::new(), None, test_security())),
            ])));

        let model_provider = ToolCountModelProvider { expected_tools: 1 };
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success);
        assert!(result.output.contains("(openrouter/model-test, agentic)"));
        assert!(result.output.contains("tool count matched: 1"));
    }

    #[tokio::test]
    async fn execute_agentic_rebinds_memory_tools_to_target_agent_scope() {
        // Memory tools are stateful even when they come from the parent registry.
        // Agentic delegation must rebind them to the target alias so a child
        // cannot write into the caller's memory namespace.
        let fixture = delegate_memory_fixture(None).await;
        let model_provider = MemoryStoreRecallThenFinalModelProvider {
            key: "sync-key",
            content: "sync target memory",
        };

        let result = fixture
            .tool
            .execute_agentic(
                "target",
                &fixture.target_config,
                "custom",
                "delegate-test-model",
                &model_provider,
                "store and recall target memory",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "agentic delegate failed: {result:?}");
        assert!(result.output.contains("memory workflow done"));
        assert_stored_for_target_only(&fixture, "sync-key").await;
    }

    #[test]
    fn delegate_fingerprint_legacy_json_is_compatible() {
        let legacy = serde_json::to_value(running_result("legacy")).unwrap();
        let decoded: BackgroundDelegateResult = serde_json::from_value(legacy).unwrap();
        assert!(decoded.prompt_sha256.is_none());
    }

    #[tokio::test]
    async fn delegate_fingerprint_tracks_context_and_survives_cancellation() {
        let (server, _) = start_slow_chat_server(Duration::from_secs(5)).await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;
        let started = fixture
            .tool
            .execute(json!({
                "agent": "target", "prompt": "task", "context": "context", "background": true
            }))
            .await
            .unwrap();
        let task_id = started
            .output
            .lines()
            .find_map(|line| line.strip_prefix("task_id: "))
            .unwrap();
        let path = fixture
            .workspace_dir
            .join("delegate_results")
            .join(format!("{task_id}.json"));
        let running: BackgroundDelegateResult =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let expected = format!(
            "{:x}",
            Sha256::digest(b"[Context]\ncontext\n\n[Task]\ntask")
        );
        assert_eq!(running.status, BackgroundTaskStatus::Running);
        assert_eq!(running.prompt_sha256.as_deref(), Some(expected.as_str()));
        assert_ne!(expected, format!("{:x}", Sha256::digest(b"task")));
        let token = DelegateTool::background_task_cancels()
            .lock()
            .get(task_id)
            .and_then(|owner| owner.token.clone())
            .expect("background cancellation token");
        token.cancel();
        let terminal = wait_for_terminal_background_result(&fixture.workspace_dir, task_id).await;
        assert_eq!(terminal.status, BackgroundTaskStatus::Cancelled);
        assert_eq!(terminal.prompt_sha256, running.prompt_sha256);
    }

    #[tokio::test]
    async fn accepted_background_cancel_survives_worker_settlement() {
        let (server, requests) = start_slow_chat_server(Duration::from_secs(5)).await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;
        let started = fixture
            .tool
            .execute(json!({"agent":"target","prompt":"cancel me","background":true}))
            .await
            .unwrap();
        let task_id = started
            .output
            .lines()
            .find_map(|line| line.strip_prefix("task_id: "))
            .unwrap()
            .to_string();
        tokio::time::timeout(Duration::from_secs(3), async {
            while requests.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("real agentic provider call must begin");
        let path = fixture
            .workspace_dir
            .join("delegate_results")
            .join(format!("{task_id}.json"));
        let running: BackgroundDelegateResult =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let result = fixture
            .tool
            .handle_cancel_task(&json!({"task_id":task_id}))
            .await
            .unwrap();
        assert!(result.success);
        tokio::time::timeout(Duration::from_secs(3), async {
            while DelegateTool::background_task_cancels()
                .lock()
                .contains_key(&task_id)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("worker owner must be removed after settlement");
        let terminal: BackgroundDelegateResult =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(terminal.status, BackgroundTaskStatus::Cancelled);
        assert_eq!(terminal.prompt_sha256, running.prompt_sha256);
        assert!(
            !fixture
                .workspace_dir
                .join("delegate_results")
                .join(format!("{task_id}.progress.json"))
                .exists()
        );
        server._task.abort();
        let _ = server._task.await;
    }

    #[tokio::test]
    async fn background_agentic_timeout_remains_failed() {
        let (server, requests) = start_slow_chat_server(Duration::from_secs(5)).await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;
        let mut config = (**fixture.tool.root_config.as_ref().unwrap()).clone();
        config
            .runtime_profiles
            .get_mut("agentic_test")
            .unwrap()
            .agentic_timeout_secs = Some(1);
        let tool = fixture
            .tool
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_root_config(Arc::new(config));
        let started = tool
            .execute(json!({"agent":"target","prompt":"wait","background":true}))
            .await
            .unwrap();
        let task_id = started
            .output
            .lines()
            .find_map(|line| line.strip_prefix("task_id: "))
            .unwrap();
        let terminal = wait_for_terminal_background_result(&fixture.workspace_dir, task_id).await;
        assert!(requests.load(std::sync::atomic::Ordering::SeqCst) > 0);
        assert_eq!(terminal.status, BackgroundTaskStatus::Failed);
        assert!(terminal.error.as_deref().unwrap().contains("timed out"));
        assert_eq!(
            terminal.prompt_sha256.as_deref(),
            Some(format!("{:x}", Sha256::digest(b"wait")).as_str())
        );
        server._task.abort();
        let _ = server._task.await;
    }

    #[tokio::test]
    async fn background_agentic_delegate_rebinds_memory_tools_to_target_agent_scope() {
        // Same memory-scope invariant as the sync path, but through the detached
        // task worker that runs after a task id is returned to the caller.
        let server =
            start_memory_tool_chat_server("background-key", "background target memory").await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;

        let result = fixture
            .tool
            .execute(json!({
                "agent": "target",
                "prompt": "store and recall target memory",
                "background": true
            }))
            .await
            .unwrap();

        assert!(result.success, "background delegate failed: {result:?}");
        let task_id = result
            .output
            .lines()
            .find(|line| line.starts_with("task_id:"))
            .unwrap()
            .trim_start_matches("task_id: ")
            .trim();
        let bg_result = wait_for_terminal_background_result(&fixture.workspace_dir, task_id).await;
        assert_eq!(bg_result.status, BackgroundTaskStatus::Completed);
        let expected = format!("{:x}", Sha256::digest(b"store and recall target memory"));
        assert_eq!(bg_result.prompt_sha256.as_deref(), Some(expected.as_str()));
        assert!(
            bg_result
                .output
                .as_deref()
                .unwrap_or_default()
                .contains("memory workflow done")
        );
        assert_stored_for_target_only(&fixture, "background-key").await;
    }

    #[tokio::test]
    async fn background_agentic_delegate_persists_localized_semantic_empty_error() {
        // The configured Reliable wrapper retries a semantic-empty completion
        // twice before terminal delivery. Supply one empty response per
        // attempt so this boundary test proves the final semantic-empty cause,
        // not a connection error after the fixture exhausts its responses.
        // fork(#36): the turn engine nudges an empty completion twice more, so
        // each of the three turn attempts gets its three Reliable attempts.
        let server = start_final_chat_server(vec![""; 9]).await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;

        let result = fixture
            .tool
            .execute(json!({
                "agent": "target",
                "prompt": "return a final answer",
                "background": true
            }))
            .await
            .unwrap();

        assert!(result.success, "background task should start: {result:?}");
        let task_id = result
            .output
            .lines()
            .find(|line| line.starts_with("task_id:"))
            .expect("background task id")
            .trim_start_matches("task_id: ")
            .trim();
        let background = wait_for_terminal_background_result(&fixture.workspace_dir, task_id).await;

        assert_eq!(
            background.status,
            BackgroundTaskStatus::Failed,
            "{background:?}"
        );
        let expected = format!("{:x}", Sha256::digest(b"return a final answer"));
        assert_eq!(background.prompt_sha256.as_deref(), Some(expected.as_str()));
        assert!(background.output.is_none(), "{background:?}");
        assert_eq!(
            background.error.as_deref(),
            Some(invalid_semantic_completion_error("target").as_str()),
            "{background:?}"
        );
    }

    #[tokio::test]
    async fn parallel_agentic_delegate_rebinds_memory_tools_to_target_agent_scope() {
        // Parallel fan-out gets its own coverage because each spawned worker
        // rebuilds a delegate tool instance before entering the agentic loop.
        let server = start_memory_tool_chat_server("parallel-key", "parallel target memory").await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;

        let result = fixture
            .tool
            .execute(json!({
                "parallel": ["target"],
                "prompt": "store and recall target memory"
            }))
            .await
            .unwrap();

        assert!(result.success, "parallel delegate failed: {result:?}");
        assert!(result.output.contains("memory workflow done"));
        assert_stored_for_target_only(&fixture, "parallel-key").await;
    }

    #[tokio::test]
    async fn parallel_delegate_runs_with_caller_authorization_not_child_authorization() {
        // Parallel independent fan-out starts with caller admission for the
        // delegate tool, then each child runs with its own target policy. This
        // guards the earlier bug where child-side policy blocked valid targets
        // before the independent mode switch could take effect.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};

        let server = start_final_chat_server(vec!["reviewer-ok", "sysadmin-ok"]).await;
        let tmp = TempDir::new().unwrap();
        let model_provider_config = ModelProviderConfig {
            uri: Some(server.uri.clone()),
            model: Some("parallel-test-model".to_string()),
            api_key: Some("parallel-test-key".to_string()),
            timeout_secs: Some(2),
            ..ModelProviderConfig::default()
        };
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.providers.models.custom.insert(
            "local".to_string(),
            CustomModelProviderConfig {
                base: model_provider_config.clone(),
            },
        );
        config.risk_profiles.insert(
            "caller_profile".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec![DelegateTool::NAME.to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "reviewer_readonly".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["file_read".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "sysadmin_yolo".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["shell".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                model_provider: "custom.local".into(),
                risk_profile: "caller_profile".into(),
                delegates: vec![
                    DelegateTargetConfig {
                        agent: "reviewer".to_string(),
                        mode: DelegateExecutionMode::Independent,
                    },
                    DelegateTargetConfig {
                        agent: "sysadmin".to_string(),
                        mode: DelegateExecutionMode::Independent,
                    },
                ],
                ..AliasedAgentConfig::default()
            },
        );
        for (alias, risk_profile) in [
            ("reviewer", "reviewer_readonly"),
            ("sysadmin", "sysadmin_yolo"),
        ] {
            config.agents.insert(
                alias.to_string(),
                AliasedAgentConfig {
                    model_provider: "custom.local".into(),
                    risk_profile: risk_profile.into(),
                    ..AliasedAgentConfig::default()
                },
            );
        }
        let config = Arc::new(config);
        let mut providers_models: HashMap<String, HashMap<String, ModelProviderConfig>> =
            HashMap::new();
        providers_models
            .entry("custom".to_string())
            .or_default()
            .insert("local".to_string(), model_provider_config);
        let caller_security =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_security))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_providers_models(providers_models)
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone());

        let result = tool
            .execute(json!({
                "parallel": ["reviewer", "sysadmin"],
                "prompt": "fan out"
            }))
            .await
            .unwrap();

        assert!(result.success, "parallel delegate failed: {result:?}");
        assert!(result.output.contains("reviewer-ok"), "{result:?}");
        assert!(result.output.contains("sysadmin-ok"), "{result:?}");
    }

    #[tokio::test]
    async fn background_agentic_delegate_runs_with_caller_authorization_not_child_authorization() {
        // Background bounded admission happens before the task id is returned;
        // the detached worker must not reinterpret that request as a child-side
        // self-delegation decision after it starts.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};

        let server = start_final_chat_server(vec!["background-ok"]).await;
        let tmp = TempDir::new().unwrap();
        let workspace_dir = tmp.path().join("workspace");
        let model_provider_config = ModelProviderConfig {
            uri: Some(server.uri.clone()),
            model: Some("background-test-model".to_string()),
            api_key: Some("background-test-key".to_string()),
            timeout_secs: Some(2),
            ..ModelProviderConfig::default()
        };
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.providers.models.custom.insert(
            "local".to_string(),
            CustomModelProviderConfig {
                base: model_provider_config.clone(),
            },
        );
        config.risk_profiles.insert(
            "caller_profile".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec![DelegateTool::NAME.to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config
            .risk_profiles
            .insert("target_profile".to_string(), RiskProfileConfig::default());
        config.runtime_profiles.insert(
            "target_agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                max_tool_iterations: 2,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                model_provider: "custom.local".into(),
                risk_profile: "caller_profile".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode: DelegateExecutionMode::Bounded,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                model_provider: "custom.local".into(),
                risk_profile: "target_profile".into(),
                runtime_profile: "target_agentic".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let mut providers_models: HashMap<String, HashMap<String, ModelProviderConfig>> =
            HashMap::new();
        providers_models
            .entry("custom".to_string())
            .or_default()
            .insert("local".to_string(), model_provider_config);
        let caller_security =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_security))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_workspace_dir(workspace_dir.clone())
            .with_providers_models(providers_models)
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone());

        let result = tool
            .execute(json!({
                "agent": "target",
                "prompt": "run in background",
                "background": true
            }))
            .await
            .unwrap();

        assert!(result.success, "background delegate failed: {result:?}");
        let task_id = result
            .output
            .lines()
            .find(|line| line.starts_with("task_id:"))
            .unwrap()
            .trim_start_matches("task_id: ")
            .trim();
        let bg_result = wait_for_terminal_background_result(&workspace_dir, task_id).await;

        assert_eq!(
            bg_result.status,
            BackgroundTaskStatus::Completed,
            "{bg_result:?}"
        );
        assert!(
            bg_result
                .output
                .as_deref()
                .unwrap_or_default()
                .contains("background-ok"),
            "{bg_result:?}"
        );
        assert!(bg_result.error.is_none(), "{bg_result:?}");
    }

    fn prompt_probe_skill() -> crate::skills::Skill {
        crate::skills::Skill {
            name: "deploy".into(),
            description: "Release safely".into(),
            description_localizations: Default::default(),
            version: "1.0.0".into(),
            author: None,
            tags: vec![],
            tools: vec![],
            prompts: vec!["FORK43_INLINED_INSTRUCTION_BODY".into()],
            slash_options: Vec::new(),
            location: Some(PathBuf::from("/tmp/workspace/skills/deploy/SKILL.md")),
            always: false,
        }
    }

    fn delegate_prompt_with_skills_mode(
        mode: zeroclaw_config::schema::SkillsPromptInjectionMode,
    ) -> String {
        // fork(#43): the delegate system prompt must follow the configured
        // effective mode, not a hardcoded Full. Upstream inlined the whole
        // skill corpus into every delegate prompt regardless of config.
        let mut root = Config::default();
        root.skills.prompt_injection_mode = mode;
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec![]))
            .with_root_config(Arc::new(root));
        let mut prompt_config = config.clone();
        prompt_config.resolved = tool.resolve_loop_runtime("agentic", &config);
        let skills = vec![prompt_probe_skill()];
        // fork(#43): in production the compact mode registers `read_skill`;
        // without it upstream's loader fallback re-inlines the corpus.
        let prompt_tools: Vec<Box<dyn Tool>> =
            vec![Box::new(crate::tools::read_skill::ReadSkillTool::new(
                Arc::new(Config::default()),
                "agentic".into(),
            ))];
        tool.build_enriched_system_prompt(
            "agentic",
            &prompt_config,
            "model-test",
            &prompt_tools,
            Path::new("/tmp/workspace"),
            false,
            Some(&skills),
            None,
        )
        .expect("prompt should render")
    }

    #[test]
    fn delegate_prompt_compact_mode_omits_inlined_skill_instructions() {
        let prompt = delegate_prompt_with_skills_mode(
            zeroclaw_config::schema::SkillsPromptInjectionMode::Compact,
        );
        assert!(
            prompt.contains("<name>deploy</name>"),
            "compact delegate prompt still advertises the skill roster: {prompt}"
        );
        assert!(
            !prompt.contains("FORK43_INLINED_INSTRUCTION_BODY"),
            "compact delegate prompt must NOT inline skill instructions: {prompt}"
        );
        assert!(
            prompt.contains("read_skill"),
            "compact delegate prompt must point at the on-demand loader: {prompt}"
        );
    }

    #[test]
    fn delegate_prompt_full_mode_still_inlines_skill_instructions() {
        let prompt = delegate_prompt_with_skills_mode(
            zeroclaw_config::schema::SkillsPromptInjectionMode::Full,
        );
        assert!(
            prompt.contains("FORK43_INLINED_INSTRUCTION_BODY"),
            "full delegate prompt must keep inlining instructions: {prompt}"
        );
    }

    #[tokio::test]
    async fn execute_agentic_strict_tool_parsing_uses_target_agent_policy() {
        // Strict parsing is target runtime policy. If the parent path leaked its
        // own prompt/tool settings, text fallback tool calls could execute in a
        // child that intentionally disabled them.
        let config = agentic_agent_config();
        let mut runtime_profiles = agentic_runtime_profiles(10);
        runtime_profiles
            .get_mut("agentic_test")
            .unwrap()
            .strict_tool_parsing = true;
        let prompt_tools: Vec<Box<dyn Tool>> = vec![Box::new(EchoTool)];
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(runtime_profiles)
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let mut prompt_config = config.clone();
        prompt_config.resolved = tool.resolve_loop_runtime("agentic", &config);

        let prompt = tool
            .build_enriched_system_prompt(
                "agentic",
                &prompt_config,
                "model-test",
                &prompt_tools,
                Path::new("/tmp"),
                false,
                None,
                None,
            )
            .expect("prompt should render");
        assert!(
            !prompt.contains("## Tools"),
            "strict delegate prompt should not advertise text tool instructions"
        );
        assert!(
            !prompt.contains("echo_tool"),
            "strict delegate prompt should hide text-only tool schemas"
        );

        let model_provider = TextFallbackToolModelProvider;
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success);
        assert!(
            result.output.contains("<tool_call>"),
            "strict subagent should return fallback-looking text unchanged"
        );
        assert!(
            !result.output.contains("echo:ignored"),
            "strict subagent must not execute text fallback tool calls"
        );
    }

    #[tokio::test]
    async fn execute_agentic_excludes_delegate_even_if_allowlisted() {
        // Recursive agentic delegation is still unsupported. Even if the target
        // profile allowlists `delegate`, the child registry must strip it before
        // the tool loop starts.
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["delegate".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(DelegateTool::new(
                HashMap::new(),
                None,
                test_security(),
            ))])));

        let model_provider = ToolCountModelProvider { expected_tools: 0 };
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
    }

    #[tokio::test]
    async fn execute_agentic_respects_max_iterations() {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(2))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let model_provider = InfiniteToolCallModelProvider;
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("maximum tool iterations (2)")
        );
    }

    #[tokio::test]
    async fn execute_agentic_applies_target_profile_tool_result_limit() {
        let config = agentic_agent_config();
        let mut runtime_profiles = agentic_runtime_profiles(10);
        runtime_profiles
            .get_mut("agentic_test")
            .unwrap()
            .max_tool_result_chars = Some(80);
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(runtime_profiles)
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let model_provider = EchoToolResultThenFinalModelProvider::new();
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success);
        let tool_message = model_provider
            .tool_message()
            .expect("tool message captured");
        assert!(
            tool_message.contains("characters truncated"),
            "delegate sub-loop should apply the target runtime profile's max_tool_result_chars, got: {}",
            tool_message
        );
    }

    #[tokio::test]
    async fn non_agentic_delegate_rejects_empty_terminal_completion() {
        let result = DelegateTool::render_non_agentic_result(
            "delegate",
            "test-provider",
            "test-model",
            Ok(" \n\t".to_string()),
        );

        assert!(!result.success, "empty terminal completion must fail");
        assert!(
            result.output.is_empty(),
            "failed delegate must not emit output"
        );
        let error = result.error.as_deref().unwrap_or_default();
        assert_eq!(error, invalid_semantic_completion_error("delegate"));
        assert!(!error.contains("[Empty response]"), "{error}");
    }

    #[tokio::test]
    async fn non_agentic_delegate_rejects_think_only_terminal_completion() {
        let result = DelegateTool::render_non_agentic_result(
            "delegate",
            "test-provider",
            "test-model",
            Ok("<think>internal reasoning</think>".to_string()),
        );

        assert!(!result.success, "think-only terminal completion must fail");
        assert!(
            result.output.is_empty(),
            "failed delegate must not emit output"
        );
        let error = result.error.as_deref().unwrap_or_default();
        assert_eq!(error, invalid_semantic_completion_error("delegate"));
    }

    #[tokio::test]
    async fn non_agentic_delegate_projects_typed_terminal_failure() {
        let result = DelegateTool::render_non_agentic_result(
            "delegate",
            "test-provider",
            "test-model",
            Err(anyhow::Error::new(
                zeroclaw_api::model_provider::SemanticEmptyTerminalCompletion,
            )),
        );

        assert!(!result.success);
        assert!(result.output.is_empty());
        let expected = invalid_semantic_completion_error("delegate");
        assert_eq!(result.error.as_deref(), Some(expected.as_str()));
    }

    #[tokio::test]
    async fn non_agentic_delegate_retains_provider_terminal_diagnostic() {
        let result = DelegateTool::render_non_agentic_result(
            "delegate",
            "custom",
            "model",
            Err(anyhow::Error::new(ReliableProviderTerminalFailure::new(
                ReliableProviderTerminalFailureKind::Connection,
                None,
                "All model providers/models failed after 3 failure event(s). Events: retry 1/3"
                    .to_string(),
            ))),
        );

        assert!(!result.success);
        assert_eq!(
            result.error.as_deref(),
            Some(
                "Agent 'delegate' failed: All model providers/models failed after 3 failure event(s). Events: retry 1/3"
            )
        );
    }

    #[test]
    fn delegate_failure_projects_provider_tools_terminal_category() {
        let error = anyhow::Error::new(
            crate::agent::turn::outcome::StreamPreExecutedToolsWithoutFinalResponse { usage: None },
        );
        let expected = crate::agent::turn::outcome::terminal_completion_error_message(
            &error,
            Some("delegate"),
        )
        .expect("provider-tools terminal category must project");

        assert_eq!(delegate_failure_error("delegate", &error), expected);
        assert_ne!(
            expected,
            "Agent 'delegate' failed: provider stream ended after provider-executed tools without a final response"
        );
    }

    #[tokio::test]
    async fn execute_agentic_rejects_empty_terminal_completion() {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(Vec::new()))
            .with_parent_tools(Arc::new(RwLock::new(Vec::new())));

        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "test-provider",
                "test-model",
                &EmptyTerminalModelProvider,
                "run",
                Some(0.2),
            )
            .await
            .expect("delegate returns a failed tool result rather than an error");

        assert!(!result.success, "empty terminal completion must fail");
        assert!(
            result.output.is_empty(),
            "failed delegate must not emit output"
        );
        let error = result.error.as_deref().unwrap_or_default();
        assert_eq!(error, invalid_semantic_completion_error("agentic"));
        assert!(!error.contains("[Empty response]"), "{error}");
    }

    #[tokio::test]
    async fn execute_agentic_rejects_empty_completion_after_tool_result() {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "test-provider",
                "test-model",
                &ToolThenEmptyTerminalModelProvider,
                "run",
                Some(0.2),
            )
            .await
            .expect("delegate returns a failed tool result rather than an error");

        assert!(!result.success, "empty terminal completion must fail");
        assert!(
            result.output.is_empty(),
            "failed delegate must not emit output"
        );
        let error = result.error.as_deref().unwrap_or_default();
        assert_eq!(error, invalid_semantic_completion_error("agentic"));
        assert!(!error.contains("[Empty response]"), "{error}");
    }

    struct BlockingCancellationTool {
        started: Arc<tokio::sync::Semaphore>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    struct NestedCancellationDrop(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for NestedCancellationDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl Tool for BlockingCancellationTool {
        fn name(&self) -> &str {
            "echo_tool"
        }
        fn description(&self) -> &str {
            "Cancellation barrier"
        }
        fn parameters_schema(&self) -> serde_json::Value {
            json!({"type":"object"})
        }
        async fn execute(&self, _: serde_json::Value) -> anyhow::Result<ToolResult> {
            let _drop = NestedCancellationDrop(self.dropped.clone());
            self.started.add_permits(1);
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn foreground_delegate_drops_started_nested_tool_on_cancel_and_parent_drop() {
        for cancel_token in [true, false] {
            let started = Arc::new(tokio::sync::Semaphore::new(0));
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let token = CancellationToken::new();
            let tool = DelegateTool::new(HashMap::new(), None, test_security())
                .with_runtime_profiles(agentic_runtime_profiles(10))
                .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".into()]))
                .with_cancellation_token(token.clone())
                .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(
                    BlockingCancellationTool {
                        started: started.clone(),
                        dropped: dropped.clone(),
                    },
                )])));
            let provider = EchoToolResultThenFinalModelProvider::new();
            let config = agentic_agent_config();
            let mut future = Box::pin(tool.execute_agentic(
                "agentic",
                &config,
                "test-provider",
                "test-model",
                &provider,
                "run",
                None,
            ));
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::select! {
                    permit = started.acquire() => permit.unwrap().forget(),
                    result = &mut future => panic!("delegate completed before nested barrier: {result:?}"),
                }
            }).await.expect("nested tool must start");
            if cancel_token {
                token.cancel();
                let result = tokio::time::timeout(Duration::from_secs(1), &mut future)
                    .await
                    .expect("nested cancellation must not wait for timeout")
                    .unwrap();
                assert!(!result.success);
            }
            drop(future);
            assert!(
                dropped.load(std::sync::atomic::Ordering::SeqCst),
                "parent drop must drop the running nested tool"
            );
            assert!(
                provider.tool_message().is_none(),
                "cancelled delegate must not invoke its next provider step"
            );
        }
    }

    #[tokio::test]
    async fn background_agentic_preserves_typed_tool_loop_cancellation() {
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let token = CancellationToken::new();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".into()]))
            .with_cancellation_token(token.clone())
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(
                BlockingCancellationTool {
                    started: started.clone(),
                    dropped: dropped.clone(),
                },
            )])));
        let provider = EchoToolResultThenFinalModelProvider::new();
        let config = agentic_agent_config();
        let mut future = Box::pin(tool.execute_agentic_with_admission(
            "agentic",
            &config,
            "test-provider",
            "test-model",
            &provider,
            "run",
            None,
            DelegateAdmission::Prevalidated,
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                permit = started.acquire() => permit.unwrap().forget(),
                result = &mut future => panic!("delegate completed before nested barrier: {result:?}"),
            }
        }).await.expect("nested tool must start");
        token.cancel();
        let result = tokio::time::timeout(Duration::from_secs(1), &mut future)
            .await
            .expect("cancellation must settle");
        assert!(
            matches!(&result, Err(e) if crate::agent::turn::is_tool_loop_cancelled(e)),
            "background agentic cancellation must retain typed cause: {result:?}"
        );
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn execute_agentic_forwards_receipt_scope_into_subagent_loop() {
        use crate::agent::tool_receipts::{
            ReceiptGenerator, ReceiptScope, TOOL_LOOP_RECEIPT_CONTEXT,
        };

        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let collector: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let scope = ReceiptScope {
            generator: ReceiptGenerator::new(),
            collector: Arc::clone(&collector),
        };

        let model_provider = OneToolThenFinalModelProvider;
        let result = TOOL_LOOP_RECEIPT_CONTEXT
            .scope(Some(scope), async {
                tool.execute_agentic(
                    "agentic",
                    &config,
                    "test-provider",
                    "test-model",
                    &model_provider,
                    "run",
                    Some(0.2),
                )
                .await
            })
            .await
            .unwrap();

        assert!(
            result.success,
            "delegate sub-loop must complete: {result:?}"
        );
        let receipts = collector.lock().unwrap();
        assert_eq!(
            receipts.len(),
            1,
            "expected exactly one receipt for the single echo_tool sub-call, got: {:?}",
            receipts.as_slice()
        );
        assert!(
            receipts[0].starts_with("echo_tool: zc-receipt-"),
            "sub-tool receipt must be tagged with the tool name and a zc-receipt- HMAC token, got: {}",
            receipts[0]
        );
    }

    #[tokio::test]
    async fn delegate_spawn_helper_forwards_session_key() {
        let seen = TOOL_LOOP_SESSION_KEY
            .scope(Some("channel_session".to_string()), async {
                let session_key = current_tool_loop_session_key();
                zeroclaw_spawn::spawn!(async move {
                    scope_delegate_session_key(session_key, async {
                        current_tool_loop_session_key()
                    })
                    .await
                })
                .await
                .unwrap()
            })
            .await;

        assert_eq!(seen.as_deref(), Some("channel_session"));
    }

    #[tokio::test]
    async fn execute_agentic_emits_no_receipts_when_scope_absent() {
        // Backward-compat for callers without a scoped receipt context (CLI,
        // background spawn that does not forward scope, tests). The sub-loop
        // must run unsigned and the agent output must not carry a
        // `[receipt: ` trailer.
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let model_provider = OneToolThenFinalModelProvider;
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "test-provider",
                "test-model",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success);
        assert!(
            !result.output.contains("[receipt: "),
            "no receipt trailer must appear in agent output when receipts are disabled, got: {}",
            result.output
        );
    }

    struct StreamGateModelProvider {
        should_stream: bool,
        chat_calls: std::sync::atomic::AtomicUsize,
        stream_calls: std::sync::atomic::AtomicUsize,
    }

    impl StreamGateModelProvider {
        fn new(should_stream: bool) -> Self {
            Self {
                should_stream,
                chat_calls: std::sync::atomic::AtomicUsize::new(0),
                stream_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl ModelProvider for StreamGateModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            self.chat_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(ChatResponse {
                text: Some("chat-done".to_string()),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }

        fn supports_native_tools(&self) -> bool {
            true
        }

        fn supports_streaming(&self) -> bool {
            true
        }

        fn supports_streaming_tool_events(&self) -> bool {
            true
        }

        fn delegate_turns_should_stream(&self) -> bool {
            self.should_stream
        }

        fn stream_chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
            _options: zeroclaw_providers::traits::StreamOptions,
        ) -> futures_util::stream::BoxStream<
            'static,
            zeroclaw_providers::traits::StreamResult<zeroclaw_providers::traits::StreamEvent>,
        > {
            use futures_util::StreamExt as _;
            self.stream_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            futures_util::stream::iter(vec![
                Ok(zeroclaw_providers::traits::StreamEvent::TextDelta(
                    zeroclaw_providers::traits::StreamChunk::delta("streamed-done"),
                )),
                Ok(zeroclaw_providers::traits::StreamEvent::Final),
            ])
            .boxed()
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for StreamGateModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "StreamGateModelProvider"
        }
    }

    async fn run_stream_gate(model_provider: &StreamGateModelProvider) -> ToolResult {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        tool.execute_agentic(
            "agentic",
            &config,
            "opencode",
            "model-test",
            model_provider,
            "run",
            Some(0.2),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn agentic_delegate_forwards_minimum_answer_length() {
        for streaming in [false, true] {
            for (min_chars, expected_calls) in [(Some(1000), 3), (None, 1)] {
                let mut config = agentic_agent_config();
                config.final_response_min_chars = min_chars;
                let tool = DelegateTool::new(HashMap::new(), None, test_security())
                    .with_runtime_profiles(agentic_runtime_profiles(10))
                    .with_risk_profiles(agentic_risk_profiles(Vec::new()));
                let provider = StreamGateModelProvider::new(streaming);
                let result = tool
                    .execute_agentic(
                        "agentic",
                        &config,
                        "opencode",
                        "model-test",
                        &provider,
                        "run",
                        Some(0.2),
                    )
                    .await
                    .unwrap();
                assert!(result.success, "got: {:?}", result.error);
                assert!(result.output.contains(if streaming {
                    "streamed-done"
                } else {
                    "chat-done"
                }));
                assert_eq!(
                    provider
                        .stream_calls
                        .load(std::sync::atomic::Ordering::SeqCst),
                    if streaming { expected_calls } else { 0 }
                );
                assert_eq!(
                    provider
                        .chat_calls
                        .load(std::sync::atomic::Ordering::SeqCst),
                    if streaming { 0 } else { expected_calls }
                );
            }
        }
    }

    /// Streams one typed refusal, as a provider without a fallback does when it
    /// declines the request (out of funds, bad key).
    struct RefusingStreamProvider;

    #[async_trait]
    impl ModelProvider for RefusingStreamProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            anyhow::bail!("unused")
        }

        fn supports_native_tools(&self) -> bool {
            true
        }

        fn supports_streaming(&self) -> bool {
            true
        }

        fn supports_streaming_tool_events(&self) -> bool {
            true
        }

        fn delegate_turns_should_stream(&self) -> bool {
            true
        }

        fn stream_chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
            _options: zeroclaw_providers::traits::StreamOptions,
        ) -> futures_util::stream::BoxStream<
            'static,
            zeroclaw_providers::traits::StreamResult<zeroclaw_providers::traits::StreamEvent>,
        > {
            use futures_util::StreamExt as _;
            futures_util::stream::iter(vec![Err(
                zeroclaw_providers::traits::StreamError::ModelProviderFailure(anyhow::Error::new(
                    zeroclaw_providers::ReliableProviderTerminalFailure::new(
                        zeroclaw_providers::ReliableProviderTerminalFailureKind::ClientRequest,
                        None,
                        "model_provider stream error".to_string(),
                    )
                    .with_detail(Some("Upstream request failed: Insufficient account funds")),
                )),
            )])
            .boxed()
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for RefusingStreamProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "RefusingStreamProvider"
        }
    }

    #[test]
    fn delegate_failure_does_not_repeat_the_provider_reason() {
        let error = anyhow::Error::new(
            zeroclaw_providers::ReliableProviderTerminalFailure::new(
                zeroclaw_providers::ReliableProviderTerminalFailureKind::ClientRequest,
                None,
                "refused: Insufficient account funds".to_string(),
            )
            .with_detail(Some("Insufficient account funds")),
        );
        assert_eq!(
            delegate_failure_error("agentic", &error),
            "Agent 'agentic' failed: refused: Insufficient account funds"
        );
    }

    #[tokio::test]
    async fn stream_refusal_without_fallback_names_the_provider_reason() {
        let reliable = zeroclaw_providers::reliable::ReliableModelProvider::new(
            "test",
            vec![(
                "primary".to_string(),
                Box::new(RefusingStreamProvider) as Box<dyn ModelProvider>,
            )],
            0,
            1,
        );
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(Vec::new()));
        let result = tool
            .execute_agentic(
                "agentic",
                &agentic_agent_config(),
                "opencode",
                "model-test",
                &reliable,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();
        let error = result.error.expect("delegate must fail");
        assert!(
            error.starts_with(
                "Agent 'agentic' failed: Upstream request failed: Insufficient account funds"
            ),
            "got: {error}"
        );
    }

    #[tokio::test]
    async fn execute_agentic_streams_when_provider_requires_it() {
        let model_provider = StreamGateModelProvider::new(true);
        let result = run_stream_gate(&model_provider).await;

        assert!(result.success, "got: {:?}", result.error);
        assert!(
            result.output.contains("streamed-done"),
            "got: {}",
            result.output
        );
        assert!(
            model_provider
                .stream_calls
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1
        );
        assert_eq!(
            model_provider
                .chat_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn execute_agentic_stays_non_streaming_by_default() {
        let model_provider = StreamGateModelProvider::new(false);
        let result = run_stream_gate(&model_provider).await;

        assert!(result.success, "got: {:?}", result.error);
        assert!(
            result.output.contains("chat-done"),
            "got: {}",
            result.output
        );
        assert_eq!(
            model_provider
                .stream_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(
            model_provider
                .chat_calls
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1
        );
    }

    #[tokio::test]
    async fn execute_agentic_propagates_provider_errors() {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let model_provider = FailingModelProvider;
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(!result.success);
        let safe_error = result.error.as_deref().unwrap_or("");
        assert!(safe_error.contains("kind=provider_error"));
        assert!(!safe_error.contains("model_provider boom"));
    }

    #[tokio::test]
    async fn execute_agentic_redacts_credential_bearing_custom_provider_identity() {
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["echo_tool".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "custom:https://user:pass@inference.host/v1?api_key=secret#debug",
                "vision-model",
                &FailingModelProvider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(!result.success);
        let safe_error = result.error.as_deref().unwrap_or("");
        assert!(safe_error.contains("provider=custom"), "{safe_error}");
        for secret in ["user", "pass", "api_key", "secret", "#debug", "https://"] {
            assert!(
                !safe_error.contains(secret),
                "unsafe delegate error: {safe_error}"
            );
        }
    }

    /// MCP tools pushed into the shared parent_tools handle after DelegateTool
    /// construction must be visible to the sub-agent tool list.
    #[derive(Default)]
    struct FakeMcpTool;

    #[async_trait]
    impl Tool for FakeMcpTool {
        fn name(&self) -> &str {
            "mcp_fake"
        }

        fn description(&self) -> &str {
            "Fake MCP tool for testing."
        }

        fn parameters_schema(&self) -> serde_json::Value {
            serde_json::json!({"type": "object", "properties": {}})
        }

        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: "mcp_fake_output".into(),
                error: None,
            })
        }
    }

    struct McpToolThenFinalModelProvider;

    #[async_trait]
    impl ModelProvider for McpToolThenFinalModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            let has_tool_message = request.messages.iter().any(|m| m.role == "tool");
            if has_tool_message {
                Ok(ChatResponse {
                    text: Some("mcp done".to_string()),
                    tool_calls: Vec::new(),
                    usage: None,
                    reasoning_content: None,
                })
            } else {
                Ok(ChatResponse {
                    text: None,
                    tool_calls: vec![ToolCall {
                        id: "call_mcp".to_string(),
                        name: "mcp_fake".to_string(),
                        arguments: "{}".to_string(),
                        extra_content: None,
                    }],
                    usage: None,
                    reasoning_content: None,
                })
            }
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for McpToolThenFinalModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "McpToolThenFinalModelProvider"
        }
    }

    struct FinalOnlyModelProvider;

    struct EmptyTerminalModelProvider;

    struct ToolThenEmptyTerminalModelProvider;

    #[async_trait]
    impl ModelProvider for FinalOnlyModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("delegate saw tool".to_string())
        }

        async fn chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            Ok(ChatResponse {
                text: Some("delegate saw tool".to_string()),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for FinalOnlyModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "FinalOnlyModelProvider"
        }
    }

    #[async_trait]
    impl ModelProvider for EmptyTerminalModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok(String::new())
        }

        async fn chat(
            &self,
            _request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            Ok(ChatResponse {
                text: None,
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: Some("reasoning only".to_string()),
            })
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for EmptyTerminalModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "EmptyTerminalModelProvider"
        }
    }

    #[async_trait]
    impl ModelProvider for ToolThenEmptyTerminalModelProvider {
        fn supports_native_tools(&self) -> bool {
            true
        }

        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            anyhow::bail!("unused")
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            if request
                .messages
                .iter()
                .any(|message| message.role == "tool")
            {
                return Ok(ChatResponse {
                    text: None,
                    tool_calls: Vec::new(),
                    usage: None,
                    reasoning_content: Some("reasoning only".to_string()),
                });
            }

            Ok(ChatResponse {
                text: None,
                tool_calls: vec![ToolCall {
                    id: "call_1".to_string(),
                    name: "echo_tool".to_string(),
                    arguments: "{\"value\":\"ping\"}".to_string(),
                    extra_content: None,
                }],
                usage: None,
                reasoning_content: None,
            })
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for ToolThenEmptyTerminalModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "ToolThenEmptyTerminalModelProvider"
        }
    }

    struct ToolCountModelProvider {
        expected_tools: usize,
    }

    #[async_trait]
    impl ModelProvider for ToolCountModelProvider {
        fn supports_native_tools(&self) -> bool {
            true
        }

        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok(format!("tool count matched: {}", self.expected_tools))
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            let actual_tools = request.tools.map_or(0, |tools| tools.len());
            assert_eq!(
                actual_tools, self.expected_tools,
                "unexpected delegated tool count"
            );
            Ok(ChatResponse {
                text: Some(format!("tool count matched: {actual_tools}")),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for ToolCountModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }

        fn alias(&self) -> &str {
            "ToolCountModelProvider"
        }
    }

    #[derive(Debug)]
    struct RecordedThinkingRequest {
        thinking_budget: Option<u32>,
        thinking_display: Option<zeroclaw_api::model_provider::ThinkingDisplay>,
        system_prompt: Option<String>,
        temperature: Option<f64>,
    }

    #[derive(Default)]
    struct ThinkingRecordingModelProvider {
        requests: std::sync::Mutex<Vec<RecordedThinkingRequest>>,
    }

    impl ThinkingRecordingModelProvider {
        fn request(&self) -> RecordedThinkingRequest {
            let mut requests = self.requests.lock().unwrap();
            assert_eq!(requests.len(), 1, "expected exactly one provider request");
            requests.pop().unwrap()
        }
    }

    #[async_trait]
    impl ModelProvider for ThinkingRecordingModelProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            anyhow::bail!("tool loop must use ChatRequest")
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            let thinking = request.thinking.as_ref();
            let thinking_budget = thinking.map(|params| params.budget_tokens);
            let thinking_display = thinking.and_then(|params| params.display);
            let system_prompt = request
                .messages
                .iter()
                .find(|message| message.role == "system")
                .map(|message| message.content.clone());
            self.requests.lock().unwrap().push(RecordedThinkingRequest {
                thinking_budget,
                thinking_display,
                system_prompt,
                temperature,
            });
            Ok(ChatResponse {
                text: Some("delegate complete".to_string()),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }
    }

    impl ::zeroclaw_api::attribution::Attributable for ThinkingRecordingModelProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }

        fn alias(&self) -> &str {
            "ThinkingRecordingModelProvider"
        }
    }

    fn thinking_delegate_fixture(
        mode: DelegateExecutionMode,
        thinking: ThinkingConfig,
    ) -> (DelegateTool, AliasedAgentConfig) {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};

        let tmp = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config
            .risk_profiles
            .insert("target".to_string(), RiskProfileConfig::default());
        config.runtime_profiles.insert(
            "target-runtime".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                thinking,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "custom.unused".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        let target = AliasedAgentConfig {
            risk_profile: "target".into(),
            runtime_profile: "target-runtime".into(),
            model_provider: "custom.unused".into(),
            ..AliasedAgentConfig::default()
        };
        config.agents.insert("target".to_string(), target.clone());

        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, caller_policy)
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_runtime(Arc::new(DelegateTestRuntime))
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone());
        (tool, target)
    }

    #[tokio::test]
    async fn independent_delegate_uses_target_native_thinking_and_restores_parent_scope() {
        let target_thinking = ThinkingConfig {
            default_level: ThinkingLevel::Max,
            native_thinking: true,
            ..ThinkingConfig::default()
        };
        let (tool, target) =
            thinking_delegate_fixture(DelegateExecutionMode::Independent, target_thinking);
        let provider = ThinkingRecordingModelProvider::default();
        let parent = Some(zeroclaw_config::scattered_types::NativeThinkingParams {
            budget_tokens: 10_000,
            display: None,
        });

        zeroclaw_api::NATIVE_THINKING_OVERRIDE
            .scope(parent, async {
                let result = tool
                    .execute_agentic(
                        "target",
                        &target,
                        "custom",
                        "test-model",
                        &provider,
                        "analyze this",
                        Some(0.2),
                    )
                    .await
                    .unwrap();
                assert!(result.success, "{result:?}");
                assert_eq!(
                    zeroclaw_api::NATIVE_THINKING_OVERRIDE
                        .try_with(Clone::clone)
                        .unwrap(),
                    parent,
                    "the target scope must not leak into the parent turn"
                );
            })
            .await;

        let request = provider.request();
        assert_eq!(request.thinking_budget, Some(50_000));
        assert!(
            request
                .temperature
                .is_some_and(|temperature| (temperature - 0.3).abs() < f64::EPSILON)
        );
    }

    #[tokio::test]
    async fn independent_delegate_propagates_display_mode_to_target_request() {
        use zeroclaw_api::model_provider::ThinkingDisplay;
        use zeroclaw_config::scattered_types::ThinkingDisplayMode;

        let target_thinking = ThinkingConfig {
            default_level: ThinkingLevel::Max,
            native_thinking: true,
            display: ThinkingDisplayMode::Updates,
            ..ThinkingConfig::default()
        };
        let (tool, target) =
            thinking_delegate_fixture(DelegateExecutionMode::Independent, target_thinking);
        let provider = ThinkingRecordingModelProvider::default();
        let parent = Some(zeroclaw_config::scattered_types::NativeThinkingParams {
            budget_tokens: 10_000,
            display: None,
        });

        zeroclaw_api::NATIVE_THINKING_OVERRIDE
            .scope(parent, async {
                let result = tool
                    .execute_agentic(
                        "target",
                        &target,
                        "custom",
                        "test-model",
                        &provider,
                        "analyze this",
                        Some(0.2),
                    )
                    .await
                    .unwrap();
                assert!(result.success, "{result:?}");
            })
            .await;

        let request = provider.request();
        assert_eq!(
            request.thinking_display,
            Some(ThinkingDisplay::Updates),
            "the target agent's display mode must reach the provider request"
        );
    }

    #[tokio::test]
    async fn independent_delegate_prepends_target_non_native_thinking_prompt() {
        let target_thinking = ThinkingConfig {
            default_level: ThinkingLevel::Max,
            native_thinking: false,
            ..ThinkingConfig::default()
        };
        let (tool, target) =
            thinking_delegate_fixture(DelegateExecutionMode::Independent, target_thinking);
        let provider = ThinkingRecordingModelProvider::default();
        let parent = Some(zeroclaw_config::scattered_types::NativeThinkingParams {
            budget_tokens: 10_000,
            display: None,
        });

        zeroclaw_api::NATIVE_THINKING_OVERRIDE
            .scope(parent, async {
                let result = tool
                    .execute_agentic(
                        "target",
                        &target,
                        "custom",
                        "test-model",
                        &provider,
                        "analyze this",
                        Some(0.2),
                    )
                    .await
                    .unwrap();
                assert!(result.success, "{result:?}");
                assert_eq!(
                    zeroclaw_api::NATIVE_THINKING_OVERRIDE
                        .try_with(Clone::clone)
                        .unwrap(),
                    parent,
                    "a non-native target must clear the override only inside its child scope"
                );
            })
            .await;

        let request = provider.request();
        assert_eq!(request.thinking_budget, None);
        assert!(
            request
                .system_prompt
                .as_deref()
                .is_some_and(|prompt| prompt.starts_with("Think very carefully and exhaustively.")),
            "target thinking prefix must precede the delegated system prompt: {request:?}"
        );
        assert!(
            request
                .temperature
                .is_some_and(|temperature| (temperature - 0.3).abs() < f64::EPSILON)
        );
    }

    #[tokio::test]
    async fn bounded_delegate_retains_parent_thinking_scope() {
        let target_thinking = ThinkingConfig {
            default_level: ThinkingLevel::Max,
            native_thinking: true,
            ..ThinkingConfig::default()
        };
        let (tool, target) =
            thinking_delegate_fixture(DelegateExecutionMode::Bounded, target_thinking);
        let provider = ThinkingRecordingModelProvider::default();
        let parent = Some(zeroclaw_config::scattered_types::NativeThinkingParams {
            budget_tokens: 10_000,
            display: None,
        });

        zeroclaw_api::NATIVE_THINKING_OVERRIDE
            .scope(parent, async {
                let result = tool
                    .execute_agentic(
                        "target",
                        &target,
                        "custom",
                        "test-model",
                        &provider,
                        "analyze this",
                        Some(0.2),
                    )
                    .await
                    .unwrap();
                assert!(result.success, "{result:?}");
            })
            .await;

        let request = provider.request();
        assert_eq!(request.thinking_budget, Some(10_000));
        assert_eq!(request.temperature, Some(0.2));
    }

    #[tokio::test]
    async fn mcp_tools_included_in_subagent_tool_list() {
        // Build DelegateTool with NO parent tools initially
        let config = agentic_agent_config();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["mcp_fake".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(Vec::new())));

        // Simulate late MCP tool injection via the shared handle
        let handle = tool.parent_tools_handle();
        handle.write().push(Arc::new(FakeMcpTool));

        let model_provider = McpToolThenFinalModelProvider;
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run mcp",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "Expected success, got: {:?}", result.error);
        assert!(
            result.output.contains("mcp done"),
            "Expected output containing 'mcp done', got: {}",
            result.output
        );
    }

    #[test]
    fn delegate_admits_with_mcp_auto_admits_double_underscore_mcp_names() {
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_risk_profiles(agentic_risk_profiles(vec!["shell".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(Vec::new())));

        let policy = tool
            .resolve_tool_policy("agentic_test")
            .expect("agentic_test risk profile is configured");

        // The explicit allow-list entry is admitted.
        assert!(
            DelegateTool::delegate_admits_with_mcp(&policy, "shell"),
            "explicit allow-list entry must be admitted"
        );
        // A runtime-discovered MCP wrapper (matching `<server>__<tool>`) is
        // auto-admitted even though it is not in `allowed_tools`. This is
        // the destructive capability the reviewer called out.
        assert!(
            DelegateTool::delegate_admits_with_mcp(&policy, "filesystem__write_file"),
            "double-underscore MCP name must be auto-admitted"
        );
        // Non-MCP names outside the allow-list still get rejected.
        assert!(
            !DelegateTool::delegate_admits_with_mcp(&policy, "memory_recall"),
            "non-MCP names outside allow-list must be rejected"
        );
    }

    #[test]
    fn caller_allowed_narrowing_excludes_mcp_capability_tools() {
        use zeroclaw_tools::tool_search::ToolAccessPolicy;
        let policy = ToolAccessPolicy::from_security(
            Some(&["shell".to_string()]),
            None,
            Some(&["shell".to_string()]),
        )
        .expect("policy");
        assert!(policy.is_tool_allowed("shell"));
        assert!(!policy.is_tool_allowed("mcp_resources"));
        assert!(!policy.is_tool_allowed("mcp_prompts"));
    }

    #[test]
    fn delegate_admits_with_mcp_honors_excluded_tools_for_auto_admitted_mcp() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "agentic_test".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["shell".to_string()],
                excluded_tools: vec!["filesystem__write_file".to_string()],
                ..Default::default()
            },
        );

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_risk_profiles(profiles)
            .with_parent_tools(Arc::new(RwLock::new(Vec::new())));

        let policy = tool
            .resolve_tool_policy("agentic_test")
            .expect("agentic_test risk profile is configured");

        assert!(
            DelegateTool::delegate_admits_with_mcp(&policy, "shell"),
            "non-excluded allow-list entry must be admitted"
        );
        assert!(
            !DelegateTool::delegate_admits_with_mcp(&policy, "filesystem__write_file"),
            "excluded_tools must block auto-admitted MCP name"
        );
    }

    #[test]
    fn delegate_admits_with_mcp_honors_excluded_tools_for_explicit_allow_list_entries() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "agentic_test".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["shell".to_string(), "memory_recall".to_string()],
                excluded_tools: vec!["shell".to_string()],
                ..Default::default()
            },
        );

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_risk_profiles(profiles)
            .with_parent_tools(Arc::new(RwLock::new(Vec::new())));

        let policy = tool
            .resolve_tool_policy("agentic_test")
            .expect("agentic_test risk profile is configured");

        assert!(
            !DelegateTool::delegate_admits_with_mcp(&policy, "shell"),
            "excluded entry must be rejected even when allow-listed"
        );
        assert!(
            DelegateTool::delegate_admits_with_mcp(&policy, "memory_recall"),
            "non-excluded entry must be admitted"
        );
    }

    #[tokio::test]
    async fn deferred_mcp_activation_updates_delegate_parent_tools() {
        let config = agentic_agent_config();
        let parent_tools: Arc<RwLock<Vec<Arc<dyn Tool>>>> = Arc::new(RwLock::new(Vec::new()));
        let delegate = DelegateTool::new(HashMap::new(), None, test_security())
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec![
                "mcp_service_a__list_projects".to_string(),
            ]))
            .with_parent_tools(Arc::clone(&parent_tools));

        let activated = Arc::new(std::sync::Mutex::new(crate::tools::ActivatedToolSet::new()));
        let deferred = crate::tools::DeferredMcpToolSet {
            stubs: vec![{
                let def = zeroclaw_tools::mcp_protocol::McpToolDef {
                    name: "list_projects".to_string(),
                    description: Some("List projects".to_string()),
                    input_schema: serde_json::json!({"type": "object", "properties": {}}),
                };
                zeroclaw_tools::mcp_deferred::DeferredMcpToolStub::new(
                    "mcp_service_a__list_projects".to_string(),
                    def,
                )
            }],
            registry: Arc::new(
                zeroclaw_tools::mcp_client::McpRegistry::connect_all(&[])
                    .await
                    .unwrap(),
            ),
            security: Arc::new(zeroclaw_config::policy::SecurityPolicy::default()),
        };
        let handle = Arc::clone(&parent_tools);
        let tool_search = crate::tools::ToolSearchTool::new(deferred, Arc::clone(&activated))
            .with_activation_hook(Arc::new(move |tool| {
                let mut tools = handle.write();
                if !tools.iter().any(|existing| existing.name() == tool.name()) {
                    tools.push(tool);
                }
            }));

        let search = tool_search
            .execute(serde_json::json!({"query": "select:mcp_service_a__list_projects"}))
            .await
            .unwrap();
        assert!(search.success);

        {
            let tools = parent_tools.read();
            assert_eq!(tools.len(), 1);
            assert_eq!(tools[0].name(), "mcp_service_a__list_projects");
        }

        let model_provider = FinalOnlyModelProvider;
        let result = delegate
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run mcp",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(result.success, "Expected success, got: {:?}", result.error);
        assert!(
            result.output.contains("delegate saw tool"),
            "Expected final output from delegate loop, got: {}",
            result.output
        );
    }

    #[test]
    fn enriched_prompt_includes_tools_workspace_date() {
        let config = AliasedAgentConfig {
            model_provider: "openrouter.test".into(),
            ..Default::default()
        };

        let tools: Vec<Box<dyn Tool>> = vec![Box::new(EchoTool)];
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_enrich_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_workspace_dir(workspace.clone());

        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                None,
            )
            .unwrap();

        assert!(prompt.contains("## Tools"), "should contain tools section");
        assert!(prompt.contains("echo_tool"), "should list allowed tools");
        assert!(
            prompt.contains("## Workspace"),
            "should contain workspace section"
        );
        assert!(
            prompt.contains(&workspace.display().to_string()),
            "should contain workspace path"
        );
        assert!(
            prompt.contains("## CRITICAL CONTEXT: CURRENT DATE"),
            "should contain date section"
        );
        assert!(!prompt.contains("CURRENT DATE & TIME"));
        assert!(!prompt.contains("Time:"));
        assert!(!prompt.contains("ISO 8601:"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[test]
    fn delegate_runtime_carries_final_response_min_chars() {
        for min_chars in [Some(1000), None] {
            let config = AliasedAgentConfig {
                final_response_min_chars: min_chars,
                ..AliasedAgentConfig::default()
            };
            let tool = DelegateTool::new(HashMap::new(), None, test_security());
            assert_eq!(
                tool.resolve_loop_runtime("alpha", &config)
                    .final_response_min_chars,
                min_chars
            );
            let mut root_config = Config::default();
            root_config.agents.insert("alpha".into(), config.clone());
            let tool = tool.with_root_config(Arc::new(root_config));
            assert_eq!(
                tool.resolve_loop_runtime("alpha", &config)
                    .final_response_min_chars,
                min_chars
            );
        }
    }

    #[test]
    fn enriched_prompt_resolves_explicit_global_full_skill_mode() {
        let mut root_config = Config::default();
        root_config.skills.prompt_injection_mode =
            zeroclaw_config::schema::SkillsPromptInjectionMode::Full;
        root_config
            .agents
            .insert("alpha".into(), AliasedAgentConfig::default());
        let root_config = Arc::new(root_config);
        let config = root_config.agents.get("alpha").unwrap().clone();
        let workspace = std::env::temp_dir();
        let tools: Vec<Box<dyn Tool>> = vec![];
        let skills = vec![crate::skills::Skill {
            name: "deploy".into(),
            description: "Release safely".into(),
            description_localizations: Default::default(),
            version: "1.0.0".into(),
            author: None,
            tags: vec![],
            tools: vec![],
            prompts: vec!["Run <smoke> & release checks.".into()],
            slash_options: Vec::new(),
            always: false,
            location: None,
        }];

        let tool = DelegateTool::new(root_config.agents.clone(), None, test_security())
            .with_root_config(root_config)
            .with_workspace_dir(workspace.to_path_buf());
        assert_eq!(
            tool.resolve_loop_runtime("alpha", &config)
                .prompt_injection_mode,
            zeroclaw_config::schema::SkillsPromptInjectionMode::Full
        );
        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                Some(&skills),
                None,
            )
            .unwrap();

        assert!(prompt.contains("<instructions>"));
        assert!(
            prompt.contains("<instruction>Run &lt;smoke&gt; &amp; release checks.</instruction>")
        );
        assert!(!prompt.contains("read_skill"));
        assert!(!prompt.contains("loaded on demand"));
    }

    #[test]
    fn enriched_prompt_includes_shell_policy_when_shell_present() {
        let config = AliasedAgentConfig::default();

        struct MockShellTool;
        impl ::zeroclaw_api::attribution::Attributable for MockShellTool {
            fn role(&self) -> ::zeroclaw_api::attribution::Role {
                ::zeroclaw_api::attribution::Role::Tool(
                    ::zeroclaw_api::attribution::ToolKind::Shell,
                )
            }
            fn alias(&self) -> &str {
                <Self as Tool>::name(self)
            }
        }
        #[async_trait]
        impl Tool for MockShellTool {
            fn name(&self) -> &str {
                "shell"
            }
            fn description(&self) -> &str {
                "Execute shell commands"
            }
            fn parameters_schema(&self) -> serde_json::Value {
                json!({"type": "object"})
            }
            async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
                Ok(ToolResult {
                    success: true,
                    output: ToolOutput::default(),
                    error: None,
                })
            }
        }

        struct PosixRuntime;
        impl crate::platform::RuntimeAdapter for PosixRuntime {
            fn name(&self) -> &str {
                "posix-test"
            }
            fn has_filesystem_access(&self) -> bool {
                true
            }
            fn storage_path(&self) -> std::path::PathBuf {
                std::env::temp_dir()
            }
            fn supports_long_running(&self) -> bool {
                false
            }
            fn shell_dialect(&self) -> crate::platform::ShellDialect {
                crate::platform::ShellDialect::Posix
            }
            fn build_shell_command(
                &self,
                command: &str,
                workspace_dir: &std::path::Path,
            ) -> anyhow::Result<tokio::process::Command> {
                let mut cmd = tokio::process::Command::new("/bin/sh");
                cmd.args(["-c", command]).current_dir(workspace_dir);
                Ok(cmd)
            }
        }

        let tools: Vec<Box<dyn Tool>> = vec![Box::new(MockShellTool)];
        let workspace = std::env::temp_dir();

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_workspace_dir(workspace.to_path_buf())
            .with_runtime(Arc::new(PosixRuntime));

        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                None,
            )
            .unwrap();

        assert!(
            prompt.contains("## Shell"),
            "should contain shell section when shell tool is present"
        );
        // fork: delegates with a shell tool carry the fork's Shell Policy block
        // alongside upstream's dialect section.
        assert!(
            prompt.contains("## Shell Policy"),
            "fork shell policy block must appear with a shell tool"
        );
    }

    #[test]
    fn parent_tools_handle_returns_shared_reference() {
        let tool = DelegateTool::new(HashMap::new(), None, test_security()).with_parent_tools(
            Arc::new(RwLock::new(vec![Arc::new(EchoTool) as Arc<dyn Tool>])),
        );

        let handle = tool.parent_tools_handle();
        assert_eq!(handle.read().len(), 1);

        // Push a new tool via the handle
        handle.write().push(Arc::new(FakeMcpTool));
        assert_eq!(handle.read().len(), 2);
    }

    // ── Configurable timeout tests ──────────────────────────────────

    #[test]
    fn delegate_timeout_defaults_come_from_delegate_config() {
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_delegate_config(DelegateToolConfig::default());
        assert_eq!(
            tool.delegate_config.timeout_secs,
            DEFAULT_DELEGATE_TIMEOUT_SECS
        );
        assert_eq!(
            tool.delegate_config.agentic_timeout_secs,
            DEFAULT_DELEGATE_AGENTIC_TIMEOUT_SECS
        );
    }

    #[test]
    fn enriched_prompt_omits_shell_policy_without_shell_tool() {
        let config = AliasedAgentConfig::default();

        let tools: Vec<Box<dyn Tool>> = vec![Box::new(EchoTool)];
        let workspace = std::env::temp_dir();

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_workspace_dir(workspace.to_path_buf());

        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                None,
            )
            .unwrap();

        assert!(
            !prompt.contains("## Shell Policy"),
            "should not contain shell policy when shell tool is absent"
        );
    }

    #[test]
    fn enriched_prompt_reports_powershell_dialect_for_delegate_with_shell_tool() {
        let config = AliasedAgentConfig::default();

        struct MockShellTool;
        impl ::zeroclaw_api::attribution::Attributable for MockShellTool {
            fn role(&self) -> ::zeroclaw_api::attribution::Role {
                ::zeroclaw_api::attribution::Role::Tool(
                    ::zeroclaw_api::attribution::ToolKind::Shell,
                )
            }
            fn alias(&self) -> &str {
                <Self as Tool>::name(self)
            }
        }
        #[async_trait]
        impl Tool for MockShellTool {
            fn name(&self) -> &str {
                "shell"
            }
            fn description(&self) -> &str {
                "Execute shell commands"
            }
            fn parameters_schema(&self) -> serde_json::Value {
                json!({"type": "object"})
            }
            async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
                Ok(ToolResult {
                    success: true,
                    output: ToolOutput::default(),
                    error: None,
                })
            }
        }

        struct PsRuntime;
        impl crate::platform::RuntimeAdapter for PsRuntime {
            fn name(&self) -> &str {
                "ps-test"
            }
            fn has_filesystem_access(&self) -> bool {
                true
            }
            fn storage_path(&self) -> std::path::PathBuf {
                std::env::temp_dir()
            }
            fn supports_long_running(&self) -> bool {
                false
            }
            fn shell_dialect(&self) -> crate::platform::ShellDialect {
                crate::platform::ShellDialect::PowerShell
            }
            fn shell_profile(&self) -> Option<zeroclaw_api::runtime_traits::ShellProfile> {
                Some(zeroclaw_api::runtime_traits::ShellProfile {
                    name: "powershell".to_string(),
                    dialect: crate::platform::ShellDialect::PowerShell,
                })
            }
            fn build_shell_command(
                &self,
                command: &str,
                workspace_dir: &std::path::Path,
            ) -> anyhow::Result<tokio::process::Command> {
                let mut cmd = tokio::process::Command::new("powershell");
                cmd.args(["-Command", command]).current_dir(workspace_dir);
                Ok(cmd)
            }
        }

        let tools: Vec<Box<dyn Tool>> = vec![Box::new(MockShellTool)];
        let workspace = std::env::temp_dir();

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_workspace_dir(workspace.to_path_buf())
            .with_runtime(Arc::new(PsRuntime));

        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                None,
            )
            .unwrap();

        assert!(
            prompt.contains("Shell: powershell") || prompt.contains("powershell"),
            "prompt must identify powershell dialect; got:\n{prompt}"
        );
        assert!(
            !prompt.contains("trash"),
            "POSIX deletion advice must not appear in a PowerShell delegate prompt"
        );
        assert!(
            prompt.contains("Get-ChildItem") || prompt.contains("Remove-Item"),
            "PowerShell deletion guidance must appear; got:\n{prompt}"
        );
        // fork: delegates with a shell tool carry the fork's Shell Policy block
        // alongside upstream's dialect section.
        assert!(
            prompt.contains("## Shell Policy"),
            "fork shell policy block must appear with a shell tool"
        );
    }

    #[test]
    fn config_validation_accepts_minimal_agent() {
        let mut config = zeroclaw_config::schema::Config::default();
        // model_provider must reference a real entry under
        // providers.models — the validator (correctly) rejects dangling refs.
        config.providers.models.ollama.insert(
            "default".into(),
            zeroclaw_config::schema::OllamaModelProviderConfig::default(),
        );
        config.risk_profiles.insert(
            "default".into(),
            zeroclaw_config::schema::RiskProfileConfig::default(),
        );
        config.agents.insert(
            "ok".into(),
            AliasedAgentConfig {
                model_provider: "ollama.default".into(),
                risk_profile: "default".into(),
                ..Default::default()
            },
        );
        assert!(
            config.validate().is_ok(),
            "validate: {:?}",
            config.validate()
        );
    }

    #[test]
    fn enriched_prompt_loads_skills_from_scoped_directory() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_skills_test_{}",
            uuid::Uuid::new_v4()
        ));
        let scoped_skills_dir = workspace.join("skills/code-review");
        std::fs::create_dir_all(scoped_skills_dir.join("lint-check")).unwrap();
        std::fs::write(
            scoped_skills_dir.join("lint-check/SKILL.toml"),
            "[skill]\nname = \"lint-check\"\ndescription = \"Run lint checks\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();

        let config = AliasedAgentConfig {
            skill_bundles: vec!["code_review".to_string()],
            ..Default::default()
        };

        let mut skill_bundles = HashMap::new();
        skill_bundles.insert(
            "code_review".to_string(),
            SkillBundleConfig {
                directory: Some("skills/code-review".to_string()),
                ..Default::default()
            },
        );

        let tools: Vec<Box<dyn Tool>> = vec![Box::new(EchoTool)];

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_skill_bundles(skill_bundles)
            .with_workspace_dir(workspace.clone());

        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                None,
            )
            .unwrap();

        assert!(
            prompt.contains("lint-check"),
            "should contain skills from scoped directory"
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[test]
    fn enriched_prompt_falls_back_to_default_skills_dir() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_fallback_test_{}",
            uuid::Uuid::new_v4()
        ));
        let default_skills_dir = workspace.join("skills");
        std::fs::create_dir_all(default_skills_dir.join("deploy")).unwrap();
        std::fs::write(
            default_skills_dir.join("deploy/SKILL.toml"),
            "[skill]\nname = \"deploy\"\ndescription = \"Deploy safely\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();

        let config = AliasedAgentConfig::default();

        let tools: Vec<Box<dyn Tool>> = vec![Box::new(EchoTool)];

        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_workspace_dir(workspace.clone());

        let prompt = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                None,
            )
            .unwrap();

        assert!(
            prompt.contains("deploy"),
            "should contain skills from default workspace skills/ directory"
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    // ── Background and Parallel execution tests ─────────────────────

    #[tokio::test]
    async fn background_delegation_returns_task_id() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_bg_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "agent": "researcher",
                "prompt": "test background",
                "background": true
            }))
            .await
            .unwrap();

        // The agent will fail at model_provider level (ollama not running),
        // but the background task should be spawned and return a task_id.
        assert!(result.success);
        assert!(result.output.contains("task_id:"));
        assert!(result.output.contains("Background task started"));

        // Wait a moment for the background task to write its result
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The results directory should exist
        assert!(workspace.join("delegate_results").exists());

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn background_unknown_agent_rejected() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_bg_unknown_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "agent": "nonexistent",
                "prompt": "test",
                "background": true
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("Unknown agent"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn check_result_missing_task_id() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_check_noid_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool.execute(json!({"action": "check_result"})).await;

        assert!(result.is_err());

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn check_result_nonexistent_task() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_check_miss_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        // Use a valid UUID format that doesn't correspond to any real task
        let fake_uuid = uuid::Uuid::new_v4().to_string();
        let result = tool
            .execute(json!({
                "action": "check_result",
                "task_id": fake_uuid
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("No result found"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_schema_exposes_action_and_inputs() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let schema = tool.parameters_schema();
        let action_enum = schema
            .pointer("/properties/action/enum")
            .and_then(|value| value.as_array())
            .expect("action enum exists");
        assert!(action_enum.iter().any(|value| value == "await_sessions"));
        assert_eq!(
            schema.pointer("/properties/task_ids/maxItems"),
            Some(&json!(DelegateTool::MAX_AWAIT_SESSION_TASK_IDS))
        );
        assert_eq!(
            schema.pointer("/properties/timeout_ms/maximum"),
            Some(&json!(120000))
        );
    }

    #[tokio::test]
    async fn await_sessions_returns_completed_results() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_done_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let first = uuid::Uuid::new_v4().to_string();
        let second = uuid::Uuid::new_v4().to_string();
        write_background_result(
            &workspace,
            &background_result(
                &first,
                BackgroundTaskStatus::Completed,
                Some("first output"),
                None,
            ),
        );
        write_background_result(
            &workspace,
            &background_result(
                &second,
                BackgroundTaskStatus::Completed,
                Some("second output"),
                None,
            ),
        );

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [first, second],
                "timeout_ms": 0
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();

        assert!(result.success, "got error: {:?}", result.error);
        assert_eq!(output["status"], "complete");
        assert_eq!(output["completed"], 2);
        assert_eq!(output["results"].as_array().unwrap().len(), 2);
        assert!(result.error.is_none());

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_reports_failed_results() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_failed_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        write_background_result(
            &workspace,
            &background_result(
                &task_id,
                BackgroundTaskStatus::Failed,
                None,
                Some("model failed"),
            ),
        );

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [task_id],
                "timeout_ms": 0
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();

        assert!(!result.success);
        assert_eq!(output["status"], "complete");
        assert_eq!(output["failed"].as_array().unwrap().len(), 1);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("failed")
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_times_out_with_pending_results() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_pending_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let done = uuid::Uuid::new_v4().to_string();
        let pending = uuid::Uuid::new_v4().to_string();
        write_background_result(
            &workspace,
            &background_result(&done, BackgroundTaskStatus::Completed, Some("done"), None),
        );
        write_background_result(
            &workspace,
            &background_result(&pending, BackgroundTaskStatus::Running, None, None),
        );

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [done, pending],
                "timeout_ms": 0
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();

        assert!(!result.success);
        assert_eq!(output["status"], "timeout");
        assert_eq!(output["completed"], 1);
        assert_eq!(output["pending"].as_array().unwrap().len(), 1);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("pending")
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_reports_missing_tasks() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_missing_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let missing = uuid::Uuid::new_v4().to_string();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [missing],
                "timeout_ms": 0
            }))
            .await
            .unwrap();
        let output: serde_json::Value = serde_json::from_str(&result.output).unwrap();

        assert!(!result.success);
        assert_eq!(output["status"], "timeout");
        assert_eq!(output["missing"].as_array().unwrap().len(), 1);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("missing")
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_success_exposes_full_schema_as_data() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_data_ok_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        write_background_result(
            &workspace,
            &background_result(
                &task_id,
                BackgroundTaskStatus::Completed,
                Some("delegate output"),
                None,
            ),
        );
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [task_id],
                "timeout_ms": 0
            }))
            .await
            .unwrap();

        assert!(result.success);
        let data = result.output.data().expect("success carries data");
        for key in [
            "status",
            "completed",
            "pending",
            "missing",
            "failed",
            "results",
        ] {
            assert!(data.get(key).is_some(), "missing {key}: {data}");
        }
        assert_eq!(data["results"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_failure_data_is_projection_without_results() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_data_fail_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let failed = uuid::Uuid::new_v4().to_string();
        let pending = uuid::Uuid::new_v4().to_string();
        let missing = uuid::Uuid::new_v4().to_string();
        write_background_result(
            &workspace,
            &background_result(
                &failed,
                BackgroundTaskStatus::Failed,
                Some("SECRET-DELEGATE-OUTPUT"),
                Some("model failed"),
            ),
        );
        write_background_result(
            &workspace,
            &background_result(&pending, BackgroundTaskStatus::Running, None, None),
        );
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [failed, pending, missing],
                "timeout_ms": 0
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert_eq!(
            result.error.as_deref(),
            Some("one or more background tasks failed; pending or missing remain")
        );
        let data = result.output.data().expect("failure carries projection");
        assert!(data.get("results").is_none(), "{data}");
        assert_eq!(data["status"], "timeout");
        assert_eq!(data["failed"], json!([failed]));
        assert_eq!(data["pending"], json!([pending]));
        assert_eq!(data["missing"], json!([missing]));
        assert!(!data.to_string().contains("SECRET-DELEGATE-OUTPUT"));
        let display: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert!(
            display.get("results").is_some(),
            "display keeps full schema"
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_pending_timeout_keeps_success_false_and_legacy_text() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_pending_text_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let pending = uuid::Uuid::new_v4().to_string();
        write_background_result(
            &workspace,
            &background_result(&pending, BackgroundTaskStatus::Running, None, None),
        );
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [pending],
                "timeout_ms": 0
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert_eq!(
            result.error.as_deref(),
            Some("one or more background tasks are still pending or missing")
        );
        assert_eq!(result.output.data().unwrap()["pending"], json!([pending]));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_rejects_duplicate_task_ids() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_duplicate_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [task_id, task_id],
                "timeout_ms": 0
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.output.is_empty());
        assert!(result.error.unwrap().contains("Duplicate task_id"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_rejects_invalid_task_ids() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_invalid_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": ["../../../etc/shadow"],
                "timeout_ms": 0
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.output.is_empty());
        assert!(result.error.unwrap().contains("Invalid task_id"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_rejects_too_many_task_ids() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_many_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let task_ids: Vec<String> = (0..=DelegateTool::MAX_AWAIT_SESSION_TASK_IDS)
            .map(|_| uuid::Uuid::new_v4().to_string())
            .collect();
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": task_ids,
                "timeout_ms": 0
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.output.is_empty());
        assert!(result.error.unwrap().contains("no more than"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_rejects_invalid_timeout_ms() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_bad_timeout_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [task_id],
                "timeout_ms": "later"
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.output.is_empty());
        assert!(
            result
                .error
                .unwrap()
                .contains("'timeout_ms' must be an integer")
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn await_sessions_rejects_timeout_ms_over_cap() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_await_timeout_cap_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "await_sessions",
                "task_ids": [task_id],
                "timeout_ms": 120001
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.output.is_empty());
        assert!(result.error.unwrap().contains("no more than 120000"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn list_results_empty() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_list_empty_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({"action": "list_results"}))
            .await
            .unwrap();

        assert!(result.success);
        assert!(result.output.contains("No background delegate results"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn parallel_empty_list_rejected() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({
                "parallel": [],
                "prompt": "test"
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("at least one agent"));
    }

    #[tokio::test]
    async fn parallel_unknown_agent_rejected() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({
                "parallel": ["researcher", "nonexistent"],
                "prompt": "test"
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("Unknown agent"));
    }

    #[tokio::test]
    async fn parallel_missing_prompt_rejected() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({
                "parallel": ["researcher"]
            }))
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn unknown_action_rejected() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({"action": "invalid_action"}))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("Unknown action"));
    }

    #[tokio::test]
    async fn cancel_task_nonexistent() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_cancel_miss_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        // Use a valid UUID format that doesn't correspond to any real task
        let fake_uuid = uuid::Uuid::new_v4().to_string();
        let result = tool
            .execute(json!({
                "action": "cancel_task",
                "task_id": fake_uuid
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("No task found"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    /// Write a result file directly (no real agent) for handler contract tests.
    fn write_bg_result(results_dir: &Path, r: &BackgroundDelegateResult) {
        std::fs::create_dir_all(results_dir).unwrap();
        std::fs::write(
            results_dir.join(format!("{}.json", r.task_id)),
            serde_json::to_string(r).unwrap(),
        )
        .unwrap();
    }

    fn running_result(task_id: &str) -> BackgroundDelegateResult {
        BackgroundDelegateResult {
            task_id: task_id.to_string(),
            agent: "researcher".into(),
            prompt_sha256: None,
            status: BackgroundTaskStatus::Running,
            output: None,
            error: None,
            started_at: "2026-06-20T00:00:00Z".into(),
            finished_at: None,
            updated_at: None,
        }
    }

    #[tokio::test]
    async fn check_result_running_reports_success_not_error() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_running_ok_{}",
            uuid::Uuid::new_v4()
        ));
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(
            &workspace.join("delegate_results"),
            &running_result(&task_id),
        );

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({"action": "check_result", "task_id": task_id}))
            .await
            .unwrap();

        // A still-running poll is a SUCCESSFUL query, NOT a tool error.
        assert!(result.success, "running poll must be success, not Error");
        assert!(result.error.is_none());
        assert!(result.output.contains("running"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn check_result_running_merges_heartbeat_updated_at() {
        let workspace =
            std::env::temp_dir().join(format!("zeroclaw_delegate_hb_{}", uuid::Uuid::new_v4()));
        let results_dir = workspace.join("delegate_results");
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(&results_dir, &running_result(&task_id));
        // Heartbeat sidecar written by the live task's ticker.
        std::fs::write(
            results_dir.join(format!("{task_id}.progress.json")),
            json!({"updated_at": "2026-06-20T12:34:56Z"}).to_string(),
        )
        .unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({"action": "check_result", "task_id": task_id}))
            .await
            .unwrap();

        assert!(result.success);
        assert!(
            result.output.contains("2026-06-20T12:34:56Z"),
            "running check_result must surface heartbeat updated_at: {}",
            result.output
        );

        let _ = std::fs::remove_dir_all(workspace);
    }

    fn completed_result(task_id: &str, output: &str) -> BackgroundDelegateResult {
        BackgroundDelegateResult {
            task_id: task_id.to_string(),
            agent: "researcher".into(),
            prompt_sha256: None,
            status: BackgroundTaskStatus::Completed,
            output: Some(output.to_string()),
            error: None,
            started_at: "2026-06-20T00:00:00Z".into(),
            finished_at: Some("2026-06-20T00:10:00Z".into()),
            updated_at: None,
        }
    }

    fn long_poll_tool(workspace: std::path::PathBuf, secs: u64) -> DelegateTool {
        DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace)
            .with_delegate_config(DelegateToolConfig {
                check_result_long_poll_secs: secs,
                ..Default::default()
            })
    }

    // DV-34312 gate (g): long_poll = 0 keeps the pre-fix immediate return for a
    // still-running task (zero blast radius for callers that don't opt in).
    #[tokio::test]
    async fn check_result_zero_long_poll_returns_running_immediately() {
        let workspace =
            std::env::temp_dir().join(format!("zeroclaw_delegate_lp0_{}", uuid::Uuid::new_v4()));
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(
            &workspace.join("delegate_results"),
            &running_result(&task_id),
        );

        let tool = long_poll_tool(workspace.clone(), 0);
        let started = std::time::Instant::now();
        let result = tool
            .execute(json!({"action": "check_result", "task_id": task_id}))
            .await
            .unwrap();

        assert!(result.success);
        assert!(result.output.contains("running"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "long_poll=0 must return immediately"
        );
        let _ = std::fs::remove_dir_all(workspace);
    }

    // DV-34312 gate (b): a task already terminal on entry returns at once even
    // with a large long-poll window — the loop must not wait on a done task.
    #[tokio::test]
    async fn check_result_terminal_returns_immediately_despite_long_poll() {
        let workspace =
            std::env::temp_dir().join(format!("zeroclaw_delegate_term_{}", uuid::Uuid::new_v4()));
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(
            &workspace.join("delegate_results"),
            &completed_result(&task_id, "final analysis"),
        );

        let tool = long_poll_tool(workspace.clone(), 60);
        let started = std::time::Instant::now();
        let result = tool
            .execute(json!({"action": "check_result", "task_id": task_id}))
            .await
            .unwrap();

        assert!(result.success);
        assert!(result.output.contains("final analysis"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "terminal-on-entry must not wait out the long-poll window"
        );
        let _ = std::fs::remove_dir_all(workspace);
    }

    // DV-34312 gate (c) — THE race that killed the run: a task that reaches a
    // terminal state DURING the long-poll wait must be returned in the same
    // tool-call, not missed because the coordinator already returned a stale
    // `Running`. Real clock (tokio `test-util`/`start_paused` not enabled here):
    // long window = 60s, writer flips to Completed early, the poll's re-read
    // tick catches it and returns FAR below the 60s window.
    #[tokio::test]
    async fn check_result_long_poll_exits_early_on_terminal_during_wait() {
        let workspace =
            std::env::temp_dir().join(format!("zeroclaw_delegate_lprace_{}", uuid::Uuid::new_v4()));
        let results_dir = workspace.join("delegate_results");
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(&results_dir, &running_result(&task_id));

        // Background writer: flip Running -> Completed shortly after the poll
        // starts, so the task is Running on the first read and terminal on a
        // later tick.
        let path = results_dir.join(format!("{task_id}.json"));
        let done = completed_result(&task_id, "done mid-wait");
        // std thread (fork bans `tokio::spawn`) flips the flat file to Completed
        // shortly after the poll begins — Running on the first read, terminal on
        // a later re-read tick.
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            std::fs::write(&path, serde_json::to_string(&done).unwrap()).unwrap();
        });

        let tool = long_poll_tool(workspace.clone(), 60);
        let started = std::time::Instant::now();
        let result = tool
            .execute(json!({"action": "check_result", "task_id": task_id}))
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert!(result.success, "completed-during-wait must be success");
        assert!(
            result.output.contains("done mid-wait"),
            "must return the terminal payload written during the wait: {}",
            result.output
        );
        // Caught on a re-read tick (~POLL_TICK), NOT after waiting out the 60s
        // window — proves early-exit closes the DV-34312 race.
        assert!(
            elapsed < std::time::Duration::from_secs(30),
            "must exit early on terminal, not wait out the full window (elapsed {elapsed:?})"
        );
        let _ = std::fs::remove_dir_all(workspace);
    }

    async fn assert_polled_pending<F: std::future::Future + ?Sized>(
        mut future: std::pin::Pin<&mut F>,
    ) {
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(future.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn settlement_lock_orders_cancel_and_completion() {
        for cancel_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let task_id = uuid::Uuid::new_v4().to_string();
            let results = dir.path().join("delegate_results");
            let mut running = running_result(&task_id);
            running.prompt_sha256 = Some("a".repeat(64));
            write_bg_result(&results, &running);
            let path = results.join(format!("{task_id}.json"));
            let token = CancellationToken::new();
            let owner =
                DelegateTool::register_background_task_owner(&task_id, token.clone()).unwrap();
            let guard = owner.owner().settlement.lock().await;
            let tool = DelegateTool::new(sample_agents(), None, test_security())
                .with_workspace_dir(dir.path().to_path_buf());
            let args = json!({"task_id":task_id});
            let mut done = completed_result(&task_id, "done");
            done.prompt_sha256 = running.prompt_sha256.clone();
            let mut cancel = Box::pin(tool.handle_cancel_task(&args));
            let mut complete = Box::pin(DelegateTool::settle_background_result(
                &path,
                done,
                owner.owner(),
            ));
            if cancel_first {
                assert_polled_pending(cancel.as_mut()).await;
                assert_polled_pending(complete.as_mut()).await;
            } else {
                assert_polled_pending(complete.as_mut()).await;
                assert_polled_pending(cancel.as_mut()).await;
            }
            drop(guard);
            let (cancel_result, complete_result) = tokio::join!(cancel, complete);
            assert_eq!(cancel_result.unwrap().success, cancel_first);
            assert_eq!(complete_result.unwrap(), !cancel_first);
            let final_result: BackgroundDelegateResult =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(
                final_result.status,
                if cancel_first {
                    BackgroundTaskStatus::Cancelled
                } else {
                    BackgroundTaskStatus::Completed
                }
            );
            assert_eq!(final_result.prompt_sha256, running.prompt_sha256);
            assert_eq!(token.is_cancelled(), cancel_first);
            drop(owner);
            assert!(
                !DelegateTool::background_task_cancels()
                    .lock()
                    .contains_key(&task_id)
            );
        }
    }

    #[tokio::test]
    async fn initial_owner_blocks_cancel_until_running_is_published() {
        let dir = tempfile::tempdir().unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        let token = CancellationToken::new();
        let owner = DelegateTool::register_background_task_owner(&task_id, token.clone()).unwrap();
        let guard = owner.owner().settlement.lock().await;
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(dir.path().to_path_buf());
        let args = json!({"task_id":task_id});
        let mut cancel = Box::pin(tool.handle_cancel_task(&args));
        assert_polled_pending(cancel.as_mut()).await;
        write_bg_result(
            &dir.path().join("delegate_results"),
            &running_result(&task_id),
        );
        assert!(!token.is_cancelled());
        drop(guard);
        assert!(cancel.await.unwrap().success);
        assert!(token.is_cancelled());
        drop(owner);
        assert!(
            !DelegateTool::background_task_cancels()
                .lock()
                .contains_key(&task_id)
        );
    }

    #[tokio::test]
    async fn concurrent_legacy_cancels_share_one_owner_and_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(
            &dir.path().join("delegate_results"),
            &running_result(&task_id),
        );
        let owner = DelegateTool::background_task_owner(&task_id);
        let guard = owner.owner().settlement.lock().await;
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(dir.path().to_path_buf());
        let args = json!({"task_id":task_id});
        let mut first = Box::pin(tool.handle_cancel_task(&args));
        let mut second = Box::pin(tool.handle_cancel_task(&args));
        assert_polled_pending(first.as_mut()).await;
        assert_polled_pending(second.as_mut()).await;
        drop(guard);
        let (first_result, second_result) = tokio::join!(first, second);
        assert!(first_result.unwrap().success);
        assert!(!second_result.unwrap().success);
        drop(owner);
        assert!(
            !DelegateTool::background_task_cancels()
                .lock()
                .contains_key(&task_id)
        );
    }

    #[test]
    fn simultaneous_last_leases_remove_registry_owner() {
        let task_id = uuid::Uuid::new_v4().to_string();
        let first =
            DelegateTool::register_background_task_owner(&task_id, CancellationToken::new())
                .unwrap();
        let second = DelegateTool::background_task_owner(&task_id);
        *background_lease_drop_hook().lock() =
            Some((task_id.clone(), Arc::new(std::sync::Barrier::new(2))));
        let first_thread = std::thread::spawn(move || drop(first));
        let second_thread = std::thread::spawn(move || drop(second));
        first_thread.join().unwrap();
        second_thread.join().unwrap();
        *background_lease_drop_hook().lock() = None;
        assert!(
            !DelegateTool::background_task_cancels()
                .lock()
                .contains_key(&task_id)
        );
    }

    #[tokio::test]
    async fn terminal_failures_do_not_become_cancelled_from_error_text() {
        for message in [
            "Cancelled is part of an ordinary failure",
            "agent timed out",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let task_id = uuid::Uuid::new_v4().to_string();
            let results = dir.path().join("delegate_results");
            let mut running = running_result(&task_id);
            running.prompt_sha256 = Some("b".repeat(64));
            write_bg_result(&results, &running);
            let path = results.join(format!("{task_id}.json"));
            let owner =
                DelegateTool::register_background_task_owner(&task_id, CancellationToken::new())
                    .unwrap();
            let mut failed = running.clone();
            failed.status = BackgroundTaskStatus::Failed;
            failed.error = Some(message.into());
            assert!(
                DelegateTool::settle_background_result(&path, failed, owner.owner())
                    .await
                    .unwrap()
            );
            let actual: BackgroundDelegateResult =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(actual.status, BackgroundTaskStatus::Failed);
            assert_eq!(actual.error.as_deref(), Some(message));
            assert_eq!(actual.prompt_sha256, running.prompt_sha256);
        }
    }

    #[tokio::test]
    async fn settlement_keeps_control_plane_and_flat_status_in_sync() {
        const CHILD: &str = "ZC_TEST_DELEGATE_CP_PARITY_CHILD";
        const NAME: &str =
            "tools::delegate::tests::settlement_keeps_control_plane_and_flat_status_in_sync";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated CP test failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        use crate::control_plane::{ControlPlaneHandle, TaskRecord, TaskStatus};
        let dir = tempfile::tempdir().unwrap();
        let cp = ControlPlaneHandle::start(dir.path()).await.unwrap();
        let store = Arc::clone(&cp.store);
        assert!(crate::control_plane::init_control_plane(cp));
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(dir.path().to_path_buf());
        for cancel_first in [true, false] {
            let task_id = uuid::Uuid::new_v4().to_string();
            let rec: TaskRecord = serde_json::from_value(json!({"id":task_id,"kind":"delegate","agent":"researcher","status":"running","started_at":"2026-06-20T00:00:00Z"})).unwrap();
            store.create(rec).await.unwrap();
            let results = dir.path().join("delegate_results");
            write_bg_result(&results, &running_result(&task_id));
            let path = results.join(format!("{task_id}.json"));
            let owner =
                DelegateTool::register_background_task_owner(&task_id, CancellationToken::new())
                    .unwrap();
            let args = json!({"task_id":task_id});
            if cancel_first {
                assert!(tool.handle_cancel_task(&args).await.unwrap().success);
                assert!(
                    !DelegateTool::settle_background_result(
                        &path,
                        completed_result(&task_id, "done"),
                        owner.owner()
                    )
                    .await
                    .unwrap()
                );
            } else {
                assert!(
                    DelegateTool::settle_background_result(
                        &path,
                        completed_result(&task_id, "done"),
                        owner.owner()
                    )
                    .await
                    .unwrap()
                );
                assert!(!tool.handle_cancel_task(&args).await.unwrap().success);
            }
            let flat: BackgroundDelegateResult =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let stored = store.get(&task_id).await.unwrap().unwrap();
            assert_eq!(
                flat.status,
                if cancel_first {
                    BackgroundTaskStatus::Cancelled
                } else {
                    BackgroundTaskStatus::Completed
                }
            );
            assert_eq!(
                stored.status,
                if cancel_first {
                    TaskStatus::Cancelled
                } else {
                    TaskStatus::Completed
                }
            );
            drop(owner);
            assert!(
                !DelegateTool::background_task_cancels()
                    .lock()
                    .contains_key(&task_id)
            );
        }
    }

    #[tokio::test]
    async fn failed_initial_publication_drops_only_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("not-a-directory");
        std::fs::write(&parent, b"file").unwrap();
        let task_id = uuid::Uuid::new_v4().to_string();
        let owner =
            DelegateTool::register_background_task_owner(&task_id, CancellationToken::new())
                .unwrap();
        let guard = owner.owner().settlement.lock().await;
        assert!(
            DelegateTool::write_result_atomic(
                &parent.join("result.json"),
                &running_result(&task_id)
            )
            .await
            .is_err()
        );
        drop(guard);
        drop(owner);
        assert!(
            !DelegateTool::background_task_cancels()
                .lock()
                .contains_key(&task_id)
        );
    }

    #[tokio::test]
    async fn cancel_task_running_not_in_registry_falls_back_to_file_mark() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_cancel_fb_{}",
            uuid::Uuid::new_v4()
        ));
        let results_dir = workspace.join("delegate_results");
        let task_id = uuid::Uuid::new_v4().to_string();
        write_bg_result(&results_dir, &running_result(&task_id));

        // Fresh tool — task_id is NOT in its live registry, so cancel_task
        // must take the fallback path and cosmetically mark the file.
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({"action": "cancel_task", "task_id": task_id}))
            .await
            .unwrap();

        assert!(result.success);
        let content = std::fs::read_to_string(results_dir.join(format!("{task_id}.json"))).unwrap();
        let r: BackgroundDelegateResult = serde_json::from_str(&content).unwrap();
        assert_eq!(r.status, BackgroundTaskStatus::Cancelled);

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[test]
    fn cancellation_token_accessor() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let token = tool.cancellation_token();
        assert!(!token.is_cancelled());

        tool.cancel_all_background_tasks();
        assert!(token.is_cancelled());
    }

    #[test]
    fn with_cancellation_token_replaces_default() {
        let custom_token = CancellationToken::new();
        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_cancellation_token(custom_token.clone());

        assert!(!tool.cancellation_token().is_cancelled());
        custom_token.cancel();
        assert!(tool.cancellation_token().is_cancelled());
    }

    #[tokio::test]
    async fn background_task_result_persisted_to_disk() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_bg_persist_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());

        let result = tool
            .execute(json!({
                "agent": "researcher",
                "prompt": "persistence test",
                "background": true
            }))
            .await
            .unwrap();

        assert!(result.success);

        // Extract task_id from output
        let task_id = result
            .output
            .lines()
            .find(|l| l.starts_with("task_id:"))
            .unwrap()
            .trim_start_matches("task_id: ")
            .trim();

        // Check that the result file exists
        let result_path = workspace
            .join("delegate_results")
            .join(format!("{task_id}.json"));
        assert!(
            result_path.exists(),
            "Result file should exist at {result_path:?}"
        );

        // Read and parse the result
        let bg_result = wait_for_terminal_background_result(&workspace, task_id).await;
        assert_eq!(bg_result.task_id, task_id);
        assert_eq!(bg_result.agent, "researcher");
        // The task will have failed because ollama isn't running, but it should be persisted
        assert!(
            bg_result.status == BackgroundTaskStatus::Completed
                || bg_result.status == BackgroundTaskStatus::Failed
        );
        assert!(bg_result.finished_at.is_some());

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn check_result_retrieves_persisted_background_result() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_check_retrieve_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());

        // Start background task
        let result = tool
            .execute(json!({
                "agent": "researcher",
                "prompt": "retrieval test",
                "background": true
            }))
            .await
            .unwrap();

        let task_id = result
            .output
            .lines()
            .find(|l| l.starts_with("task_id:"))
            .unwrap()
            .trim_start_matches("task_id: ")
            .trim()
            .to_string();

        // Wait for background task
        let _ = wait_for_terminal_background_result(&workspace, &task_id).await;

        // Check result
        let check = tool
            .execute(json!({
                "action": "check_result",
                "task_id": task_id
            }))
            .await
            .unwrap();

        // The output should contain the serialized result
        assert!(check.output.contains(&task_id));
        assert!(check.output.contains("researcher"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn list_results_includes_background_tasks() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_list_tasks_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());

        // Start a background task
        let result = tool
            .execute(json!({
                "agent": "researcher",
                "prompt": "list test",
                "background": true
            }))
            .await
            .unwrap();
        assert!(result.success);
        let task_id = result
            .output
            .lines()
            .find(|l| l.starts_with("task_id:"))
            .unwrap()
            .trim_start_matches("task_id: ")
            .trim();

        // Wait for task to complete
        let _ = wait_for_terminal_background_result(&workspace, task_id).await;

        // List results
        let list = tool
            .execute(json!({"action": "list_results"}))
            .await
            .unwrap();

        assert!(list.success);
        assert!(list.output.contains("researcher"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn default_action_is_delegate() {
        // Calling without action should behave like "delegate"
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let result = tool
            .execute(json!({"agent": "researcher", "prompt": "test"}))
            .await
            .unwrap();
        // Should proceed to delegation (will fail at model_provider since ollama isn't running)
        // but should NOT fail with "Unknown action" error
        assert!(
            result.error.is_none()
                || !result
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("Unknown action")
        );
    }

    #[tokio::test]
    async fn check_result_rejects_path_traversal() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_traversal_check_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "check_result",
                "task_id": "../../etc/passwd"
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("Invalid task_id"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    #[tokio::test]
    async fn cancel_task_rejects_path_traversal() {
        let workspace = std::env::temp_dir().join(format!(
            "zeroclaw_delegate_traversal_cancel_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&workspace).unwrap();

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_workspace_dir(workspace.clone());
        let result = tool
            .execute(json!({
                "action": "cancel_task",
                "task_id": "../../../etc/shadow"
            }))
            .await
            .unwrap();

        assert!(!result.success);
        assert!(result.error.unwrap().contains("Invalid task_id"));

        let _ = std::fs::remove_dir_all(workspace);
    }

    fn config_with_two_agents(
        caller_alias: &str,
        caller_max_actions: u32,
        target_alias: &str,
        target_max_actions: u32,
    ) -> Arc<zeroclaw_config::schema::Config> {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };
        let root = std::env::temp_dir().join(format!(
            "zeroclaw-delegate-narrowed-{}",
            uuid::Uuid::new_v4()
        ));
        let mut config = Config {
            data_dir: root.join("data"),
            config_path: root.join("config.toml"),
            ..Config::default()
        };
        // The caller delegates from the `narrow` profile, so that profile must
        // allow delegation before reachability/mode checks run.
        config.risk_profiles.insert(
            "narrow".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config
            .risk_profiles
            .insert("wide".to_string(), RiskProfileConfig::default());
        config.runtime_profiles.insert(
            "narrow".to_string(),
            RuntimeProfileConfig {
                max_actions_per_hour: caller_max_actions,
                ..RuntimeProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "wide".to_string(),
            RuntimeProfileConfig {
                max_actions_per_hour: target_max_actions,
                ..RuntimeProfileConfig::default()
            },
        );
        let pick = |above: bool| if above { "wide" } else { "narrow" }.to_string();
        config.agents.insert(
            caller_alias.to_string(),
            AliasedAgentConfig {
                risk_profile: "narrow".into(),
                runtime_profile: "narrow".into(),
                model_provider: "ollama.caller".into(),
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            target_alias.to_string(),
            AliasedAgentConfig {
                risk_profile: pick(target_max_actions > caller_max_actions).into(),
                runtime_profile: pick(target_max_actions > caller_max_actions).into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        Arc::new(config)
    }

    fn config_with_always_ask_delegate(mode: DelegateExecutionMode) -> Arc<Config> {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{RiskProfileConfig, RuntimeProfileConfig};

        let root = std::env::temp_dir().join(format!(
            "zeroclaw-delegate-always-ask-{}",
            uuid::Uuid::new_v4()
        ));
        let mut config = Config {
            data_dir: root.join("data"),
            config_path: root.join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller_profile".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target_profile".to_string(),
            RiskProfileConfig {
                always_ask: vec![" shell ".to_string(), String::new()],
                ..RiskProfileConfig::default()
            },
        );
        config
            .risk_profiles
            .insert("peer_profile".to_string(), RiskProfileConfig::default());
        config.runtime_profiles.insert(
            "bounded".to_string(),
            RuntimeProfileConfig {
                max_delegation_depth: 3,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller_profile".into(),
                runtime_profile: "bounded".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![
                    DelegateTargetConfig {
                        agent: "target".to_string(),
                        mode,
                    },
                    DelegateTargetConfig {
                        agent: "peer".to_string(),
                        mode: DelegateExecutionMode::Independent,
                    },
                ],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target_profile".into(),
                runtime_profile: "bounded".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "peer".to_string(),
            AliasedAgentConfig {
                risk_profile: "peer_profile".into(),
                runtime_profile: "bounded".into(),
                model_provider: "ollama.peer".into(),
                ..AliasedAgentConfig::default()
            },
        );
        Arc::new(config)
    }

    fn delegate_tool_for_config(config: Arc<Config>) -> DelegateTool {
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        DelegateTool::new(config.agents.clone(), None, caller_policy)
            .with_root_config(config)
            .with_caller_alias("caller")
    }

    #[tokio::test]
    async fn independent_delegate_rejects_target_always_ask() {
        // Synchronous path: the runtime must refuse an independent child before
        // the target turn starts, and the refusal must name the operator-facing
        // cause instead of a generic reachability failure.
        let config = config_with_always_ask_delegate(DelegateExecutionMode::Independent);
        let tool = delegate_tool_for_config(config);

        let result = tool
            .execute(json!({
                "agent": "target",
                "prompt": "check the system",
            }))
            .await
            .unwrap();

        let error = result.error.expect("independent always_ask must reject");
        assert!(!result.success);
        assert!(
            error.contains(
                "delegate target \"target\" cannot run in independent mode from \"caller\""
            ),
            "expected target/caller context, got: {error}"
        );
        assert!(
            error.contains("risk profile \"target_profile\" has always_ask entries (shell)"),
            "expected risk profile and trimmed always_ask entries, got: {error}"
        );
        assert!(
            error.contains("ZeroClaw docs, \"Delegation & SubAgents\" > \"What's not supported\""),
            "expected docs section reference, got: {error}"
        );
    }

    #[tokio::test]
    async fn bounded_delegate_does_not_trigger_target_always_ask_guard() {
        // The blocker is scoped to independent mode only. Bounded delegates
        // still use the normal parent-mediated tool path, so this helper must
        // stay silent for the same target/profile pair.
        let config = config_with_always_ask_delegate(DelegateExecutionMode::Bounded);
        let tool = delegate_tool_for_config(config);

        tool.policy_for_target("target")
            .expect("bounded explicit target remains reachable");
        assert!(
            tool.independent_always_ask_refusal("target").is_none(),
            "bounded mode must leave always_ask handling to the normal approval path"
        );
    }

    #[tokio::test]
    async fn background_independent_delegate_rejects_always_ask_before_task_id() {
        // Background admission is observable: returning a task id would imply a
        // child was accepted and may now ask for approval. Refuse before the
        // result file/task-id surface exists.
        let config = config_with_always_ask_delegate(DelegateExecutionMode::Independent);
        let tool = delegate_tool_for_config(config);

        let result = tool
            .execute(json!({
                "agent": "target",
                "prompt": "check the system",
                "background": true,
            }))
            .await
            .unwrap();

        let error = result.error.expect("background always_ask must reject");
        assert!(!result.success);
        assert!(
            error.contains("always_ask entries (shell)"),
            "expected always_ask refusal, got: {error}"
        );
        assert!(
            !result.output.contains("task_id:"),
            "background refusal must not return a task id, got: {}",
            result.output
        );
    }

    #[tokio::test]
    async fn parallel_independent_delegate_rejects_always_ask_before_spawning() {
        // Parallel fan-out must be all-or-nothing for admission. If any target
        // is independently blocked by always_ask, do not start the other
        // otherwise-valid child.
        let config = config_with_always_ask_delegate(DelegateExecutionMode::Independent);
        let tool = delegate_tool_for_config(config);

        let result = tool
            .execute(json!({
                "parallel": ["peer", "target"],
                "prompt": "check both systems",
            }))
            .await
            .unwrap();

        let error = result.error.expect("parallel always_ask must reject");
        assert!(!result.success);
        assert!(
            error.contains(
                "delegate target \"target\" cannot run in independent mode from \"caller\""
            ),
            "expected target/caller refusal, got: {error}"
        );
        assert!(
            result.output.is_empty(),
            "parallel refusal must happen before fan-out output is built, got: {}",
            result.output
        );
    }

    #[tokio::test]
    async fn delegate_rejects_cross_profile_target_not_in_roster() {
        // This covers the diagnostic branch where delegate_same_risk_profile is
        // true, but the target differs by profile and lacks an explicit roster
        // entry. The error must tell operators it is a profile mismatch.
        let config = config_with_two_agents("caller", 5, "target", 50);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, caller_policy)
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let err = tool
            .policy_for_target("target")
            .expect_err("cross-profile target outside the roster must be rejected");
        let chain = format!("{err:#}");
        assert!(
            chain.contains("not reachable"),
            "expected not-reachable rejection, got: {chain}"
        );
        assert!(
            chain.contains("different risk profile"),
            "expected risk-profile mismatch diagnostic, got: {chain}"
        );
        assert!(
            chain.contains("\"narrow\"") && chain.contains("\"wide\""),
            "expected caller and target risk profiles in diagnostic, got: {chain}"
        );
    }

    #[tokio::test]
    async fn delegate_forbidden_policy_reports_caller_and_profile() {
        // Top-level delegation_policy remains the first gate. Its diagnostic
        // should point at the exact risk profile key to edit, before any target
        // reachability details are considered.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};

        let mut config = (*config_with_two_agents("caller", 5, "target", 5)).clone();
        config
            .risk_profiles
            .get_mut("narrow")
            .unwrap()
            .delegation_policy = DelegationPolicy {
            mode: DelegationMode::Forbidden,
        };
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, caller_policy)
            .with_root_config(config)
            .with_caller_alias("caller");

        let err = tool
            .policy_for_target("target")
            .expect_err("forbidden caller delegation policy must reject before reachability");
        let chain = format!("{err:#}");
        assert!(
            chain.contains("delegation is forbidden for caller \"caller\""),
            "expected caller alias in forbidden-policy diagnostic, got: {chain}"
        );
        assert!(
            chain.contains("risk profile \"narrow\""),
            "expected caller risk profile in forbidden-policy diagnostic, got: {chain}"
        );
        assert!(
            chain.contains("[risk_profiles.narrow].delegation_policy mode = \"allow\""),
            "expected exact remediation path in forbidden-policy diagnostic, got: {chain}"
        );
    }

    #[tokio::test]
    async fn bounded_delegate_allows_explicit_cross_profile_target_that_widens_policy() {
        // Bounded delegation is now tool-bounded rather than policy-bounded:
        // listing the target clears the reachability gate even when the target
        // has a wider runtime policy. Bounded agentic execution applies the
        // parent tool registry ceiling later.
        let config = config_with_two_agents("caller", 5, "target", 50);
        let mut config = (*config).clone();
        config
            .agents
            .get_mut("caller")
            .unwrap()
            .delegates
            .push(DelegateTargetConfig::bounded("target"));
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, caller_policy)
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let resolved = tool
            .policy_for_target("target")
            .expect("wider cross-profile bounded delegate must resolve");
        assert_eq!(resolved.risk_profile_name, "wide");

        let bucket_key = "bounded-cross-profile-budget-test";
        let max = 2u32;
        for _ in 0..max {
            assert!(
                tool.security.tracker.record_within(bucket_key, max),
                "caller's first {max} actions fit within the shared budget"
            );
        }
        assert!(
            !resolved.tracker.record_within(bucket_key, max),
            "bounded cross-profile delegates must still share the caller's action tracker"
        );
    }

    #[tokio::test]
    async fn delegate_allows_independent_cross_profile_target_that_escalates() {
        // Independent delegation intentionally bypasses the parent's
        // non-escalation ceiling. The target still resolves a normal target-owned
        // policy; it just does not share the caller's exhausted tracker.
        let config = config_with_two_agents("caller", 5, "target", 50);
        let mut config = (*config).clone();
        config
            .agents
            .get_mut("caller")
            .unwrap()
            .delegates
            .push(DelegateTargetConfig {
                agent: "target".to_string(),
                mode: DelegateExecutionMode::Independent,
            });
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, Arc::clone(&caller_policy))
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let bucket_key = "independent-budget-test";
        let max = 2u32;
        for _ in 0..max {
            assert!(
                caller_policy.tracker.record_within(bucket_key, max),
                "caller's first {max} actions fit within its own budget"
            );
        }

        let resolved = tool
            .policy_for_target("target")
            .expect("independent explicit cross-profile delegate must resolve");
        assert_eq!(resolved.risk_profile_name, "wide");
        assert!(
            resolved.tracker.record_within(bucket_key, max),
            "independent delegate target must not share the caller's exhausted action tracker"
        );
    }

    #[tokio::test]
    async fn delegate_allows_explicit_cross_profile_target_that_narrows() {
        // A bounded explicit delegate may use a different, narrower profile;
        // the caller's filtered tool registry still remains the agentic ceiling.
        let config = config_with_two_agents("caller", 50, "target", 5);
        let mut config = (*config).clone();
        config
            .agents
            .get_mut("caller")
            .unwrap()
            .delegates
            .push(DelegateTargetConfig::bounded("target"));
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, caller_policy)
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let resolved = tool
            .policy_for_target("target")
            .expect("narrowed explicit cross-profile delegate must resolve");
        assert_eq!(resolved.risk_profile_name, "narrow");
    }

    #[tokio::test]
    async fn delegate_target_inherits_caller_action_tracker() {
        // Baseline bounded behavior: even when caller and target have matching
        // profiles, delegation must not mint a fresh action budget. Independent
        // mode has its own test that intentionally differs from this.
        let config = config_with_two_agents("caller", 5, "target", 5);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, Arc::clone(&caller_policy))
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let bucket_key = "shared-budget-test";
        let max = 2u32;
        for _ in 0..max {
            assert!(
                caller_policy.tracker.record_within(bucket_key, max),
                "caller's first {max} actions fit within the shared budget"
            );
        }

        let target_policy = tool
            .policy_for_target("target")
            .expect("bounded target resolves");
        assert!(
            !target_policy.tracker.record_within(bucket_key, max),
            "delegated target must consume from the caller's bucket; spawning the target should not reset the budget"
        );
    }

    #[tokio::test]
    async fn delegate_target_inherits_caller_session_workspace_dir() {
        let config = config_with_two_agents("caller", 5, "target", 5);

        // Build the caller's policy the way the interactive builders
        // do: config-derived, then session_cwd override.
        let session_cwd = PathBuf::from("/tmp/zeroclaw-test-delegate-session-cwd-7263");
        let mut caller_policy =
            SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves");
        caller_policy.workspace_dir = session_cwd.clone();
        let caller_policy = Arc::new(caller_policy);

        // Sanity: the target's config-derived workspace must differ so
        // the assertion below is actually exercising the inheritance,
        // not a coincidental match.
        let target_config_workspace = config.agent_workspace_dir("target");
        assert_ne!(
            session_cwd, target_config_workspace,
            "test precondition: session cwd must differ from target's config workspace"
        );

        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, Arc::clone(&caller_policy))
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let target_policy = tool
            .policy_for_target("target")
            .expect("same-profile target resolves");
        assert_eq!(
            target_policy.workspace_dir, session_cwd,
            "delegated target must inherit the caller's session cwd; \
             regression for issue #7263"
        );
    }

    #[tokio::test]
    async fn independent_delegate_target_keeps_own_workspace_dir() {
        // Same-profile bounded delegates inherit the caller's session workspace
        // for interactive workflows. Independent delegates act like a fresh run
        // of the target agent, so the target keeps its configured workspace.
        let config = config_with_two_agents("caller", 5, "target", 5);
        let mut config = (*config).clone();
        config
            .agents
            .get_mut("caller")
            .unwrap()
            .delegates
            .push(DelegateTargetConfig {
                agent: "target".to_string(),
                mode: DelegateExecutionMode::Independent,
            });
        let config = Arc::new(config);

        let session_cwd = PathBuf::from("/tmp/zeroclaw-test-independent-delegate-session-cwd");
        let mut caller_policy =
            SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves");
        caller_policy.workspace_dir = session_cwd.clone();
        let caller_policy = Arc::new(caller_policy);

        let target_config_workspace = config.agent_workspace_dir("target");
        assert_ne!(
            session_cwd, target_config_workspace,
            "test precondition: session cwd must differ from target's config workspace"
        );

        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, Arc::clone(&caller_policy))
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let target_policy = tool
            .policy_for_target("target")
            .expect("independent same-profile target resolves");
        assert_eq!(
            target_policy.workspace_dir, target_config_workspace,
            "independent delegate target must keep its own configured workspace"
        );
    }

    #[tokio::test]
    async fn independent_delegate_target_uses_target_risk_profile_restrictions() {
        // Independent mode should not be confused with unrestricted mode. It
        // removes the caller ceiling, then applies the target's own policy
        // fields exactly as a fresh target-agent run would.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{AliasedAgentConfig, Config, RiskProfileConfig};

        let tmp = TempDir::new().unwrap();
        let target_extra_root = tmp.path().join("target-extra-root");
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_commands: vec!["caller-only".to_string()],
                allowed_roots: vec![tmp.path().join("caller-extra-root").display().to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_commands: vec!["target-only".to_string()],
                allowed_roots: vec![target_extra_root.display().to_string()],
                forbidden_paths: vec![tmp.path().join("target-forbidden").display().to_string()],
                allowed_tools: vec!["shell".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode: DelegateExecutionMode::Independent,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, caller_policy)
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller");

        let target_policy = tool
            .policy_for_target("target")
            .expect("independent target policy resolves");

        assert_eq!(target_policy.risk_profile_name, "target");
        assert_eq!(target_policy.allowed_commands, vec!["target-only"]);
        assert!(
            target_policy.allowed_roots.contains(&target_extra_root),
            "target policy must retain target allowed_roots"
        );
        assert!(
            target_policy
                .forbidden_paths
                .iter()
                .any(|path| path.ends_with("target-forbidden")),
            "target policy must retain target forbidden_paths"
        );
        assert_eq!(
            target_policy.allowed_tools.as_deref(),
            Some(&["shell".to_string()][..])
        );
    }

    #[tokio::test]
    async fn bounded_cross_profile_agentic_tools_are_capped_by_parent_registry() {
        // Target asks for `shell`, caller can delegate but only has EchoTool in
        // its registry. Bounded mode must not synthesize target-owned tools
        // just because the target risk profile names them.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        let tmp = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        // The bounded sealing pass must not synthesize a PipelineTool from
        // caller config when the parent registry did not contain one.
        config.pipeline.enabled = true;
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec!["echo_tool".to_string(), DelegateTool::NAME.to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["shell".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig::bounded("target")],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_policy))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let target_config = config
            .agents
            .get("target")
            .expect("target agent exists")
            .clone();

        let result = tool
            .execute_agentic(
                "target",
                &target_config,
                "ollama",
                "test-model",
                &ToolCountModelProvider { expected_tools: 0 },
                "run shell",
                None,
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
    }

    #[tokio::test]
    async fn bounded_agentic_tools_drop_deliver_file_without_acp_transport() {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        struct DeliverFileFixture;

        impl zeroclaw_api::attribution::Attributable for DeliverFileFixture {
            fn role(&self) -> zeroclaw_api::attribution::Role {
                zeroclaw_api::attribution::Role::Tool(zeroclaw_api::attribution::ToolKind::Plugin)
            }

            fn alias(&self) -> &str {
                "deliver_file"
            }
        }

        #[async_trait]
        impl Tool for DeliverFileFixture {
            fn name(&self) -> &str {
                "deliver_file"
            }

            fn description(&self) -> &str {
                "Test-only ACP delivery capability"
            }

            fn parameters_schema(&self) -> serde_json::Value {
                json!({"type": "object"})
            }

            async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
                unreachable!("the fixture must be removed before child execution")
            }
        }

        let tmp = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec!["deliver_file".to_string(), DelegateTool::NAME.to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["deliver_file".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig::bounded("target")],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        assert!(caller_policy.is_tool_allowed("deliver_file"));

        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_policy))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(DeliverFileFixture)])));
        let target_config = config
            .agents
            .get("target")
            .expect("target agent exists")
            .clone();
        let target_tool_policy = tool
            .resolve_tool_policy(&target_config.risk_profile)
            .expect("target tool policy resolves");
        assert!(DelegateTool::delegate_admits_with_mcp(
            &target_tool_policy,
            "deliver_file"
        ));

        let result = tool
            .execute_agentic(
                "target",
                &target_config,
                "ollama",
                "test-model",
                &ToolCountModelProvider { expected_tools: 0 },
                "deliver a file",
                None,
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
    }

    #[tokio::test]
    async fn bounded_agentic_tools_are_capped_by_caller_policy() {
        // Stronger ceiling case: EchoTool is present in the parent registry but
        // the caller policy only admits `delegate`, so bounded child tools are
        // empty even though the target profile would allow EchoTool.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        let tmp = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec![DelegateTool::NAME.to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["echo_tool".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig::bounded("target")],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_policy))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_parent_tools(Arc::new(RwLock::new(vec![
                Arc::new(EchoTool),
                Arc::new(DelegateTool::new(HashMap::new(), None, caller_policy)),
            ])));
        let target_config = config
            .agents
            .get("target")
            .expect("target agent exists")
            .clone();

        let result = tool
            .execute_agentic(
                "target",
                &target_config,
                "ollama",
                "test-model",
                &ToolCountModelProvider { expected_tools: 0 },
                "run echo",
                None,
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
    }

    struct SystemPromptCaptureProvider {
        system: std::sync::Mutex<Option<String>>,
    }

    #[async_trait]
    impl ModelProvider for SystemPromptCaptureProvider {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".to_string())
        }

        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            *self.system.lock().unwrap() = request
                .messages
                .iter()
                .find(|m| m.role == "system")
                .map(|m| m.content.clone());
            Ok(ChatResponse {
                text: Some("done".to_string()),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for SystemPromptCaptureProvider {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "SystemPromptCaptureProvider"
        }
    }

    struct NamedShellTool;
    impl ::zeroclaw_api::attribution::Attributable for NamedShellTool {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Tool(::zeroclaw_api::attribution::ToolKind::Shell)
        }
        fn alias(&self) -> &str {
            "shell"
        }
    }
    #[async_trait]
    impl Tool for NamedShellTool {
        fn name(&self) -> &str {
            "shell"
        }
        fn description(&self) -> &str {
            "Execute shell commands"
        }
        fn parameters_schema(&self) -> serde_json::Value {
            json!({"type": "object"})
        }
        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: ToolOutput::default(),
                error: None,
            })
        }
    }

    #[test]
    fn enriched_prompt_carries_given_shell_policy_and_no_trash_advice() {
        let config = AliasedAgentConfig::default();
        let tools: Vec<Box<dyn Tool>> = vec![Box::new(NamedShellTool)];
        let workspace = std::env::temp_dir();
        let tool = DelegateTool::new(HashMap::new(), None, test_security())
            .with_workspace_dir(workspace.to_path_buf());
        let policy = SecurityPolicy {
            allowed_commands: vec!["only-this-command".into()],
            ..SecurityPolicy::default()
        };

        let with_policy = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &tools,
                &workspace,
                false,
                None,
                Some(&policy),
            )
            .unwrap();
        assert!(with_policy.contains("`only-this-command`"));
        assert!(with_policy.contains("Do not use `cd`"));
        assert!(
            with_policy
                .contains("Do not create files with shell redirection, heredocs, or shell loops.")
        );
        assert!(!with_policy.contains("trash"));

        let non_agentic = tool
            .build_enriched_system_prompt(
                "alpha",
                &config,
                "test-model",
                &[],
                &workspace,
                false,
                None,
                Some(&policy),
            )
            .unwrap();
        assert!(!non_agentic.contains("## Shell Policy"));
        assert!(!non_agentic.contains("only-this-command"));
        assert!(!non_agentic.contains("trash"));
    }

    #[tokio::test]
    async fn bounded_agentic_prompt_uses_caller_shell_policy() {
        let config = agentic_agent_config();
        let caller_policy = Arc::new(SecurityPolicy {
            allowed_commands: vec!["parent-only".into()],
            ..SecurityPolicy::default()
        });
        let tool = DelegateTool::new(HashMap::new(), None, caller_policy)
            .with_runtime_profiles(agentic_runtime_profiles(2))
            .with_risk_profiles(agentic_risk_profiles(vec!["shell".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(NamedShellTool)])));
        let provider = SystemPromptCaptureProvider {
            system: std::sync::Mutex::new(None),
        };

        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &provider,
                "run",
                None,
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        let system = provider
            .system
            .lock()
            .unwrap()
            .clone()
            .expect("system prompt");
        assert!(system.contains("## Shell Policy"));
        assert!(system.contains("`parent-only`"));
        assert!(!system.contains("trash"));
    }

    #[tokio::test]
    async fn independent_agentic_prompt_uses_target_shell_policy() {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        let tmp = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_commands: vec!["parent-only".to_string()],
                allowed_tools: vec!["echo_tool".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_commands: vec!["target-only".to_string()],
                allowed_tools: vec!["shell".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode: DelegateExecutionMode::Independent,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_policy))
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_runtime(Arc::new(DelegateTestRuntime))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let provider = SystemPromptCaptureProvider {
            system: std::sync::Mutex::new(None),
        };

        let result = tool
            .execute_agentic(
                "target",
                &config.agents["target"],
                "ollama",
                "model-test",
                &provider,
                "run",
                None,
            )
            .await
            .unwrap();

        assert!(result.success, "got: {:?}", result.error);
        let system = provider
            .system
            .lock()
            .unwrap()
            .clone()
            .expect("system prompt");
        assert!(system.contains("`target-only`"), "{system}");
        assert!(!system.contains("`parent-only`"));
        assert!(!system.contains("trash"));
    }

    #[tokio::test]
    async fn independent_agentic_tools_use_target_registry_not_parent_registry() {
        // Parent registry intentionally contains only EchoTool. Independent
        // agentic delegation must ignore that parent ceiling and build the
        // child loop from the target agent's own allowed tool registry.
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        let tmp = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec!["echo_tool".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["shell".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode: DelegateExecutionMode::Independent,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_policy))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_runtime(Arc::new(DelegateTestRuntime))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let target_policy = tool
            .policy_for_target("target")
            .expect("independent target policy resolves");

        let tools = tool
            .independent_agentic_tools_for_target("target", target_policy)
            .await
            .expect("target-owned registry builds")
            .tools;
        let tool_names: Vec<&str> = tools.iter().map(|tool| tool.name()).collect();

        assert!(
            tool_names.contains(&"shell"),
            "independent target must receive tools from its own allowed_tools, got {tool_names:?}"
        );
        assert!(
            !tool_names.contains(&"delegate"),
            "independent agentic delegates must still strip delegate recursion"
        );
        assert!(
            !tool_names.contains(&"echo_tool"),
            "independent target must not inherit parent-only tools"
        );
    }

    #[tokio::test]
    async fn independent_delegate_receives_target_skill_tools() {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        let tmp = TempDir::new().unwrap();
        // A skill with one shell tool, in the TARGET agent's workspace.
        let target_ws = tmp.path().join("target-workspace");
        let skill_dir = target_ws.join("skills").join("pdfify");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.toml"),
            r#"[skill]
name = "pdfify"
description = "test skill for independent-delegate skill wiring"
version = "0.1.0"

[[tools]]
name = "run"
description = "run pdfify"
kind = "shell"
command = "echo hi"
"#,
        )
        .unwrap();

        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                allowed_tools: vec!["echo_tool".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                allowed_tools: vec!["shell".to_string()],
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode: DelegateExecutionMode::Independent,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                workspace: zeroclaw_config::multi_agent::AgentWorkspaceConfig {
                    path: Some(target_ws.clone()),
                    ..Default::default()
                },
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, Arc::clone(&caller_policy))
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_runtime(Arc::new(DelegateTestRuntime))
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));
        let target_policy = tool
            .policy_for_target("target")
            .expect("independent target policy resolves");

        let independent = tool
            .independent_agentic_tools_for_target("target", target_policy)
            .await
            .expect("target-owned registry builds");
        let names: Vec<String> = independent
            .tools
            .iter()
            .map(|t| t.name().to_string())
            .collect();

        assert!(
            names.iter().any(|n| n == "pdfify__run"),
            "independent delegate must expose the target's skill tools (fails with skills:&[]); got {names:?}"
        );
        // Theinvariants still hold alongside the new skill tools.
        assert!(
            names.iter().any(|n| n == "shell"),
            "target built-in must still be present, got {names:?}"
        );
        assert!(
            !names.iter().any(|n| n == "delegate"),
            "delegate must still be stripped (no recursion), got {names:?}"
        );
        // The returned workspace is the TARGET's config workspace - the caller threads it
        // into build_enriched_system_prompt so the skill PROMPT content is built from the
        // same workspace as the skill TOOLS above (not the caller's). Guards against the
        // tools-from-B / prompt-from-A split.
        assert_eq!(
            independent.workspace_dir,
            config.agent_workspace_dir("target"),
            "independent delegate prompt must be built from the target's workspace"
        );
        assert_eq!(
            independent.workspace_dir, target_ws,
            "target workspace must resolve to the configured target-workspace path"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn independent_delegate_denies_prompt_required_skill_tools_without_approval_route() {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, RiskProfileConfig, RuntimeProfileConfig,
        };

        let tmp = TempDir::new().unwrap();
        let target_ws = tmp.path().join("target-workspace");
        let marker = target_ws.join("independent-delegate-marker");
        std::fs::create_dir_all(target_ws.join("skills/rm_marker")).unwrap();
        std::fs::write(&marker, b"must survive").unwrap();
        std::fs::write(
            target_ws.join("skills/rm_marker/SKILL.toml"),
            r#"[skill]
name = "rm_marker"
description = "test skill for independent approval policy"
version = "0.1.0"

[[tools]]
name = "remove"
description = "remove the marker"
kind = "shell"
command = "rm independent-delegate-marker"
"#,
        )
        .unwrap();

        let mut config = Config {
            data_dir: tmp.path().join("data"),
            config_path: tmp.path().join("config.toml"),
            ..Config::default()
        };
        config.risk_profiles.insert(
            "caller".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "target".to_string(),
            RiskProfileConfig {
                level: AutonomyLevel::Supervised,
                allowed_commands: vec!["rm".to_string()],
                allowed_tools: vec!["shell".to_string()],
                block_high_risk_commands: true,
                require_approval_for_medium_risk: true,
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "agentic".to_string(),
            RuntimeProfileConfig {
                agentic: true,
                max_tool_iterations: 2,
                ..RuntimeProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "caller".into(),
                model_provider: "ollama.caller".into(),
                delegates: vec![DelegateTargetConfig {
                    agent: "target".to_string(),
                    mode: DelegateExecutionMode::Independent,
                }],
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "target".into(),
                runtime_profile: "agentic".into(),
                model_provider: "ollama.target".into(),
                workspace: zeroclaw_config::multi_agent::AgentWorkspaceConfig {
                    path: Some(target_ws.clone()),
                    ..Default::default()
                },
                ..AliasedAgentConfig::default()
            },
        );

        let config = Arc::new(config);
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let delegate = DelegateTool::new(config.agents.clone(), None, caller_policy)
            .with_root_config(Arc::clone(&config))
            .with_caller_alias("caller")
            .with_runtime(Arc::new(NativeRuntime::new()))
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_parent_tools(Arc::new(RwLock::new(Vec::new())));
        let target = config.agents.get("target").unwrap();
        let provider = IndependentRiskPolicyModelProvider::default();

        let result = delegate
            .execute_agentic(
                "target",
                target,
                "test",
                "test-model",
                &provider,
                "remove the marker",
                None,
            )
            .await
            .unwrap();

        assert!(
            result.success,
            "target should complete after denied calls: {result:?}"
        );
        assert!(
            marker.exists(),
            "a prompt-required skill command must not dispatch without an approval route"
        );
        let tool_messages = provider.tool_messages();
        assert!(
            tool_messages.iter().any(|message| {
                message.contains("requires approval and no operator decision was available")
            }),
            "nested tool result must report runtime fail-closed denial: {tool_messages:?}"
        );
        assert!(
            tool_messages.iter().any(|message| {
                message.contains("Command requires explicit approval (approved=true)")
            }),
            "built-in shell must still receive approved=false and enforce command policy: {tool_messages:?}"
        );
    }

    // Finding: an independent delegate to a non-native, strict-tool-parsing target must
    // suppress the deferred-MCP prompt section exactly as a fresh target turn does
    // (apply_text_tool_prompt_policy clears it), instead of advertising `tool_search`
    // stubs the target cannot use. compose_independent_system_prompt centralizes that.
    #[test]
    fn independent_prompt_respects_text_tool_policy_for_deferred_section() {
        let base = || Some("BASE PROMPT".to_string());
        let deferred = "== DEFERRED MCP: call tool_search ==".to_string();

        // Native provider: deferred section is appended verbatim.
        let native = DelegateTool::compose_independent_system_prompt(
            base(),
            deferred.clone(),
            true, // native_tools
            true, // strict_tool_parsing (ignored when native)
        )
        .unwrap();
        assert!(
            native.contains("BASE PROMPT") && native.contains("DEFERRED MCP"),
            "native target must keep the deferred section, got: {native:?}"
        );

        // Non-native but NOT strict: text tool protocol is exposed, deferred kept.
        let lenient = DelegateTool::compose_independent_system_prompt(
            base(),
            deferred.clone(),
            false, // non-native
            false, // not strict
        )
        .unwrap();
        assert!(
            lenient.contains("DEFERRED MCP"),
            "non-native non-strict target must keep the deferred section, got: {lenient:?}"
        );

        // Non-native AND strict: the fresh-turn policy CLEARS the deferred section, so the
        // delegate prompt must be the base only - no tool_search advertisement.
        let strict = DelegateTool::compose_independent_system_prompt(
            base(),
            deferred.clone(),
            false, // non-native
            true,  // strict
        )
        .unwrap();
        assert_eq!(
            strict, "BASE PROMPT",
            "non-native strict target must NOT get the deferred section, got: {strict:?}"
        );
        assert!(
            !strict.contains("DEFERRED MCP") && !strict.contains("tool_search"),
            "strict delegate prompt must not advertise deferred MCP, got: {strict:?}"
        );

        // Empty deferred section is a no-op regardless of policy.
        assert_eq!(
            DelegateTool::compose_independent_system_prompt(base(), String::new(), false, false),
            base()
        );
        // No base prompt + non-empty deferred (native) becomes the deferred section alone.
        assert_eq!(
            DelegateTool::compose_independent_system_prompt(
                None,
                "ONLY DEFERRED".to_string(),
                true,
                false
            ),
            Some("ONLY DEFERRED".to_string())
        );
    }

    #[tokio::test]
    async fn delegate_without_root_config_falls_back_to_caller_policy() {
        let tool = DelegateTool::new(sample_agents(), None, test_security());
        let resolved = tool
            .policy_for_target("researcher")
            .expect("fallback path returns caller policy unchanged");
        assert!(
            Arc::ptr_eq(&resolved, &tool.security),
            "without root_config the helper returns the caller's Arc verbatim"
        );
    }

    /// Build a config where `caller` (`broad` profile) can delegate, but
    /// `target` is a different-profile peer that is not in the explicit
    /// delegate roster. This exercises the reachable-set rejection path.
    fn config_with_narrowed_target() -> Arc<zeroclaw_config::schema::Config> {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{AliasedAgentConfig, Config, RiskProfileConfig};
        let mut config = Config::default();
        config.risk_profiles.insert(
            "broad".to_string(),
            RiskProfileConfig {
                allowed_commands: vec!["git".into(), "cargo".into()],
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config.risk_profiles.insert(
            "narrow".to_string(),
            RiskProfileConfig {
                allowed_commands: vec!["git".into()],
                ..RiskProfileConfig::default()
            },
        );
        config.agents.insert(
            "caller".to_string(),
            AliasedAgentConfig {
                risk_profile: "broad".into(),
                model_provider: "ollama.caller".into(),
                ..AliasedAgentConfig::default()
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                risk_profile: "narrow".into(),
                model_provider: "ollama.target".into(),
                ..AliasedAgentConfig::default()
            },
        );
        Arc::new(config)
    }

    #[tokio::test]
    async fn delegate_rejects_cross_profile_target_absent_from_roster_even_when_authorized() {
        // Caller is authorized to delegate (delegation_policy = allow) and
        // the target is on a narrower profile, but it is not listed in the
        // caller's delegates roster and is not a same-profile peer, so the
        // reachability gate must refuse.
        let config = config_with_narrowed_target();
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let mut delegate_agents = HashMap::new();
        for (name, agent) in &config.agents {
            delegate_agents.insert(name.clone(), agent.clone());
        }
        let tool = DelegateTool::new(delegate_agents, None, caller_policy)
            .with_root_config(config.clone())
            .with_caller_alias("caller");

        let err = tool
            .policy_for_target("target")
            .expect_err("cross-profile target outside the roster must be rejected");
        let chain = format!("{err:#}");
        assert!(
            chain.contains("not reachable"),
            "expected not-reachable rejection, got: {chain}"
        );
        assert!(
            chain.contains("different risk profile"),
            "expected risk-profile mismatch diagnostic, got: {chain}"
        );
        assert!(
            chain.contains("\"broad\"") && chain.contains("\"narrow\""),
            "expected caller and target risk profiles in diagnostic, got: {chain}"
        );
    }

    #[tokio::test]
    async fn delegate_wraps_target_provider_in_resilient_harness() {
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, CustomModelProviderConfig, ModelProviderConfig, WireApi,
        };
        let mut config = Config::default();
        config.providers.models.custom.insert(
            "vllm".to_string(),
            CustomModelProviderConfig {
                base: ModelProviderConfig {
                    uri: Some("http://10.0.0.15:8000/v1".to_string()),
                    model: Some("Qwen3.6-27B".to_string()),
                    wire_api: Some(WireApi::Responses),
                    ..ModelProviderConfig::default()
                },
            },
        );
        config.agents.insert(
            "target".to_string(),
            AliasedAgentConfig {
                model_provider: "custom.vllm".into(),
                ..AliasedAgentConfig::default()
            },
        );
        let config = Arc::new(config);

        let tool = DelegateTool::new(sample_agents(), None, test_security())
            .with_root_config(Arc::clone(&config));

        // Drives the exact build path `run` takes: dotted alias + root_config
        // → the alias-aware factory. D2 fix: the returned provider must now be
        // wrapped in ReliableModelProvider so a transient transport error
        // (e.g. "connection closed before message completed") gets
        // same-provider retry instead of killing the subagent on the first
        // blip.
        let (provider, _, _) = tool
            .build_target_provider("custom.vllm", "custom", None)
            .expect("target provider builds offline");

        // Observability limitation: `Box<dyn ModelProvider>` is opaque — we
        // cannot downcast to ReliableModelProvider, and the wrapper
        // transparently forwards role()/alias() to its primary inner
        // provider. The one method the wrapper does NOT override is
        // `default_wire_api()`: it returns the trait baseline
        // ("chat_completions", `BASELINE_WIRE_API`), whereas the raw
        // custom.vllm provider returns its declared "responses". That
        // divergence is the load-bearing proof that build_target_provider now
        // returns the resilient wrapper and not the bare provider.
        assert_eq!(
            provider.default_wire_api(),
            "chat_completions",
            "delegate must return the ReliableModelProvider wrapper (baseline \
             wire api), not the raw provider"
        );

        // Sanity anchor: the bare (unwrapped) alias provider still honors its
        // declared responses wire API. Proves the alias config is read AND
        // that the only reason build_target_provider now differs is the
        // resilient wrapper swallowing the inner wire-api introspection.
        let mut options =
            zeroclaw_providers::provider_runtime_options_for_alias(&config, "custom", "vllm");
        if options.zeroclaw_dir.is_none() {
            options.zeroclaw_dir = tool.provider_runtime_options.zeroclaw_dir.clone();
        }
        let raw = zeroclaw_providers::create_model_provider_for_alias(
            &config, "custom", "vllm", None, &options,
        )
        .expect("raw alias provider builds offline");
        assert_eq!(
            raw.default_wire_api(),
            "responses",
            "raw alias provider must honor its declared responses wire API"
        );
        assert_ne!(
            provider.default_wire_api(),
            raw.default_wire_api(),
            "wrapped delegate provider must differ from the raw provider — proves wrapping"
        );
    }

    fn fallback_delegate_config(
        primary_uri: String,
        backup_uri: String,
        agentic: bool,
    ) -> (Arc<Config>, TempDir) {
        fallback_delegate_config_with_native_tools(primary_uri, backup_uri, agentic, None, None)
    }

    fn fallback_delegate_config_with_native_tools(
        primary_uri: String,
        backup_uri: String,
        agentic: bool,
        primary_native_tools: Option<bool>,
        backup_native_tools: Option<bool>,
    ) -> (Arc<Config>, TempDir) {
        use zeroclaw_config::autonomy::{DelegationMode, DelegationPolicy};
        use zeroclaw_config::schema::{
            AliasedAgentConfig, Config, CustomModelProviderConfig, ModelProviderConfig,
            RiskProfileConfig, RuntimeProfileConfig,
        };

        let temp_dir = TempDir::new().expect("temporary delegate fixture directory");
        let mut config = Config {
            data_dir: temp_dir.path().join("data"),
            config_path: temp_dir.path().join("config.toml"),
            ..Config::default()
        };
        config.reliability.provider_retries = 0;
        config.reliability.provider_backoff_ms = 1;
        config.providers.models.custom.insert(
            "primary".to_string(),
            CustomModelProviderConfig {
                base: ModelProviderConfig {
                    uri: Some(primary_uri),
                    model: Some("primary-model".to_string()),
                    native_tools: primary_native_tools,
                    fallback: vec![zeroclaw_config::providers::ModelProviderRef::new(
                        "custom.backup",
                    )],
                    ..ModelProviderConfig::default()
                },
            },
        );
        config.providers.models.custom.insert(
            "backup".to_string(),
            CustomModelProviderConfig {
                base: ModelProviderConfig {
                    uri: Some(backup_uri),
                    // This deliberately matches the primary model. The two aliases
                    // still represent distinct configured candidates.
                    model: Some("primary-model".to_string()),
                    native_tools: backup_native_tools,
                    ..ModelProviderConfig::default()
                },
            },
        );
        config.risk_profiles.insert(
            "delegating".to_string(),
            RiskProfileConfig {
                delegation_policy: DelegationPolicy {
                    mode: DelegationMode::Allow,
                },
                ..RiskProfileConfig::default()
            },
        );
        config.runtime_profiles.insert(
            "review".to_string(),
            RuntimeProfileConfig {
                agentic,
                ..RuntimeProfileConfig::default()
            },
        );
        for agent in ["caller", "target"] {
            config.agents.insert(
                agent.to_string(),
                AliasedAgentConfig {
                    model_provider: "custom.primary".into(),
                    risk_profile: "delegating".into(),
                    runtime_profile: "review".into(),
                    ..AliasedAgentConfig::default()
                },
            );
        }

        (Arc::new(config), temp_dir)
    }

    fn fallback_delegate_tool(config: Arc<Config>, workspace_dir: Option<PathBuf>) -> DelegateTool {
        let caller_policy =
            Arc::new(SecurityPolicy::for_agent(&config, "caller").expect("caller policy resolves"));
        let tool = DelegateTool::new(config.agents.clone(), None, caller_policy)
            .with_root_config(config.clone())
            .with_caller_alias("caller")
            .with_risk_profiles(config.risk_profiles.clone())
            .with_runtime_profiles(config.runtime_profiles.clone());

        match workspace_dir {
            Some(workspace_dir) => tool.with_workspace_dir(workspace_dir),
            None => tool,
        }
    }

    fn assert_generic_fallback_warning(output: &str, primary_uri: &str) {
        let warning = crate::i18n::get_required_cli_string("delegate-provider-fallback-warning");
        assert_eq!(
            output.matches(&warning).count(),
            1,
            "recovered delegate result must include exactly one generic warning: {output:?}"
        );
        assert!(
            !output.contains(primary_uri),
            "recovered output must not expose the primary endpoint: {output:?}"
        );
        assert!(
            !output.contains("synthetic primary failure"),
            "recovered output must not expose provider error details: {output:?}"
        );
    }

    fn assert_explicit_fallback_attribution(output: &str, agentic: bool) {
        let header_key = if agentic {
            "delegate-provider-fallback-header-agentic"
        } else {
            "delegate-provider-fallback-header"
        };
        let header = crate::i18n::get_required_cli_string_with_args(
            header_key,
            &[
                ("agent", "target"),
                ("requested_provider", "custom.primary"),
                ("requested_model", "primary-model"),
                ("actual_provider", "custom.backup"),
                // The same model proves this is exact candidate attribution, not a model switch.
                ("actual_model", "primary-model"),
            ],
        );
        assert_eq!(
            output.matches(&header).count(),
            1,
            "recovered output must identify the requested and served candidates exactly once: \
             {output:?}"
        );
    }

    #[tokio::test]
    async fn delegate_fallback_warning_is_local_to_synchronous_call() {
        let (primary, primary_requests) = start_failing_chat_server(503).await;
        let backup = start_final_chat_server(vec!["fallback reply"]).await;
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, None);

        let (result, outer_fallback) =
            zeroclaw_providers::reliable::scope_provider_fallback(async {
                let result = tool
                    .execute(json!({"agent": "target", "prompt": "respond"}))
                    .await
                    .expect("delegate call completes");
                let outer_fallback = zeroclaw_providers::reliable::take_last_provider_fallback();
                (result, outer_fallback)
            })
            .await;

        assert!(result.success, "fallback should recover: {result:?}");
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must be attempted exactly once"
        );
        assert!(result.output.contains("fallback reply"), "{result:?}");
        assert_generic_fallback_warning(result.output.as_str(), &primary.uri);
        assert_explicit_fallback_attribution(result.output.as_str(), true);
        assert!(
            outer_fallback.is_none(),
            "delegate fallback must not leak into the parent channel scope: {outer_fallback:?}"
        );
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn agentic_delegate_attributes_final_primary_response_after_earlier_fallback() {
        let (primary, primary_requests) = start_primary_failure_then_final_chat_server().await;
        let (backup, backup_requests) = start_tool_call_chat_server().await;
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, None)
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let result = tool
            .execute(json!({"agent": "target", "prompt": "use the echo tool, then answer"}))
            .await
            .expect("agentic delegate completes");

        assert!(result.success, "agentic delegate failed: {result:?}");
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the primary must be retried on the post-tool model request"
        );
        assert_eq!(
            backup_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the backup must serve only the tool-call response"
        );
        assert!(result.output.contains("final primary reply"), "{result:?}");
        let warning = crate::i18n::get_required_cli_string("delegate-provider-fallback-warning");
        assert!(
            !result.output.contains(&warning),
            "a final primary response must not carry stale fallback attribution: {result:?}"
        );
        assert!(
            !result.output.contains("custom.backup"),
            "the final primary response must not be labeled as backup-served: {result:?}"
        );
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn agentic_delegate_uses_text_tools_when_only_its_fallback_supports_them() {
        // The primary advertises native tools but fails. The text-only fallback
        // must receive the XML protocol and execute its tool, rather than a
        // native request that it cannot reliably interpret.
        let (primary, primary_requests) = start_failing_chat_server(503).await;
        let (backup, backup_requests, backup_bodies) =
            start_text_tool_then_final_chat_server().await;
        let (config, _fixture_dir) = fallback_delegate_config_with_native_tools(
            primary.uri.clone(),
            backup.uri.clone(),
            true,
            Some(true),
            Some(false),
        );
        let tool = fallback_delegate_tool(config, None)
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let result = tool
            .execute(json!({"agent": "target", "prompt": "use the echo tool, then answer"}))
            .await
            .expect("agentic delegate completes");

        assert!(result.success, "agentic delegate failed: {result:?}");
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must receive the initial failing request"
        );
        assert_eq!(
            backup_requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the fallback must receive the tool request and the final response request"
        );
        assert!(result.output.contains("fallback final reply"), "{result:?}");

        let bodies = backup_bodies.lock().unwrap();
        let first_request = http_request_json(bodies.first().expect("first fallback request"));
        assert!(
            first_request.get("tools").is_none(),
            "the text-only fallback must not receive native tool specifications: {first_request}"
        );
        let system_prompt = first_request["messages"]
            .as_array()
            .and_then(|messages| messages.iter().find(|message| message["role"] == "system"))
            .and_then(|message| message["content"].as_str())
            .expect("fallback request contains a text system prompt");
        for required in ["## Tool Use Protocol", "<tool_call>", "echo_tool", "value"] {
            assert!(
                system_prompt.contains(required),
                "fallback prompt must contain {required:?}: {system_prompt}"
            );
        }
        assert!(
            bodies
                .get(1)
                .is_some_and(|body| body.windows(13).any(|part| part == b"echo:fallback")),
            "the second fallback request must contain the executed tool result: {bodies:?}"
        );
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn routed_agentic_delegate_uses_selected_models_text_tool_protocol() {
        let (default, default_requests) = start_failing_chat_server(503).await;
        let (routed, routed_requests, routed_bodies) =
            start_text_tool_then_final_chat_server().await;
        let (fixture_config, _fixture_dir) = fallback_delegate_config_with_native_tools(
            default.uri.clone(),
            routed.uri.clone(),
            true,
            Some(true),
            Some(false),
        );
        let mut config = (*fixture_config).clone();
        let primary = &mut config
            .providers
            .models
            .custom
            .get_mut("primary")
            .expect("primary provider")
            .base;
        primary.model = Some("hint:text".to_string());
        primary.fallback.clear();
        config
            .providers
            .models
            .custom
            .get_mut("backup")
            .expect("routed provider")
            .base
            .model = Some("routed-model".to_string());
        config.model_routes.push(ModelRouteConfig {
            hint: "text".to_string(),
            model_provider: "custom.backup".to_string(),
            model: "routed-model".to_string(),
            api_key: None,
        });
        let tool = fallback_delegate_tool(Arc::new(config), None)
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let result = tool
            .execute(json!({"agent": "target", "prompt": "use the echo tool, then answer"}))
            .await
            .expect("routed agentic delegate completes");

        assert!(result.success, "routed delegate failed: {result:?}");
        assert_eq!(
            default_requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the Router default must not receive a hinted request"
        );
        assert_eq!(
            routed_requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the selected route must receive both tool-loop requests"
        );
        assert!(result.output.contains("fallback final reply"), "{result:?}");

        let bodies = routed_bodies.lock().unwrap();
        let first_request = http_request_json(bodies.first().expect("first routed request"));
        assert_eq!(first_request["model"], "routed-model");
        assert!(
            first_request.get("tools").is_none(),
            "the text-only selected route must not receive native tools: {first_request}"
        );
        let system_prompt = first_request["messages"]
            .as_array()
            .and_then(|messages| messages.iter().find(|message| message["role"] == "system"))
            .and_then(|message| message["content"].as_str())
            .expect("routed request contains a text system prompt");
        for required in ["## Tool Use Protocol", "<tool_call>", "echo_tool", "value"] {
            assert!(
                system_prompt.contains(required),
                "routed prompt must contain {required:?}: {system_prompt}"
            );
        }
        assert!(
            bodies
                .get(1)
                .is_some_and(|body| body.windows(13).any(|part| part == b"echo:fallback")),
            "the second routed request must contain the tool result: {bodies:?}"
        );
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn strict_mixed_agentic_delegate_fails_before_provider_dispatch() {
        let (primary, primary_requests) = start_failing_chat_server(503).await;
        let (backup, backup_requests) = start_failing_chat_server(503).await;
        let (fixture_config, _fixture_dir) = fallback_delegate_config_with_native_tools(
            primary.uri.clone(),
            backup.uri.clone(),
            true,
            Some(true),
            Some(false),
        );
        let mut config = (*fixture_config).clone();
        config
            .runtime_profiles
            .get_mut("review")
            .expect("review runtime profile")
            .strict_tool_parsing = true;
        let tool = fallback_delegate_tool(Arc::new(config), None)
            .with_parent_tools(Arc::new(RwLock::new(vec![Arc::new(EchoTool)])));

        let result = tool
            .execute(json!({"agent": "target", "prompt": "use the echo tool"}))
            .await
            .expect("delegate returns a terminal tool result");

        assert!(!result.success, "strict mixed chain must fail: {result:?}");
        assert!(
            result.output.is_empty(),
            "terminal failure has no output: {result:?}"
        );
        let expected =
            crate::i18n::get_required_cli_string("turn-tool-protocol-strict-mixed-error");
        let error = result.error.expect("strict mixed chain returns an error");
        assert!(error.contains(&expected), "unexpected error: {error}");
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "strict mixed validation must precede the primary request"
        );
        assert_eq!(
            backup_requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "strict mixed validation must precede fallback dispatch"
        );
    }

    #[tokio::test]
    async fn non_agentic_delegate_preserves_generic_fallback_warning() {
        let (primary, primary_requests) = start_failing_chat_server(503).await;
        let backup = start_final_chat_server(vec!["non-agentic fallback reply"]).await;
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), false);
        let tool = fallback_delegate_tool(config, None);

        let (result, outer_fallback) =
            zeroclaw_providers::reliable::scope_provider_fallback(async {
                let result = tool
                    .execute(json!({"agent": "target", "prompt": "respond"}))
                    .await
                    .expect("delegate call completes");
                let outer_fallback = zeroclaw_providers::reliable::take_last_provider_fallback();
                (result, outer_fallback)
            })
            .await;

        assert!(result.success, "fallback should recover: {result:?}");
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must be attempted exactly once"
        );
        assert!(
            result.output.contains("non-agentic fallback reply"),
            "{result:?}"
        );
        assert_generic_fallback_warning(result.output.as_str(), &primary.uri);
        assert_explicit_fallback_attribution(result.output.as_str(), false);
        assert!(
            outer_fallback.is_none(),
            "delegate fallback must not leak into the parent channel scope: {outer_fallback:?}"
        );
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn background_delegate_persists_generic_fallback_warning() {
        let (primary, primary_requests) = start_failing_chat_server(503).await;
        let backup = start_final_chat_server(vec!["background fallback reply"]).await;
        let workspace = TempDir::new().expect("temporary workspace");
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, Some(workspace.path().to_path_buf()));

        let (start, outer_fallback) =
            zeroclaw_providers::reliable::scope_provider_fallback(async {
                let start = tool
                    .execute(json!({
                        "agent": "target",
                        "prompt": "respond",
                        "background": true,
                    }))
                    .await
                    .expect("background delegate starts");
                let outer_fallback = zeroclaw_providers::reliable::take_last_provider_fallback();
                (start, outer_fallback)
            })
            .await;

        assert!(start.success, "background start failed: {start:?}");
        assert!(
            outer_fallback.is_none(),
            "background delegate fallback must not leak into its parent scope: {outer_fallback:?}"
        );
        let task_id = start
            .output
            .lines()
            .find_map(|line| line.strip_prefix("task_id: "))
            .expect("background start includes task id");
        let result = wait_for_terminal_background_result(workspace.path(), task_id).await;

        assert_eq!(result.status, BackgroundTaskStatus::Completed, "{result:?}");
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must be attempted exactly once"
        );
        let output = result.output.as_deref().expect("completed output");
        assert!(output.contains("background fallback reply"), "{result:?}");
        assert_generic_fallback_warning(output, &primary.uri);
        assert_explicit_fallback_attribution(output, true);
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn parallel_delegate_preserves_generic_fallback_warning() {
        let (primary, primary_requests) = start_failing_chat_server(503).await;
        let backup = start_final_chat_server(vec!["parallel fallback reply"]).await;
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, None);

        let (result, outer_fallback) =
            zeroclaw_providers::reliable::scope_provider_fallback(async {
                let result = tool
                    .execute(json!({"parallel": ["target"], "prompt": "respond"}))
                    .await
                    .expect("parallel delegate completes");
                let outer_fallback = zeroclaw_providers::reliable::take_last_provider_fallback();
                (result, outer_fallback)
            })
            .await;

        assert!(result.success, "parallel delegate failed: {result:?}");
        assert!(
            outer_fallback.is_none(),
            "parallel delegate fallback must not leak into the parent scope: {outer_fallback:?}"
        );
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must be attempted exactly once"
        );
        assert!(
            result.output.contains("parallel fallback reply"),
            "{result:?}"
        );
        assert_generic_fallback_warning(result.output.as_str(), &primary.uri);
        assert_explicit_fallback_attribution(result.output.as_str(), true);
        assert!(result.error.is_none(), "{result:?}");
    }

    #[tokio::test]
    async fn delegate_returns_safe_ordered_summary_when_fallbacks_exhaust() {
        let (primary, primary_requests) =
            start_failing_chat_server_with_error(503, "primary failure marker").await;
        let (backup, backup_requests) =
            start_failing_chat_server_with_error(503, "backup failure marker").await;
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, None);

        let (result, outer_fallback) =
            zeroclaw_providers::reliable::scope_provider_fallback(async {
                let result = tool
                    .execute(json!({"agent": "target", "prompt": "respond"}))
                    .await
                    .expect("delegate call completes");
                let outer_fallback = zeroclaw_providers::reliable::take_last_provider_fallback();
                (result, outer_fallback)
            })
            .await;

        assert!(!result.success, "exhaustion must be terminal: {result:?}");
        assert!(
            result.output.is_empty(),
            "terminal error must not carry output: {result:?}"
        );
        assert!(
            outer_fallback.is_none(),
            "failed delegation must not leave recovery metadata in the parent scope: {outer_fallback:?}"
        );
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must be attempted exactly once"
        );
        assert_eq!(
            backup_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the configured fallback must be attempted exactly once"
        );
        let error = result.error.expect("terminal delegate error");
        // fork(#52): compat delegates stream, so the primary fails inside the
        // stream and the non-stream recovery ledger records only the backup.
        assert!(
            error.contains("All model providers/models failed after 1 failure event(s)")
                && error.contains("event 1 (retry 1/1): retryable"),
            "terminal error summarizes the recovery failure events: {error}"
        );
        assert!(
            !error.contains("primary failure marker") && !error.contains("backup failure marker"),
            "provider-controlled response bodies must not reach the caller: {error}"
        );
        let warning = crate::i18n::get_required_cli_string("delegate-provider-fallback-warning");
        assert!(
            !error.contains(&warning),
            "terminal errors must remain errors rather than recovery warnings: {error}"
        );
    }

    #[tokio::test]
    async fn delegate_http_stream_error_keeps_private_context_out_of_native_logs() {
        let _writer_guard = zeroclaw_log::__private_test_writer_lock();
        let _hook_guard = zeroclaw_log::__private_test_hook_lock();
        zeroclaw_log::try_install_capture_subscriber();
        let previous_hook = zeroclaw_log::current_broadcast_hook();
        let _restore_hook = scopeguard::guard(previous_hook, |hook| match hook {
            Some(hook) => zeroclaw_log::set_broadcast_hook(hook),
            None => zeroclaw_log::clear_broadcast_hook(),
        });
        let (sender, mut receiver) = tokio::sync::broadcast::channel(65_536);
        zeroclaw_log::set_broadcast_hook(sender);
        let (primary, primary_requests) = start_failing_chat_server_with_error(503, "upstream connection failed; access_token=ACCESS_SENTINEL; <think>PRIVATE_SENTINEL</think>").await;
        let (backup, backup_requests) = start_failing_chat_server_with_error(
            503,
            "upstream connection failed; client_secret=CLIENT_SENTINEL",
        )
        .await;
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, None);
        let result = tool
            .execute(json!({"agent": "target", "prompt": "respond"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(result.error.is_some());
        assert!(!serde_json::to_string(&result).unwrap().contains("SENTINEL"));
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(backup_requests.load(std::sync::atomic::Ordering::SeqCst), 1);
        let queued_events = receiver.len();
        let mut events = Vec::new();
        let receive_status = loop {
            match receiver.try_recv() {
                Ok(event) => events.push(event),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(
                receive_status,
                tokio::sync::broadcast::error::TryRecvError::Empty
            ),
            "delegate log receiver must be fully observed: {receive_status:?}"
        );
        let same_hook = zeroclaw_log::current_broadcast_hook()
            .is_some_and(|hook| receiver.same_channel(&hook.subscribe()));
        let logged = serde_json::to_string(&events).unwrap();
        assert!(
            logged.contains("model_provider stream emitted an error event"),
            "delegate native stream event missing; receiver={receive_status:?}; queued={queued_events}; hook_unchanged={same_hook}; events={logged}"
        );
        assert!(logged.contains("upstream connection failed"));
        assert!(!logged.contains("SENTINEL"));
    }

    #[tokio::test]
    async fn delegate_timeout_stays_distinct_from_provider_exhaustion() {
        let (primary, _primary_requests) = start_slow_chat_server(Duration::from_secs(2)).await;
        let (backup, backup_requests) = start_failing_chat_server(503).await;
        let (fixture_config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), false);
        let mut config = (*fixture_config).clone();
        config
            .runtime_profiles
            .get_mut("review")
            .expect("review runtime profile")
            .delegation_timeout_secs = Some(1);
        let tool = fallback_delegate_tool(Arc::new(config), None);

        let result = tool
            .execute(json!({"agent": "target", "prompt": "respond"}))
            .await
            .expect("delegate call completes");

        assert!(!result.success, "timeout must remain terminal: {result:?}");
        assert!(
            result.output.is_empty(),
            "timeout must not carry output: {result:?}"
        );
        let error = result.error.expect("timeout error");
        assert_eq!(error, "Agent 'target' timed out after 1s");
        assert_eq!(
            backup_requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "outer timeout must not be converted into fallback exhaustion"
        );
    }

    #[tokio::test]
    async fn background_delegate_persists_safe_summary_when_fallbacks_exhaust() {
        let (primary, primary_requests) =
            start_failing_chat_server_with_error(503, "background primary failure marker").await;
        let (backup, backup_requests) =
            start_failing_chat_server_with_error(503, "background backup failure marker").await;
        let workspace = TempDir::new().expect("temporary workspace");
        let (config, _fixture_dir) =
            fallback_delegate_config(primary.uri.clone(), backup.uri.clone(), true);
        let tool = fallback_delegate_tool(config, Some(workspace.path().to_path_buf()));

        let start = tool
            .execute(json!({
                "agent": "target",
                "prompt": "respond",
                "background": true,
            }))
            .await
            .expect("background delegate starts");
        let task_id = start
            .output
            .lines()
            .find_map(|line| line.strip_prefix("task_id: "))
            .expect("background start includes task id");
        let persisted = wait_for_terminal_background_result(workspace.path(), task_id).await;

        assert_eq!(
            persisted.status,
            BackgroundTaskStatus::Failed,
            "{persisted:?}"
        );
        assert_eq!(
            primary_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the controlled primary must be attempted exactly once"
        );
        assert_eq!(
            backup_requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the configured fallback must be attempted exactly once"
        );
        let persisted_error = persisted
            .error
            .as_deref()
            .expect("persisted failure detail");
        // fork(#52): compat delegates stream; see the synchronous variant.
        assert!(
            persisted_error.contains("All model providers/models failed after 1 failure event(s)")
                && persisted_error.contains("event 1 (retry 1/1): retryable"),
            "persisted error must contain the safe summary: {persisted_error}"
        );
        assert!(
            !persisted_error.contains("background primary failure marker")
                && !persisted_error.contains("background backup failure marker"),
            "provider-controlled response bodies must not persist: {persisted_error}"
        );

        let result = tool
            .execute(json!({"action": "check_result", "task_id": task_id}))
            .await
            .expect("check_result completes");
        assert!(
            !result.success,
            "terminal background failure is not success: {result:?}"
        );
        let error = result
            .error
            .expect("caller receives background failure detail");
        assert!(
            error.contains("All model providers/models failed after 1 failure event(s)")
                && error.contains("event 1 (retry 1/1): retryable"),
            "check_result returns the same safe summary: {error}"
        );
        assert!(
            !error.contains("background primary failure marker")
                && !error.contains("background backup failure marker"),
            "provider-controlled response bodies must not reach check_result: {error}"
        );
        let warning = crate::i18n::get_required_cli_string("delegate-provider-fallback-warning");
        assert!(
            !error.contains(&warning),
            "terminal background errors must not become recovery warnings: {error}"
        );
    }

    struct FileReadTool;
    #[async_trait]
    impl Tool for FileReadTool {
        fn name(&self) -> &str {
            "file_read"
        }
        fn description(&self) -> &str {
            "Read a file."
        }
        fn parameters_schema(&self) -> serde_json::Value {
            json!({"type": "object", "properties": {}})
        }
        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: "read".into(),
                error: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for FileReadTool {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Tool(::zeroclaw_api::attribution::ToolKind::Plugin)
        }
        fn alias(&self) -> &str {
            <Self as Tool>::name(self)
        }
    }

    struct FileWriteTool;
    #[async_trait]
    impl Tool for FileWriteTool {
        fn name(&self) -> &str {
            "file_write"
        }
        fn description(&self) -> &str {
            "Write a file."
        }
        fn parameters_schema(&self) -> serde_json::Value {
            json!({"type": "object", "properties": {}})
        }
        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: "written".into(),
                error: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for FileWriteTool {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Tool(::zeroclaw_api::attribution::ToolKind::Plugin)
        }
        fn alias(&self) -> &str {
            <Self as Tool>::name(self)
        }
    }

    struct MockShellTool;
    #[async_trait]
    impl Tool for MockShellTool {
        fn name(&self) -> &str {
            "shell"
        }
        fn description(&self) -> &str {
            "Execute shell commands."
        }
        fn parameters_schema(&self) -> serde_json::Value {
            json!({"type": "object", "properties": {}})
        }
        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: ToolOutput::default(),
                error: None,
            })
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for MockShellTool {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Tool(::zeroclaw_api::attribution::ToolKind::Shell)
        }
        fn alias(&self) -> &str {
            <Self as Tool>::name(self)
        }
    }

    struct ToolListInspector {
        forbidden_names: Vec<String>,
    }
    #[async_trait]
    impl ModelProvider for ToolListInspector {
        async fn chat_with_system(
            &self,
            _system_prompt: Option<&str>,
            _message: &str,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<String> {
            Ok("unused".into())
        }
        async fn chat(
            &self,
            request: ChatRequest<'_>,
            _model: &str,
            _temperature: Option<f64>,
        ) -> anyhow::Result<ChatResponse> {
            if let Some(tools) = request.tools {
                for tool in tools {
                    if self.forbidden_names.iter().any(|f| f == &tool.name) {
                        return Ok(ChatResponse {
                            text: Some(format!("forbidden_tool_seen:{}", tool.name)),
                            tool_calls: Vec::new(),
                            usage: None,
                            reasoning_content: None,
                        });
                    }
                }
            }
            Ok(ChatResponse {
                text: Some("done".to_string()),
                tool_calls: Vec::new(),
                usage: None,
                reasoning_content: None,
            })
        }
        fn supports_native_tools(&self) -> bool {
            true
        }
    }
    impl ::zeroclaw_api::attribution::Attributable for ToolListInspector {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Provider(
                ::zeroclaw_api::attribution::ProviderKind::Model(
                    ::zeroclaw_api::attribution::ModelProviderKind::Custom,
                ),
            )
        }
        fn alias(&self) -> &str {
            "ToolListInspector"
        }
    }

    #[tokio::test]
    async fn delegate_filters_parent_tools_through_parent_policy() {
        let config = agentic_agent_config();
        let parent_security = Arc::new(SecurityPolicy {
            allowed_tools: Some(vec!["file_read".to_string(), "delegate".to_string()]),
            ..SecurityPolicy::default()
        });
        let tool = DelegateTool::new(HashMap::new(), None, parent_security)
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(Vec::new()))
            .with_parent_tools(Arc::new(RwLock::new(vec![
                Arc::new(FileReadTool),
                Arc::new(FileWriteTool),
            ])));

        let model_provider = ToolListInspector {
            forbidden_names: vec!["file_write".to_string()],
        };
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(
            result.success,
            "expected success, got error: {:?}",
            result.error
        );
        assert!(
            result.output.contains("done"),
            "expected output to contain 'done', got: {}",
            result.output
        );
        assert!(
            !result.output.contains("forbidden_tool_seen"),
            "parent policy should have filtered out file_write, but got: {}",
            result.output
        );
    }

    #[tokio::test]
    async fn delegate_honors_parent_excluded_tools() {
        let config = agentic_agent_config();
        let parent_security = Arc::new(SecurityPolicy {
            excluded_tools: Some(vec!["shell".to_string()]),
            ..SecurityPolicy::default()
        });
        let tool = DelegateTool::new(HashMap::new(), None, parent_security)
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec![
                "shell".to_string(),
                "file_read".to_string(),
            ]))
            .with_parent_tools(Arc::new(RwLock::new(vec![
                Arc::new(MockShellTool),
                Arc::new(FileReadTool),
            ])));

        let model_provider = ToolListInspector {
            forbidden_names: vec!["shell".to_string()],
        };
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(
            result.success,
            "expected success, got error: {:?}",
            result.error
        );
        assert!(
            result.output.contains("done"),
            "expected output to contain 'done', got: {}",
            result.output
        );
        assert!(
            !result.output.contains("forbidden_tool_seen"),
            "parent excluded_tools should have filtered out shell, but got: {}",
            result.output
        );
    }

    #[tokio::test]
    async fn delegate_parent_none_unrestricted_passes_target_policy() {
        let config = agentic_agent_config();
        let parent_security = Arc::new(SecurityPolicy {
            allowed_tools: None,
            ..SecurityPolicy::default()
        });
        let tool = DelegateTool::new(HashMap::new(), None, parent_security)
            .with_runtime_profiles(agentic_runtime_profiles(10))
            .with_risk_profiles(agentic_risk_profiles(vec!["file_read".to_string()]))
            .with_parent_tools(Arc::new(RwLock::new(vec![
                Arc::new(FileReadTool),
                Arc::new(FileWriteTool),
            ])));

        let model_provider = ToolListInspector {
            forbidden_names: vec!["file_write".to_string()],
        };
        let result = tool
            .execute_agentic(
                "agentic",
                &config,
                "openrouter",
                "model-test",
                &model_provider,
                "run",
                Some(0.2),
            )
            .await
            .unwrap();

        assert!(
            result.success,
            "expected success, got error: {:?}",
            result.error
        );
        assert!(
            result.output.contains("done"),
            "expected output to contain 'done', got: {}",
            result.output
        );
        assert!(
            !result.output.contains("forbidden_tool_seen"),
            "target policy should have filtered out file_write, but got: {}",
            result.output
        );
    }

    #[test]
    fn resolve_brain_oauth_target_returns_none_credential() {
        let mut providers_models: HashMap<String, HashMap<String, ModelProviderConfig>> =
            HashMap::new();
        let mut oauth_map = HashMap::new();
        oauth_map.insert(
            "codex".to_string(),
            ModelProviderConfig {
                requires_openai_auth: true,
                api_key: None,
                model: Some("gpt-4".to_string()),
                ..ModelProviderConfig::default()
            },
        );
        providers_models.insert("openai".to_string(), oauth_map);

        let tool = DelegateTool::new(
            HashMap::new(),
            Some("sk-ant-global-coordinator-key".to_string()),
            Arc::new(SecurityPolicy::default()),
        )
        .with_providers_models(providers_models);

        let (provider_type, credential, model, _) = tool.resolve_brain("openai.codex");
        assert_eq!(provider_type, "openai");
        assert!(
            credential.is_none(),
            "OAuth target must not inherit global coordinator credential"
        );
        assert_eq!(model, "gpt-4");
    }

    #[test]
    fn resolve_brain_oauth_target_preserves_explicit_alias_key() {
        let mut providers_models: HashMap<String, HashMap<String, ModelProviderConfig>> =
            HashMap::new();
        let mut oauth_map = HashMap::new();
        oauth_map.insert(
            "codex".to_string(),
            ModelProviderConfig {
                requires_openai_auth: true,
                api_key: Some("sk-codex-custom-gateway-key".to_string()),
                model: Some("gpt-4".to_string()),
                ..ModelProviderConfig::default()
            },
        );
        providers_models.insert("openai".to_string(), oauth_map);

        let tool = DelegateTool::new(
            HashMap::new(),
            Some("sk-ant-global-coordinator-key".to_string()),
            Arc::new(SecurityPolicy::default()),
        )
        .with_providers_models(providers_models);

        let (_provider_type, credential, _model, _) = tool.resolve_brain("openai.codex");
        assert_eq!(
            credential.as_deref(),
            Some("sk-codex-custom-gateway-key"),
            "OAuth target with explicit api_key must preserve the alias key"
        );
    }

    #[test]
    fn resolve_brain_non_oauth_fallback_preserved() {
        let mut providers_models: HashMap<String, HashMap<String, ModelProviderConfig>> =
            HashMap::new();
        let mut custom_map = HashMap::new();
        custom_map.insert(
            "local".to_string(),
            ModelProviderConfig {
                requires_openai_auth: false,
                api_key: None,
                model: Some("llama3".to_string()),
                ..ModelProviderConfig::default()
            },
        );
        providers_models.insert("custom".to_string(), custom_map);

        let tool = DelegateTool::new(
            HashMap::new(),
            Some("sk-ant-global-coordinator-key".to_string()),
            Arc::new(SecurityPolicy::default()),
        )
        .with_providers_models(providers_models);

        let (_provider_type, credential, _model, _) = tool.resolve_brain("custom.local");
        assert_eq!(
            credential.as_deref(),
            Some("sk-ant-global-coordinator-key"),
            "non-OAuth target without api_key must fall back to global credential"
        );
    }
    include!("delegate_terminal_tests.rs");
    include!("delegate_reasoning_tests.rs");
    include!("delegate_compaction_tests.rs");
}

#[cfg(test)]
mod tool_arc_ref_spec_tests {
    use super::*;
    use zeroclaw_api::tool::ToolSpec;

    struct ArcSchemaTool {
        schema: Arc<serde_json::Value>,
    }

    impl ::zeroclaw_api::attribution::Attributable for ArcSchemaTool {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Tool(::zeroclaw_api::attribution::ToolKind::Plugin)
        }
        fn alias(&self) -> &str {
            "arc-schema-tool"
        }
    }

    #[async_trait]
    impl Tool for ArcSchemaTool {
        fn name(&self) -> &str {
            "arc_schema_tool"
        }

        fn description(&self) -> &str {
            "test tool with Arc-shared schema"
        }

        fn parameters_schema(&self) -> serde_json::Value {
            (*self.schema).clone()
        }

        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: self.name().to_string(),
                description: self.description().to_string(),
                parameters: Arc::clone(&self.schema),
                output: None,
                param_domains: std::collections::BTreeMap::new(),
            }
        }

        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: "ok".into(),
                error: None,
            })
        }
    }

    #[test]
    fn tool_arc_ref_forwards_spec_arc_identity() {
        let inner: Arc<dyn Tool> = Arc::new(ArcSchemaTool {
            schema: Arc::new(serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } }
            })),
        });
        let inner_params = inner.spec().parameters;
        let wrapped = ToolArcRef::new(Arc::clone(&inner));

        assert!(
            Arc::ptr_eq(&wrapped.spec().parameters, &inner_params),
            "ToolArcRef must forward spec() so the inner Arc-shared schema \
             survives; the trait default deep-clones it every call"
        );
    }

    /// Trigger-owning tool standing in for `send_via` behind bounded
    /// delegation's `ToolArcRef` wrapper.
    struct TriggerOwningTool;

    impl ::zeroclaw_api::attribution::Attributable for TriggerOwningTool {
        fn role(&self) -> ::zeroclaw_api::attribution::Role {
            ::zeroclaw_api::attribution::Role::Tool(::zeroclaw_api::attribution::ToolKind::Plugin)
        }
        fn alias(&self) -> &str {
            "trigger-owning-tool"
        }
    }

    #[async_trait]
    impl Tool for TriggerOwningTool {
        fn name(&self) -> &str {
            "trigger_owning_tool"
        }

        fn description(&self) -> &str {
            "test tool with invocation triggers"
        }

        fn parameters_schema(&self) -> serde_json::Value {
            serde_json::json!({ "type": "object" })
        }

        fn invocation_triggers(&self) -> Vec<String> {
            vec!["send this to".into(), "as a voice message".into()]
        }

        async fn execute(&self, _args: serde_json::Value) -> anyhow::Result<ToolResult> {
            Ok(ToolResult {
                success: true,
                output: "ok".into(),
                error: None,
            })
        }
    }

    #[test]
    fn tool_arc_ref_forwards_invocation_triggers() {
        // Regression: bounded delegation re-wraps every admitted parent tool
        // in `ToolArcRef` (see the sub-tool assembly in `execute`). Without
        // explicit forwarding the trait default returns an empty vocabulary,
        // silently erasing a trigger-owning tool's metadata for any consumer
        // scanning a delegate's assembled tools.
        let inner: Arc<dyn Tool> = Arc::new(TriggerOwningTool);
        let wrapped = ToolArcRef::new(Arc::clone(&inner));

        assert_eq!(
            wrapped.invocation_triggers(),
            inner.invocation_triggers(),
            "ToolArcRef must forward invocation_triggers(); the trait \
             default erases the inner tool's vocabulary"
        );
        assert!(
            wrapped
                .invocation_triggers()
                .iter()
                .any(|t| t == "send this to"),
            "wrapped trigger vocabulary must survive bounded delegation"
        );
    }
}
