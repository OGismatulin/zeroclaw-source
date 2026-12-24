//! LLM-failure recording and in-loop context-overflow recovery.

use super::context::TurnCtx;
use super::events::{ProgressEvent, send_progress};
use super::outcome::{context_window_exceeded_from_error, is_tool_loop_cancelled};
use crate::agent::history::estimate_history_tokens;
use crate::agent::history_trim::{insert_breadcrumb_deduped, trim_to_recent_turns_with_crumb};
use crate::observability::{Observer, ObserverEvent};
use std::time::Instant;
use zeroclaw_providers::ChatMessage;

/// Record a failed provider call: observer `LlmResponse` (failure) and the
/// `llm_response` failure log line.
pub(crate) fn record_llm_failure(
    ctx: &TurnCtx<'_>,
    model: &str,
    llm_started_at: Instant,
    iteration: usize,
    e: &anyhow::Error,
) {
    // User cancellation gets the fixed message the streaming consumers have
    // always seen (and pin), never a raw error string.
    let safe_error = if is_tool_loop_cancelled(e) {
        "request cancelled by user".to_string()
    } else {
        zeroclaw_providers::sanitize_api_error(&e.to_string())
    };
    ctx.observer.record_event(&ObserverEvent::LlmResponse {
        model_provider: ctx.provider_name.to_string(),
        model: model.to_string(),
        duration: llm_started_at.elapsed(),
        success: false,
        error_message: Some(safe_error.clone()),
        input_tokens: None,
        output_tokens: None,
        channel: Some(ctx.channel_name.to_string()),
        agent_alias: ctx.agent_alias.map(|s| s.to_string()),
        parent_agent_alias: ctx.parent_agent_alias.map(|s| s.to_string()),
        turn_id: Some(ctx.turn_id.to_string()),
        // Error path: no prompt/completion content captured.
        messages: None,
    });
    ::zeroclaw_log::record!(
        WARN,
        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
            .with_category(::zeroclaw_log::EventCategory::Provider)
            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
            .with_duration(u64::try_from(llm_started_at.elapsed().as_millis()).unwrap_or(u64::MAX))
            .with_attrs(::serde_json::json!({
                "model": model,
                "iteration": iteration + 1,
                "error": safe_error,
                "trace_id": ctx.turn_id,
            })),
        "llm_response"
    );
}

/// Config slice for the emergency tool-result retrim fallback in
/// `try_recover_context_overflow`. Built by the caller; the current turn-loop
/// caller uses `ContextCompressionConfig` serde defaults because the resolved
/// config is unreachable in the `turn/` module (plan Task 0). Post-turn
/// compaction still honors user overrides; this recovery path uses defaults.
pub(crate) struct ToolRetrimParams {
    pub retrim_chars: usize,
    pub protect_first_n: usize,
    pub emergency_protect_last_n: usize,
    pub exempt: Vec<String>,
}

impl ToolRetrimParams {
    pub(crate) fn for_turn(
        delegate_control: Option<&super::DelegateRunControl>,
        history: &[ChatMessage],
    ) -> Self {
        let cc = delegate_control.map_or_else(
            zeroclaw_config::scattered_types::ContextCompressionConfig::default,
            |control| (*control.compression).clone(),
        );
        let protect_first_n = if delegate_control.is_some() {
            cc.protect_first_n
                .max(crate::agent::context_compressor::delegate_head_floor(
                    history,
                ))
        } else {
            cc.protect_first_n
        };
        Self {
            retrim_chars: cc.tool_result_retrim_chars,
            protect_first_n,
            emergency_protect_last_n: cc.emergency_protect_last_n,
            exempt: cc.tool_result_trim_exempt,
        }
    }
}

/// What the in-loop context-overflow recovery attempt concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContextRecovery {
    /// The failure was not a context-window overflow.
    NotOverflow,
    /// History was trimmed; the provider call is worth retrying.
    Recovered,
    /// It was an overflow and there is nothing left to trim.
    Unrecoverable,
}

impl ContextRecovery {
    pub(crate) fn recovered(self) -> bool {
        self == Self::Recovered
    }
}

/// Context overflow recovery: trim history and retry.
///
/// Returns `Recovered` when the history was trimmed and the caller should
/// `continue` the loop.
///
/// Emits `TurnEvent::HistoryTrimmed` and `ObserverEvent::HistoryTrimmed` on the
/// trimmed branch so the 400-recovery cut is never silent to ACP / WS / SSE
/// subscribers, matching the preemptive turn-boundary path.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_recover_context_overflow(
    injected_memory_preamble: &mut Option<super::MemoryPreamble>,
    history: &mut Vec<ChatMessage>,
    e: &anyhow::Error,
    iteration: usize,
    event_tx: Option<&tokio::sync::mpsc::Sender<zeroclaw_api::agent::TurnEvent>>,
    on_delta: Option<&tokio::sync::mpsc::Sender<super::events::DraftEvent>>,
    observer: &dyn Observer,
    context_limits: zeroclaw_config::schema::ResolvedContextLimits,
    agent_alias: Option<&str>,
    turn_id: &str,
    // Owner-tracked breadcrumb provenance for `history` (see
    // `history_trim::insert_breadcrumb_deduped`); set when this recovery
    // inserts a fresh crumb so classification never depends on text.
    crumb_present: &mut bool,
    tool_retrim: &ToolRetrimParams,
) -> ContextRecovery {
    if zeroclaw_providers::reliable::is_context_window_exceeded(e)
        || context_window_exceeded_from_error(e).is_some()
    {
        ::zeroclaw_log::record!(
            WARN,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Retry)
                .with_category(::zeroclaw_log::EventCategory::Agent)
                .with_attrs(::serde_json::json!({"iteration": iteration + 1})),
            "Context window exceeded, attempting in-loop recovery"
        );

        // One rule: drop oldest whole turns until we are under a budget
        // forced below the current size. Never splits a tool_use/tool_result
        // pair, never silently shrinks a result. Whole turns or nothing.
        //
        // NOTE (message-history-only accounting): `tokens_now`/`tokens_after`
        // here describe RAW message history only — the same estimate the
        // pre-existing retry sizing uses. They do NOT cover the full
        // provider-facing population (multimodal-normalized image payloads or
        // native tool schemas), so a schema- or image-driven overflow can
        // retry an oversized request while these values read small. The
        // distinct recovery reason and the `Estimated` provenance keep them
        // from being presented as calibrated provider-request accounting; the
        // retry-sizing limitation itself predates this token-accounting
        // feature.
        let tokens_now = estimate_history_tokens(history);
        let retention_before = super::retention_layout(history, *crumb_present);
        // Preserve the established reactive policy after a context overflow.
        let budget = tokens_now.saturating_mul(2) / 3;
        let owned = std::mem::take(history);
        let result = trim_to_recent_turns_with_crumb(owned, budget, *crumb_present);
        let trimmed = result.trimmed;
        let dropped_turns = result.dropped_turns;
        let dropped_messages = result.dropped_messages;
        let kept_turns = result.kept_turns;
        let mut tokens_after = result.tokens_after;
        let mut recovered_history = result.history;
        if trimmed {
            // Announce compaction only once the trim has actually succeeded.
            // Recognizing the overflow is not enough: a single oversized turn
            // cannot be trimmed, and announcing on recognition would claim
            // work that never happens.
            send_progress(on_delta, ProgressEvent::CompactingContext).await;
            // Insert the same model-visible breadcrumb the turn-boundary path
            // uses, owner-aware so a pre-existing crumb does not stack and a
            // genuine user turn equal to the breadcrumb is never mistaken.
            *crumb_present = insert_breadcrumb_deduped(&mut recovered_history, *crumb_present);
            // Recompute from the final recovered history (breadcrumb included)
            // so the reported count matches what the retried call sends.
            tokens_after = crate::agent::history::estimate_history_tokens(&recovered_history);
        }
        *history = recovered_history;
        super::remap_memory_after_trim(
            injected_memory_preamble,
            retention_before,
            history,
            *crumb_present,
        );
        if trimmed {
            ::zeroclaw_log::record!(
                INFO,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Retry)
                    .with_category(::zeroclaw_log::EventCategory::Agent)
                    .with_attrs(::serde_json::json!({
                        "dropped_turns": dropped_turns,
                        "dropped_messages": dropped_messages,
                        "tokens_before": tokens_now,
                        "tokens_after": tokens_after,
                    })),
                "Context recovery: dropped oldest whole turns, retrying"
            );
            // This path trims toward `tokens_now * 2 / 3`, not toward
            // `context_token_budget` — a provider can overflow below the
            // configured limit (or with enforcement disabled entirely, where
            // `context_token_budget` is 0). Use a distinct reason so clients
            // do not render this as "trimmed against a Z-token budget" when
            // no configured budget governed the trim. The configured limit is
            // still reported (the configured-budget exposure contract) but only when one is
            // actually set, so a disabled-enforcement recovery does not claim
            // a nonsensical zero-token budget.
            let reason = crate::i18n::get_required_cli_string("history-trim-reason-recovery");
            let reported_token_budget = (context_limits.context_token_budget > 0)
                .then_some(context_limits.context_token_budget as u64);
            if let Some(tx) = event_tx {
                let _ = tx
                    .send(zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                        dropped_messages,
                        dropped_turns,
                        kept_turns,
                        reason: reason.clone(),
                        token_budget: reported_token_budget,
                        tokens_before: Some(tokens_now as u64),
                        tokens_after: Some(tokens_after as u64),
                        tokens_before_source: Some(
                            zeroclaw_api::agent::TokenCountSource::Estimated,
                        ),
                        tokens_after_source: Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                        unsatisfiable_floor: None,
                        retained_context: Some(super::retained_context_snapshot(
                            injected_memory_preamble,
                            history,
                            *crumb_present,
                        )),
                    })
                    .await;
            }
            observer.record_event(&ObserverEvent::HistoryTrimmed {
                dropped_messages,
                kept_turns,
                reason,
                channel: None,
                agent_alias: agent_alias.map(str::to_string),
                turn_id: Some(turn_id.to_string()),
                token_budget: reported_token_budget,
                tokens_before: Some(tokens_now as u64),
                tokens_after: Some(tokens_after as u64),
                tokens_before_source: Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                tokens_after_source: Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                unsatisfiable_floor: None,
            });
            return ContextRecovery::Recovered;
        }

        // Whole-turn dropping yielded nothing (e.g. a single turn whose oversized
        // tool results dominate). Before declaring unrecoverable, escalate an
        // emergency tool-result retrim on the surviving history, reusing the same
        // truncation the post-turn compaction uses (fork-patch #31).
        let tokens_before_retrim = estimate_history_tokens(history);
        let mut retrim_saved = 0usize;
        let mut protect = tool_retrim.emergency_protect_last_n;
        loop {
            retrim_saved += crate::agent::history_trim::trim_oversized_tool_results_in_range(
                history,
                tool_retrim.retrim_chars,
                tool_retrim.protect_first_n,
                protect,
                &tool_retrim.exempt,
            );
            if estimate_history_tokens(history) <= budget || protect == 0 {
                break;
            }
            protect -= 1;
        }
        if retrim_saved > 0 && estimate_history_tokens(history) < tokens_before_retrim {
            // fork(#31): the emergency retrim is a successful compaction too.
            send_progress(on_delta, ProgressEvent::CompactingContext).await;
            // Dedup breadcrumb (unlike the raw .insert() on the whole-turn path
            // above): repeated retrim recoveries in one turn must not stack crumbs.
            // The two branches never fire in the same call.
            let layout_before_crumb = super::retention_layout(history, *crumb_present);
            *crumb_present = insert_breadcrumb_deduped(history, *crumb_present);
            super::remap_memory_after_trim(
                injected_memory_preamble,
                layout_before_crumb,
                history,
                *crumb_present,
            );
            let tokens_after_retrim = estimate_history_tokens(history);
            ::zeroclaw_log::record!(
                INFO,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Retry)
                    .with_category(::zeroclaw_log::EventCategory::Agent)
                    .with_attrs(::serde_json::json!({
                        "retrim_saved": retrim_saved,
                        "tokens_before": tokens_before_retrim,
                        "tokens_after": tokens_after_retrim,
                        "budget": budget,
                    })),
                "Context recovery: retrimmed oversized tool results, retrying"
            );
            let reason = crate::i18n::get_required_cli_string("history-trim-reason-budget");
            let reported_token_budget = (context_limits.context_token_budget > 0)
                .then_some(context_limits.context_token_budget as u64);
            if let Some(tx) = event_tx {
                let _ = tx
                    .send(zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                        dropped_messages: 0,
                        dropped_turns: 0,
                        kept_turns,
                        reason: reason.clone(),
                        token_budget: reported_token_budget,
                        tokens_before: Some(tokens_before_retrim as u64),
                        tokens_after: Some(tokens_after_retrim as u64),
                        tokens_before_source: Some(
                            zeroclaw_api::agent::TokenCountSource::Estimated,
                        ),
                        tokens_after_source: Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                        unsatisfiable_floor: None,
                        retained_context: Some(super::retained_context_snapshot(
                            injected_memory_preamble,
                            history,
                            *crumb_present,
                        )),
                    })
                    .await;
            }
            observer.record_event(&ObserverEvent::HistoryTrimmed {
                dropped_messages: 0,
                kept_turns,
                reason,
                channel: None,
                agent_alias: agent_alias.map(str::to_string),
                turn_id: Some(turn_id.to_string()),
                token_budget: reported_token_budget,
                tokens_before: Some(tokens_before_retrim as u64),
                tokens_after: Some(tokens_after_retrim as u64),
                tokens_before_source: Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                tokens_after_source: Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                unsatisfiable_floor: None,
            });
            return ContextRecovery::Recovered;
        }

        // Nothing left to trim — truly unrecoverable. When the system prompt +
        // inlined tool definitions alone dominate the budget, the single
        // remaining turn can never fit no matter how much history is dropped;
        // surface the actionable root cause and remedy instead of a generic
        // unrecoverable error (#5808).
        // Gate on the resolved effective budget (the same `N` the message
        // displays), not the local 2/3-of-current recovery budget — otherwise a
        // provider whose real window is below the configured budget could fire a
        // message stating floor >= N while numerically floor < N. The recovery
        // trim above still uses the local `budget`; only the remediation
        // predicate and the displayed value key on the resolved budget (#5808).
        let system_floor = crate::agent::history::estimate_system_floor_tokens(history);
        if system_floor >= context_limits.context_token_budget {
            ::zeroclaw_log::record!(
                ERROR,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                    .with_category(::zeroclaw_log::EventCategory::Agent)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({
                        "system_floor": system_floor,
                        "budget": context_limits.context_token_budget,
                        "error_key": "context_floor_exceeds_budget",
                    })),
                crate::agent::history::context_floor_remediation(
                    system_floor,
                    context_limits.context_token_budget,
                )
            );
        } else {
            ::zeroclaw_log::record!(
                ERROR,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                    .with_category(::zeroclaw_log::EventCategory::Agent)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure),
                "Context overflow unrecoverable: only one turn left, cannot trim further"
            );
        }
        return ContextRecovery::Unrecoverable;
    }
    ContextRecovery::NotOverflow
}

/// Shape of one assistant history entry — diagnostics only, never content.
///
/// Returns `(has_reasoning, has_tool_calls, content_kind)`.
fn assistant_shape(content: &str) -> (bool, bool, &'static str) {
    match serde_json::from_str::<serde_json::Value>(content) {
        Ok(value) if value.is_object() => (
            value.get("reasoning_content").is_some() || value.get("reasoning").is_some(),
            value.get("tool_calls").is_some(),
            "json",
        ),
        _ if content.trim().is_empty() => (false, false, "empty"),
        _ => (false, false, "text"),
    }
}

fn is_recoverable_empty_completion(e: &anyhow::Error) -> bool {
    zeroclaw_providers::reliable::is_empty_completion_error(e)
        || e.chain().any(|cause| {
            cause.is::<zeroclaw_api::model_provider::SemanticEmptyTerminalCompletion>()
        })
}

/// Reasoning-round-trip recovery (fork patch #33).
///
/// Thinking-mode providers reject a request whose previous assistant turn lost
/// its `reasoning_content` ("The `reasoning_content` in the thinking mode must be
/// passed back to the API"). The lost value cannot be reconstructed — it is gone
/// from the history by the time the rejection arrives, or the model never sent
/// one — so the repair drops that single plain assistant turn and retries.
///
/// The candidate is the last assistant entry carrying neither reasoning nor
/// `tool_calls`: plain text that no `role=tool` message references, so removing
/// it cannot orphan a tool_call/tool pair. At most one repair per turn
/// (`repaired`), otherwise a persistently broken history would spin the loop.
///
/// Returns `true` when the caller should `continue` the loop.
/// Nudge a turn whose provider answered with nothing usable.
///
/// Live class (2026-09-01): `codex_coordinator` at `reasoning_effort=high`
/// finishes a response normally but ships an EMPTY text item and no tool call --
/// `usage` shows almost the whole output budget spent on reasoning. The provider
/// retries the identical request three times, gets the same emptiness, and the
/// turn dies; 37 coordinator turns were lost this way in 17 hours, each one
/// stalling a Jira run until the next heartbeat.
///
/// Recovery is one short user-visible-to-the-model instruction and another
/// attempt. Bounded by `nudges`: an unbounded version would let a silent model
/// burn the whole iteration budget, which is the failure mode this must not
/// trade for.
pub(crate) async fn try_recover_empty_completion(
    history: &mut Vec<ChatMessage>,
    e: &anyhow::Error,
    iteration: usize,
    nudges: &mut u8,
    ctx: &TurnCtx<'_>,
) -> bool {
    const MAX_NUDGES: u8 = 2;

    if !is_recoverable_empty_completion(e) {
        return false;
    }

    let will_nudge = *nudges < MAX_NUDGES;
    ::zeroclaw_log::record!(
        WARN,
        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
            .with_category(::zeroclaw_log::EventCategory::Provider)
            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
            .with_attrs(::serde_json::json!({
                "model": ctx.model,
                "iteration": iteration + 1,
                "nudged": will_nudge,
                "nudges_used": *nudges,
                // One daemon runs the coordinator and every delegate, so without
                // these the event cannot be tied to the turn that produced it.
                "agent_alias": ctx.agent_alias,
                "trace_id": ctx.turn_id,
            })),
        "empty_completion_nudge"
    );

    if !will_nudge {
        return false;
    }
    *nudges += 1;
    history.push(ChatMessage::user(
        "Your previous response carried no text and no tool call. \
Respond now: either give the answer, or make exactly one tool call. \
Do not describe this instruction.",
    ));
    true
}

pub(crate) const FINAL_RESPONSE_NUDGE_TEXT: &str = "This is not a final answer: you only announced the next step. \
Continue the task: call tools if more checks are needed; if the work is complete, \
output the full final report now.";

pub(crate) fn should_nudge_short_final(
    display_text: &str,
    min_chars: Option<usize>,
    iteration: usize,
    nudges: &mut u8,
    ctx: &TurnCtx<'_>,
) -> bool {
    const MAX_NUDGES: u8 = 2;
    let Some(min_chars) = min_chars.filter(|value| *value > 0) else {
        return false;
    };
    let length = display_text.trim().chars().count();
    if length >= min_chars {
        return false;
    }
    let will_nudge = *nudges < MAX_NUDGES;
    ::zeroclaw_log::record!(
        WARN,
        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
            .with_category(::zeroclaw_log::EventCategory::Agent)
            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
            .with_attrs(::serde_json::json!({
                "model": ctx.model,
                "iteration": iteration + 1,
                "length": length,
                "min_chars": min_chars,
                "nudged": will_nudge,
                "nudges_used": *nudges,
                "agent_alias": ctx.agent_alias,
                "trace_id": ctx.turn_id,
            })),
        "final_response_nudge"
    );
    if will_nudge {
        *nudges += 1;
    }
    will_nudge
}

/// Synthetic value written into an assistant turn that reached the history without
/// its `reasoning_content` (fork #46). Deliberately recognizable in a transcript:
/// it is our marker, not something the model said.
const REASONING_PLACEHOLDER: &str = "[reasoning recovered]";

pub(crate) async fn try_recover_reasoning_roundtrip(
    injected_memory_preamble: &mut Option<super::MemoryPreamble>,
    history: &mut Vec<ChatMessage>,
    e: &anyhow::Error,
    iteration: usize,
    repaired: &mut bool,
    ctx: &TurnCtx<'_>,
) -> bool {
    if !zeroclaw_providers::reliable::is_reasoning_roundtrip_rejected(e) {
        return false;
    }

    // Diagnostics first, and unconditionally: the shape of the last assistant
    // messages is the only way the NEXT occurrence is provable. `runtime-trace`
    // is a rolling window and daemon-stderr at floor=warn carries no request
    // shapes, so the incident window is gone before anyone looks. Shape only —
    // no message content, no credentials.
    let shapes: Vec<serde_json::Value> = history
        .iter()
        .enumerate()
        .filter(|(_, message)| message.role == "assistant")
        .rev()
        .take(5)
        .map(|(index, message)| {
            let (has_reasoning, has_tool_calls, content_kind) = assistant_shape(&message.content);
            ::serde_json::json!({
                "index": index,
                "has_reasoning": has_reasoning,
                "has_tool_calls": has_tool_calls,
                "content_kind": content_kind,
            })
        })
        .collect();

    // fork(#46): the production shape is an assistant turn WITH tool_calls and no
    // reasoning (2 of 2 observed rejections, 2026-09-10 and 2026-09-14). The #33
    // predicate required !has_tool_calls, so the repair never fired in production.
    //
    // ALL reasoning-less assistant turns are repaired in this one pass, not just the
    // last. Measured against the live router on 2026-09-15 (Console Go ->
    // deepseek-v4.1-flash, tool-loop history ending on role=tool):
    //   * one hole anywhere in the history          -> 400
    //   * two holes, only the last one filled       -> 400
    //   * two holes, both filled                    -> 200
    // The validator looks at every assistant turn, so a last-one-only repair would
    // burn the single per-turn attempt and still die on the earlier hole.
    let repair_indices: Vec<usize> = if *repaired {
        Vec::new()
    } else {
        history
            .iter()
            .enumerate()
            .filter(|(_, message)| {
                message.role == "assistant" && !assistant_shape(&message.content).0
            })
            .map(|(index, _)| index)
            .collect()
    };
    let repair_index = repair_indices.first().copied();

    ::zeroclaw_log::record!(
        WARN,
        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
            .with_category(::zeroclaw_log::EventCategory::Provider)
            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
            .with_attrs(::serde_json::json!({
                "model": ctx.model,
                "iteration": iteration + 1,
                "repaired": repair_index.is_some(),
                "already_repaired_this_turn": *repaired,
                "assistant_shapes": shapes,
                // Attribution: one daemon runs the coordinator and every
                // delegate, so without these the event cannot be tied to the
                // turn that produced it.
                "agent_alias": ctx.agent_alias,
                "trace_id": ctx.turn_id,
            })),
        "reasoning_roundtrip_rejected"
    );

    if repair_index.is_none() {
        return false;
    }

    // Walk back to front so a removal never shifts an index still to be visited.
    let mut injected = 0usize;
    let mut dropped = 0usize;
    for index in repair_indices.iter().rev().copied() {
        let (_, has_tool_calls, _) = assistant_shape(&history[index].content);
        if has_tool_calls {
            // fork(#46): variant B2 -- inject a synthetic reasoning_content placeholder
            // into the tool-calling turn instead of dropping it. Dropping would orphan
            // the paired role=tool messages, and re-running the round would either hit
            // the turn-scoped duplicate guard (`seen_tool_signatures`, turn/mod.rs) or
            // repeat an already-executed side effect. The placeholder is accepted by
            // the upstream that produced the 400 (measured 2026-09-15).
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&history[index].content)
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert(
                    "reasoning_content".to_string(),
                    serde_json::json!(REASONING_PLACEHOLDER),
                );
                if let Ok(serialized) = serde_json::to_string(&val) {
                    history[index].content = serialized;
                    injected += 1;
                }
            }
        } else {
            // Plain text turn: no tool_calls to orphan, so #33's removal still applies.
            history.remove(index);
            if let Some(target) = injected_memory_preamble
                && target.index > index
            {
                target.index -= 1;
            }
            dropped += 1;
        }
    }
    let dropped_messages = dropped;
    let reason_key = if injected > 0 {
        "history-trim-reason-reasoning-roundtrip-placeholder"
    } else {
        "history-trim-reason-reasoning-roundtrip"
    };
    *repaired = true;

    let reason = crate::i18n::get_required_cli_string(reason_key);
    if let Some(tx) = ctx.event_tx {
        let _ = tx
            .send(zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                dropped_messages,
                dropped_turns: 0,
                kept_turns: 0,
                reason: reason.clone(),
                token_budget: None,
                tokens_before: None,
                tokens_after: None,
                tokens_before_source: None,
                tokens_after_source: None,
                unsatisfiable_floor: None,
                retained_context: None,
            })
            .await;
    }
    ctx.observer.record_event(&ObserverEvent::HistoryTrimmed {
        dropped_messages,
        kept_turns: 0,
        reason,
        channel: Some(ctx.channel_name.to_string()),
        agent_alias: ctx.agent_alias.map(ToString::to_string),
        turn_id: Some(ctx.turn_id.to_string()),
        token_budget: None,
        tokens_before: None,
        tokens_after: None,
        tokens_before_source: None,
        tokens_after_source: None,
        unsatisfiable_floor: None,
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::NoopObserver;
    use zeroclaw_providers::ChatMessage;

    #[tokio::test]
    async fn retained_snapshot_tracks_injected_memory_across_retry_turn_trims() {
        let preamble = "private recalled memory\n";
        let genuine = format!("{preamble}genuine retry text");
        let signature = serde_json::json!({"opaque_signature": "retain-this-signature"});
        let call = zeroclaw_providers::ToolCall {
            id: "listing-call".into(),
            name: "glob_search".into(),
            arguments: "{}".into(),
            extra_content: Some(signature.clone()),
        };
        let mut history = vec![
            ChatMessage::system("private system"),
            ChatMessage::user("old ".repeat(4000)),
            ChatMessage::assistant("old reply"),
            ChatMessage::user(format!("{preamble}current request")),
            ChatMessage::assistant("current progress"),
            ChatMessage::assistant(crate::agent::loop_::build_native_assistant_history("", &[call], Some("private reasoning"))),
            ChatMessage { role: "tool".into(), content: serde_json::json!({"tool_call_id": "listing-call", "content": "/tmp/listed-image.png"}).to_string() },
            ChatMessage::user(genuine.clone()),
        ];
        let mut injected = Some(super::super::MemoryPreamble {
            preamble: preamble.into(),
            index: 3,
        });
        let mut crumb = false;
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let error = anyhow::Error::msg("maximum context length exceeded");
        assert_eq!(
            super::try_recover_context_overflow(
                &mut injected,
                &mut history,
                &error,
                0,
                Some(&tx),
                None,
                &NoopObserver,
                limits(32_000),
                None,
                "test",
                &mut crumb,
                &default_retrim(),
            )
            .await,
            ContextRecovery::Recovered
        );
        let first = rx.try_recv().unwrap();
        let zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
            retained_context: Some(first),
            ..
        } = first
        else {
            panic!("real trim must include its retained projection");
        };
        let json = serde_json::to_string(&first.retained_messages).unwrap();
        assert!(!json.contains("private system"));
        assert_eq!(json.matches("private recalled memory").count(), 1);
        assert!(json.contains("genuine retry text"));
        assert!(!json.contains("private reasoning"));
        let tmp = tempfile::TempDir::new().unwrap();
        let store = zeroclaw_infra::acp_session_store::AcpSessionStore::new(tmp.path()).unwrap();
        store
            .create_session("typed-trim", "agent", "/tmp", None)
            .unwrap();
        store
            .persist_retained_context_seed("typed-trim", &first.retained_messages, first.breadcrumb)
            .unwrap();
        drop(store);
        let store = zeroclaw_infra::acp_session_store::AcpSessionStore::new(tmp.path()).unwrap();
        let retained = store
            .load_session("typed-trim")
            .unwrap()
            .unwrap()
            .retained_context
            .unwrap();
        assert!(retained.iter().any(|message| matches!(message,
            zeroclaw_api::model_provider::ConversationMessage::AssistantToolCalls { tool_calls, reasoning_content: None, .. }
                if tool_calls[0].extra_content.as_ref() == Some(&signature))));
        assert!(retained.iter().any(|message| matches!(message,
            zeroclaw_api::model_provider::ConversationMessage::ToolResults(results)
                if results[0].tool_name == "glob_search" && results[0].content == "/tmp/listed-image.png")));
        // Internal retry feedback is a newer user boundary. A later trim may
        // remove the injected message itself; never strip the same-looking
        // genuine input that then occupies a nearby position.
        assert_eq!(
            super::try_recover_context_overflow(
                &mut injected,
                &mut history,
                &error,
                1,
                Some(&tx),
                None,
                &NoopObserver,
                limits(32_000),
                None,
                "test",
                &mut crumb,
                &default_retrim(),
            )
            .await,
            ContextRecovery::Recovered
        );
        let second = rx.try_recv().unwrap();
        let zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
            retained_context: Some(second),
            ..
        } = second
        else {
            panic!("second trim must include its retained projection");
        };
        assert!(injected.is_none());
        assert!(second.retained_messages.iter().any(|message| matches!(message,
            zeroclaw_api::model_provider::ConversationMessage::Chat(chat) if chat.content == genuine)));
    }

    // Keep the existing recovery tests focused on sizing; the test below
    // calls the production seam with an explicit turn identity.
    #[allow(clippy::too_many_arguments)]
    async fn try_recover_context_overflow(
        injected_memory_preamble: &mut Option<super::super::MemoryPreamble>,
        history: &mut Vec<ChatMessage>,
        error: &anyhow::Error,
        iteration: usize,
        event_tx: Option<&tokio::sync::mpsc::Sender<zeroclaw_api::agent::TurnEvent>>,
        on_delta: Option<&tokio::sync::mpsc::Sender<super::super::events::DraftEvent>>,
        observer: &dyn Observer,
        context_limits: zeroclaw_config::schema::ResolvedContextLimits,
        crumb_present: &mut bool,
    ) -> ContextRecovery {
        super::try_recover_context_overflow(
            injected_memory_preamble,
            history,
            error,
            iteration,
            event_tx,
            on_delta,
            observer,
            context_limits,
            None,
            "test",
            crumb_present,
            &default_retrim(),
        )
        .await
    }

    #[derive(Default)]
    struct TrimObserver(std::sync::Mutex<Vec<ObserverEvent>>);

    impl Observer for TrimObserver {
        fn record_event(&self, event: &ObserverEvent) {
            self.0.lock().expect("trim events lock").push(event.clone());
        }

        fn record_metric(&self, _metric: &zeroclaw_api::observability_traits::ObserverMetric) {}

        fn name(&self) -> &str {
            "trim-test"
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }

        fn flush(&self) {}
    }

    fn overflowing_history() -> Vec<ChatMessage> {
        let big = "x".repeat(4000);
        let mut h = vec![ChatMessage::system("system")];
        for i in 0..6 {
            h.push(ChatMessage::user(format!("turn {i} {big}").as_str()));
            h.push(ChatMessage::assistant(format!("reply {i} {big}").as_str()));
        }
        h
    }

    /// The error shape the recovery ladder actually receives in production.
    ///
    /// `provider_call.rs` wraps EVERY provider error in
    /// `ensure_terminal_provider_failure` before the ladder runs, and that wrap
    /// drops the raw cause: the marker is no longer in the chain, only
    /// `diagnostic().kind()` survives. A test fed the bare marker exercises the
    /// `downcast_ref` branch, which is unreachable at this call site -- exactly
    /// the one-layer-up version of the #36 failure mode (green test, inert
    /// production).
    fn live_empty_completion_error() -> anyhow::Error {
        zeroclaw_providers::reliable::ensure_terminal_provider_failure(
            anyhow::Error::new(zeroclaw_providers::openai_codex::EmptyCompletionPayload),
            "openai-codex",
            "gpt-5.6-luna",
            zeroclaw_providers::reliable::ProviderRoute::Main,
        )
    }

    #[test]
    fn short_final_answer_is_nudged_when_agent_sets_min_chars() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt = Vec::new();
        let ctx = repair_ctx(&pacing, &exempt, None);
        let mut nudges = 0;
        assert!(should_nudge_short_final(
            "Все звенья цепочки проверены. Возвращаю структурированный результат анализа.",
            Some(1000),
            7,
            &mut nudges,
            &ctx,
        ));
        assert_eq!(nudges, 1);
        assert!(!should_nudge_short_final(
            &"я".repeat(1000),
            Some(1000),
            8,
            &mut nudges,
            &ctx
        ));
        assert_eq!(nudges, 1);
    }

    #[test]
    fn nudge_budget_is_two_per_turn() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt = Vec::new();
        let ctx = repair_ctx(&pacing, &exempt, None);
        let mut nudges = 0;
        assert!(should_nudge_short_final(
            "Проверяю дальше.",
            Some(1000),
            3,
            &mut nudges,
            &ctx
        ));
        assert!(should_nudge_short_final(
            "Проверяю дальше.",
            Some(1000),
            4,
            &mut nudges,
            &ctx
        ));
        assert!(!should_nudge_short_final(
            "Проверяю дальше.",
            Some(1000),
            5,
            &mut nudges,
            &ctx
        ));
        assert_eq!(nudges, 2);
    }

    #[test]
    fn no_nudge_without_min_chars() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt = Vec::new();
        let ctx = repair_ctx(&pacing, &exempt, None);
        let mut nudges = 0;
        assert!(!should_nudge_short_final("ok", None, 1, &mut nudges, &ctx));
        assert!(!should_nudge_short_final(
            "ok",
            Some(0),
            1,
            &mut nudges,
            &ctx
        ));
        assert_eq!(nudges, 0);
    }

    #[tokio::test]
    async fn empty_completion_nudges_twice_then_gives_up() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt: Vec<String> = Vec::new();
        let ctx = repair_ctx(&pacing, &exempt, None);
        let err = live_empty_completion_error();
        let mut history = vec![
            ChatMessage::system("system"),
            ChatMessage::user("do the thing"),
        ];
        let mut nudges = 0u8;

        assert!(
            try_recover_empty_completion(&mut history, &err, 3, &mut nudges, &ctx).await,
            "first empty completion must be nudged, not fatal"
        );
        assert_eq!(history.len(), 3);
        assert_eq!(history[2].role, "user");
        assert!(history[2].content.contains("tool call"));

        assert!(try_recover_empty_completion(&mut history, &err, 4, &mut nudges, &ctx).await);
        // Third time the turn is allowed to fail: a silent model must not be
        // able to burn the whole iteration budget on nudges.
        assert!(!try_recover_empty_completion(&mut history, &err, 5, &mut nudges, &ctx).await);
        assert_eq!(nudges, 2);
        assert_eq!(history.len(), 4);
    }

    #[tokio::test]
    async fn semantic_empty_terminal_completion_is_nudged_twice_then_gives_up() {
        use anyhow::Context as _;

        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt: Vec<String> = Vec::new();
        let ctx = repair_ctx(&pacing, &exempt, None);
        let bare =
            anyhow::Error::new(zeroclaw_api::model_provider::SemanticEmptyTerminalCompletion);
        let wrapped = Err::<(), _>(anyhow::Error::new(
            zeroclaw_api::model_provider::SemanticEmptyTerminalCompletion,
        ))
        .context("provider call")
        .expect_err("context keeps the marker in the chain");
        let mut history = vec![
            ChatMessage::system("system"),
            ChatMessage::user("do the thing"),
        ];
        let mut nudges = 0u8;

        assert!(try_recover_empty_completion(&mut history, &bare, 5, &mut nudges, &ctx).await);
        assert!(try_recover_empty_completion(&mut history, &wrapped, 6, &mut nudges, &ctx).await);
        assert!(!try_recover_empty_completion(&mut history, &bare, 7, &mut nudges, &ctx).await);
        assert_eq!(nudges, 2);
        assert_eq!(history.len(), 4);
        assert_eq!(history[3].role, "user");
    }

    #[tokio::test]
    async fn empty_completion_recovery_ignores_unrelated_errors() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt: Vec<String> = Vec::new();
        let ctx = repair_ctx(&pacing, &exempt, None);
        let err = anyhow::Error::msg("429 Too Many Requests: rate limit");
        let mut history = vec![ChatMessage::user("hi")];
        let mut nudges = 0u8;

        assert!(!try_recover_empty_completion(&mut history, &err, 1, &mut nudges, &ctx).await);
        assert_eq!(history.len(), 1);
        assert_eq!(nudges, 0);
    }

    /// Acceptance gate 0 of the design counts `empty_completion_nudge` records
    /// with `nudged: true` and joins them to the turn by `trace_id`. Pin both
    /// the message name and those attributes: a rename would leave the gate
    /// reading zero and looking exactly like the inert patch #36.
    #[tokio::test]
    async fn empty_completion_nudge_record_carries_nudged_and_trace_id() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let exempt: Vec<String> = Vec::new();
        // Distinct turn_id: the sibling nudge test emits the same message with
        // the shared `repair_ctx` id (and a `nudged: false` record on its third
        // call), so a first-message-wins scan could otherwise latch onto it.
        let mut ctx = repair_ctx(&pacing, &exempt, None);
        ctx.turn_id = "turn-empty-completion-nudge";
        let err = live_empty_completion_error();
        let mut history = vec![ChatMessage::user("do the thing")];
        let mut nudges = 0u8;

        let _writer_guard = zeroclaw_log::__private_test_writer_lock();
        let _hook_guard = zeroclaw_log::__private_test_hook_lock();
        zeroclaw_log::try_install_capture_subscriber();
        let mut log_rx = zeroclaw_log::subscribe_or_install();
        while log_rx.try_recv().is_ok() {}

        assert!(try_recover_empty_completion(&mut history, &err, 2, &mut nudges, &ctx).await);

        let mut record: Option<serde_json::Value> = None;
        // 10s, not 2s: the broadcast reader competes with the whole crate's
        // tests when CI runs them 16-threads-in-one-process, and the loop exits
        // as soon as the record arrives, so a longer ceiling costs nothing on a
        // healthy run.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while record.is_none() && std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let step = remaining.min(std::time::Duration::from_millis(50));
            match tokio::time::timeout(step, log_rx.recv()).await {
                Ok(Ok(value)) => {
                    if value.get("message").and_then(|v| v.as_str())
                        == Some("empty_completion_nudge")
                        && value
                            .get("attributes")
                            .and_then(|a| a.get("trace_id"))
                            .and_then(|v| v.as_str())
                            == Some("turn-empty-completion-nudge")
                    {
                        record = Some(value);
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Err(_elapsed) => {}
            }
        }
        let record = record.expect("no empty_completion_nudge record observed");
        let attrs = record
            .get("attributes")
            .expect("record must carry attributes");
        assert_eq!(attrs.get("nudged").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            attrs.get("trace_id").and_then(|v| v.as_str()),
            Some("turn-empty-completion-nudge")
        );
        zeroclaw_log::clear_broadcast_hook();
    }

    /// Minimal `TurnCtx` for the repair tests: only observer/model/turn_id/
    /// event_tx are read by the code under test.
    fn repair_ctx<'a>(
        pacing: &'a zeroclaw_config::schema::PacingConfig,
        dedup_exempt_tools: &'a [String],
        event_tx: Option<&'a tokio::sync::mpsc::Sender<zeroclaw_api::agent::TurnEvent>>,
    ) -> TurnCtx<'a> {
        TurnCtx {
            observer: &NoopObserver,
            provider_name: "deepseek",
            model: "deepseek-v4-pro",
            temperature: None,
            approval: None,
            channel_name: "test-channel",
            channel_reply_target: None,
            cancellation_token: None,
            on_delta: None,
            event_tx,
            hooks: None,
            dedup_exempt_tools,
            pacing,
            strict_tool_parsing: false,
            channel: None,
            draft_reasoning: zeroclaw_config::schema::StreamReasoningMode::Status,
            // Shared by every test in this module. A test that scans the
            // process-global log broadcast MUST override it with its own id
            // (see `diagnostic_record_carries_attribution_and_no_message_content`),
            // or a sibling's record wins the first-message scan under
            // `--test-threads=16`.
            turn_id: "turn-roundtrip-test",
            agent_alias: Some("analyst_deepseek_pro"),
            parent_agent_alias: None,
            context_limits: zeroclaw_config::schema::ResolvedContextLimits::legacy_fallback(0),
            serving_provider_name: None,
            serving_model: None,
        }
    }

    fn roundtrip_error() -> anyhow::Error {
        anyhow::Error::msg(
            r#"DeepSeek API error (400 Bad Request): {"error":{"message":"The `reasoning_content` in the thinking mode must be passed back to the API.","type":"invalid_request_error"}}"#,
        )
    }

    // Fork patch #33: a plain-text assistant turn is what the thinking provider
    // rejects; dropping it is the only available repair (the lost reasoning cannot
    // be reconstructed) and it cannot orphan a tool_call/tool pair.
    #[tokio::test]
    async fn drops_last_plain_assistant_turn_and_retries() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let mut history = vec![
            ChatMessage::system("system"),
            ChatMessage::user("u1"),
            ChatMessage::assistant("plain text turn"),
            ChatMessage::user("u2"),
        ];
        let mut repaired = false;
        let recovered = try_recover_reasoning_roundtrip(
            &mut None,
            &mut history,
            &roundtrip_error(),
            3,
            &mut repaired,
            &repair_ctx(&pacing, &dedup_exempt_tools, None),
        )
        .await;

        assert!(recovered, "the turn must be retried after the repair");
        assert!(repaired, "the per-turn repair budget must be consumed");
        assert_eq!(history.len(), 3);
        assert!(
            history.iter().all(|m| m.content != "plain text turn"),
            "the offending assistant turn must be gone"
        );
    }

    #[tokio::test]
    async fn g2_1_prod_shape_with_tool_calls_is_repaired_via_placeholder() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let mut history = vec![
            ChatMessage::user("u1"),
            ChatMessage::assistant(
                r#"{"content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"foo","arguments":"{}"}}]}"#,
            ),
            ChatMessage::tool("tool result"),
        ];
        let mut repaired = false;
        let recovered = try_recover_reasoning_roundtrip(
            &mut None,
            &mut history,
            &roundtrip_error(),
            3,
            &mut repaired,
            &repair_ctx(&pacing, &dedup_exempt_tools, Some(&tx)),
        )
        .await;

        assert!(recovered, "prod shape with tool_calls must be repaired");
        assert!(repaired, "repaired flag must be consumed");
        assert_eq!(
            history.len(),
            3,
            "history length must remain unchanged (B2)"
        );
        assert_eq!(history[2].role, "tool", "tool result must not be dropped");
        assert_eq!(history[2].content, "tool result");

        let (has_reasoning, has_tool_calls, _) = assistant_shape(&history[1].content);
        assert!(has_reasoning, "candidate must now have reasoning");
        assert!(has_tool_calls, "candidate must preserve tool calls");
        assert!(
            history[1]
                .content
                .contains(r#""reasoning_content":"[reasoning recovered]""#),
            "content must contain placeholder reasoning_content"
        );

        match rx.try_recv().expect("must emit HistoryTrimmed event") {
            zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                dropped_messages,
                reason,
                ..
            } => {
                assert_eq!(dropped_messages, 0, "B2 drops 0 messages");
                assert_eq!(
                    reason,
                    crate::i18n::get_required_cli_string(
                        "history-trim-reason-reasoning-roundtrip-placeholder"
                    )
                );
            }
            other => panic!("expected HistoryTrimmed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn g2_1b_every_reasoning_less_assistant_turn_is_repaired_in_one_pass() {
        // Measured 2026-09-15 against Console Go -> deepseek-v4.1-flash: filling only
        // the LAST hole still returns 400; the validator checks every assistant turn.
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let mut history = vec![
            ChatMessage::user("u1"),
            ChatMessage::assistant(
                r#"{"content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"foo","arguments":"{}"}}]}"#,
            ),
            ChatMessage::tool("r1"),
            ChatMessage::assistant(
                r#"{"content":"x","reasoning_content":"kept","tool_calls":[{"id":"call_2","type":"function","function":{"name":"foo","arguments":"{}"}}]}"#,
            ),
            ChatMessage::tool("r2"),
            ChatMessage::assistant(
                r#"{"content":"","tool_calls":[{"id":"call_3","type":"function","function":{"name":"foo","arguments":"{}"}}]}"#,
            ),
            ChatMessage::tool("r3"),
        ];
        let mut repaired = false;
        let recovered = try_recover_reasoning_roundtrip(
            &mut None,
            &mut history,
            &roundtrip_error(),
            9,
            &mut repaired,
            &repair_ctx(&pacing, &dedup_exempt_tools, None),
        )
        .await;

        assert!(recovered);
        assert_eq!(
            history.len(),
            7,
            "nothing is dropped when every hole has tool_calls"
        );
        for (index, message) in history.iter().enumerate() {
            if message.role != "assistant" {
                continue;
            }
            let (has_reasoning, has_tool_calls, _) = assistant_shape(&message.content);
            assert!(
                has_reasoning,
                "assistant turn {index} still has no reasoning"
            );
            assert!(has_tool_calls, "assistant turn {index} lost its tool calls");
        }
        assert!(
            history[3].content.contains(r#""reasoning_content":"kept""#),
            "an already-valid turn must keep its own reasoning, not the placeholder"
        );
        assert_eq!(
            history
                .iter()
                .filter(|m| m.content.contains(REASONING_PLACEHOLDER))
                .count(),
            2,
            "both holes must be filled in the single allowed pass"
        );
    }

    #[tokio::test]
    async fn repairs_at_most_once_per_turn() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let mut history = vec![
            ChatMessage::user("u"),
            ChatMessage::assistant("a1"),
            ChatMessage::assistant("a2"),
        ];
        let mut repaired = true; // already repaired earlier in this same turn
        let recovered = try_recover_reasoning_roundtrip(
            &mut None,
            &mut history,
            &roundtrip_error(),
            4,
            &mut repaired,
            &repair_ctx(&pacing, &dedup_exempt_tools, None),
        )
        .await;

        assert!(!recovered, "a second repair in one turn would risk a loop");
        assert_eq!(history.len(), 3, "history must be untouched");
    }

    #[tokio::test]
    async fn no_candidate_means_no_repair() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let mut history = vec![
            ChatMessage::user("u"),
            ChatMessage::assistant(
                r#"{"content":"x","reasoning_content":"r1","tool_calls":[{"id":"1","name":"t","arguments":"{}"}]}"#,
            ),
            ChatMessage::assistant(r#"{"content":"y","reasoning_content":"r2"}"#),
        ];
        let mut repaired = false;
        let recovered = try_recover_reasoning_roundtrip(
            &mut None,
            &mut history,
            &roundtrip_error(),
            5,
            &mut repaired,
            &repair_ctx(&pacing, &dedup_exempt_tools, None),
        )
        .await;

        assert!(
            !recovered,
            "nothing to repair: every assistant turn is well formed"
        );
        assert!(!repaired);
        assert_eq!(history.len(), 3);
    }

    #[tokio::test]
    async fn ignores_other_error_classes() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let mut history = vec![ChatMessage::user("u"), ChatMessage::assistant("a")];
        let mut repaired = false;
        let err =
            anyhow::Error::msg("API error (400 Bad Request): maximum context length exceeded");
        let recovered = try_recover_reasoning_roundtrip(
            &mut None,
            &mut history,
            &err,
            6,
            &mut repaired,
            &repair_ctx(&pacing, &dedup_exempt_tools, None),
        )
        .await;

        assert!(
            !recovered,
            "context-window failures belong to the other recovery"
        );
        assert_eq!(history.len(), 2);
    }

    #[tokio::test]
    async fn repair_emits_history_trimmed_event_with_its_own_reason() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let mut history = vec![ChatMessage::user("u"), ChatMessage::assistant("plain")];
        let mut repaired = false;
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);

        assert!(
            try_recover_reasoning_roundtrip(
                &mut None,
                &mut history,
                &roundtrip_error(),
                7,
                &mut repaired,
                &repair_ctx(&pacing, &dedup_exempt_tools, Some(&tx)),
            )
            .await
        );

        match rx
            .try_recv()
            .expect("repair must not be silent to subscribers")
        {
            zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                dropped_messages,
                reason,
                ..
            } => {
                assert_eq!(dropped_messages, 1);
                assert_eq!(
                    reason,
                    crate::i18n::get_required_cli_string("history-trim-reason-reasoning-roundtrip")
                );
            }
            other => panic!("expected HistoryTrimmed, got {other:?}"),
        }
    }

    // G13: the emitted record itself must be attributable (model, trace_id,
    // agent_alias) and must carry SHAPE only — never message content. Asserting
    // on the helper alone would not prove what actually lands in the log.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn diagnostic_record_carries_attribution_and_no_message_content() {
        let pacing = zeroclaw_config::schema::PacingConfig::default();
        let dedup_exempt_tools: Vec<String> = Vec::new();
        let secret_prose = "SENSITIVE-ASSISTANT-PROSE-42";
        let mut history = vec![ChatMessage::user("u"), ChatMessage::assistant(secret_prose)];
        let mut repaired = false;
        // Own trace_id: every other test in this module emits the same record
        // through `repair_ctx`'s shared "turn-roundtrip-test", and the log
        // broadcast is process-global, so under the 16-thread in-process CI run
        // a sibling's record (iteration 4) could win a first-message scan.
        let mut ctx = repair_ctx(&pacing, &dedup_exempt_tools, None);
        ctx.turn_id = "turn-roundtrip-diagnostic";

        let _writer_guard = zeroclaw_log::__private_test_writer_lock();
        let _hook_guard = zeroclaw_log::__private_test_hook_lock();
        zeroclaw_log::try_install_capture_subscriber();
        let mut log_rx = zeroclaw_log::subscribe_or_install();
        while log_rx.try_recv().is_ok() {}

        assert!(
            try_recover_reasoning_roundtrip(
                &mut None,
                &mut history,
                &roundtrip_error(),
                7,
                &mut repaired,
                &ctx,
            )
            .await
        );

        let mut record: Option<serde_json::Value> = None;
        // 10s, not 2s: the broadcast reader competes with the whole crate's
        // tests when CI runs them 16-threads-in-one-process, and the loop exits
        // as soon as the record arrives, so a longer ceiling costs nothing on a
        // healthy run.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while record.is_none() && std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let step = remaining.min(std::time::Duration::from_millis(50));
            match tokio::time::timeout(step, log_rx.recv()).await {
                Ok(Ok(value)) => {
                    if value.get("message").and_then(|v| v.as_str())
                        == Some("reasoning_roundtrip_rejected")
                        && value
                            .get("attributes")
                            .and_then(|a| a.get("trace_id"))
                            .and_then(|v| v.as_str())
                            == Some("turn-roundtrip-diagnostic")
                    {
                        record = Some(value);
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Err(_elapsed) => {}
            }
        }
        let record = record.expect("no reasoning_roundtrip_rejected record observed");
        let attrs = record
            .get("attributes")
            .expect("record must carry attributes");
        assert_eq!(
            attrs.get("model").and_then(|v| v.as_str()),
            Some("deepseek-v4-pro")
        );
        assert_eq!(
            attrs.get("trace_id").and_then(|v| v.as_str()),
            Some("turn-roundtrip-diagnostic")
        );
        assert_eq!(
            attrs.get("agent_alias").and_then(|v| v.as_str()),
            Some("analyst_deepseek_pro")
        );
        assert_eq!(attrs.get("repaired").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(attrs.get("iteration").and_then(|v| v.as_u64()), Some(8));
        let shapes = attrs
            .get("assistant_shapes")
            .and_then(|v| v.as_array())
            .expect("shapes array");
        assert_eq!(shapes.len(), 1);
        assert_eq!(
            shapes[0].get("content_kind").and_then(|v| v.as_str()),
            Some("text")
        );
        assert_eq!(
            shapes[0].get("has_reasoning").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            shapes[0].get("has_tool_calls").and_then(|v| v.as_bool()),
            Some(false)
        );

        let serialized = record.to_string();
        assert!(
            !serialized.contains(secret_prose),
            "the diagnostic record must never carry message content: {serialized}"
        );

        zeroclaw_log::clear_broadcast_hook();
    }

    #[test]
    fn assistant_shape_classifies_history_forms_without_leaking_content() {
        assert_eq!(assistant_shape("plain text"), (false, false, "text"));
        assert_eq!(assistant_shape("   "), (false, false, "empty"));
        assert_eq!(
            assistant_shape(r#"{"content":"x","reasoning_content":"r"}"#),
            (true, false, "json")
        );
        assert_eq!(
            assistant_shape(r#"{"content":"x","reasoning":"r"}"#),
            (true, false, "json")
        );
        assert_eq!(
            assistant_shape(r#"{"content":null,"tool_calls":[{"id":"1"}]}"#),
            (false, true, "json")
        );
    }

    #[tokio::test]
    async fn recovery_observer_identifies_the_effective_turn() {
        let mut history = overflowing_history();
        let observer = TrimObserver::default();
        let recovered = super::try_recover_context_overflow(
            &mut None,
            &mut history,
            &anyhow::Error::msg("maximum context length exceeded"),
            1,
            None,
            None,
            &observer,
            limits(32_000),
            Some("effective-agent"),
            "turn-1",
            &mut false,
            &default_retrim(),
        )
        .await;
        assert_eq!(recovered, ContextRecovery::Recovered);
        let events = observer.0.lock().expect("trim events lock");
        assert!(events.iter().any(|event| matches!(
            event,
            ObserverEvent::HistoryTrimmed { agent_alias, turn_id, .. }
                if agent_alias.as_deref() == Some("effective-agent")
                    && turn_id.as_deref() == Some("turn-1")
        )));
    }

    fn limits(context_token_budget: usize) -> zeroclaw_config::schema::ResolvedContextLimits {
        zeroclaw_config::schema::ResolvedContextLimits {
            model_context_window: context_token_budget.max(32_000),
            model_context_window_source:
                zeroclaw_config::schema::ModelContextWindowSource::Configured,
            context_token_budget,
        }
    }

    /// The `CompactingContext` lifecycle state is only reachable through this
    /// recovery path, so it must be exercised with a live draft channel rather
    /// than the `None` sender the other cases use — otherwise the state is
    /// never emitted by any test and only appears in the enumeration tables.
    #[tokio::test]
    async fn recovery_emits_compacting_context_lifecycle_to_the_draft_channel() {
        let mut history = overflowing_history();
        let err = anyhow::Error::msg("maximum context length exceeded");
        let (delta_tx, mut delta_rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            None,
            Some(&delta_tx),
            &observer,
            limits(32_000),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::Recovered,
            "an overflowing history must trim and recover"
        );
        let delta = delta_rx
            .try_recv()
            .expect("context recovery must emit a lifecycle delta");
        assert!(
            matches!(
                delta,
                super::super::events::StreamDelta::Lifecycle(ProgressEvent::CompactingContext)
            ),
            "context recovery must emit the typed CompactingContext state, got {delta:?}"
        );
    }

    /// An unrelated provider error is not a compaction trigger at all.
    #[tokio::test]
    async fn unrecoverable_error_emits_no_compacting_context_lifecycle() {
        let mut history = vec![ChatMessage::system("system")];
        let err = anyhow::Error::msg("some unrelated provider failure");
        let (delta_tx, mut delta_rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            None,
            Some(&delta_tx),
            &observer,
            limits(32_000),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::NotOverflow,
            "a non-overflow error must not report recovery"
        );
        assert!(
            delta_rx.try_recv().is_err(),
            "no lifecycle state may be emitted when compaction never ran"
        );
    }

    /// The case that matters for state accuracy: a genuine context overflow
    /// that cannot be trimmed, because a single oversized turn leaves nothing
    /// to drop. Recognizing the overflow must not announce compaction, or the
    /// user is told the agent is compacting when it provably cannot.
    #[tokio::test]
    async fn overflow_that_cannot_trim_emits_no_compacting_context_lifecycle() {
        // One system message plus a single user turn: `trim_to_recent_turns`
        // always keeps the current turn, so there is no whole turn to drop.
        let mut history = vec![
            ChatMessage::system("system"),
            ChatMessage::user(format!("only turn {}", "x".repeat(40_000)).as_str()),
        ];
        let before = history.clone();
        let err = anyhow::Error::msg("maximum context length exceeded");
        let (delta_tx, mut delta_rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            None,
            Some(&delta_tx),
            &observer,
            limits(32_000),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::Unrecoverable,
            "an overflow with a single turn cannot be recovered"
        );
        assert_eq!(
            history.len(),
            before.len(),
            "nothing was trimmable, so history must be unchanged"
        );
        assert!(
            delta_rx.try_recv().is_err(),
            "recognizing an overflow must not announce compaction that cannot happen"
        );
    }

    #[tokio::test]
    async fn recovery_emits_history_trimmed_event_on_trim() {
        let mut history = overflowing_history();
        let err = anyhow::Error::msg("maximum context length exceeded");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(32_000),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::Recovered,
            "an overflowing history must trim and recover"
        );
        // The retried history must carry the model-visible breadcrumb after the
        // leading system messages, matching the turn-boundary contract.
        let breadcrumb_text = crate::i18n::get_required_cli_string("history-trim-breadcrumb");
        assert!(
            history.iter().any(|m| m.content == breadcrumb_text),
            "recovery must insert the breadcrumb so the model sees the trim"
        );
        let event = rx.try_recv().expect("recovery must emit a TurnEvent");
        match event {
            zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                dropped_messages,
                dropped_turns,
                kept_turns,
                reason,
                token_budget,
                tokens_before,
                tokens_after,
                tokens_before_source,
                tokens_after_source,
                unsatisfiable_floor: _,
                retained_context: _,
            } => {
                assert!(dropped_messages > 0, "must report dropped messages");
                assert!(dropped_turns > 0, "must report dropped turns");
                assert!(kept_turns >= 1, "must keep at least the current turn");
                assert_eq!(
                    reason,
                    crate::i18n::get_required_cli_string("history-trim-reason-recovery"),
                    "recovery must use a reason distinct from configured-budget trims: \
                     the trim target is tokens_now * 2/3, not the configured budget"
                );
                assert_eq!(
                    token_budget,
                    Some(32_000),
                    "recovery must report the configured budget when one is set"
                );
                assert!(
                    tokens_before.is_some_and(|before| before > tokens_after.unwrap_or(0)),
                    "pre-trim count must exceed post-trim count"
                );
                assert_eq!(
                    (tokens_before_source, tokens_after_source),
                    (
                        Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                        Some(zeroclaw_api::agent::TokenCountSource::Estimated),
                    ),
                    "estimate-based recovery counts are marked estimated"
                );
                assert_eq!(
                    tokens_after,
                    Some(crate::agent::history::estimate_history_tokens(&history) as u64),
                    "tokens_after must describe the final recovered history (breadcrumb included)"
                );
            }
            other => panic!("expected HistoryTrimmed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn recovery_below_configured_budget_does_not_claim_it_governed_the_trim() {
        // A provider can overflow at a token count below the configured
        // limit (e.g. the provider's own window is smaller than our
        // configured budget). The recovery trim target here is
        // tokens_now * 2/3, unrelated to the configured budget, so the
        // emitted reason must not read as a configured-budget trim even
        // though the configured budget is still reported for the contract.
        let mut history = overflowing_history();
        let tokens_now = estimate_history_tokens(&history);
        let configured_budget = tokens_now * 4; // configured limit far above the overflow point
        let err = anyhow::Error::msg("maximum context length exceeded");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(configured_budget),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::Recovered,
            "an overflowing history must trim and recover"
        );
        let event = rx.try_recv().expect("recovery must emit a TurnEvent");
        match event {
            zeroclaw_api::agent::TurnEvent::HistoryTrimmed {
                reason,
                token_budget,
                ..
            } => {
                assert_eq!(
                    reason,
                    crate::i18n::get_required_cli_string("history-trim-reason-recovery"),
                    "a below-configured-limit overflow must not be reported as a \
                     configured-budget trim"
                );
                assert_eq!(
                    token_budget,
                    Some(configured_budget as u64),
                    "the configured limit is still reported for the #9619 contract"
                );
            }
            other => panic!("expected HistoryTrimmed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn recovery_with_enforcement_disabled_reports_no_budget() {
        // `context_token_budget == 0` means configured enforcement is
        // disabled. A provider overflow can still trigger recovery in this
        // state; the emitted event must not claim a nonsensical "0-token
        // budget" governed the trim.
        let mut history = overflowing_history();
        let err = anyhow::Error::msg("maximum context length exceeded");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(0),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::Recovered,
            "an overflowing history must trim and recover"
        );
        let event = rx.try_recv().expect("recovery must emit a TurnEvent");
        match event {
            zeroclaw_api::agent::TurnEvent::HistoryTrimmed { token_budget, .. } => {
                assert_eq!(
                    token_budget, None,
                    "disabled enforcement must not report a 0-token budget as governing"
                );
            }
            other => panic!("expected HistoryTrimmed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn floor_exceeds_budget_single_turn_does_not_recover() {
        // the system prompt + tool definitions alone dominate
        // the budget and only one turn exists. Recovery must NOT loop — it
        // returns false (nothing left to drop) so the caller breaks instead of
        // re-running the same turn forever.
        let big = "x".repeat(8000);
        let mut history = vec![
            ChatMessage::system(format!("system {big}").as_str()),
            ChatMessage::user("only turn"),
            ChatMessage::assistant("reply"),
        ];
        let err = anyhow::Error::msg("maximum context length exceeded");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(100),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::Unrecoverable,
            "single-turn floor overflow must not retry (no #5808 loop)"
        );
        assert!(
            rx.try_recv().is_err(),
            "no trim event when nothing can be dropped"
        );
        // The system floor must dominate the recovery budget — this is what
        // makes the new remediation branch fire.
        assert!(
            crate::agent::history::estimate_system_floor_tokens(&history)
                >= estimate_history_tokens(&history) * 2 / 3,
            "system floor should dominate the recovery budget in the #5808 case"
        );
    }

    #[tokio::test]
    async fn non_overflow_error_is_not_recovered_and_emits_nothing() {
        let mut history = overflowing_history();
        let err = anyhow::Error::msg("some unrelated provider error");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let observer = NoopObserver;

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(32_000),
            &mut false,
        )
        .await;

        assert_eq!(
            recovered,
            ContextRecovery::NotOverflow,
            "a non-overflow error must not trigger recovery"
        );
        assert!(rx.try_recv().is_err(), "no event on the non-overflow path");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn floor_exceeds_budget_emits_event_with_resolved_budget_and_remediation() {
        // Serialize against the broadcast-hook tests for the whole test: we drive
        // `record!` -> LogCaptureLayer -> broadcast hook, and a parallel
        // `clear_broadcast_hook` would otherwise drop our event.
        let _hook_guard = zeroclaw_log::__private_test_hook_lock();
        zeroclaw_log::try_install_capture_subscriber();
        let mut rx = zeroclaw_log::subscribe_or_install();

        // System prompt + tool definitions dominate; a single turn means nothing
        // can be trimmed, so the floor-dominates-budget remediation branch fires.
        let big = "x".repeat(8000);
        let mut history = vec![
            ChatMessage::system(format!("system {big}").as_str()),
            ChatMessage::user("only turn"),
            ChatMessage::assistant("reply"),
        ];
        let err = anyhow::Error::msg("maximum context length exceeded");
        let observer = NoopObserver;
        let budget = 100usize;

        // Drain any pre-existing broadcast traffic from parallel tests.
        while rx.try_recv().is_ok() {}

        let recovered = try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            None,
            None,
            &observer,
            limits(budget),
            &mut false,
        )
        .await;
        assert_eq!(
            recovered,
            ContextRecovery::Unrecoverable,
            "floor-dominates overflow must not recover"
        );

        // Read the emitted `context_floor_exceeds_budget` record within a 2s
        // deadline, tolerating `Lagged` from parallel broadcast traffic.
        // 10s, not 2s: the broadcast reader competes with the whole crate's
        // tests when CI runs them 16-threads-in-one-process, and the loop exits
        // as soon as the record arrives, so a longer ceiling costs nothing on a
        // healthy run.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let record = loop {
            if std::time::Instant::now() >= deadline {
                panic!("did not observe the context_floor_exceeds_budget record in time");
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let step = remaining.min(std::time::Duration::from_millis(50));
            match tokio::time::timeout(step, rx.recv()).await {
                Ok(Ok(value)) => {
                    if value
                        .get("attributes")
                        .and_then(|a| a.get("error_key"))
                        .and_then(|v| v.as_str())
                        == Some("context_floor_exceeds_budget")
                    {
                        break value;
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                    panic!("broadcast closed before the record arrived")
                }
                Err(_elapsed) => {}
            }
        };

        let attrs = record.get("attributes").expect("record carries attributes");
        // The recorded budget is the RESOLVED budget passed in, not the local
        // 2/3-of-current recovery budget.
        assert_eq!(
            attrs.get("budget").and_then(|v| v.as_u64()),
            Some(budget as u64),
            "emitted budget must be the resolved effective budget"
        );
        assert!(
            attrs.get("system_floor").and_then(|v| v.as_u64()).unwrap() >= budget as u64,
            "system_floor must meet or exceed the resolved budget in this branch"
        );
        // The visible message names the resolved budget and the runtime-profile
        // surface, and never the inert agent.max_context_tokens wording.
        let message = record
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        assert!(
            message.contains("100"),
            "remediation message must name the resolved budget: {message}"
        );
        assert!(
            message.contains("[runtime_profiles"),
            "remediation message must name the runtime-profile surface: {message}"
        );
        assert!(
            !message.contains("agent.max_context_tokens"),
            "remediation message must not reference the inert knob: {message}"
        );

        zeroclaw_log::clear_broadcast_hook();
    }

    // Test 1 (terra-replay): ONE turn dominated by oversized role=="tool"; whole-turn drop
    // can't drop the last turn (trimmed==false) → tool-retrim fallback truncates → true.
    #[tokio::test]
    async fn recovery_retrims_tool_results_when_no_turns_to_drop() {
        let observer = NoopObserver;
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let big = "X".repeat(60_000);
        let mut history = vec![
            ChatMessage::system("sys"),
            ChatMessage::user("go"),
            ChatMessage::tool(big.clone()),
            ChatMessage::tool(big.clone()),
        ];
        let params = ToolRetrimParams {
            retrim_chars: 100,
            protect_first_n: 1,
            emergency_protect_last_n: 1,
            exempt: vec![],
        };
        let err = anyhow::Error::msg("maximum context length exceeded");
        let before = estimate_history_tokens(&history);
        let recovered = super::try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(1_000_000),
            None,
            "test",
            &mut false,
            &params,
        )
        .await;
        assert!(recovered.recovered(), "tool-retrim fallback must recover");
        assert!(estimate_history_tokens(&history) < before, "tokens dropped");
        let crumb = crate::i18n::get_required_cli_string("history-trim-breadcrumb");
        assert!(
            history.iter().any(|m| m.content.contains(&crumb)),
            "breadcrumb inserted"
        );
    }

    // Test 2 (assistant-bloat residual): mass in role=="assistant" → saved==0 → false,
    // unrecoverable still (no regression).
    #[tokio::test]
    async fn recovery_no_retrim_on_assistant_bloat() {
        let observer = NoopObserver;
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let big = "X".repeat(60_000);
        let mut history = vec![
            ChatMessage::system("sys"),
            ChatMessage::user("go"),
            ChatMessage::assistant(big.clone()),
        ];
        let params = ToolRetrimParams {
            retrim_chars: 100,
            protect_first_n: 1,
            emergency_protect_last_n: 1,
            exempt: vec![],
        };
        let err = anyhow::Error::msg("maximum context length exceeded");
        let recovered = super::try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(100),
            None,
            "test",
            &mut false,
            &params,
        )
        .await;
        assert!(!recovered.recovered(), "no tool to trim → unrecoverable");
        assert_eq!(history[2].content.len(), 60_000, "assistant untouched");
    }

    // Test 3 (multi-turn no-change): several turns → whole-turn drop fires, fallback not reached.
    #[tokio::test]
    async fn recovery_multi_turn_still_drops_whole_turns() {
        let observer = NoopObserver;
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let mut history = overflowing_history(); // existing helper in this test module
        let params = ToolRetrimParams {
            retrim_chars: 100,
            protect_first_n: 1,
            emergency_protect_last_n: 1,
            exempt: vec![],
        };
        let err = anyhow::Error::msg("maximum context length exceeded");
        let recovered = super::try_recover_context_overflow(
            &mut None,
            &mut history,
            &err,
            1,
            Some(&tx),
            None,
            &observer,
            limits(32_000),
            None,
            "test",
            &mut false,
            &params,
        )
        .await;
        assert!(recovered.recovered(), "whole-turn drop recovers as before");
    }

    fn default_retrim() -> ToolRetrimParams {
        ToolRetrimParams {
            retrim_chars: 2000,
            protect_first_n: 3,
            emergency_protect_last_n: 2,
            exempt: Vec::new(),
        }
    }
}
